package alertd

import (
	"fmt"
	"strings"
	"testing"
)

// Bans nobody is mailed about must not use up the storm limit: with it an
// attacker could silence every other alert.
func TestWithheldAlertsLeaveRoomForRealOnes(t *testing.T) {
	eng, _, ch, now := quietEngine(t)
	for i := range 20 {
		observeRule(t, eng, map[string]any{"rule": "security.hostile_ip", "subject": fmt.Sprintf("192.0.2.%d", i)})
		*now += 10
	}
	for _, rule := range []string{"config.apply_failed", "backup.failed"} {
		if res := observeRule(t, eng, map[string]any{"rule": rule, "subject": "x"}); res["notified"] != true {
			t.Fatalf("%s: %+v", rule, res)
		}
	}
	if len(ch.sent) != 2 {
		t.Fatalf("mails: %q", ch.sent)
	}
}

// With mail about every ban switched on, the notices are still capped, and
// still leave the room of more severe alerts alone.
func TestStormLimitIsKeptPerSeverity(t *testing.T) {
	eng, store, ch, now := quietEngine(t)
	eng.config.MinSeverity = SeverityInfo
	flood := func(rule, subject string) {
		for i := range 30 {
			observeRule(t, eng, map[string]any{"rule": rule, "subject": fmt.Sprintf(subject, i)})
		}
	}
	flood("security.hostile_ip", "192.0.2.%d")
	if len(ch.sent) != StormMaxNotifications {
		t.Fatalf("%d ban notices were mailed", len(ch.sent))
	}
	flood("backup.failed", "job-%d")
	if len(ch.sent) != 2*StormMaxNotifications {
		t.Fatalf("%d messages after the critical flood", len(ch.sent))
	}
	if res := observeRule(t, eng, map[string]any{"rule": "update.failed", "subject": "x"}); res["notified"] != false {
		t.Fatal("a warning got past a full limit")
	}
	if _, events := store.Events(EventFilter{Rule: "update.failed"}); len(events) != 1 || events[0].Transition != TransitionSuppressed {
		t.Fatalf("history: %+v", events)
	}
	*now += StormWindowSeconds + 1
	if res := observeRule(t, eng, map[string]any{"rule": "update.failed", "subject": "y"}); res["notified"] != true {
		t.Fatal("the limit did not end with its window")
	}
	// The clock was ahead and is set right: what was sent "later" holds nothing back.
	flood("backup.failed", "late-%d")
	*now -= 86400
	if res := observeRule(t, eng, map[string]any{"rule": "restore.failed", "subject": "x"}); res["notified"] != true {
		t.Fatal("messages of the future used up the limit")
	}
}

// Acknowledged outages neither block a new one nor fill the history with a
// row per report, and their reminder comes as soon as they are not quiet.
func TestAcknowledgedAlertsStayQuiet(t *testing.T) {
	eng, store, ch, now := quietEngine(t)
	down := func(i int) map[string]any {
		return observeRule(t, eng, map[string]any{"rule": "site.down", "subject": fmt.Sprintf("site%d", i), "active": true, "trigger_delay": 0})
	}
	quieten := func(i int, mode string) {
		if _, err := eng.Quieten(map[string]any{"rule": "site.down", "subject": fmt.Sprintf("site%d", i), "mode": mode, "by": "ops"}); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 4 {
		down(i)
		quieten(i, "acknowledge")
	}
	for range 8 * 30 { // eight hours of a report every two minutes; repeats are due after six
		*now += 120
		for i := range 4 {
			down(i)
		}
		if _, err := eng.Sweep(); err != nil {
			t.Fatal(err)
		}
	}
	if len(ch.sent) != 4 {
		t.Fatalf("mails: %q", ch.sent)
	}
	if n, _ := store.Events(EventFilter{Rule: "site.down"}); n != 8 {
		t.Fatalf("%d history rows, want one alert and one unsent reminder a site", n)
	}
	observeRule(t, eng, map[string]any{"rule": "authelia.unavailable", "subject": "authelia", "active": true, "trigger_delay": 0})
	if len(ch.sent) != 5 {
		t.Fatal("a new outage was not mailed")
	}
	quieten(0, "clear")
	if down(0); len(ch.sent) != 6 || !strings.Contains(ch.sent[5], "STILL") {
		t.Fatalf("no reminder after the acknowledgement was taken back: %q", ch.sent)
	}
}
