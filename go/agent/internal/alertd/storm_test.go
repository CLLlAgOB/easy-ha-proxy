package alertd

import (
	"fmt"
	"slices"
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

// A site whose last server comes and goes is said to be worse once, not every
// time; the next outage starts over.
func TestAConditionThatFlapsIsWorseOnce(t *testing.T) {
	eng, _, ch, now := quietEngine(t)
	site := func(active bool, severity string) {
		*now += 15
		observeRule(t, eng, map[string]any{"rule": "site.down", "subject": "shop", "active": active, "severity": severity, "trigger_delay": 0})
	}
	want := []string{}
	for range 2 {
		for range 120 {
			site(true, SeverityWarning)
			site(true, SeverityCritical)
		}
		site(true, SeverityWarning)
		site(false, SeverityWarning)
		want = append(want, "[gw] ALERT warning: Site is down (shop)", "[gw] WORSE critical: Site is down (shop)",
			"[gw] RESOLVED critical: Site is down (shop)")
	}
	if !slices.Equal(ch.sent, want) {
		t.Fatalf("%d mails: %q", len(ch.sent), ch.sent)
	}
}

// After a reminder that says "warning", an outage that is critical again is
// news, also when it comes while the reminder is still on its way.
func TestAConditionWorseThanItsReminderIsReported(t *testing.T) {
	eng, _, _, now := quietEngine(t)
	ch := scriptedChannel{calls: make(chan scriptedCall)}
	eng.channels = []Channel{ch}
	site := func(severity string, want string) (scriptedCall, chan struct{}) {
		t.Helper()
		*now += 60
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = eng.Observe(t.Context(), map[string]any{"rule": "site.down", "subject": "shop", "active": true, "severity": severity, "trigger_delay": 0})
		}()
		if want == "" {
			select {
			case call := <-ch.calls:
				close(call.answer)
				t.Fatalf("mailed again: %q", call.subject)
			case <-done:
			}
			return scriptedCall{}, done
		}
		select {
		case call := <-ch.calls:
			if call.subject != "[gw] "+want+": Site is down (shop)" {
				t.Errorf("got %q, want %s", call.subject, want)
			}
			return call, done
		case <-done:
			t.Fatalf("no message, want %s", want)
			return scriptedCall{}, done
		}
	}
	deliver := func(call scriptedCall, done chan struct{}) {
		call.answer <- true
		<-done
	}
	deliver(site(SeverityCritical, "ALERT critical"))
	site(SeverityWarning, "")
	site(SeverityCritical, "")
	site(SeverityWarning, "")
	*now += 6 * 3600
	deliver(site(SeverityWarning, "STILL warning"))
	deliver(site(SeverityCritical, "WORSE critical"))
	site(SeverityWarning, "")
	site(SeverityCritical, "") // still once per reminder
	*now += 6 * 3600
	reminder, reminded := site(SeverityWarning, "STILL warning")
	deliver(site(SeverityCritical, "WORSE critical"))
	deliver(reminder, reminded)
	site(SeverityWarning, "")
	site(SeverityCritical, "")
}

// Whoever was told of a critical outage is told of its end, though a site
// that works is reported with a lower severity than the configured minimum.
func TestTheEndOfACriticalAlertPassesTheMinimumSeverity(t *testing.T) {
	eng, store, ch, _ := quietEngine(t)
	eng.config.MinSeverity = SeverityCritical
	site := func(subject string, active bool, severity string) map[string]any {
		return observeRule(t, eng, map[string]any{"rule": "site.down", "subject": subject, "active": active, "severity": severity, "trigger_delay": 0})
	}
	site("shop", true, SeverityCritical)
	site("shop", true, SeverityWarning)
	eng.told = map[[2]string]string{} // alertd was restarted
	if res := site("shop", false, SeverityWarning); res["notified"] != true || len(ch.sent) != 2 {
		t.Fatalf("%+v, mails %q", res, ch.sent)
	}
	// Nobody was told of this one.
	site("blog", true, SeverityWarning)
	if res := site("blog", false, SeverityWarning); res["notified"] != false || len(ch.sent) != 2 {
		t.Fatalf("%+v, mails %q", res, ch.sent)
	}
	if _, events := store.Events(EventFilter{Limit: 1}); events[0].DeliveryError != "below the configured minimum severity" {
		t.Fatalf("history: %+v", events)
	}
}

// An address alertd cannot use costs the alert its address, not the alert.
func TestAnAlertWithABadAddressGoesToTheDefaultRecipient(t *testing.T) {
	eng, store, ch, _ := quietEngine(t)
	res := observeRule(t, eng, map[string]any{"rule": "site.down", "subject": "shop", "active": true, "trigger_delay": 0,
		"detail": "Backend servers up: 0/1", "recipient": "\u0430\u0434\u043c\u0438\u043d@example.org"})
	if res["notified"] != true || len(ch.sent) != 1 {
		t.Fatalf("%+v, mails %q", res, ch.sent)
	}
	row, _ := store.GetState("site.down", "shop")
	if row.Recipient != "" || row.Detail != "Backend servers up: 0/1\n"+badRecipientNote {
		t.Fatalf("%+v", row)
	}
	observeRule(t, eng, map[string]any{"rule": "site.down", "subject": "blog", "active": true, "trigger_delay": 0, "recipient": "ops@example.org"})
	if row, _ = store.GetState("site.down", "blog"); row.Recipient != "ops@example.org" || row.Detail != "" {
		t.Fatalf("%+v", row)
	}
}
