package alertd

import (
	"context"
	"testing"
)

func quietEngine(t *testing.T) (*Engine, *Store, *fakeChannel, *int64) {
	t.Helper()
	now := int64(1700000000)
	store, err := NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	ch := &fakeChannel{name: "email", avail: true}
	eng := NewEngine(DaemonOptions{GatewayName: "gw"}, DefaultConfig(), store, []Channel{ch})
	eng.nowFn = func() int64 { return now }
	return eng, store, ch, &now
}

func observeRule(t *testing.T, eng *Engine, payload map[string]any) map[string]any {
	t.Helper()
	res, err := eng.Observe(context.Background(), payload)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// A forward that is back within its delay is written to the history only;
// one that stays on the backup is mailed, and so is its end, in words that
// say it is over.
func TestShortUDPFailoverStaysInTheHistory(t *testing.T) {
	eng, store, ch, now := quietEngine(t)
	udp := func(active bool, summary string) map[string]any {
		return observeRule(t, eng, map[string]any{"rule": "udp.failover", "subject": "dns", "active": active, "summary": summary})
	}
	udp(true, "on backup")
	*now += 58
	udp(false, "on main")
	_, events := store.Events(EventFilter{Rule: "udp.failover", Limit: 10})
	if len(ch.sent) != 0 || len(events) != 1 || events[0].Transition != TransitionBrief || events[0].Summary != "on backup" ||
		events[0].Detail != "It lasted 58 s." {
		t.Fatalf("a short case: mails %v, history %+v", ch.sent, events)
	}
	udp(false, "on main")
	if _, events = store.Events(EventFilter{Rule: "udp.failover", Limit: 10}); len(events) != 1 {
		t.Fatalf("a healthy forward adds nothing: %+v", events)
	}

	*now += 60
	udp(true, "on backup")
	*now += 300
	if res := udp(true, "on backup"); res["transition"] != TransitionFired {
		t.Fatalf("five minutes on the backup: %+v", res)
	}
	*now += 60
	udp(false, "on main")
	if len(ch.sent) != 2 || ch.sent[1] != "[gw] RESOLVED warning: The UDP forward works through its main backend again (dns)" {
		t.Fatalf("mails: %q", ch.sent)
	}
}

// Other conditions leave no trace of a short case, as before.
func TestShortConditionOfAnotherRuleIsNotKept(t *testing.T) {
	eng, store, _, now := quietEngine(t)
	for _, active := range []bool{true, false} {
		observeRule(t, eng, map[string]any{"rule": "site.down", "subject": "shop", "active": active})
		*now += 60
	}
	if _, events := store.Events(EventFilter{Limit: 10}); len(events) != 0 {
		t.Fatalf("%+v", events)
	}
}

// A failed job answered by a later success is closed without a message.
func TestAnsweredFailureIsClosed(t *testing.T) {
	eng, store, ch, _ := quietEngine(t)
	failed := map[string]any{"rule": "update.failed", "subject": "job1", "summary": "A software update job failed"}
	closed := map[string]any{"rule": "update.failed", "subject": "job1", "summary": "A later attempt succeeded", "retired": true}
	if res := observeRule(t, eng, closed); res["state"] != StateOK || len(ch.sent) != 0 {
		t.Fatalf("nothing was open: %+v %v", res, ch.sent)
	}
	observeRule(t, eng, failed)
	observeRule(t, eng, closed)
	_, events := store.Events(EventFilter{Rule: "update.failed", Limit: 10})
	if len(store.ActiveAlerts()) != 0 || len(ch.sent) != 1 || len(events) != 2 || events[0].Transition != TransitionRecovered {
		t.Fatalf("mails %v, history %+v", ch.sent, events)
	}
	// The next failure is a new one.
	if res := observeRule(t, eng, failed); res["transition"] != TransitionFired {
		t.Fatalf("%+v", res)
	}
}

// The Alerts page saves every rule with its values, so a file from before
// the UDP delay existed holds a zero nobody chose.
func TestOldUDPDelayIsRaisedOnce(t *testing.T) {
	saved := func(version, delay int) int {
		cfg := ParseConfigMap(map[string]any{"config_version": float64(version), "rules": map[string]any{
			"udp.failover":     map[string]any{"enabled": true, "trigger_delay": float64(delay), "repeat_after": float64(86400)},
			"update.available": map[string]any{"enabled": true, "trigger_delay": float64(0)}}})
		if cfg.Rules["update.available"].TriggerDelay != 0 {
			t.Fatal("other rules keep their delay")
		}
		return cfg.Rules["udp.failover"].TriggerDelay
	}
	if got := saved(2, 0); got != 300 {
		t.Fatalf("old default: %d", got)
	}
	if got := saved(2, 60); got != 60 {
		t.Fatalf("a chosen delay: %d", got)
	}
	if got := saved(3, 0); got != 0 {
		t.Fatalf("a zero chosen since: %d", got)
	}
}
