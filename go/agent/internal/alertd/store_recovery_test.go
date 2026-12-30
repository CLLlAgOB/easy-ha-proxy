package alertd

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fileEngine(t *testing.T, path string) (*Engine, *Store, *fakeChannel, *int64) {
	t.Helper()
	store, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	now := int64(1700000000)
	ch := &fakeChannel{name: "email", avail: true}
	eng := NewEngine(DaemonOptions{GatewayName: "gw"}, DefaultConfig(), store, []Channel{ch})
	eng.nowFn = func() int64 { return now }
	return eng, store, ch, &now
}

func check(t *testing.T, eng *Engine, now *int64) {
	t.Helper()
	*now += EvaluateIntervalSec
	_, _ = eng.Sweep()
	eng.reportDatabase(context.Background())
}

func TestADamagedAlertDatabaseIsReplaced(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alerts.db")
	garbage := strings.Repeat("garbage ", 2000)
	for name, text := range map[string]string{path: garbage, path + "-wal": "old", path + ".damaged-1": "x", path + ".damaged-1-wal": "x"} {
		if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	eng, store, ch, now := fileEngine(t, path)
	copies, _ := filepath.Glob(path + ".damaged-*")
	if len(copies) != 1 {
		t.Fatalf("copies: %v", copies)
	}
	if kept, _ := os.ReadFile(copies[0]); string(kept) != garbage {
		t.Fatal("the damaged file was not kept")
	}
	check(t, eng, now)
	check(t, eng, now)
	if len(ch.sent) != 1 || !strings.Contains(ch.sent[0], "(reset)") {
		t.Fatalf("mails: %q", ch.sent)
	}
	if row, ok := store.GetState(databaseRule, "reset"); !ok || !strings.Contains(row.Detail, copies[0]) {
		t.Fatalf("the alert: %+v", row)
	}
}

// Damage found while alertd runs: the open alerts move to the new file with
// their acknowledgements, and nobody is told of them again.
func TestDamageWhileRunningKeepsOpenAlerts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alerts.db")
	eng, first, ch, _ := fileEngine(t, path)
	report := map[string]any{"rule": "site.down", "subject": "app", "active": true, "trigger_delay": 0}
	observeRule(t, eng, report)
	if _, err := eng.Quieten(map[string]any{"rule": "site.down", "subject": "app", "mode": "acknowledge", "by": "ops"}); err != nil {
		t.Fatal(err)
	}
	for i := range 300 {
		first.AddEvent(AlertEvent{TS: int64(i), Rule: "x", Detail: strings.Repeat("d", 2000)})
	}
	_ = first.Close()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 20 * 4096; i < len(raw); i++ { // pages of the history
		raw[i] = 0xff
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	eng, _, _, now := fileEngine(t, path)
	eng.channels = []Channel{ch}
	check(t, eng, now) // finds the damage when it prunes
	check(t, eng, now)
	if copies, _ := filepath.Glob(path + ".damaged-*"); len(copies) == 0 {
		t.Fatal("the damaged file was not moved aside")
	}
	observeRule(t, eng, report)
	if len(ch.sent) != 2 || !strings.Contains(ch.sent[1], "(reset)") {
		t.Fatalf("mails: %q", ch.sent)
	}
	again, err := NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if row, ok := again.GetState("site.down", "app"); !ok || row.State != StateFiring || row.AcknowledgedBy != "ops" || row.NotifyCount != 1 {
		t.Fatalf("in the new file: %+v %v", row, ok)
	}
}

// A disk that takes no writes: each alert goes out once, with its end, and
// what happened is on the disk once that works again.
func TestAnUnwritableDatabaseStillAlertsOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alerts.db")
	eng, store, ch, now := fileEngine(t, path)
	observeRule(t, eng, map[string]any{"rule": "site.down", "subject": "before", "active": true, "trigger_delay": 0})
	pragma := func(v string) {
		if _, err := store.db.Exec("PRAGMA query_only=" + v); err != nil {
			t.Fatal(err)
		}
	}
	pragma("1")
	report := func(rule, subject string, active bool) {
		*now += 60
		if _, err := eng.Observe(context.Background(), map[string]any{"rule": rule, "subject": subject, "active": active, "trigger_delay": 0}); err == nil {
			t.Fatal("the producer was told that the report was saved")
		}
	}
	for range 30 {
		report("site.down", "before", true)
		report("site.down", "app", true)
		report("backup.failed", "nightly", true)
	}
	if len(ch.sent) != 3 {
		t.Fatalf("mails: %q", ch.sent)
	}
	if open := store.ActiveAlerts(); len(open) != 3 {
		t.Fatalf("open alerts: %+v", open)
	}
	report("site.down", "app", false)
	if len(ch.sent) != 4 || !strings.Contains(ch.sent[3], "RESOLVED") {
		t.Fatalf("mails: %q", ch.sent)
	}
	check(t, eng, now)
	check(t, eng, now)
	if len(ch.sent) != 5 || !strings.Contains(ch.sent[4], "(disk)") {
		t.Fatalf("nobody was told that alerts cannot be saved: %q", ch.sent)
	}

	pragma("0")
	check(t, eng, now)
	if len(store.unsaved) != 0 {
		t.Fatalf("still only in memory: %+v", store.unsaved)
	}
	again, err := NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	open := again.ActiveAlerts()
	if len(open) != 2 || len(ch.sent) != 5 {
		t.Fatalf("on the disk: %+v, mails %q", open, ch.sent)
	}
	for _, row := range open {
		if row.NotifyCount != 1 || row.LastNotifiedTS == 0 {
			t.Fatalf("the message is not on record: %+v", row)
		}
	}
}

// The file cannot even be opened: alerts work from memory and move to the
// file once it can.
func TestAlertsWithoutAFile(t *testing.T) {
	blocked := filepath.Join(t.TempDir(), "alerts")
	if err := os.WriteFile(blocked, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(blocked, "alerts.db")
	eng, store, ch, now := fileEngine(t, path)
	observeRule(t, eng, map[string]any{"rule": "backup.failed", "subject": "nightly"})
	check(t, eng, now)
	if len(ch.sent) != 2 || !strings.Contains(ch.sent[1], "(disk)") {
		t.Fatalf("mails: %q", ch.sent)
	}
	if err := os.Remove(blocked); err != nil {
		t.Fatal(err)
	}
	*now += reopenSeconds
	check(t, eng, now)
	if store.memory || len(store.unsaved) != 0 {
		t.Fatalf("still in memory: %v %+v", store.memory, store.unsaved)
	}
	again, err := NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if row, ok := again.GetState("backup.failed", "nightly"); !ok || row.NotifyCount != 1 {
		t.Fatalf("in the file: %+v %v", row, ok)
	}
	if n, _ := again.Events(EventFilter{Rule: "backup.failed"}); n != 1 {
		t.Fatalf("%d history rows", n)
	}
	if len(ch.sent) != 2 {
		t.Fatalf("mails: %q", ch.sent)
	}
}

func TestPruneGivesTheSpaceBack(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "alerts.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for i := range 300 {
		store.AddEvent(AlertEvent{TS: int64(i), Rule: "x", Detail: strings.Repeat("d", 2000)})
	}
	store.Prune(1700000000)
	var free int
	if err := store.db.QueryRow("PRAGMA freelist_count").Scan(&free); err != nil || free != 0 {
		t.Fatalf("%d free pages left in the file (%v)", free, err)
	}
}

// What ends while alertd works from memory is over in the file as well: it is
// not open there again, and nobody is told of its end twice.
func TestAlertsThatEndWithoutAFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "alerts")
	path := filepath.Join(dir, "alerts.db")
	eng, store, ch, _ := fileEngine(t, path)
	site := func(eng *Engine, subject string, active bool) {
		observeRule(t, eng, map[string]any{"rule": "site.down", "subject": subject, "active": active, "trigger_delay": 0})
	}
	site(eng, "app", true)
	site(eng, "quiet", true)
	site(eng, "again", true)
	observeRule(t, eng, map[string]any{"rule": "backup.failed", "subject": "nightly"})
	if _, err := eng.Quieten(map[string]any{"rule": "site.down", "subject": "again", "mode": "acknowledge", "by": "ops"}); err != nil {
		t.Fatal(err)
	}
	_ = store.Close()

	if err := os.Rename(dir, dir+".gone"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	eng, store, _, now := fileEngine(t, path)
	eng.channels = []Channel{ch}
	site(eng, "app", true)
	site(eng, "app", false)
	site(eng, "quiet", false) // nobody is told of its end from memory
	site(eng, "again", true)
	site(eng, "again", false)
	site(eng, "again", true)
	observeRule(t, eng, map[string]any{"rule": "backup.failed", "subject": "nightly", "retired": true})
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(dir+".gone", dir); err != nil {
		t.Fatal(err)
	}
	*now += reopenSeconds
	check(t, eng, now)
	if store.memory || len(store.unsaved) != 0 {
		t.Fatalf("still in memory: %v %+v", store.memory, store.unsaved)
	}
	for subject, want := range map[string]bool{"app": false, "quiet": true, "again": true} {
		if row, _ := store.GetState("site.down", subject); (row.State == StateFiring) != want || row.AcknowledgedTS != 0 {
			t.Errorf("%s in the file: %+v", subject, row)
		}
	}
	if row, ok := store.GetState("backup.failed", "nightly"); ok {
		t.Errorf("the backup that worked since: %+v", row)
	}
	site(eng, "app", false)
	site(eng, "quiet", false)
	site(eng, "quiet", false)
	for _, subject := range []string{"app", "quiet"} {
		ends := 0
		for _, mail := range ch.sent {
			if strings.Contains(mail, "RESOLVED") && strings.Contains(mail, "("+subject+")") {
				ends++
			}
		}
		if ends != 1 {
			t.Errorf("%d messages about the end of %s: %q", ends, subject, ch.sent)
		}
	}
}
