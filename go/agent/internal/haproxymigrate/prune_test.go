package haproxymigrate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestPruneKeepsWhatARollbackCanStillUse(t *testing.T) {
	saveMigGlobals(t)
	requireRootOwner = false
	now := time.Now()
	nowFunc = func() time.Time { return now }
	root := t.TempDir()
	paths := DefaultPaths()
	paths.Root = root
	host := &fakeHost{pkgsFn: func() (map[string]string, error) {
		return map[string]string{"haproxy-awslc": "3.4.5", "libssl-awslc": "1.60"}, nil
	}}
	e := NewEngine(&paths, host)
	id := func(c string) string { return strings.Repeat(c, 32) }
	add := func(c, phase, from, to string, ageDays float64) {
		t.Helper()
		writeTransaction(t, root, id(c), phase, from, to, float64(now.Unix())-ageDays*86400)
	}
	add("0", "committed", "3.4.0", "3.4.1", 90)
	add("e", "committed", "3.4.3", "3.4.5", 80) // an older way to the installed version
	add("9", "committed", "3.4.4", "3.4.5", 70) // the latest that can still go back
	add("d", "committed", "3.4.5", "3.4.5", 65) // a reinstall
	add("1", "committed", "3.4.5", "3.4.5", 60) // a later one: the installed version's archive
	add("2", "rollback_failed", "3.4.1", "3.4.2", 50)
	add("3", "rolled_back", "3.4.2", "3.4.3", 40)
	add("4", "prepared", "3.4.2", "3.4.3", 30)
	add("5", "committed", "3.4.3", "3.4.4", 20) // the latest committed
	add("6", "aborted", "3.4.4", "3.4.6", 10)
	add("7", "prepared", "3.4.4", "3.4.6", 0.5) // may still be applied, and the latest settled
	add("8", "aborted", "3.4.4", "3.4.6", 5)
	// A removal cut short, and things that are not transactions.
	for _, dir := range []string{removingPrefix + id("a"), id("b"), "notes"} {
		if err := os.Mkdir(filepath.Join(root, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "last-update.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "notes"), filepath.Join(root, id("c"))); err != nil {
		t.Fatal(err)
	}

	removed, err := e.prune()
	if err != nil || removed != 6 {
		t.Fatalf("removed %d, %v", removed, err)
	}
	var left []string
	entries, _ := os.ReadDir(root)
	for _, entry := range entries {
		left = append(left, entry.Name())
	}
	want := []string{id("1"), id("2"), id("5"), id("7"), id("8"), id("9"), id("b"), id("c"), "last-update.json", "notes"}
	slices.Sort(want)
	if !slices.Equal(left, want) {
		t.Fatalf("left %v\nwant %v", left, want)
	}
	if removed, err := e.prune(); err != nil || removed != 0 {
		t.Fatalf("second run removed %d, %v", removed, err)
	}
}

// writeTransaction makes a haproxy-awslc patch transaction with its archives.
func writeTransaction(t *testing.T, root, id, phase, from, to string, updated float64) {
	t.Helper()
	dir := filepath.Join(root, id)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"id": id, "phase": phase, "updated_at": updated,
		"old_package": "haproxy-awslc", "old_version": from, "old_digest": bytesDigest([]byte("deb " + from)),
		"old_tls":         map[string]any{"Package": "libssl-awslc", "Version": "1.60", "SHA256": bytesDigest([]byte("tls"))},
		"target_packages": []map[string]any{{"Package": "haproxy-awslc", "Version": to, "SHA256": bytesDigest([]byte("deb " + to))}}})
	for name, data := range map[string]string{"transaction.json": string(raw), "haproxy-awslc.deb": "deb " + to,
		"haproxy-old.deb": "deb " + from, "tls-old.deb": "tls"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// After a rollback the installed version's archive is the replaced side of the
// transaction: it stays, and the next patch can take it.
func TestPruneKeepsTheArchiveARollbackInstalled(t *testing.T) {
	saveMigGlobals(t)
	requireRootOwner = false
	root := t.TempDir()
	paths := DefaultPaths()
	paths.Root = root
	installed := map[string]string{"haproxy-awslc": "3.4.4", "libssl-awslc": "1.61"}
	e := NewEngine(&paths, &fakeHost{pkgsFn: func() (map[string]string, error) { return installed, nil }})
	held, latest := strings.Repeat("a", 32), strings.Repeat("b", 32)
	now := unixNowFloat()
	writeTransaction(t, root, held, "rolled_back", "3.4.4", "3.4.5", now-20)
	writeTransaction(t, root, latest, "aborted", "3.4.7", "3.4.8", now-10)
	if removed, err := e.prune(); err != nil || removed != 0 {
		t.Fatalf("removed %d, %v", removed, err)
	}
	folder := filepath.Join(root, held)
	state := e.settledJournal(folder, held)
	if got := savedArchive(folder, state, "haproxy-awslc", "3.4.4"); got != filepath.Join(folder, "haproxy-old.deb") {
		t.Fatalf("archive %q", got)
	}
	if got := savedArchive(folder, state, "libssl-awslc", "1.60"); got != filepath.Join(folder, "tls-old.deb") {
		t.Fatalf("library archive %q", got)
	}
	if err := os.WriteFile(filepath.Join(folder, "haproxy-old.deb"), []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := savedArchive(folder, state, "haproxy-awslc", "3.4.4"); got != "" {
		t.Fatalf("a damaged archive was offered: %s", got)
	}
}

func TestPruneWaitsForAnotherOperation(t *testing.T) {
	saveMigGlobals(t)
	requireRootOwner = false
	t.Setenv("EASY_HA_PROXY_MAINTENANCE_LOCK_HELD", "")
	root := t.TempDir()
	paths := DefaultPaths()
	paths.Root, paths.Lock = filepath.Join(root, "transactions"), filepath.Join(root, "lock")
	if err := os.Mkdir(paths.Root, 0o700); err != nil {
		t.Fatal(err)
	}
	host := &fakeHost{pkgsFn: func() (map[string]string, error) { return map[string]string{}, nil }}
	now := unixNowFloat()
	writeTransaction(t, paths.Root, strings.Repeat("a", 32), "aborted", "3.4.4", "3.4.5", now-20)
	writeTransaction(t, paths.Root, strings.Repeat("b", 32), "aborted", "3.4.4", "3.4.5", now-10)
	err := NewEngine(&paths, host).withLock(func() error {
		if removed, err := NewEngine(&paths, host).pruneLocked(); removed != 0 || err != nil {
			t.Errorf("next to another operation: removed %d, %v", removed, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if removed, err := NewEngine(&paths, host).pruneLocked(); removed != 1 || err != nil {
		t.Fatalf("removed %d, %v", removed, err)
	}
}

func TestReturnsElsewhere(t *testing.T) {
	installed := map[string]string{"haproxy-awslc": "3.4.5", "libssl-awslc": "1.61"}
	state := func(oldPackage, oldVersion, oldTLS, haproxy string) map[string]any {
		s := map[string]any{"old_version": oldVersion, "target_packages": []any{
			map[string]any{"Package": "haproxy-awslc", "Version": haproxy}, map[string]any{"Package": "libssl-awslc", "Version": "1.61"}}}
		if oldPackage != "" {
			s["old_package"] = oldPackage
			s["old_tls"] = map[string]any{"Package": "libssl-awslc", "Version": oldTLS}
		}
		return s
	}
	for _, test := range []struct {
		name  string
		state map[string]any
		want  bool
	}{
		{"migration", state("", "2.8.9", "", "3.4.5"), true},
		{"patch", state("haproxy-awslc", "3.4.4", "1.61", "3.4.5"), true},
		{"reinstall", state("haproxy-awslc", "3.4.5", "1.61", "3.4.5"), false},
		{"library update", state("haproxy-awslc", "3.4.5", "1.60", "3.4.5"), true},
		{"not installed any more", state("haproxy-awslc", "3.4.3", "1.61", "3.4.4"), false},
		{"no packages", map[string]any{"old_version": "1"}, false},
	} {
		if got := returnsElsewhere(test.state, installed); got != test.want {
			t.Errorf("%s: %t", test.name, got)
		}
	}
}

func TestPruneWithoutTransactions(t *testing.T) {
	paths := DefaultPaths()
	paths.Root = filepath.Join(t.TempDir(), "missing")
	if removed, err := NewEngine(&paths, &fakeHost{}).prune(); err != nil || removed != 0 {
		t.Fatalf("%d, %v", removed, err)
	}
}
