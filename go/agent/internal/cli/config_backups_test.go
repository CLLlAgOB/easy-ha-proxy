package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPruneConfigurationBackups(t *testing.T) {
	root := t.TempDir()
	now := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	name := func(days int) string { return now.AddDate(0, 0, -days).Format("20060102T150405") + "000000Z" }
	mkdir := func(n string) {
		t.Helper()
		if err := os.Mkdir(filepath.Join(root, n), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	exists := func(n string) bool { _, err := os.Stat(filepath.Join(root, n)); return err == nil }
	// Twenty copies, all old: the latest twenty stay whatever their age.
	for i := range configurationBackupsKept {
		mkdir(name(200 + i))
	}
	mkdir("before-migration")
	pruneConfigurationBackups(io.Discard, root, now)
	if !exists(name(219)) {
		t.Fatal("removed one of the latest copies")
	}
	mkdir(name(1))
	mkdir(name(2))
	pruneConfigurationBackups(io.Discard, root, now)
	for n, want := range map[string]bool{name(219): false, name(218): false, name(217): true, name(1): true, "before-migration": true} {
		if exists(n) != want {
			t.Errorf("%s: exists=%v", n, !want)
		}
	}
	// More recent ones than the count: kept by age.
	for i := 3; i < 40; i++ {
		mkdir(name(i))
	}
	pruneConfigurationBackups(io.Discard, root, now)
	entries, _ := os.ReadDir(root)
	if got := fmt.Sprint(len(entries)); got != "40" { // 39 recent and before-migration
		t.Fatalf("%s entries left", got)
	}
}
