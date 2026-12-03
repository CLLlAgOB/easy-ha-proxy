package app

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"easy-ha-proxy/panel/internal/security"
)

// memoFile writes text and dates the file at when.
func memoFile(t *testing.T, path, text string, when time.Time) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, when, when); err != nil {
		t.Fatal(err)
	}
}

func TestFileMemoReadsOnlyWhenTheFileChanges(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")
	old := time.Now().Add(-time.Hour).Truncate(time.Second)
	memoFile(t, path, "one", old)
	loads := 0
	var memo fileMemo[string]
	read := func() string {
		loads++
		raw, _ := os.ReadFile(path)
		return string(raw)
	}
	if got := memo.get(path, read); got != "one" || loads != 1 {
		t.Fatalf("first read: %q after %d loads", got, loads)
	}
	if got := memo.get(path, read); got != "one" || loads != 1 {
		t.Fatalf("an unchanged file must not be read again: %q after %d loads", got, loads)
	}

	memoFile(t, path, "two", old.Add(time.Minute))
	if got := memo.get(path, read); got != "two" || loads != 2 {
		t.Fatalf("a new modification time: %q after %d loads", got, loads)
	}

	memoFile(t, path, "three", old.Add(time.Minute))
	if got := memo.get(path, read); got != "three" || loads != 3 {
		t.Fatalf("a new size with the same time: %q after %d loads", got, loads)
	}

	// An atomic replace keeps size and time here, but it is another file.
	next := path + ".new"
	memoFile(t, next, "four!", old.Add(time.Minute))
	if err := os.Rename(next, path); err != nil {
		t.Fatal(err)
	}
	if got := memo.get(path, read); got != "four!" || loads != 4 {
		t.Fatalf("a replaced file: %q after %d loads", got, loads)
	}

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if got := memo.get(path, read); got != "" || loads != 5 {
		t.Fatalf("a removed file: %q after %d loads", got, loads)
	}
	if got := memo.get(path, read); got != "" || loads != 5 {
		t.Fatalf("a file that stays absent must not be read again: %q after %d loads", got, loads)
	}
	memoFile(t, path, "back", old)
	if got := memo.get(path, read); got != "back" || loads != 6 {
		t.Fatalf("a file that reappears: %q after %d loads", got, loads)
	}

	other := filepath.Join(filepath.Dir(path), "g")
	memoFile(t, other, "back", old)
	if got := memo.get(other, read); loads != 7 {
		t.Fatalf("another path must be read: %q after %d loads", got, loads)
	}
}

// A file written moments ago is read again on every call: a same-size
// rewrite in place can keep the coarse modification stamp.
func TestFileMemoDoesNotTrustAFreshFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")
	now := time.Now()
	memoFile(t, path, "one", now)
	loads := 0
	var memo fileMemo[string]
	read := func() string {
		loads++
		raw, _ := os.ReadFile(path)
		return string(raw)
	}
	memo.get(path, read)
	memoFile(t, path, "two", now)
	if got := memo.get(path, read); got != "two" || loads != 2 {
		t.Fatalf("a same-size rewrite with the same stamp: %q after %d loads", got, loads)
	}
}

// UIMode keeps answering from the files: a mode saved in the panel and a new
// panel_default_ui_mode both take effect on the next page.
func TestUIModeFollowsItsFilesThroughTheMemo(t *testing.T) {
	simpleFixture(t, "root_domain: example.test\n", "sites: []\n")
	old := time.Now().Add(-time.Hour)
	memoFile(t, testDeps.ConfigYAML, "root_domain: example.test\n", old)
	page := func(user string) string {
		return (&Ctx{App: &App{Deps: testDeps}, ID: &security.Identity{User: user, IsSuperadmin: true}}).UIMode()
	}
	if got := page("alice"); got != uiModeAdvanced {
		t.Fatalf("no default and no choice: %s", got)
	}
	memoFile(t, testDeps.ConfigYAML, "root_domain: example.test\npanel_default_ui_mode: simple\n", old.Add(time.Minute))
	if got := page("alice"); got != uiModeSimple {
		t.Fatalf("a new default must be seen: %s", got)
	}
	if err := testDeps.saveUserUIMode("alice", uiModeAdvanced); err != nil {
		t.Fatal(err)
	}
	if got := page("alice"); got != uiModeAdvanced {
		t.Fatalf("a saved choice must be seen: %s", got)
	}
	if got := page("bob"); got != uiModeSimple {
		t.Fatalf("another person keeps the default: %s", got)
	}
}
