package controld

import (
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestGlobalAllowlistUsesTheCurrentHostFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "whitelist.ip")
	if err := os.WriteFile(path, []byte("192.0.2.1/32\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	old, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	replacement := filepath.Join(dir, "replacement")
	if err := os.WriteFile(replacement, []byte("# host edit\n192.0.2.2/32\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, path); err != nil {
		t.Fatal(err)
	}
	d := &Daemon{Opts: Options{WhitelistGlobalPath: path}}
	result, err := d.globalAllowlist([]string{"toggle", "192.0.2.3/32"})
	if err != nil || !result.Added {
		t.Fatalf("add to replacement: %+v, %v", result, err)
	}
	result, err = d.globalAllowlist([]string{"read"})
	if err != nil || result.Text != "# host edit\n192.0.2.2/32\n192.0.2.3/32\n" {
		t.Fatalf("read replacement: %+v, %v", result, err)
	}
	result, err = d.globalAllowlist([]string{"remove-host", "192.0.2.3"})
	if err != nil || len(result.Removed) != 1 || result.Removed[0] != "192.0.2.3/32" {
		t.Fatalf("remove from replacement: %+v, %v", result, err)
	}
	current, err := os.ReadFile(path)
	if err != nil || string(current) != "# host edit\n192.0.2.2/32\n" {
		t.Fatalf("current file: %q, %v", current, err)
	}
	previous, err := io.ReadAll(old)
	if err != nil || string(previous) != "192.0.2.1/32\n" {
		t.Fatalf("old inode was changed: %q, %v", previous, err)
	}
}

func TestGlobalAllowlistRefusesSymlinkAndWideAddition(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "whitelist.ip")
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("192.0.2.1/32\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	d := &Daemon{Opts: Options{WhitelistGlobalPath: path}}
	if _, err := d.globalAllowlist([]string{"toggle", "192.0.2.3/32"}); err == nil {
		t.Fatal("edited through an allow-list symlink")
	}
	raw, err := os.ReadFile(target)
	if err != nil || string(raw) != "192.0.2.1/32\n" {
		t.Fatalf("symlink target: %q, %v", raw, err)
	}
	d.Opts.WhitelistGlobalPath = target
	result, err := d.globalAllowlist([]string{"toggle", "0.0.0.0/0"})
	if err != nil || result.Added {
		t.Fatalf("wide addition: %+v, %v", result, err)
	}
}
