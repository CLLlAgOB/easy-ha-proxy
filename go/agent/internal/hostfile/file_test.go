package hostfile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadRegularRefusesOversizeAndSymlinks(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "settings.yml")
	if err := os.WriteFile(path, []byte("settings"), 0o600); err != nil {
		t.Fatal(err)
	}
	if data, err := ReadRegular(path, 8); err != nil || string(data) != "settings" {
		t.Fatalf("read = %q, %v", data, err)
	}
	if _, err := ReadRegular(path, 7); err == nil {
		t.Fatal("accepted an oversized file")
	}
	link := filepath.Join(dir, "link.yml")
	alias := filepath.Join(dir, "alias")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir, alias); err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []string{link, filepath.Join(alias, "settings.yml")} {
		if _, err := ReadRegular(candidate, 8); err == nil {
			t.Errorf("followed %s", candidate)
		}
	}
}

func TestWriteAtomicPublishesAndReplaces(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "state.json")

	if err := WriteAtomic(target, []byte("first"), 0o640); err != nil {
		t.Fatalf("first WriteAtomic: %v", err)
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("mode = %o, want 0640", info.Mode().Perm())
	}
	if got, err := ReadRegular(target, 64); err != nil || string(got) != "first" {
		t.Fatalf("got %q, %v", got, err)
	}

	if err := WriteAtomic(target, []byte("second"), 0o600); err != nil {
		t.Fatalf("replace WriteAtomic: %v", err)
	}
	if got, err := ReadRegular(target, 64); err != nil || string(got) != "second" {
		t.Fatalf("after replace got %q, %v", got, err)
	}

	// Must refuse writing through a symlinked parent directory.
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(dir, alias); err != nil {
		t.Fatal(err)
	}
	if err := WriteAtomic(filepath.Join(alias, "escape.txt"), []byte("x"), 0o600); err == nil {
		t.Fatal("WriteAtomic followed symlinked parent directory")
	}
}
