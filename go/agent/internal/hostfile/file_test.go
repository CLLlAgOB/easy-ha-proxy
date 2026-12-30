package hostfile

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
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

func TestWriteAtomicAtTrustsTheOpenedDirectoryOnly(t *testing.T) {
	root := t.TempDir()
	volume := filepath.Join(root, "volume")
	if err := os.MkdirAll(filepath.Join(volume, "jobs"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(volume, filepath.Join(root, "linked")); err != nil {
		t.Fatal(err)
	}
	dirPath := filepath.Join(root, "linked", "jobs")
	if err := WriteAtomic(filepath.Join(dirPath, "a"), []byte("x"), 0o600); err == nil {
		t.Fatal("WriteAtomic followed a linked ancestor")
	}
	dir, err := os.Open(dirPath)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	if err := WriteAtomicAt(dir, "a.sha256", []byte("sum"), 0o600); err != nil {
		t.Fatalf("WriteAtomicAt: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(volume, "jobs", "a.sha256")); err != nil || string(got) != "sum" {
		t.Fatalf("got %q, %v", got, err)
	}
	for _, bad := range []string{"", ".", "..", "../escape", "sub/file"} {
		if err := WriteAtomicAt(dir, bad, []byte("x"), 0o600); err == nil {
			t.Errorf("accepted name %q", bad)
		}
	}
	// A link planted at the name is replaced, never written through.
	outside := filepath.Join(root, "outside")
	if err := os.WriteFile(outside, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(volume, "jobs", "planted")); err != nil {
		t.Fatal(err)
	}
	if err := WriteAtomicAt(dir, "planted", []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(outside); string(got) != "keep" {
		t.Fatalf("wrote through the planted link: %q", got)
	}
	if info, err := os.Lstat(filepath.Join(volume, "jobs", "planted")); err != nil || !info.Mode().IsRegular() {
		t.Fatalf("planted name is not a regular file now: %v %v", info, err)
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

func TestALinkedDirectoryIsNamed(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "disk/config"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "opt")
	if err := os.Symlink(filepath.Join(root, "disk"), link); err != nil {
		t.Fatal(err)
	}
	_, err := ReadRegular(filepath.Join(link, "config/vars.yml"), 100)
	if err == nil || !strings.Contains(err.Error(), link+" is a symbolic link") || !errors.Is(err, unix.ENOTDIR) {
		t.Fatalf("err %v", err)
	}
	file := filepath.Join(root, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRegular(filepath.Join(file, "vars.yml"), 100); err == nil || strings.Contains(err.Error(), "symbolic") {
		t.Fatalf("a plain file: %v", err)
	}
}
