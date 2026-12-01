package tools

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestVarsLockOwnerDecision(t *testing.T) {
	const regular, fifo = syscall.S_IFREG | 0o640, syscall.S_IFIFO | 0o640
	panel := syscall.Stat_t{Mode: syscall.S_IFDIR | 0o755, Uid: 999, Gid: 988, Nlink: 2}
	for _, tc := range []struct {
		name     string
		lock     syscall.Stat_t
		give, ok bool
	}{
		{"created by root", syscall.Stat_t{Mode: regular, Uid: 0, Gid: 988, Nlink: 1}, true, true},
		{"another group", syscall.Stat_t{Mode: regular, Uid: 999, Gid: 0, Nlink: 1}, true, true},
		{"already the panel's", syscall.Stat_t{Mode: regular, Uid: 999, Gid: 988, Nlink: 1}, false, true},
		{"a hard link to root's file", syscall.Stat_t{Mode: regular, Uid: 0, Gid: 0, Nlink: 2}, false, false},
		{"removed meanwhile", syscall.Stat_t{Mode: regular, Uid: 0, Gid: 0, Nlink: 0}, false, false},
		{"not a regular file", syscall.Stat_t{Mode: fifo, Uid: 999, Gid: 988, Nlink: 1}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			give, err := lockNeedsOwner(&tc.lock, &panel)
			if give != tc.give || (err == nil) != tc.ok {
				t.Fatalf("give = %v, err = %v; want %v, ok %v", give, err, tc.give, tc.ok)
			}
		})
	}
}

// varsLockFixture returns the panel's configuration directory and the
// arguments of a country change that stops right after it took the lock:
// vars.yml does not exist.
func varsLockFixture(t *testing.T) (string, *GeoIPArgs) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "config")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir, &GeoIPArgs{VarsFile: filepath.Join(dir, "vars.yml"),
		SelectionFile: filepath.Join(t.TempDir(), "selection.json"), Countries: []string{"DE"}}
}

func TestCountryChangeCreatesAndReusesTheVarsLock(t *testing.T) {
	dir, args := varsLockFixture(t)
	for range 2 {
		if err := args.configureSelection(); err == nil || !strings.Contains(err.Error(), "missing or empty") {
			t.Fatalf("expected to stop at the missing vars.yml, got %v", err)
		}
	}
	fi, err := os.Lstat(filepath.Join(dir, ".vars.yml.lock"))
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o600 != 0o600 {
		t.Fatalf("lock: %v, %v", fi, err)
	}
}

func TestCountryChangeRefusesASymlinkedVarsLock(t *testing.T) {
	dir, args := varsLockFixture(t)
	target := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, ".vars.yml.lock")); err != nil {
		t.Fatal(err)
	}
	if err := args.configureSelection(); err == nil || !strings.Contains(err.Error(), "cannot safely open") {
		t.Fatalf("a symlinked lock was used: %v", err)
	}
}

// The agent runs as root on a gateway; only there can a file change owner.
func TestCountryChangeGivesTheVarsLockToThePanel(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("changing a file's owner needs root")
	}
	const uid, gid = 12345, 12346
	owner := func(path string) (int, int) {
		t.Helper()
		var st syscall.Stat_t
		if err := syscall.Lstat(path, &st); err != nil {
			t.Fatal(err)
		}
		return int(st.Uid), int(st.Gid)
	}
	for _, name := range []string{"missing", "left to root by an earlier version", "hard link to root's file"} {
		t.Run(name, func(t *testing.T) {
			dir, args := varsLockFixture(t)
			if err := os.Chown(dir, uid, gid); err != nil {
				t.Fatal(err)
			}
			lock := filepath.Join(dir, ".vars.yml.lock")
			victim := filepath.Join(filepath.Dir(dir), "victim")
			switch name {
			case "left to root by an earlier version":
				if err := os.WriteFile(lock, nil, 0o640); err != nil {
					t.Fatal(err)
				}
			case "hard link to root's file":
				if err := os.WriteFile(victim, []byte("secret\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Link(victim, lock); err != nil {
					t.Fatal(err)
				}
			}
			err := args.configureSelection()
			if name == "hard link to root's file" {
				if err == nil || !strings.Contains(err.Error(), "cannot safely open") {
					t.Fatalf("a hard-linked lock was used: %v", err)
				}
				if u, g := owner(victim); u != 0 || g != 0 {
					t.Fatalf("root's file now belongs to %d:%d", u, g)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "missing or empty") {
				t.Fatalf("expected to stop at the missing vars.yml, got %v", err)
			}
			if u, g := owner(lock); u != uid || g != gid {
				t.Fatalf("the lock belongs to %d:%d, want the directory's owner %d:%d", u, g, uid, gid)
			}
		})
	}
}
