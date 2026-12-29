package engine

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func openPending(t *testing.T, path string) *Pending {
	t.Helper()
	p, err := OpenPending(path)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// A step that changed a file and only notified the reload: when a later step
// stops the run, the next run still knows which handlers are owed.
func TestTheHandlersAStoppedRunOwesAreKept(t *testing.T) {
	f := newFake(t)
	path := f.Path("/var/lib/state/guard/pending.json")
	run := NewRun(Apply, f.System, nil)
	run.Pending = openPending(t, path)
	stop := errors.New("stop")
	steps := []Step{
		{Name: "config", Notify: []string{"validate", "apply"}, Resource: &Func{
			CheckFn: func(*System) (Change, error) { return Change{Needed: true}, nil },
			ApplyFn: func(*System) error {
				// Killed right after the change, the note must already be there.
				if got := openPending(t, path).Handlers(); !slices.Equal(got, []string{"validate", "apply"}) {
					t.Errorf("before the change: %v", got)
				}
				return nil
			}}},
		{Name: "later", Resource: &Func{CheckFn: func(*System) (Change, error) { return Change{}, stop }}},
	}
	if err := run.Do("stage", steps); !errors.Is(err, stop) {
		t.Fatalf("run: %v", err)
	}
	next := openPending(t, path)
	if got := next.Handlers(); !slices.Equal(got, []string{"validate", "apply"}) {
		t.Fatalf("the next run sees %v", got)
	}
	for path, want := range map[string]os.FileMode{path: 0o600, filepath.Dir(path): 0o700} {
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != want {
			t.Errorf("%s: %v %v", path, fi, err)
		}
	}
	run = NewRun(Apply, f.System, nil)
	run.Pending = next
	if err := run.HandlerDone("validate"); err != nil {
		t.Fatal(err)
	}
	if got := openPending(t, path).Handlers(); !slices.Equal(got, []string{"apply"}) {
		t.Fatalf("after one handler: %v", got)
	}
	if err := run.HandlerDone("apply"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("nothing is owed, the note stays: %v", err)
	}
}

func TestAPlanLeavesNoNote(t *testing.T) {
	f := newFake(t)
	path := f.Path("/var/lib/state/guard/pending.json")
	run := NewRun(Plan, f.System, nil)
	run.Pending = openPending(t, path)
	run.Notify("apply")
	if err := run.HandlerDone("apply"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(f.Path("/var")); !os.IsNotExist(err) {
		t.Fatalf("a plan wrote to the host: %v", err)
	}
}

// Without the note a stopped run would lose the reload, so nothing changes.
func TestAStepDoesNotRunWhenItsHandlersCannotBeKept(t *testing.T) {
	f := newFake(t)
	f.write(t, "/var/lib/state", "a file", 0o600)
	run := NewRun(Apply, f.System, nil)
	run.Pending = &Pending{path: f.Path("/var/lib/state/guard/pending.json")}
	applied := false
	err := run.Do("stage", []Step{{Name: "config", Notify: []string{"apply"}, Resource: &Func{
		CheckFn: func(*System) (Change, error) { return Change{Needed: true}, nil },
		ApplyFn: func(*System) error { applied = true; return nil }}}})
	if err == nil || applied {
		t.Fatalf("err %v, applied %v", err, applied)
	}
}

// A restore puts configuration files on the host before their packages; dpkg
// must not ask which one to keep.
func TestPackageInstallsKeepExistingConfigurationFiles(t *testing.T) {
	for name, resource := range map[string]Resource{
		"apt":      &AptInstall{Names: []string{"haproxy"}},
		"packages": &Packages{Names: []string{"haproxy"}},
	} {
		f := newFake(t)
		if err := resource.Apply(f.System, check(t, f.System, resource)); err != nil {
			t.Fatal(err)
		}
		calls := strings.Join(f.calls, "\n")
		for _, want := range []string{"-o Dpkg::Options::=--force-confdef", "-o Dpkg::Options::=--force-confold", " haproxy"} {
			if !strings.Contains(calls, want) {
				t.Errorf("%s: no %q in\n%s", name, want, calls)
			}
		}
	}
}

// A newer attempt that installed nothing must not erase what an earlier one
// vouched for and did install.
func TestEveryInterruptedConfigurationIsRemembered(t *testing.T) {
	path := newFake(t).Path("/var/lib/state/guard/pending.json")
	for _, sum := range []string{"first", "second", "first"} {
		if err := openPending(t, path).AddConfig(sum); err != nil {
			t.Fatal(err)
		}
	}
	p := openPending(t, path)
	if got := p.Configs(); !slices.Equal(got, []string{"first", "second"}) {
		t.Fatalf("remembered %v", got)
	}
	if err := p.Clear(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("cleared, the note stays: %v", err)
	}
}

// The state directory may live on another disk behind a link.
func TestTheNoteWorksBehindALinkedStateDirectory(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	disk := filepath.Join(root, "disk")
	if err := os.Mkdir(disk, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(disk, filepath.Join(root, "state")); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "state/guard/pending.json")
	if err := openPending(t, path).AddConfig("a"); err != nil {
		t.Fatal(err)
	}
	if got := openPending(t, path).Configs(); !slices.Equal(got, []string{"a"}) {
		t.Fatalf("configs %v", got)
	}
	// Below the state directory a link is still refused.
	if err := os.RemoveAll(filepath.Join(disk, "guard")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(root, filepath.Join(disk, "guard")); err != nil {
		t.Fatal(err)
	}
	if err := (&Pending{path: path}).AddConfig("b"); err == nil {
		t.Fatal("a linked note directory was written to")
	}
}
