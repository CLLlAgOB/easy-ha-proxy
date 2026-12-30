package fullbackup

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// stopChild is one backup or restore against stand-ins for systemctl, docker
// and tar. The parent test sends it a signal in the middle.
func TestStopChild(t *testing.T) {
	mode, root := os.Getenv("STOP_TEST_MODE"), os.Getenv("STOP_TEST_ROOT")
	if mode == "" {
		t.Skip("the child of TestAStopPutsEverythingBack")
	}
	note := func(line string) {
		f, err := os.OpenFile(filepath.Join(root, "log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintln(f, line)
		f.Close()
	}
	installedHost(t, root)
	withStdin(t, passphrase+"\n")
	stack := filepath.Join(root, "authelia")
	writeText(t, filepath.Join(stack, "configuration.yml"), "x")
	corePaths, coreGlobs, authStackPath = []string{stack}, nil, stack
	configTransaction = filepath.Join(root, "transaction.json")
	writeText(t, configTransaction, `{"state":"pending_confirmation"}`)
	if mode == "backup" {
		_, err := createBackup(backupOptions{quiesce: true, passphraseStdin: true})
		note(fmt.Sprint("RETURNED ", err))
		return
	}
	fakeArchive(t, root)
	managedStatePaths = func(bool) []string { return []string{stack} }
	configScopePaths = []string{stack}
	configScopeMembers = func(string) ([]string, []string, error) { return []string{"x"}, nil, nil }
	preflightRestoreSpace = func(map[string]any, []string, bool, bool) error { return nil }
	normalizeRestoredConfigPermissions = func() error { return nil }
	validateRollbackPayload = func(string, bool) error { return nil }
	if mode != "snapshot" {
		createPreRestoreBackup = func([]string) (string, error) { return filepath.Join(root, "previous"), nil }
		extractPayload = func(_ string, members []string) error {
			if members == nil { // the rollback, with the next request to stop
				if _, err := run([]string{"sh", "-c", "kill -TERM $PPID; sleep 1"}, runOptions{check: true}); err != nil {
					return err
				}
				note("ROLLED BACK")
				return nil
			}
			note("EXTRACTING")
			_, err := run([]string{"sleep", "60"}, runOptions{check: true})
			return err
		}
	}
	o := restoreArgs(filepath.Join(root, "backup.enc"))
	if mode == "config" {
		o.scope = "config"
	}
	note(fmt.Sprint("RETURNED ", restoreBackup(o)))
}

func TestAStopPutsEverythingBack(t *testing.T) {
	for _, c := range []struct {
		mode   string
		signal syscall.Signal
		moment string // the line after which the signal comes
	}{
		{"backup", syscall.SIGINT, "tar "},
		{"backup", syscall.SIGTERM, "tar "},
		{"backup", syscall.SIGTERM, "docker pause haproxy-admin"},
		{"snapshot", syscall.SIGINT, "tar "},
		{"full", syscall.SIGTERM, "EXTRACTING"},
		{"config", syscall.SIGTERM, "EXTRACTING"},
		{"full", syscall.SIGTERM, "systemctl stop haproxy-controld.service"},
	} {
		t.Run(c.mode+" "+c.signal.String()+" "+c.moment, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			log := filepath.Join(root, "log")
			script := func(name, body string) {
				p := filepath.Join(root, "bin", name)
				writeText(t, p, "#!/bin/sh\necho \""+name+" $*\" >> "+log+"\n"+body)
				if err := os.Chmod(p, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			script("systemctl", "[ \"$1\" != stop ] || sleep 0.05\n")
			script("docker", "case $1 in inspect) echo true false false;; pause) sleep 0.2;; esac\n")
			script("tar", "sleep 60\n")
			temp := filepath.Join(root, "tmp")
			if err := os.Mkdir(temp, 0o700); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestStopChild$")
			cmd.Env = append(os.Environ(), "STOP_TEST_MODE="+c.mode, "STOP_TEST_ROOT="+root, "TMPDIR="+temp,
				"PATH="+filepath.Join(root, "bin")+":"+os.Getenv("PATH"))
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			read := func() string { raw, _ := os.ReadFile(log); return string(raw) }
			for began := time.Now(); !strings.Contains(read(), c.moment); time.Sleep(5 * time.Millisecond) {
				if time.Since(began) > 20*time.Second {
					_ = cmd.Process.Kill()
					t.Fatalf("%q never came:\n%s", c.moment, read())
				}
			}
			_ = cmd.Process.Signal(c.signal)
			hung := time.AfterFunc(40*time.Second, func() { _ = cmd.Process.Kill() })
			err := cmd.Wait()
			hung.Stop()
			text := read()
			if err != nil || !strings.Contains(text, "RETURNED ") || !strings.Contains(text, "Cancelled.") {
				t.Fatalf("the run was cut off (%v):\n%s", err, text)
			}
			for _, pair := range [][2]string{{"systemctl stop ", "systemctl start "}, {"docker pause ", "docker unpause "}, {"docker stop ", "docker start "}} {
				for _, line := range strings.Split(text, "\n") {
					if name, ok := strings.CutPrefix(line, pair[0]); ok && !strings.Contains(text, pair[1]+name+"\n") {
						t.Errorf("%q was never undone", line)
					}
				}
			}
			if strings.Contains(text, "EXTRACTING") != strings.Contains(text, "ROLLED BACK") {
				t.Errorf("no rollback:\n%s", text)
			}
			if _, err := os.Stat(filepath.Join(root, "transaction.json")); err != nil {
				t.Errorf("the unfinished change was not put back: %v", err)
			}
			for _, dir := range []string{temp, filepath.Join(root, "backups")} {
				if left, _ := os.ReadDir(dir); len(left) != 0 {
					t.Errorf("left in %s: %v", dir, left)
				}
			}
		})
	}
}

func TestCtrlCEndsAPrompt(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	swap(t, &term.stdin, bufio.NewReader(reader))
	defer catchStops()()
	time.AfterFunc(100*time.Millisecond, func() { _ = syscall.Kill(os.Getpid(), syscall.SIGINT) })
	done := make(chan string, 1)
	go func() { done <- input("Type RESTORE to continue: ") }()
	select {
	case got := <-done:
		if got != "" || checkInterrupt() != errCancelled {
			t.Fatalf("answer %q, %v", got, checkInterrupt())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the prompt did not end")
	}
}

// stopped runs fn with a stop already asked for.
func stopped(t *testing.T, fn func()) {
	t.Helper()
	defer catchStops()()
	_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
	for began := time.Now(); checkInterrupt() == nil; time.Sleep(time.Millisecond) {
		if time.Since(began) > 5*time.Second {
			t.Fatal("the signal was lost")
		}
	}
	fn()
}

func TestAStopIsNotAWrongPassphrase(t *testing.T) {
	root := t.TempDir()
	encrypted, _ := createTestArchive(t, root, archiveSpec{})
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	swap(t, &term.stdin, bufio.NewReader(reader))
	stopped(t, func() {
		if err := decryptBackup(encrypted, filepath.Join(root, "out"), passphrase, false); err != errCancelled {
			t.Errorf("decrypt: %v", err)
		}
		if err := encryptBackup(filepath.Join(root, "bundle.tar.gz"), filepath.Join(root, "enc"), passphrase); err != errCancelled {
			t.Errorf("encrypt: %v", err)
		}
		if _, err := readPassphrase(false, true); err != errCancelled {
			t.Errorf("passphrase on standard input: %v", err)
		}
	})
}

func TestAStoppedSourceCopyCanBeRepeated(t *testing.T) {
	root := t.TempDir()
	recovery := filepath.Join(root, "recovery")
	for _, rel := range []string{"install-local.sh", "installer/easy-ha-proxy", "installer/agent-fetch.sh", "ansible/easy-ha-proxy.yml"} {
		writeText(t, filepath.Join(recovery, rel), "x")
	}
	swap(t, &managedSource, filepath.Join(root, "managed", "source"))
	t.Setenv("EASY_HA_PROXY_SOURCE_DIR", recovery)
	calls := 0
	record(t, func([]string) (runResult, error) {
		if calls++; calls == 1 {
			return runResult{}, errCancelled
		}
		return runResult{}, nil
	})
	captureStdout(t, func() {
		if _, err := activateRecoverySource(); err != errCancelled {
			t.Errorf("the stop: %v", err)
		}
		if _, err := activateRecoverySource(); err != nil {
			t.Errorf("the rollback: %v", err)
		}
	})
}

func TestAnUnfinishedChangeIsSetAside(t *testing.T) {
	path := filepath.Join(t.TempDir(), "transaction.json")
	swap(t, &configTransaction, path)
	for state, aside := range map[string]bool{"": false, "confirmed": false, "rolled_back": false, "prepared": true,
		"pending_confirmation": true, "rolling_back": true, "rollback_failed": true} {
		_ = os.Remove(path)
		if state != "" {
			writeText(t, path, `{"state":"`+state+`"}`)
		}
		var back func() error
		var err error
		captureStdout(t, func() { back, err = setAsideTransaction() })
		if err != nil {
			t.Fatal(err)
		}
		if state != "" && lexists(path) == aside {
			t.Errorf("%s: aside %v", state, !aside)
		}
		if err := back(); err != nil {
			t.Fatal(err)
		}
		if state != "" && !strings.Contains(readText(t, path), state) {
			t.Errorf("%s was not put back", state)
		}
	}
}

func TestARestoreSetsAnUnfinishedChangeAside(t *testing.T) {
	root := t.TempDir()
	c := newConfigRestore(t)
	writeText(t, filepath.Join(c.existing, "haproxy.cfg"), "original\n")
	path := filepath.Join(root, "transaction.json")
	writeText(t, path, `{"state":"rollback_failed"}`)
	swap(t, &configTransaction, path)
	swap(t, &createPreRestoreBackup, func([]string) (string, error) { return "previous-state.tar.gz", nil })
	var during []bool
	swap(t, &reconcileRestoredConfiguration, func() error {
		during = append(during, lexists(path))
		return nil
	})
	captureStdout(t, func() {
		if err := restoreConfigScope(restoreOptions{yes: true, apply: true}, &openedArchive{manifest: map[string]any{}, payload: "candidate.tar.gz"}); err != nil {
			t.Error(err)
		}
	})
	if len(during) != 1 || during[0] || lexists(path) {
		t.Fatalf("controld could still replay the change: %v", during)
	}

	encrypted, _ := createTestArchive(t, root, archiveSpec{})
	installedHost(t, root)
	noInput(t)
	record(t, nil)
	quietQuiesce(t)
	writeText(t, path, `{"state":"prepared"}`)
	swap(t, &managedStatePaths, func(bool) []string { return nil })
	swap(t, &extractPayload, func(string, []string) error {
		if lexists(path) {
			t.Error("the full restore left the change in place")
		}
		return nil
	})
	captureStdout(t, func() {
		if err := restoreBackup(restoreArgs(encrypted)); err != nil {
			t.Error(err)
		}
	})
	if lexists(path) {
		t.Fatal("the full restore put the change back")
	}
}

func TestTheWorkDirectoryIsOnTheDisk(t *testing.T) {
	t.Setenv("TMPDIR", "")
	dir, err := makeWorkDir("inspect")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if filepath.Dir(dir) != "/var/tmp" {
		t.Fatalf("work directory %s", dir)
	}

	temp := t.TempDir()
	t.Setenv("TMPDIR", temp)
	old := time.Now().Add(-25 * time.Hour)
	for _, name := range []string{"easy-ha-proxy-full-restore.1", "easy-ha-proxy-full-backup.2", "other.3"} {
		writeText(t, filepath.Join(temp, name, "payload.tar.gz"), "keys")
		if name != "easy-ha-proxy-full-backup.2" {
			if err := os.Chtimes(filepath.Join(temp, name), old, old); err != nil {
				t.Fatal(err)
			}
		}
	}
	if dir, err = makeWorkDir("backup"); err != nil || filepath.Dir(dir) != temp {
		t.Fatalf("%s %v", dir, err)
	}
	if lexists(filepath.Join(temp, "easy-ha-proxy-full-restore.1")) || !lexists(filepath.Join(temp, "easy-ha-proxy-full-backup.2")) ||
		!lexists(filepath.Join(temp, "other.3")) {
		t.Fatal("wrong leftovers removed")
	}
}
