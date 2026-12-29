package fullbackup

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// What applies a restored state holds the lock itself: it may outlive this
// process, and nothing else may start beside it.
func TestTheReconciliationHoldsTheMaintenanceLock(t *testing.T) {
	oldCLI, oldFD := installedCLI, operationLockFD
	t.Cleanup(func() { installedCLI, operationLockFD = oldCLI, oldFD })
	root := t.TempDir()
	lock := filepath.Join(root, "op.lock")
	fd, err := unix.Open(lock, unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	installedCLI, operationLockFD = filepath.Join(root, "easy-ha-proxy"), fd
	script := "#!/bin/sh\n[ \"$(readlink /proc/self/fd/$EASY_HA_PROXY_MAINTENANCE_LOCK_FD)\" = '" + lock + "' ]\n"
	if err := os.WriteFile(installedCLI, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := run([]string{installedCLI, "apply-restored"}, runOptions{check: true, capture: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := run([]string{"sh", "-c", `[ -z "$EASY_HA_PROXY_MAINTENANCE_LOCK_FD" ]`}, runOptions{check: true, capture: true}); err != nil {
		t.Fatalf("another command got the lock: %v", err)
	}
}

func TestACommandSurvivesALostTerminal(t *testing.T) {
	oldOut, oldErr := os.Stdout, os.Stderr
	t.Cleanup(func() { os.Stdout, os.Stderr = oldOut, oldErr })
	dead, err := os.Open(os.DevNull) // no write to it succeeds
	if err != nil {
		t.Fatal(err)
	}
	defer dead.Close()
	os.Stdout, os.Stderr = dead, dead
	_, err = run([]string{"bash", "-c", "set -e; echo one; echo two >&2"}, runOptions{check: true})
	os.Stdout, os.Stderr = oldOut, oldErr
	if err != nil {
		t.Fatal(err)
	}
}
