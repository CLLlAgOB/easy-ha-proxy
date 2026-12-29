package hostsec

import (
	"bufio"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The update broker stops a job at its time limit: every process gets SIGTERM
// and the installer that ran the guard is gone at once. The containers the
// guard had stopped must still be started.
func TestAStoppedRuntimeMaintenanceStartsTheContainersAgain(t *testing.T) {
	root := os.Getenv("EHP_TEST_STOPPED_GUARD")
	if root == "" {
		runStoppedGuard(t)
		return
	}
	saveGuardGlobals(t)
	guardRuntimeFiles = nil
	checkRuntimeConsent = func(string, string, float64, float64, bool, *time.Time) error { return nil }
	listRunningContainers = func() ([]containerInfo, error) {
		return []containerInfo{{ID: strings.Repeat("b", 64), Name: "/app", Status: "running"}}, nil
	}
	restoreContainers = func([]containerInfo) error {
		return os.WriteFile(filepath.Join(root, "restored"), nil, 0o600)
	}
	guardRun = func(argv []string) (string, error) {
		switch {
		case strings.HasSuffix(argv[0], "apt-get"):
			return "Inst docker-ce [5:28.5.1] (5:29.0.0 repository [amd64])\n", nil
		case strings.Contains(strings.Join(argv, " "), "LiveRestoreEnabled"):
			return "true\n", nil
		}
		return "", nil
	}
	upgrade := guardRunUpgrade
	guardRunUpgrade = func(ctx context.Context, argv []string, stdout io.Writer) error {
		if strings.Contains(strings.Join(argv, " "), "--download-only") {
			return nil
		}
		_, _ = os.Stdout.WriteString("installing\n")
		err := upgrade(ctx, []string{"/bin/sh", "-c", "exec sleep 60"}, stdout)
		_, _ = os.Stdout.WriteString("the reader of this has gone\n")
		return err
	}
	ctx, stop := maintenanceContext()
	defer stop()
	err := performRuntimeMaintenance(ctx, filepath.Join(root, "os-security"), strings.Repeat("a", 32), 1, true, os.Stdout)
	if err == nil || !strings.Contains(err.Error(), "was stopped") {
		_ = os.WriteFile(filepath.Join(root, "unexpected"), []byte("result: "+errText(err)), 0o600)
	}
}

func errText(err error) string {
	if err == nil {
		return "no error"
	}
	return err.Error()
}

func runStoppedGuard(t *testing.T) {
	saveGuardGlobals(t)
	requireRootOwner = false
	root := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
	cmd.Env = append(os.Environ(), "EHP_TEST_STOPPED_GUARD="+root)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	lines := bufio.NewScanner(stdout)
	for lines.Scan() && !strings.Contains(lines.Text(), "installing") {
	}
	_ = stdout.Close()
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	limit := time.AfterFunc(20*time.Second, func() { _ = cmd.Process.Kill() })
	defer limit.Stop()
	_ = cmd.Wait() // the test binary's own report has lost its pipe too
	if raw, err := os.ReadFile(filepath.Join(root, "unexpected")); err == nil {
		t.Fatal(string(raw))
	}
	if _, err := os.Stat(filepath.Join(root, "restored")); err != nil {
		t.Fatal("the containers stay stopped")
	}
	record, err := ReadJSON(filepath.Join(root, "os-security", "runtime-maintenance.json"))
	if err != nil || record["phase"] != "failed" || record["restored"] != true {
		t.Fatalf("journal: %v %v", record, err)
	}
}

func TestMaintenanceStoppedDuringTheDownloadKeepsTheContainersRunning(t *testing.T) {
	saveGuardGlobals(t)
	guardRuntimeFiles = nil
	checkRuntimeConsent = func(string, string, float64, float64, bool, *time.Time) error { return nil }
	listRunningContainers = func() ([]containerInfo, error) {
		return []containerInfo{{ID: strings.Repeat("b", 64), Name: "/app", Status: "running"}}, nil
	}
	restoreContainers = func([]containerInfo) error { return nil }
	guardRun = func(argv []string) (string, error) {
		if strings.HasSuffix(argv[0], "apt-get") {
			return "Inst docker-ce [5:28.5.1] (5:29.0.0 repository [amd64])\n", nil
		}
		if strings.Contains(strings.Join(argv, " "), "docker stop") {
			t.Error("containers were stopped after the request to end")
		}
		return "", nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	guardRunUpgrade = func(_ context.Context, argv []string, _ io.Writer) error {
		if !strings.Contains(strings.Join(argv, " "), "--download-only") {
			t.Error("packages were installed after the request to end")
		}
		cancel()
		return nil
	}
	err := performRuntimeMaintenance(ctx, filepath.Join(t.TempDir(), "os-security"), strings.Repeat("a", 32), 1, true, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "stopped before the installation") {
		t.Fatalf("got %v", err)
	}
}

// Docker goes on stopping containers after "docker stop" itself was ended.
func TestContainersStillGoingDownAreStartedAgain(t *testing.T) {
	saveGuardGlobals(t)
	guardRuntimeFiles = nil
	checkRuntimeConsent = func(string, string, float64, float64, bool, *time.Time) error { return nil }
	app := containerInfo{ID: strings.Repeat("b", 64), Name: "/app", Status: "running"}
	listRunningContainers = func() ([]containerInfo, error) { return []containerInfo{app}, nil }
	seen, started := 0, false
	inspectContainerState = func(string) (containerInfo, error) {
		cur := app
		if seen++; seen > 3 && !started {
			cur.Status = "exited"
		}
		return cur, nil
	}
	guardSleep = func(time.Duration) {}
	guardRun = func(argv []string) (string, error) {
		switch command := strings.Join(argv, " "); {
		case strings.HasSuffix(argv[0], "apt-get"):
			return "Inst docker-ce [5:28.5.1] (5:29.0.0 repository [amd64])\n", nil
		case strings.Contains(command, "docker stop"):
			return "", refusef("Command failed: docker stop")
		case strings.Contains(command, "docker start"):
			started = true
		}
		return "", nil
	}
	guardRunUpgrade = func(context.Context, []string, io.Writer) error { return nil }
	err := performRuntimeMaintenance(t.Context(), filepath.Join(t.TempDir(), "os-security"), strings.Repeat("a", 32), 1, true, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "docker stop") || !started {
		t.Fatalf("started=%v err=%v", started, err)
	}
}
