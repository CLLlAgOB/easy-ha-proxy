package fullbackup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"time"

	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/pyx"
)

// BackupError is an expected backup or restore failure.
type BackupError struct{ msg string }

func (e *BackupError) Error() string { return e.msg }

func backupErrorf(format string, args ...any) error {
	return &BackupError{fmt.Sprintf(format, args...)}
}

// WrongPassphrase is an archive that did not open with the passphrase given.
type WrongPassphrase struct{ BackupError }

func wrongPassphrase() error {
	return &WrongPassphrase{BackupError{"Cannot decrypt backup: wrong passphrase or damaged file."}}
}

func isWrongPassphrase(err error) bool {
	var w *WrongPassphrase
	return errors.As(err, &w)
}

// errCancelled is Ctrl+C: a restore still rolls back on it.
var errCancelled = errors.New("Cancelled.")

var interrupted atomic.Bool

func checkInterrupt() error {
	if interrupted.Load() {
		return errCancelled
	}
	return nil
}

// CommandError is a command that exited with a non-zero status.
type CommandError struct {
	Argv           []string
	Code           int
	Stdout, Stderr string
}

func (e *CommandError) Error() string {
	return fmt.Sprintf("Command '%s' returned non-zero exit status %d.", strings.Join(e.Argv, " "), e.Code)
}

// runOptions: capture collects the output, input is written to stdin and env
// replaces the environment.
type runOptions struct {
	check   bool
	capture bool
	input   string
	env     []string
}

type runResult struct {
	Code           int
	Stdout, Stderr string
}

// terminalOutput takes what a command prints even when the terminal is gone:
// a shell script on a dead terminal fails at its first line, and with it a
// restore that is already changing the host.
type terminalOutput struct{ file *os.File }

func (t terminalOutput) Write(p []byte) (int, error) {
	_, _ = t.file.Write(p)
	return len(p), nil
}

// installedCLI applies what a restore put back.
var installedCLI = "/usr/local/bin/easy-ha-proxy"

// operationLockFD is the maintenance lock the installer handed over, or -1.
var operationLockFD = -1

// runCommand runs argv; the tests replace it. Without capture the command
// writes to this process's output, as the Python helper's did.
var runCommand = func(argv []string, o runOptions) (runResult, error) {
	timeout := 5 * time.Minute
	reconciling := argv[0] == installedCLI
	switch argv[0] {
	case "tar", "chown", "rsync", "openssl", "easy-ha-proxy", "/usr/local/sbin/easy-ha-proxy":
		timeout = 2 * time.Hour
	}
	if reconciling {
		timeout = 5 * time.Hour // above the installer's own limit for its stages
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := pyx.GroupCommandContext(ctx, argv[0], argv[1:]...)
	var stdout, stderr bytes.Buffer
	if o.capture {
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
	} else {
		cmd.Stdout, cmd.Stderr = terminalOutput{os.Stdout}, terminalOutput{os.Stderr}
	}
	if o.input != "" {
		cmd.Stdin = strings.NewReader(o.input)
	}
	if o.env != nil {
		cmd.Env = o.env
	}
	if reconciling {
		// It ends its stages before it ends itself: a rollback must not
		// start beside them. They keep the lock when this process is killed.
		pyx.StopGroupFirst(cmd, 10*time.Minute)
		started, err := pyx.HandOverLock(cmd, operationLockFD)
		if err != nil {
			return runResult{}, err
		}
		defer started()
	}
	err := cmd.Run()
	if errors.Is(err, exec.ErrWaitDelay) {
		err = nil // it succeeded; something it left behind keeps its output open
	}
	result := runResult{Stdout: stdout.String(), Stderr: stderr.String()}
	if ctx.Err() == context.DeadlineExceeded {
		result.Code = 124
		return result, fmt.Errorf("%s timed out after %s: %w", argv[0], timeout, ctx.Err())
	}
	if err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			return result, err
		}
		result.Code = exit.ExitCode()
		if o.check {
			return result, &CommandError{argv, result.Code, result.Stdout, result.Stderr}
		}
	}
	return result, nil
}

func run(argv []string, o runOptions) (runResult, error) { return runCommand(argv, o) }

// commandOutput is a command's standard output, "" when it cannot run.
func commandOutput(argv ...string) string {
	r, err := run(argv, runOptions{capture: true})
	if err != nil {
		return ""
	}
	return r.Stdout
}

var which = func(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

func sha256File(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	digest := sha256.New()
	if _, err := io.Copy(digest, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}

func isHex64(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, c := range strings.ToLower(value) {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	return true
}

func formatBytes(value int64) string {
	size := float64(value)
	for _, suffix := range []string{"B", "KiB", "MiB", "GiB", "TiB"} {
		if size < 1024 || suffix == "TiB" {
			return fmt.Sprintf("%.1f %s", size, suffix)
		}
		size /= 1024
	}
	return fmt.Sprintf("%d B", value)
}

var requireRoot = func() error {
	if os.Geteuid() != 0 {
		return backupErrorf("Run as root (sudo).")
	}
	return nil
}
