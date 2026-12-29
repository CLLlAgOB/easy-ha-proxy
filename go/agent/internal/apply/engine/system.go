package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"
	"time"

	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/pyx"
)

// System is the host a run works on. Tests point Root at a temporary
// directory and replace the lookups and Exec.
type System struct {
	Root        string // prefix for every path; "" is /
	LookupUser  func(name string) (int, error)
	LookupGroup func(name string) (int, error)
	// Exec runs a command: its standard output and exit code; err only when it
	// could not run at all.
	Exec func(name string, args ...string) (stdout string, code int, err error)
	// ExecEnv is Exec with extra environment variables (a secret a check needs
	// stays out of the argument list). Nil falls back to Exec without them.
	ExecEnv func(env []string, name string, args ...string) (stdout string, code int, err error)
	// ExecLimit is Exec with a time limit of its own. Nil falls back to Exec.
	ExecLimit func(limit time.Duration, name string, args ...string) (stdout string, code int, err error)
}

func (s *System) execLimit(limit time.Duration, name string, args ...string) (string, int, error) {
	if limit <= 0 || s.ExecLimit == nil {
		return s.Exec(name, args...)
	}
	return s.ExecLimit(limit, name, args...)
}

// RunEnv runs a command with extra environment variables.
func (s *System) RunEnv(env []string, name string, args ...string) (string, int, error) {
	if s.ExecEnv == nil {
		return s.Exec(name, args...)
	}
	return s.ExecEnv(env, name, args...)
}

// Host is the real system.
func Host() *System {
	return &System{LookupUser: lookupUser, LookupGroup: lookupGroup, Exec: execCommand, ExecEnv: execCommandEnv, ExecLimit: execCommandLimit}
}

// Path maps a host path into Root.
func (s *System) Path(p string) string {
	if s.Root == "" {
		return p
	}
	return filepath.Join(s.Root, p)
}

func lookupUser(name string) (int, error) {
	if id, err := strconv.Atoi(name); err == nil {
		return id, nil
	}
	u, err := user.Lookup(name)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(u.Uid)
}

func lookupGroup(name string) (int, error) {
	if id, err := strconv.Atoi(name); err == nil {
		return id, nil
	}
	g, err := user.LookupGroup(name)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(g.Gid)
}

func execCommand(name string, args ...string) (string, int, error) {
	return execCommandEnv(nil, name, args...)
}

func execCommandEnv(env []string, name string, args ...string) (string, int, error) {
	timeout := 15 * time.Minute
	if name == "apt-get" || name == "dpkg" || name == "env" && slices.Contains(args, "apt-get") {
		timeout = 2 * time.Hour
	}
	return runBounded(timeout, 0, env, name, args...)
}

// stopGrace is what a command with a limit of its own gets to clean up after
// it was asked to stop: the OS upgrade guard starts the containers again.
const stopGrace = 6 * time.Minute

func execCommandLimit(limit time.Duration, name string, args ...string) (string, int, error) {
	return runBounded(limit, stopGrace, nil, name, args...)
}

// runBounded runs a command for at most timeout. Without a grace its process
// group is killed then; with one it gets SIGTERM first.
func runBounded(timeout, grace time.Duration, env []string, name string, args ...string) (string, int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := pyx.GroupCommandContext(ctx, name, args...)
	if grace > 0 {
		pyx.StopGroupFirst(cmd, grace)
	}
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	err := cmd.Run()
	if err != nil && stderr.Len() > 0 {
		if out.Len() > 0 {
			out.WriteByte('\n')
		}
		out.Write(stderr.Bytes())
	}
	if ctx.Err() == context.DeadlineExceeded {
		if grace > 0 && cmd.Process != nil {
			pyx.KillGroup(cmd.Process.Pid, syscall.SIGKILL) // whatever it left behind
		}
		return out.String(), 124, fmt.Errorf("%s timed out after %s: %w", name, timeout, ctx.Err())
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return out.String(), exit.ExitCode(), nil
	}
	if err != nil {
		return "", -1, err
	}
	return out.String(), 0, nil
}

// ids resolves an owner and group; an empty name keeps whatever is there (-1).
func (s *System) ids(owner, group string) (int, int, error) {
	uid, gid := -1, -1
	if owner != "" {
		id, err := s.LookupUser(owner)
		if err != nil {
			return 0, 0, err
		}
		uid = id
	}
	if group != "" {
		id, err := s.LookupGroup(group)
		if err != nil {
			return 0, 0, err
		}
		gid = id
	}
	return uid, gid, nil
}

func fileIDs(fi os.FileInfo) (int, int) {
	if st, ok := statT(fi); ok {
		return st.uid, st.gid
	}
	return -1, -1
}
