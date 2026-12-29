//go:build unix

package pyx

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// StatInfo is the subset of os.stat_result the Python checks read.
type StatInfo struct {
	Mode    os.FileMode
	UID     int
	Nlink   uint64
	Dev     uint64
	Ino     uint64
	Size    int64
	MtimeNs int64
}

func toStat(fi os.FileInfo) StatInfo {
	st := StatInfo{Mode: fi.Mode(), Size: fi.Size(), MtimeNs: fi.ModTime().UnixNano(), UID: -1}
	if sys, ok := fi.Sys().(*syscall.Stat_t); ok {
		st.UID = int(sys.Uid)
		st.Nlink = uint64(sys.Nlink)
		st.Dev = uint64(sys.Dev) //nolint:unconvert
		st.Ino = sys.Ino
	}
	return st
}

// Lstat is os.lstat.
func Lstat(path string) (StatInfo, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return StatInfo{}, err
	}
	return toStat(fi), nil
}

// Fstat is os.fstat.
func Fstat(f *os.File) (StatInfo, error) {
	fi, err := f.Stat()
	if err != nil {
		return StatInfo{}, err
	}
	return toStat(fi), nil
}

// NoFollow is os.O_NOFOLLOW.
const NoFollow = syscall.O_NOFOLLOW

// FlockTry takes an exclusive non-blocking flock.
func FlockTry(f *os.File) error { return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) }

// FlockRelease drops a flock.
func FlockRelease(f *os.File) { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }

// SessionAttr starts a child in its own session (start_new_session=True).
func SessionAttr() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setsid: true} }

// InheritedFD takes over the open descriptor whose number the parent process
// left in the environment variable, or returns -1. The programs started from
// here do not get it.
func InheritedFD(variable string) int {
	fd, err := strconv.Atoi(os.Getenv(variable))
	_ = os.Unsetenv(variable)
	var st syscall.Stat_t
	if err != nil || fd < 3 || syscall.Fstat(fd, &st) != nil {
		return -1
	}
	syscall.CloseOnExec(fd)
	return fd
}

// HandOverLock gives the command its own hold on the maintenance lock open as
// fd (InheritedFD takes it), so the lock lasts until the command ends. Call the
// returned function once the command has started or failed.
func HandOverLock(cmd *exec.Cmd, fd int) (func(), error) {
	if fd < 0 {
		return func() {}, nil
	}
	own, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		return nil, err
	}
	lock := os.NewFile(uintptr(own), "maintenance lock")
	if cmd.Env == nil {
		cmd.Env = os.Environ()
	}
	cmd.ExtraFiles = []*os.File{lock}
	cmd.Env = append(cmd.Env, OperationLockFDEnv+"=3")
	return func() { _ = lock.Close() }, nil
}

// KillGroup is os.killpg.
func KillGroup(pid int, sig syscall.Signal) { _ = syscall.Kill(-pid, sig) }

// GroupCommandContext bounds a command and the subprocesses it starts.
func GroupCommandContext(ctx context.Context, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	cmd.WaitDelay = 5 * time.Second
	return cmd
}

// StopGroupFirst makes the end of a GroupCommandContext's context a SIGTERM to
// its group. The command is killed when it is still there after grace.
func StopGroupFirst(cmd *exec.Cmd, grace time.Duration) {
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	cmd.WaitDelay = grace
}

// FsyncDir fsyncs a directory.
func FsyncDir(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
