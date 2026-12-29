//go:build unix

package alertd

import (
	"context"
	"errors"
	"os"
	"syscall"
	"time"
)

// lockFileShared waits for the lock for as long as ctx allows.
func lockFileShared(ctx context.Context, f *os.File) error {
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB)
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			return err
		}
		select {
		case <-ctx.Done():
			return errors.New("another change of the mail settings is still running")
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func unlockFile(f *os.File) {
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}
