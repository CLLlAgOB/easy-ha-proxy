//go:build unix

package ipsets

import (
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

var inProcessMu sync.Mutex

func lockSets() func() {
	inProcessMu.Lock()
	var file *os.File
	for _, p := range []string{
		"/run/easy-ha-proxy-ipsets.lock",
		filepath.Join(os.TempDir(), "easy-ha-proxy-ipsets.lock"),
	} {
		f, err := os.OpenFile(p, os.O_CREATE|os.O_RDWR, 0o600)
		if err == nil {
			file = f
			break
		}
	}
	locked := false
	if file != nil {
		if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX); err == nil {
			locked = true
		}
	}
	return func() {
		if file != nil {
			if locked {
				_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
			}
			_ = file.Close()
		}
		inProcessMu.Unlock()
	}
}
