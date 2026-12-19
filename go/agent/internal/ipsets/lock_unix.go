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
		f, err := os.OpenFile(p, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
		if err != nil {
			continue
		}
		var st syscall.Stat_t
		if syscall.Fstat(int(f.Fd()), &st) == nil && st.Mode&syscall.S_IFMT == syscall.S_IFREG &&
			int(st.Uid) == os.Geteuid() && st.Mode&0o077 == 0 {
			file = f
			break
		}
		_ = f.Close()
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
