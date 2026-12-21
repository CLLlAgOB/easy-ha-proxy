//go:build unix

package ipsets

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

var inProcessMu sync.Mutex

// Lock serializes set mutations with the save/copy/swap operation.
func Lock() (func(), error) {
	inProcessMu.Lock()
	path := "/run/easy-ha-proxy-ipsets.lock"
	if os.Geteuid() != 0 {
		path = filepath.Join(os.TempDir(), fmt.Sprintf("easy-ha-proxy-ipsets-%d.lock", os.Geteuid()))
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err == nil {
		var st syscall.Stat_t
		err = syscall.Fstat(int(f.Fd()), &st)
		if err == nil && (st.Mode&syscall.S_IFMT != syscall.S_IFREG || int(st.Uid) != os.Geteuid() || st.Mode&0o077 != 0 || st.Nlink != 1) {
			err = fmt.Errorf("unsafe ipset lock file: %s", path)
		}
		if err == nil {
			for {
				err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
				if !errors.Is(err, syscall.EINTR) {
					break
				}
			}
		}
		if err != nil {
			_ = f.Close()
		}
	}
	if err != nil {
		inProcessMu.Unlock()
		return nil, err
	}
	return func() {
		_ = f.Close()
		inProcessMu.Unlock()
	}, nil
}
