package fullbackup

import (
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/pyx"
)

const (
	workDirPrefix   = "easy-ha-proxy-full-"
	workDirLeftover = 24 * time.Hour
)

// makeWorkDir is a private directory on the disk for the unpacked archive. It
// first removes what a killed run left there: that holds the gateway's keys.
func makeWorkDir(purpose string) (string, error) {
	parent := pyx.DiskTempDir()
	leftovers, _ := filepath.Glob(filepath.Join(parent, workDirPrefix+"*"))
	for _, p := range leftovers {
		fi, err := os.Lstat(p)
		if err != nil || !fi.IsDir() || time.Since(fi.ModTime()) < workDirLeftover {
			continue
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) == os.Geteuid() {
			_ = os.RemoveAll(p)
		}
	}
	return os.MkdirTemp(parent, workDirPrefix+purpose+".")
}
