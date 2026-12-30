package pyx

import "os"

// DiskTempDir is where large temporary files go. /tmp is memory on Debian 13
// and on small boards, too little for a whole backup; /var/tmp is on the disk.
// TMPDIR overrides it, as it does os.TempDir.
func DiskTempDir() string {
	if dir := os.Getenv("TMPDIR"); dir != "" {
		return dir
	}
	if fi, err := os.Stat("/var/tmp"); err == nil && fi.IsDir() {
		return "/var/tmp"
	}
	return os.TempDir()
}

// SameDevice reports whether two files are on one filesystem.
func SameDevice(a, b os.FileInfo) bool { return toStat(a).Dev == toStat(b).Dev }
