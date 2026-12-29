package pyx

import (
	"os"
	"os/signal"
	"syscall"
)

// OperationLockFDEnv names the descriptor of the shared maintenance lock that
// a process hands to the one it starts, so the lock lasts as long as the work.
const OperationLockFDEnv = "EASY_HA_PROXY_MAINTENANCE_LOCK_FD"

// OutliveTerminal lets the process finish what it started after its terminal
// or SSH session is gone: neither the hangup nor a write to the dead terminal
// ends it. The signals are caught, not ignored, so the programs it starts get
// the defaults.
func OutliveTerminal() {
	signal.Notify(make(chan os.Signal, 1), syscall.SIGHUP, syscall.SIGPIPE)
}
