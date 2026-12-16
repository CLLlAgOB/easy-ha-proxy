//go:build !unix

package ipsets

import "sync"

var inProcessMu sync.Mutex

func lockSets() func() {
	inProcessMu.Lock()
	return func() {
		inProcessMu.Unlock()
	}
}
