//go:build !unix

package ipsets

import "sync"

var inProcessMu sync.Mutex

func Lock() (func(), error) {
	inProcessMu.Lock()
	return func() {
		inProcessMu.Unlock()
	}, nil
}
