package app

import (
	"os"
	"sync"
	"time"
)

// fileMemo keeps what was derived from one file until the file changes, so a
// value every page needs costs a stat instead of a read and a parse.
//
// A file counts as unchanged while its path, identity (device and inode),
// size and modification time all match. A file modified within
// fileMemoSettle of the moment it was read is never trusted: the kernel
// stamps mtime with a coarse clock, so a same-size rewrite in place a few
// milliseconds later can keep the same stamp. Those reads are repeated until
// the file has been quiet for that long.
type fileMemo[T any] struct {
	mu      sync.Mutex
	valid   bool
	path    string
	info    os.FileInfo // nil when the file was absent
	trusted bool
	value   T
}

const fileMemoSettle = 2 * time.Second

// get returns the remembered value for path, or calls load and remembers
// what it returns. load reads the file itself; the stat is taken first, so a
// change made while load runs shows up as a different stat next time.
func (m *fileMemo[T]) get(path string, load func() T) T {
	info, err := os.Stat(path)
	missing := err != nil && os.IsNotExist(err)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.valid && m.trusted && m.path == path && m.sameAs(info, err, missing) {
		return m.value
	}
	readAt := time.Now()
	value := load()
	m.valid, m.path, m.value = true, path, value
	switch {
	case err == nil:
		m.info = info
		m.trusted = readAt.Sub(info.ModTime()) > fileMemoSettle
	case missing:
		m.info = nil
		m.trusted = true
	default:
		m.info = nil
		m.trusted = false // a stat that failed for another reason proves nothing
	}
	return value
}

func (m *fileMemo[T]) sameAs(info os.FileInfo, err error, missing bool) bool {
	if m.info == nil {
		return missing
	}
	return err == nil && os.SameFile(m.info, info) && m.info.Size() == info.Size() &&
		m.info.ModTime().Equal(info.ModTime())
}
