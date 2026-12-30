// Package hostfile contains filesystem operations used by the host daemons.
package hostfile

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// OpenDirectory pins a directory and refuses symbolic links at every component.
// A nonzero createMode allows missing directories to be created.
func OpenDirectory(path string, createMode uint32) (*os.File, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	const flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	fd, err := unix.Open("/", flags, 0)
	if err != nil {
		return nil, err
	}
	at := ""
	for name := range strings.SplitSeq(strings.TrimPrefix(path, "/"), "/") {
		if name == "" {
			continue
		}
		at += "/" + name
		next, err := unix.Openat(fd, name, flags, 0)
		if createMode != 0 && errors.Is(err, unix.ENOENT) {
			if err = unix.Mkdirat(fd, name, createMode); err == nil || errors.Is(err, unix.EEXIST) {
				next, err = unix.Openat(fd, name, flags, 0)
			}
		}
		if errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.ELOOP) {
			var st unix.Stat_t
			if unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && st.Mode&unix.S_IFMT == unix.S_IFLNK {
				err = fmt.Errorf("%s is a symbolic link, which is refused here; use a bind mount instead: %w", at, err)
			}
		}
		_ = unix.Close(fd)
		if err != nil {
			return nil, &os.PathError{Op: "open directory", Path: path, Err: err}
		}
		fd = next
	}
	return os.NewFile(uintptr(fd), path), nil
}

// OpenRegular pins a regular file without following symlinks or blocking on a FIFO.
func OpenRegular(path string) (*os.File, error) {
	dir, err := OpenDirectory(filepath.Dir(path), 0)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	fd, err := unix.Openat(int(dir.Fd()), filepath.Base(path), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("not a regular file: %s", path)
	}
	return f, nil
}

// ReadRegular reads only a regular file at path, with a hard limit even if
// its writer grows the file concurrently.
func ReadRegular(path string, maxBytes int64) ([]byte, error) {
	f, err := OpenRegular(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("file exceeds %d bytes: %s", maxBytes, path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file exceeds %d bytes: %s", maxBytes, path)
	}
	return data, nil
}

// WriteAtomic publishes a complete file through a private, unique sibling.
// Every directory component of path must be a real directory, not a link.
func WriteAtomic(path string, data []byte, mode os.FileMode) error {
	dir, err := OpenDirectory(filepath.Dir(path), 0)
	if err != nil {
		return err
	}
	defer dir.Close()
	return WriteAtomicAt(dir, filepath.Base(path), data, mode)
}

// WriteAtomicAt is WriteAtomic inside a directory the caller has already
// opened and checked, for a caller whose configured root may legitimately sit
// behind a symbolic link. name must be a single path component; the file
// itself is never followed through a link.
func WriteAtomicAt(dir *os.File, name string, data []byte, mode os.FileMode) error {
	return WriteAtomicOwnedAt(dir, name, data, mode, -1, -1)
}

// WriteAtomicOwnedAt sets ownership on the new inode before publishing it.
func WriteAtomicOwnedAt(dir *os.File, name string, data []byte, mode os.FileMode, uid, gid int) error {
	return WriteAtomicCheckedAt(dir, name, data, mode, uid, gid, nil)
}

// WriteAtomicCheckedAt checks the destination after staging and syncing the
// replacement, immediately before publication.
func WriteAtomicCheckedAt(dir *os.File, name string, data []byte, mode os.FileMode, uid, gid int, check func() error) error {
	return writeAtomic(dir, name, mode, uid, gid, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	}, check)
}

// WriteAtomicWith publishes the file only after write succeeds and data is synchronized.
func WriteAtomicWith(dir *os.File, name string, mode os.FileMode, uid, gid int, write func(io.Writer) error) error {
	return writeAtomic(dir, name, mode, uid, gid, write, nil)
}

func writeAtomic(dir *os.File, name string, mode os.FileMode, uid, gid int, write func(io.Writer) error, check func() error) error {
	if name == "" || name == "." || name == ".." || strings.ContainsRune(name, '/') {
		return fmt.Errorf("invalid file name %q", name)
	}
	dirFD := int(dir.Fd())
	tmp := "." + name + "-" + rand.Text()
	fd, err := unix.Openat(dirFD, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), tmp)
	renamed := false
	defer func() {
		if !renamed {
			_ = unix.Unlinkat(dirFD, tmp, 0)
		}
	}()
	defer f.Close()
	if err := write(f); err != nil {
		return err
	}
	if uid >= 0 || gid >= 0 {
		if err := f.Chown(uid, gid); err != nil {
			return err
		}
	}
	if err := f.Chmod(mode); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if check != nil {
		if err := check(); err != nil {
			return err
		}
	}
	if err := unix.Renameat(dirFD, tmp, dirFD, name); err != nil {
		return err
	}
	renamed = true
	if err := unix.Fsync(dirFD); err != nil &&
		!errors.Is(err, unix.EINVAL) &&
		!errors.Is(err, unix.EROFS) &&
		!errors.Is(err, unix.EBADF) {
		return err
	}
	return nil
}
