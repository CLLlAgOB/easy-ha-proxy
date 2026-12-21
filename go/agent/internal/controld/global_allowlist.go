package controld

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"easy-ha-proxy/panel/shared/allowlist"
	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/hostfile"
	"golang.org/x/sys/unix"
)

const maxGlobalAllowlistBytes = 2 * 1024 * 1024

// globalAllowlist acts on the configured host path. The client never supplies
// a path or a replacement file.
func (d *Daemon) globalAllowlist(parts []string) (allowlist.Reply, error) {
	if len(parts) == 1 && parts[0] == "read" {
		return d.withGlobalAllowlist(nil)
	}
	if len(parts) == 2 {
		switch parts[0] {
		case "toggle":
			if prefix, err := netip.ParsePrefix(parts[1]); err == nil {
				cidr := prefix.Masked().String()
				return d.withGlobalAllowlist(func(lines []string) ([]string, allowlist.Reply) {
					return allowlist.Toggle(lines, cidr, allowlist.MayAdd(prefix))
				})
			}
		case "remove-host":
			if addr, err := netip.ParseAddr(parts[1]); err == nil && addr.Zone() == "" {
				return d.withGlobalAllowlist(func(lines []string) ([]string, allowlist.Reply) {
					return allowlist.RemoveHost(lines, addr)
				})
			}
		}
	}
	return allowlist.Reply{}, errors.New("invalid global allow-list operation")
}

func (d *Daemon) withGlobalAllowlist(edit func([]string) ([]string, allowlist.Reply)) (allowlist.Reply, error) {
	path := d.Opts.WhitelistGlobalPath
	dir, err := hostfile.OpenDirectory(filepath.Dir(path), 0)
	if errors.Is(err, os.ErrNotExist) && edit == nil {
		return allowlist.Reply{Missing: true}, nil
	}
	if err != nil {
		return allowlist.Reply{}, err
	}
	defer dir.Close()

	// Lock the directory, whose inode stays the same across list replacements.
	lock := unix.LOCK_SH
	if edit != nil {
		lock = unix.LOCK_EX
	}
	dirFD := int(dir.Fd())
	if err := unix.Flock(dirFD, lock); err != nil {
		return allowlist.Reply{}, err
	}
	name := filepath.Base(path)
	fd, err := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	missing := errors.Is(err, os.ErrNotExist)
	if missing && edit == nil {
		return allowlist.Reply{Missing: true}, nil
	}
	if err != nil && !missing {
		return allowlist.Reply{}, err
	}
	var original unix.Stat_t
	var raw []byte
	mode, uid, gid := os.FileMode(0o644), -1, -1
	if !missing {
		f := os.NewFile(uintptr(fd), path)
		defer f.Close()
		if err := unix.Fstat(fd, &original); err != nil {
			return allowlist.Reply{}, err
		}
		if original.Mode&unix.S_IFMT != unix.S_IFREG {
			return allowlist.Reply{}, fmt.Errorf("global allow list is not a regular file: %s", path)
		}
		raw, err = io.ReadAll(io.LimitReader(f, maxGlobalAllowlistBytes+1))
		if err != nil {
			return allowlist.Reply{}, err
		}
		if len(raw) > maxGlobalAllowlistBytes {
			return allowlist.Reply{}, errors.New("global allow list is too large")
		}
		mode, uid, gid = os.FileMode(original.Mode).Perm(), int(original.Uid), int(original.Gid)
	}
	lines := allowlist.Lines(string(raw))
	if edit == nil {
		return allowlist.Reply{Text: strings.Join(lines, "")}, nil
	}
	if len(lines) == 0 {
		lines = []string{allowlist.Header}
	}
	updated, result := edit(lines)
	if !result.Added && len(result.Removed) == 0 {
		return result, nil
	}
	text := strings.Join(updated, "")
	if len(text) > maxGlobalAllowlistBytes {
		return allowlist.Reply{}, errors.New("global allow list is too large")
	}
	check := func() error {
		var current unix.Stat_t
		err := unix.Fstatat(dirFD, name, &current, unix.AT_SYMLINK_NOFOLLOW)
		if missing {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
		} else if err == nil && original.Dev == current.Dev && original.Ino == current.Ino &&
			original.Ctim == current.Ctim && original.Mtim == current.Mtim && original.Size == current.Size {
			return nil
		}
		return errors.New("global allow list changed during the edit; retry")
	}
	if err := hostfile.WriteAtomicCheckedAt(dir, name, []byte(text), mode, uid, gid, check); err != nil {
		return allowlist.Reply{}, err
	}
	return result, nil
}
