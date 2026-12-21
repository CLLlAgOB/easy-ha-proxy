package controld

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"

	"easy-ha-proxy/panel/shared/allowlist"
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
	flags := os.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK
	lock := unix.LOCK_SH
	if edit != nil {
		flags = os.O_RDWR | unix.O_NOFOLLOW | unix.O_NONBLOCK
		lock = unix.LOCK_EX
	}
	f, err := os.OpenFile(path, flags, 0)
	if errors.Is(err, os.ErrNotExist) {
		if edit == nil {
			return allowlist.Reply{Missing: true}, nil
		}
		f, err = os.OpenFile(path, flags|os.O_CREATE|os.O_EXCL, 0o644)
	}
	if err != nil {
		return allowlist.Reply{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return allowlist.Reply{}, err
	}
	if !info.Mode().IsRegular() {
		return allowlist.Reply{}, fmt.Errorf("global allow list is not a regular file: %s", path)
	}
	if err := unix.Flock(int(f.Fd()), lock); err != nil {
		return allowlist.Reply{}, err
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxGlobalAllowlistBytes+1))
	if err != nil {
		return allowlist.Reply{}, err
	}
	if len(raw) > maxGlobalAllowlistBytes {
		return allowlist.Reply{}, errors.New("global allow list is too large")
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
	current, err := os.Lstat(path)
	if err != nil {
		return allowlist.Reply{}, err
	}
	if !os.SameFile(info, current) {
		return allowlist.Reply{}, errors.New("global allow list was replaced during the edit; retry")
	}
	text := strings.Join(updated, "")
	if len(text) > maxGlobalAllowlistBytes {
		return allowlist.Reply{}, errors.New("global allow list is too large")
	}
	if _, err := f.WriteAt([]byte(text), 0); err != nil {
		return allowlist.Reply{}, err
	}
	if err := f.Truncate(int64(len(text))); err != nil {
		return allowlist.Reply{}, err
	}
	if err := f.Sync(); err != nil {
		return allowlist.Reply{}, err
	}
	current, err = os.Lstat(path)
	if err != nil {
		return allowlist.Reply{}, err
	}
	if !os.SameFile(info, current) {
		return allowlist.Reply{}, errors.New("global allow list was replaced during the edit; retry")
	}
	return result, nil
}
