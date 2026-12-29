package fullbackup

import (
	"archive/tar"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/hostfile"
	"golang.org/x/sys/unix"
)

// extractPayload is also used to put a host-generated rollback snapshot back.
var extractPayload = func(payload string, members []string) error {
	return extractPayloadAt("/", payload, members)
}

var extractLegacyPayload = func(payload string, members []string) error {
	return extractPayloadTo("/", payload, members, withoutACLs)
}

// withoutACLs drops a member's ACL records. With an access ACL the group bits
// of the mode are its mask, so the group gets what its own entry allows and
// not what the mask allowed a named account.
func withoutACLs(h *tar.Header, pax map[string]string) map[string]string {
	kept := make(map[string]string, len(pax))
	for key, value := range pax {
		switch {
		case key == "SCHILY.acl.access" || key == "SCHILY.xattr.system.posix_acl_access":
			h.Mode &^= 0o070 &^ aclGroupMode(key, value)
		case strings.HasPrefix(key, "SCHILY.acl.") || strings.HasPrefix(key, "SCHILY.xattr.system.posix_acl_"):
		default:
			kept[key] = value
		}
	}
	return kept
}

// aclGroupMode is the owning group's permissions in an access ACL as mode
// bits; none when the ACL does not say.
func aclGroupMode(key, value string) int64 {
	if key == "SCHILY.acl.access" {
		for _, line := range strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == '\n' }) {
			line, _, _ = strings.Cut(line, "#")
			fields := strings.Split(strings.TrimSpace(line), ":")
			if len(fields) == 3 && (fields[0] == "group" || fields[0] == "g") && fields[1] == "" {
				if entry, err := parsePayloadACL(fields); err == nil {
					return int64(entry.mode) << 3
				}
			}
		}
		return 0
	}
	if data := []byte(value); validBinaryPOSIXACL(data) {
		for off := 4; off < len(data); off += 8 {
			if binary.LittleEndian.Uint16(data[off:]) == 0x04 {
				return int64(binary.LittleEndian.Uint16(data[off+2:])) << 3
			}
		}
	}
	return 0
}

type payloadInode struct {
	dev, ino uint64
}

type payloadDirectory struct {
	path  string
	meta  tar.Header
	pax   map[string]string
	inode payloadInode
}

func extractPayloadAt(root, payload string, members []string) error {
	return extractPayloadTo(root, payload, members, nil)
}

func extractPayloadTo(root, payload string, members []string, metadata func(*tar.Header, map[string]string) map[string]string) error {
	var selected map[string]bool
	if members != nil {
		selected = make(map[string]bool, len(members))
		for _, name := range members {
			selected[name] = true
		}
	}
	preserved := effectiveRestorePreservedPaths()
	files := make(map[string]payloadInode)
	var dirs []payloadDirectory
	var links []tar.Header
	err := eachMember(payload, func(h *tar.Header, pax map[string]string, body io.Reader) error {
		if selected != nil && !selected[h.Name] {
			return nil
		}
		if err := validateBundleMember(h); err != nil {
			return err
		}
		name := pyNormpath(h.Name)
		if pathIsPreserved("/"+name, preserved) {
			return nil
		}
		if err := preservedPayloadPolicy(preserved, h, name); err != nil {
			return err
		}
		if err := rejectPrivilegedPayloadAttributes(h, pax); err != nil {
			return err
		}
		if metadata != nil {
			pax = metadata(h, pax)
		}
		if h.Typeflag == tar.TypeLink {
			links = append(links, *h)
			return nil
		}
		path := filepath.Join(root, name)
		parent, err := hostfile.OpenDirectory(filepath.Dir(path), 0o755)
		if err != nil {
			return err
		}
		defer parent.Close()
		dir := int(parent.Fd())
		base := filepath.Base(path)
		switch h.Typeflag {
		case tar.TypeDir:
			err = unix.Mkdirat(dir, base, 0o700)
			if errors.Is(err, unix.EEXIST) {
				return verifyPayloadDirectory(dir, base)
			}
			if err == nil {
				var st unix.Stat_t
				err = unix.Fstatat(dir, base, &st, unix.AT_SYMLINK_NOFOLLOW)
				dirs = append(dirs, payloadDirectory{path: path, meta: *h, pax: pax, inode: statPayloadInode(st)})
			}
		case tar.TypeSymlink:
			err = writePayloadSymlink(dir, base, h)
		default:
			var inode payloadInode
			inode, err = writePayloadFile(dir, base, h, pax, body)
			if err == nil {
				files[name] = inode
			}
		}
		if err != nil {
			return fmt.Errorf("restore %s: %w", name, err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := writePayloadHardLinks(root, files, links); err != nil {
		return err
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		dir := dirs[i]
		file, err := hostfile.OpenDirectory(dir.path, 0)
		if err != nil {
			return err
		}
		fd := int(file.Fd())
		var stat unix.Stat_t
		err = unix.Fstat(fd, &stat)
		if err == nil && statPayloadInode(stat) != dir.inode {
			err = backupErrorf("Restored directory changed: %s", dir.path)
		}
		if err == nil {
			err = setPayloadMetadata(fd, &dir.meta, dir.pax)
		}
		file.Close()
		if err != nil {
			return fmt.Errorf("restore metadata for %s: %w", dir.path, err)
		}
	}
	return nil
}

func verifyPayloadDirectory(dir int, name string) error {
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("restore directory %q: %w", name, err)
	}
	return unix.Close(fd)
}

func writePayloadFile(dir int, name string, h *tar.Header, pax map[string]string, body io.Reader) (payloadInode, error) {
	tmp := ".ehp-restore-" + rand.Text()
	fd, err := unix.Openat(dir, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return payloadInode{}, err
	}
	defer unix.Unlinkat(dir, tmp, 0)
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	if _, err := io.CopyN(f, body, h.Size); err != nil {
		return payloadInode{}, err
	}
	if err := setPayloadMetadata(fd, h, pax); err != nil {
		return payloadInode{}, err
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return payloadInode{}, err
	}
	if err := f.Close(); err != nil {
		return payloadInode{}, err
	}
	return statPayloadInode(stat), unix.Renameat(dir, tmp, dir, name)
}

func statPayloadInode(stat unix.Stat_t) payloadInode {
	return payloadInode{dev: uint64(stat.Dev), ino: stat.Ino}
}

func writePayloadSymlink(dir int, name string, h *tar.Header) error {
	target, err := filepath.Rel(filepath.Dir(pyNormpath(h.Name)), resolvedLinkName(h))
	if err != nil {
		return err
	}
	tmp := ".ehp-restore-" + rand.Text()
	if err := unix.Symlinkat(target, dir, tmp); err != nil {
		return err
	}
	defer unix.Unlinkat(dir, tmp, 0)
	if os.Geteuid() == 0 {
		if err := unix.Fchownat(dir, tmp, h.Uid, h.Gid, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return err
		}
	}
	return unix.Renameat(dir, tmp, dir, name)
}

func writePayloadHardLinks(root string, files map[string]payloadInode, links []tar.Header) error {
	// Archive links can refer forwards. Resolve chains from the headers, then
	// require the terminal target to be a regular file written by this restore.
	targets := make(map[string]string, len(links))
	for _, h := range links {
		targets[pyNormpath(h.Name)] = resolvedLinkName(&h)
	}
	for _, h := range links {
		name, target := pyNormpath(h.Name), resolvedLinkName(&h)
		var visited []string
		for next := targets[target]; next != ""; next = targets[target] {
			if len(visited) >= 128 {
				return backupErrorf("Invalid hard link chain in backup: %s", name)
			}
			visited = append(visited, target)
			target = next
		}
		for _, link := range visited {
			targets[link] = target
		}
		inode, ok := files[target]
		if !ok {
			return backupErrorf("Hard link target is not a restored file: %s", name)
		}
		if err := linkPayloadFile(filepath.Join(root, target), filepath.Join(root, name), inode); err != nil {
			return fmt.Errorf("restore hard link %s: %w", name, err)
		}
	}
	return nil
}

func linkPayloadFile(source, target string, inode payloadInode) error {
	from, err := hostfile.OpenDirectory(filepath.Dir(source), 0)
	if err != nil {
		return err
	}
	defer from.Close()
	fd, err := unix.Openat(int(from.Fd()), filepath.Base(source), unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || inode != statPayloadInode(stat) {
		return backupErrorf("Restored hard link target changed: %s", source)
	}
	to, err := hostfile.OpenDirectory(filepath.Dir(target), 0o755)
	if err != nil {
		return err
	}
	defer to.Close()
	dir := int(to.Fd())
	tmp := ".ehp-restore-" + rand.Text()
	// This procfs link names the already-open inode and also works without
	// CAP_DAC_READ_SEARCH, which AT_EMPTY_PATH would require.
	procfd := "/proc/self/fd/" + strconv.Itoa(fd)
	if err := unix.Linkat(unix.AT_FDCWD, procfd, dir, tmp, unix.AT_SYMLINK_FOLLOW); err != nil {
		return err
	}
	defer unix.Unlinkat(dir, tmp, 0)
	return unix.Renameat(dir, tmp, dir, filepath.Base(target))
}

func setPayloadMetadata(fd int, h *tar.Header, pax map[string]string) error {
	if os.Geteuid() == 0 {
		if err := unix.Fchown(fd, h.Uid, h.Gid); err != nil {
			return err
		}
	}
	if err := unix.Fchmod(fd, uint32(h.Mode)&0o1777); err != nil {
		return err
	}
	for name, value := range pax {
		if attr, ok := strings.CutPrefix(name, "SCHILY.xattr."); ok && strings.HasPrefix(attr, "user.") {
			if err := unix.Fsetxattr(fd, attr, []byte(value), 0); err != nil {
				return err
			}
		}
	}
	if err := restorePayloadACLs(fd, pax); err != nil {
		return err
	}
	mtime := unix.NsecToTimeval(h.ModTime.UnixNano())
	atime := mtime
	if !h.AccessTime.IsZero() {
		atime = unix.NsecToTimeval(h.AccessTime.UnixNano())
	}
	return unix.Futimes(fd, []unix.Timeval{atime, mtime})
}
