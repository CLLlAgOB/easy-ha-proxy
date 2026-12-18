package fullbackup

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os/user"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

func restorePayloadACLs(fd int, pax map[string]string) error {
	for _, kind := range []string{"access", "default"} {
		if raw := pax["SCHILY.xattr.system.posix_acl_"+kind]; raw != "" {
			data := []byte(raw)
			if validBinaryPOSIXACL(data) {
				if err := unix.Fsetxattr(fd, "system.posix_acl_"+kind, data, 0); err != nil {
					return err
				}
				continue
			}
		}
		value := pax["SCHILY.acl."+kind]
		if value == "" {
			continue
		}
		data, err := encodePayloadACL(value)
		if err != nil {
			var unknownUser user.UnknownUserError
			var unknownGroup user.UnknownGroupError
			if errors.As(err, &unknownUser) || errors.As(err, &unknownGroup) {
				// On a fresh server, service accounts do not exist until
				// apply-restored runs and re-applies managed service ACLs.
				continue
			}
			return err
		}
		if err := unix.Fsetxattr(fd, "system.posix_acl_"+kind, data, 0); err != nil {
			return err
		}
	}
	return nil
}

func validBinaryPOSIXACL(data []byte) bool {
	if len(data) < 12 || (len(data)-4)%8 != 0 {
		return false
	}
	if binary.LittleEndian.Uint32(data[:4]) != 2 {
		return false
	}
	for off := 4; off < len(data); off += 8 {
		tag := binary.LittleEndian.Uint16(data[off : off+2])
		mode := binary.LittleEndian.Uint16(data[off+2 : off+4])
		switch tag {
		case 0x01, 0x02, 0x04, 0x08, 0x10, 0x20:
		default:
			return false
		}
		if mode > 7 {
			return false
		}
	}
	return true
}

type payloadACLEntry struct {
	tag, mode uint16
	id        uint32
}

// POSIX ACLs in PAX are textual. Linux takes sorted numeric entries with
// the posix_acl_xattr_header version followed by posix_acl_xattr_entry values.
func encodePayloadACL(value string) ([]byte, error) {
	var entries []payloadACLEntry
	for _, raw := range strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == '\n' }) {
		line, _, _ := strings.Cut(strings.TrimSpace(raw), "#")
		line = strings.TrimPrefix(strings.TrimSpace(line), "default:")
		if line == "" {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 3 || len(fields) > 4 {
			return nil, fmt.Errorf("invalid POSIX ACL entry %q", line)
		}
		entry, err := parsePayloadACL(fields)
		if err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].tag != entries[j].tag {
			return entries[i].tag < entries[j].tag
		}
		return entries[i].id < entries[j].id
	})
	data := binary.LittleEndian.AppendUint32(nil, 2)
	for _, entry := range entries {
		data = binary.LittleEndian.AppendUint16(data, entry.tag)
		data = binary.LittleEndian.AppendUint16(data, entry.mode)
		data = binary.LittleEndian.AppendUint32(data, entry.id)
	}
	return data, nil
}

func parsePayloadACL(fields []string) (payloadACLEntry, error) {
	kind, qualifier, permissions := fields[0], fields[1], fields[2]
	entry := payloadACLEntry{id: ^uint32(0)}
	switch kind {
	case "user", "u":
		entry.tag = 0x01
		if qualifier != "" {
			entry.tag = 0x02
		}
	case "group", "g":
		entry.tag = 0x04
		if qualifier != "" {
			entry.tag = 0x08
		}
	case "mask", "m":
		entry.tag = 0x10
	case "other", "o":
		entry.tag = 0x20
	default:
		return entry, fmt.Errorf("unsupported POSIX ACL tag %q", kind)
	}
	if len(permissions) != 3 {
		return entry, fmt.Errorf("invalid POSIX ACL permissions %q", permissions)
	}
	for i, bit := range "rwx" {
		if permissions[i] == byte(bit) {
			entry.mode |= 1 << (2 - i)
		} else if permissions[i] != '-' {
			return entry, fmt.Errorf("invalid POSIX ACL permissions %q", permissions)
		}
	}
	if entry.tag != 0x02 && entry.tag != 0x08 {
		if qualifier != "" || len(fields) != 3 {
			return entry, fmt.Errorf("unexpected POSIX ACL qualifier %q", qualifier)
		}
		return entry, nil
	}
	if len(fields) == 4 && fields[3] != "" {
		qualifier = fields[3]
	} else if _, err := strconv.ParseUint(qualifier, 10, 32); err != nil {
		if entry.tag == 0x02 {
			u, err := user.Lookup(qualifier)
			if err != nil {
				return entry, err
			}
			qualifier = u.Uid
		} else {
			g, err := user.LookupGroup(qualifier)
			if err != nil {
				return entry, err
			}
			qualifier = g.Gid
		}
	}
	id, err := strconv.ParseUint(qualifier, 10, 32)
	if err != nil || id == uint64(^uint32(0)) {
		return entry, fmt.Errorf("invalid POSIX ACL numeric ID %q", qualifier)
	}
	entry.id = uint32(id)
	return entry, nil
}
