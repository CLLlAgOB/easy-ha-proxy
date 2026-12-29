package fullbackup

import (
	"archive/tar"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// legacyArchive is a backup as releases up to 1.1.3 made it: format v1, with
// the ACLs their installer had set on Authelia's files.
func legacyArchive(t *testing.T, root string, entries []tarEntry) string {
	t.Helper()
	createTestArchive(t, root, archiveSpec{coreEntries: entries})
	legacy := filepath.Join(root, "legacy.enc")
	if err := runOpenSSLEnc(filepath.Join(root, "bundle.tar.gz"), legacy, passphrase, false); err != nil {
		t.Fatal(err)
	}
	return legacy
}

func aclEntries() []tarEntry {
	return []tarEntry{
		{name: "opt/authelia/config", typ: tar.TypeDir, mode: 0o750, pax: map[string]string{
			"SCHILY.acl.access":  "user::rwx,user:haproxy-admin:r-x,group::r-x,mask::r-x,other::---",
			"SCHILY.acl.default": "user::rwx,user:0:r-x,group::r-x,mask::r-x,other::---"}},
		{name: "opt/authelia/config/users_database.yml", content: "users: {}\n", mode: 0o660, pax: map[string]string{
			"SCHILY.acl.access": "user::rw-,user:0:rw-,group::---,mask::rw-,other::---"}},
		{name: "opt/authelia/config/configuration.yml", content: "theme: light\n", mode: 0o640},
	}
}

func TestABackupOf113OpensAndLosesOnlyItsACLs(t *testing.T) {
	requireTools(t, "openssl")
	root := t.TempDir()
	archive := legacyArchive(t, root, aclEntries())
	work := filepath.Join(root, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := validateBackupArchive(archive, passphrase, work, true, false); err == nil || !strings.Contains(err.Error(), "--allow-legacy-v1") {
		t.Fatalf("opened without the option: %v", err)
	}
	opened, err := validateBackupArchive(archive, passphrase, work, true, true)
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "target")
	swap(t, &extractLegacyPayload, func(payload string, members []string) error {
		return extractPayloadTo(target, payload, members, withoutACLs)
	})
	swap(t, &extractPayload, func(string, []string) error { t.Error("extracted with its ACLs"); return nil })
	if err := opened.extract(opened.payload, nil); err != nil {
		t.Fatal(err)
	}
	for name, mode := range map[string]os.FileMode{"config": 0o750, "config/users_database.yml": 0o600, "config/configuration.yml": 0o640} {
		path := filepath.Join(target, "opt/authelia", name)
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != mode {
			t.Errorf("%s: mode %v, want %v", name, fi.Mode().Perm(), mode)
		}
		for _, attr := range []string{"system.posix_acl_access", "system.posix_acl_default"} {
			if _, err := unix.Getxattr(path, attr, make([]byte, 256)); !errors.Is(err, unix.ENODATA) && !errors.Is(err, unix.ENOTSUP) {
				t.Errorf("%s keeps %s: %v", name, attr, err)
			}
		}
	}
}

func TestABackupOf113StillCannotCarryPrivileges(t *testing.T) {
	requireTools(t, "openssl")
	for name, entry := range map[string]tarEntry{
		"setuid":     {name: "opt/authelia/tool", content: "x", mode: 0o4755},
		"capability": {name: "opt/authelia/tool", content: "x", pax: map[string]string{"SCHILY.xattr.security.capability": "x"}},
	} {
		root := t.TempDir()
		work := filepath.Join(root, "work")
		if err := os.Mkdir(work, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := validateBackupArchive(legacyArchive(t, root, []tarEntry{entry}), passphrase, work, true, true); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestTheGroupKeepsWhatItsOwnACLEntryAllows(t *testing.T) {
	binary := "\x02\x00\x00\x00" + "\x01\x00\x06\x00\xff\xff\xff\xff" + "\x04\x00\x04\x00\xff\xff\xff\xff" + "\x20\x00\x00\x00\xff\xff\xff\xff"
	for _, tc := range []struct {
		key, value string
		want       int64
	}{
		{"SCHILY.acl.access", "user::rw-\ngroup::r--\nmask::rw-\nother::---\n", 0o040},
		{"SCHILY.acl.access", "user::rw-,group:adm:rw-,group::---,mask::rw-,other::---", 0},
		{"SCHILY.acl.access", "nonsense", 0},
		{"SCHILY.xattr.system.posix_acl_access", binary, 0o040},
		{"SCHILY.xattr.system.posix_acl_access", "nonsense", 0},
	} {
		if got := aclGroupMode(tc.key, tc.value); got != tc.want {
			t.Errorf("%q: %o, want %o", tc.value, got, tc.want)
		}
	}
}
