package fullbackup

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"easy-ha-proxy/panel/shared/pyyaml"
	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/certrestore"
	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/hostfile"
)

func isRegularMember(h *tar.Header) bool {
	switch h.Typeflag {
	case tar.TypeReg, tar.TypeRegA, tar.TypeCont:
		return true
	}
	return false
}

// validateBundleMember refuses absolute or escaping names, special files and
// links that leave the archive.
func validateBundleMember(h *tar.Header) error {
	if strings.HasPrefix(h.Name, "/") || hasDotDot(h.Name) {
		return backupErrorf("Unsafe bundle entry: %s", h.Name)
	}
	normalized := pyNormpath(h.Name)
	if normalized == "" || normalized == "." {
		return backupErrorf("Unsafe bundle entry: %s", h.Name)
	}
	isLink := h.Typeflag == tar.TypeSymlink || h.Typeflag == tar.TypeLink
	if !(isRegularMember(h) || h.Typeflag == tar.TypeDir || isLink) {
		return backupErrorf("Unsafe special bundle entry: %s", h.Name)
	}
	if isLink {
		if h.Linkname == "" || strings.HasPrefix(h.Linkname, "/") {
			return backupErrorf("Unsafe bundle link: %s", h.Name)
		}
		resolved := resolvedLinkName(h)
		if resolved == ".." || strings.HasPrefix(resolved, "../") {
			return backupErrorf("Unsafe bundle link: %s", h.Name)
		}
	}
	return nil
}

// resolvedLinkName: symbolic-link targets are relative to the link's
// directory, hard-link names to the archive root; "" for other members.
func resolvedLinkName(h *tar.Header) string {
	switch h.Typeflag {
	case tar.TypeSymlink:
		return pyNormpath(pyJoin(pyDirname(pyNormpath(h.Name)), h.Linkname))
	case tar.TypeLink:
		return pyNormpath(h.Linkname)
	}
	return ""
}

type memberPolicy func(h *tar.Header, name string, pax map[string]string) error

// eachMember walks a tar.gz archive, handing every member with the pax
// records that apply to it (global ones included, as Python's tarfile does).
func eachMember(p string, visit func(h *tar.Header, pax map[string]string, body io.Reader) error) error {
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return backupErrorf("%s is not a gzip archive: %v", filepath.Base(p), err)
	}
	defer gz.Close()
	reader := tar.NewReader(gz)
	global := map[string]string{}
	for {
		if err := checkInterrupt(); err != nil {
			return err
		}
		h, err := reader.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return backupErrorf("%s is not a readable tar archive: %v", filepath.Base(p), err)
		}
		if h.Typeflag == tar.TypeXGlobalHeader {
			for k, v := range h.PAXRecords {
				// A global record can change the paths and metadata GNU tar
				// extracts without changing the Header returned by Go's reader.
				if strings.HasPrefix(k, "GNU.sparse.") {
					return backupErrorf("Sparse files are not allowed in backups")
				}
				switch k {
				case "path", "linkpath", "uid", "gid", "size":
					return backupErrorf("Unsafe global PAX field: %s", k)
				}
				global[k] = v
			}
			continue
		}
		pax := map[string]string{}
		for k, v := range global {
			pax[k] = v
		}
		for k, v := range h.PAXRecords {
			if strings.HasPrefix(k, "GNU.sparse.") {
				return backupErrorf("Sparse files are not allowed in backups")
			}
			pax[k] = v
		}
		if err := visit(h, pax, reader); err != nil {
			return err
		}
	}
}

// validateArchiveMembers checks every member and returns their names and
// total expanded size.
func validateArchiveMembers(p, label string, maxMembers, maxBytes int64, policy memberPolicy) (map[string]bool, int64, error) {
	seen := map[string]bool{}
	var count, expanded int64
	err := eachMember(p, func(h *tar.Header, pax map[string]string, _ io.Reader) error {
		if err := validateBundleMember(h); err != nil {
			return err
		}
		name := pyNormpath(h.Name)
		if seen[name] {
			return backupErrorf("Duplicate %s archive member: %s", label, name)
		}
		seen[name] = true
		count++
		if count > maxMembers {
			return backupErrorf("%s archive exceeds the member-count limit (%d).", label, maxMembers)
		}
		if h.Size < 0 {
			return backupErrorf("Invalid %s archive member size: %s", label, name)
		}
		if h.Size > maxBytes-expanded {
			return backupErrorf("%s archive exceeds the expanded-size limit (%d bytes).", label, maxBytes)
		}
		expanded += h.Size
		return policy(h, name, pax)
	})
	if err != nil {
		return nil, 0, err
	}
	return seen, expanded, nil
}

func outerMemberPolicy(h *tar.Header, name string, _ map[string]string) error {
	if !contains(outerRequired, name) && !contains(outerOptional, name) {
		return backupErrorf("Unexpected outer backup member: %s", name)
	}
	if !isRegularMember(h) {
		return backupErrorf("Outer backup member is not a regular file: %s", name)
	}
	return nil
}

func rejectPrivilegedPayloadAttributes(h *tar.Header, pax map[string]string) error {
	if h.Mode&0o6000 != 0 {
		return backupErrorf("Unsafe setuid/setgid payload entry: %s", h.Name)
	}
	for key := range pax {
		if strings.HasPrefix(key, "SCHILY.xattr.security.") {
			return backupErrorf("Unsafe security xattr in payload entry: %s", h.Name)
		}
	}
	return nil
}

func validatePayloadMetadata(h *tar.Header, pax map[string]string, ancestor bool) error {
	if err := rejectPrivilegedPayloadAttributes(h, pax); err != nil {
		return err
	}
	if ancestor {
		if h.Uid != 0 || h.Gid != 0 || h.Mode&0o022 != 0 {
			return backupErrorf("Unsafe ownership or mode on payload ancestor directory: %s", h.Name)
		}
		for key := range pax {
			if strings.HasPrefix(key, "SCHILY.acl.") || strings.HasPrefix(key, "SCHILY.xattr.") {
				return backupErrorf("Unsafe ACL or xattr on payload ancestor directory: %s", h.Name)
			}
		}
	}
	return nil
}

func preservedPayloadPolicy(preserved []string, h *tar.Header, name string) error {
	p := "/" + name
	if pathIsPreserved(p, preserved) {
		// Older backups include parts of the broker state. Keep accepting
		// the spellings the literal extraction exclusions cover.
		raw := strings.TrimPrefix(h.Name, "./")
		if h.Typeflag == tar.TypeDir {
			raw = strings.TrimSuffix(raw, "/")
		}
		if raw != name {
			return backupErrorf("Noncanonical preserved payload member: %s", h.Name)
		}
	}
	if h.Typeflag != tar.TypeDir && hasPreservedDescendant(p, preserved) {
		return backupErrorf("Payload member would replace a preserved path's parent: %s", name)
	}
	if target := resolvedLinkName(h); target != "" && pathIsPreserved("/"+target, preserved) {
		return backupErrorf("Payload link targets a preserved path: %s", name)
	}
	return nil
}

func preservePayloadPaths(policy memberPolicy) memberPolicy {
	preserved := effectiveRestorePreservedPaths()
	return func(h *tar.Header, name string, pax map[string]string) error {
		if err := preservedPayloadPolicy(preserved, h, name); err != nil {
			return err
		}
		return policy(h, name, pax)
	}
}

func coreMemberPolicy(h *tar.Header, name string, pax map[string]string) error {
	p := "/" + name
	managed := corePayloadPathAllowed(p)
	ancestor := !managed && h.Typeflag == tar.TypeDir && coreAncestorDirectoryAllowed(p)
	if !managed && !ancestor {
		return backupErrorf("Core payload member is outside managed paths: %s", name)
	}
	if err := validatePayloadMetadata(h, pax, ancestor); err != nil {
		return err
	}
	if target := resolvedLinkName(h); target != "" && !corePayloadPathAllowed("/"+target) {
		return backupErrorf("Core payload link target is outside managed paths: %s", name)
	}
	return nil
}

func sshMemberPolicy(h *tar.Header, name string, pax map[string]string) error {
	p := "/" + name
	managed := sshPayloadPathAllowed(p)
	ancestor := !managed && h.Typeflag == tar.TypeDir && sshAncestorDirectoryAllowed(p)
	if !managed && !ancestor {
		return backupErrorf("SSH payload member is outside allowed paths: %s", name)
	}
	if err := validatePayloadMetadata(h, pax, ancestor); err != nil {
		return err
	}
	if target := resolvedLinkName(h); target != "" && !sshPayloadPathAllowed("/"+target) {
		return backupErrorf("SSH payload link target is outside allowed paths: %s", name)
	}
	return nil
}

// extractBundle checks the outer archive, then writes its regular files.
// The members are checked again as they are written, so an archive changed
// between the two reads cannot place anything else.
func extractBundle(bundle, destination string) error {
	members, expanded, err := validateArchiveMembers(bundle, "outer backup", limit.outerMembers, limit.outerBytes, outerMemberPolicy)
	if err != nil {
		return err
	}
	var missing []string
	for _, name := range outerRequired {
		if !members[name] {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return backupErrorf("Outer backup is missing required members: %s", strings.Join(missing, ", "))
	}
	usage, err := diskUsage(destination)
	if err != nil {
		return err
	}
	if required := expanded + limit.restoreMinFree; usage.free < required {
		return backupErrorf("Not enough temporary disk space in %s to inspect the backup: need %s, have %s.",
			filepath.Dir(destination), formatBytes(required), formatBytes(usage.free))
	}
	written := map[string]bool{}
	return eachMember(bundle, func(h *tar.Header, pax map[string]string, body io.Reader) error {
		if err := validateBundleMember(h); err != nil {
			return err
		}
		name := pyNormpath(h.Name)
		if err := outerMemberPolicy(h, name, pax); err != nil {
			return err
		}
		if written[name] {
			return backupErrorf("Duplicate outer backup archive member: %s", name)
		}
		written[name] = true
		target := filepath.Join(destination, name)
		_ = os.Remove(target)
		out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, io.LimitReader(body, limit.outerBytes+1)); err != nil {
			out.Close()
			return err
		}
		return out.Close()
	})
}

func validatePayload(p string, ssh bool) (int64, error) {
	policy := preservePayloadPaths(coreMemberPolicy)
	name, maxMembers, maxBytes := "core payload", limit.coreMembers, limit.coreBytes
	if ssh {
		policy = preservePayloadPaths(sshMemberPolicy)
		name, maxMembers, maxBytes = "SSH payload", limit.sshMembers, limit.sshBytes
	}
	_, expanded, err := validateArchiveMembers(p, name, maxMembers, maxBytes, policy)
	return expanded, err
}

// validateRollbackPayload checks a local safety snapshot that may hold core
// and SSH state.
var validateRollbackPayload = func(p string, includeSSH bool) error {
	if !includeSSH {
		_, err := validatePayload(p, false)
		return err
	}
	policy := func(h *tar.Header, name string, pax map[string]string) error {
		coreErr := coreMemberPolicy(h, name, pax)
		if coreErr == nil {
			return nil
		}
		if sshMemberPolicy(h, name, pax) == nil {
			return nil
		}
		return coreErr
	}
	_, _, err := validateArchiveMembers(p, "rollback payload", limit.coreMembers+limit.sshMembers,
		limit.coreBytes+limit.sshBytes, preservePayloadPaths(policy))
	return err
}

// createPayload archives the paths and returns what tar wanted to say. Exit
// 1 means files changed while being read -- routine on a gateway, where
// haproxy.log is appended to several times a second -- so it is reported in
// the manifest, not fatal; 2 is a fatal error.
func createPayload(destination string, paths, excludes []string) ([]string, error) {
	if len(paths) == 0 {
		return nil, backupErrorf("No files were found for the backup payload.")
	}
	warnings, err := runPayloadTar("-czpf", destination, paths, excludes)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(destination, 0o600); err != nil {
		return nil, err
	}
	return warnings, nil
}

func runPayloadTar(mode, destination string, paths, excludes []string) ([]string, error) {
	argv := []string{"tar", "--acls", "--xattrs", "--numeric-owner", mode, destination, "-C", "/"}
	for _, value := range excludes {
		argv = append(argv, "--exclude="+value)
	}
	argv = append(argv, relativePaths(paths)...)
	result, err := run(argv, runOptions{capture: true})
	if err != nil {
		return nil, err
	}
	warnings := []string{}
	for _, line := range splitLines(result.Stderr) {
		if line = strings.TrimSpace(line); line != "" {
			warnings = append(warnings, line)
		}
	}
	if result.Code >= 2 {
		tail := warnings
		if len(tail) > 10 {
			tail = tail[len(tail)-10:]
		}
		detail := strings.Join(tail, " | ")
		if detail == "" {
			detail = "tar gave no reason"
		}
		return nil, backupErrorf("tar failed with exit code %d: %s", result.Code, detail)
	}
	return warnings, nil
}

// createPayloadInTwoParts archives the paths under first, calls between, and
// only then archives the rest, so what between resumes is held for the first
// part alone. The payload stays one tar archive in one gzip file: the first
// part goes in as a gzip member without its end-of-archive blocks, and the
// rest, compressed by tar as before, follows as a second member. gzip, GNU tar
// and Go all read concatenated members as one stream.
func createPayloadInTwoParts(destination string, paths, excludes []string, first string, between func()) ([]string, error) {
	if len(paths) == 0 {
		return nil, backupErrorf("No files were found for the backup payload.")
	}
	firstRel := strings.Trim(first, "/")
	var head, tail []string
	nested := false
	for _, p := range paths {
		rel := strings.Trim(p, "/")
		switch {
		case rel == firstRel || strings.HasPrefix(rel, firstRel+"/"):
			head = append(head, p)
		case rel == "" || strings.HasPrefix(firstRel, rel+"/"):
			// A parent would archive first again, after between.
			nested = true
			tail = append(tail, p)
		default:
			tail = append(tail, p)
		}
	}
	if len(head) == 0 {
		between()
		return createPayload(destination, paths, excludes)
	}
	if nested || len(tail) == 0 {
		defer between()
		return createPayload(destination, paths, excludes)
	}
	headTar := destination + ".first.tar"
	restTar := destination + ".rest.tar.gz"
	defer os.Remove(headTar)
	defer os.Remove(restTar)
	warnings, err := runPayloadTar("-cpf", headTar, head, excludes)
	if err != nil {
		between()
		return nil, err
	}
	body, err := tarBodyLength(headTar)
	between()
	if err != nil {
		return nil, err
	}
	more, err := runPayloadTar("-czpf", restTar, tail, excludes)
	if err != nil {
		return nil, err
	}
	if err := joinPayloadParts(destination, headTar, body, restTar); err != nil {
		return nil, err
	}
	if err := os.Chmod(destination, 0o600); err != nil {
		return nil, err
	}
	return append(warnings, more...), nil
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// tarBodyLength is the size of an uncompressed archive without its
// end-of-archive marker: two zero blocks, which the reader consumes before it
// reports the end. Whatever padding tar adds after them is dropped too.
func tarBodyLength(path string) (int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	counter := &countingReader{r: f}
	tr := tar.NewReader(counter)
	for {
		if _, err := tr.Next(); err == io.EOF {
			break
		} else if err != nil {
			return 0, backupErrorf("The first part of the backup payload is not a readable archive: %v", err)
		}
	}
	if counter.n < 2*512 {
		return 0, backupErrorf("The first part of the backup payload has no end-of-archive marker.")
	}
	return counter.n - 2*512, nil
}

func joinPayloadParts(destination, headTar string, body int64, restTar string) (err error) {
	out, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := out.Close(); err == nil {
			err = cerr
		}
	}()
	head, err := os.Open(headTar)
	if err != nil {
		return err
	}
	defer head.Close()
	gz := gzip.NewWriter(out)
	if _, err := io.CopyN(gz, head, body); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	rest, err := os.Open(restTar)
	if err != nil {
		return err
	}
	defer rest.Close()
	_, err = io.Copy(out, rest)
	return err
}

// Imported backups can contain these paths for compatibility with older
// versions. The installed control plane owns them; a restore imports data.
func installerOwnedRoots() []string {
	return []string{
		managedSource, "/etc/systemd/system", "/etc/systemd/journald.conf.d", "/etc/rsyslog.d",
		"/etc/logrotate.d/authelia", "/etc/apparmor.d/local/usr.sbin.rsyslogd",
		// sysctl loads every line of its file, kernel.core_pattern included,
		// and msmtp runs the passwordeval command of its configuration.
		"/etc/sysctl.d/99-authelia-redis.conf", "/etc/msmtprc",
		// HAProxy's master reads both as root, and a reload may come before
		// reconcile renders them from the restored sites.
		"/etc/haproxy/haproxy.cfg", "/etc/haproxy/easy-ha-proxy.env",
		"/usr/local/sbin", "/usr/local/bin/update-geoip.sh", "/usr/local/lib/easy-ha-proxy/update_geoip.py",
		"/opt/authelia/.env", "/opt/authelia/mail_relay.d", "/opt/haproxy-admin/.env",
	}
}

func installerOwnedPreservedPaths() []string {
	out := installerOwnedRoots()
	for _, root := range []string{"/opt/authelia", "/opt/haproxy-admin"} {
		for _, base := range []string{"compose.yml", "compose.yaml", "docker-compose.yml", "docker-compose.yaml"} {
			out = append(out, root+"/"+base)
		}
	}
	return out
}

func isInstallerOwnedPayloadPath(path string) bool {
	for _, root := range installerOwnedRoots() {
		if isSameOrBelow(path, root) {
			return true
		}
	}
	for _, root := range []string{"/opt/authelia/", "/opt/haproxy-admin/"} {
		if name, ok := strings.CutPrefix(path, root); ok {
			base, _, _ := strings.Cut(name, "/")
			if (strings.HasPrefix(base, "compose.") || strings.HasPrefix(base, "docker-compose.")) &&
				(strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml")) {
				return true
			}
		}
	}
	return false
}

func configuredDNSCredentialsDir() string {
	if raw := strings.TrimSpace(os.Getenv("HAPROXY_DNS_CREDENTIALS_DIR")); raw != "" {
		if norm, ok := normalizedAbsolutePath(raw); ok && norm != "/" {
			return norm
		}
	}
	if raw, err := hostfile.ReadRegular(filepath.Join(managedConfigDir(), "vars.yml"), 2*1024*1024); err == nil {
		if doc, err := pyyaml.Load(raw); err == nil {
			if m, ok := doc.(*pyyaml.Map); ok {
				if v, ok := m.Value("dns_credentials_dir").(string); ok {
					if norm, ok := normalizedAbsolutePath(strings.TrimSpace(v)); ok && norm != "/" {
						return norm
					}
				}
			}
		}
	}
	return certrestore.DefaultDNSCredentialsDir
}

// Only certificate data travels between installations. Certbot executes its
// global configuration and renewal hooks with host privileges. A file a
// restore does not bring over is errLeftOut.
func validateImportedCertificate(h *tar.Header, body io.Reader, dnsDir string) (bool, error) {
	const root = "/etc/letsencrypt"
	name := "/" + pyNormpath(h.Name)
	rel, under := strings.CutPrefix(name, root+"/")
	if !under {
		return false, nil
	}
	parts := strings.Split(rel, "/")
	if len(parts) == 1 && (rel == ".certbot.lock" || rel == "README" ||
		strings.HasPrefix(rel, "options-ssl-") && strings.HasSuffix(rel, ".conf") || rel == "ssl-dhparams.pem") {
		return true, nil
	}
	if len(parts) == 1 && h.Typeflag == tar.TypeDir {
		switch rel {
		case "accounts", "archive", "live", "keys", "csr", "renewal", certrestore.DNSBindingsDir:
			return false, nil
		}
	}
	if !certrestore.AllowedLEPath(parts) {
		return false, errLeftOut // not certificate data: an editor's copy, a file of another tool
	}
	if target := resolvedLinkName(h); target != "" {
		certData, ok := strings.CutPrefix("/"+target, root+"/")
		if !ok || !certrestore.AllowedLEPath(strings.Split(certData, "/")) || !strings.HasPrefix(certData, "archive/") {
			return false, backupErrorf("Invalid certificate link in backup: %s", h.Name)
		}
	}
	if parts[0] == "renewal" || parts[0] == certrestore.DNSBindingsDir {
		const renewalMax = 64 * 1024
		if !isRegularMember(h) || h.Size <= 0 || h.Size > renewalMax {
			return false, errLeftOut
		}
		data, err := io.ReadAll(io.LimitReader(body, renewalMax+1))
		if err != nil {
			return false, err
		}
		if len(data) > renewalMax || !certrestore.SafeLEFile(parts, data, root, dnsDir) {
			return false, errLeftOut // hooks run as root; other sign-in methods need this host's own setup
		}
	}
	return false, nil
}

// It also names the certificate files a restore leaves out. One that is on
// this server stays there as it is.
func candidatePayloadMembers(payload string) (members, leftOut []string, err error) {
	members = []string{}
	preserved := effectiveRestorePreservedPaths()
	dnsDir := configuredDNSCredentialsDir()
	err = eachMember(payload, func(h *tar.Header, _ map[string]string, body io.Reader) error {
		name := "/" + pyNormpath(h.Name)
		if isInstallerOwnedPayloadPath(name) || pathIsPreserved(name, preserved) {
			return nil
		}
		if skip, err := validateImportedCertificate(h, body, dnsDir); skip || err != nil {
			return keepLeftOut(&leftOut, name, err)
		}
		if target := resolvedLinkName(h); target != "" && isInstallerOwnedPayloadPath("/"+target) {
			return backupErrorf("Backup link targets installer-owned state: %s", h.Name)
		}
		members = append(members, h.Name)
		return nil
	})
	return members, leftOut, err
}

// namedLeftOut is how many of the files left out are named.
const namedLeftOut = 20

var errLeftOut = errors.New("a restore leaves this file out")

func keepLeftOut(leftOut *[]string, name string, err error) error {
	if errors.Is(err, errLeftOut) {
		*leftOut = append(*leftOut, name)
		return nil
	}
	return err
}

// restoreForecast tells what a restore of this payload would leave out, and
// why it would be refused. Said when the archive is made and inspected, it can
// still be put right; found on the day of a disaster it cannot.
//
// Only the first of many files are named, with their number: the manifest is
// one line of limited length.
func restoreForecast(payload string) (named []string, total int, problem string) {
	_, leftOut, err := candidatePayloadMembers(payload)
	if err != nil && !errors.Is(err, errCancelled) {
		problem = err.Error()
		fmt.Printf("Warning: a restore will refuse this backup: %s\n", problem)
	}
	named = []string{}
	for _, renewals := range []bool{true, false} { // what costs a certificate comes first
		for _, name := range leftOut {
			if renewals != (strings.HasPrefix(name, "/etc/letsencrypt/renewal/") && strings.HasSuffix(name, ".conf")) || len(named) == namedLeftOut {
				continue
			}
			named = append(named, name)
			note := ""
			if renewals {
				note = "; unless the server already has it, that certificate will not renew by itself"
			}
			fmt.Printf("A restore leaves this file out: %s%s\n", name, note)
		}
	}
	if more := len(leftOut) - len(named); more > 0 {
		fmt.Printf("A restore leaves out %d more files.\n", more)
	}
	return named, len(leftOut), problem
}

// configScopeMembers keeps the original names for exact member selection.
var configScopeMembers = func(payload string) (members, leftOut []string, err error) {
	preserved := effectiveRestorePreservedPaths()
	dnsDir := configuredDNSCredentialsDir()
	selectedPath := func(name string) bool {
		if isInstallerOwnedPayloadPath(name) || pathIsPreserved(name, preserved) {
			return false
		}
		for _, root := range configScopePaths {
			if isSameOrBelow(name, root) {
				return true
			}
		}
		return false
	}
	err = eachMember(payload, func(h *tar.Header, _ map[string]string, body io.Reader) error {
		if !selectedPath("/" + pyNormpath(h.Name)) {
			return nil
		}
		if skip, err := validateImportedCertificate(h, body, dnsDir); skip || err != nil {
			return keepLeftOut(&leftOut, "/"+pyNormpath(h.Name), err)
		}
		if target := resolvedLinkName(h); target != "" && !selectedPath("/"+target) {
			return backupErrorf("Configuration payload link crosses the restore scope: %s", h.Name)
		}
		members = append(members, h.Name)
		return nil
	})
	return members, leftOut, err
}
