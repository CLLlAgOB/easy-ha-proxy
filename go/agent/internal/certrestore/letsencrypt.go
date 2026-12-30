// Package certrestore contains the Certbot archive policy shared by the
// certificate daemon and the legacy HAProxy control endpoint.
package certrestore

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/hostfile"
	"golang.org/x/sys/unix"
)

const DefaultDNSCredentialsDir = "/etc/easy-ha-proxy/dns-providers"

// DNSBindingsDir holds which DNS profile renews each Route53 lineage.
const DNSBindingsDir = "easy-ha-proxy-dns"

var (
	profileFile = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}\.ini$`)
	optionKey   = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)
	archivePEM  = regexp.MustCompile(`^(cert|chain|fullchain|privkey)[1-9][0-9]*\.pem$`)
)

func AllowedLEPath(parts []string) bool {
	if len(parts) < 2 {
		return false
	}
	switch parts[0] {
	case "renewal":
		return len(parts) == 2 && strings.HasSuffix(parts[1], ".conf") && !strings.HasPrefix(parts[1], ".")
	case DNSBindingsDir:
		return len(parts) == 2 && strings.HasSuffix(parts[1], ".json") && !strings.HasPrefix(parts[1], ".")
	case "accounts", "archive", "live", "keys", "csr":
		return true
	}
	return false
}

// SafeLEFile checks the content of the files at an allowed path that decide
// what a renewal does. The others are keys, certificates and accounts.
func SafeLEFile(rel []string, data []byte, root, dnsDir string) bool {
	switch rel[0] {
	case "renewal":
		return SafeRenewal(data, root, dnsDir, strings.TrimSuffix(rel[1], ".conf"))
	case DNSBindingsDir:
		return safeDNSBinding(data)
	}
	return true
}

// safeDNSBinding accepts a profile name and nothing else.
func safeDNSBinding(data []byte) bool {
	var binding map[string]any
	if json.Unmarshal(data, &binding) != nil || len(binding) != 1 {
		return false
	}
	profile, ok := binding["profile"].(string)
	return ok && profileFile.MatchString(profile+".ini")
}

// SafeRenewal accepts standalone renewal and the DNS plugins configured by
// this project. Any path Certbot uses to write lineage data is tied to the
// imported certificate name. DNS credentials belong to the destination host.
func SafeRenewal(data []byte, root, dnsDir, lineage string) bool {
	if !utf8.Valid(data) {
		return false
	}
	text := string(data)
	if strings.ContainsFunc(text, func(r rune) bool {
		return r != '\n' && r != '\t' && (unicode.IsControl(r) || r == '\u2028' || r == '\u2029' || r == '\ufeff')
	}) {
		return false
	}
	section := ""
	seen := map[string]bool{}
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if line == "[renewalparams]" && section == "" {
			section = "renewalparams"
			continue
		}
		if line == "[acme_renewal_info]" && (section == "renewalparams" || section == "empty map") {
			section = "acme_renewal_info"
			continue
		}
		if line == "[[webroot_map]]" && section == "renewalparams" {
			// ConfigObj may emit an empty map even for standalone renewal.
			section = "empty map"
			continue
		}
		key, value, found := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if !found || !optionKey.MatchString(key) || section == "empty map" || strings.HasPrefix(value, `"""`) || strings.HasPrefix(value, `'''`) {
			return false
		}
		key = strings.ReplaceAll(strings.ToLower(key), "-", "_")
		// Match sensitive values in full, including any comment syntax.
		// A trimmed prefix is insufficient for comparing a filesystem path.
		if len(value) >= 2 && (value[0] == '\'' || value[0] == '"') && value[len(value)-1] == value[0] {
			value = value[1 : len(value)-1]
		}
		if seen[key] || !renewalKeyAllowed(section, key) {
			return false
		}
		seen[key] = true
		switch key {
		case "ari_retry_after":
			if _, err := time.Parse(time.RFC3339Nano, value); err != nil {
				if _, err := time.Parse("2006-01-02T15:04:05.999999999", value); err != nil {
					return false
				}
			}
		case "archive_dir":
			if value != filepath.Join(root, "archive", lineage) {
				return false
			}
		case "cert", "chain", "fullchain", "privkey":
			if value != filepath.Join(root, "live", lineage, key+".pem") {
				return false
			}
		case "authenticator":
			switch value {
			case "standalone", "dns-cloudflare", "dns-digitalocean", "dns-rfc2136", "dns-route53":
			default:
				return false
			}
		case "installer":
			if value != "None" && value != "" {
				return false
			}
		case "dns_cloudflare_credentials", "dns_digitalocean_credentials", "dns_rfc2136_credentials":
			if !safeCredentialPath(dnsDir, value) {
				return false
			}
		case "http01_address":
			if value != "0.0.0.0" {
				return false
			}
		case "http01_port":
			if value != "8000" {
				return false
			}
		case "autorenew":
			if value != "True" && value != "False" {
				return false
			}
		case "server":
			switch value {
			case "https://acme-v02.api.letsencrypt.org/directory", "https://acme-staging-v02.api.letsencrypt.org/directory", "https://acme-v01.api.letsencrypt.org/directory":
			default:
				return false
			}
		}
	}
	return true
}

func renewalKeyAllowed(section, key string) bool {
	if section == "acme_renewal_info" {
		return key == "ari_retry_after"
	}
	if section == "" {
		switch key {
		case "version", "archive_dir", "cert", "privkey", "chain", "fullchain":
			return true
		}
		return false
	}
	switch key {
	case "account", "authenticator", "installer", "key_type", "elliptic_curve", "rsa_key_size", "pref_challs", "reuse_key", "must_staple", "server", "http01_address", "http01_port", "autorenew",
		"renew_before_expiry", "preferred_chain",
		"dns_cloudflare_credentials", "dns_digitalocean_credentials", "dns_rfc2136_credentials",
		"dns_cloudflare_propagation_seconds", "dns_digitalocean_propagation_seconds", "dns_rfc2136_propagation_seconds", "dns_route53_propagation_seconds":
		return section == "renewalparams"
	}
	return false
}

func safeCredentialPath(dir, value string) bool {
	if !filepath.IsAbs(dir) || value != filepath.Join(dir, filepath.Base(value)) || !profileFile.MatchString(filepath.Base(value)) {
		return false
	}
	// The host may install its profile after restoring the certificates.
	fi, err := os.Lstat(value)
	return errors.Is(err, os.ErrNotExist) || err == nil && fi.Mode().IsRegular()
}

// WriteHAProxyPEM replaces a regular PEM atomically. The directory is pinned
// and the old target is never opened for writing or followed through a link.
func WriteHAProxyPEM(directory, name string, data []byte, dirMode uint32) error {
	if filepath.Base(name) != name || filepath.Ext(name) != ".pem" || strings.HasPrefix(name, ".") {
		return fmt.Errorf("invalid HAProxy PEM filename")
	}
	dir, err := hostfile.OpenDirectory(directory, dirMode)
	if err != nil {
		return err
	}
	defer dir.Close()
	var st unix.Stat_t
	if err := unix.Fstatat(int(dir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if !errors.Is(err, unix.ENOENT) {
			return err
		}
	} else if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("certificate destination is not a regular file: %s", name)
	}
	uid, gid := -1, -1
	if os.Geteuid() == 0 {
		uid = 0
		if group, err := user.LookupGroup("haproxy"); err == nil {
			gid, err = strconv.Atoi(group.Gid)
			if err != nil {
				return err
			}
		}
	}
	return hostfile.WriteAtomicOwnedAt(dir, name, data, 0o640, uid, gid)
}

func WriteLEFile(rootDir string, rel []string, data []byte) error {
	if err := os.MkdirAll(rootDir, 0o700); err != nil {
		return err
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return err
	}
	defer root.Close()
	name := filepath.Join(rel...)
	if len(rel) == 3 && rel[0] == "live" {
		fi, err := root.Lstat(name)
		if err == nil && fi.Mode()&os.ModeSymlink != 0 {
			link, err := root.Readlink(name)
			if err != nil {
				return err
			}
			dest := filepath.Clean(filepath.Join(filepath.Dir(name), link))
			base := filepath.Base(dest)
			if filepath.IsAbs(link) || filepath.Dir(dest) != filepath.Join("archive", rel[1]) ||
				!archivePEM.MatchString(base) || strings.TrimRight(strings.TrimSuffix(base, ".pem"), "0123456789")+".pem" != rel[2] {
				return fmt.Errorf("unexpected Certbot live link: %s", name)
			}
			name = dest
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return writeFile(root, name, data, 0o600)
}

var liveKinds = []string{"cert", "chain", "fullchain", "privkey"}

// RelinkLive turns live/<lineage>/*.pem that are regular files back into the
// links into archive/ that Certbot requires: a ZIP holds only their content.
// It returns the lineages that have no archived version with that content,
// which Certbot will not renew.
func RelinkLive(rootDir string, lineages []string) (broken []string) {
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return lineages
	}
	defer root.Close()
	for _, lineage := range lineages {
		if err := relinkLineage(root, lineage); err != nil {
			broken = append(broken, lineage)
		}
	}
	return broken
}

func relinkLineage(root *os.Root, lineage string) error {
	live, archive := filepath.Join("live", lineage), filepath.Join("archive", lineage)
	regular := false
	for _, kind := range liveKinds {
		fi, err := root.Lstat(filepath.Join(live, kind+".pem"))
		if err == nil && fi.Mode().IsRegular() {
			regular = true
		}
	}
	if !regular {
		return nil
	}
	served := map[string][]byte{}
	for _, kind := range liveKinds {
		data, err := root.ReadFile(filepath.Join(live, kind+".pem"))
		if err != nil {
			return err
		}
		served[kind] = data
	}
	version, err := archivedVersion(root, archive, served)
	if err != nil {
		return err
	}
	for _, kind := range liveKinds {
		temp := filepath.Join(live, ".cert-restore-"+rand.Text())
		if err := root.Symlink(filepath.Join("../..", archive, kind+version+".pem"), temp); err != nil {
			return err
		}
		if err := root.Rename(temp, filepath.Join(live, kind+".pem")); err != nil {
			_ = root.Remove(temp)
			return err
		}
	}
	return nil
}

// archivedVersion finds the newest number under which all four files hold
// what is served now.
func archivedVersion(root *os.Root, archive string, served map[string][]byte) (string, error) {
	dir, err := root.Open(archive)
	if err != nil {
		return "", err
	}
	names, err := dir.Readdirnames(-1)
	_ = dir.Close()
	if err != nil {
		return "", err
	}
	versions := []int{}
	for _, name := range names {
		number, ok := strings.CutPrefix(name, "cert")
		if !ok || !archivePEM.MatchString(name) {
			continue
		}
		if n, err := strconv.Atoi(strings.TrimSuffix(number, ".pem")); err == nil {
			versions = append(versions, n)
		}
	}
	slices.Sort(versions)
	for _, n := range slices.Backward(versions) {
		version := strconv.Itoa(n)
		if !slices.ContainsFunc(liveKinds, func(kind string) bool {
			name := filepath.Join(archive, kind+version+".pem")
			fi, err := root.Lstat(name)
			if err != nil || !fi.Mode().IsRegular() {
				return true
			}
			data, err := root.ReadFile(name)
			return err != nil || !bytes.Equal(data, served[kind])
		}) {
			return version, nil
		}
	}
	return "", fmt.Errorf("no archived version of %s matches the live files", filepath.Base(archive))
}

func AllowedCAPath(rel []string) bool {
	if len(rel) != 2 {
		return false
	}
	switch rel[0] {
	case "internal":
		return rel[1] == "ca.key" || rel[1] == "ca.crt"
	case "external":
		return strings.HasSuffix(rel[1], ".pem") && !strings.HasPrefix(rel[1], ".")
	}
	return false
}

func WriteCAFile(rootDir string, rel []string, data []byte) error {
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return err
	}
	defer root.Close()
	mode := os.FileMode(0o644)
	if rel[len(rel)-1] == "ca.key" {
		mode = 0o600
	}
	return writeFile(root, filepath.Join(rel...), data, mode)
}

func writeFile(root *os.Root, name string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(name)
	if err := root.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for parent := dir; parent != "."; parent = filepath.Dir(parent) {
		fi, err := root.Lstat(parent)
		if err != nil {
			return err
		}
		if !fi.IsDir() {
			return fmt.Errorf("certificate parent is not a directory: %s", parent)
		}
	}
	if fi, err := root.Lstat(name); err == nil && !fi.Mode().IsRegular() {
		return fmt.Errorf("certificate destination is not a regular file: %s", name)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	temp := filepath.Join(dir, ".cert-restore-"+rand.Text())
	f, err := root.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer root.Remove(temp)
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Chmod(mode); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	return root.Rename(temp, name)
}
