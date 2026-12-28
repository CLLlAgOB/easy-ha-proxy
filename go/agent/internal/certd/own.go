package certd

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/hostfile"
)

// A certificate the operator uploaded, or issued from the internal CA, is
// their own: a Let's Encrypt lineage left over for the same name must not
// replace it when something renews. certs-available/<stem>/.own-certificate
// holds the SHA-256 of the installed PEM. The Certbot hook (905) and the
// installer's PEM handler skip the name while the two match, so a PEM that
// was deleted or replaced any other way is not held by an outdated mark.
const ownFile = ".own-certificate"

func (d *Daemon) ownPath(stemName string) (string, error) {
	pin, err := d.pinPath(stemName)
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(pin), ownFile), nil
}

func ownMark(pem []byte) string {
	sum := sha256.Sum256(pem)
	return hex.EncodeToString(sum[:])
}

// isOwnCertificate tells whether the deployed PEM is the one the mark names.
func (d *Daemon) isOwnCertificate(stemName string) bool {
	path, err := d.ownPath(stemName)
	if err != nil {
		return false
	}
	mark, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	pem, err := os.ReadFile(filepath.Join(d.Opts.HAProxyCertsDir, stemName+".pem"))
	return err == nil && strings.TrimSpace(string(mark)) == ownMark(pem)
}

// markOwnCertificate records pem as the operator's own. undo puts the earlier
// mark back, for an installation HAProxy refuses.
func (d *Daemon) markOwnCertificate(stemName string, pem []byte) (undo func(), err error) {
	path, err := d.ownPath(stemName)
	if err != nil {
		return nil, err
	}
	previous, prevErr := os.ReadFile(path)
	if prevErr != nil && !os.IsNotExist(prevErr) {
		return nil, prevErr
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if err := hostfile.WriteAtomic(path, []byte(ownMark(pem)+"\n"), 0o644); err != nil {
		return nil, err
	}
	return func() {
		var err error
		if prevErr != nil {
			err = os.Remove(path)
		} else {
			err = hostfile.WriteAtomic(path, previous, 0o644)
		}
		if err != nil {
			log.Printf("Could not put back the certificate mark %s: %v", path, err)
		}
	}, nil
}

// forgetOwnCertificate hands the name to Let's Encrypt: the operator asked
// for its certificate.
func (d *Daemon) forgetOwnCertificate(stemName string) error {
	path, err := d.ownPath(stemName)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// UnmarkedOwnCertificates lists the deployed certificates that are plainly
// not Let's Encrypt's and carry no valid mark: installed before the marks
// existed, or brought back from a backup.
func UnmarkedOwnCertificates(opts Options) []string {
	d := &Daemon{Opts: opts}
	out := []string{}
	for _, path := range globSorted(filepath.Join(opts.HAProxyCertsDir, "*.pem")) {
		name := stem(path)
		// A name haproxy-certd would not give a file has no place for a mark.
		if slug, err := safeSlug(name); err != nil || slug != name {
			continue
		}
		if isSymlink(path) || !isFile(path) || d.readPin(name) != "" || d.isOwnCertificate(name) {
			continue
		}
		if leaf := firstCertificate(path); leaf != nil && !d.fromLetsEncrypt(name, leaf) {
			out = append(out, name)
		}
	}
	return out
}

// fromLetsEncrypt tells whether leaf came from Let's Encrypt or from the
// name's own Certbot lineage, which may use another ACME authority.
func (d *Daemon) fromLetsEncrypt(name string, leaf *x509.Certificate) bool {
	for _, org := range leaf.Issuer.Organization {
		if strings.Contains(org, "Let's Encrypt") { // staging too
			return true
		}
	}
	if live := firstCertificate(filepath.Join(d.leLiveDir(), name, "fullchain.pem")); live != nil &&
		string(live.RawIssuer) == string(leaf.RawIssuer) {
		return true
	}
	for _, path := range globSorted(filepath.Join(d.Opts.LetsEncryptRoot, "archive", name, "cert*.pem")) {
		if issued := firstCertificate(path); issued != nil && issued.Equal(leaf) {
			return true
		}
	}
	return false
}

// MarkOwnCertificates marks what UnmarkedOwnCertificates lists.
func MarkOwnCertificates(opts Options) error {
	d := &Daemon{Opts: opts}
	for _, name := range UnmarkedOwnCertificates(opts) {
		pem, err := os.ReadFile(filepath.Join(opts.HAProxyCertsDir, name+".pem"))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if _, err := d.markOwnCertificate(name, pem); err != nil {
			return err
		}
		log.Printf("%s has a certificate that is not from Let's Encrypt; renewals will leave it alone", name)
	}
	return nil
}

// HeldInternalCertificate tells whether the name is held on a certificate the
// internal CA of this gateway issued.
func HeldInternalCertificate(opts Options, name string) bool {
	d := &Daemon{Opts: opts}
	leaf := firstCertificate(filepath.Join(opts.HAProxyCertsDir, name+".pem"))
	authority := firstCertificate(filepath.Join(opts.CARootDir, "internal", "ca.crt"))
	return leaf != nil && authority != nil && d.isOwnCertificate(name) && certificateIsIssuedBy(leaf, authority)
}

// ReleaseOwnCertificate forgets the mark: the site moved to Let's Encrypt.
func ReleaseOwnCertificate(opts Options, name string) error {
	return (&Daemon{Opts: opts}).forgetOwnCertificate(name)
}

// markOwnCertificates is MarkOwnCertificates for the running daemon, where a
// failure must not stop the request that brought the certificates.
func (d *Daemon) markOwnCertificates() {
	if err := MarkOwnCertificates(d.Opts); err != nil {
		log.Printf("Could not mark the certificates that are not from Let's Encrypt: %v", err)
	}
}
