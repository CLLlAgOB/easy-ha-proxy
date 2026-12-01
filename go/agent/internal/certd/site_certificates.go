package certd

import (
	"bytes"
	"crypto/x509"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/pyx"
)

const disabledSiteCertificates = "disabled_site_certificates"
const disabledCertificateFolder = ".site-paused"

func (d *Daemon) disabledCertificateDir() string {
	return filepath.Join(d.Opts.CertsAvailableDir, disabledCertificateFolder)
}

// Site requests live both on paused sites and in the list retained after a
// site is deleted. An existing site's own setting wins over that list: the
// site may have been created again since. Check published routes separately,
// including applied YAML.
func (d *Daemon) disabledSiteNames() map[string]bool {
	doc := loadYAML(filepath.Join(filepath.Dir(d.Opts.ConfigYAML), "websites.yml"))
	disabled, kept := map[string]bool{}, map[string]bool{}
	add := func(set map[string]bool, raw any) {
		if n, err := normalizeDNSName(pyx.StrOr(raw), true); err == nil {
			set[n] = true
		}
	}
	for _, name := range pyx.List(doc[disabledSiteCertificates]) {
		add(disabled, name)
	}
	for _, raw := range pyx.List(doc["sites"]) {
		site, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		set := kept
		if site["paused"] == true && site["certificate_disabled"] == true {
			set = disabled
		}
		for n := range d.siteNames(site) {
			set[n] = true
		}
		for _, name := range pyx.List(site["cert_alt_names"]) {
			add(set, name)
		}
	}
	for n := range kept {
		delete(disabled, n)
	}
	return disabled
}

func allCertificateNamesDisabled(names []string, disabled map[string]bool) bool {
	if len(names) == 0 {
		return false
	}
	for _, name := range names {
		if !disabled[strings.ToLower(name)] {
			return false
		}
	}
	return true
}

// canWithdraw tells whether every name of the certificate was explicitly
// disabled and no route, portal or delivery still uses any of them.
func canWithdraw(cert *x509.Certificate, used certificateUse, disabled map[string]bool) bool {
	names := certDNSNames(cert)
	return len(cert.IPAddresses) == 0 && allCertificateNamesDisabled(names, disabled) && !certificateInUse(names, used)
}

// preferCertificate tells whether a is the better copy to keep: one valid now,
// then the one that expires later. An equal a is preferred.
func preferCertificate(a, b *x509.Certificate, now time.Time) bool {
	valid := func(c *x509.Certificate) bool { return !now.Before(c.NotBefore) && now.Before(c.NotAfter) }
	if valid(a) != valid(b) {
		return valid(a)
	}
	return !a.NotAfter.Before(b.NotAfter)
}

// certificateChange is one finished file change: undo takes it back, commit
// (nil when there is nothing left to do) makes it final.
type certificateChange struct {
	name   string // the file, for messages
	stem   string // set when the certificate left HAProxy
	undo   func() error
	commit func()
}

// settleDuplicate leaves a withdrawn certificate with one copy, the archived
// one. Equal copies need nothing more; of two different ones the better stays
// and the other goes to the trash. A pair it cannot settle stays as it is and
// comes back as a warning, so that it holds up no other site.
// The caller holds certFilesMu.
func (d *Daemon) settleDuplicate(active, archived string, used certificateUse, disabled map[string]bool) (*certificateChange, string) {
	name := filepath.Base(active)
	refuse := func(reason string) (*certificateChange, string) {
		return nil, fmt.Sprintf("Two copies of the paused certificate %s exist, and both were left in place: %s.", name, reason)
	}
	if isSymlink(archived) || !isFile(archived) {
		return refuse("the stored copy is not a regular file")
	}
	activeData, err := os.ReadFile(active)
	if err != nil {
		return refuse(pyOSErr(err))
	}
	archivedData, err := os.ReadFile(archived)
	if err != nil {
		return refuse(pyOSErr(err))
	}
	loser, kept := active, ""
	if !bytes.Equal(activeData, archivedData) {
		activeCert, archivedCert := firstCertificateIn(activeData), firstCertificateIn(archivedData)
		if activeCert == nil || archivedCert == nil || !canWithdraw(archivedCert, used, disabled) {
			return refuse("the stored copy covers other names or cannot be read")
		}
		if preferCertificate(activeCert, archivedCert, time.Now()) {
			loser = archived
		}
		kept, err = d.trashPut("haproxy_cert", name, []string{loser}, "certificate pause", d.certDetails(loser), nil)
		if err != nil {
			return refuse("a copy could not be kept in the trash: " + pyOSErr(err))
		}
	}
	drop := func() {
		if kept != "" {
			d.trashDrop(kept)
		}
	}
	// Set aside in the archive, under a name neither HAProxy nor the sync reads.
	aside := filepath.Join(filepath.Dir(archived), ".replaced-"+randHex(6))
	if err := renameNoReplace(loser, aside); err != nil {
		drop()
		return refuse(pyOSErr(err))
	}
	moved := false
	undo := func() error {
		if moved {
			if err := renameNoReplace(archived, active); err != nil {
				return err
			}
		}
		if err := renameNoReplace(aside, loser); err != nil {
			return err
		}
		drop()
		return nil
	}
	if loser == archived {
		if err := renameNoReplace(active, archived); err != nil {
			if back := undo(); back != nil {
				return refuse(pyOSErr(err) + "; the stored copy is now " + aside + ": " + pyOSErr(back))
			}
			return refuse(pyOSErr(err))
		}
		moved = true
	}
	return &certificateChange{name: name, stem: stem(active), undo: undo, commit: func() {
		if err := os.Remove(aside); err != nil {
			log.Printf("Could not remove the replaced certificate copy %s: %v", aside, err)
		}
		d.trashCommit(kept)
	}}, ""
}

// settleRestoredDuplicates settles the pairs a certificate restore left
// behind. The restore reloads HAProxy itself. The caller holds certFilesMu.
func (d *Daemon) settleRestoredDuplicates() (warnings []string) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("Could not check the restored certificates against the paused ones: %v", r)
		}
	}()
	active, archive := d.Opts.HAProxyCertsDir, d.disabledCertificateDir()
	if !isFile(d.Opts.AppliedWebsites) || isSymlink(active) || isSymlink(archive) {
		return nil
	}
	used, known := d.certificateUsers()
	if !known {
		return nil
	}
	disabled := d.disabledSiteNames()
	for _, archived := range globSorted(filepath.Join(archive, "*.pem")) {
		path := filepath.Join(active, filepath.Base(archived))
		if isSymlink(path) || !isFile(path) {
			continue
		}
		if cert := firstCertificate(path); cert == nil || !canWithdraw(cert, used, disabled) {
			continue
		}
		change, warning := d.settleDuplicate(path, archived, used, disabled)
		if change == nil {
			warnings = append(warnings, warning)
			continue
		}
		change.commit()
		d.retireCertificateExpiry(change.stem)
	}
	return warnings
}

// Reconcile only certificates whose names were explicitly selected, and never
// withdraw a certificate while another route, portal or delivery still uses it.
// A pair of copies that cannot be settled is a warning; an error means every
// change was taken back.
func (d *Daemon) syncSiteCertificates(used certificateUse, disabled map[string]bool) (warnings []string, err error) {
	if !isFile(d.Opts.AppliedWebsites) {
		return nil, nil
	}
	d.certFilesMu.Lock()
	defer d.certFilesMu.Unlock()
	active, archive := d.Opts.HAProxyCertsDir, d.disabledCertificateDir()
	if isSymlink(active) || isSymlink(archive) {
		return nil, vErr("Certificate directory must not be a symlink")
	}
	var done []*certificateChange
	reloadAttempted := false
	defer func() {
		if err == nil {
			return
		}
		for i := len(done) - 1; i >= 0; i-- {
			if e := done[i].undo(); e != nil {
				err = fmt.Errorf("%w; restore %s: %v", err, done[i].name, e)
			}
		}
		if reloadAttempted {
			if rc, _, stderr := d.reloadHAProxy(); !rcOK(rc) {
				err = fmt.Errorf("%w; reload after restoring certificate files: %s", err, pyx.TruncRunes(strings.TrimSpace(stderr), 350))
			}
		}
	}()
	moveFiles := func(from, to string, disable bool) error {
		for _, path := range globSorted(filepath.Join(from, "*.pem")) {
			if isSymlink(path) || !isFile(path) {
				continue
			}
			cert := firstCertificate(path)
			if cert == nil {
				continue
			}
			if disable != canWithdraw(cert, used, disabled) {
				continue
			}
			dest := filepath.Join(to, filepath.Base(path))
			if lexists(dest) {
				// A certificate was installed explicitly while this older
				// copy was archived. Keep both and never override the live file.
				if !disable {
					continue
				}
				change, warning := d.settleDuplicate(path, dest, used, disabled)
				if change == nil {
					warnings = append(warnings, warning)
				} else {
					done = append(done, change)
				}
				continue
			}
			if err := os.MkdirAll(to, 0o700); err != nil {
				return err
			}
			if err := renameNoReplace(path, dest); err != nil {
				return err
			}
			change := &certificateChange{name: filepath.Base(path), undo: func() error { return renameNoReplace(dest, path) }}
			if disable {
				change.stem = stem(path)
			}
			done = append(done, change)
		}
		return nil
	}
	if err := moveFiles(archive, active, false); err != nil {
		return warnings, err
	}
	if err := moveFiles(active, archive, true); err != nil {
		return warnings, err
	}
	if len(done) > 0 {
		reloadAttempted = true
		if rc, _, stderr := d.reloadHAProxy(); !rcOK(rc) {
			return warnings, fmt.Errorf("HAProxy could not load the certificate changes: %s", pyx.TruncRunes(strings.TrimSpace(stderr), 350))
		}
	}
	for _, change := range done {
		if change.commit != nil {
			change.commit()
		}
		if change.stem != "" {
			d.retireCertificateExpiry(change.stem)
		}
	}
	return warnings, nil
}
