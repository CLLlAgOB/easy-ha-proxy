package certd

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/pyx"
)

const disabledSiteCertificates = "disabled_site_certificates"
const disabledCertificateFolder = ".site-paused"

func (d *Daemon) disabledCertificateDir() string {
	return filepath.Join(d.Opts.CertsAvailableDir, disabledCertificateFolder)
}

// Site requests live both on paused sites and in the list retained after a
// site is deleted. Check published routes separately, including applied YAML.
func (d *Daemon) disabledSiteNames() map[string]bool {
	doc := loadYAML(filepath.Join(filepath.Dir(d.Opts.ConfigYAML), "websites.yml"))
	disabled := map[string]bool{}
	add := func(raw any) {
		if n, err := normalizeDNSName(pyx.StrOr(raw), true); err == nil {
			disabled[n] = true
		}
	}
	for _, name := range pyx.List(doc[disabledSiteCertificates]) {
		add(name)
	}
	for _, raw := range pyx.List(doc["sites"]) {
		site, ok := raw.(map[string]any)
		if !ok || site["paused"] != true || site["certificate_disabled"] != true {
			continue
		}
		for n := range d.siteNames(site) {
			disabled[n] = true
		}
		for _, name := range pyx.List(site["cert_alt_names"]) {
			add(name)
		}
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

// Reconcile only certificates whose names were explicitly selected, and never
// withdraw a certificate while another route, portal or delivery still uses it.
func (d *Daemon) syncSiteCertificates(used, disabled map[string]bool) (err error) {
	if !isFile(d.Opts.AppliedWebsites) {
		return nil
	}
	d.certFilesMu.Lock()
	defer d.certFilesMu.Unlock()
	active, archive := d.Opts.HAProxyCertsDir, d.disabledCertificateDir()
	if isSymlink(active) || isSymlink(archive) {
		return vErr("Certificate directory must not be a symlink")
	}
	type move struct{ src, dest string }
	var done []move
	reloadAttempted := false
	defer func() {
		if err == nil {
			return
		}
		for i := len(done) - 1; i >= 0; i-- {
			m := done[i]
			if e := renameNoReplace(m.dest, m.src); e != nil {
				err = fmt.Errorf("%w; restore %s: %v", err, filepath.Base(m.src), e)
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
			names := certDNSNames(cert)
			if disable != (len(cert.IPAddresses) == 0 && allCertificateNamesDisabled(names, disabled) && !certificateInUse(names, used)) {
				continue
			}
			dest := filepath.Join(to, filepath.Base(path))
			if lexists(dest) {
				// A certificate was installed explicitly while this older
				// copy was archived. Keep both and never override the live file.
				if !disable {
					continue
				}
				return vErr("A different paused copy of %s already exists", filepath.Base(path))
			}
			if err := os.MkdirAll(to, 0o700); err != nil {
				return err
			}
			if err := renameNoReplace(path, dest); err != nil {
				return err
			}
			done = append(done, move{path, dest})
		}
		return nil
	}
	if err := moveFiles(archive, active, false); err != nil {
		return err
	}
	if err := moveFiles(active, archive, true); err != nil {
		return err
	}
	if len(done) > 0 {
		reloadAttempted = true
		if rc, _, stderr := d.reloadHAProxy(); !rcOK(rc) {
			return fmt.Errorf("HAProxy could not load the certificate changes: %s", pyx.TruncRunes(strings.TrimSpace(stderr), 350))
		}
	}
	for _, m := range done {
		if filepath.Dir(m.dest) == archive {
			d.retireCertificateExpiry(stem(m.dest))
		}
	}
	return nil
}
