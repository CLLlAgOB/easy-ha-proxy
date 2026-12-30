package certd

import (
	"archive/zip"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

const refusedOne = "aa11111111111111111111111111111111111111111111111111111111111111"
const refusedTwo = "bb22222222222222222222222222222222222222222222222222222222222222"

func (f *pauseFixture) importForm(data []byte, domain string) *multipartForm {
	f.Opts.MaxRequestBytes = 1 << 20
	return &multipartForm{fields: map[string][]string{"domain": {domain}}, files: map[string]uploadedFile{"file": {content: data}}}
}

// *.example.org and example.org share one file name, and a wildcard does not
// cover the apex: the import took the site's only certificate away.
func TestAnImportWithoutADomainNeverDropsANameInUse(t *testing.T) {
	f := newPauseFixture(t)
	apex := f.joined("Example CA", soon(), "example.org")
	f.put(f.active("example.org"), apex)
	wildcard := f.joined("Example CA", soon(), "*.example.org")
	for _, domain := range []string{"", "*.example.org"} {
		_, seen := f.handleCertsInspectForm(f.importForm(wildcard, domain))
		problems, _ := seen["problems"].([]string)
		if actions := seen["actions"].([]string); len(actions) != 0 || len(problems) == 0 || problems[0] != wouldDropNames+" example.org" {
			t.Fatalf("inspect %q: %v %v", domain, actions, problems)
		}
		if status, out := f.handleCertsImportForm(f.importForm(wildcard, domain)); status != 400 || out["error"] != wouldDropNames+" example.org" {
			t.Fatalf("import %q: %d %v", domain, status, out)
		}
		f.wantFile(f.active("example.org"), apex)
	}
	if status, out := f.handleCertsUploadForm(&multipartForm{files: map[string]uploadedFile{"cert_file": {content: wildcard}}}); status != 400 || out["ok"] != false {
		t.Fatalf("upload: %d %v", status, out)
	}
	f.wantFile(f.active("example.org"), apex)

	// With the domain entered it is installed beside the apex.
	if status, out := f.handleCertsImportForm(f.importForm(wildcard, "app.example.org")); status != 200 || out["ok"] != true {
		t.Fatalf("import for a named domain: %d %v", status, out)
	}
	f.wantFile(f.active("example.org"), apex)
	// A certificate that covers everything the old one did needs no domain.
	// The common name of a self-made one is often no host name at all.
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	self := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Office gateway"}, DNSNames: []string{"example.org"}, NotAfter: soon()}
	der, err := x509.CreateCertificate(rand.Reader, self, self, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	f.put(f.active("example.org"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	both := f.joined("Another CA", soon(), "example.org", "www.example.org")
	if status, out := f.handleCertsImportForm(f.importForm(both, "")); status != 200 || out["ok"] != true {
		t.Fatalf("renewal: %d %v", status, out)
	}
}

func TestADeliveryTargetMayNameOneOfTwoLineages(t *testing.T) {
	f := newPauseFixture(t)
	for _, name := range []string{ownName + "-ecdsa", ownName + "-rsa"} {
		cert, key := f.serverPEM("Let's Encrypt", soon(), ownName)
		f.put(filepath.Join(f.leLiveDir(), name, "fullchain.pem"), cert)
		f.put(filepath.Join(f.leLiveDir(), name, "privkey.pem"), key)
	}
	for _, name := range []string{ownName + "-ecdsa", ownName + "-rsa"} {
		if got := filepath.Base(f.lineageCovering([]string{name})); got != name {
			t.Fatalf("%s is sent from %q", name, got)
		}
	}
	save := func(domain string) error {
		_, err := f.saveCertDelivery(map[string]any{"name": "mail", "domains": []any{domain}, "host": "192.0.2.10", "user": "certs", "remote_path": "/srv/cert.pfx"})
		return err
	}
	if err := save(ownName + "-rsa"); err != nil {
		t.Fatal(err)
	}
	// A lineage that does not hold its own name can never be delivered.
	cert, _ := f.serverPEM("Let's Encrypt", soon(), "www.example.net")
	f.put(filepath.Join(f.leLiveDir(), "example.net", "fullchain.pem"), cert)
	if err := save("example.net"); err == nil {
		t.Fatal("saved a target that nothing covers")
	}
}

// certbotLineage puts a lineage on disk the way Certbot does.
func (f *pauseFixture) certbotLineage(name, authenticator string, version string) {
	f.t.Helper()
	cert, key := f.serverPEM("Let's Encrypt", soon(), name)
	root := f.Opts.LetsEncryptRoot
	conf := "archive_dir = " + root + "/archive/" + name + "\n"
	if err := os.MkdirAll(filepath.Join(root, "live", name), 0o700); err != nil {
		f.t.Fatal(err)
	}
	for kind, data := range map[string][]byte{"cert": cert, "chain": []byte("chain"), "fullchain": cert, "privkey": key} {
		live := filepath.Join(root, "live", name, kind+".pem")
		f.put(filepath.Join(root, "archive", name, kind+version+".pem"), data)
		if err := os.Symlink("../../archive/"+name+"/"+kind+version+".pem", live); err != nil {
			f.t.Fatal(err)
		}
		conf += kind + " = " + live + "\n"
	}
	f.put(filepath.Join(root, "renewal", name+".conf"), []byte(conf+"[renewalparams]\nauthenticator = "+authenticator+"\n"))
}

func (f *pauseFixture) wantLinks(name, version string) {
	f.t.Helper()
	for _, kind := range []string{"cert", "chain", "fullchain", "privkey"} {
		got, err := os.Readlink(filepath.Join(f.leLiveDir(), name, kind+".pem"))
		if want := "../../archive/" + name + "/" + kind + version + ".pem"; err != nil || got != want {
			f.t.Fatalf("live %s link = %q, %v", kind, got, err)
		}
	}
}

func (f *pauseFixture) backupZIP() []byte {
	f.t.Helper()
	status, out := f.handleCertsBackup(nil)
	raw, err := base64.StdEncoding.DecodeString(out["archive_b64"].(string))
	if status != 200 || err != nil {
		f.t.Fatalf("backup: %d %v", status, err)
	}
	return raw
}

func (f *pauseFixture) restoreZIP(raw []byte) (map[string]any, []string) {
	f.t.Helper()
	status, out := f.handleCertsRestore(map[string]any{"archive_b64": base64.StdEncoding.EncodeToString(raw)})
	if status != 200 {
		f.t.Fatalf("restore: %d %v", status, out)
	}
	return out, out["warnings"].([]string)
}

// rewriteZIP copies the archive with some entries replaced, or left out when
// the new content is nil.
func rewriteZIP(t *testing.T, raw []byte, change map[string][]byte) []byte {
	t.Helper()
	in, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	out := zip.NewWriter(&buf)
	for _, entry := range in.File {
		data, err := readZipBounded(entry, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		if replaced, ok := change[entry.Name]; ok {
			if data = replaced; data == nil {
				continue
			}
		}
		w, _ := out.Create(entry.Name)
		_, _ = w.Write(data)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestACertificateZIPRestoresLineagesThatCanRenew(t *testing.T) {
	f := newPauseFixture(t)
	f.Opts.MTLSDir = filepath.Join(f.root, "mtls")
	f.certbotLineage(ownName, "dns-route53", "3")
	binding := filepath.Join(f.Opts.LetsEncryptRoot, "easy-ha-proxy-dns", ownName+".json")
	f.put(binding, []byte(`{"profile": "aws-main"}`))
	raw := f.backupZIP()

	wipe := func() {
		if err := os.RemoveAll(f.Opts.LetsEncryptRoot); err != nil {
			t.Fatal(err)
		}
	}
	wipe()
	if out, warnings := f.restoreZIP(raw); out["ok"] != true || len(warnings) != 0 || !strings.Contains(out["message"].(string), restoreNotInZIP) {
		t.Fatalf("restore: %v", out)
	}
	f.wantLinks(ownName, "3")
	f.wantFile(binding, []byte(`{"profile": "aws-main"}`))
	// Over an existing lineage nothing changes.
	f.restoreZIP(raw)
	f.wantLinks(ownName, "3")

	wipe()
	_, warnings := f.restoreZIP(rewriteZIP(t, raw, map[string][]byte{"le/archive/" + ownName + "/chain3.pem": nil,
		"le/easy-ha-proxy-dns/" + ownName + ".json": []byte(`{"profile": "../other"}`)}))
	if want := []string{restoreCannotRenew + " " + ownName, restoreRefusedRenewal + " " + ownName}; !slices.Equal(warnings, want) {
		t.Fatalf("warnings: %q", warnings)
	}
	f.wantFile(binding, nil)
}

// Certbot refuses to delete a lineage without a renewal file, and to issue it
// again while live/ and archive/ exist.
func TestALineageWithoutARenewalFileCanBeDeleted(t *testing.T) {
	f := newPauseFixture(t)
	ran := filepath.Join(f.root, "ran")
	f.Opts.CertbotBin = filepath.Join(f.root, "certbot")
	f.put(f.Opts.CertbotBin, []byte("#!/bin/sh\necho \"$@\" >>'"+ran+"'\nexit 1\n"))
	if err := os.Chmod(f.Opts.CertbotBin, 0o700); err != nil {
		t.Fatal(err)
	}
	remove := func() map[string]any {
		_, out := f.handleDeleteLE(map[string]any{"lineage": ownName})
		return out
	}
	f.certbotLineage(ownName, "standalone", "1")
	f.certbotLineage("other.example.org", "standalone", "1")
	if out := remove(); out["ok"] != false || !exists(ran) || len(f.trashItems()) != 0 {
		t.Fatalf("a lineage with a renewal file is not left to certbot: %v", out)
	}
	_ = os.Remove(ran)
	if err := os.Remove(filepath.Join(f.Opts.LetsEncryptRoot, "renewal", ownName+".conf")); err != nil {
		t.Fatal(err)
	}
	out := remove()
	if out["ok"] != true || exists(ran) {
		t.Fatalf("delete: %v", out)
	}
	for _, dir := range []string{"live", "archive"} {
		if lexists(filepath.Join(f.Opts.LetsEncryptRoot, dir, ownName)) {
			t.Fatalf("%s/ is still there", dir)
		}
	}
	f.wantLinks("other.example.org", "1")
	if items := f.trashItems(); len(items) != 1 || filepath.Base(items[0]) != out["trash_id"] {
		t.Fatalf("trash %v, answer %v", items, out["trash_id"])
	}
	if _, err := f.restoreTrashItem(out["trash_id"].(string)); err != nil {
		t.Fatal(err)
	}
	f.wantLinks(ownName, "1")
}

func TestRenewalPutsBackTheLinksAnOlderRestoreLost(t *testing.T) {
	f := newPauseFixture(t)
	f.certbotLineage(ownName, "standalone", "1")
	live := filepath.Join(f.leLiveDir(), ownName)
	for _, path := range globSorted(filepath.Join(live, "*.pem")) {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(path)
		f.put(path, data)
	}
	f.Opts.CertbotBin = filepath.Join(f.root, "certbot")
	f.put(f.Opts.CertbotBin, []byte("#!/bin/sh\ntest -L '"+live+"/cert.pem'\n"))
	if err := os.Chmod(f.Opts.CertbotBin, 0o700); err != nil {
		t.Fatal(err)
	}
	if rc := RenewCertificates(f.Opts); rc != 0 {
		t.Fatalf("rc %d", rc)
	}
	f.wantLinks(ownName, "1")
}

// A refused client certificate must stay refused on the gateway the ZIP is
// restored on, and a restore must not accept one refused there.
func TestARestoreOnlyAddsRefusedClientCertificates(t *testing.T) {
	f := newPauseFixture(t)
	f.Opts.MTLSDir = filepath.Join(f.root, "mtls")
	list := filepath.Join(f.Opts.MTLSDir, mtlsRevokedName)
	f.put(filepath.Join(f.Opts.CARootDir, "external", "corp.pem"), []byte("corp"))
	refused := func() []string {
		got, err := f.loadRevokedFingerprints()
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	empty := f.backupZIP()
	if _, warnings := f.restoreZIP(empty); len(warnings) != 0 || len(refused()) != 0 {
		t.Fatalf("an empty list: %q %v", warnings, refused())
	}
	f.put(list, []byte(mtlsEmptyMarker+refusedOne+"\n"))
	raw := f.backupZIP()
	if err := os.RemoveAll(f.Opts.MTLSDir); err != nil {
		t.Fatal(err)
	}
	f.restoreZIP(raw)
	if got := refused(); !reflect.DeepEqual(got, []string{refusedOne}) {
		t.Fatalf("a new gateway refuses %v", got)
	}
	f.put(list, []byte(mtlsEmptyMarker+refusedTwo)) // no newline at the end
	f.restoreZIP(empty)
	f.restoreZIP(raw)
	if got := refused(); !reflect.DeepEqual(got, []string{refusedTwo, refusedOne}) {
		t.Fatalf("a gateway with its own list refuses %v", got)
	}
	_, warnings := f.restoreZIP(rewriteZIP(t, raw, map[string][]byte{"mtls/revoked.list": nil}))
	if !slices.Equal(warnings, []string{restoreNoRevokedList}) {
		t.Fatalf("a ZIP of an older release: %q", warnings)
	}
	_ = os.RemoveAll(f.Opts.MTLSDir)
	f.put(f.Opts.MTLSDir, []byte("in the way"))
	if out, warnings := f.restoreZIP(raw); out["ok"] != false || !slices.Equal(warnings, []string{restoreRevokedFailed}) {
		t.Fatalf("a list that cannot be written: %v %q", out["ok"], warnings)
	}
}

func (f *pauseFixture) standbyRow(name string) map[string]any {
	for _, item := range f.listStandbyCertificates()["domains"].([]any) {
		if row := item.(map[string]any); row["domain"] == name {
			return row
		}
	}
	return nil
}

func (f *pauseFixture) slotRow(name, slot string) map[string]any {
	for _, item := range f.standbyRow(name)["standbys"].([]any) {
		if row := item.(map[string]any); row["slot"] == slot {
			return row
		}
	}
	return nil
}

func TestPuttingTwoCertificatesAwayKeepsBoth(t *testing.T) {
	f := newPauseFixture(t)
	f.put(f.active(ownName), f.joined("Let's Encrypt", soon(), ownName))
	first, second := f.joined("Example CA", soon(), ownName), f.joined("Example CA", soon(), "*.example.org")
	for _, c := range []struct {
		name, slot string
		data       []byte
	}{{"a.example.org", "imported", first}, {"b.example.org", "imported-2", second}} {
		f.put(f.active(c.name), c.data)
		if out, err := f.adoptDeployedAsStandby(c.name, "imported", "tester"); err != nil || out["ok"] != true || out["slot"] != c.slot {
			t.Fatalf("%s: %v %v", c.name, out, err)
		}
		f.wantFile(f.active(c.name), nil)
	}
	holder := filepath.Join(f.Opts.CertsAvailableDir, ownName)
	f.wantFile(filepath.Join(holder, "imported.pem"), first)
	f.wantFile(filepath.Join(holder, "imported-2.pem"), second)
}

func TestARenewedStandbyIsNotShownAsServedUntilItIs(t *testing.T) {
	f := newPauseFixture(t)
	f.put(f.active(ownName), f.lineage(ownName, "Let's Encrypt", soon()))
	old, renewed := f.joined("Example CA", time.Now().AddDate(0, 0, 5), ownName), f.joined("Example CA", soon(), ownName)
	store := func(data []byte) map[string]any {
		out, err := f.storeStandbyCertificate(ownName, "other-ca", data, "tester")
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if out := store(old); out["not_in_service"] != false || out["replaced"] != false {
		t.Fatalf("the first: %v", out)
	}
	if _, err := f.activateStandbyCertificate(ownName, "other-ca"); err != nil {
		t.Fatal(err)
	}
	if f.slotRow(ownName, "other-ca")["in_service"] != true || f.standbyHint(ownName) != "" {
		t.Fatal("the served standby is not shown as such")
	}
	if out := store(old); out["not_in_service"] != false || out["replaced"] != false || len(f.trashItems()) != 0 {
		t.Fatalf("the same again: %v", out)
	}
	if out := store(renewed); out["not_in_service"] != true || out["replaced"] != true {
		t.Fatalf("the renewed one: %v", out)
	}
	f.wantFile(f.active(ownName), old)
	if f.slotRow(ownName, "other-ca")["in_service"] != false || f.standbyHint(ownName) == "" {
		t.Fatal("shown in service while the old one is served")
	}
	items := f.trashItems()
	if len(items) != 1 {
		t.Fatalf("the replaced key is not in the trash: %v", items)
	}
	f.wantFile(filepath.Join(items[0], "0"), old)
	if _, err := f.activateStandbyCertificate(ownName, "other-ca"); err != nil {
		t.Fatal(err)
	}
	f.wantFile(f.active(ownName), renewed)
	if f.slotRow(ownName, "other-ca")["in_service"] != true {
		t.Fatal("not shown in service")
	}
}

func TestAHeldNameCannotLoseItsReleaseButton(t *testing.T) {
	f := newPauseFixture(t)
	f.put(f.active(ownName), f.lineage(ownName, "Let's Encrypt", soon()))
	spare := f.joined("Example CA", soon(), ownName)
	if _, err := f.storeStandbyCertificate(ownName, "other-ca", spare, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := f.activateStandbyCertificate(ownName, "other-ca"); err != nil {
		t.Fatal(err)
	}
	remove := func() map[string]any {
		_, out := f.handleDeleteHAProxy(map[string]any{"path": f.active(ownName)})
		return out
	}
	if out := remove(); out["ok"] != false || !strings.Contains(out["error"].(string), "held on a standby") {
		t.Fatalf("delete while held: %v", out)
	}
	f.wantFile(f.active(ownName), spare)

	// An older release allowed the deletion: the hold must be on the page.
	f.put(filepath.Join(f.Opts.CertsAvailableDir, "paused.example.org", pinFile), []byte("other-ca\n"))
	f.put(f.archived("paused.example.org"), spare)
	if err := os.Remove(f.active(ownName)); err != nil {
		t.Fatal(err)
	}
	row := f.standbyRow(ownName)
	if row == nil || row["not_deployed"] != true || row["pinned"] != "other-ca" || len(row["standbys"].([]any)) != 1 {
		t.Fatalf("row %v", row)
	}
	if row := f.standbyRow("paused.example.org"); row != nil {
		t.Fatalf("a paused site is listed as missing: %v", row)
	}
	if out, err := f.releaseToLetsEncrypt(ownName); err != nil || out["ok"] != true || f.readPin(ownName) != "" {
		t.Fatalf("release: %v %v", out, err)
	}
	f.put(f.active(ownName), spare)
	if out := remove(); out["ok"] != true {
		t.Fatalf("delete after the release: %v", out)
	}
}

// The operator's own certificate has no other copy on the gateway: the switch
// must not be the end of it.
func TestASwitchKeepsTheCertificateItReplaces(t *testing.T) {
	previous := func(f *pauseFixture, slot string) string {
		return filepath.Join(f.Opts.CertsAvailableDir, ownName, slot+".pem")
	}
	start := func(t *testing.T) (f *pauseFixture, spare []byte) {
		f = newPauseFixture(t)
		spare = f.joined("Other CA", soon(), ownName)
		if _, err := f.storeStandbyCertificate(ownName, "other-ca", spare, ""); err != nil {
			t.Fatal(err)
		}
		return f, spare
	}
	activate := func(f *pauseFixture, slot string, ok bool) {
		f.t.Helper()
		if out, err := f.activateStandbyCertificate(ownName, slot); err != nil || out["ok"] != ok {
			f.t.Fatalf("activate %s: %v %v", slot, out, err)
		}
	}
	for name, lineage := range map[string]bool{"no lineage": false, "an older lineage": true} {
		t.Run(name, func(t *testing.T) {
			f, spare := start(t)
			if lineage {
				f.lineage(ownName, "Let's Encrypt", soon())
			}
			own := f.joined("Example CA", soon(), ownName)
			f.upload(own)
			activate(f, "other-ca", true)
			f.wantFile(f.active(ownName), spare)
			f.wantFile(previous(f, "previous"), own)
			// There and back again adds nothing.
			activate(f, "previous", true)
			f.wantFile(f.active(ownName), own)
			activate(f, "other-ca", true)
			f.wantFile(previous(f, "previous-2"), nil)
		})
	}
	t.Run("Certbot has the replaced one", func(t *testing.T) {
		f, _ := start(t)
		f.put(f.active(ownName), f.lineage(ownName, "Let's Encrypt", soon()))
		activate(f, "other-ca", true)
		f.wantFile(previous(f, "previous"), nil)
	})
	refused := func(t *testing.T, first string) (f *pauseFixture, own, spare []byte) {
		f, spare = start(t)
		own = f.joined("Example CA", soon(), ownName)
		f.upload(own)
		f.Opts.DryRun = false
		f.Opts.HAProxyBin, f.Opts.HAProxyCfg = filepath.Join(f.root, "haproxy"), filepath.Join(f.root, "haproxy.cfg")
		f.put(f.Opts.HAProxyCfg, nil)
		f.put(f.Opts.HAProxyBin, []byte("#!/bin/sh\n"+first+"\necho refused >&2\nexit 1\n"))
		if err := os.Chmod(f.Opts.HAProxyBin, 0o700); err != nil {
			t.Fatal(err)
		}
		activate(f, "other-ca", false)
		return f, own, spare
	}
	t.Run("a refused switch leaves no copy", func(t *testing.T) {
		f, own, _ := refused(t, "")
		f.wantFile(f.active(ownName), own)
		f.wantFile(previous(f, "previous"), nil)
	})
	t.Run("the copy stays when the old one cannot be put back", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root writes to a read-only directory")
		}
		f, own, spare := refused(t, `chmod 555 "$(dirname "$0")/active"`)
		if err := os.Chmod(f.Opts.HAProxyCertsDir, 0o700); err != nil {
			t.Fatal(err)
		}
		f.wantFile(f.active(ownName), spare)
		f.wantFile(previous(f, "previous"), own)
	})
}

// The operator put the name on a standby after the backup was made, usually
// because the certificate in it was running out.
func TestARestoreLeavesAHeldNameAlone(t *testing.T) {
	for _, paused := range []bool{false, true} {
		f := newPauseFixture(t)
		f.put(f.active(ownName), f.joined("Let's Encrypt", soon(), ownName))
		other := f.joined("Example CA", soon(), "other.example.org")
		f.put(f.active("other.example.org"), other)
		raw := f.backupZIP()
		spare := f.joined("Example CA", soon(), ownName)
		if _, err := f.storeStandbyCertificate(ownName, "other-ca", spare, ""); err != nil {
			t.Fatal(err)
		}
		if _, err := f.activateStandbyCertificate(ownName, "other-ca"); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(f.active("other.example.org"))
		served := f.active(ownName)
		if paused {
			f.put(f.archived(ownName), spare)
			_ = os.Remove(served)
			served = f.archived(ownName)
		}
		if _, warnings := f.restoreZIP(raw); !slices.Contains(warnings, restoreHeldKept+" "+ownName) {
			t.Fatalf("warnings %q", warnings)
		}
		f.wantFile(served, spare)
		if paused {
			f.wantFile(f.active(ownName), nil)
		}
		f.wantFile(f.active("other.example.org"), other)
		if f.readPin(ownName) != "other-ca" {
			t.Fatal("the hold is gone")
		}
		// A ZIP made since the switch has the served one: nothing to report.
		if _, warnings := f.restoreZIP(f.backupZIP()); slices.Contains(warnings, restoreHeldKept+" "+ownName) {
			t.Fatalf("warnings %q", warnings)
		}
	}
}

// Such a name cannot be handed back, so the hold would block the deletion for
// good.
func TestAHoldGoesWithTheFileWhenThereIsNothingToHandBackTo(t *testing.T) {
	for name, prepare := range map[string]func(*pauseFixture){
		"missing": func(*pauseFixture) {},
		"expired": func(f *pauseFixture) { f.lineage(ownName, "Let's Encrypt", time.Now().AddDate(0, 0, -1)) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newPauseFixture(t)
			prepare(f)
			spare := f.joined("Example CA", soon(), ownName)
			f.put(f.active(ownName), spare)
			if _, err := f.storeStandbyCertificate(ownName, "other-ca", spare, ""); err != nil {
				t.Fatal(err)
			}
			if _, err := f.activateStandbyCertificate(ownName, "other-ca"); err != nil {
				t.Fatal(err)
			}
			_, out := f.handleDeleteHAProxy(map[string]any{"path": f.active(ownName)})
			if out["ok"] != true || f.readPin(ownName) != "" || len(f.trashItems()) != 1 {
				t.Fatalf("delete: %v, held on %q", out, f.readPin(ownName))
			}
			f.wantFile(f.active(ownName), nil)
			f.wantFile(filepath.Join(f.Opts.CertsAvailableDir, ownName, "other-ca.pem"), spare)
		})
	}
}
