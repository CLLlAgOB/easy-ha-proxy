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
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const ownName = "shop.example.org"

// serverPEM is a certificate with its key, issued in the name of org.
func (f *pauseFixture) serverPEM(org string, notAfter time.Time, names ...string) (cert, key []byte) {
	f.t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.t.Fatal(err)
	}
	issuer := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{Organization: []string{org}}}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), DNSNames: names,
		NotBefore: time.Now().AddDate(0, -3, 0), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, leaf, issuer, &private.PublicKey, private)
	if err != nil {
		f.t.Fatal(err)
	}
	if key, err = keyPEMPKCS8(private); err != nil {
		f.t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), key
}

func (f *pauseFixture) joined(org string, notAfter time.Time, names ...string) []byte {
	cert, key := f.serverPEM(org, notAfter, names...)
	return append(cert, key...)
}

// lineage puts a Certbot lineage on disk and returns the PEM built from it.
func (f *pauseFixture) lineage(name, org string, notAfter time.Time) []byte {
	cert, key := f.serverPEM(org, notAfter, name)
	f.put(filepath.Join(f.leLiveDir(), name, "fullchain.pem"), cert)
	f.put(filepath.Join(f.leLiveDir(), name, "privkey.pem"), key)
	return append(append([]byte{}, cert...), key...)
}

func (f *pauseFixture) upload(data []byte) map[string]any {
	f.t.Helper()
	f.Opts.MaxRequestBytes = 1 << 20
	_, out := f.handleCertsUploadForm(&multipartForm{fields: map[string][]string{"domain": {ownName}},
		files: map[string]uploadedFile{"cert_file": {content: data}}})
	return out
}

func (f *pauseFixture) wantOwn(name string, want bool) {
	f.t.Helper()
	if got := f.isOwnCertificate(name); got != want {
		f.t.Fatalf("%s: own certificate = %v, want %v", name, got, want)
	}
}

func soon() time.Time { return time.Now().AddDate(0, 6, 0) }

func TestAnInstalledCertificateIsMarkedAsTheOperatorsOwn(t *testing.T) {
	f := newPauseFixture(t)
	if out := f.upload(f.joined("Example CA", soon(), ownName)); out["ok"] != true {
		t.Fatalf("upload: %v", out)
	}
	f.wantOwn(ownName, true)
	if status, out := f.handleInternalCertIssue(map[string]any{"domain": "b.example.org"}); status != 200 || out["ok"] != true {
		t.Fatalf("internal: %v", out)
	}
	f.wantOwn("b.example.org", true)

	// Rotation reissues it; it stays the operator's own.
	if status, out := f.handleInternalCARotate(map[string]any{"confirmation": "ROTATE"}); status != 200 {
		t.Fatalf("rotate: %v", out)
	}
	f.wantOwn("b.example.org", true)

	// A PEM replaced any other way is not held by the old mark.
	f.put(f.active(ownName), f.joined("Let's Encrypt", soon(), ownName))
	f.wantOwn(ownName, false)
}

func TestARefusedUploadKeepsTheEarlierMark(t *testing.T) {
	f := newPauseFixture(t)
	first := f.joined("Example CA", soon(), ownName)
	f.upload(first)
	f.Opts.DryRun = false
	f.Opts.HAProxyBin, f.Opts.HAProxyCfg = filepath.Join(f.root, "haproxy"), filepath.Join(f.root, "haproxy.cfg")
	f.put(f.Opts.HAProxyCfg, nil)
	f.put(f.Opts.HAProxyBin, []byte("#!/bin/sh\necho refused >&2\nexit 1\n"))
	if err := os.Chmod(f.Opts.HAProxyBin, 0o700); err != nil {
		t.Fatal(err)
	}
	if out := f.upload(f.joined("Example CA", soon(), ownName)); out["ok"] != false {
		t.Fatalf("a refused upload was reported installed: %v", out)
	}
	f.wantFile(f.active(ownName), first)
	f.wantOwn(ownName, true)
}

func TestCertificatesInstalledEarlierAreMarkedOnlyWhenTheyAreNotLetsEncrypts(t *testing.T) {
	f := newPauseFixture(t)
	f.put(f.active("uploaded.example.org"), f.joined("Example CA", soon(), "uploaded.example.org"))
	f.lineage("uploaded.example.org", "Let's Encrypt", soon())
	f.put(f.active("le.example.org"), f.joined("Let's Encrypt", soon(), "le.example.org"))
	f.put(f.active("staging.example.org"), f.joined("(STAGING) Let's Encrypt", soon(), "staging.example.org"))
	// Another ACME authority: by the live lineage's issuer, and by the archive.
	f.lineage("acme.example.org", "Other ACME", soon())
	f.put(f.active("acme.example.org"), f.joined("Other ACME", soon(), "acme.example.org"))
	old, key := f.serverPEM("Former ACME", soon(), "former.example.org")
	f.lineage("former.example.org", "Other ACME", soon())
	f.put(filepath.Join(f.Opts.LetsEncryptRoot, "archive", "former.example.org", "cert1.pem"), old)
	f.put(f.active("former.example.org"), append(old, key...))
	// Held on a standby already.
	f.put(f.active("standby.example.org"), f.joined("Example CA", soon(), "standby.example.org"))
	if err := f.writePin("standby.example.org", "spare"); err != nil {
		t.Fatal(err)
	}
	// Not names haproxy-certd gives a file; they must not stop the others.
	f.put(filepath.Join(f.Opts.HAProxyCertsDir, "_.pem"), f.joined("Example CA", soon(), "odd.example.org"))
	f.put(filepath.Join(f.Opts.HAProxyCertsDir, "_odd.example.org.pem"), f.joined("Example CA", soon(), "odd.example.org"))
	if got := UnmarkedOwnCertificates(f.Opts); strings.Join(got, ",") != "uploaded.example.org" {
		t.Fatalf("to mark: %q", got)
	}
	if err := MarkOwnCertificates(f.Opts); err != nil {
		t.Fatal(err)
	}
	f.wantOwn("uploaded.example.org", true)
	if got := UnmarkedOwnCertificates(f.Opts); len(got) != 0 {
		t.Fatalf("marked twice: %q", got)
	}
}

func TestIssuingFromLetsEncryptGivesTheNameBack(t *testing.T) {
	f := newPauseFixture(t)
	f.upload(f.joined("Example CA", soon(), ownName))
	f.Opts.DryRun = false
	f.Opts.CertbotBin = filepath.Join(f.root, "certbot")
	run := func(script string) bool {
		f.put(f.Opts.CertbotBin, []byte(script))
		if err := os.Chmod(f.Opts.CertbotBin, 0o700); err != nil {
			t.Fatal(err)
		}
		_, out := f.handleCertsIssue(map[string]any{"domain": ownName})
		return out["ok"] == true
	}
	if run("#!/bin/sh\nexit 1\n") {
		t.Fatal("a failed issuance was reported done")
	}
	f.wantOwn(ownName, true)
	if !run("#!/bin/sh\nexit 0\n") {
		t.Fatal("issuance failed")
	}
	f.wantOwn(ownName, false)
}

func TestAnOwnCertificateCanBeHandedBackToLetsEncrypt(t *testing.T) {
	f := newPauseFixture(t)
	f.upload(f.joined("Example CA", soon(), ownName))
	entry := func() map[string]any { return f.listStandbyCertificates()["domains"].([]any)[0].(map[string]any) }
	if entry()["own_certificate"] != false {
		t.Fatal("nothing to hand back to, yet offered")
	}
	if _, err := f.releaseToLetsEncrypt(ownName); err == nil {
		t.Fatal("handed back to nothing")
	}
	f.lineage(ownName, "Let's Encrypt", time.Now().Add(-time.Hour))
	if entry()["own_certificate"] != false {
		t.Fatal("offered an expired certificate")
	}
	if _, err := f.releaseToLetsEncrypt(ownName); err == nil || !strings.Contains(err.Error(), "not valid today") {
		t.Fatalf("handed back to an expired certificate: %v", err)
	}
	f.wantOwn(ownName, true)
	want := f.lineage(ownName, "Let's Encrypt", soon())
	if entry()["own_certificate"] != true {
		t.Fatal("not offered")
	}
	if out, err := f.releaseToLetsEncrypt(ownName); err != nil || out["restored"] != true {
		t.Fatalf("release: %v %v", out, err)
	}
	f.wantFile(f.active(ownName), want)
	f.wantOwn(ownName, false)
	if entry()["own_certificate"] != false {
		t.Fatal("still held")
	}
}

// An expired lineage behind a valid upload made the panel issue again, over
// the upload, on the next apply.
func TestAnOldLineageDoesNotMakeAnOwnCertificateLookExpired(t *testing.T) {
	f := newPauseFixture(t)
	f.lineage(ownName, "Let's Encrypt", time.Now().Add(-time.Hour))
	f.upload(f.joined("Example CA", soon(), ownName))
	if got := f.certStatusForDomain(ownName)["state"]; got != "ok" {
		t.Fatalf("state %v", got)
	}
	f.put(f.active(ownName), f.joined("Let's Encrypt", soon(), ownName))
	if got := f.certStatusForDomain(ownName)["state"]; got != "expired" {
		t.Fatalf("state of a renewing certificate %v", got)
	}
}

// An apply orders a certificate for a name the one in use lacks, but not over
// the operator's own and not for a site on a standby one.
func TestTheStatusTellsWhatKindOfCertificateIsInUse(t *testing.T) {
	f := newPauseFixture(t)
	kind := func() string {
		s := f.certStatusForDomain(ownName)
		return fmt.Sprint(s["own_certificate"], " ", s["internal_certificate"], " ", s["standby_certificate"])
	}
	f.put(f.active(ownName), f.joined("Let's Encrypt", soon(), ownName))
	if got := kind(); got != "false false false" {
		t.Fatalf("Let's Encrypt: %s", got)
	}
	f.upload(f.joined("Example CA", soon(), ownName))
	if got := kind(); got != "true false false" {
		t.Fatalf("uploaded: %s", got)
	}
	if err := f.writePin(ownName, "spare"); err != nil {
		t.Fatal(err)
	}
	if got := kind(); got != "true false true" {
		t.Fatalf("standby: %s", got)
	}
}

func TestARestoredUploadIsMarkedBeforeThePEMsAreRebuilt(t *testing.T) {
	f := newPauseFixture(t)
	f.Opts.DryRun = false
	f.Opts.PEMsScript = filepath.Join(f.root, "rebuild")
	mark, seen := filepath.Join(f.Opts.CertsAvailableDir, ownName, ownFile), filepath.Join(f.root, "seen")
	f.put(f.Opts.PEMsScript, []byte("#!/bin/sh\ncat '"+mark+"' > '"+seen+"'\n"))
	if err := os.Chmod(f.Opts.PEMsScript, 0o700); err != nil {
		t.Fatal(err)
	}
	f.lineage(ownName, "Let's Encrypt", soon())
	upload := f.joined("Example CA", soon(), ownName)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("active/" + ownName + ".pem")
	_, _ = w.Write(upload)
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if status, out := f.handleCertsRestore(map[string]any{"archive_b64": base64.StdEncoding.EncodeToString(buf.Bytes())}); status != 200 || out["written_files"] != 1 {
		t.Fatalf("restore: %v", out)
	}
	f.wantFile(f.active(ownName), upload)
	f.wantFile(seen, []byte(ownMark(upload)+"\n"))
	f.wantOwn(ownName, true)
}

func TestAnUploadBroughtBackFromTheTrashIsMarked(t *testing.T) {
	f := newPauseFixture(t)
	upload := f.joined("Example CA", soon(), ownName)
	f.put(f.active(ownName), upload)
	id, err := f.trashPut("haproxy_cert", ownName, []string{f.active(ownName)}, "tester", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.trashCommit(id)
	os.Remove(f.active(ownName))
	if _, err := f.restoreTrashItem(id); err != nil {
		t.Fatal(err)
	}
	f.wantFile(f.active(ownName), upload)
	f.wantOwn(ownName, true)
}

func TestTheInstallerReleasesOnlyCertificatesOfTheInternalCA(t *testing.T) {
	f := newPauseFixture(t)
	f.upload(f.joined("Example CA", soon(), ownName))
	if status, out := f.handleInternalCertIssue(map[string]any{"domain": "b.example.org"}); status != 200 || out["ok"] != true {
		t.Fatalf("internal: %v", out)
	}
	if HeldInternalCertificate(f.Opts, ownName) || !HeldInternalCertificate(f.Opts, "b.example.org") {
		t.Fatal("the upload and the internal certificate are not told apart")
	}
	if err := ReleaseOwnCertificate(f.Opts, "b.example.org"); err != nil {
		t.Fatal(err)
	}
	f.wantOwn("b.example.org", false)
	if HeldInternalCertificate(f.Opts, "b.example.org") {
		t.Fatal("released, yet held")
	}
}
