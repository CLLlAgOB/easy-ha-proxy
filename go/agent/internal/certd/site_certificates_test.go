package certd

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/alerts"
)

type expiryRecorder struct{ observations map[string]alerts.Observation }

func (r expiryRecorder) Enabled() bool { return true }
func (r expiryRecorder) ActiveSubjects(context.Context, string) []string {
	return []string{"removed.example.test"}
}
func (r expiryRecorder) Observe(_ context.Context, observation alerts.Observation) bool {
	r.observations[observation.Subject] = observation
	return true
}

func TestSiteCertificateLifecycleProtectsPublishedSitesAndStopsOrphanAlerts(t *testing.T) {
	root := t.TempDir()
	d := NewDaemon(Options{
		ConfigYAML: filepath.Join(root, "vars.yml"), AppliedWebsites: filepath.Join(root, "applied.yml"),
		HAProxyCertsDir: filepath.Join(root, "active"), CertsAvailableDir: filepath.Join(root, "available"),
		LetsEncryptRoot: filepath.Join(root, "le"), DryRun: true,
	})
	recorder := expiryRecorder{observations: map[string]alerts.Observation{}}
	d.alertsClient = recorder
	put := func(path string, data []byte) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cert := func(names ...string) []byte {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: names,
			NotBefore: time.Now().AddDate(0, -1, 0), NotAfter: time.Now().Add(-time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	a, b := "a.example.test", "b.example.test"
	singlePath := filepath.Join(d.Opts.HAProxyCertsDir, a+".pem")
	sharedPath := filepath.Join(d.Opts.HAProxyCertsDir, "shared.pem")
	archivePath := filepath.Join(d.disabledCertificateDir(), a+".pem")
	singleRenew := filepath.Join(d.Opts.LetsEncryptRoot, "renewal", a+".conf")
	sharedRenew := filepath.Join(d.Opts.LetsEncryptRoot, "renewal", "shared.conf")
	originalRenewal := "[renewalparams]\nversion = fixture\n"
	put(d.Opts.ConfigYAML, []byte("admin_domain: ha.example.test\n"))
	put(singlePath, cert(a))
	put(sharedPath, cert(a, b))
	put(singleRenew, []byte(originalRenewal))
	put(sharedRenew, []byte(originalRenewal))
	put(filepath.Join(d.Opts.LetsEncryptRoot, "live", a, "cert.pem"), cert(a))
	put(filepath.Join(d.Opts.LetsEncryptRoot, "live", "shared", "cert.pem"), cert(a, b))
	websites := filepath.Join(root, "websites.yml")
	put(websites, []byte("sites:\n- domain: "+a+"\n  paused: true\n  certificate_disabled: true\n- domain: "+b+"\n"))
	put(d.Opts.AppliedWebsites, []byte("sites:\n- domain: "+a+"\n- domain: "+b+"\n"))
	sync := func() {
		t.Helper()
		result, err := d.syncRenewalPauses(nil)
		if err != nil || result["ok"] != true {
			t.Fatalf("sync returned %v, %v", result, err)
		}
	}
	checkRenewal := func(path string, paused bool) {
		t.Helper()
		content, err := os.ReadFile(path)
		if err != nil || strings.Contains(string(content), "autorenew = False") != paused {
			t.Fatalf("wrong renewal state for %s: %q, %v", path, content, err)
		}
	}
	sync()
	if !isFile(singlePath) {
		t.Fatal("removed the certificate before the running site's configuration was confirmed")
	}
	checkRenewal(singleRenew, false)

	put(d.Opts.AppliedWebsites, []byte("sites:\n- domain: "+a+"\n  paused: true\n- domain: "+b+"\n"))
	sync()
	if isFile(singlePath) || !isFile(archivePath) || !isFile(sharedPath) {
		t.Fatal("the exclusive certificate was not paused separately from the shared one")
	}
	checkRenewal(singleRenew, true)
	checkRenewal(sharedRenew, false)
	d.expiryScan()
	if !recorder.observations[a].Retired || !recorder.observations["removed.example.test"].Retired ||
		recorder.observations["shared"].Active == nil || !*recorder.observations["shared"].Active {
		t.Fatalf("unexpected expiry alerts: %+v", recorder.observations)
	}

	// Deleting the site preserves an explicit pause after the applied route is removed.
	put(websites, []byte("sites:\n- domain: "+b+"\ndisabled_site_certificates:\n- "+a+"\n"))
	put(d.Opts.AppliedWebsites, []byte("sites:\n- domain: "+b+"\n"))
	sync()
	checkRenewal(singleRenew, true)

	// Publishing the domain again restores its PEM before validating the candidate.
	put(websites, []byte("sites:\n- domain: "+a+"\n- domain: "+b+"\ndisabled_site_certificates:\n- "+a+"\n"))
	sync()
	if !isFile(singlePath) || isFile(archivePath) {
		t.Fatal("the published site did not recover the archived certificate")
	}
	checkRenewal(singleRenew, false)
}

func TestRenewalPausePreservesOperatorSettings(t *testing.T) {
	const originallyEnabled = "[renewalparams]\nautorenew = True\nkey_type = ecdsa\n"
	pause := renewalTextWithPause(originallyEnabled, true)
	if strings.Count(pause, "\nautorenew") != 1 || !strings.Contains(pause, "\nautorenew = False\n") {
		t.Fatalf("unexpected renewal file: %q", pause)
	}
	if got := renewalTextWithPause(pause, false); got != originallyEnabled {
		t.Fatalf("resume changed operator settings: %q", got)
	}
	const independentlyDisabled = "[renewalparams]\nautorenew = False\n"
	if got := renewalTextWithPause(renewalTextWithPause(independentlyDisabled, true), false); got != independentlyDisabled {
		t.Fatalf("overrode an independent pause: %q", got)
	}
}
