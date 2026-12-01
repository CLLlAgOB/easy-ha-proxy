package certd

import (
	"archive/zip"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	pauseA = "a.example.test"
	pauseB = "b.example.test"
)

type pauseFixture struct {
	*Daemon
	t    *testing.T
	root string
}

func newPauseFixture(t *testing.T) *pauseFixture {
	t.Helper()
	root := t.TempDir()
	d := NewDaemon(Options{
		ConfigYAML: filepath.Join(root, "vars.yml"), AppliedWebsites: filepath.Join(root, "applied.yml"),
		AppliedVars:     filepath.Join(root, "applied-vars.yml"),
		HAProxyCertsDir: filepath.Join(root, "active"), CertsAvailableDir: filepath.Join(root, "available"),
		LetsEncryptRoot: filepath.Join(root, "le"), CARootDir: filepath.Join(root, "ca"),
		TrashDir: filepath.Join(root, "trash"), DeliveryDir: filepath.Join(root, "delivery"), DryRun: true,
		MaxArchiveBytes: 1 << 20, MaxArchiveExpanded: 1 << 20, MaxArchiveFiles: 100, MaxCompressionRatio: 1000,
	})
	f := &pauseFixture{Daemon: d, t: t, root: root}
	f.put(d.Opts.ConfigYAML, []byte("admin_domain: ha.example.test\n"))
	return f
}

func (f *pauseFixture) put(path string, data []byte) {
	f.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		f.t.Fatal(err)
	}
}

// sites writes the same document as the draft and the applied one.
func (f *pauseFixture) sites(doc string) {
	f.put(filepath.Join(f.root, "websites.yml"), []byte(doc))
	f.put(f.Opts.AppliedWebsites, []byte(doc))
}

func (f *pauseFixture) cert(notAfter time.Time, names ...string) []byte {
	f.t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), DNSNames: names,
		NotBefore: time.Now().AddDate(0, -3, 0), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, &key.PublicKey, key)
	if err != nil {
		f.t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func (f *pauseFixture) active(name string) string {
	return filepath.Join(f.Opts.HAProxyCertsDir, name+".pem")
}

func (f *pauseFixture) archived(name string) string {
	return filepath.Join(f.disabledCertificateDir(), name+".pem")
}

func (f *pauseFixture) wantFile(path string, want []byte) {
	f.t.Helper()
	got, err := os.ReadFile(path)
	if want == nil {
		if !os.IsNotExist(err) {
			f.t.Fatalf("%s should not exist (%v)", path, err)
		}
		return
	}
	if err != nil || !bytes.Equal(got, want) {
		f.t.Fatalf("%s does not hold the expected copy: %v", path, err)
	}
}

func (f *pauseFixture) wantNoLeftovers() {
	f.t.Helper()
	for _, dir := range []string{f.Opts.HAProxyCertsDir, f.disabledCertificateDir()} {
		if left, _ := filepath.Glob(filepath.Join(dir, ".replaced-*")); len(left) > 0 {
			f.t.Fatalf("copies left aside: %v", left)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(f.Opts.TrashDir, ".pending-*")); len(left) > 0 {
		f.t.Fatalf("unfinished trash items: %v", left)
	}
}

func (f *pauseFixture) trashItems() []string {
	items, _ := filepath.Glob(filepath.Join(f.Opts.TrashDir, "[0-9]*"))
	return items
}

func warningsOf(result map[string]any) []string {
	out, _ := result["site_certificate_warnings"].([]string)
	return out
}

func TestRenewalPauseCountsOnlyOtherOwners(t *testing.T) {
	www, wild := "www."+pauseA, "*.example.test"
	site := func(domain, rest string) string { return "- {domain: " + domain + rest + "}\n" }
	ownAlias := site(pauseA, ", cert_renewal_paused: true, alt_names: ["+www+"]")
	for _, tc := range []struct {
		name, sites, vars, delivery string
		names                       []string
		want                        bool
	}{
		{name: "the site's own alias", sites: ownAlias, names: []string{pauseA, www}, want: true},
		{name: "shared with an active site", sites: ownAlias + site(pauseB, ""), names: []string{pauseA, pauseB}},
		{name: "another site's alias", sites: ownAlias + site(pauseB, ", alt_names: [c.example.test]"),
			names: []string{pauseA, "c.example.test"}},
		{name: "a wildcard for an active site", sites: ownAlias + site(pauseB, ""), names: []string{pauseA, wild}},
		{name: "a portal", sites: ownAlias, vars: "authelia_extra_domains: [{portal: aut.other.test}]\n",
			names: []string{pauseA, "aut.other.test"}},
		{name: "certbot_domains", sites: ownAlias, vars: "certbot_domains: [extra.example.test]\n",
			names: []string{pauseA, "extra.example.test"}},
		{name: "a delivery of the alias", sites: ownAlias, delivery: `{"domains": ["` + www + `"]}`, names: []string{pauseA, www}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPauseFixture(t)
			f.put(f.Opts.ConfigYAML, []byte("admin_domain: ha.other.test\n"+tc.vars))
			f.sites("sites:\n" + tc.sites)
			if tc.delivery != "" {
				f.put(filepath.Join(f.Opts.DeliveryDir, "one.json"), []byte(tc.delivery))
			}
			conf := filepath.Join(f.Opts.LetsEncryptRoot, "renewal", pauseA+".conf")
			// A pause written before the update has to survive it.
			for _, before := range []string{"[renewalparams]\nkey_type = ecdsa\n",
				renewalTextWithPause("[renewalparams]\nkey_type = ecdsa\n", true)} {
				f.put(conf, []byte(before))
				f.put(filepath.Join(f.Opts.LetsEncryptRoot, "live", pauseA, "cert.pem"), f.cert(time.Now().Add(time.Hour), tc.names...))
				if _, err := f.syncRenewalPauses([]string{pauseA}); err != nil {
					t.Fatal(err)
				}
				text, _ := os.ReadFile(conf)
				if got := strings.Contains(string(text), "autorenew = False"); got != tc.want {
					t.Fatalf("paused = %v, want %v:\n%s", got, tc.want, text)
				}
			}
		})
	}
}

const disabledAPublishedB = "sites:\n- {domain: " + pauseA + ", paused: true, certificate_disabled: true}\n- {domain: " + pauseB + "}\n"

func TestDuplicatePausedCopiesAreSettled(t *testing.T) {
	soon, later, past := time.Now().Add(24*time.Hour), time.Now().Add(720*time.Hour), time.Now().Add(-time.Hour)
	for _, tc := range []struct {
		name             string
		active, archived time.Time
		activeWins, same bool
	}{
		{name: "equal copies", active: soon, same: true},
		{name: "the active copy is newer", active: later, archived: soon, activeWins: true},
		{name: "the stored copy is newer", active: soon, archived: later},
		{name: "an expired active copy", active: past, archived: soon},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPauseFixture(t)
			f.sites(disabledAPublishedB)
			active := f.cert(tc.active, pauseA)
			archived := active
			if !tc.same {
				archived = f.cert(tc.archived, pauseA)
			}
			b := f.cert(soon, pauseB)
			f.put(f.active(pauseA), active)
			f.put(f.archived(pauseA), archived)
			f.put(f.archived(pauseB), b)

			result, err := f.syncRenewalPauses(nil)
			if err != nil || result["ok"] != true || len(warningsOf(result)) != 0 {
				t.Fatalf("sync: %v, %v", result, err)
			}
			winner, loser, loserPath := archived, active, f.active(pauseA)
			if tc.activeWins {
				winner, loser, loserPath = active, archived, f.archived(pauseA)
			}
			f.wantFile(f.active(pauseA), nil)
			f.wantFile(f.archived(pauseA), winner)
			f.wantFile(f.active(pauseB), b)
			f.wantNoLeftovers()

			items := f.trashItems()
			if tc.same {
				if len(items) != 0 {
					t.Fatalf("an equal copy needs no trash item: %v", items)
				}
				return
			}
			if len(items) != 1 {
				t.Fatalf("trash items: %v", items)
			}
			f.wantFile(filepath.Join(items[0], "0"), loser)
			// It can come back from the trash to where it was.
			if err := os.Remove(f.archived(pauseA)); err != nil {
				t.Fatal(err)
			}
			if _, err := f.restoreTrashItem(filepath.Base(items[0])); err != nil {
				t.Fatal(err)
			}
			f.wantFile(loserPath, loser)
		})
	}
}

func TestUnsettledCopiesHoldUpNoOtherSite(t *testing.T) {
	f := newPauseFixture(t)
	f.sites(disabledAPublishedB)
	soon := time.Now().Add(24 * time.Hour)
	// The stored copy also covers a published site, so neither may be dropped.
	active, archived, b := f.cert(soon, pauseA), f.cert(soon, pauseA, pauseB), f.cert(soon, pauseB)
	f.put(f.active(pauseA), active)
	f.put(f.archived(pauseA), archived)
	f.put(f.archived(pauseB), b)
	result, err := f.syncRenewalPauses(nil)
	if err != nil || result["ok"] != true || result["site_certificate_error"] != "" {
		t.Fatalf("sync: %v, %v", result, err)
	}
	if w := warningsOf(result); len(w) != 1 || !strings.Contains(w[0], pauseA+".pem") {
		t.Fatalf("warnings: %v", w)
	}
	if raw, err := json.Marshal(result["site_certificate_warnings"]); err != nil || raw[0] != '[' {
		t.Fatalf("the panel reads a list: %s, %v", raw, err)
	}
	f.wantFile(f.active(pauseA), active)
	f.wantFile(f.archived(pauseA), archived)
	f.wantFile(f.active(pauseB), b)
	f.wantNoLeftovers()
}

func TestFailedReloadTakesEverySettledCopyBack(t *testing.T) {
	soon, later := time.Now().Add(24*time.Hour), time.Now().Add(720*time.Hour)
	for name, expiry := range map[string][2]time.Time{"active wins": {later, soon}, "stored wins": {soon, later}, "equal": {}} {
		t.Run(name, func(t *testing.T) {
			f := newPauseFixture(t)
			f.sites(disabledAPublishedB)
			active := f.cert(soon, pauseA)
			archived := active
			if !expiry[0].IsZero() {
				active, archived = f.cert(expiry[0], pauseA), f.cert(expiry[1], pauseA)
			}
			b := f.cert(soon, pauseB)
			f.put(f.active(pauseA), active)
			f.put(f.archived(pauseA), archived)
			f.put(f.archived(pauseB), b)
			f.Opts.DryRun = false
			f.Opts.HAProxyBin, f.Opts.HAProxyCfg = filepath.Join(f.root, "haproxy"), filepath.Join(f.root, "haproxy.cfg")
			f.put(f.Opts.HAProxyCfg, []byte("broken\n"))
			f.put(f.Opts.HAProxyBin, []byte("#!/bin/sh\necho refused >&2\nexit 1\n"))
			if err := os.Chmod(f.Opts.HAProxyBin, 0o700); err != nil {
				t.Fatal(err)
			}
			result, err := f.syncRenewalPauses(nil)
			if err != nil || result["ok"] != false || !strings.Contains(result["site_certificate_error"].(string), "refused") {
				t.Fatalf("sync: %v, %v", result, err)
			}
			f.wantFile(f.active(pauseA), active)
			f.wantFile(f.archived(pauseA), archived)
			f.wantFile(f.archived(pauseB), b)
			f.wantFile(f.active(pauseB), nil)
			f.wantNoLeftovers()
			if items := f.trashItems(); len(items) != 0 {
				t.Fatalf("a change taken back leaves nothing in the trash: %v", items)
			}
		})
	}
}

func TestRestoredBackupDoesNotReviveAPausedCertificate(t *testing.T) {
	f := newPauseFixture(t)
	f.sites(disabledAPublishedB)
	soon := time.Now().Add(24 * time.Hour)
	a, b := f.cert(soon, pauseA), f.cert(soon, pauseB)
	f.put(f.archived(pauseA), a)
	// The backup was taken before the pause: both certificates were active.
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, data := range map[string][]byte{pauseA: a, pauseB: b} {
		w, err := zw.Create("active/" + name + ".pem")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	// What the PEM script would make HAProxy load.
	status, result := f.handleCertsRestore(map[string]any{"archive_b64": base64.StdEncoding.EncodeToString(buf.Bytes())})
	if status != 200 || result["ok"] != true || result["written_files"] != 2 {
		t.Fatalf("restore: %d %v", status, result)
	}
	f.wantFile(f.active(pauseA), nil)
	f.wantFile(f.archived(pauseA), a)
	f.wantFile(f.active(pauseB), b)

	// The lock is free again, and the next apply finds nothing to argue about.
	done := make(chan map[string]any, 1)
	go func() {
		out, _ := f.syncRenewalPauses(nil)
		done <- out
	}()
	select {
	case out := <-done:
		if out["ok"] != true || len(warningsOf(out)) != 0 {
			t.Fatalf("sync after the restore: %v", out)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the restore kept the certificate lock")
	}
}

func TestCertificateRestoreWaitsForTheFileLock(t *testing.T) {
	f := newPauseFixture(t)
	f.sites(disabledAPublishedB)
	b := f.cert(time.Now().Add(time.Hour), pauseB)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("active/" + pauseB + ".pem")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write(b)
	_ = zw.Close()
	f.certFilesMu.Lock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.handleCertsRestore(map[string]any{"archive_b64": base64.StdEncoding.EncodeToString(buf.Bytes())})
	}()
	select {
	case <-done:
		t.Error("the restore did not wait for a running certificate change")
	case <-time.After(200 * time.Millisecond):
	}
	f.certFilesMu.Unlock()
	<-done
	f.wantFile(f.active(pauseB), b)
}

func TestAnExistingSiteDecidesOverTheDeletedSitesList(t *testing.T) {
	soon := time.Now().Add(24 * time.Hour)
	list := "disabled_site_certificates: [" + pauseA + "]\n"
	for _, tc := range []struct {
		name, sites string
		archived    bool
	}{
		{"created again and kept", "sites:\n- {domain: " + pauseA + ", paused: true}\n" + list, false},
		{"created again and disabled", "sites:\n- {domain: " + pauseA + ", paused: true, certificate_disabled: true}\n" + list, true},
		{"still deleted", "sites: []\n" + list, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPauseFixture(t)
			f.sites(tc.sites)
			pemData := f.cert(soon, pauseA)
			f.put(f.active(pauseA), pemData)
			conf := filepath.Join(f.Opts.LetsEncryptRoot, "renewal", pauseA+".conf")
			f.put(conf, []byte("[renewalparams]\n"))
			f.put(filepath.Join(f.Opts.LetsEncryptRoot, "live", pauseA, "cert.pem"), pemData)
			if result, err := f.syncRenewalPauses(nil); err != nil || result["ok"] != true {
				t.Fatalf("sync: %v, %v", result, err)
			}
			if got := isFile(f.archived(pauseA)); got != tc.archived {
				t.Fatalf("archived = %v, want %v", got, tc.archived)
			}
			text, _ := os.ReadFile(conf)
			if got := strings.Contains(string(text), "autorenew = False"); got != tc.archived {
				t.Fatalf("renewal paused = %v, want %v", got, tc.archived)
			}
		})
	}
}
