package stages

import (
	"crypto/sha256"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"easy-ha-proxy/panel/shared/pyyaml"
	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/apply/engine"
	certificates "github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/certd"
)

const (
	shop  = "shop.example.com"
	other = "other.example.com"
)

func (f *pemFixture) write(path, text string) {
	f.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func (f *pemFixture) pem(name string) string { return filepath.Join(f.root, "certs", name+".pem") }

func (f *pemFixture) lineage(name, text string) {
	f.write(filepath.Join(f.root, "live", name, "fullchain.pem"), "CERT "+text+"\n")
	f.write(filepath.Join(f.root, "live", name, "privkey.pem"), "KEY "+text+"\n")
}

// own deploys a PEM with haproxy-certd's mark for it.
func (f *pemFixture) own(name, text string) {
	f.write(f.pem(name), text)
	f.write(filepath.Join(f.root, "available", name, ".own-certificate"), fmt.Sprintf("%x\n", sha256.Sum256([]byte(text))))
}

func (f *pemFixture) want(name, text string) {
	f.t.Helper()
	raw, err := os.ReadFile(f.pem(name))
	if text == "" {
		if !os.IsNotExist(err) {
			f.t.Errorf("%s exists: %q", name, raw)
		}
	} else if string(raw) != text {
		f.t.Errorf("%s holds %q, want %q", name, raw, text)
	}
}

// hook runs the Certbot deploy hook itself, with systemctl answering by verb.
func (f *pemFixture) hook(env []string, codes map[string]int) (output, calls string, failed bool) {
	f.t.Helper()
	source, err := os.ReadFile(filepath.Join(repoRoot(f.t), "ansible/roles/cert/templates/905-haproxy-pems-reload.sh.j2"))
	if err != nil {
		f.t.Fatal(err)
	}
	script, err := f.b.Set.RenderLocal(strings.ReplaceAll(string(source), "\r\n", "\n"), nil)
	if err != nil {
		f.t.Fatal(err)
	}
	script = strings.ReplaceAll(script, "/etc/letsencrypt/live", f.root+"/live")
	log := filepath.Join(f.root, "systemctl.log")
	os.Remove(log)
	stub := "#!/bin/sh\necho \"$1\" >> '" + log + "'\ncase \"$1\" in\n"
	for verb, code := range codes {
		stub += fmt.Sprintf("%s) exit %d ;;\n", verb, code)
	}
	if err := os.WriteFile(filepath.Join(f.root, "bin/systemctl"), []byte(stub+"esac\nexit 0\n"), 0o755); err != nil {
		f.t.Fatal(err)
	}
	cmd := exec.Command("bash", "-c", script)
	cmd.Env = append(append(os.Environ(), "PATH="+f.path), env...)
	out, err := cmd.CombinedOutput()
	raw, _ := os.ReadFile(log)
	return string(out), strings.Join(strings.Fields(string(raw)), " "), err != nil
}

func TestRenewingAnotherNameLeavesAnOwnCertificateAlone(t *testing.T) {
	for name, env := range map[string][]string{
		"another name":     {"RENEWED_LINEAGE=/etc/letsencrypt/live/" + other},
		"the old lineage":  {"RENEWED_LINEAGE=/etc/letsencrypt/live/" + shop, "HAPROXY_PEMS_FORCE_ALL=0"},
		"a manual rebuild": nil,
	} {
		t.Run(name, func(t *testing.T) {
			f := newPEMFixture(t)
			f.lineage(shop, "old")
			f.lineage(shop+"-ecdsa", "old")
			f.lineage(shop+"-rsa", "old")
			f.lineage(other, "new")
			f.own(shop, "UPLOADED\n")
			out, _, failed := f.hook(env, nil)
			if failed || !strings.Contains(out, "Held: "+shop) {
				t.Fatalf("hook: %s", out)
			}
			f.want(shop, "UPLOADED\n")
			// These would be served instead of the upload.
			f.want(shop+"-ecdsa", "")
			f.want(shop+"-rsa", "")
			if name != "the old lineage" {
				f.want(other, "CERT new\nKEY new\n")
			}
		})
	}
}

func TestAMarkHoldsOnlyTheCertificateItWasMadeFor(t *testing.T) {
	f := newPEMFixture(t)
	f.lineage(shop, "new")
	f.own(shop, "UPLOADED\n")
	f.write(f.pem(shop), "CERT previous\nKEY previous\n")
	f.hook(nil, nil)
	f.want(shop, "CERT new\nKEY new\n")

	f.own(shop, "UPLOADED\n")
	os.Remove(f.pem(shop))
	f.hook(nil, nil)
	f.want(shop, "CERT new\nKEY new\n")
}

func TestThePEMBuildLeavesAnOwnCertificateAlone(t *testing.T) {
	f := newPEMFixture(t)
	f.lineage(shop, "old")
	f.own(shop, "UPLOADED\n")
	for _, script := range []string{pemSingle, pemExplicit} {
		for _, dest := range []string{f.pem(shop), f.pem(shop + "-ecdsa"), f.pem(shop + "-rsa")} {
			if f.buildWith(script, shop, dest) {
				t.Errorf("%s was written", dest)
			}
		}
	}
	f.want(shop, "UPLOADED\n")
	f.write(f.pem(shop), "CERT previous\nKEY previous\n")
	if !f.build(shop, f.pem(shop)) {
		t.Fatal("an outdated mark still holds the name")
	}
}

// An upload under <name>.pem, then a pair from Let's Encrypt: the pair is what
// HAProxy serves, so the old upload must not stop its renewals.
func TestAPairInServiceKeepsRenewingBesideAnOwnCertificate(t *testing.T) {
	f := newPEMFixture(t)
	f.own(shop, "UPLOADED\n")
	for _, suffix := range []string{"-ecdsa", "-rsa"} {
		f.lineage(shop+suffix, "new")
		f.write(f.pem(shop+suffix), "CERT old\nKEY old\n")
	}
	if out, _, failed := f.hook(nil, nil); failed {
		t.Fatal(out)
	}
	for _, suffix := range []string{"-ecdsa", "-rsa"} {
		f.want(shop+suffix, "CERT new\nKEY new\n")
		f.write(f.pem(shop+suffix), "CERT old\nKEY old\n")
		if !f.build(shop+suffix, f.pem(shop+suffix)) {
			t.Errorf("the installer holds the pair in service: %s", suffix)
		}
	}
	f.want(shop, "UPLOADED\n")
}

// Paused with its site, the certificate is out of the directory: a pair
// written meanwhile would be served before it once the site resumes.
func TestAPausedCertificateGetsNoPairBesideIt(t *testing.T) {
	f := newPEMFixture(t)
	f.lineage(shop+"-ecdsa", "old")
	f.write(filepath.Join(f.root, "available", ".site-paused", shop+".pem"), "UPLOADED\n")
	f.hook(nil, nil)
	f.want(shop+"-ecdsa", "")
	if f.build(shop+"-ecdsa", f.pem(shop+"-ecdsa")) {
		t.Error("the installer wrote it")
	}
}

func TestARefusedReloadLeavesHAProxyRunning(t *testing.T) {
	for _, tc := range []struct {
		name   string
		codes  map[string]int
		calls  string
		failed bool
	}{
		{"reloaded", nil, "cat reload", false},
		{"refused while running", map[string]int{"reload": 1}, "cat reload is-active", true},
		{"not running", map[string]int{"reload": 1, "is-active": 3}, "cat reload is-active start", false},
		{"cannot start", map[string]int{"reload": 1, "is-active": 3, "start": 1}, "cat reload is-active start", true},
		{"no HAProxy here", map[string]int{"cat": 1}, "cat", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPEMFixture(t)
			f.lineage(shop, "new")
			out, calls, failed := f.hook(nil, tc.codes)
			if calls != tc.calls || failed != tc.failed {
				t.Fatalf("systemctl %q failed=%v, want %q %v\n%s", calls, failed, tc.calls, tc.failed, out)
			}
			f.want(shop, "CERT new\nKEY new\n")
		})
	}
}

// Installed before haproxy-certd marked what it installs.
func TestTheInstallerMarksEarlierUploadsOnce(t *testing.T) {
	f := newPEMFixture(t)
	cmd := exec.Command("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "30",
		"-subj", "/O=Example CA/CN="+shop, "-addext", "subjectAltName=DNS:"+shop, "-keyout", filepath.Join(f.root, "key"), "-out", f.pem(shop))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("needs openssl: %v %s", err, out)
	}
	uploaded, _ := os.ReadFile(f.pem(shop))
	step := markOwnCertificates(f.b)
	sys := &engine.System{}
	change, err := step.Resource.Check(sys)
	if err != nil || !change.Needed || change.Summary != shop {
		t.Fatalf("first check: %+v %v", change, err)
	}
	if err := step.Resource.Apply(sys, change); err != nil {
		t.Fatal(err)
	}
	if change, err = step.Resource.Check(sys); err != nil || change.Needed {
		t.Fatalf("second check: %+v %v", change, err)
	}
	f.lineage(shop, "old")
	f.hook(nil, nil)
	f.want(shop, string(uploaded))
}

// A site that moved from the internal CA to Let's Encrypt gets the certificate
// the installer orders for it; an uploaded one stays in place.
func TestMovingToLetsEncryptReplacesOnlyTheInternalCAsCertificate(t *testing.T) {
	const moved, uploaded, last = "moved.example.com", "uploaded.example.com", "xlast.example.com"
	for _, fails := range []bool{false, true} {
		root := t.TempDir()
		dirs := certificates.Options{HAProxyCertsDir: root + "/etc/haproxy/certs", CertsAvailableDir: root + "/etc/haproxy/certs-available",
			CARootDir: root + "/etc/haproxy/certificate-authorities", LetsEncryptRoot: root + "/etc/letsencrypt", DryRun: true, MaxRequestBytes: 1 << 20}
		if err := os.MkdirAll(dirs.HAProxyCertsDir, 0o755); err != nil {
			t.Fatal(err)
		}
		issue := func(opts certificates.Options, name string) {
			body := `{"domain":"` + name + `"}`
			r := httptest.NewRequest("POST", "/api/v1/certs/ca/internal/issue", strings.NewReader(body))
			r.Header.Set("Content-Length", strconv.Itoa(len(body)))
			w := httptest.NewRecorder()
			if certificates.NewDaemon(opts).ServeHTTP(w, r); w.Code != 200 {
				t.Fatalf("%s: %s", name, w.Body)
			}
		}
		issue(dirs, moved)
		// Uploaded: issued by an authority that is not this gateway's.
		elsewhere := dirs
		elsewhere.CARootDir = root + "/elsewhere"
		issue(elsewhere, uploaded)

		var ordered, built []string
		sys := &engine.System{Root: root, Exec: func(name string, args ...string) (string, int, error) {
			line := name + " " + strings.Join(args, " ")
			switch {
			case strings.Contains(line, "certbot certonly"):
				name := args[len(args)-1]
				ordered = append(ordered, name)
				if fails && name == last {
					return "", 1, nil
				}
			case strings.Contains(line, "905-haproxy-pems-reload.sh"):
				if certificates.HeldInternalCertificate(dirs, moved) {
					t.Errorf("fails=%v: the PEM is built while still held", fails)
				}
				built = append(built, line)
			case strings.Contains(line, "dig +time"):
				return "1\n", 0, nil
			}
			return "", 0, nil
		}}
		sites := []any{}
		for _, name := range []string{moved, uploaded, last} {
			site := pyyaml.NewMap()
			site.Set("name", name)
			site.Set("domain", name)
			site.Set("certificate_source", "letsencrypt")
			sites = append(sites, site)
		}
		b := &Builder{Sys: sys, Set: mustSetWith(t, repoRoot(t), Part{Name: "cert/renew", Role: "cert", File: "renew"},
			map[string]any{"sites": sites, "acme_bootstrap": false, "certbot_domains": []any{}, "acme_email": "admin@example.com"})}
		err := engine.NewRun(engine.Apply, sys, nil).Do("cert/renew", certRenew(b))
		if (err != nil) != fails || len(ordered) != 3 {
			t.Fatalf("fails=%v: ordered %q, error %v", fails, ordered, err)
		}
		// Also when a later site fails: the PEM handler does not run then.
		if len(built) != 1 || certificates.HeldInternalCertificate(dirs, moved) {
			t.Errorf("fails=%v: the new certificate is not put into service: %q", fails, built)
		}
		if _, err := os.Stat(filepath.Join(dirs.CertsAvailableDir, uploaded, ".own-certificate")); err != nil {
			t.Errorf("fails=%v: the upload is no longer held: %v", fails, err)
		}
	}
}
