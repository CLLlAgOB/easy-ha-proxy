package sites

import (
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"easy-ha-proxy/panel/internal/daemon"
	"easy-ha-proxy/panel/internal/haproxy"
	"easy-ha-proxy/panel/shared/pycompat"
)

// certdStub answers for the names in covered and keeps the certificates asked for.
type certdStub struct {
	covered []string
	issued  []string
	issueOK bool
	alone   bool           // refuse a question about several names
	useless bool           // what is issued does not come into use
	about   map[string]any // more about the certificate in use
}

func (c *certdStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Domain   string   `json:"domain"`
		Domains  []string `json:"domains"`
		AltNames []string `json:"alt_names"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	answer := map[string]any{"ok": true}
	if strings.HasSuffix(r.URL.Path, "/status") {
		// certd answers for host names only.
		wildcard := slices.ContainsFunc(body.Domains, func(n string) bool { return strings.HasPrefix(n, "*") })
		if wildcard || c.alone && len(body.Domains) > 1 {
			w.WriteHeader(400)
			return
		}
		items := map[string]any{}
		for _, n := range body.Domains {
			has := slices.ContainsFunc(c.covered, func(p string) bool {
				_, parent, _ := strings.Cut(n, ".")
				return p == n || p == "*."+parent
			})
			state := "missing"
			if has {
				state = "ok"
			}
			item := map[string]any{"state": state, "short": state, "haproxy_has": has}
			maps.Copy(item, c.about)
			items[n] = item
		}
		answer["items"] = items
	} else {
		c.issued = append(c.issued, r.URL.Path[strings.LastIndex(r.URL.Path, "certs/")+6:]+" "+body.Domain+" "+strings.Join(body.AltNames, ","))
		if answer["ok"] = c.issueOK; !c.issueOK {
			answer["error"] = "DNS problem"
		} else if !c.useless {
			c.covered = append(c.covered, append(body.AltNames, body.Domain)...)
		}
	}
	_ = json.NewEncoder(w).Encode(answer)
}

func certTestService(t *testing.T, stub *certdStub, site string) *Service {
	t.Helper()
	dir, err := os.MkdirTemp("", "certd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "certd.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: stub}}
	server.Start()
	t.Cleanup(server.Close)
	vars, websites := filepath.Join(dir, "vars.yml"), filepath.Join(dir, "websites.yml")
	for path, text := range map[string]string{vars: "site_defaults: {}\n", websites: "sites:\n- " + strings.ReplaceAll(site, "\n", "\n  ") + "\n"} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	proxy := &haproxy.Service{}
	proxy.ConfigYAML, proxy.WebsitesYAML = vars, websites
	uncoveredFailures = map[string]time.Time{}
	return New(Config{Proxy: proxy, Clients: daemon.New(daemon.Config{CertdSocket: socket}), SignInCertificates: func() []any { return nil }})
}

func TestAnApplyGetsACertificateForANewName(t *testing.T) {
	const base = "name: shop\ndomain: shop.example.test\nalt_names: [www.shop.example.test]\n"
	for _, tc := range []struct {
		name, site, issued, warning string
		stub                        certdStub
	}{
		{name: "covered", site: base, stub: certdStub{covered: []string{"shop.example.test", "www.shop.example.test"}}},
		{name: "covered by a wildcard", site: base, stub: certdStub{covered: []string{"shop.example.test", "*.shop.example.test"}}},
		{name: "new name", site: base, stub: certdStub{covered: []string{"shop.example.test"}, issueOK: true},
			issued: "issue shop.example.test www.shop.example.test"},
		{name: "internal authority", site: base + "certificate_source: internal", stub: certdStub{covered: []string{"shop.example.test"}, issueOK: true},
			issued: "ca/internal/issue shop.example.test www.shop.example.test"},
		{name: "new wildcard", site: base + "dns_profile: dns\ncert_alt_names: ['*.api.example.test']",
			stub:   certdStub{covered: []string{"shop.example.test", "www.shop.example.test"}, issueOK: true},
			issued: "issue shop.example.test www.shop.example.test,*.api.example.test"},
		{name: "not issued", site: base, stub: certdStub{covered: []string{"shop.example.test"}},
			issued: "issue shop.example.test www.shop.example.test", warning: uncoveredFailed},
		{name: "own certificate", site: base + "certificate_source: external", stub: certdStub{covered: []string{"shop.example.test"}}, warning: uncoveredExternal},
		{name: "uploaded over Let's Encrypt", site: base, warning: uncoveredExternal,
			stub: certdStub{covered: []string{"shop.example.test"}, issueOK: true, about: map[string]any{"own_certificate": true}}},
		{name: "uploaded over the internal authority", site: base + "certificate_source: internal", warning: uncoveredExternal,
			stub: certdStub{covered: []string{"shop.example.test"}, issueOK: true, about: map[string]any{"own_certificate": true, "internal_certificate": false}}},
		{name: "of the internal authority", site: base + "certificate_source: internal", issued: "ca/internal/issue shop.example.test www.shop.example.test",
			stub: certdStub{covered: []string{"shop.example.test"}, issueOK: true, about: map[string]any{"own_certificate": true, "internal_certificate": true}}},
		{name: "standby", site: base, warning: uncoveredStandby,
			stub: certdStub{covered: []string{"shop.example.test"}, issueOK: true, about: map[string]any{"standby_certificate": true}}},
		{name: "issued and not in use", site: base, issued: "issue shop.example.test www.shop.example.test", warning: uncoveredStill,
			stub: certdStub{covered: []string{"shop.example.test"}, issueOK: true, useless: true}},
		{name: "passthrough", site: base + "tcp_passthrough: true", stub: certdStub{covered: []string{"shop.example.test"}}},
		{name: "paused", site: base + "paused: true", stub: certdStub{covered: []string{"shop.example.test"}}},
		{name: "certd refuses a name", site: base, stub: certdStub{covered: []string{"shop.example.test"}, alone: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := certTestService(t, &tc.stub, tc.site).EnsureCertsBeforeApply()
			if err != nil || res.Value("ok") != true {
				t.Fatalf("a name without a certificate stopped the apply: %v %v", res, err)
			}
			if got := strings.Join(tc.stub.issued, "; "); got != tc.issued {
				t.Errorf("issued %q, want %q", got, tc.issued)
			}
			got := ""
			if warnings, _ := pycompat.AsList(res.Value("warnings")); len(warnings) == 1 {
				got = fmt.Sprint(pycompat.Get(warnings[0], "message"))
				if names := pycompat.Get(pycompat.Get(warnings[0], "params"), "names"); names != "www.shop.example.test" {
					t.Errorf("names = %v", names)
				}
			}
			if got != tc.warning {
				t.Errorf("warning %q, want %q", got, tc.warning)
			}
		})
	}
}

func TestAFailedNameIsNotOrderedWithEveryApply(t *testing.T) {
	stub := &certdStub{covered: []string{"shop.example.test"}}
	service := certTestService(t, stub, "name: shop\ndomain: shop.example.test\nalt_names: [www.shop.example.test]")
	var last *pycompat.Map
	for range 3 {
		var err error
		if last, err = service.EnsureCertsBeforeApply(); err != nil {
			t.Fatal(err)
		}
	}
	warnings, _ := pycompat.AsList(last.Value("warnings"))
	if len(stub.issued) != 1 || len(warnings) != 1 || pycompat.Get(warnings[0], "message") != uncoveredLater {
		t.Fatalf("%d orders, warnings %v", len(stub.issued), warnings)
	}
}

func TestASiteWithoutAnyCertificateStillStopsTheApply(t *testing.T) {
	stub := &certdStub{}
	res, err := certTestService(t, stub, "name: shop\ndomain: shop.example.test\nalt_names: [www.shop.example.test]").EnsureCertsBeforeApply()
	if err != nil || res.Value("ok") != false || len(stub.issued) != 1 {
		t.Fatalf("%v %v %v", res, err, stub.issued)
	}
}

func TestTheSiteListNamesWhatIsNotCovered(t *testing.T) {
	stub := &certdStub{covered: []string{"shop.example.test"}}
	_, list, err := certTestService(t, stub, "name: shop\ndomain: shop.example.test\nalt_names: [www.shop.example.test]").SitesAndDefaultsForUI()
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(pycompat.Get(pycompat.Get(list[0], "cert"), "uncovered")); got != "[www.shop.example.test]" {
		t.Fatalf("uncovered = %s", got)
	}
}
