package app

import (
	"context"
	"easy-ha-proxy/panel/internal/haproxy"
	"easy-ha-proxy/panel/internal/pycompat"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"easy-ha-proxy/panel/internal/security"
)

// simpleFixture points the panel's configuration files at a temporary
// directory for one test.
func simpleFixture(t *testing.T, vars, sites string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name, text string) {
		if err := os.WriteFile(filepath.Join(dir, "config", name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("vars.yml", vars)
	write("websites.yml", sites)
	base, cfg, web, tcp, udp := testDeps.BaseDir, testDeps.ConfigYAML, testDeps.WebsitesYAML, testDeps.TCPYAML, testDeps.UDPYAML
	prefs := testDeps.uiPrefsPath
	testDeps.BaseDir = dir
	testDeps.ConfigYAML = filepath.Join(dir, "config", "vars.yml")
	testDeps.WebsitesYAML = filepath.Join(dir, "config", "websites.yml")
	testDeps.TCPYAML = filepath.Join(dir, "config", "tcp.yml")
	testDeps.UDPYAML = filepath.Join(dir, "config", "udp.yml")
	testDeps.uiPrefsPath = filepath.Join(dir, "ui-preferences.json")
	t.Cleanup(func() {
		testDeps.BaseDir, testDeps.ConfigYAML, testDeps.WebsitesYAML, testDeps.TCPYAML, testDeps.UDPYAML = base, cfg, web, tcp, udp
		testDeps.uiPrefsPath = prefs
	})
	return dir
}

func TestUIModeDefaultsAndPreferences(t *testing.T) {
	simpleFixture(t, "root_domain: example.test\n", "sites: []\n")
	admin := &Ctx{App: &App{Deps: testDeps}, ID: &security.Identity{User: "alice", IsSuperadmin: true}}
	if got := admin.UIMode(); got != uiModeAdvanced {
		t.Fatalf("a gateway without panel_default_ui_mode keeps the advanced pages, got %s", got)
	}
	if err := os.WriteFile(testDeps.ConfigYAML, []byte("panel_default_ui_mode: simple\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := (&Ctx{App: admin.App, ID: admin.ID}).UIMode(); got != uiModeSimple {
		t.Fatalf("a new installation opens in simple mode, got %s", got)
	}
	if err := testDeps.saveUserUIMode("alice", uiModeAdvanced); err != nil {
		t.Fatal(err)
	}
	if got := (&Ctx{App: admin.App, ID: admin.ID}).UIMode(); got != uiModeAdvanced {
		t.Fatalf("a person's own choice wins over the default, got %s", got)
	}
	if got := (&Ctx{App: &App{Deps: testDeps}, ID: &security.Identity{User: "bob", IsSuperadmin: true}}).UIMode(); got != uiModeSimple {
		t.Fatalf("another person still gets the default, got %s", got)
	}
	if got := (&Ctx{App: &App{Deps: testDeps}, ID: &security.Identity{User: "carol"}}).UIMode(); got != uiModeAdvanced {
		t.Fatalf("a non-superadmin never gets the simple pages, got %s", got)
	}
	if err := testDeps.saveUserUIMode("alice", "fancy"); err == nil {
		t.Fatal("an unknown mode must be refused")
	}
}

func TestSimpleSiteViewStatusesAndReasons(t *testing.T) {
	up := simpleBackendState{known: true, byDomain: map[string]string{"a.example.test": "green", "b.example.test": "red"}}
	certs := pycompat.NewMap("a.example.test", pycompat.NewMap("state", "ok"), "c.example.test", pycompat.NewMap("state", "missing"))
	cases := []struct {
		name, want string
		site       *pycompat.Map
		backends   simpleBackendState
	}{
		{"works", simpleStatusOK, pycompat.NewMap("name", "a.example.test", "domain", "a.example.test", "backend_ip", "192.0.2.1", "backend_port", int64(80)), up},
		{"down", simpleStatusDown, pycompat.NewMap("name", "b.example.test", "domain", "b.example.test", "backend_ip", "192.0.2.2", "backend_port", int64(80)), up},
		{"not applied yet", simpleStatusNotPublished, pycompat.NewMap("name", "c.example.test", "domain", "c.example.test", "backend_ip", "192.0.2.3", "backend_port", int64(80)), up},
		{"paused first", simpleStatusPaused, pycompat.NewMap("name", "b.example.test", "domain", "b.example.test", "paused", true, "backend_ip", "192.0.2.2", "backend_port", int64(80)), up},
		{"stats unavailable", simpleStatusUnknown, pycompat.NewMap("name", "a.example.test", "domain", "a.example.test", "backend_ip", "192.0.2.1", "backend_port", int64(80)), simpleBackendState{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := simpleSiteView(tc.site, tc.site, tc.backends, certs, nil)
			if got := v.Value("status"); got != tc.want {
				t.Fatalf("status = %v, want %s", got, tc.want)
			}
			if v.Value("status_text") == "" {
				t.Fatal("every status has a sentence")
			}
		})
	}
	noCert := pycompat.NewMap("name", "c.example.test", "domain", "c.example.test", "backend_ip", "192.0.2.3", "backend_port", int64(80))
	upC := simpleBackendState{known: true, byDomain: map[string]string{"c.example.test": "green"}}
	if got := simpleSiteView(noCert, noCert, upC, certs, nil).Value("status"); got != simpleStatusCertificate {
		t.Fatalf("a served site without a certificate says so, got %v", got)
	}

	multi := pycompat.NewMap("name", "m.example.test", "domain", "m.example.test", "servers", []any{
		pycompat.NewMap("name", "a", "host", "192.0.2.1", "port", int64(80)), pycompat.NewMap("name", "b", "host", "192.0.2.2", "port", int64(80))})
	v := simpleSiteView(multi, multi, up, certs, nil)
	if truthy(v.Value("server_editable")) || !truthy(v.Value("hand_configured")) {
		t.Fatalf("several servers are left to the advanced editor: %v", v)
	}
	one := pycompat.NewMap("name", "o.example.test", "domain", "o.example.test", "servers", []any{pycompat.NewMap("name", "a", "host", "192.0.2.9", "port", int64(8443))})
	v = simpleSiteView(one, one, up, certs, nil)
	if !truthy(v.Value("server_editable")) || v.Value("server") != "192.0.2.9:8443" {
		t.Fatalf("a single server is editable: %v", v)
	}
	managed := pycompat.NewMap("name", "s.example.test", "domain", "s.example.test", "authelia_enabled", true, "backend_ip", "192.0.2.1", "backend_port", int64(80))
	v = simpleSiteView(managed, managed, up, certs, &siteLogin{State: loginStateManaged})
	if v.Value("access") != "custom" || truthy(v.Value("access_editable")) {
		t.Fatalf("a hand-written sign-in rule is not edited here: %v", v)
	}
	simple := &siteLogin{State: loginStateSimple, Policy: "two_factor"}
	v = simpleSiteView(managed, managed, up, certs, simple)
	if v.Value("access") != "signin" || v.Value("two_factor") != true {
		t.Fatalf("the site's own rule shows its level: %v", v)
	}
}

func TestParseSimpleSiteRequest(t *testing.T) {
	ok := pycompat.NewMap("domain", "Blog.Example.test", "host", "192.0.2.10", "port", int64(8080), "access", "signin", "two_factor", true, "verify", true)
	req, msg := parseSimpleSiteFixture(ok, true)
	if msg != "" || req.Domain != "blog.example.test" || req.Port != 8080 || req.Verify {
		t.Fatalf("got %+v %q (verification needs TLS)", req, msg)
	}
	if req.login(siteLogin{State: loginStateNone}).Policy != "two_factor" {
		t.Fatalf("the second factor asks for two_factor")
	}
	for _, bad := range []*pycompat.Map{
		pycompat.NewMap("domain", "", "host", "192.0.2.10", "port", int64(80)),
		pycompat.NewMap("domain", "a.example.test", "host", "bad host", "port", int64(80)),
		pycompat.NewMap("domain", "a.example.test", "host", "192.0.2.10", "port", int64(70000)),
		pycompat.NewMap("domain", "a.example.test", "host", "192.0.2.10", "port", int64(80), "access", "friends"),
	} {
		if _, msg := parseSimpleSiteFixture(bad, true); msg == "" {
			t.Errorf("accepted %v", bad)
		}
	}
	if req, msg := parseSimpleSiteFixture(pycompat.NewMap("domain", "a.example.test", "host", "192.0.2.10", "port", "443"), true); msg != "" || req.Port != 443 {
		t.Fatalf("a port typed as text is read: %+v %q", req, msg)
	}
	if req, msg := parseSimpleSiteFixture(pycompat.NewMap("access", "everyone"), false); msg != "" || req.Host != "" {
		t.Fatalf("a change without a server keeps the server: %+v %q", req, msg)
	}
}

const simpleSitesYAML = `sites:
- name: app.example.test
  domain: app.example.test
  hsts: 0
  max_req_rate: 50
  geo_countries: [DE]
  servers:
  - name: one
    host: 192.0.2.1
    port: 80
    weight: 7
- name: multi.example.test
  domain: multi.example.test
  servers:
  - {name: a, host: 192.0.2.5, port: 80}
  - {name: b, host: 192.0.2.6, port: 80}
`

func TestSimpleUpdateKeepsEverythingItDoesNotShow(t *testing.T) {
	simpleFixture(t, "root_domain: example.test\nsite_defaults: {}\n", simpleSitesYAML)
	_, raw, _, err := testDeps.SiteRawAndEffective("app.example.test")
	if err != nil || raw == nil {
		t.Fatal(err)
	}
	req := &simpleSiteRequest{Host: "192.0.2.50", Port: 8443, TLS: true, Access: "everyone"}
	ok, msg, _, _, err := testDeps.simpleUpdateSite(testDeps.NewOp(), "app.example.test", req, haproxy.EntryRevision(raw))
	if err != nil || !ok {
		t.Fatalf("update failed: %v %s", err, msg)
	}
	_, saved, _, _ := testDeps.SiteRawAndEffective("app.example.test")
	if saved.Value("hsts") != int64(0) || saved.Value("max_req_rate") != int64(50) || !truthy(saved.Value("geo_countries")) {
		t.Fatalf("settings from the advanced editor were lost: %v", saved)
	}
	srv := asMapOr(saved.Value("servers").([]any)[0])
	if srv.Value("host") != "192.0.2.50" || srv.Value("port") != int64(8443) || srv.Value("weight") != int64(7) || srv.Value("name") != "one" {
		t.Fatalf("the single server was not changed in place: %v", srv)
	}
	if saved.Value("backend_ssl") != true || saved.Value("backend_ssl_verify") != false {
		t.Fatalf("TLS to the server: %v", saved)
	}

	// The page was loaded before this change: its revision is stale now.
	if ok, msg, _, _, _ := testDeps.simpleUpdateSite(testDeps.NewOp(), "app.example.test", req, haproxy.EntryRevision(raw)); ok || !strings.Contains(msg, "another session") {
		t.Fatalf("a stale page must not overwrite a newer change: %v %s", ok, msg)
	}

	_, multi, _, _ := testDeps.SiteRawAndEffective("multi.example.test")
	req = &simpleSiteRequest{Host: "192.0.2.99", Port: 81, Access: "everyone"}
	if ok, msg, _, _, err := testDeps.simpleUpdateSite(testDeps.NewOp(), "multi.example.test", req, haproxy.EntryRevision(multi)); err != nil || !ok {
		t.Fatalf("update failed: %v %s", err, msg)
	}
	_, after, _, _ := testDeps.SiteRawAndEffective("multi.example.test")
	if servers := after.Value("servers").([]any); len(servers) != 2 || asMapOr(servers[0]).Value("host") != "192.0.2.5" || after.Value("backend_ip") != nil {
		t.Fatalf("several servers must stay as they were: %v", after)
	}
}

func TestSimpleDNSCheck(t *testing.T) {
	simpleFixture(t, "root_domain: example.test\nadmin_domain: adm.example.test\nsite_defaults: {certificate_source: letsencrypt}\n", "sites: []\n")
	answers := map[string][]string{
		"adm.example.test":   {"203.0.113.10"},
		"example.test":       {"203.0.113.10"},
		"ok.example.test":    {"203.0.113.10"},
		"other.example.test": {"198.51.100.7"},
	}
	saved := simpleLookupHost
	simpleLookupHost = func(_ context.Context, host string) ([]string, error) {
		if a, ok := answers[host]; ok {
			return a, nil
		}
		if host == "broken.example.test" {
			return nil, errors.New("server misbehaving")
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	t.Cleanup(func() { simpleLookupHost = saved })
	for host, want := range map[string]string{
		"ok.example.test": "ok", "other.example.test": "elsewhere", "new.example.test": "missing", "broken.example.test": "unknown",
	} {
		got := testDeps.simpleDNSCheck(host)
		if got.Value("status") != want {
			t.Errorf("%s: status %v, want %s", host, got.Value("status"), want)
		}
		if got.Value("suggested_address") != "203.0.113.10" || got.Value("dns_required") != true {
			t.Errorf("%s: %v", host, got)
		}
	}
}

func TestSimpleBackendProbe(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer plain.Close()
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer secure.Close()
	target := ""
	saved := simpleDial
	simpleDial = func(ctx context.Context, _ string) (net.Conn, error) {
		if target == "" {
			return nil, errors.New("connection refused")
		}
		var d net.Dialer
		return d.DialContext(ctx, "tcp", target)
	}
	t.Cleanup(func() { simpleDial = saved })

	target = plain.Listener.Addr().String()
	if r := simpleBackendProbe("192.0.2.10", 80); r.Value("reachable") != true || r.Value("tls") != false {
		t.Fatalf("plain HTTP: %v", r)
	}
	target = secure.Listener.Addr().String()
	if r := simpleBackendProbe("192.0.2.10", 443); r.Value("tls") != true || r.Value("trusted") != false || r.Value("private") != false {
		t.Fatalf("a self-signed HTTPS server: %v", r)
	}
	target = ""
	if r := simpleBackendProbe("10.0.0.5", 80); r.Value("reachable") != false || r.Value("private") != true {
		t.Fatalf("an unreachable server: %v", r)
	}
	if r := simpleBackendProbe("127.0.0.1", 8080); r.Value("checked") != false {
		t.Fatalf("the gateway's own address cannot be checked from the panel: %v", r)
	}
}

func TestSimplePagesRenderForSuperadmin(t *testing.T) {
	savedLookup := simpleLookupHost
	simpleLookupHost = func(context.Context, string) ([]string, error) { return nil, errors.New("offline") }
	t.Cleanup(func() { simpleLookupHost = savedLookup })
	simpleFixture(t, "root_domain: example.test\naut_domain: aut.example.test\npanel_default_ui_mode: simple\nsite_defaults: {}\n", simpleSitesYAML)
	a := testApp(t)
	serve := func(path string, admin bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		id := &security.Identity{User: "alice", IsSuperadmin: admin, Groups: map[string]struct{}{"admins": {}}}
		req = req.WithContext(security.WithIdentity(req.Context(), id))
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, req)
		return rec
	}
	for _, path := range []string{"/haproxy/simple/", "/haproxy/simple/publish", "/haproxy/simple/sites/app.example.test",
		"/haproxy/simple/protection", "/haproxy/simple/access", "/haproxy/simple/system"} {
		rec := serve(path, true)
		body := rec.Body.String()
		if rec.Code != 200 || !strings.Contains(body, "simple-nav") || !strings.Contains(body, "ui-mode-switch") {
			t.Errorf("%s: %d %s", path, rec.Code, body[:min(400, len(body))])
		}
	}
	if rec := serve("/haproxy/simple/sites/missing.example.test", true); rec.Code != 404 {
		t.Errorf("an unknown site: %d", rec.Code)
	}
	if rec := serve("/", true); rec.Code != 302 || !strings.Contains(rec.Header().Get("Location"), "/haproxy/simple/") {
		t.Errorf("the dashboard sends a simple-mode administrator to the sites: %d %v", rec.Code, rec.Header())
	}
	if rec := serve("/haproxy/simple/", false); rec.Code != 403 {
		t.Errorf("an administrator without superadmin: %d", rec.Code)
	}
	body := serve("/haproxy/simple/", true).Body.String()
	if !strings.Contains(body, "app.example.test") || !strings.Contains(body, "192.0.2.1:80") || !strings.Contains(body, "Has settings from the advanced mode") {
		t.Errorf("site cards: %s", body)
	}
}

func TestUnwrapGuardAnswers(t *testing.T) {
	health := pycompat.NewMap("ok", true, "engine", pycompat.NewMap("mode", "enforce"), "database", pycompat.NewMap())
	if got := unwrapGuard(health, "engine").Value("mode"); got != "enforce" {
		t.Fatalf("the engine's own fields: %v", got)
	}
	flat := pycompat.NewMap("mode", "monitor")
	if got := unwrapGuard(flat, "engine").Value("mode"); got != "monitor" {
		t.Fatalf("an unwrapped answer is read as it is: %v", got)
	}
}

func parseSimpleSiteFixture(p *pycompat.Map, needDomain bool) (*simpleSiteRequest, string) {
	return parseSimpleSiteInput(simpleSiteInput(p), needDomain)
}
