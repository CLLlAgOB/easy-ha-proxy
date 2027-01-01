package app

import (
	"context"
	"easy-ha-proxy/panel/internal/api"
	"easy-ha-proxy/panel/internal/haproxy"
	"easy-ha-proxy/panel/internal/proxyruntime"
	"easy-ha-proxy/panel/shared/pycompat"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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
	zt := pycompat.NewMap("name", "z.example.test", "domain", "z.example.test", "zero_trust", true, "backend_ip", "192.0.2.1", "backend_port", int64(80))
	v = simpleSiteView(zt, zt, up, certs, nil)
	if v.Value("zero_trust") != true || v.Value("access") != "gate" || v.Value("access_text") == "Open to everyone" ||
		truthy(v.Value("hand_configured")) || !truthy(v.Value("access_editable")) {
		t.Fatalf("a zero-trust site is behind the access page, a simple choice: %v", v)
	}
	ztLogin := pycompat.NewMap("name", "zl.example.test", "domain", "zl.example.test", "zero_trust", true, "authelia_enabled", true, "backend_ip", "192.0.2.1", "backend_port", int64(80))
	v = simpleSiteView(ztLogin, ztLogin, up, certs, &siteLogin{State: loginStateSimple, Policy: "one_factor"})
	if v.Value("access") != "signin" || truthy(v.Value("access_editable")) || !truthy(v.Value("hand_configured")) {
		t.Fatalf("the access page together with sign-in is left to the advanced editor: %v", v)
	}
	ztListed := pycompat.NewMap("name", "y.example.test", "domain", "y.example.test", "zero_trust", true, "allow_ips", []any{"192.0.2.7"}, "backend_ip", "192.0.2.1", "backend_port", int64(80))
	if simpleSiteView(ztListed, ztListed, up, certs, nil).Value("zero_trust") != false {
		t.Fatal("an address list replaces zero trust, as in the HAProxy template")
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
	if req, msg := parseSimpleSiteFixture(pycompat.NewMap("access", "gate"), false); msg != "" || req.Access != "gate" {
		t.Fatalf("the access page is a choice: %+v %q", req, msg)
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

const simpleBackendSetsYAML = `root_domain: example.test
panel_default_ui_mode: simple
backend_presets:
- name: Web pool
  servers:
  - {host: 192.0.2.10, role: primary, weight: 5}
  - {host: 192.0.2.11, role: backup}
- name: Second pool
  servers:
  - {host: 192.0.2.20, role: primary}
- name: Empty pool
  servers: []
`

func TestSimpleSiteBackendSets(t *testing.T) {
	simpleFixture(t, simpleBackendSetsYAML, simpleSitesYAML)
	const name = "new.example.test"
	create := pycompat.NewMap("domain", name, "servers_preset", "Web pool", "port", int64(8443), "tls", true)
	req, msg := parseSimpleSiteFixture(create, true)
	if msg != "" || req.Host != "" || req.BackendSet != "Web pool" {
		t.Fatalf("backend set without a host: %+v %q", req, msg)
	}
	if ok, msg, _ := testDeps.simpleCreateSite(testDeps.NewOp(), req); !ok {
		t.Fatal(msg)
	}
	load := func(name string) *pycompat.Map {
		t.Helper()
		_, raw, _, err := testDeps.sitesService().SiteRawAndEffective(name)
		if err != nil || raw == nil {
			t.Fatalf("load %s: %v", name, err)
		}
		return raw
	}
	saved := load(name)
	servers, _ := pycompat.AsList(saved.Value("servers"))
	if saved.Value("servers_preset") != "Web pool" || saved.Value("servers_preset_port") != int64(8443) ||
		saved.Value("backend_ip") != nil || saved.Value("backend_ssl") != true || len(servers) != 2 ||
		pycompat.Get(servers[0], "weight") != int64(5) || pycompat.Get(servers[1], "backup") != true {
		t.Fatalf("saved backend set: %v", saved)
	}
	view := simpleSiteView(saved, saved, simpleBackendState{}, pycompat.NewMap(), nil)
	if view.Value("servers_preset") != "Web pool" || view.Value("port") != int64(8443) ||
		view.Value("server_editable") != true || view.Value("hand_configured") != false {
		t.Fatalf("backend set view: %v", view)
	}
	update := func(name string, req *simpleSiteRequest) {
		t.Helper()
		ok, msg, _, _, err := testDeps.simpleUpdateSite(testDeps.NewOp(), name, req, haproxy.EntryRevision(load(name)))
		if err != nil || !ok {
			t.Fatalf("update %s: %v %s", name, err, msg)
		}
	}
	update(name, &simpleSiteRequest{BackendSet: "Second pool", Port: 8080})
	saved = load(name)
	servers, _ = pycompat.AsList(saved.Value("servers"))
	if saved.Value("servers_preset") != "Second pool" || len(servers) != 1 ||
		pycompat.Get(servers[0], "host") != "192.0.2.20" || pycompat.Get(servers[0], "port") != int64(8080) {
		t.Fatalf("switched backend set: %v", saved)
	}
	update(name, &simpleSiteRequest{Host: "192.0.2.30", Port: 80})
	saved = load(name)
	if saved.Value("servers_preset") != nil || saved.Value("servers_preset_port") != nil ||
		saved.Value("servers") != nil || saved.Value("backend_ip") != "192.0.2.30" {
		t.Fatalf("switched to a manual address: %v", saved)
	}
	const existing = "app.example.test"
	update(existing, &simpleSiteRequest{BackendSet: "Web pool", Port: 80})
	saved = load(existing)
	if saved.Value("servers_preset") != "Web pool" || saved.Value("max_req_rate") != int64(50) {
		t.Fatalf("changed an existing site's backend: %v", saved)
	}
	for _, invalid := range []string{"Missing pool", "Empty pool"} {
		ok, _, _, _, err := testDeps.simpleUpdateSite(testDeps.NewOp(), existing,
			&simpleSiteRequest{BackendSet: invalid, Port: 80}, haproxy.EntryRevision(saved))
		if err != nil || ok || haproxy.EntryRevision(load(existing)) != haproxy.EntryRevision(saved) {
			t.Fatalf("invalid backend set %q changed the site: %v %v", invalid, ok, err)
		}
	}
}

func TestSimpleUpdateKeepsEverythingItDoesNotShow(t *testing.T) {
	simpleFixture(t, "root_domain: example.test\nsite_defaults: {}\n", simpleSitesYAML)
	_, raw, _, err := testDeps.sitesService().SiteRawAndEffective("app.example.test")
	if err != nil || raw == nil {
		t.Fatal(err)
	}
	req := &simpleSiteRequest{Host: "192.0.2.50", Port: 8443, TLS: true, Access: "everyone"}
	ok, msg, _, _, err := testDeps.simpleUpdateSite(testDeps.NewOp(), "app.example.test", req, haproxy.EntryRevision(raw))
	if err != nil || !ok {
		t.Fatalf("update failed: %v %s", err, msg)
	}
	_, saved, _, _ := testDeps.sitesService().SiteRawAndEffective("app.example.test")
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

	_, multi, _, _ := testDeps.sitesService().SiteRawAndEffective("multi.example.test")
	req = &simpleSiteRequest{Host: "192.0.2.99", Port: 81, Access: "everyone"}
	if ok, msg, _, _, err := testDeps.simpleUpdateSite(testDeps.NewOp(), "multi.example.test", req, haproxy.EntryRevision(multi)); err != nil || !ok {
		t.Fatalf("update failed: %v %s", err, msg)
	}
	_, after, _, _ := testDeps.sitesService().SiteRawAndEffective("multi.example.test")
	if servers := after.Value("servers").([]any); len(servers) != 2 || asMapOr(servers[0]).Value("host") != "192.0.2.5" || after.Value("backend_ip") != nil {
		t.Fatalf("several servers must stay as they were: %v", after)
	}
}

const simpleGateYAML = `- name: access.example.test
  domain: access.example.test
  access_gate: true
  authelia_enabled: true
`

func TestSimpleAccessPageChoice(t *testing.T) {
	simpleFixture(t, "root_domain: example.test\nsite_defaults: {}\n", simpleSitesYAML)
	revision := func() string {
		_, raw, _, err := testDeps.sitesService().SiteRawAndEffective("app.example.test")
		if err != nil || raw == nil {
			t.Fatal(err)
		}
		return haproxy.EntryRevision(raw)
	}
	if testDeps.simpleAccessPageReady() {
		t.Fatal("no access page yet")
	}
	ok, msg, _, _, err := testDeps.simpleUpdateSite(testDeps.NewOp(), "app.example.test", &simpleSiteRequest{Access: "gate"}, revision())
	if err != nil || ok || msg != simpleNoAccessPage {
		t.Fatalf("a site cannot go behind an access page that does not exist: %v %v %s", err, ok, msg)
	}
	if ok, msg, _ := testDeps.simpleCreateSite(testDeps.NewOp(), &simpleSiteRequest{Domain: "new.example.test", Host: "192.0.2.4", Port: 80, Access: "gate"}); ok || msg != simpleNoAccessPage {
		t.Fatalf("nor can a new one: %v %s", ok, msg)
	}

	if err := os.WriteFile(testDeps.WebsitesYAML, []byte(simpleSitesYAML+simpleGateYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	if !testDeps.simpleAccessPageReady() {
		t.Fatal("the access page is there")
	}
	ok, msg, _, _, err = testDeps.simpleUpdateSite(testDeps.NewOp(), "app.example.test", &simpleSiteRequest{Access: "gate"}, revision())
	if err != nil || !ok {
		t.Fatalf("update failed: %v %s", err, msg)
	}
	_, saved, eff, _ := testDeps.sitesService().SiteRawAndEffective("app.example.test")
	if saved.Value("zero_trust") != true || truthy(saved.Value("authelia_enabled")) || !simpleZeroTrust(eff) {
		t.Fatalf("the site is behind the access page now: %v", saved)
	}
	ok, msg, _, _, err = testDeps.simpleUpdateSite(testDeps.NewOp(), "app.example.test", &simpleSiteRequest{Access: "everyone"}, revision())
	if err != nil || !ok {
		t.Fatalf("update failed: %v %s", err, msg)
	}
	if _, saved, _, _ = testDeps.sitesService().SiteRawAndEffective("app.example.test"); saved.Value("zero_trust") != false {
		t.Fatalf("open to everyone again: %v", saved)
	}
	_, multi, _, _ := testDeps.sitesService().SiteRawAndEffective("multi.example.test")
	if ok, msg, _, _, err := testDeps.simpleUpdateSite(testDeps.NewOp(), "multi.example.test", &simpleSiteRequest{Access: "everyone"}, haproxy.EntryRevision(multi)); err != nil || !ok {
		t.Fatalf("update failed: %v %s", err, msg)
	}
	if _, after, _, _ := testDeps.sitesService().SiteRawAndEffective("multi.example.test"); after.Value("zero_trust") != nil {
		t.Fatalf("a site that never had zero trust does not gain the key: %v", after)
	}
	if ok, msg, _ := testDeps.simpleCreateSite(testDeps.NewOp(), &simpleSiteRequest{Domain: "new.example.test", Host: "192.0.2.4", Port: 80, Access: "gate"}); !ok {
		t.Fatal(msg)
	}
	if _, created, _, _ := testDeps.sitesService().SiteRawAndEffective("new.example.test"); created.Value("zero_trust") != true {
		t.Fatalf("a new site behind the access page: %v", created)
	}
	sites, err := testDeps.simpleSites(false)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range sites {
		if pycompat.Get(s, "domain") == "access.example.test" {
			t.Fatal("the access page itself is not one of the sites")
		}
	}

	// Paused, it lets nobody in, so the choice is not offered for new sites.
	if err := os.WriteFile(testDeps.WebsitesYAML, []byte(simpleSitesYAML+simpleGateYAML+"  paused: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if testDeps.simpleAccessPageReady() {
		t.Fatal("a paused access page is not ready")
	}
	if err := os.WriteFile(testDeps.ConfigYAML, []byte("root_domain: example.test\nauthelia_enabled: false\nsite_defaults: {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(testDeps.WebsitesYAML, []byte(simpleSitesYAML+simpleGateYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	if testDeps.simpleAccessPageReady() {
		t.Fatal("without sign-in an access page lets nobody in")
	}
}

func TestSimplePagesRenderForSuperadmin(t *testing.T) {
	savedLookup := testDeps.diagnosticLookup
	testDeps.diagnosticLookup = func(context.Context, string) ([]string, error) { return nil, errors.New("offline") }
	t.Cleanup(func() { testDeps.diagnosticLookup = savedLookup })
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
	if body := serve("/haproxy/simple/publish", true).Body.String(); strings.Contains(body, `id="sp-set"`) {
		t.Error("the backend set picker should be hidden when there are no sets")
	}
	if body := serve("/haproxy/simple/access", true).Body.String(); !strings.Contains(body, `id="sa-page-form"`) || !strings.Contains(body, `value="access.example.test"`) {
		t.Error("the access tab should offer to set up an access page with a suggested address")
	}
	if body := serve("/haproxy/simple/sites/app.example.test", true).Body.String(); strings.Contains(body, `value="gate"`) || !strings.Contains(body, "Set up the access page") {
		t.Error("without an access page the site page points to setting one up")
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
	if err := os.WriteFile(testDeps.ConfigYAML, []byte(simpleBackendSetsYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	body = serve("/haproxy/simple/publish", true).Body.String()
	if !strings.Contains(body, `id="sp-set"`) || !strings.Contains(body, `value="Web pool"`) || strings.Contains(body, `value="Empty pool"`) {
		t.Error("the publish form should offer populated backend sets")
	}
	// The page shows each set's addresses and marks the primary one, which
	// the script checks for the set.
	if !strings.Contains(body, `<li data-role="primary" data-host="192.0.2.10">`) ||
		!strings.Contains(body, `<li data-role="backup" data-host="192.0.2.11">`) ||
		strings.Contains(body, `id="sp-host-group" hidden`) {
		t.Error("the publish form should preview the sets and start with a typed address")
	}
	ok, msg, _ := testDeps.simpleCreateSite(testDeps.NewOp(), &simpleSiteRequest{Domain: "pool.example.test", BackendSet: "Web pool", Port: 8443})
	if !ok {
		t.Fatal(msg)
	}
	body = serve("/haproxy/simple/sites/pool.example.test", true).Body.String()
	if !strings.Contains(body, `value="Web pool" selected`) || !strings.Contains(body, `id="ss-host-group" hidden`) ||
		!strings.Contains(body, `value="8443"`) {
		t.Error("the site edit form should show the saved set and port")
	}
	body = serve("/haproxy/simple/", true).Body.String()
	if !strings.Contains(body, `<span>Backend set:</span> <span translate="no" data-i18n-skip>Web pool</span>`) ||
		!strings.Contains(body, `<span translate="no" data-i18n-skip>8443</span>`) {
		t.Error("the site card should name the backend set and its port")
	}
}

func TestSimpleServerOfABackendSet(t *testing.T) {
	site := pycompat.NewMap("name", "a", "servers_preset", "Web pool", "servers_preset_port", int64(8443),
		"servers", []any{pycompat.NewMap("name", "srv1", "host", "192.0.2.10", "port", int64(8443)),
			pycompat.NewMap("name", "srv2", "host", "192.0.2.12", "port", int64(8443))})
	if host, port, editable := simpleServer(site); host != "" || port != 8443 || !editable {
		t.Fatalf("a site on a set: %q %d %v", host, port, editable)
	}
	site.Delete("servers_preset_port")
	if _, port, _ := simpleServer(site); port != 8443 {
		t.Fatalf("an entry without the set's port field takes it from its servers: %d", port)
	}
	site.Delete("servers_preset")
	if _, _, editable := simpleServer(site); editable {
		t.Fatal("several servers typed by hand stay with the advanced pages")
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

func TestSimpleServerChecks(t *testing.T) {
	server := func(status, check string, code int64) any {
		return pycompat.NewMap("server", "app1", "status", status, "check_status", check, "check_code", code)
	}
	for _, tc := range []struct {
		name     string
		servers  []any
		settling bool
		checking bool
		reason   string
		code     int64
	}{
		// What HAProxy 2.8 and 3.4 say right after a reload, before the
		// first check of a new server.
		{"not checked yet", []any{server("UP 1/3", "INI", 0)}, false, true, "", 0},
		{"first check running", []any{server("UP 1/3", "* INI", 0)}, false, true, "", 0},
		{"works", []any{server("UP", "L7OK", 200)}, false, false, "", 0},
		{"works, next check running", []any{server("UP", "* L7OK", 200)}, false, false, "", 0},
		{"a result carried over the reload", []any{server("UP", "L7OK", 200)}, true, true, "", 0},
		{"on its way down", []any{server("UP 2/3", "L7STS", 403)}, false, true, "status", 403},
		{"answers 403", []any{server("DOWN", "L7STS", 403)}, false, false, "status", 403},
		{"coming back", []any{server("DOWN 1/2", "L7OK", 200)}, false, true, "", 0},
		{"refuses connections", []any{server("DOWN", "L4CON", 0)}, false, false, "connect", 0},
		{"does not connect in time", []any{server("DOWN", "* L4TOUT", 0)}, false, false, "connect", 0},
		{"TLS fails", []any{server("DOWN", "L6RSP", 0)}, false, false, "tls", 0},
		{"drops the connection", []any{server("DOWN", "SOCKERR", 0)}, false, false, "answer", 0},
		{"does not speak HTTP", []any{server("DOWN", "L7RSP", 0)}, false, false, "answer", 0},
		{"answers too late", []any{server("DOWN", "L7TOUT", 0)}, false, false, "timeout", 0},
		{"one of two fails", []any{server("UP", "L7OK", 200), server("DOWN", "L7STS", 500)}, false, false, "status", 500},
		{"switched off by hand", []any{server("MAINT", "L7STS", 403)}, true, false, "", 0},
		{"without checks", []any{server("no check", "", 0)}, true, false, "", 0},
	} {
		checking, failure := simpleServerChecks(tc.servers, tc.settling, 200)
		reason, code, expected := "", int64(0), int64(0)
		if failure != nil {
			reason, code, expected = failure.Value("reason").(string), failure.Value("code").(int64), failure.Value("expected").(int64)
		}
		if checking != tc.checking || reason != tc.reason || code != tc.code || (reason == "status") != (expected == 200) {
			t.Errorf("%s: checking %v, %q %d (expected %d)", tc.name, checking, reason, code, expected)
		}
	}
}

func TestSimpleSiteAPISeesAFailedHealthCheck(t *testing.T) {
	dir := simpleFixture(t, "root_domain: example.test\n", simpleSitesYAML)
	socket := filepath.Join(dir, "admin.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var row, uptime atomic.Value
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			asked, _ := io.ReadAll(conn)
			if strings.Contains(string(asked), "show info") {
				_, _ = io.WriteString(conn, "Name: HAProxy\nUptime_sec: "+uptime.Load().(string)+"\n")
			} else {
				_, _ = io.WriteString(conn, "# pxname,svname,status,check_status,check_code\nbe_app,one,"+row.Load().(string)+"\n")
			}
			_ = conn.Close()
		}
	}()
	savedRuntime, savedSocket := testDeps.runtime, testDeps.SOCKET
	testDeps.runtime = proxyruntime.New(proxyruntime.Config{Socket: socket, DisplayNames: func() map[string]string {
		return map[string]string{"be_app": "app.example.test"}
	}})
	testDeps.SOCKET = socket
	t.Cleanup(func() { testDeps.runtime, testDeps.SOCKET = savedRuntime, savedSocket })

	for _, tc := range []struct {
		name, row, uptime, status, text string
		checking                        bool
		code                            int64
	}{
		{"just reloaded", "UP 1/3,INI,", "0", simpleStatusOK, simpleStatusText[simpleStatusOK], true, 0},
		{"carried over", "UP,L7OK,200", "2", simpleStatusOK, simpleStatusText[simpleStatusOK], true, 0},
		{"works", "UP,L7OK,200", "60", simpleStatusOK, simpleStatusText[simpleStatusOK], false, 0},
		{"answers 403", "DOWN,L7STS,403", "60", simpleStatusDown, simpleStatusUnexpected, false, 403},
		{"does not answer", "DOWN,L4CON,", "60", simpleStatusDown, simpleStatusText[simpleStatusDown], false, 0},
	} {
		row.Store(tc.row)
		uptime.Store(tc.uptime)
		view, err := testDeps.simpleSiteByName("app.example.test")
		if err != nil {
			t.Fatal(err)
		}
		// The test fixture has no certificates: a working site says so.
		status := view.Value("status")
		if status == simpleStatusCertificate {
			status = simpleStatusOK
		}
		site, err := decodeDTO[api.SimpleSite](view)
		if err != nil {
			t.Fatal(err)
		}
		if status != tc.status || site.Checking != tc.checking || (tc.status == simpleStatusDown && site.StatusText != tc.text) {
			t.Errorf("%s: %+v", tc.name, site)
		}
		if (tc.code != 0) != (site.Check != nil && site.Check.Code == tc.code && site.Check.Expected == 200) {
			t.Errorf("%s: check %+v", tc.name, site.Check)
		}
	}
}

func TestSimplePublishChecksOnlyTheConnection(t *testing.T) {
	simpleFixture(t, "root_domain: example.test\n", simpleSitesYAML)
	create := func(domain string, connectCheck any) *pycompat.Map {
		t.Helper()
		req, msg := parseSimpleSiteFixture(pycompat.NewMap("domain", domain, "host", "192.0.2.4", "port", int64(80), "connect_check", connectCheck), true)
		if msg != "" {
			t.Fatal(msg)
		}
		if ok, msg, _ := testDeps.simpleCreateSite(testDeps.NewOp(), req); !ok {
			t.Fatal(msg)
		}
		_, raw, _, err := testDeps.sitesService().SiteRawAndEffective(domain)
		if err != nil || raw == nil {
			t.Fatal(err)
		}
		return raw
	}
	if site := create("soft.example.test", true); site.Value("tcp_check") != true || simpleExpectedStatus(site) != 0 {
		t.Fatalf("the connection alone is checked: %v", site)
	}
	if site := create("strict.example.test", nil); site.Value("tcp_check") != nil || simpleExpectedStatus(site) != 200 {
		t.Fatalf("an ordinary site keeps the HTTP check: %v", site)
	}
	// A save from the site page never touches the check.
	if req, _ := parseSimpleSiteFixture(pycompat.NewMap("host", "192.0.2.4", "port", int64(80), "connect_check", true), false); req.ConnectCheck {
		t.Fatal("the site page does not change how the server is checked")
	}
}

func TestSimpleBackendProbeChoosesTheCheck(t *testing.T) {
	simpleFixture(t, "root_domain: example.test\nsite_defaults: {health_uri: /ready}\n",
		"sites:\n- {name: app.example.test, domain: app.example.test, backend_ip: 192.0.2.1, backend_port: 80, health_status: 204}\n"+
			"- {name: tcp.example.test, domain: tcp.example.test, backend_ip: 192.0.2.1, backend_port: 80, tcp_check: true}\n")
	var answer atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ready" || !strings.HasSuffix(r.Host, ".example.test") {
			w.WriteHeader(http.StatusTeapot)
			return
		}
		w.WriteHeader(int(answer.Load()))
	}))
	defer server.Close()
	savedDial := testDeps.diagnosticDial
	testDeps.diagnosticDial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", server.Listener.Addr().String())
	}
	t.Cleanup(func() { testDeps.diagnosticDial = savedDial })
	for _, tc := range []struct {
		domain, site           string
		answer, want, expected int64
		connect                bool
	}{
		{"new.example.test", "", 200, 200, 200, false},
		{"new.example.test", "", 302, 302, 200, true},
		{"new.example.test", "", 403, 403, 200, true},
		{"new.example.test", "", 502, 502, 200, false},
		// Not about the page: the server did not take the request itself.
		{"new.example.test", "", 400, 400, 200, false},
		{"new.example.test", "", 421, 421, 200, false},
		{"new.example.test", "", 429, 429, 200, false},
		{"", "", 403, 0, 0, false}, // no address typed yet
		{"", "app.example.test", 403, 403, 204, false},
		{"", "tcp.example.test", 403, 0, 0, false},
	} {
		answer.Store(tc.answer)
		out := testDeps.simpleBackendProbe("192.0.2.10", 80, tc.domain, tc.site)
		if !out.Reachable || out.HTTPStatus != tc.want || out.ExpectedStatus != tc.expected || out.ConnectCheck != tc.connect {
			t.Errorf("%+v: %+v", tc, out)
		}
	}
}
