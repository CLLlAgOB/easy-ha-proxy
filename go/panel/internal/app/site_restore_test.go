package app

import (
	"bufio"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"easy-ha-proxy/panel/internal/audit"
	"easy-ha-proxy/panel/internal/config"
	"easy-ha-proxy/panel/internal/haproxy"
	"easy-ha-proxy/panel/internal/security"
	"easy-ha-proxy/panel/shared/pycompat"
	"easy-ha-proxy/panel/shared/pyyaml"
)

const officeSet = "backend_presets:\n- {name: office, id: 0123456789ab, servers: [{name: a1, host: 192.0.2.50}]}\n"

type configFixture struct{ dir string }

// newConfigFixture is a panel config directory of its own, with access pages.
func newConfigFixture(t *testing.T, vars, sites string) *configFixture {
	t.Helper()
	f := newSignInFixture(t, vars, sites)
	tcp, udp, mtls, pages := testDeps.TCPYAML, testDeps.UDPYAML, testDeps.mtlsDir, testDeps.portalRootDir
	testDeps.TCPYAML, testDeps.UDPYAML = filepath.Join(f.dir, "tcp.yml"), filepath.Join(f.dir, "udp.yml")
	testDeps.mtlsDir, testDeps.portalRootDir = filepath.Join(f.dir, "mtls"), filepath.Join(f.dir, "pages")
	t.Cleanup(func() {
		testDeps.TCPYAML, testDeps.UDPYAML, testDeps.mtlsDir, testDeps.portalRootDir = tcp, udp, mtls, pages
	})
	for _, dir := range []string{testDeps.portalRootDir, testDeps.mtlsDir} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	c := &configFixture{dir: f.dir}
	c.write(t, "tcp.yml", "tcp_proxies: []\n")
	c.write(t, "udp.yml", "udp_forwards: []\n")
	c.write(t, "mtls/issuers-office.list", "Office\n")
	return c
}

func (c *configFixture) write(t *testing.T, name, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(c.dir, name), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (c *configFixture) site(t *testing.T, name string) *pycompat.Map {
	t.Helper()
	data, err := haproxy.LoadYAML(testDeps.WebsitesYAML)
	if err != nil {
		t.Fatal(err)
	}
	list, _ := pycompat.AsList(data.Value("sites"))
	for _, s := range list {
		if m, ok := pycompat.AsMap(s); ok && m.Value("name") == name {
			return m
		}
	}
	return nil
}

// answeringControld says yes to every request.
func answeringControld(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "ehp")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "c.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close(); os.RemoveAll(dir) })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			bufio.NewReader(conn).ReadString('\n')
			conn.Write([]byte("OK " + base64.StdEncoding.EncodeToString([]byte(`{"ok": true}`)) + "\n"))
			conn.Close()
		}
	}()
	return path
}

func siteEntry(name string, more ...any) *pycompat.Map {
	m := pycompat.NewMap("name", name, "domain", strings.ReplaceAll(name, "_", "-")+".example.test", "backend_ip", "192.0.2.1", "backend_port", int64(80))
	for i := 0; i < len(more); i += 2 {
		m.Set(more[i], more[i+1])
	}
	return m
}

func TestASiteCannotTakeTheAddressOrANameTheConfigurationUses(t *testing.T) {
	c := newConfigFixture(t, signInVars, "sites:\n- {name: tun, domain: tun.example.test, tcp_passthrough: true, backend_ip: 192.0.2.1, backend_port: 443}\n"+
		"- {name: stats, domain: old.example.test, backend_ip: 192.0.2.1, backend_port: 80}\n")
	c.write(t, "tcp.yml", "tcp_proxies:\n- {name: db, bind_port: 5432, backend_host: 192.0.2.9, backend_port: 5432}\n")
	service := testDeps.sitesService()
	add := func(name, domain string) string {
		t.Helper()
		ok, msg := service.AddSiteMinimal(testDeps.NewOp(), name, domain, "192.0.2.1", int64(80), pycompat.NewMap())
		if ok {
			return ""
		}
		return msg
	}
	for _, domain := range []string{"ha.example.test", "aut.example.test"} {
		if msg := add("site", domain); msg != controlPlaneTaken {
			t.Errorf("%s: %q", domain, msg)
		}
	}
	for _, name := range []string{"admin", "authelia", "access-portal", "http_challenge", "tls_mtls_1", "other", "tcp_db", "tun_tcp"} {
		if msg := add(name, "new.example.test"); !strings.HasPrefix(msg, "Choose another name: ") {
			t.Errorf("%s: %q", name, msg)
		}
	}
	if msg := add("tcp_other", "new.example.test"); msg != "" {
		t.Errorf("a free name was refused: %q", msg)
	}
	// A site that already serves under such a name can still be edited.
	old := c.site(t, "stats")
	if ok, msg, err := service.SaveSiteFromJSON(testDeps.NewOp(), pycompat.CopyMap(old), "stats", haproxy.EntryRevision(old)); err != nil || !ok {
		t.Errorf("editing the old site: %q, %v", msg, err)
	}
	// The same clash from the side of the TCP proxy.
	if ok, msg, _ := testDeps.forwardsService().RestoreTCPProxy(testDeps.NewOp(), pycompat.NewMap("name", "other", "bind_port", int64(9000),
		"backend_host", "192.0.2.9", "backend_port", int64(9000)), nil); ok || !strings.HasPrefix(msg, "Choose another name: ") {
		t.Errorf("a TCP proxy over the site tcp_other: %q", msg)
	}
}

func TestAPassthroughSiteIsComparedByTheNamesItReallyHas(t *testing.T) {
	c := newConfigFixture(t, signInVars, "sites:\n"+
		"- {name: tcp_db, domain: db.example.test, tcp_passthrough: true, backend_ip: 192.0.2.1, backend_port: 443}\n"+
		"- {name: found, domain: found.example.test, tcp_passthrough: true, backend_ip: 192.0.2.1, backend_port: 443, paused: true}\n"+
		"- {name: mtls_1, domain: plain.example.test, backend_ip: 192.0.2.1, backend_port: 80}\n"+
		"- {name: mtls_2, domain: tunnel.example.test, tcp_passthrough: true, backend_ip: 192.0.2.1, backend_port: 443}\n")
	c.write(t, "tcp.yml", "tcp_proxies:\n- {name: db, bind_port: 5432, backend_host: 192.0.2.9, backend_port: 5432}\n")
	service, forwards := testDeps.sitesService(), testDeps.forwardsService()
	edit := func(name string, more ...any) (bool, string) {
		t.Helper()
		stored := c.site(t, name)
		sent := pycompat.CopyMap(stored)
		for i := 0; i < len(more); i += 2 {
			sent.Set(more[i], more[i+1])
		}
		ok, msg, err := service.SaveSiteFromJSON(testDeps.NewOp(), sent, name, haproxy.EntryRevision(stored))
		if err != nil {
			t.Fatal(err)
		}
		return ok, msg
	}
	const taken = "Choose another name: "

	// be_tcp_db_tcp of the site and be_tcp_db of the proxy live side by side.
	if ok, msg := edit("tcp_db"); !ok {
		t.Errorf("editing the site beside the proxy db: %q", msg)
	}
	for _, paused := range []bool{true, false} {
		if ok, msg := service.SetSitePause(testDeps.NewOp(), "tcp_db", "paused", paused, false); !ok {
			t.Errorf("paused %v beside the proxy db: %q", paused, msg)
		}
	}
	proxy := func(name string, port int64) *pycompat.Map {
		return pycompat.NewMap("name", name, "bind_port", port, "backend_host", "192.0.2.9", "backend_port", port)
	}
	if ok, msg, err := forwards.SaveTCPFromJSON(testDeps.NewOp(), proxy("db", 5432), "db", forwards.TCPRevision("db")); err != nil || !ok {
		t.Errorf("editing the proxy beside the site tcp_db: %q, %v", msg, err)
	}
	if ok, msg, _ := forwards.SaveTCPFromJSON(testDeps.NewOp(), proxy("db_tcp", 5433), "", nil); ok || !strings.HasPrefix(msg, taken) {
		t.Errorf("a proxy over the backend of the site tcp_db: %v %q", ok, msg)
	}
	c.write(t, "tcp.yml", "tcp_proxies:\n- {name: db_tcp, bind_port: 5433, backend_host: 192.0.2.9, backend_port: 5433}\n")
	if ok, msg := edit("tcp_db"); ok || !strings.HasPrefix(msg, taken) {
		t.Errorf("a site over the backend of the proxy db_tcp: %v %q", ok, msg)
	}

	// sni_found and sni_mtls_1 are conditions of the router.
	if ok, msg := service.SetSitePause(testDeps.NewOp(), "found", "paused", false, false); ok || !strings.HasPrefix(msg, taken) {
		t.Errorf("resume of found: %v %q", ok, msg)
	}
	if ok, msg := edit("mtls_1"); !ok {
		t.Errorf("an ordinary site has no such condition: %q", msg)
	}
	if ok, msg := edit("mtls_1", "tcp_passthrough", true); ok || !strings.HasPrefix(msg, taken) {
		t.Errorf("mtls_1 turned into a passthrough site: %v %q", ok, msg)
	}
	if ok, msg := edit("mtls_2"); !ok {
		t.Errorf("editing a passthrough site that runs under the name: %q", msg)
	}
}

func TestASiteComesBackOnlyWithWhatItNeeds(t *testing.T) {
	c := newConfigFixture(t, signInVars+"geoip_country_codes: [DE]\n", "sites:\n"+
		"- {name: far, domain: far.example.test, backend_ip: 192.0.2.1, backend_port: 80, geo_countries: [FR], paused: true}\n"+
		"- {name: vault, domain: vault.example.test, backend_ip: 192.0.2.1, backend_port: 80, mtls_mode: required, mtls_ca_id: gone, paused: true}\n"+
		"- {name: fine, domain: fine.example.test, backend_ip: 192.0.2.1, backend_port: 80, geo_countries: [DE], mtls_mode: required, mtls_ca_id: office, paused: true}\n")
	service := testDeps.sitesService()
	const noCountry, noCA = "Select these countries on the global GeoIP page first: FR", "is not trusted for client authentication"
	for name, want := range map[string]string{"far": noCountry, "vault": noCA} {
		if ok, msg := service.SetSitePause(testDeps.NewOp(), name, "paused", false, false); ok || !strings.Contains(msg, want) {
			t.Errorf("resume of %s: %v %q", name, ok, msg)
		}
	}
	if ok, msg := service.SetSitePause(testDeps.NewOp(), "fine", "paused", false, false); !ok {
		t.Errorf("resume of a complete site: %q", msg)
	}
	if ok, msg, _ := service.RestoreSite(testDeps.NewOp(), siteEntry("back", "geo_countries", []any{"FR"}), nil); ok || !strings.Contains(msg, noCountry) {
		t.Errorf("restore without the country: %q", msg)
	}
	ok, msg, info := service.RestoreSite(testDeps.NewOp(), siteEntry("safe", "mtls_mode", "required", "mtls_ca_id", "gone"), nil)
	if !ok || c.site(t, "safe").Value("paused") != true || !strings.Contains(pycompat.OrStr(info.Value("warning")), noCA) {
		t.Errorf("restore without the authority: %v %q %v", ok, msg, info)
	}
	// Both things the operator has to do are named, not only the last one.
	testDeps.autheliaLoadRulesYAML = func() (string, error) { return "", os.ErrPermission }
	ok, msg, info = service.RestoreSite(testDeps.NewOp(), pycompat.NewMap("name", "help", "domain", "help.example.test", "access_gate", true,
		"mtls_mode", "required", "mtls_ca_id", "gone"), nil)
	warning := pycompat.OrStr(info.Value("warning"))
	if !ok || c.site(t, "help").Value("paused") != true || !strings.Contains(warning, "The site came back paused. ") || !strings.Contains(warning, "login rule could not be added") {
		t.Errorf("service site without the authority and the rule: %v %q %v", ok, msg, info)
	}
}

func TestAnEntryFromTheTrashFollowsItsBackendSet(t *testing.T) {
	c := newConfigFixture(t, signInVars+officeSet, "sites: []\n")
	linked := func(name, id string, more ...any) *pycompat.Map {
		m := pycompat.NewMap("name", name, "servers_preset", "office", "servers_preset_id", id, "servers_preset_port", int64(8080),
			"servers", []any{pycompat.NewMap("name", "a1", "host", "192.0.2.4", "port", int64(8080))})
		for i := 0; i < len(more); i += 2 {
			m.Set(more[i], more[i+1])
		}
		return m
	}
	const here, gone = "0123456789ab", "ffffffffffff"
	firstHost := func(m *pycompat.Map) any {
		list, _ := pycompat.AsList(m.Value("servers"))
		if len(list) == 0 {
			return nil
		}
		return pycompat.Get(list[0], "host")
	}
	service := testDeps.sitesService()
	if ok, msg, info := service.RestoreSite(testDeps.NewOp(), linked("app", here, "domain", "app.example.test"), nil); !ok || firstHost(c.site(t, "app")) != "192.0.2.50" || info.Value("warning") != "" {
		t.Errorf("site: %v %q %v", ok, msg, c.site(t, "app"))
	}
	forwards := testDeps.forwardsService()
	if ok, msg, _ := forwards.RestoreTCPProxy(testDeps.NewOp(), linked("db", here, "bind_port", int64(5432)), nil); !ok {
		t.Errorf("tcp: %q", msg)
	}
	data, _ := haproxy.LoadYAML(testDeps.TCPYAML)
	list, _ := pycompat.AsList(data.Value("tcp_proxies"))
	if len(list) != 1 || firstHost(list[0].(*pycompat.Map)) != "192.0.2.50" {
		t.Errorf("tcp.yml: %v", list)
	}

	socket := testDeps.haproxyControlSocket
	t.Cleanup(func() { testDeps.haproxyControlSocket = socket })
	testDeps.haproxyControlSocket = answeringControld(t)
	if ok, msg, _ := testDeps.forwardsService().RestoreUDPForward(testDeps.NewOp(), pycompat.NewMap("name", "vpn", "listen_port", int64(51820), "backend_host", "192.0.2.4",
		"backend_port", int64(51820), "servers_preset", "office", "servers_preset_id", here), nil); !ok {
		t.Errorf("udp: %q", msg)
	}
	data, _ = haproxy.LoadYAML(testDeps.UDPYAML)
	list, _ = pycompat.AsList(data.Value("udp_forwards"))
	if len(list) != 1 || pycompat.Get(list[0], "backend_host") != "192.0.2.50" {
		t.Errorf("udp.yml: %v", data)
	}

	c.write(t, "vars.yml", signInVars)
	ok, msg, info := service.RestoreSite(testDeps.NewOp(), linked("lone", gone, "domain", "lone.example.test"), nil)
	lone := c.site(t, "lone")
	if !ok || firstHost(lone) != "192.0.2.4" || lone.Value("servers_preset") != nil || !strings.Contains(pycompat.OrStr(info.Value("warning")), "no longer follows a backend set") {
		t.Errorf("site without its set: %v %q %v %v", ok, msg, lone, info)
	}
}

func TestADeletedAccessPageGoesBackToTheSiteThatIsThereAgain(t *testing.T) {
	const gate = "- {name: help, domain: new.example.test, access_gate: true}\n"
	c := newConfigFixture(t, signInVars, "sites:\n"+gate)
	trashDir := testDeps.trashDirectory
	testDeps.trashDirectory = t.TempDir()
	t.Cleanup(func() { testDeps.trashDirectory = trashDir })
	page := func(text string) {
		t.Helper()
		if _, err := testDeps.portals().PortalUpload("help", "guide.txt", strings.NewReader(text)); err != nil {
			t.Fatal(err)
		}
	}
	page("first")
	stored, err := testDeps.portals().PortalDiscard("help", float64(time.Now().Unix()))
	if err != nil || stored == "" {
		t.Fatalf("%q, %v", stored, err)
	}
	a := testApp(t)
	restore := func() string {
		t.Helper()
		id, err := testDeps.TrashKeep(testDeps.NewOp(), "site", "help", pycompat.NewMap("name", "help", "domain", "old.example.test", "access_gate", true),
			pycompat.NewMap("access_page", stored))
		if err != nil {
			t.Fatal(err)
		}
		testDeps.trashStore().TrashCommit(id)
		c := adminPost(a, "/", "application/json", `{"source": "panel", "id": "`+id+`"}`)
		if err := a.handlers["routes.api_trash_restore"](c); err != nil {
			t.Fatal(err)
		}
		return c.W.(*httptest.ResponseRecorder).Body.String()
	}
	// The page shows the warning, not the message; nothing is there to apply.
	answer, err := pyyaml.JSONLoads([]byte(restore()))
	if err != nil || pycompat.Get(answer, "ok") != true || pycompat.Get(answer, "apply_needed") != nil ||
		!strings.Contains(pycompat.OrStr(pycompat.Get(answer, "warning")), "only the text and files of its access page were put back") {
		t.Fatalf("%v, %v", answer, err)
	}
	settings, err := testDeps.portals().PortalSettings("help")
	if err != nil {
		t.Fatal(err)
	}
	if files, _ := pycompat.AsList(settings.Value("files")); len(files) != 1 {
		t.Fatalf("the page came back without its file: %v", settings)
	}
	if got := c.site(t, "help"); got == nil || got.Value("domain") != "new.example.test" {
		t.Fatalf("the site did not keep its settings: %v", got)
	}
	// Nothing left to put back: the usual answer about the name.
	if again := restore(); !strings.Contains(again, "already exists") {
		t.Fatal(again)
	}
}

func TestABrokenBackendSetOnDiskDoesNotStopTheUDPForwards(t *testing.T) {
	c := newConfigFixture(t, signInVars+"backend_presets:\n- {name: office, id: 0123456789ab, servers: [192.0.2.6]}\n", "sites: []\n")
	c.write(t, "udp.yml", "udp_forwards:\n- {name: vpn, listen_port: 51820, backend_host: 192.0.2.6, backend_port: 51820, servers_preset: office, servers_preset_id: 0123456789ab}\n")
	ok, _, msg, err := testDeps.ReconcileUDP(testDeps.NewOp())
	if ok || (err == nil && msg == "") {
		t.Fatalf("no word about the set: %v %q %v", ok, msg, err)
	}
}

func TestRawVarsWithAliasesOrABrokenSetAreRefused(t *testing.T) {
	c := newConfigFixture(t, signInVars, "sites: []\n")
	save := func(text string) *pycompat.Map {
		t.Helper()
		raw, err := os.ReadFile(testDeps.ConfigYAML)
		if err != nil {
			t.Fatal(err)
		}
		result, err := testDeps.SaveRawVars(testDeps.NewOp(), text, varsRevision(raw))
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	aliased := signInVars + "one: &x 5\ntwo: *x\n"
	for text, want := range map[string]string{
		aliased: "aliases are not allowed",
		signInVars + "one: &m {a: 1}\ntwo: {<<: *m}\n":                       "aliases are not allowed",
		signInVars + "backend_presets:\n- {name: b, servers: [192.0.2.6]}\n": "backend set",
	} {
		if r := save(text); r.Value("ok") == true || !strings.Contains(pycompat.OrStr(r.Value("error")), want) {
			t.Errorf("%q: %v", text, r)
		}
	}
	c.write(t, "vars.yml", aliased)
	if r := save(signInVars + "one: 5\n"); r.Value("ok") != true {
		t.Errorf("a file that holds an alias cannot be corrected: %v", r)
	}
}

func TestTheOnlyServerAndBackendIPMustAgree(t *testing.T) {
	c := newConfigFixture(t, signInVars+officeSet, "sites:\n- {name: app, domain: app.example.test, backend_ip: 192.0.2.10, backend_port: 80}\n")
	save := func(ip string, more ...any) (bool, string) {
		t.Helper()
		stored := c.site(t, "app")
		sent := siteEntry("app", append([]any{"backend_ip", ip}, more...)...)
		ok, msg, err := testDeps.sitesService().SaveSiteFromJSON(testDeps.NewOp(), sent, "app", haproxy.EntryRevision(stored))
		if err != nil {
			t.Fatal(err)
		}
		return ok, msg
	}
	server := func(ip string) any { return pycompat.NewMap("name", "srv1", "host", ip, "port", int64(80)) }
	if ok, msg := save("192.0.2.20", "servers", []any{server("192.0.2.10")}); ok || !strings.Contains(msg, "'192.0.2.10:80'") || !strings.Contains(msg, "'192.0.2.20:80'") {
		t.Errorf("%v %q", ok, msg)
	}
	for name, more := range map[string][]any{
		"the same address": {"servers", []any{server("192.0.2.20")}},
		"several servers":  {"servers", []any{server("192.0.2.10"), pycompat.NewMap("name", "srv2", "host", "192.0.2.11", "port", int64(80))}},
		"a backend set":    {"servers_preset", "office", "servers_preset_port", int64(80)},
		"no list":          nil,
	} {
		if ok, msg := save("192.0.2.20", more...); !ok {
			t.Errorf("%s: %q", name, msg)
		}
	}
}

func adminPost(a *App, path, contentType, body string) *Ctx {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	r.Header.Set("Content-Type", contentType)
	return &Ctx{App: a, W: httptest.NewRecorder(), R: r, ID: &security.Identity{User: "admin", IsSuperadmin: true}}
}

// Deleting a site takes the lock of the sites and then the one of its page.
func TestSavingAnAccessPageWaitsForTheSitesBeforeItTakesThePage(t *testing.T) {
	newConfigFixture(t, signInVars, "sites:\n- {name: help, domain: help.example.test, access_gate: true}\n")
	settings, err := testDeps.portals().PortalSettings("help")
	if err != nil {
		t.Fatal(err)
	}
	a := testApp(t)
	c := adminPost(a, "/", "application/json", `{"enabled": true, "text": "Read this", "revision": "`+pycompat.OrStr(settings.Value("revision"))+`", "files": []}`)
	c.Args = map[string]string{"name": "help"}
	release, err := testDeps.NewOp().Lock("websites")
	if err != nil {
		t.Fatal(err)
	}
	saved := make(chan error, 1)
	go func() { saved <- a.handlers["access_portal.settings"](c) }()
	time.Sleep(300 * time.Millisecond)
	page := make(chan error, 1)
	go func() { _, err := testDeps.portals().PortalDelete("help", strings.Repeat("0", 32)); page <- err }()
	select {
	case err := <-page:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(3 * time.Second):
		t.Error("the save holds the page while it waits for the sites")
	}
	release()
	if err := <-saved; err != nil {
		t.Fatal(err)
	}
	if body := c.W.(*httptest.ResponseRecorder).Body.String(); !strings.Contains(body, `"routing_changed": true`) && !strings.Contains(body, `"routing_changed":true`) {
		t.Fatalf("the save did not reach the site: %s", body)
	}
}

func TestAStalledAccessPageSaveDoesNotStopOtherSites(t *testing.T) {
	newConfigFixture(t, signInVars, "sites:\n- {name: help, domain: help.example.test, access_gate: true}\n"+
		"- {name: app, domain: app.example.test, backend_ip: 192.0.2.1, backend_port: 80}\n")
	a := testApp(t)
	c := adminPost(a, "/", "application/json", "")
	body, send := io.Pipe()
	c.R.Body = body
	c.Args = map[string]string{"name": "help"}
	saved := make(chan error, 1)
	go func() { saved <- a.handlers["access_portal.settings"](c) }()
	// The write returns once the handler has begun to read; the rest never comes.
	if _, err := send.Write([]byte("{")); err != nil {
		t.Fatal(err)
	}
	other := make(chan string, 1)
	go func() {
		ok, msg := testDeps.sitesService().SetSitePause(testDeps.NewOp(), "app", "paused", true, false)
		if ok {
			msg = ""
		}
		other <- msg
	}()
	select {
	case msg := <-other:
		if msg != "" {
			t.Error(msg)
		}
	case <-time.After(3 * time.Second):
		t.Error("another site cannot be changed while the body is on its way")
	}
	send.Close()
	<-saved
}

func TestTheChangeLogTellsAWhitelistRemovalFromAnAddition(t *testing.T) {
	dir := t.TempDir()
	list := filepath.Join(dir, "whitelist.ip")
	if err := os.WriteFile(list, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	a := New(&config.Config{SecretKey: "test-secret", WhitelistGlobal: list, AuditDatabase: filepath.Join(dir, "audit", "audit.db"),
		HAProxySocket: filepath.Join(dir, "none.sock"), ControldSocket: filepath.Join(dir, "none2.sock")}, nil, "../../web/templates")
	for range 2 {
		if err := a.handlers["routes.api_whitelist_global"](adminPost(a, "/", "application/x-www-form-urlencoded", "ip=192.0.2.7")); err != nil {
			t.Fatal(err)
		}
	}
	events, _ := pycompat.AsList(a.Deps.Audit().Query(audit.AuditQuery{Limit: 10}).Value("events"))
	var actions []string
	for _, e := range events {
		actions = append(actions, pycompat.OrStr(pycompat.Get(e, "action")))
	}
	if strings.Join(actions, " ") != "whitelist.remove whitelist.add" {
		t.Fatalf("newest first: %v", actions)
	}
}
