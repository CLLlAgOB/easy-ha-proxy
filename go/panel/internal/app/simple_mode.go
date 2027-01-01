package app

// The simple interface mode: a few plain pages for someone who only wants to
// publish a site. It is a view over the same configuration the advanced pages
// edit, never a second copy. Switching modes changes nothing on the gateway,
// and a simple save keeps every field it does not show: it changes the raw
// site entry in place, as the advanced editor's form fallback does.

import (
	"easy-ha-proxy/panel/internal/api"
	"easy-ha-proxy/panel/internal/backendsets"
	"easy-ha-proxy/panel/internal/haproxy"
	"easy-ha-proxy/panel/internal/sitediagnostics"
	"easy-ha-proxy/panel/shared/pycompat"
	"easy-ha-proxy/panel/shared/validation"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"easy-ha-proxy/panel/shared/pyyaml"
)

const (
	uiModeSimple   = "simple"
	uiModeAdvanced = "advanced"
)

func validUIMode(mode string) bool { return mode == uiModeSimple || mode == uiModeAdvanced }

// defaultUIMode is the mode of an administrator who has not chosen one. A new
// installation writes panel_default_ui_mode: simple; a gateway installed
// earlier has no such key and keeps the advanced pages it already knows.
func (deps *Deps) defaultUIMode() string {
	raw, err := deps.readVarsBytes()
	if err != nil {
		return uiModeAdvanced
	}
	data, err := parseVars(raw)
	if err != nil {
		return uiModeAdvanced
	}
	if mode := strings.ToLower(pycompat.OrStr(data.Value("panel_default_ui_mode"))); validUIMode(mode) {
		return mode
	}
	return uiModeAdvanced
}

func (deps *Deps) loadUIPrefs() map[string]string {
	out := map[string]string{}
	raw, err := os.ReadFile(deps.uiPrefsPath)
	if err != nil {
		return out
	}
	v, err := pyyaml.JSONLoads(raw)
	if err != nil {
		return out
	}
	users, _ := pycompat.AsMap(pycompat.Get(v, "users"))
	if users == nil {
		return out
	}
	users.Each(func(k, val any) {
		if mode, ok := val.(string); ok && validUIMode(mode) {
			out[pyStr(k)] = mode
		}
	})
	return out
}

func (deps *Deps) saveUserUIMode(user, mode string) error {
	if user == "" || !validUIMode(mode) {
		return &ValueError{Msg: "Unsupported interface mode"}
	}
	deps.uiPrefsMu.Lock()
	defer deps.uiPrefsMu.Unlock()
	prefs := deps.loadUIPrefs()
	prefs[user] = mode
	names := make([]string, 0, len(prefs))
	for name := range prefs {
		names = append(names, name)
	}
	sort.Strings(names)
	users := pycompat.NewMap()
	for _, name := range names {
		users.Set(name, prefs[name])
	}
	text, err := pycompat.PyJSON(pycompat.NewMap("users", users), pycompat.JSONOpts{})
	if err != nil {
		return err
	}
	path := deps.uiPrefsPath
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".ui-preferences-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.WriteString(text); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// UIMode is the interface mode of the signed-in administrator. Only a
// superadmin sees the administration pages at all, so everyone else stays on
// the advanced layout (which shows them the dashboard alone).
func (c *Ctx) UIMode() string {
	if c.uiMode != "" {
		return c.uiMode
	}
	mode := uiModeAdvanced
	if c.ID != nil && c.ID.IsSuperadmin {
		// Every page asks, so both answers are kept until their file changes:
		// parsing vars.yml on each page cost about 0.3 ms of a 1.1 ms page.
		deps := c.App.Deps
		if chosen, ok := deps.uiPrefsMemo.get(deps.uiPrefsPath, deps.loadUIPrefs)[c.ID.User]; ok {
			mode = chosen
		} else {
			mode = deps.uiDefaultMemo.get(deps.ConfigYAML, deps.defaultUIMode)
		}
	}
	c.uiMode = mode
	return mode
}

// ---- site view ----

// simpleSiteStatus codes, each shown with a sentence in the page.
const (
	simpleStatusOK           = "ok"
	simpleStatusPaused       = "paused"
	simpleStatusMaintenance  = "maintenance"
	simpleStatusNotPublished = "not_published"
	simpleStatusDown         = "down"
	simpleStatusPartial      = "partial"
	simpleStatusCertificate  = "certificate"
	simpleStatusCertSoon     = "certificate_soon"
	simpleStatusUnknown      = "unknown"
)

// simpleStatusText: each status as a whole sentence (translated whole).
var simpleStatusText = map[string]string{
	simpleStatusOK:           "Works",
	simpleStatusPaused:       "Publication paused",
	simpleStatusMaintenance:  "Maintenance page is shown",
	simpleStatusNotPublished: "Not published yet",
	simpleStatusDown:         "The site's server does not answer",
	simpleStatusPartial:      "Some of the site's servers do not answer",
	simpleStatusCertificate:  "No valid certificate",
	simpleStatusCertSoon:     "The certificate expires soon",
	simpleStatusUnknown:      "Status unknown",
}

// simpleStatusUnexpected is the sentence of a site that is down although its
// server answers: the health check wants another HTTP status.
const simpleStatusUnexpected = "The site's server answers, but not as the gateway expects"

func simpleAccessText(access string, twoFactor, zeroTrust bool) string {
	if zeroTrust {
		// Zero trust lets in only addresses signed in on an access page, so
		// "open to everyone" would be wrong: each case says so whole.
		switch {
		case access == "signin" && twoFactor:
			return "Only from addresses signed in on the access page, and after sign-in with a second factor"
		case access == "signin":
			return "Only from addresses signed in on the access page, and after sign-in"
		case access == "custom":
			return "Only from addresses signed in on the access page; sign-in is set up by hand"
		}
		return "Only from addresses signed in on the access page"
	}
	switch {
	case access == "signin" && twoFactor:
		return "Only after sign-in with a second factor"
	case access == "signin":
		return "Only after sign-in"
	case access == "custom":
		return "Sign-in is set up by hand"
	}
	return "Open to everyone"
}

// simpleHandReasons say why the simple pages leave part of a site alone.
const (
	handPassthrough = "The site passes encrypted traffic straight to its server."
	handServers     = "The site has several manually configured servers."
	handLogin       = "The site's sign-in rule is managed on the Authelia access rules page."
	handLoginRead   = "The site's sign-in rule could not be read, so it is left as it is."
	handAllowIPs    = "The site is limited to a list of addresses."
	handClientCerts = "The site asks visitors for client certificates."
	handZeroTrust   = "Zero trust is on: the site lets in only addresses signed in on the access page."
)

// simpleAccessPage is an access page (an access gate site): a sign-in page
// that lets the visitor's address into every zero-trust site.
type simpleAccessPage struct {
	Name, Domain, URL string
	Paused            bool
}

// simpleAccessPages lists the access pages the gateway serves, the ones that
// are switched off left out.
func simpleAccessPages(sites []any) []simpleAccessPage {
	var out []simpleAccessPage
	for _, s := range sites {
		raw, _ := pycompat.AsMap(pycompat.Get(s, "raw"))
		eff, _ := pycompat.AsMap(pycompat.Get(s, "effective"))
		if raw == nil || eff == nil || eff.Value("access_gate") != true {
			continue
		}
		if e, has := eff.Get("enabled"); has && e == false {
			continue
		}
		domain := strings.ToLower(pycompat.OrStr(pycompat.OrValue(eff.Value("domain"), eff.Value("name"))))
		out = append(out, simpleAccessPage{Name: pycompat.OrStr(raw.Value("name")), Domain: domain,
			URL: "https://" + domain, Paused: truthy(eff.Value("paused")) || truthy(eff.Value("maintenance"))})
	}
	return out
}

// simpleAccessPageReady says whether "addresses signed in on the access page"
// can be offered: there is a working access page and sign-in is on.
func (deps *Deps) simpleAccessPageReady() bool {
	if deps.simpleAutheliaReady() != "" {
		return false
	}
	_, sites, err := deps.sitesService().SitesAndDefaultsForUI()
	if err != nil {
		return false
	}
	for _, p := range simpleAccessPages(sites) {
		if !p.Paused {
			return true
		}
	}
	return false
}

const simplePassthroughAccess = "This site passes encrypted traffic straight to its server. HAProxy cannot enforce sign-in or the access page for it."

const simpleNoAccessPage = "There is no working access page yet. Set it up on the Access page first."

// simpleZeroTrust mirrors the HAProxy template: zero trust refuses addresses
// that did not sign in on an access page, except on the gate itself and on a
// site already limited to a list of addresses.
func simpleZeroTrust(eff *pycompat.Map) bool {
	if truthy(eff.Value("tcp_passthrough")) || !truthy(eff.Value("zero_trust")) || eff.Value("access_gate") == true {
		return false
	}
	allow, _ := pycompat.AsList(eff.Value("allow_ips"))
	return len(allow) == 0
}

// simpleServer returns the address and port the simple pages show for a
// site and whether they can change them. A site on a backend set has no
// address of its own (the set holds it), only the port; one with several
// servers typed by hand is left to the advanced pages.
func simpleServer(raw *pycompat.Map) (host string, port int64, editable bool) {
	if truthy(raw.Value(backendsets.PresetField)) {
		p, err := pycompat.Int(raw.Value(backendsets.PortField))
		if err != nil || p == 0 {
			// An entry saved before the set's port had a field of its own
			// still carries it in the expanded servers.
			if list, ok := pycompat.AsList(raw.Value("servers")); ok && len(list) > 0 {
				p, _ = pycompat.Int(pycompat.Get(list[0], "port"))
			}
		}
		return "", p, true
	}
	if list, ok := pycompat.AsList(raw.Value("servers")); ok && len(list) > 0 {
		if len(list) != 1 {
			return "", 0, false
		}
		srv, ok := pycompat.AsMap(list[0])
		if !ok {
			return "", 0, false
		}
		p, _ := pycompat.Int(srv.Value("port"))
		return pycompat.OrStr(srv.Value("host")), p, true
	}
	p, _ := pycompat.Int(raw.Value("backend_port"))
	return pycompat.OrStr(raw.Value("backend_ip")), p, true
}

type simpleBackendState struct {
	known    bool
	byDomain map[string]string // domain -> green, yellow, red
	checks   map[string][]any  // domain -> its servers' health checks
	// settling: HAProxy was reloaded a moment ago, so what it says about a
	// server may still be the result carried over from before.
	settling bool
}

// simpleSettleTime is how long after a reload every server has had its first
// health check: they start within the 3 s interval of the HAProxy template,
// and one that gets no answer takes another 3 s.
const simpleSettleTime = 7 * time.Second

// simpleCheckReasons groups HAProxy's check results by what a person can do
// about them. SOCKERR is what a service that is not plain HTTP (SSH, HTTPS)
// leaves when it drops the connection.
var simpleCheckReasons = map[string]string{
	"L4CON": "connect", "L4TOUT": "connect", "L6TOUT": "tls", "L6RSP": "tls",
	"L7TOUT": "timeout", "L7RSP": "answer", "L7STS": "status", "SOCKERR": "answer",
}

// simpleServerChecks reads the health checks of a site's servers: whether
// HAProxy is still making up its mind, and why the first failing one fails.
// A server starts as "UP 1/3" before anything was checked, and goes DOWN or UP
// through such fractions, so neither colour means anything until they settle.
func simpleServerChecks(checks []any, settling bool, expected int64) (bool, *pycompat.Map) {
	checking := false
	var failure *pycompat.Map
	for _, item := range checks {
		status := strings.ToUpper(pycompat.OrStr(pycompat.Get(item, "status")))
		if !strings.HasPrefix(status, "UP") && !strings.HasPrefix(status, "DOWN") {
			continue // maintenance, drain or no checks at all
		}
		result := strings.TrimSpace(strings.TrimPrefix(strings.ToUpper(pycompat.OrStr(pycompat.Get(item, "check_status"))), "*"))
		if settling || result == "" || result == "INI" || strings.Contains(status, "/") {
			checking = true
		}
		if reason := simpleCheckReasons[result]; reason != "" && failure == nil {
			failure = pycompat.NewMap("reason", reason, "code", int64(0), "expected", int64(0))
			if reason == "status" {
				code, _ := pycompat.Int(pycompat.Get(item, "check_code"))
				failure.Set("code", code)
				failure.Set("expected", expected)
			}
		}
	}
	return checking, failure
}

// simpleExpectedStatus is the HTTP status the health check of a site wants
// (the HAProxy template's default is 200), or 0 when it only connects.
func simpleExpectedStatus(eff *pycompat.Map) int64 {
	if truthy(eff.Value("tcp_check")) {
		return 0
	}
	if code, err := pycompat.Int(eff.Value("health_status")); err == nil && code > 0 {
		return code
	}
	return 200
}

// simpleBackendProbe looks at a server before it is used: for the site with
// that name, or for a new one at that domain. It asks what HAProxy's health
// check will ask. A new site whose server answers the request in its own way
// (a redirect to a sign-in page, 403 to a stranger) gets a check of the
// connection alone. An error keeps the strict one, and so does a complaint
// about the request itself: 400 is also what an HTTPS server says to plain
// HTTP, 421 means another name was expected, 408 and 429 pass.
func (deps *Deps) simpleBackendProbe(host string, port int64, domain, name string) api.SimpleBackendProbe {
	var eff *pycompat.Map
	if name != "" {
		_, _, eff, _ = deps.sitesService().SiteRawAndEffective(name)
	} else if d, err := validation.ValidateDomain(domain, "Site address", false); err == nil {
		eff, _ = deps.EffectiveSiteSettings(pycompat.NewMap("name", d, "domain", d))
	}
	if eff == nil || truthy(eff.Value("tcp_passthrough")) {
		return deps.siteDiagnostics().BackendProbe(host, port, nil)
	}
	// The same names as in the HAProxy template.
	hostName := pycompat.OrStr(pycompat.OrValue(eff.Value("backend_host"), eff.Value("domain"), eff.Value("name")))
	serverName := pycompat.OrStr(pycompat.OrValue(eff.Value("backend_sni"), hostName))
	health := &sitediagnostics.HealthRequest{
		ServerName: serverName, VerifyName: pycompat.OrStr(pycompat.OrValue(eff.Value("verify_host"), serverName)), Host: hostName,
	}
	expected := simpleExpectedStatus(eff)
	if expected != 0 {
		health.URI = pycompat.OrStr(pycompat.OrValue(eff.Value("health_uri"), "/"))
	}
	out := deps.siteDiagnostics().BackendProbe(host, port, health)
	out.ExpectedStatus = expected
	if name == "" && expected != 0 && out.HTTPStatus != expected && out.HTTPStatus >= 200 && out.HTTPStatus < 500 {
		switch out.HTTPStatus {
		case 400, 408, 421, 429:
		default:
			out.ConnectCheck = true
		}
	}
	return out
}

func (deps *Deps) readSimpleBackendState() simpleBackendState {
	st := simpleBackendState{byDomain: map[string]string{}, checks: map[string][]any{}}
	items, ok := pycompat.AsList(deps.runtime.GetBackendsStatus().Value("items"))
	if !ok {
		return st
	}
	for _, it := range items {
		m, ok := pycompat.AsMap(it)
		if !ok || pycompat.OrStr(m.Value("kind")) != "site" {
			continue
		}
		st.known = true
		hosts, _ := pycompat.AsList(m.Value("hosts"))
		checks, _ := pycompat.AsList(m.Value("checks"))
		for _, h := range hosts {
			st.byDomain[strings.ToLower(pyStr(h))] = pycompat.OrStr(m.Value("status"))
			st.checks[strings.ToLower(pyStr(h))] = checks
		}
	}
	return st
}

func simpleSiteView(raw, eff *pycompat.Map, backends simpleBackendState, certs *pycompat.Map, login *siteLogin) *pycompat.Map {
	domain := strings.ToLower(pycompat.OrStr(pycompat.OrValue(eff.Value("domain"), eff.Value("name"))))
	host, port, serverEditable := simpleServer(raw)
	var reasons []any
	passthrough := truthy(eff.Value("tcp_passthrough"))
	if passthrough {
		reasons = append(reasons, handPassthrough)
	}
	if !serverEditable {
		reasons = append(reasons, handServers)
	}
	if truthy(eff.Value("mtls_ca_id")) {
		reasons = append(reasons, handClientCerts)
	}
	zeroTrust := simpleZeroTrust(eff)
	accessEditable := !passthrough
	if allow, ok := pycompat.AsList(eff.Value("allow_ips")); ok && len(allow) > 0 {
		reasons = append(reasons, handAllowIPs)
		accessEditable = false
	}
	access, twoFactor := "everyone", false
	if zeroTrust {
		access = "gate"
	}
	if siteLoginApplies(eff) {
		access = "signin"
		if zeroTrust {
			// The simple choice has no "access page and sign-in" together:
			// the advanced editor keeps both.
			accessEditable = false
			reasons = append(reasons, handZeroTrust)
		}
		switch {
		case login == nil || login.State == loginStateUnavailable:
			// Without the rule its level and groups are unknown: a save
			// could only guess them, and a guess may open the site wider.
			accessEditable = false
			reasons = append(reasons, handLoginRead)
		case login.State == loginStateSimple:
			twoFactor = login.Policy == "two_factor"
		case login.State == loginStateManaged:
			access = "custom"
			accessEditable = false
			reasons = append(reasons, handLogin)
		}
	}
	status := simpleStatusOK
	cert, _ := pycompat.AsMap(certs.Value(domain))
	certState := ""
	if cert != nil {
		certState = pycompat.OrStr(cert.Value("state"))
	}
	switch {
	case truthy(eff.Value("paused")):
		status = simpleStatusPaused
	case truthy(eff.Value("maintenance")):
		status = simpleStatusMaintenance
	case !backends.known:
		status = simpleStatusUnknown
	default:
		switch backends.byDomain[domain] {
		case "":
			status = simpleStatusNotPublished
		case "red":
			status = simpleStatusDown
		case "yellow":
			status = simpleStatusPartial
		}
	}
	if status == simpleStatusOK && !truthy(eff.Value("tcp_passthrough")) {
		switch certState {
		case "missing", "expired", "letsencrypt_only":
			status = simpleStatusCertificate
		case "warning":
			status = simpleStatusCertSoon
		}
	}
	statusText := simpleStatusText[status]
	checking, failure := false, (*pycompat.Map)(nil)
	switch status {
	case simpleStatusOK, simpleStatusDown, simpleStatusPartial, simpleStatusCertificate, simpleStatusCertSoon:
		checking, failure = simpleServerChecks(backends.checks[domain], backends.settling, simpleExpectedStatus(eff))
		if status == simpleStatusDown && failure != nil && failure.Value("reason") == "status" {
			statusText = simpleStatusUnexpected
		}
	}
	server := ""
	if serverEditable && host != "" {
		server = net.JoinHostPort(host, strconv.FormatInt(port, 10))
	}
	if reasons == nil {
		reasons = []any{}
	}
	view := pycompat.NewMap(
		"name", pycompat.OrStr(raw.Value("name")), "domain", domain, "url", "https://"+domain,
		backendsets.PresetField, pycompat.OrStr(raw.Value(backendsets.PresetField)),
		"server", server, "host", host, "port", port, "server_editable", serverEditable && !truthy(eff.Value("tcp_passthrough")),
		"tls", truthy(eff.Value("backend_ssl")), "verify", truthy(eff.Value("backend_ssl_verify")),
		"access", access, "two_factor", twoFactor, "access_editable", accessEditable, "passthrough", passthrough,
		"access_text", simpleAccessText(access, twoFactor, zeroTrust), "zero_trust", zeroTrust,
		"paused", truthy(eff.Value("paused")), "status", status, "status_text", statusText, "checking", checking,
		"certificate", certState,
		"hand_configured", len(reasons) > 0, "hand_reasons", reasons, "revision", haproxy.EntryRevision(raw),
	)
	if failure != nil {
		view.Set("check", failure)
	}
	return view
}

// simpleSites lists the ordinary sites (service sites stay in the advanced
// pages) as the simple pages show them.
func (deps *Deps) simpleSites(withLogin bool) ([]any, error) {
	_, sites, err := deps.sitesService().SitesAndDefaultsForUI()
	if err != nil {
		return nil, err
	}
	backends := deps.readSimpleBackendState()
	var domains []string
	for _, s := range sites {
		eff, _ := pycompat.AsMap(pycompat.Get(s, "effective"))
		if eff != nil && pycompat.Get(eff, "access_gate") != true {
			domains = append(domains, pycompat.OrStr(pycompat.OrValue(eff.Value("domain"), eff.Value("name"))))
		}
	}
	certs := deps.clients.CertdStatusForDomains(domains)
	// The access rules are read once for the whole list, not once per site.
	var rules *siteRules
	var rulesErr error
	out := []any{}
	for _, s := range sites {
		raw, _ := pycompat.AsMap(pycompat.Get(s, "raw"))
		eff, _ := pycompat.AsMap(pycompat.Get(s, "effective"))
		if raw == nil || eff == nil || pycompat.Get(eff, "access_gate") == true {
			continue
		}
		var login *siteLogin
		if withLogin && siteLoginApplies(eff) {
			if rules == nil && rulesErr == nil {
				rules, rulesErr = deps.loadSiteRules()
			}
			// Left nil when the rules cannot be read: the view says so.
			if rulesErr == nil {
				l := rules.login(siteKey(eff), siteLoginNames(eff))
				login = &l
			}
		}
		out = append(out, simpleSiteView(raw, eff, backends, certs, login))
	}
	return out, nil
}

func (deps *Deps) simpleSiteByName(name string) (*pycompat.Map, error) {
	_, raw, eff, err := deps.sitesService().SiteRawAndEffective(name)
	if err != nil || raw == nil {
		return nil, err
	}
	if pycompat.Get(eff, "access_gate") == true {
		return nil, nil
	}
	domain := pycompat.OrStr(pycompat.OrValue(eff.Value("domain"), eff.Value("name")))
	var login *siteLogin
	if siteLoginApplies(eff) {
		l := deps.LoadSiteLogin(eff)
		login = &l
	}
	backends := deps.readSimpleBackendState()
	if uptime, known, err := haproxy.WorkerUptime(deps.SOCKET); err == nil && known {
		backends.settling = uptime < simpleSettleTime
	}
	return simpleSiteView(raw, eff, backends, deps.clients.CertdStatusForDomains([]string{domain}), login), nil
}

// simpleSignInCovered says whether sign-in can protect the site: every name
// it answers to lies under a sign-in domain. True when that is not known.
func (deps *Deps) simpleSignInCovered(name string) bool {
	_, _, eff, err := deps.sitesService().SiteRawAndEffective(name)
	if err != nil || eff == nil {
		return true
	}
	cookies, known := deps.AutheliaCookieDomains()
	return !known || len(UncoveredNames(siteLoginNames(eff), cookies)) == 0
}

// ---- checks before publishing ----

// ---- changes ----

type simpleSiteRequest struct {
	Domain     string
	Host       string
	Port       int64
	BackendSet string
	TLS        bool
	Verify     bool
	Access     string // everyone, gate, signin; "" keeps the site's access as it is
	TwoFactor  *bool  // nil keeps the level as it is
	// ConnectCheck: a new site's server is checked by connecting only.
	ConnectCheck bool
}

func simpleBool(v any) bool { b, _ := v.(bool); return b }

func parseSimpleSiteInput(p api.SimpleSiteInput, needDomain bool) (*simpleSiteRequest, string) {
	req := &simpleSiteRequest{TLS: simpleBool(p.TLS), Verify: simpleBool(p.Verify),
		Access: pycompat.OrStr(p.Access), ConnectCheck: needDomain && simpleBool(p.ConnectCheck)}
	if v := p.TwoFactor; v != nil {
		b, ok := v.(bool)
		if !ok {
			return nil, "Choose who may open the site."
		}
		req.TwoFactor = &b
	}
	// Only a new site is open by default; a save that says nothing about
	// access must never open an existing one.
	if req.Access == "" && needDomain {
		req.Access = "everyone"
	}
	if req.Access != "" && req.Access != "everyone" && req.Access != "gate" && req.Access != "signin" {
		return nil, "Choose who may open the site."
	}
	if needDomain {
		d, err := validation.ValidateDomain(p.Domain, "Site address", false)
		if err != nil {
			return nil, "Enter the site address, for example blog.example.com."
		}
		req.Domain = d
	}
	req.BackendSet = pycompat.OrStr(p.BackendSet)
	if !needDomain && p.Host == nil && req.BackendSet == "" {
		return req, ""
	}
	if req.BackendSet == "" {
		host, err := validation.ValidateHost(p.Host, "Server address")
		if err != nil {
			return nil, "Enter the address of the server the site runs on: an IP address or a host name."
		}
		req.Host = host
	}
	port, err := pycompat.Int(p.Port)
	if err != nil {
		if s, isStr := p.Port.(string); isStr {
			port, err = pycompat.ParseInt(strings.TrimSpace(s))
		}
	}
	if err != nil || port < 1 || port > 65535 {
		return nil, "The port must be a number from 1 to 65535."
	}
	req.Port = port
	if !req.TLS {
		req.Verify = false
	}
	return req, ""
}

func simpleSiteInput(p *pycompat.Map) api.SimpleSiteInput {
	return api.SimpleSiteInput{
		Domain: p.Value("domain"), Host: p.Value("host"), Port: p.Value("port"),
		BackendSet: p.Value(backendsets.PresetField),
		TLS:        p.Value("tls"), Verify: p.Value("verify"), Access: p.Value("access"),
		TwoFactor: p.Value("two_factor"), ConnectCheck: p.Value("connect_check"), Revision: p.Value("revision"),
	}
}

// login is the sign-in rule the request asks for. What the simple pages do
// not show (the groups), and the level when the request does not name one,
// stays as it is in the site's own current rule.
func (r *simpleSiteRequest) login(current siteLogin) *siteLoginRequest {
	want := &siteLoginRequest{Policy: "one_factor"}
	if current.State == loginStateSimple {
		want.Policy, want.Groups = current.Policy, append([]string{}, current.Groups...)
	}
	if r.TwoFactor != nil {
		want.Policy = "one_factor"
		if *r.TwoFactor {
			want.Policy = "two_factor"
		}
	}
	return want
}

const simpleLoginUnread = "The site's sign-in rule could not be read, so it was not changed. Check it on the Authelia access rules page."

// simpleSyncLogin brings the access rule in line with a saved site. The rule
// is read again here: rewriting one that cannot be read would drop its groups.
func (deps *Deps) simpleSyncLogin(op *Op, before, saved *pycompat.Map, req *simpleSiteRequest) string {
	if !siteLoginApplies(saved) {
		return deps.SyncSiteLoginAfterSave(op, before, saved, nil)
	}
	current := deps.LoadSiteLogin(saved)
	if current.State == loginStateUnavailable {
		return simpleLoginUnread
	}
	return deps.SyncSiteLoginAfterSave(op, before, saved, req.login(current))
}

// simpleAutheliaReady refuses "only after sign-in" where there is no sign-in.
func (deps *Deps) simpleAutheliaReady() string {
	cv, err := haproxy.LoadYAML(deps.ConfigYAML)
	if err == nil {
		if v, has := cv.Get("authelia_enabled"); has && v == false {
			return "Sign-in is switched off on this gateway, so a site cannot ask for it."
		}
	}
	return ""
}

func (deps *Deps) simpleCreateSite(op *Op, req *simpleSiteRequest) (bool, string, string) {
	if req.Access == "signin" {
		if msg := deps.simpleAutheliaReady(); msg != "" {
			return false, msg, ""
		}
	}
	if req.Access == "gate" && !deps.simpleAccessPageReady() {
		return false, simpleNoAccessPage, ""
	}
	extra := pycompat.NewMap("backend_ssl", req.TLS, "backend_ssl_verify", req.Verify)
	probe := pycompat.NewMap("name", req.Domain, "domain", req.Domain)
	eff, err := deps.EffectiveSiteSettings(probe)
	if err != nil {
		return false, err.Error(), ""
	}
	if truthy(eff.Value("tcp_passthrough")) && (req.Access == "gate" || req.Access == "signin") {
		return false, simplePassthroughAccess, ""
	}
	if req.Access == "gate" || truthy(eff.Value("zero_trust")) {
		extra.Set("zero_trust", req.Access == "gate")
	}
	if req.BackendSet != "" {
		extra.Set(backendsets.PresetField, req.BackendSet)
	}
	if req.ConnectCheck && !truthy(eff.Value("tcp_passthrough")) {
		extra.Set("tcp_check", true)
	}
	if req.Access != "signin" {
		// "Everyone" and the access page mean no sign-in, as they do when a
		// site is changed: site defaults that turn Authelia on do not get
		// to put it back (where it may not even reach the address).
		if truthy(eff.Value("authelia_enabled")) {
			extra.Set("authelia_enabled", false)
		}
	}
	if req.Access == "signin" {
		extra.Set("authelia_enabled", true)
		probe := pycompat.NewMap("name", req.Domain, "domain", req.Domain, "authelia_enabled", true)
		if eff, err := deps.EffectiveSiteSettings(probe); err == nil {
			if refusal := deps.loginRefusal(nil, eff); refusal != "" {
				return false, simpleLoginUncovered, ""
			}
		}
	}
	ok, msg := deps.sitesService().AddSiteMinimal(op, req.Domain, req.Domain, req.Host, req.Port, extra)
	if !ok {
		return false, msg, ""
	}
	note := ""
	if _, _, eff, err := deps.sitesService().SiteRawAndEffective(req.Domain); err == nil && eff != nil {
		note = deps.simpleSyncLogin(op, nil, eff, req)
	}
	return true, msg, note
}

// simpleUpdateSite changes the server and the access of a site in place.
// Everything the simple page does not show stays as it was: the sign-in rule
// is touched only when the request changes the access or its level, and never
// when it is not the simple pages' to change. What was ignored is cleared
// from req, so the audit record names only what the save could change.
func (deps *Deps) simpleUpdateSite(op *Op, name string, req *simpleSiteRequest, revision any) (bool, string, string, *pycompat.Map, error) {
	_, previous, preview, err := deps.sitesService().SiteRawAndEffective(name)
	if err != nil {
		return false, "", "", nil, err
	}
	var login *siteLogin
	var cookies []string
	var cookiesKnown bool
	if siteLoginApplies(preview) {
		current := deps.LoadSiteLogin(preview)
		login = &current
		cookies, cookiesKnown = current.CookieDomains, current.CookiesKnown
	} else if req.Access == "signin" {
		cookies, cookiesKnown = deps.AutheliaCookieDomains()
	}
	release, err := op.Lock("websites")
	if err != nil {
		return false, "", "", nil, err
	}
	var before, raw *pycompat.Map
	var ok, syncLogin bool
	var msg string
	err = func() error {
		defer release()
		var e error
		_, raw, before, e = deps.sitesService().SiteRawAndEffective(name)
		if e != nil {
			return e
		}
		if raw == nil || pycompat.Get(before, "access_gate") == true {
			msg = "The site was not found. It may have been deleted in another session."
			return nil
		}
		if serr := haproxy.CheckEntryRevision(raw, revision, "This site"); serr != nil {
			msg = serr.Error()
			return nil
		}
		if revision == nil {
			if changed := haproxy.CheckEntryRevision(raw, haproxy.EntryRevision(previous), "This site"); changed != nil {
				msg = changed.Error()
				return nil
			}
		}
		if !validation.PyEqual(before, preview) {
			msg = "The site settings changed in another session. Reload the page and try again."
			return nil
		}
		if truthy(before.Value("tcp_passthrough")) && (req.Access == "gate" || req.Access == "signin") {
			msg = simplePassthroughAccess
			return nil
		}
		view := simpleSiteView(raw, before, simpleBackendState{known: true}, pycompat.NewMap(), login)
		site := pycompat.CopyMap(raw)
		if !truthy(view.Value("server_editable")) {
			req.Host, req.BackendSet = "", ""
		}
		if req.Host != "" || req.BackendSet != "" {
			list, _ := pycompat.AsList(raw.Value("servers"))
			currentSet := pycompat.OrStr(raw.Value(backendsets.PresetField))
			switch {
			case req.BackendSet != "":
				presets, err := deps.loadPresets()
				if err != nil {
					return err
				}
				if currentSet != req.BackendSet {
					site.Delete(backendsets.IDField)
				}
				site.Set(backendsets.PresetField, req.BackendSet)
				site.Set(backendsets.PortField, req.Port)
				if err := backendsets.ApplyToSite(site, presets); err != nil {
					msg = err.Error()
					return nil
				}
			case currentSet == "" && len(list) == 1:
				srv := pycompat.CopyMap(asMapOr(list[0]))
				srv.Set("host", req.Host)
				srv.Set("port", req.Port)
				site.Set("servers", []any{srv})
			default:
				if currentSet != "" {
					site.Delete(backendsets.PresetField)
					site.Delete(backendsets.PortField)
					site.Delete(backendsets.IDField)
					site.Delete("servers")
				}
				site.Set("backend_ip", req.Host)
				site.Set("backend_port", req.Port)
			}
			site.Set("backend_ssl", req.TLS)
			site.Set("backend_ssl_verify", req.Verify)
		}
		if !truthy(view.Value("access_editable")) {
			req.Access, req.TwoFactor = "", nil
		}
		current := pycompat.OrStr(view.Value("access"))
		wanted := req.Access
		if wanted == "" {
			wanted = current
		}
		changed := wanted != current
		if wanted != "signin" {
			req.TwoFactor = nil
		}
		levelChanged := req.TwoFactor != nil && *req.TwoFactor != truthy(view.Value("two_factor"))
		// A site nobody can sign in to has no rule yet: saving it as
		// "after sign-in" adds the missing one.
		missing := req.Access == "signin" && login != nil && login.State == loginStateNone
		syncLogin = changed || levelChanged || missing
		if syncLogin && wanted == "signin" {
			if m := deps.simpleAutheliaReady(); m != "" {
				msg = m
				return nil
			}
		}
		if changed && wanted == "gate" && !deps.simpleAccessPageReady() {
			msg = simpleNoAccessPage
			return nil
		}
		if changed {
			site.Set("authelia_enabled", wanted == "signin")
			// Zero trust is written only where it changes, so a site that
			// never had it does not gain the key.
			if wanted == "gate" || truthy(before.Value("zero_trust")) {
				site.Set("zero_trust", wanted == "gate")
			}
		}
		after, e := deps.EffectiveSiteSettings(site)
		if e != nil {
			return e
		}
		if refusal := loginRefusalForCookies(before, after, cookies, cookiesKnown); refusal != "" {
			msg = simpleLoginUncovered
			return nil
		}
		ok, msg = deps.sitesService().SaveSiteRawLocked(op, name, site)
		return nil
	}()
	if err != nil || !ok {
		return false, msg, "", raw, err
	}
	note := ""
	if syncLogin {
		if _, _, saved, e := deps.sitesService().SiteRawAndEffective(name); e == nil && saved != nil {
			note = deps.simpleSyncLogin(op, before, saved, req)
		}
	}
	return true, msg, note, raw, nil
}

// simpleSummary names what the request set, for the audit record.
func simpleSummary(req *simpleSiteRequest) string {
	var parts []string
	scheme := "http"
	if req.TLS {
		scheme = "https"
	}
	if req.BackendSet != "" {
		parts = append(parts, fmt.Sprintf("backend set: %s (%s port %d)", req.BackendSet, scheme, req.Port))
	} else if req.Host != "" {
		parts = append(parts, fmt.Sprintf("backend: %s://%s", scheme,
			net.JoinHostPort(strings.Trim(req.Host, "[]"), strconv.FormatInt(req.Port, 10))))
	}
	if req.ConnectCheck {
		parts = append(parts, "tcp_check: true")
	}
	if req.Access != "" {
		parts = append(parts, "access: "+req.Access)
	}
	if req.TwoFactor != nil {
		parts = append(parts, fmt.Sprintf("two_factor: %t", *req.TwoFactor))
	}
	return strings.Join(parts, ", ")
}
