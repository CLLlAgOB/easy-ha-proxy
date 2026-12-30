package app

// Extra Authelia sign-in domains. A browser sends a cookie only to the
// registrable domain it was set for, so Authelia, whose one session cookie is
// for the root domain, can check no site under any other domain. Each extra
// sign-in domain is one more session cookie domain with a portal of its own
// (aut.<domain> by default): its sites sign in there. Users, passwords and
// second factors are the same; the sign-in is not shared across domains.
//
// vars.yml authelia_extra_domains is the list: the HAProxy template routes
// the portals from it, the agent renders the Authelia cookies and issues the
// certificate names from it, and an update carries it into the managed
// configuration. Adding or removing a domain here also writes Authelia's live
// session cookies and the portal's /access_granted rule through configd, so
// the change takes effect without waiting for an update.

import (
	"context"
	"easy-ha-proxy/panel/internal/haproxy"
	"easy-ha-proxy/panel/shared/pycompat"
	"easy-ha-proxy/panel/shared/validation"
	"net"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const signInPortalResource = "^/access_granted/?$"

var signInPrefixRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// signInDomain is one entry of authelia_extra_domains.
type signInDomain struct {
	Domain            string
	Portal            string
	CertificateSource string // "" follows the gateway's default
	DNSProfile        string
}

func (d signInDomain) entry() *pycompat.Map {
	m := pycompat.NewMap("domain", d.Domain, "portal", d.Portal)
	if d.CertificateSource != "" {
		m.Set("certificate_source", d.CertificateSource)
	}
	if d.DNSProfile != "" {
		m.Set("dns_profile", d.DNSProfile)
	}
	return m
}

func (d signInDomain) cookie() *pycompat.Map {
	return pycompat.NewMap("domain", d.Domain, "authelia_url", "https://"+d.Portal,
		"default_redirection_url", "https://"+d.Portal+"/access_granted")
}

func signInDomainsFromVars(vars *pycompat.Map) []signInDomain {
	var out []signInDomain
	list, _ := pycompat.AsList(vars.Value("authelia_extra_domains"))
	for _, it := range list {
		m, ok := pycompat.AsMap(it)
		if !ok {
			continue
		}
		d := signInDomain{Domain: strings.ToLower(pycompat.StrOrEmpty(m.Value("domain"))), Portal: strings.ToLower(pycompat.StrOrEmpty(m.Value("portal"))),
			CertificateSource: pycompat.StrOrEmpty(m.Value("certificate_source")), DNSProfile: pycompat.StrOrEmpty(m.Value("dns_profile"))}
		if d.Domain != "" && d.Portal != "" {
			out = append(out, d)
		}
	}
	return out
}

// signInPortals are the portal names of the extra sign-in domains, which no
// site may take; a variable for tests.
func (deps *Deps) defaultSignInPortals() map[string]bool {
	out := map[string]bool{}
	vars, err := haproxy.LoadYAML(deps.ConfigYAML)
	if err != nil || vars == nil {
		return out
	}
	for _, d := range signInDomainsFromVars(vars) {
		out[d.Portal] = true
	}
	return out
}

// signInPortalConflict is the site save's answer when one of a site's names
// is a sign-in portal or the panel ("" when none is).
const controlPlaneTaken = "This name is the address of the control panel or of the Authelia sign-in page, so no site can use it."
const signInPortalTaken = "This name is the Authelia sign-in portal of an extra sign-in domain, so no site can use it."

func (deps *Deps) signInPortalConflict(site *pycompat.Map) string {
	if site.Value("paused") == true {
		return ""
	}
	portals := deps.signInPortals()
	own := map[string]bool{}
	if vars, err := haproxy.LoadYAML(deps.ConfigYAML); err == nil {
		own[strings.ToLower(pycompat.OrStr(vars.Value("admin_domain")))] = true
		if enabled, set := vars.Get("authelia_enabled"); !set || truthy(enabled) {
			own[strings.ToLower(pycompat.OrStr(vars.Value("aut_domain")))] = true
		}
	}
	for n := range validation.RoutingNames(site) {
		if own[n] {
			return controlPlaneTaken
		}
		if portals[n] {
			return signInPortalTaken
		}
	}
	return ""
}

func domainsOverlap(a, b string) bool {
	a, b = strings.Trim(strings.ToLower(a), "."), strings.Trim(strings.ToLower(b), ".")
	return a != "" && b != "" && (a == b || strings.HasSuffix(a, "."+b) || strings.HasSuffix(b, "."+a))
}

// liveCookies are Authelia's session cookies as configd reads them now.
func (deps *Deps) liveCookies() ([]*pycompat.Map, bool) {
	resp := deps.autheliaConfigView()
	if resp == nil || !truthy(resp.Value("ok")) {
		return nil, false
	}
	list, ok := pycompat.AsList(getNested(resp.Value("config"), "session", "cookies"))
	if !ok {
		return nil, false
	}
	var out []*pycompat.Map
	for _, it := range list {
		if m, ok := pycompat.AsMap(it); ok {
			out = append(out, pycompat.CopyMap(m))
		}
	}
	return out, len(out) > 0
}

func cookieDomain(c *pycompat.Map) string {
	return strings.Trim(strings.ToLower(strings.TrimSpace(pycompat.StrOrEmpty(c.Value("domain")))), ".")
}

// cookieMatches: Authelia has the cookie this entry asks for.
func cookieMatches(cookies []*pycompat.Map, d signInDomain) bool {
	for _, c := range cookies {
		if cookieDomain(c) == d.Domain {
			return strings.TrimRight(pycompat.StrOrEmpty(c.Value("authelia_url")), "/") == "https://"+d.Portal
		}
	}
	return false
}

// autheliaSetCookies writes Authelia's session cookie list.
func (deps *Deps) defaultAutheliaSetCookies(cookies []*pycompat.Map) (bool, string) {
	list := make([]any, len(cookies))
	for i, c := range cookies {
		list[i] = c
	}
	resp := deps.ConfigClient(pycompat.NewMap("action", "settings_update", "config", pycompat.NewMap("session", pycompat.NewMap("cookies", list))), 90*time.Second)
	if !truthy(resp.Value("ok")) {
		return false, pyStr(pycompat.OrValue(resp.Value("error"), "unknown error"))
	}
	return true, ""
}

// isPortalRule: the rule this page adds for a portal, and nothing more.
func isPortalRule(rule *pycompat.Map, portal string) bool {
	if rule == nil || rule.Len() != 3 || pycompat.StrOrEmpty(rule.Value("policy")) != "one_factor" {
		return false
	}
	names := ruleDomainList(rule)
	if len(names) != 1 || names[0] != portal {
		return false
	}
	res, ok := pycompat.AsList(rule.Value("resources"))
	return ok && len(res) == 1 && pycompat.StrOrEmpty(res[0]) == signInPortalResource
}

func ruleNamesHost(rule *pycompat.Map, host string) bool {
	for _, n := range ruleDomainList(rule) {
		if n == host {
			return true
		}
	}
	return false
}

// Sentences of this page, each translated whole.
const (
	signInMsgAdded        = "The sign-in domain was added to Authelia, and Authelia was restarted. Create the DNS record shown for its portal, then apply the HAProxy configuration: that routes the portal and issues its certificate."
	signInMsgRepaired     = "The sign-in domain was written to Authelia again, and Authelia was restarted."
	signInMsgUnchanged    = "This sign-in domain is already in place; nothing had to change."
	signInMsgRemoved      = "The sign-in domain was removed from Authelia, and Authelia was restarted. Apply the HAProxy configuration to stop routing its portal."
	signInMsgNoRestart    = "The change was saved, but Authelia could not be restarted to load it; restart it with the button above."
	signInMsgRuleFailed   = "The portal's access rule could not be written; add a one_factor rule for its /access_granted page on the Authelia access rules page."
	signInMsgCertIssued   = "The portal's certificate was issued."
	signInMsgCertFailed   = "The portal's certificate could not be issued yet; it is issued when the HAProxy configuration is applied, or with the Issue certificate button."
	signInErrDisabled     = "Authelia is turned off on this gateway, so there is nothing to sign in to."
	signInErrNoPortal     = "This gateway has no Authelia portal (aut_domain), so no sign-in domain can be added."
	signInErrCookies      = "Authelia's session cookies could not be read, so nothing was changed."
	signInErrDomain       = "Enter a domain with at least two labels, for example example.org."
	signInErrPrefix       = "The portal name prefix must be one DNS label: letters, digits and hyphens."
	signInErrOverlap      = "Authelia already covers this domain, or one of its domains lies under it: one sign-in domain cannot contain another."
	signInErrOtherPortal  = "This domain is already a sign-in domain with another portal name; remove it first to change the portal."
	signInErrPortalUsed   = "The portal name is already used by a site, the panel or the main Authelia portal."
	signInErrSource       = "The certificate source must be Let's Encrypt, the internal CA or an external certificate."
	signInErrProfile      = "The DNS profile does not exist."
	signInErrTooMany      = "At most 50 extra sign-in domains can be added."
	signInErrNotFound     = "This sign-in domain is not in the list."
	signInErrInUse        = "Sites on this domain still send their visitors to Authelia; turn Authelia off for them, or move them, before removing the sign-in domain:"
	signInErrAuthelia     = "Authelia refused the change, so nothing was saved:"
	signInErrVarsWrite    = "The sign-in domain list could not be saved, so Authelia was put back as it was:"
	signInErrPortalSource = "The portal uses an external certificate: upload it on the certificates page."
)

func signInEffectiveSource(d signInDomain, vars *pycompat.Map) string {
	if d.CertificateSource != "" {
		return d.CertificateSource
	}
	sd, _ := pycompat.AsMap(vars.Value("site_defaults"))
	if sd != nil {
		if s := pycompat.StrOrEmpty(sd.Value("certificate_source")); s == "letsencrypt" || s == "internal" || s == "external" {
			return s
		}
		if le, has := sd.Get("le_managed"); has && !truthy(le) {
			return "external"
		}
	}
	return "letsencrypt"
}

// issueSignInPortalCert issues the portal's certificate when it is missing
// or expired (or an internal one is close to its end).
func (deps *Deps) defaultIssueSignInPortalCert(d signInDomain, vars *pycompat.Map, force bool) *pycompat.Map {
	source := signInEffectiveSource(d, vars)
	state := deps.sitesService().CertStatusForSite(pycompat.NewMap("domain", d.Portal)).Value("state")
	if !force && state != "missing" && state != "expired" && !(source == "internal" && state == "warning") {
		return nil
	}
	switch source {
	case "internal":
		return deps.clients.CertdIssueInternal(d.Portal, nil)
	case "letsencrypt":
		return deps.clients.CertdIssue(d.Portal, nil, nil, d.DNSProfile, nil)
	}
	return pycompat.NewMap("ok", false, "error", signInErrPortalSource)
}

// signInPortalCertsBeforeApply issues the portals' missing certificates
// before an apply. A failure never stops the apply: a portal whose DNS is not
// there yet must not hold every other change back; the settings page shows
// the certificate's state.
func (deps *Deps) signInPortalCertsBeforeApply() []any {
	vars, err := haproxy.LoadYAML(deps.ConfigYAML)
	if err != nil || vars == nil || !autheliaOn(vars) {
		return nil
	}
	var actions []any
	for _, d := range signInDomainsFromVars(vars) {
		if res := deps.issueSignInPortalCert(d, vars, false); res != nil {
			actions = append(actions, pycompat.NewMap("domain", d.Portal, "result", res, "blocking", false))
		}
	}
	return actions
}

func autheliaOn(vars *pycompat.Map) bool {
	v, has := vars.Get("authelia_enabled")
	return !has || truthy(v)
}

// signInRequest is the add form.
type signInRequest struct {
	Domain, Prefix, CertificateSource, DNSProfile string
}

func (deps *Deps) dnsProfileKnown(name string) bool {
	for _, p := range deps.availableDNSProfiles() {
		if strings.EqualFold(pycompat.StrOrEmpty(pycompat.Get(p, "name")), name) {
			return true
		}
	}
	return false
}

// AddSignInDomain adds an extra sign-in domain, or writes one already in the
// list back into Authelia. It answers ok, the message and further notes.
func (deps *Deps) AddSignInDomain(op *Op, req signInRequest) (bool, string, []string) {
	deps.signInDomainsMu.Lock()
	defer deps.signInDomainsMu.Unlock()
	if pending, msg := deps.signInPending(op); pending {
		return false, msg, nil
	}
	vars, err := haproxy.LoadYAML(deps.ConfigYAML)
	if err != nil {
		return false, err.Error(), nil
	}
	if !autheliaOn(vars) {
		return false, signInErrDisabled, nil
	}
	autDomain := strings.ToLower(pycompat.StrOrEmpty(vars.Value("aut_domain")))
	if autDomain == "" {
		return false, signInErrNoPortal, nil
	}
	domain, err := validation.ValidateDomain(strings.TrimSpace(req.Domain), "domain", false)
	if err != nil || !strings.Contains(domain, ".") {
		return false, signInErrDomain, nil
	}
	prefix := strings.ToLower(strings.TrimSpace(req.Prefix))
	if prefix == "" {
		prefix = "aut"
	}
	if !signInPrefixRe.MatchString(prefix) {
		return false, signInErrPrefix, nil
	}
	want := signInDomain{Domain: domain, Portal: prefix + "." + domain,
		CertificateSource: strings.TrimSpace(req.CertificateSource), DNSProfile: strings.ToLower(strings.TrimSpace(req.DNSProfile))}
	if want.CertificateSource != "" && want.CertificateSource != "letsencrypt" && want.CertificateSource != "internal" && want.CertificateSource != "external" {
		return false, signInErrSource, nil
	}
	if want.DNSProfile != "" {
		if signInEffectiveSource(want, vars) != "letsencrypt" {
			want.DNSProfile = ""
		} else if !deps.signInDNSProfileKnown(want.DNSProfile) {
			return false, signInErrProfile, nil
		}
	}

	extras := signInDomainsFromVars(vars)
	existing := -1
	for i, d := range extras {
		if d.Domain == domain {
			existing = i
			if d.Portal != want.Portal {
				return false, signInErrOtherPortal, nil
			}
			want = d // a repair keeps the stored choices
		} else if domainsOverlap(d.Domain, domain) {
			return false, signInErrOverlap, nil
		}
	}
	if existing < 0 && len(extras) >= 50 {
		return false, signInErrTooMany, nil
	}
	cookies, known := deps.liveCookies()
	if !known {
		return false, signInErrCookies, nil
	}
	for _, c := range cookies {
		if cd := cookieDomain(c); cd != domain && domainsOverlap(cd, domain) {
			return false, signInErrOverlap, nil
		}
	}
	if domainsOverlap(pycompat.StrOrEmpty(vars.Value("root_domain")), domain) {
		return false, signInErrOverlap, nil
	}
	taken := map[string]bool{autDomain: true, strings.ToLower(pycompat.StrOrEmpty(vars.Value("admin_domain"))): true}
	sites, _ := deps.sitesService().GetWebsitesList()
	for _, s := range sites {
		if m, ok := pycompat.AsMap(s); ok {
			for n := range validation.RoutingNames(m) {
				taken[n] = true
			}
		}
	}
	if taken[want.Portal] {
		return false, signInErrPortalUsed, nil
	}

	// Authelia first: it validates the cookie (configd runs Authelia's own
	// config check before replacing the file), and a refusal leaves
	// nothing to undo.
	changedAuthelia := false
	previous := cookies
	if !cookieMatches(cookies, want) {
		next := []*pycompat.Map{}
		for _, c := range cookies {
			if cookieDomain(c) != domain {
				next = append(next, c)
			}
		}
		next = append(next, want.cookie())
		if ok, msg := deps.autheliaSetCookies(next); !ok {
			return false, signInErrAuthelia + " " + msg, nil
		}
		changedAuthelia = true
	}
	if existing < 0 {
		list, _ := pycompat.AsList(vars.Value("authelia_extra_domains"))
		list = append(append([]any{}, list...), want.entry())
		if ok, msg := deps.saveSignInDomains(op, vars, list); !ok {
			if changedAuthelia {
				deps.autheliaSetCookies(previous)
			}
			return false, signInErrVarsWrite + " " + msg, nil
		}
	}
	var notes []string
	if rules, err := deps.loadAutheliaRuleList(); err != nil {
		notes = append(notes, signInMsgRuleFailed)
	} else {
		found := false
		for _, r := range rules {
			if m, ok := pycompat.AsMap(r); ok && ruleNamesHost(m, want.Portal) {
				found = true
			}
		}
		if !found {
			updated := append(append([]any{}, rules...), pycompat.NewMap("domain", want.Portal, "policy", "one_factor", "resources", []any{signInPortalResource}))
			if dumped, err := dumpYAML(updated); err != nil {
				notes = append(notes, signInMsgRuleFailed)
			} else if ok, _ := deps.autheliaSaveRulesFromYAML(op, dumped, rules); ok {
				changedAuthelia = true
			} else {
				notes = append(notes, signInMsgRuleFailed)
			}
		}
	}
	if signInEffectiveSource(want, vars) == "internal" {
		if res := deps.issueSignInPortalCert(want, vars, false); res != nil {
			if truthy(res.Value("ok")) {
				notes = append(notes, signInMsgCertIssued)
			} else {
				notes = append(notes, signInMsgCertFailed)
			}
		}
	}
	if !changedAuthelia {
		if existing >= 0 {
			return true, signInMsgUnchanged, notes
		}
		return true, signInMsgAdded, notes
	}
	if restart, err := deps.autheliaConfigdRequest(pycompat.NewMap("action", "restart")); err != nil || !truthy(restart.Value("ok")) {
		return true, signInMsgNoRestart, notes
	}
	if existing >= 0 {
		return true, signInMsgRepaired, notes
	}
	return true, signInMsgAdded, notes
}

// signInDomainUsers are the names of serving sites under domain that send
// their visitors to Authelia (access gates included).
func (deps *Deps) signInDomainUsers(domain string) []string {
	sites, _ := deps.sitesService().GetWebsitesList()
	var out []string
	for _, s := range sites {
		m, ok := pycompat.AsMap(s)
		if !ok || m.Value("paused") == true {
			continue
		}
		eff, err := deps.EffectiveSiteSettings(m)
		if err != nil || eff == nil {
			continue
		}
		if !siteLoginApplies(eff) && eff.Value("access_gate") != true {
			continue
		}
		for _, n := range siteLoginNames(eff) {
			if hostCovered(n, []string{domain}) {
				out = append(out, n)
			}
		}
	}
	sort.Strings(out)
	return out
}

// RemoveSignInDomain takes an extra sign-in domain away.
func (deps *Deps) RemoveSignInDomain(op *Op, domain string) (bool, string, []string) {
	domain = strings.Trim(strings.ToLower(strings.TrimSpace(domain)), ".")
	deps.signInDomainsMu.Lock()
	defer deps.signInDomainsMu.Unlock()
	if pending, msg := deps.signInPending(op); pending {
		return false, msg, nil
	}
	vars, err := haproxy.LoadYAML(deps.ConfigYAML)
	if err != nil {
		return false, err.Error(), nil
	}
	var target *signInDomain
	for _, d := range signInDomainsFromVars(vars) {
		if d.Domain == domain {
			d := d
			target = &d
		}
	}
	if target == nil {
		return false, signInErrNotFound, nil
	}
	if users := deps.signInDomainUsers(domain); len(users) > 0 {
		return false, signInErrInUse + " " + strings.Join(users, ", "), nil
	}
	cookies, known := deps.liveCookies()
	if !known {
		return false, signInErrCookies, nil
	}
	changedAuthelia := false
	next := []*pycompat.Map{}
	for _, c := range cookies {
		if cookieDomain(c) != domain {
			next = append(next, c)
		}
	}
	if len(next) != len(cookies) {
		if ok, msg := deps.autheliaSetCookies(next); !ok {
			return false, signInErrAuthelia + " " + msg, nil
		}
		changedAuthelia = true
	}
	list, _ := pycompat.AsList(vars.Value("authelia_extra_domains"))
	kept := []any{}
	for _, it := range list {
		if strings.ToLower(pycompat.StrOrEmpty(pycompat.Get(it, "domain"))) != domain {
			kept = append(kept, it)
		}
	}
	if ok, msg := deps.saveSignInDomains(op, vars, kept); !ok {
		if changedAuthelia {
			deps.autheliaSetCookies(cookies)
		}
		return false, signInErrVarsWrite + " " + msg, nil
	}
	var notes []string
	if rules, err := deps.loadAutheliaRuleList(); err != nil {
		notes = append(notes, signInMsgRuleFailed)
	} else {
		keptRules := []any{}
		for _, r := range rules {
			if m, ok := pycompat.AsMap(r); ok && isPortalRule(m, target.Portal) {
				continue
			}
			keptRules = append(keptRules, r)
		}
		if len(keptRules) != len(rules) {
			if dumped, err := dumpYAML(keptRules); err != nil {
				notes = append(notes, signInMsgRuleFailed)
			} else if ok, _ := deps.autheliaSaveRulesFromYAML(op, dumped, rules); ok {
				changedAuthelia = true
			} else {
				notes = append(notes, signInMsgRuleFailed)
			}
		}
	}
	if changedAuthelia {
		if restart, err := deps.autheliaConfigdRequest(pycompat.NewMap("action", "restart")); err != nil || !truthy(restart.Value("ok")) {
			return true, signInMsgNoRestart, notes
		}
	}
	return true, signInMsgRemoved, notes
}

// Only the YAML merge needs the vars lock. Keep concurrent unrelated edits.
func (deps *Deps) saveSignInDomains(op *Op, before *pycompat.Map, entries []any) (bool, string) {
	release, err := op.Lock("vars")
	if err != nil {
		return false, err.Error()
	}
	defer release()
	current, err := haproxy.LoadYAML(deps.ConfigYAML)
	if err != nil {
		return false, err.Error()
	}
	for _, key := range []string{"authelia_extra_domains", "authelia_enabled", "aut_domain", "root_domain", "admin_domain", "site_defaults"} {
		if !validation.PyEqual(before.Value(key), current.Value(key)) {
			return false, "The sign-in settings changed in another session. Reload the page and try again."
		}
	}
	if len(entries) == 0 {
		current.Delete("authelia_extra_domains")
	} else {
		current.Set("authelia_extra_domains", entries)
	}
	dumped, err := dumpYAMLWide(current)
	if err != nil {
		return false, err.Error()
	}
	return deps.haproxyService().ReplaceYAMLSource("vars", deps.ConfigYAML, dumped, "authelia_extra_domains")
}

// IssueSignInPortalCertificate is the page's Issue certificate button.
func (deps *Deps) IssueSignInPortalCertificate(domain string) (bool, string) {
	domain = strings.Trim(strings.ToLower(strings.TrimSpace(domain)), ".")
	vars, err := haproxy.LoadYAML(deps.ConfigYAML)
	if err != nil {
		return false, err.Error()
	}
	for _, d := range signInDomainsFromVars(vars) {
		if d.Domain == domain {
			res := deps.issueSignInPortalCert(d, vars, true)
			if res != nil && truthy(res.Value("ok")) {
				return true, signInMsgCertIssued
			}
			detail := ""
			if res != nil {
				detail = pycompat.StrOrEmpty(pycompat.OrValue(res.Value("error"), res.Value("message")))
			}
			return false, strings.TrimSpace("The portal's certificate could not be issued: " + detail)
		}
	}
	return false, signInErrNotFound
}

// lookupHost resolves a name for the page's DNS hint.
func lookupHost(name string) []string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupHost(ctx, name)
	if err != nil {
		return nil
	}
	sort.Strings(addrs)
	return addrs
}

// SignInDomainsView is what the settings page shows.
func (deps *Deps) SignInDomainsView() map[string]any {
	view := map[string]any{"items": []any{}, "available": false}
	vars, err := haproxy.LoadYAML(deps.ConfigYAML)
	if err != nil || vars == nil {
		return view
	}
	autDomain := strings.ToLower(pycompat.StrOrEmpty(vars.Value("aut_domain")))
	view["aut_domain"] = autDomain
	view["enabled"] = autheliaOn(vars)
	view["available"] = autheliaOn(vars) && autDomain != ""
	view["default_source"] = signInEffectiveSource(signInDomain{}, vars)
	extras := signInDomainsFromVars(vars)
	cookies, known := deps.liveCookies()
	view["cookies_known"] = known

	names := []string{autDomain}
	for _, d := range extras {
		names = append(names, d.Portal)
	}
	resolved := make([][]string, len(names))
	var wg sync.WaitGroup
	for i, n := range names {
		if n == "" {
			continue
		}
		wg.Add(1)
		go func(i int, n string) {
			defer wg.Done()
			resolved[i] = lookupHost(n)
		}(i, n)
	}
	wg.Wait()
	reference := resolved[0]
	view["aut_addresses"] = strings.Join(reference, ", ")

	items := []any{}
	for i, d := range extras {
		addrs := resolved[i+1]
		dnsState := "missing"
		if len(addrs) > 0 {
			dnsState = "elsewhere"
			for _, a := range addrs {
				for _, r := range reference {
					if a == r {
						dnsState = "ok"
					}
				}
			}
			if len(reference) == 0 {
				dnsState = "resolves"
			}
		}
		cert := deps.sitesService().CertStatusForSite(pycompat.NewMap("domain", d.Portal))
		items = append(items, map[string]any{
			"domain": d.Domain, "portal": d.Portal, "prefix": strings.TrimSuffix(d.Portal, "."+d.Domain),
			"in_authelia":        known && cookieMatches(cookies, d),
			"certificate_source": signInEffectiveSource(d, vars),
			"dns_profile":        d.DNSProfile,
			"dns_state":          dnsState,
			"addresses":          strings.Join(addrs, ", "),
			"cert_state":         cert.Value("state"),
			"cert_short":         cert.Value("short"),
		})
	}
	view["items"] = items
	view["dns_profiles"] = deps.availableDNSProfiles()
	return view
}

// signInPending is ConfigTransactionIsPending; a variable for tests.
