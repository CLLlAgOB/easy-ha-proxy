package app

// The parts of services_live.py the address page shares with the live
// activity page: what an address is (allowed, banned), why it was banned,
// and Authelia's own sign-in ban. Also services_security._site_limits.

import (
	"easy-ha-proxy/panel/internal/haproxy"
	"easy-ha-proxy/panel/internal/proxyruntime"
	"easy-ha-proxy/panel/internal/pycompat"
	"easy-ha-proxy/panel/internal/validation"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"easy-ha-proxy/panel/shared/jinja"
)

// What each ban code in tbl_ban (gpt0) means.
var banCodeLabels = map[string]string{
	"10": "Too many 4xx errors on a site (ERR_LIMIT_SITE)",
	"20": "Too many 4xx errors on unknown names (ERR_LIMIT_OTHER)",
	"30": "Site request rate exceeded (RATE_LIMIT_SITE)",
	"40": "Adaptive protection: scored as hostile",
	"41": "Adaptive protection: first step, shown a page",
	"50": "Banned by hand from the live activity page",
}

func banCodeLabelsMap() *pycompat.Map {
	m := pycompat.NewMap()
	for _, k := range []string{"10", "20", "30", "40", "41", "50"} {
		m.Set(k, banCodeLabels[k])
	}
	return m
}

func banLabel(code string) string {
	if l, ok := banCodeLabels[code]; ok {
		return l
	}
	return "Ban code " + code
}

var decisionLabels = map[[2]string]string{
	{"applied", "adaptive"}:  "Banned by adaptive protection",
	{"applied", "operator"}:  "Banned by hand",
	{"restored", "restart"}:  "Ban put back after HAProxy restarted",
	{"lifted", "expiry"}:     "The ban ran out",
	{"lifted", "mode"}:       "Lifted: enforcement was turned off",
	{"lifted", "allow-list"}: "Lifted: the address was put on an allow list",
	{"lifted", "operator"}:   "Lifted by hand",
	{"lifted", "policy"}:     "An old HAProxy ban, lifted by the new ban policy",
	{"observed", "haproxy"}:  "Banned by HAProxy's own rule (first seen)",
	{"ended", "haproxy"}:     "HAProxy's own ban is no longer in force",
}

var readingCounters = map[string]string{"http_req_rate": "Request rate", "http_err_rate": "Error rate (4xx)"}

var decisionOutcomes = map[string]string{"failed": "HAProxy refused it", "abandoned": "Not applied", "pending": "Being applied"}

func decisionLabel(action, source string) string {
	if l, ok := decisionLabels[[2]string{action, source}]; ok {
		return l
	}
	return fmt.Sprintf("%s (%s)", action, source)
}

func counterLabel(counter string) string {
	if l, ok := readingCounters[counter]; ok {
		return l
	}
	return counter
}

// globalAllowlistNetworks reads the live host allow list, without comments.
func (deps *Deps) globalAllowlistNetworks() []netip.Prefix {
	text, err := deps.runtime.ReadGlobalWhitelist()
	if err != nil {
		return nil
	}
	return parseNetworkLines(text)
}

func parseNetworkLines(text string) []netip.Prefix {
	var out []netip.Prefix
	for _, line := range strings.SplitAfter(text, "\n") {
		t, _, _ := strings.Cut(line, "#")
		t = pycompat.StripSpace(t)
		if t == "" {
			continue
		}
		if p, ok := validation.PyIPNetwork(t); ok {
			out = append(out, p)
		}
	}
	return out
}

// adminAllowlistFile is where the installer writes admin_allowed_ips (the
// allowed_admin ACL of haproxy.cfg).
const adminAllowlistFile = "/etc/haproxy/admin.allow"

// adminAllowlistNetworks reads the admin allow-list file when readable and
// falls back to admin_allowed_ips in applied/configured vars when the panel
// container cannot read a 0640 root:haproxy admin.allow file directly.
func adminAllowlistNetworks(deps *Deps) []netip.Prefix {
	path := deps.AdminAllowlistFile
	if path == "" {
		path = adminAllowlistFile
	}
	if text, err := proxyruntime.ReadTextUniversal(path); err == nil {
		return parseNetworkLines(text)
	}
	for _, varsPath := range []string{deps.StateVars, deps.ConfigYAML} {
		if varsPath == "" {
			continue
		}
		vars, err := haproxy.LoadYAML(varsPath)
		if err != nil || vars == nil {
			continue
		}
		raw, ok := pycompat.AsList(vars.Value("admin_allowed_ips"))
		if !ok {
			continue
		}
		var out []netip.Prefix
		for _, item := range raw {
			s := pycompat.StripSpace(pyStr(item))
			if s == "" {
				continue
			}
			if p, ok := validation.PyIPNetwork(s); ok {
				out = append(out, p)
			}
		}
		return out
	}
	return nil
}

// adminListExemptsBans reads the "# guardd-ban-exempt" marker of the
// configuration HAProxy runs: "admin-list" on it means the ban checks let
// the admin list through (admin IPs on). No marker: only the allow list.
func adminListExemptsBans(cfgPath string) bool {
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), "#")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) > 0 && fields[0] == "guardd-ban-exempt" {
			for _, f := range fields[1:] {
				if f == "admin-list" {
					return true
				}
			}
			return false
		}
	}
	return false
}

func listedIn(ip string, nets []netip.Prefix) bool {
	a, ok := validation.PyIPAddress(ip)
	if !ok {
		return false
	}
	for _, n := range nets {
		if n.Contains(a.WithZone("")) {
			return true
		}
	}
	return false
}

// allowEntry is allow_entry: "host", "range", or "" for none.
func allowEntry(ip string, nets []netip.Prefix) string {
	a, ok := validation.PyIPAddress(ip)
	if !ok {
		return ""
	}
	found, host := false, false
	for _, n := range nets {
		if n.Contains(a.WithZone("")) {
			found = true
			host = host || n.Bits() == n.Addr().BitLen()
		}
	}
	switch {
	case !found:
		return ""
	case host:
		return "host"
	}
	return "range"
}

func strOrNone(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// currentBans is current_bans: addresses HAProxy refuses right now.
func (deps *Deps) currentBans() *pycompat.Map {
	bans := pycompat.NewMap()
	table := pycompat.OrValue(deps.runtime.GetTables(true).Value("ban"), pycompat.NewMap())
	for _, row := range proxyruntime.TableRows(table) {
		if proxyruntime.RowLen(row) < 4 || pyStr(proxyruntime.RowAt(row, 1)) != "Blocked" {
			continue
		}
		code := pyStr(proxyruntime.RowAt(row, 2))
		expires, err := pycompat.ParseInt(pyStr(proxyruntime.RowAt(row, 3)))
		if err != nil {
			expires = 0
		}
		bans.Set(pyStr(proxyruntime.RowAt(row, 0)), pycompat.NewMap("code", code, "label", banLabel(code), "expires_in", expires))
	}
	return bans
}

func (deps *Deps) addressStatus(ip string) *pycompat.Map {
	entry := allowEntry(ip, deps.globalAllowlistNetworks())
	return pycompat.NewMap("ipv4", proxyruntime.IsDottedIPv4(ip), "allow_entry", strOrNone(entry),
		"ban", deps.currentBans().Value(ip), "ban_known", true, "allow_listed", entry != "")
}

// when is _when: a stored timestamp in the gateway's zone.
func when(ts any) string {
	value, err := pycompat.IntOrZero(ts)
	if err != nil || value <= 0 {
		return ""
	}
	loc, _ := ServerLocation()
	return time.Unix(value, 0).In(loc).Format("2006-01-02 15:04")
}

var siteNameSanitize = regexp.MustCompile(`[^A-Za-z0-9_]`)

// siteLimits is services_security._site_limits.
func (deps *Deps) siteLimits() (map[string]*pycompat.Map, error) {
	cv, err := haproxy.LoadYAML(deps.ConfigYAML)
	if err != nil {
		return nil, err
	}
	defaults, _ := pycompat.AsMap(pycompat.OrValue(cv.Value("site_defaults"), pycompat.NewMap()))
	if defaults == nil {
		defaults = pycompat.NewMap()
	}
	sites, err := deps.sitesService().GetWebsitesList()
	if err != nil {
		return nil, err
	}
	table := map[string]*pycompat.Map{}
	for _, s := range sites {
		name := pycompat.StrOrEmpty(pycompat.Get(s, "name"))
		if name == "" {
			continue
		}
		effV, err := jinja.CombineFilter(nil, defaults, []any{s}, pycompat.NewMap("recursive", true))
		if err != nil {
			return nil, err
		}
		eff := effV.(*pycompat.Map)
		domain := pycompat.StrOrEmpty(eff.Value("domain"))
		if domain == "" {
			domain = name
		}
		table[siteNameSanitize.ReplaceAllString(name, "_")] = pycompat.NewMap("site", name, "domain", domain,
			"max_req_rate", eff.Value("max_req_rate"),
			"rate_window", pycompat.OrValue(eff.Value("rate_window"), defaults.Value("rate_window")),
			"err_limit", pycompat.OrValue(eff.Value("err_limit"), defaults.Value("err_limit")),
			"err_window", pycompat.OrValue(eff.Value("err_window"), defaults.Value("err_window")))
	}
	return table, nil
}

func siteDomain(sites map[string]*pycompat.Map, site string) string {
	if known := sites[site]; known != nil {
		if d := pycompat.StrOrEmpty(known.Value("domain")); d != "" {
			return d
		}
	}
	return site
}

func (deps *Deps) observedBan(decision *pycompat.Map) (*pycompat.Map, error) {
	recorded := pycompat.OrValue(decision.Value("reason"), pycompat.NewMap())
	sites, err := deps.siteLimits()
	if err != nil {
		sites = map[string]*pycompat.Map{}
	}
	codeN, err := pycompat.IntOrZero(decision.Value("code"))
	if err != nil {
		return nil, err
	}
	code := strconv.FormatInt(codeN, 10)
	readings := []any{}
	for _, entry := range pycompat.ListEntries(asMapOr(recorded), "readings") {
		site := pycompat.StrOrEmpty(pycompat.Get(entry, "site"))
		value, err := pycompat.IntOrZero(pycompat.Get(entry, "value"))
		if err != nil {
			return nil, err
		}
		readings = append(readings, pycompat.NewMap("unknown", site == "other", "site", siteDomain(sites, site),
			"counter", counterLabel(pycompat.StrOrEmpty(pycompat.Get(entry, "counter"))), "value", value,
			"limit", pycompat.Get(entry, "limit"), "over", truthy(pycompat.Get(entry, "over"))))
	}
	return pycompat.NewMap("when", when(decision.Value("ts")), "until", when(decision.Value("until")), "code", code,
		"rule", banLabel(code), "readings", readings), nil
}

func asMapOr(v any) *pycompat.Map {
	if m, ok := pycompat.AsMap(v); ok {
		return m
	}
	return pycompat.NewMap()
}

// banHistory is ban_history: nil when the engine does not answer.
func (deps *Deps) banHistory(ip string) (*pycompat.Map, error) {
	payload, err := deps.clients.GuarddDecisions(ip)
	if err != nil {
		return nil, nil
	}
	decisions := pycompat.ListEntries(payload, "decisions")
	rows := []any{}
	for _, item := range decisions {
		if _, ok := pycompat.AsMap(item); !ok {
			return nil, pycompat.MissingAttribute(item, "get")
		}
		action, source := pycompat.StrOrEmpty(pycompat.Get(item, "action")), pycompat.StrOrEmpty(pycompat.Get(item, "source"))
		code, err := pycompat.IntOrZero(pycompat.Get(item, "code"))
		if err != nil {
			return nil, err
		}
		strike, err := pycompat.IntOrZero(pycompat.Get(item, "strike"))
		if err != nil {
			return nil, err
		}
		score, err := pycompat.IntOrZero(pycompat.Get(item, "score"))
		if err != nil {
			return nil, err
		}
		until := ""
		if action != "lifted" {
			until = when(pycompat.Get(item, "until"))
		}
		rows = append(rows, pycompat.NewMap("when", when(pycompat.Get(item, "ts")), "label", decisionLabel(action, source),
			"outcome", decisionOutcomes[pycompat.StrOrEmpty(pycompat.Get(item, "outcome"))], "code", code, "until", until,
			"strike", strike, "score", score))
	}
	var latest *pycompat.Map
	for _, item := range decisions {
		m := item.(*pycompat.Map)
		if (m.Value("action") == "applied" && m.Value("source") == "adaptive" && m.Value("outcome") == "applied") ||
			(m.Value("action") == "observed" && m.Value("source") == "haproxy") {
			latest = m
			break
		}
	}
	var reason, observed any
	if latest != nil && latest.Value("source") == "haproxy" {
		o, err := deps.observedBan(latest)
		if err != nil {
			return nil, err
		}
		observed = o
		latest = nil
	}
	if latest != nil {
		recorded := asMapOr(pycompat.OrValue(latest.Value("reason"), pycompat.NewMap()))
		evidence := []any{}
		for _, entry := range pycompat.ListEntries(recorded, "evidence") {
			finding := pycompat.StrOrEmpty(pycompat.Get(entry, "event_type"))
			if truthy(pycompat.Get(entry, "category")) {
				finding = fmt.Sprintf("%s (%s)", pyStr(pycompat.Get(entry, "event_type")), pyStr(pycompat.Get(entry, "category")))
			}
			evidence = append(evidence, pycompat.NewMap("when", when(pycompat.Get(entry, "ts")), "finding", finding,
				"site", pycompat.StrOrEmpty(pycompat.Get(entry, "site")), "detail", pycompat.StrOrEmpty(pycompat.Get(entry, "detail")), "points", pycompat.Get(entry, "points")))
		}
		score, err := pycompat.IntOrZero(latest.Value("score"))
		if err != nil {
			return nil, err
		}
		strike, err := pycompat.IntOrZero(latest.Value("strike"))
		if err != nil {
			return nil, err
		}
		total, err := pycompat.IntOrZero(recorded.Value("evidence_total"))
		if err != nil {
			return nil, err
		}
		reason = pycompat.NewMap("when", when(latest.Value("ts")), "until", when(latest.Value("until")), "score", score,
			"strike", strike, "policy", pycompat.StrOrEmpty(latest.Value("policy")), "evidence", evidence, "evidence_total", total)
	}
	return pycompat.NewMap("decisions", rows, "reason", reason, "observed", observed), nil
}

// autheliaBansCache keeps Authelia's list of banned addresses 30 s between
// address pages.
type autheliaBansCache struct {
	mu    sync.Mutex
	at    time.Time
	value *pycompat.Map
}

// autheliaSignInBan is authelia_sign_in_ban: Authelia's own ban on signing
// in from this address, or nil.
func (deps *Deps) autheliaSignInBan(ip string) *pycompat.Map {
	a, ok := validation.PyIPAddress(ip)
	if !ok {
		return nil
	}
	cache := &deps.autheliaBans
	cache.mu.Lock()
	if cache.value == nil || time.Since(cache.at) > 30*time.Second {
		cache.value = deps.GetAutheliaBans()
		cache.at = time.Now()
	}
	bans := cache.value
	cache.mu.Unlock()
	if truthy(bans.Value("error")) {
		return nil
	}
	for _, entry := range pycompat.ListEntries(bans, "ips") {
		subject := pycompat.StrOrEmpty(pycompat.Get(entry, "subject"))
		network, ok := validation.PyIPNetwork(subject)
		if !ok {
			continue
		}
		addr := a.WithZone("")
		if addr.Is4() == network.Addr().Is4() && network.Contains(addr) {
			return pycompat.NewMap("subject", subject, "network", network.Bits() < network.Addr().BitLen(),
				"expires", pycompat.StrOrEmpty(pycompat.Get(entry, "expires")), "source", pycompat.StrOrEmpty(pycompat.Get(entry, "source")),
				"reason", pycompat.StrOrEmpty(pycompat.Get(entry, "reason")))
		}
	}
	return nil
}
