package app

// Port of services_live.py's live activity snapshot, decision feed and
// manual ban, with their routes from routes_monitoring.py.

import (
	"easy-ha-proxy/panel/internal/api"
	"easy-ha-proxy/panel/internal/haproxy"
	"easy-ha-proxy/panel/internal/proxyruntime"
	"easy-ha-proxy/panel/internal/pycompat"
	"easy-ha-proxy/panel/internal/router"
	"easy-ha-proxy/panel/internal/validation"
	"fmt"
	"log"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

const (
	liveMaxWindow   = 3600
	manualBanCode   = 50
	decisionFeedLen = 50
)

var (
	liveStatusClasses = []string{"1xx", "2xx", "3xx", "4xx", "5xx"}
	liveIPRe          = regexp.MustCompile(`^[0-9A-Fa-f:.]{1,45}$`)
	liveHostRe        = regexp.MustCompile(`^[a-z0-9.-]{1,253}$`)
	liveCountryRe     = regexp.MustCompile(`^[A-Z]{2}$`)
	connRowRe         = regexp.MustCompile(`key=(?P<ip>\S+)\s.*?conn_rate\(\d+\)=(?P<rate>\d+)\s+conn_cur=(?P<cur>\d+)`)
	decisionFeedKinds = []string{"all", "bans", "lifts"}
	refusalLabelKeys  = []string{"banned", "rate-limited", "geo", "zero-trust", "denied", "invalid-request", "refused"}
	refusalLabels     = map[string]string{"banned": "Banned", "rate-limited": "Request rate limit", "geo": "GeoIP",
		"zero-trust": "Zero trust: not signed in", "denied": "Address not allowed",
		"invalid-request": "Unknown name or bad request", "refused": "Refused by the gateway"}
)

// LiveUnavailable is services_live.LiveUnavailable.
type LiveUnavailable struct{ Msg string }

func (e *LiveUnavailable) Error() string { return e.Msg }

func flagOn(v string) bool {
	switch strings.ToLower(v) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// normalizeLiveRequest is normalize_request: the query string, checked.
func (c *Ctx) normalizeLiveRequest() api.LiveQuery {
	arg := func(k string) string { v, _ := c.queryOpt(k); return v }
	window := int64(60)
	if raw := arg("window"); raw != "" {
		if n, err := pycompat.ParseInt(raw); err == nil {
			window = n
		}
	}
	req := api.LiveQuery{Window: max(5, min(liveMaxWindow, window))}
	if ip := pycompat.StripSpace(arg("ip")); ip != "" && liveIPRe.MatchString(ip) {
		req.IP = ip
	}
	if host := strings.ToLower(pycompat.StripSpace(arg("host"))); host != "" && liveHostRe.MatchString(host) {
		req.Host = host
	}
	if q := pycompat.StripSpace(arg("q")); q != "" {
		req.Query = pycompat.TruncateRunes(q, 120)
	}
	if status := pycompat.StripSpace(arg("status")); pick(liveStatusClasses, status, "") != "" {
		req.Status = status
	}
	if flagOn(arg("blocked")) {
		req.Blocked = true
	}
	if flagOn(arg("banned")) {
		req.Banned = true
	}
	if country := strings.ToUpper(pycompat.StripSpace(arg("country"))); liveCountryRe.MatchString(country) {
		req.Country = country
	}
	// The admin panel's own polling is most of a quiet gateway's traffic.
	if flagOn(arg("hide_admin")) {
		req.HideAdmin = true
	}
	var agent strings.Builder
	for _, r := range arg("agent") {
		if unicode.IsPrint(r) {
			agent.WriteRune(r)
		}
	}
	if a := pycompat.StripSpace(agent.String()); a != "" {
		req.Agent = pycompat.TruncateRunes(a, 120)
	}
	return req
}

func (deps *Deps) fetchSnapshot(req api.LiveQuery) (*pycompat.Map, error) {
	params := []router.QueryValue{intParam("window", req.Window)}
	add := func(key, value string) {
		if value != "" {
			params = append(params, router.QueryValue{Key: key, Value: value})
		}
	}
	add("ip", req.IP)
	add("host", req.Host)
	add("q", req.Query)
	add("status", req.Status)
	if req.Blocked {
		add("blocked", "1")
	}
	if req.Banned {
		add("banned", "1")
	}
	if req.HideAdmin {
		add("hide_admin", "1")
	}
	add("agent", req.Agent)
	data, err := deps.clients.GuarddLive(params)
	if err != nil {
		if isUnavailable(err) {
			return nil, &LiveUnavailable{"Adaptive protection is not answering. Live activity is read from its memory, " +
				"so it needs adaptive protection running in monitor or enforce mode (" + err.Error() + ")"}
		}
		return nil, err
	}
	if !truthy(data.Value("ok")) {
		return nil, &LiveUnavailable{pyStr(pycompat.OrValue(data.Value("error"), "guardd refused the request"))}
	}
	return data, nil
}

type connEntry struct{ rate, cur int64 }

// connectionTable is connection_table: new-connection rate and open
// connections per address.
func (deps *Deps) connectionTable() ([]string, map[string]connEntry) {
	raw := ""
	for _, table := range []string{"tbl_conn_edge", "fe_https"} {
		out, err := deps.runtime.RuntimeCmd("show table " + table)
		if err != nil {
			continue
		}
		raw = out
		if strings.HasPrefix(strings.TrimLeftFunc(raw, pycompat.IsSpace), "# table:") {
			break
		}
		raw = ""
	}
	var order []string
	rows := map[string]connEntry{}
	for _, line := range pycompat.SplitLines(raw) {
		m := connRowRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		rate, _ := pycompat.ParseInt(m[2])
		cur, _ := pycompat.ParseInt(m[3])
		if _, seen := rows[m[1]]; !seen {
			order = append(order, m[1])
		}
		rows[m[1]] = connEntry{rate, cur}
	}
	return order, rows
}

func (deps *Deps) connectionLimits() *pycompat.Map {
	cv, _ := haproxy.LoadYAML(deps.ConfigYAML)
	defaults := pycompat.NewMap()
	if cv != nil {
		if d, ok := pycompat.AsMap(pycompat.OrValue(cv.Value("site_defaults"), pycompat.NewMap())); ok {
			defaults = d
		}
	}
	number := func(key string, fallback int64) int64 {
		v, has := defaults.Get(key)
		if !has {
			return fallback
		}
		n, err := pycompat.Int(v)
		if err != nil {
			return fallback
		}
		return n
	}
	return pycompat.NewMap("burst", number("conn_rate_burst", 200), "concurrent", number("conn_cur_limit", 500))
}

func authorizedAddresses(table *pycompat.Map) map[string]bool {
	out := map[string]bool{}
	if table == nil {
		return out
	}
	for _, row := range proxyruntime.TableRows(table) {
		n, err := pycompat.Int(proxyruntime.RowAt(row, 1))
		if err == nil && n > 0 {
			out[pyStr(proxyruntime.RowAt(row, 0))] = true
		}
	}
	return out
}

func (deps *Deps) liveCountry(ip string, cache map[string]string) string {
	if code, ok := cache[ip]; ok {
		return code
	}
	code := deps.runtime.GetCountryCode(ip)
	if !liveCountryRe.MatchString(code) {
		code = ""
	}
	cache[ip] = code
	return code
}

func mergeInto(dst, src *pycompat.Map) {
	src.Each(func(k, v any) { dst.Set(k, v) })
}

// liveView is live_view.
func (c *Ctx) liveView() (*pycompat.Map, error) {
	req := c.normalizeLiveRequest()
	snapshot, err := c.App.Deps.fetchSnapshot(req)
	if err != nil {
		return nil, err
	}
	bans := c.App.Deps.currentBans()
	connOrder, connections := c.App.Deps.connectionTable()
	limits := c.App.Deps.connectionLimits()
	burst, concurrent := limits.Value("burst").(int64), limits.Value("concurrent").(int64)
	allowed := networksIn(c.App.Deps.WhitelistGlobalFile)
	authTable, err := c.App.Deps.runtime.GetIPAuthTable()
	if err != nil {
		authTable = pycompat.NewMap()
	}
	authorized := authorizedAddresses(authTable)
	identities := asMapOr(pycompat.OrValue(authTable.Value("users_by_ip"), pycompat.NewMap()))
	countries := map[string]string{}

	state := func(ip string) *pycompat.Map {
		conn, hasConn := connections[ip]
		over := hasConn && (conn.rate > burst || conn.cur > concurrent)
		entry := allowEntry(ip, allowed)
		var users any = []any{}
		if authorized[ip] {
			if u, found := identities.Get(ip); found {
				users = u
			}
		}
		var connections any
		if hasConn {
			connections = pycompat.NewMap("rate", conn.rate, "cur", conn.cur)
		}
		return pycompat.NewMap("country", c.App.Deps.liveCountry(ip, countries), "ban", bans.Value(ip), "allow_listed", entry != "",
			"allow_entry", strOrNone(entry), "authorized", authorized[ip], "authenticated_users", users,
			// The allow list is exempt from the connection limit.
			"connection_limited", over && entry == "", "connections", connections)
	}

	ipOf := func(row any) (string, error) {
		m, ok := pycompat.AsMap(row)
		if !ok {
			return "", pycompat.MissingAttribute(row, "update")
		}
		v, found := m.Get("ip")
		if !found {
			return "", fmt.Errorf("KeyError: 'ip'")
		}
		return pyStr(v), nil
	}
	for _, row := range pycompat.ListEntries(snapshot, "addresses") {
		ip, err := ipOf(row)
		if err != nil {
			return nil, err
		}
		mergeInto(row.(*pycompat.Map), state(ip))
	}
	for _, key := range []string{"events", "slow"} {
		for _, event := range pycompat.ListEntries(snapshot, key) {
			ip, err := ipOf(event)
			if err != nil {
				return nil, err
			}
			event.(*pycompat.Map).Set("country", c.App.Deps.liveCountry(ip, countries))
		}
	}
	if wanted := req.Country; wanted != "" {
		keep := func(key string) {
			kept := []any{}
			for _, e := range pycompat.ListEntries(snapshot, key) {
				if pycompat.Get(e, "country") == wanted {
					kept = append(kept, e)
				}
			}
			snapshot.Set(key, kept)
		}
		keep("addresses")
		keep("events")
		keep("slow")
	}
	seen := map[string]*pycompat.Map{}
	for _, row := range pycompat.ListEntries(snapshot, "addresses") {
		if m, ok := pycompat.AsMap(row); ok {
			seen[pyStr(m.Value("ip"))] = m
		}
	}
	type banRow struct {
		m       *pycompat.Map
		expires int64
	}
	var banned []banRow
	bans.Each(func(k, v any) {
		ip := k.(string)
		row := pycompat.NewMap("ip", ip, "country", c.App.Deps.liveCountry(ip, countries))
		mergeInto(row, v.(*pycompat.Map))
		var requests any = int64(0)
		if s := seen[ip]; s != nil {
			if r, found := s.Get("requests"); found {
				requests = r
			}
		}
		row.Set("requests_in_window", requests)
		banned = append(banned, banRow{row, v.(*pycompat.Map).Value("expires_in").(int64)})
	})
	sort.SliceStable(banned, func(i, j int) bool { return banned[i].expires > banned[j].expires })
	type limRow struct {
		m    *pycompat.Map
		rate int64
	}
	var limited []limRow
	var currentConns int64
	for _, ip := range connOrder {
		conn := connections[ip]
		currentConns += conn.cur
		if listedIn(ip, allowed) {
			continue
		}
		if conn.rate > burst || conn.cur > concurrent {
			limited = append(limited, limRow{pycompat.NewMap("ip", ip, "country", c.App.Deps.liveCountry(ip, countries), "rate", conn.rate, "cur", conn.cur), conn.rate})
		}
	}
	sort.SliceStable(limited, func(i, j int) bool { return limited[i].rate > limited[j].rate })
	bannedList, limitedList := []any{}, []any{}
	for _, b := range banned {
		bannedList = append(bannedList, b.m)
	}
	for _, l := range limited {
		limitedList = append(limitedList, l.m)
	}
	codes := map[string]bool{}
	for _, code := range countries {
		if code != "" {
			codes[code] = true
		}
	}
	refusals := pycompat.NewMap()
	for _, k := range refusalLabelKeys {
		refusals.Set(k, refusalLabels[k])
	}
	request, err := apiObject(req)
	if err != nil {
		return nil, err
	}
	snapshot.Set("request", request)
	snapshot.Set("banned", bannedList)
	snapshot.Set("connection_limited", limitedList)
	snapshot.Set("connection_limits", limits)
	snapshot.Set("ban_labels", banCodeLabelsMap())
	snapshot.Set("refusal_labels", refusals)
	snapshot.Set("countries", pycompat.StrList(haproxy.SortedKeys(codes)...))
	snapshot.Set("current_connections", currentConns)
	totals, ok := pycompat.AsMap(snapshot.Value("totals"))
	if !ok {
		if _, found := snapshot.Get("totals"); !found {
			return nil, fmt.Errorf("KeyError: 'totals'")
		}
		return nil, fmt.Errorf("TypeError: object does not support item assignment")
	}
	totals.Set("banned_now", int64(len(bannedList)))
	totals.Set("connection_limited_now", int64(len(limitedList)))
	return snapshot, nil
}

// decisionFeed is decision_feed: every address's ban decisions, newest first.
func (c *Ctx) decisionFeed() (*api.LiveDecisions, error) {
	kind, _ := c.queryOpt("kind")
	if kind == "" {
		kind = "all"
	}
	if pick(decisionFeedKinds, kind, "") == "" {
		kind = "all"
	}
	var before int64
	if raw, _ := c.queryOpt("before"); raw != "" {
		if n, err := pycompat.ParseInt(raw); err == nil {
			before = max(0, n)
		}
	}
	payload, err := c.App.Deps.clients.GuarddDecisionFeed([]router.QueryValue{{Key: "kind", Value: kind}, intParam("before", before), intParam("limit", decisionFeedLen)})
	if err != nil {
		return nil, err
	}
	sites, err := c.App.Deps.siteLimits()
	if err != nil {
		sites = map[string]*pycompat.Map{}
	}
	rows := []api.LiveDecision{}
	for _, item := range pycompat.ListEntries(payload, "decisions") {
		m, ok := pycompat.AsMap(item)
		if !ok {
			return nil, pycompat.MissingAttribute(item, "get")
		}
		action, source := pycompat.StrOrEmpty(m.Value("action")), pycompat.StrOrEmpty(m.Value("source"))
		ip := pycompat.StrOrEmpty(m.Value("ip"))
		summary := asMapOr(pycompat.OrValue(m.Value("summary"), pycompat.NewMap()))
		over := []api.LiveCounter{}
		for _, entry := range pycompat.ListEntries(summary, "over") {
			site := pycompat.StrOrEmpty(pycompat.Get(entry, "site"))
			value, err := pycompat.IntOrZero(pycompat.Get(entry, "value"))
			if err != nil {
				return nil, err
			}
			over = append(over, api.LiveCounter{Unknown: site == "other", Site: siteDomain(sites, site),
				Counter: counterLabel(pycompat.StrOrEmpty(pycompat.Get(entry, "counter"))), Value: value, Limit: pycompat.Get(entry, "limit")})
		}
		ints := map[string]int64{}
		for _, key := range []string{"id", "ts", "code", "score", "strike"} {
			n, err := pycompat.IntOrZero(m.Value(key))
			if err != nil {
				return nil, err
			}
			ints[key] = n
		}
		until := ""
		if action != "lifted" && action != "ended" {
			until = when(m.Value("until"))
		}
		categories := []string{}
		for _, name := range pycompat.ListEntries(summary, "categories") {
			if len(categories) < 4 {
				categories = append(categories, pyStr(name))
			}
		}
		country := c.App.Deps.runtime.GetCountryCode(ip)
		rows = append(rows, api.LiveDecision{
			ID: ints["id"], TS: ints["ts"], When: when(m.Value("ts")), IP: ip,
			Country: country, Label: decisionLabel(action, source),
			Outcome: decisionOutcomes[pycompat.StrOrEmpty(m.Value("outcome"))], Code: ints["code"], Until: until,
			Score: ints["score"], Strike: ints["strike"], Categories: categories, Over: over,
		})
	}
	next, err := pycompat.IntOrZero(payload.Value("next"))
	if err != nil {
		return nil, err
	}
	sources := []string{}
	for _, name := range pycompat.ListEntries(payload, "sources") {
		sources = append(sources, pyStr(name))
	}
	return &api.LiveDecisions{OK: true, Kind: kind, Decisions: rows, Next: next, Sources: sources}, nil
}

// banAddress is ban_address: one address banned by hand.
func (deps *Deps) banAddress(ip, clientIP string, dropAllowlist bool) (*api.LiveBan, error) {
	if !proxyruntime.IsDottedIPv4(ip) {
		return &api.LiveBan{Error: "Only an IPv4 address can be banned"}, nil
	}
	if a, ok := validation.PyIPAddress(ip); !ok || !a.Is4() {
		return &api.LiveBan{Error: "Invalid IP"}, nil
	}
	if clientIP != "" && ip == clientIP {
		return &api.LiveBan{Error: "That is your own address; banning it would lock you out"}, nil
	}
	// With admin IPs on, HAProxy lets the admin list past a ban and the
	// firewall follows it: a ban there would show as placed and do nothing.
	// Checked before the global allow list so "Drop & ban" never drops the
	// address from whitelist.ip only to refuse it here.
	if adminListExemptsBans(deps.HAProxyCfgPath) && listedIn(ip, adminAllowlistNetworks(deps)) {
		return &api.LiveBan{Error: "The address is on the admin allow list, so a ban would not apply"}, nil
	}
	if listedIn(ip, networksIn(deps.WhitelistGlobalFile)) {
		if !dropAllowlist {
			return &api.LiveBan{AllowListed: true, Error: "The address is on the global allow list, so a ban would not apply"}, nil
		}
		removed, errText := deps.runtime.RemoveHostFromGlobalWhitelist(ip)
		if errText != "" {
			return &api.LiveBan{Error: "Could not update the allow list: " + errText}, nil
		}
		if listedIn(ip, networksIn(deps.WhitelistGlobalFile)) {
			return &api.LiveBan{Error: "The address is allowed by a network range, not its own entry. Remove or narrow that range first, then ban."}, nil
		}
		if !removed {
			return &api.LiveBan{Error: "The address was not found as a single allow-list entry"}, nil
		}
	}
	note := ""
	answer, err := deps.clients.GuarddManualBan(ip)
	if err != nil && !isUnavailable(err) {
		return nil, err
	}
	if err == nil {
		if answer.Value("ok") == false {
			return &api.LiveBan{Error: pycompat.TruncateRunes(pyStr(pycompat.OrValue(answer.Value("error"), "The ban was not placed")), 300)}, nil
		}
		if answer.Value("remembered") == false {
			note = "Banned, but the security engine could not remember it: it will not come back after HAProxy restarts."
		}
	} else {
		log.Printf("security engine not reachable while banning %s by hand: %v", ip, err)
		// The engine is down: HAProxy alone, as before, and said so.
		reply, err := deps.runtime.RuntimeCmd(fmt.Sprintf("set table tbl_ban key %s data.gpc0 1 data.gpt0 %d", ip, manualBanCode))
		if err != nil {
			return nil, err
		}
		if r := pycompat.StripSpace(reply); r != "" {
			return &api.LiveBan{Error: "HAProxy refused: " + pycompat.TruncateRunes(r, 200)}, nil
		}
		note = "Banned in HAProxy, but the security engine did not answer: the ban will not come back after HAProxy restarts."
	}
	deps.runtime.InvalidateTableCache()
	return &api.LiveBan{OK: true, IP: ip, Code: manualBanCode, DroppedFromAllowlist: &dropAllowlist, Note: note}, nil
}

func (a *App) registerLive() {
	a.Handle("routes.api_live_activity", func(c *Ctx) error {
		out, err := c.liveView()
		if err != nil {
			if lu, ok := err.(*LiveUnavailable); ok {
				log.Printf("live activity unavailable: %s", lu.Msg)
				return c.apiJSON(503, api.Error{Unavailable: true, Error: lu.Msg})
			}
			return err
		}
		return c.JSON(200, out)
	})

	a.Handle("routes.api_live_decisions", func(c *Ctx) error {
		out, err := c.decisionFeed()
		if err != nil {
			if isUnavailable(err) {
				log.Printf("ban decisions unavailable: %v", err)
				return c.apiJSON(503, api.Error{Unavailable: true, Error: err.Error()})
			}
			return err
		}
		return c.apiJSON(200, out)
	})

	a.Handle("routes.api_live_ban", func(c *Ctx) error {
		if !c.Superadmin() {
			c.RecordRequest("ban.place", AuditEntry{ObjectType: "ip", Result: auditResultDenied, Detail: "superadmin required"})
			return c.apiJSON(403, api.Error{Error: "superadmin required"})
		}
		raw := c.silentJSONMap()
		payload, ok := pycompat.AsMap(raw)
		if !ok {
			return pycompat.MissingAttribute(raw, "get")
		}
		ip := pycompat.StripSpace(pycompat.StrOrEmpty(payload.Value("ip")))
		drop := truthy(payload.Value("drop_allowlist"))
		result, err := a.Deps.banAddress(ip, c.trustedClientIP(), drop)
		if err != nil {
			return err
		}
		done := result.OK
		summary := "by hand from the live activity page"
		if drop {
			summary = "dropped from the allow list and banned by hand from the live activity page"
		}
		detail := ""
		if !done {
			detail = pycompat.TruncateRunes(result.Error, 300)
		}
		c.RecordRequest("ban.place", AuditEntry{ObjectType: "ip", ObjectID: pycompat.TruncateRunes(ip, 64), Result: recordResult(done),
			Summary: summary, Detail: detail})
		return c.apiJSON(okStatus(done, 400), result)
	})
}
