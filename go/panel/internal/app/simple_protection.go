package app

// The simple protection page: one recommended profile instead of dozens of
// switches, and an offer to keep visitors to the administrator's own country.

import (
	"easy-ha-proxy/panel/internal/api"
	"easy-ha-proxy/panel/internal/haproxy"
	"easy-ha-proxy/panel/internal/pycompat"
	"easy-ha-proxy/panel/internal/router"
	"easy-ha-proxy/panel/internal/validation"
	"net/netip"
	"strings"
	"time"
)

// simpleProtectionItems, in the order the page lists them.
var simpleProtectionKeys = []string{"https", "adaptive", "shield", "first_step", "ban_policy", "safe_headers"}

type simpleGuard struct {
	available  bool
	mode       string
	shield     bool
	firstStep  bool
	bansActive int64
	weekBans   int64
	weekAddrs  int64
}

func (deps *Deps) readSimpleGuard() simpleGuard {
	g := simpleGuard{}
	health, err := asObject(deps.clients.GuarddGetAny("/api/v1/guard/health", nil, 10*time.Second))
	if err != nil || health == nil {
		return g
	}
	// guardd answers {"engine": {...}, "database": ..., "storage": ...} and
	// {"quality": {...}}; take the engine's and the report's own fields.
	engine := unwrapGuard(health, "engine")
	g.available = true
	g.mode = pycompat.OrStr(engine.Value("mode"))
	g.shield = truthy(pycompat.Get(engine.Value("path_shield"), "enabled"))
	g.firstStep = truthy(pycompat.Get(engine.Value("first_step_page"), "enabled"))
	g.bansActive, _ = pycompat.Int(engine.Value("bans_active"))
	if q, err := asObject(deps.clients.GuarddGetAny("/api/v1/guard/quality", []router.QueryValue{intParam("days", 7)}, 10*time.Second)); err == nil && q != nil {
		report := unwrapGuard(q, "quality")
		g.weekBans, _ = pycompat.Int(report.Value("bans"))
		g.weekAddrs, _ = pycompat.Int(report.Value("banned_addresses"))
	}
	return g
}

func unwrapGuard(answer *pycompat.Map, key string) *pycompat.Map {
	if inner, ok := pycompat.AsMap(answer.Value(key)); ok && inner != nil {
		return inner
	}
	return answer
}

// simpleGeoOffer lists the countries that could open the sites once the
// filter is on: the suggested one joins those already selected. They are
// never removed here, as the sites' own country filters choose from them too.
func simpleGeoOffer(countries []any, suggested string) []any {
	out := []any{}
	seen := map[string]bool{}
	for _, v := range append([]any{suggested}, countries...) {
		if code := strings.ToUpper(strings.TrimSpace(pyStr(v))); code != "" && !seen[code] {
			seen[code] = true
			out = append(out, code)
		}
	}
	return out
}

func siteDefaultsOf(cv *pycompat.Map) *pycompat.Map {
	if sd, ok := pycompat.AsMap(cv.Value("site_defaults")); ok && sd != nil {
		return sd
	}
	return pycompat.NewMap()
}

func simpleHTTPSOK(sd *pycompat.Map) bool {
	redirect, has := sd.Get("redirect_to_https")
	return (!has || redirect != false) && hstsEditorValue(sd.Value("hsts")) > 0
}

// simpleGeoSuggestion picks the country to offer: the administrator's own
// address when it is public, else this gateway's public address. The lookup
// uses the local DB-IP database; nothing is sent anywhere.
func (deps *Deps) simpleGeoSuggestion(clientIP string) (string, string) {
	public := func(ip string) bool {
		a, err := netip.ParseAddr(ip)
		return err == nil && a.IsGlobalUnicast() && !a.IsPrivate()
	}
	if public(clientIP) {
		if cc := strings.ToUpper(deps.countryReader.CountryCode(clientIP)); cc != "" {
			return cc, "you"
		}
	}
	for _, ip := range deps.siteDiagnostics().GatewayAddresses() {
		if public(ip) {
			if cc := strings.ToUpper(deps.countryReader.CountryCode(ip)); cc != "" {
				return cc, "gateway"
			}
		}
	}
	return "", ""
}

func (deps *Deps) simpleProtectionState(clientIP string) (*pycompat.Map, error) {
	raw, err := deps.readVarsBytes()
	if err != nil {
		return nil, err
	}
	cv, err := parseVars(raw)
	if err != nil {
		return nil, err
	}
	sd := siteDefaultsOf(cv)
	g := deps.readSimpleGuard()
	policy := pycompat.OrStr(sd.Value("ban_policy"))
	if policy == "" {
		policy = "legacy"
	}
	checks := map[string]bool{
		"https":        simpleHTTPSOK(sd),
		"adaptive":     g.available && g.mode == "enforce",
		"shield":       g.available && g.shield,
		"first_step":   g.available && g.firstStep,
		"ban_policy":   policy == "u02",
		"safe_headers": truthy(sd.Value("safe_headers")),
	}
	items := []any{}
	all := true
	for _, k := range simpleProtectionKeys {
		items = append(items, pycompat.NewMap("key", k, "ok", checks[k]))
		all = all && checks[k]
	}
	countries := []any{}
	if list, ok := pycompat.AsList(cv.Value("geoip_country_codes")); ok {
		countries = list
	}
	geoMode := strings.ToLower(pycompat.OrStr(pycompat.OrValue(cv.Value("geoip_mode"), "allow")))
	geoOn := truthy(cv.Value("enable_geoip"))
	siteGeo, has := sd.Get("enable_geoip")
	geoSites := !has || siteGeo != false
	suggested, source := deps.simpleGeoSuggestion(clientIP)
	geo := pycompat.NewMap("enabled", geoOn && geoSites, "mode", geoMode, "countries", countries,
		"custom", geoMode != "allow", "suggested", suggested, "source", source,
		"offer", simpleGeoOffer(countries, suggested),
		"database", haproxy.FileExists(envOr("HAPROXY_ADMIN_GEOIP_DB", "/etc/haproxy/geoip/current/dbip-country-lite.mmdb")))
	return pycompat.NewMap("ok", true, "items", items, "all_ok", all, "guard_available", g.available,
		"mode", g.mode, "bans_active", g.bansActive, "week_bans", g.weekBans, "week_addresses", g.weekAddrs,
		"geo", geo, "revision", varsRevision(raw)), nil
}

// simpleApplyProfile turns on the recommended protection. The vars.yml part
// takes effect with the next configuration apply; the adaptive protection
// part at once.
func simpleApplyProfile(c *Ctx, revision any) *pycompat.Map {
	op := c.op()
	raw, err := c.App.Deps.readVarsBytes()
	if err != nil {
		return pycompat.NewMap("ok", false, "error", err.Error())
	}
	data, err := parseVars(raw)
	if err != nil {
		return pycompat.NewMap("ok", false, "error", err.Error())
	}
	sd := siteDefaultsOf(data)
	changed := []string{}
	set := func(key string, value any) {
		if !validation.PyEqual(sd.Value(key), value) {
			sd.Set(key, value)
			changed = append(changed, "site_defaults."+key)
		}
	}
	set("redirect_to_https", true)
	if hstsEditorValue(sd.Value("hsts")) <= 0 {
		set("hsts", int64(hstsDefaultSeconds))
	}
	set("ban_policy", "u02")
	set("safe_headers", true)
	varsChanged := false
	if len(changed) > 0 {
		data.Set("site_defaults", sd)
		dumped, err := dumpYAMLWide(data)
		if err != nil {
			return pycompat.NewMap("ok", false, "error", err.Error())
		}
		res, err := c.App.Deps.saveWithRevision(op, []byte(dumped), revision)
		if err != nil {
			return pycompat.NewMap("ok", false, "error", err.Error())
		}
		if !truthy(res.Value("ok")) {
			return res
		}
		varsChanged = !truthy(res.Value("unchanged"))
		c.RecordRequest("protection.profile", AuditEntry{ObjectType: "haproxy", ObjectID: "site_defaults",
			Summary: "changed: " + strings.Join(changed, ", ")})
	}
	var problems []any
	g := c.App.Deps.readSimpleGuard()
	if !g.available {
		problems = append(problems, "Adaptive protection is not answering, so its part of the profile was not switched on. Try again in a minute.")
	} else {
		if g.mode != "enforce" {
			_, err := c.App.Deps.clients.GuarddSetMode("enforce")
			c.RecordRequest("adaptive.mode", AuditEntry{ObjectType: "adaptive_protection", ObjectID: "enforce",
				Result: recordResult(err == nil), Before: pycompat.NewMap("mode", g.mode), After: pycompat.NewMap("mode", "enforce"), Detail: errText(err)})
			if err != nil {
				problems = append(problems, "Adaptive protection could not be switched to blocking: "+err.Error())
			}
		}
		for _, sw := range []struct {
			on     bool
			path   string
			action string
		}{{g.shield, "/api/v1/guard/shield", "adaptive.shield"}, {g.firstStep, "/api/v1/guard/first-step-page", "adaptive.first_step_page"}} {
			if sw.on {
				continue
			}
			_, err := c.App.Deps.clients.GuarddChangeAny(sw.path, pycompat.NewMap("enabled", true), 15*time.Second)
			c.RecordRequest(sw.action, AuditEntry{ObjectType: "adaptive_protection", Result: recordResult(err == nil),
				After: pycompat.NewMap("enabled", true), Detail: errText(err)})
			if err != nil {
				problems = append(problems, "A part of adaptive protection could not be switched on: "+err.Error())
			}
		}
	}
	if problems == nil {
		problems = []any{}
	}
	return pycompat.NewMap("ok", len(problems) == 0, "vars_changed", varsChanged, "problems", problems)
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return pycompat.TruncateRunes(err.Error(), 500)
}

// simpleSetGeo keeps the sites to the chosen country, or lets everyone in
// again. The country list goes through the GeoIP service, which rebuilds the
// address list HAProxy reads; the switch itself is in vars.yml and takes
// effect with the next configuration apply.
func simpleSetGeo(c *Ctx, enable bool, country string) *pycompat.Map {
	op := c.op()
	if enable {
		country = strings.ToUpper(strings.TrimSpace(country))
		if len(country) != 2 || strings.Trim(country, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" {
			return pycompat.NewMap("ok", false, "error", "Choose a country.")
		}
		status := c.App.Deps.geoipRequest("geoip-status", nil)
		selection := asMapOr(status.Value("selection"))
		current, _ := pycompat.AsList(selection.Value("countries"))
		has := false
		for _, cc := range current {
			if strings.EqualFold(pyStr(cc), country) {
				has = true
			}
		}
		if !has {
			res := c.App.Deps.configureGeoIPCountries(op, append(append([]any{}, current...), country), selection.Value("revision"))
			c.geoipAudited("geoip.countries", res, "countries: +"+country)
			if !truthy(res.Value("ok")) {
				msg := pycompat.OrStr(res.Value("error"))
				if msg == "" {
					msg = "The country list could not be updated."
				}
				return pycompat.NewMap("ok", false, "error", msg)
			}
		}
	}
	raw, err := c.App.Deps.readVarsBytes()
	if err != nil {
		return pycompat.NewMap("ok", false, "error", err.Error())
	}
	data, err := parseVars(raw)
	if err != nil {
		return pycompat.NewMap("ok", false, "error", err.Error())
	}
	if enable {
		if mode := strings.ToLower(pycompat.OrStr(pycompat.OrValue(data.Value("geoip_mode"), "allow"))); mode != "allow" {
			return pycompat.NewMap("ok", false, "error", "The country filter on this gateway is set up by hand. Change it in the advanced mode.")
		}
		countries, _ := pycompat.AsList(data.Value("geoip_country_codes"))
		found := false
		for _, cc := range countries {
			if strings.EqualFold(pyStr(cc), country) {
				found = true
			}
		}
		if !found {
			data.Set("geoip_country_codes", append(append([]any{}, countries...), country))
		}
		data.Set("enable_geoip", true)
		data.Set("geoip_mode", "allow")
		sd := siteDefaultsOf(data)
		sd.Set("enable_geoip", true)
		data.Set("site_defaults", sd)
	} else {
		data.Set("enable_geoip", false)
	}
	dumped, err := dumpYAMLWide(data)
	if err != nil {
		return pycompat.NewMap("ok", false, "error", err.Error())
	}
	res, err := c.App.Deps.saveWithRevision(op, []byte(dumped), varsRevision(raw))
	if err != nil {
		return pycompat.NewMap("ok", false, "error", err.Error())
	}
	summary := "enabled: false"
	if enable {
		summary = "enabled: true, country: " + country
	}
	c.RecordRequest("geoip.simple", AuditEntry{ObjectType: "geoip", Result: recordResult(truthy(res.Value("ok"))), Summary: summary,
		Detail: detailIfFailed(truthy(res.Value("ok")), pycompat.OrStr(res.Value("error")))})
	if !truthy(res.Value("ok")) {
		return res
	}
	return pycompat.NewMap("ok", true, "vars_changed", !truthy(res.Value("unchanged")))
}

func (a *App) registerSimpleProtection() {
	a.Handle("simple.protection", func(c *Ctx) error {
		if err := c.simpleDenied(); err != nil {
			return err
		}
		state, err := a.Deps.simpleProtectionState(c.trustedClientIP())
		if err != nil {
			return err
		}
		return c.Render("simple_protection.html", map[string]any{"state": state})
	})
	a.Handle("simple.api_protection", func(c *Ctx) error {
		if !c.Superadmin() {
			return c.simpleJSONDenied()
		}
		state, err := a.Deps.simpleProtectionState(c.trustedClientIP())
		if err != nil {
			return c.apiJSON(500, api.Error{Error: err.Error()})
		}
		return c.JSON(200, state)
	})
	a.Handle("simple.api_protection_apply", func(c *Ctx) error {
		if !c.Superadmin() {
			return c.simpleJSONDenied()
		}
		p, _ := pycompat.AsMap(c.silentJSONMap())
		if p == nil {
			p = pycompat.NewMap()
		}
		res := simpleApplyProfile(c, p.Value("revision"))
		status := 200
		if truthy(res.Value("conflict")) {
			status = 409
		}
		return c.JSON(status, res)
	})
	a.Handle("simple.api_geo", func(c *Ctx) error {
		if !c.Superadmin() {
			return c.simpleJSONDenied()
		}
		p, _ := pycompat.AsMap(c.silentJSONMap())
		if p == nil {
			p = pycompat.NewMap()
		}
		res := simpleSetGeo(c, simpleBool(p.Value("enabled")), pycompat.OrStr(p.Value("country")))
		status := 200
		if !truthy(res.Value("ok")) {
			status = 400
			if truthy(res.Value("conflict")) {
				status = 409
			}
		}
		return c.JSON(status, res)
	})
}
