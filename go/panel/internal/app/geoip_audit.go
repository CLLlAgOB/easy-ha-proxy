package app

// Port of routes_geoip.py with services_geoip.py (local GeoIP management
// through haproxy-controld) and routes_audit.py (browsing the change log).

import (
	"easy-ha-proxy/panel/internal/haproxy"
	"easy-ha-proxy/panel/internal/portal"
	"easy-ha-proxy/panel/internal/pycompat"
	"easy-ha-proxy/panel/internal/validation"
	"encoding/base64"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"easy-ha-proxy/panel/shared/pyyaml"
)

var (
	geoipSchedules  = []string{"daily", "weekly", "monthly"}
	geoipCountryRe  = regexp.MustCompile(`^[A-Z]{2}$`)
	geoipRevisionRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
	auditRangeSecs  = map[string]int64{"1h": 3600, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400, "90d": 90 * 86400, "all": 0}
	auditResultList = []string{auditResultSuccess, auditResultFailure, auditResultDenied}
)

func (deps *Deps) geoipRequest(command string, payload *pycompat.Map) *pycompat.Map {
	if payload != nil {
		text, _ := pyyaml.JSONDumps(payload, true, true)
		command += " " + base64.StdEncoding.EncodeToString([]byte(text))
	}
	return deps.haproxyService().ControldJSONRequest(command, 360)
}

// normalizeCountries is normalize_countries.
func normalizeCountries(v any) ([]any, error) {
	list, ok := v.([]any)
	if !ok {
		return nil, &ValueError{Msg: "countries must be a list"}
	}
	if len(list) > 249 {
		return nil, &ValueError{Msg: "at most 249 countries can be selected"}
	}
	set := map[string]bool{}
	for _, raw := range list {
		s, ok := raw.(string)
		if !ok {
			return nil, &ValueError{Msg: "country codes must be strings"}
		}
		code := strings.ToUpper(pycompat.StripSpace(s))
		if !geoipCountryRe.MatchString(code) {
			return nil, &ValueError{Msg: "invalid ISO country code: " + pycompat.Repr(s)}
		}
		set[code] = true
	}
	return pycompat.StrList(haproxy.SortedKeys(set)...), nil
}

func (deps *Deps) runtimeGeoIPConfig() *pycompat.Map {
	fail := func(msg string) *pycompat.Map { return pycompat.NewMap("available", false, "error", msg) }
	raw, err := os.ReadFile(deps.ConfigYAML)
	if err != nil {
		return fail("Cannot read runtime vars.yml: " + pyFileError(err, deps.ConfigYAML))
	}
	v, err := pyyaml.Load(raw)
	if err != nil {
		return fail("Cannot read runtime vars.yml: " + err.Error())
	}
	if !truthy(v) {
		v = pycompat.NewMap()
	}
	values, ok := pycompat.AsMap(v)
	if !ok {
		return fail("Runtime vars.yml root is not a mapping")
	}
	enabled, found := values.Get("enable_geoip")
	if !found {
		enabled = false
	}
	mode := strings.ToLower(pycompat.StripSpace(pyStr(pycompat.OrValue(values.Value("geoip_mode"), "allow"))))
	if _, isBool := enabled.(bool); !isBool {
		return fail("enable_geoip must be boolean")
	}
	if mode != "allow" && mode != "deny" {
		return fail("geoip_mode must be allow or deny")
	}
	countries, err := normalizeCountries(pycompat.OrValue(values.Value("geoip_country_codes"), []any{}))
	if err != nil {
		return fail(err.Error())
	}
	return pycompat.NewMap("available", true, "enable_geoip", enabled, "geoip_mode", mode, "countries", countries)
}

func (deps *Deps) attachRuntimeConfig(result *pycompat.Map) *pycompat.Map {
	runtime := deps.runtimeGeoIPConfig()
	result.Set("runtime_config", runtime)
	selection, isMap := pycompat.AsMap(result.Value("selection"))
	inSync := false
	if isMap && truthy(runtime.Value("available")) {
		inSync = validation.PyEqual(selection.Value("countries"), runtime.Value("countries")) &&
			validation.PyEqual(selection.Value("access_filter_enabled"), runtime.Value("enable_geoip"))
	}
	result.Set("runtime_config_in_sync", inSync)
	return result
}

func (deps *Deps) attachToStatus(result *pycompat.Map) *pycompat.Map {
	if status, ok := pycompat.AsMap(result.Value("status")); ok {
		deps.attachRuntimeConfig(status)
	}
	return result
}

func (deps *Deps) siteGeoIPCountryUsage() (map[string][]string, error) {
	raw, err := os.ReadFile(deps.WebsitesYAML)
	if err != nil {
		return nil, &ValueError{Msg: "Cannot read websites.yml GeoIP policies: " + pyFileError(err, deps.WebsitesYAML)}
	}
	v, err := pyyaml.Load(raw)
	if err != nil {
		return nil, &ValueError{Msg: "Cannot read websites.yml GeoIP policies: " + err.Error()}
	}
	if !truthy(v) {
		v = pycompat.NewMap()
	}
	websites, ok := pycompat.AsMap(v)
	if !ok {
		return nil, &ValueError{Msg: "websites.yml root must be a mapping"}
	}
	sitesV := pycompat.OrValue(websites.Value("sites"), []any{})
	sites, ok := sitesV.([]any)
	if !ok {
		return nil, &ValueError{Msg: "websites.yml sites value must be a list"}
	}
	usage := map[string][]string{}
	for i, s := range sites {
		site, ok := pycompat.AsMap(s)
		if !ok {
			return nil, &ValueError{Msg: fmt.Sprintf("sites[%d] must be an object", i)}
		}
		rawCountries := site.Value("geo_countries")
		if l, isList := rawCountries.([]any); rawCountries == nil || (isList && len(l) == 0) {
			continue
		}
		codes, err := normalizeCountries(rawCountries)
		if err != nil {
			return nil, &ValueError{Msg: fmt.Sprintf("sites[%d].geo_countries: %s", i, err.Error())}
		}
		label := pyStr(pycompat.OrValue(site.Value("domain"), site.Value("name"), fmt.Sprintf("sites[%d]", i)))
		for _, code := range codes {
			usage[code.(string)] = append(usage[code.(string)], label)
		}
	}
	return usage, nil
}

func validationError(msg string) *pycompat.Map {
	return pycompat.NewMap("ok", false, "validation_error", true, "error", msg)
}

func (deps *Deps) configureGeoIPCountries(op *Op, values, revision any) *pycompat.Map {
	if pending, msg := deps.ConfigTransactionIsPending(op); pending {
		return pycompat.NewMap("ok", false, "conflict", true, "error", msg)
	}
	countries, err := normalizeCountries(values)
	if err != nil {
		return validationError(err.Error())
	}
	usage, err := deps.siteGeoIPCountryUsage()
	if err != nil {
		return validationError(err.Error())
	}
	chosen := map[string]bool{}
	for _, c := range countries {
		chosen[c.(string)] = true
	}
	var required []string
	for code := range usage {
		if !chosen[code] {
			required = append(required, code)
		}
	}
	sort.Strings(required)
	if len(required) > 0 {
		parts := make([]string, len(required))
		for i, code := range required {
			labels := append([]string{}, usage[code]...)
			sort.Strings(labels)
			parts[i] = fmt.Sprintf("%s (%s)", code, strings.Join(labels, ", "))
		}
		return validationError("Countries used by per-site GeoIP policies cannot be removed: " + strings.Join(parts, "; "))
	}
	revisionText := strings.ToLower(pycompat.StripSpace(pycompat.StrOrEmpty(revision)))
	if !geoipRevisionRe.MatchString(revisionText) {
		return validationError("the GeoIP selection revision is missing or invalid")
	}
	return deps.attachToStatus(deps.geoipRequest("geoip-configure", pycompat.NewMap("countries", countries, "revision", revisionText)))
}

// geoipAudited is _audited: record the outcome, hand the answer back unchanged.
func (c *Ctx) geoipAudited(action string, result *pycompat.Map, summary string) *pycompat.Map {
	ok := truthy(result.Value("ok"))
	entry := AuditEntry{ObjectType: "geoip", Result: recordResult(ok)}
	if ok {
		entry.Summary = summary
	} else {
		entry.Detail = pycompat.TruncateRunes(pycompat.StrOrEmpty(result.Value("error")), 500)
	}
	c.RecordRequest(action, entry)
	return result
}

// geoipResponse is _response.
func (c *Ctx) geoipResponse(result *pycompat.Map) error {
	status := 200
	switch {
	case truthy(result.Value("ok")):
	case truthy(result.Value("conflict")):
		status = 409
	case truthy(result.Value("validation_error")):
		status = 400
	default:
		status = 502
	}
	return c.JSON(status, result)
}

func (a *App) registerGeoIPAudit() {
	a.Handle("routes.haproxy_geoip_status", func(c *Ctx) error {
		return c.geoipResponse(a.Deps.attachRuntimeConfig(a.Deps.geoipRequest("geoip-status", nil)))
	})

	a.Handle("routes.haproxy_geoip_update", func(c *Ctx) error {
		payload, ok := pycompat.AsMap(c.silentJSONMap())
		if ok {
			payload.Each(func(k, _ any) {
				if k != "force" {
					ok = false
				}
			})
		}
		if !ok {
			return c.JSON(400, pycompat.NewMap("ok", false, "error", "invalid request fields"))
		}
		force := truthy(payload.Value("force"))
		result := a.Deps.attachToStatus(a.Deps.geoipRequest("geoip-update", pycompat.NewMap("force", force)))
		return c.geoipResponse(c.geoipAudited("geoip.update", result, "force: "+pyStr(force)))
	})

	a.Handle("routes.haproxy_geoip_countries", func(c *Ctx) error {
		payload, ok := pycompat.AsMap(c.silentJSONMap())
		if !ok || !portal.SameKeys(portal.KeySet(payload), "countries", "revision") {
			return c.JSON(400, pycompat.NewMap("ok", false, "error", "countries and revision are required"))
		}
		countries := payload.Value("countries")
		summary := ""
		if list, isList := countries.([]any); isList {
			parts := make([]string, len(list))
			for i, v := range list {
				parts[i] = pyStr(v)
			}
			summary = "countries: " + strings.Join(parts, ", ")
		}
		result := a.Deps.configureGeoIPCountries(c.op(), countries, payload.Value("revision"))
		return c.geoipResponse(c.geoipAudited("geoip.countries", result, summary))
	})

	a.Handle("routes.haproxy_geoip_schedule", func(c *Ctx) error {
		payload, ok := pycompat.AsMap(c.silentJSONMap())
		if !ok || !portal.SameKeys(portal.KeySet(payload), "schedule") {
			return c.JSON(400, pycompat.NewMap("ok", false, "error", "schedule is required"))
		}
		schedule := payload.Value("schedule")
		value := strings.ToLower(pycompat.StripSpace(pycompat.StrOrEmpty(schedule)))
		var result *pycompat.Map
		if pick(geoipSchedules, value, "") == "" {
			result = validationError("schedule must be one of: " + strings.Join(geoipSchedules, ", "))
		} else {
			result = a.Deps.attachToStatus(a.Deps.geoipRequest("geoip-schedule", pycompat.NewMap("schedule", value)))
		}
		return c.geoipResponse(c.geoipAudited("geoip.schedule", result, "schedule: "+pycompat.Repr(schedule)))
	})

	// ---- the change log ----
	clean := func(raw string, allowed []string, limit int) string {
		text := pycompat.TruncateRunes(pycompat.StripSpace(raw), limit)
		if allowed != nil && pick(allowed, text, "") == "" {
			return ""
		}
		return text
	}
	a.Handle("routes.api_audit_events", func(c *Ctx) error {
		ranges := []string{"1h", "24h", "7d", "30d", "90d", "all"}
		rangeKey := clean(c.QueryStr("range"), ranges, 120)
		if rangeKey == "" {
			rangeKey = "7d"
		}
		window := auditRangeSecs[rangeKey]
		intArg := func(name string, def int64) int64 {
			raw, has := c.queryOpt(name)
			if !has {
				return def
			}
			n, err := pycompat.ParseInt(raw)
			if err != nil {
				return def
			}
			return n
		}
		limit := intArg("limit", 100)
		offset := intArg("offset", 0)
		var since int64
		if window != 0 {
			since = time.Now().Unix() - window
		}
		payload := a.Deps.Audit().Query(AuditQuery{
			Actor: clean(c.QueryStr("actor"), nil, 120), Action: clean(c.QueryStr("action"), nil, 120),
			ObjectType: clean(c.QueryStr("object_type"), nil, 60), Result: clean(c.QueryStr("result"), auditResultList, 120),
			Since: since, Limit: max(1, min(limit, 500)), Offset: max(0, offset),
		})
		payload.Set("ok", true)
		payload.Set("range", rangeKey)
		return c.JSON(200, payload)
	})
	a.Handle("routes.api_audit_filters", func(c *Ctx) error {
		log := a.Deps.Audit()
		return c.JSON(200, pycompat.NewMap("ok", true, "actors", log.Distinct("actor", 100), "actions", log.Distinct("action", 100),
			"object_types", log.Distinct("object_type", 100), "results", pycompat.StrList(auditResultList...)))
	})
	a.Handle("routes.api_audit_status", func(c *Ctx) error {
		return c.JSON(200, pycompat.NewMap("ok", true, "audit", a.Deps.Audit().Stats()))
	})
}
