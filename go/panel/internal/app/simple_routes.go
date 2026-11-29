package app

import (
	"strings"

	"easy-ha-proxy/panel/internal/i18n"
)

// simpleOnly keeps the simple pages to superadmins, as the boundary already
// does for everything under /haproxy; the check here makes the rule local.
func (c *Ctx) simpleDenied() error {
	if c.Superadmin() {
		return nil
	}
	return Abort(403, "superadmin role required")
}

func (c *Ctx) simpleJSONDenied() error {
	return c.JSON(403, newMap("ok", false, "error", "superadmin required"))
}

func (a *App) registerSimpleMode() {
	page := func(template string, data func(c *Ctx) (map[string]any, error)) HandlerFunc {
		return func(c *Ctx) error {
			if err := c.simpleDenied(); err != nil {
				return err
			}
			vars := map[string]any{}
			if data != nil {
				v, err := data(c)
				if err != nil {
					return err
				}
				if v == nil {
					return Abort(404, "")
				}
				vars = v
			}
			return c.Render(template, vars)
		}
	}

	a.Handle("simple.set_mode", func(c *Ctx) error {
		if err := c.simpleDenied(); err != nil {
			return err
		}
		mode := strings.ToLower(c.FormStrip("mode"))
		if err := saveUserUIMode(c.User(), mode); err != nil {
			return Abort(400, c.T("Unsupported interface mode"))
		}
		c.RecordRequest("ui.mode", AuditEntry{ObjectType: "ui", ObjectID: c.User(), Result: auditResultSuccess, Summary: "mode: " + mode})
		target := i18n.SafeLocalRedirect(c.FormStr("next"), "/")
		switch {
		case mode == uiModeSimple:
			target = c.URLFor("simple.sites")
		case strings.HasPrefix(target, "/haproxy/simple"):
			target = c.URLFor("routes.index")
		}
		return c.Redirect(target, 303)
	})

	a.Handle("simple.sites", page("simple_sites.html", func(c *Ctx) (map[string]any, error) {
		sites, err := simpleSites(true)
		if err != nil {
			return nil, err
		}
		others := map[string]any{"tcp": 0, "udp": 0, "service": 0}
		if list, err := GetTCPProxiesList(); err == nil {
			others["tcp"] = len(list)
		}
		if list, err := GetUDPForwardsList(); err == nil {
			others["udp"] = len(list)
		}
		if _, all, err := SitesAndDefaultsForUI(); err == nil {
			n := 0
			for _, s := range all {
				if get(get(s, "effective"), "access_gate") == true {
					n++
				}
			}
			others["service"] = n
		}
		return map[string]any{"sites": sites, "others": others}, nil
	}))

	a.Handle("simple.publish", page("simple_publish.html", func(c *Ctx) (map[string]any, error) {
		return map[string]any{
			"certificate_source": siteCertificateSource(),
			"authelia_ready":     simpleAutheliaReady() == "",
		}, nil
	}))

	a.Handle("simple.site", page("simple_site.html", func(c *Ctx) (map[string]any, error) {
		site, err := simpleSiteByName(c.Args["name"])
		if err != nil || site == nil {
			return nil, err
		}
		return map[string]any{"site": site, "authelia_ready": simpleAutheliaReady() == ""}, nil
	}))

	// ---- JSON ----

	a.Handle("simple.api_sites", func(c *Ctx) error {
		if !c.Superadmin() {
			return c.simpleJSONDenied()
		}
		sites, err := simpleSites(true)
		if err != nil {
			return c.JSON(500, newMap("ok", false, "error", err.Error()))
		}
		return c.JSON(200, newMap("ok", true, "sites", sites))
	})

	a.Handle("simple.api_site", func(c *Ctx) error {
		if !c.Superadmin() {
			return c.simpleJSONDenied()
		}
		site, err := simpleSiteByName(c.Args["name"])
		if err != nil {
			return c.JSON(500, newMap("ok", false, "error", err.Error()))
		}
		if site == nil {
			return c.JSON(404, newMap("ok", false, "error", "The site was not found. It may have been deleted in another session."))
		}
		return c.JSON(200, newMap("ok", true, "site", site))
	})

	a.Handle("simple.api_dns_check", func(c *Ctx) error {
		if !c.Superadmin() {
			return c.simpleJSONDenied()
		}
		p, _ := asMap(c.silentJSONMap())
		if p == nil {
			p = newMap()
		}
		domain, err := validateDomain(p.Value("domain"), "Site address", false)
		if err != nil {
			return c.JSON(400, newMap("ok", false, "error", "Enter the site address, for example blog.example.com."))
		}
		return c.JSON(200, simpleDNSCheck(domain))
	})

	a.Handle("simple.api_backend_probe", func(c *Ctx) error {
		if !c.Superadmin() {
			return c.simpleJSONDenied()
		}
		p, _ := asMap(c.silentJSONMap())
		if p == nil {
			p = newMap()
		}
		p.Set("access", "everyone")
		req, msg := parseSimpleSiteRequest(p, false)
		if msg != "" {
			return c.JSON(400, newMap("ok", false, "error", msg))
		}
		return c.JSON(200, simpleBackendProbe(req.Host, req.Port))
	})

	a.Handle("simple.api_create", func(c *Ctx) error {
		if !c.Superadmin() {
			return c.simpleJSONDenied()
		}
		p, _ := asMap(c.silentJSONMap())
		if p == nil {
			return c.JSON(400, newMap("ok", false, "error", "Invalid request"))
		}
		req, msg := parseSimpleSiteRequest(p, true)
		if msg != "" {
			return c.JSON(400, newMap("ok", false, "error", msg))
		}
		ok, msg, note := simpleCreateSite(c.op(), req)
		c.RecordRequest("site.create", AuditEntry{ObjectType: "site", ObjectID: req.Domain, Result: recordResult(ok),
			Summary: simpleSummary(req), Detail: detailIfFailed(ok, msg)})
		if !ok {
			return c.JSON(400, newMap("ok", false, "error", msg))
		}
		return c.JSON(200, newMap("ok", true, "name", req.Domain, "message", msg, "detail", note))
	})

	a.Handle("simple.api_update", func(c *Ctx) error {
		if !c.Superadmin() {
			return c.simpleJSONDenied()
		}
		name := c.Args["name"]
		p, _ := asMap(c.silentJSONMap())
		if p == nil {
			return c.JSON(400, newMap("ok", false, "error", "Invalid request"))
		}
		req, msg := parseSimpleSiteRequest(p, false)
		if msg != "" {
			return c.JSON(400, newMap("ok", false, "error", msg))
		}
		ok, msg, note, _, err := simpleUpdateSite(c.op(), name, req, p.Value("revision"))
		if err != nil {
			return err
		}
		summary := ""
		if ok {
			summary = simpleSummary(req)
		}
		c.RecordRequest("site.update", AuditEntry{ObjectType: "site", ObjectID: name, Result: recordResult(ok), Summary: summary, Detail: detailIfFailed(ok, msg)})
		if !ok {
			status := 400
			if strings.Contains(msg, "another session") {
				status = 409
			}
			return c.JSON(status, newMap("ok", false, "error", msg))
		}
		return c.JSON(200, newMap("ok", true, "message", msg, "detail", note))
	})

	a.Handle("simple.api_pause", func(c *Ctx) error {
		if !c.Superadmin() {
			return c.simpleJSONDenied()
		}
		name := c.Args["name"]
		p, _ := asMap(c.silentJSONMap())
		paused := p != nil && simpleBool(p.Value("paused"))
		ok, msg := SetSitePause(c.op(), name, "paused", paused, false)
		action := "site.resume"
		if paused {
			action = "site.pause"
		}
		c.RecordRequest(action, AuditEntry{ObjectType: "site", ObjectID: name, Result: recordResult(ok), Detail: detailIfFailed(ok, msg)})
		if !ok {
			return c.JSON(400, newMap("ok", false, "error", msg))
		}
		return c.JSON(200, newMap("ok", true, "message", msg))
	})

	a.Handle("simple.api_delete", func(c *Ctx) error {
		if !c.Superadmin() {
			return c.simpleJSONDenied()
		}
		name := c.Args["name"]
		ok, msg := DeleteSiteByName(c.op(), name, false)
		c.RecordRequest("site.delete", AuditEntry{ObjectType: "site", ObjectID: name, Result: recordResult(ok), Detail: detailIfFailed(ok, msg)})
		if !ok {
			return c.JSON(400, newMap("ok", false, "error", msg))
		}
		return c.JSON(200, newMap("ok", true, "message", msg))
	})
}
