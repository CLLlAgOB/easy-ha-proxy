package app

import (
	"easy-ha-proxy/panel/internal/api"
	"easy-ha-proxy/panel/internal/haproxy"
	"easy-ha-proxy/panel/shared/pycompat"
	"easy-ha-proxy/panel/shared/validation"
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
	return c.apiJSON(403, api.Error{Error: "superadmin required"})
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
		if err := a.Deps.saveUserUIMode(c.User(), mode); err != nil {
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
		sites, err := a.Deps.simpleSites(true)
		if err != nil {
			return nil, err
		}
		others := map[string]any{"tcp": 0, "udp": 0, "service": 0}
		if list, err := a.Deps.forwardsService().GetTCPProxiesList(); err == nil {
			others["tcp"] = len(list)
		}
		if list, err := a.Deps.forwardsService().GetUDPForwardsList(); err == nil {
			others["udp"] = len(list)
		}
		if _, all, err := a.Deps.sitesService().SitesAndDefaultsForUI(); err == nil {
			n := 0
			for _, s := range all {
				if pycompat.Get(pycompat.Get(s, "effective"), "access_gate") == true {
					n++
				}
			}
			others["service"] = n
		}
		return map[string]any{"sites": sites, "others": others}, nil
	}))

	a.Handle("simple.publish", page("simple_publish.html", func(c *Ctx) (map[string]any, error) {
		return map[string]any{
			"certificate_source": a.Deps.siteDiagnostics().CertificateSource(),
			"authelia_ready":     a.Deps.simpleAutheliaReady() == "",
			"access_page_ready":  a.Deps.simpleAccessPageReady(),
			"signin_domains":     a.Deps.signInDomainsForPage(),
		}, nil
	}))

	a.Handle("simple.site", page("simple_site.html", func(c *Ctx) (map[string]any, error) {
		site, err := a.Deps.simpleSiteByName(c.Args["name"])
		if err != nil || site == nil {
			return nil, err
		}
		return map[string]any{"site": site, "authelia_ready": a.Deps.simpleAutheliaReady() == "",
			"access_page_ready": a.Deps.simpleAccessPageReady(),
			"signin_covered":    a.Deps.simpleSignInCovered(c.Args["name"])}, nil
	}))

	// ---- JSON ----

	a.Handle("simple.api_sites", func(c *Ctx) error {
		if !c.Superadmin() {
			return c.simpleJSONDenied()
		}
		sites, err := a.Deps.simpleSites(true)
		if err != nil {
			return c.apiJSON(500, api.Error{Error: err.Error()})
		}
		items, err := decodeDTO[[]api.SimpleSite](sites)
		if err != nil {
			return err
		}
		return c.apiJSON(200, api.SimpleSites{OK: true, Sites: items})
	})

	a.Handle("simple.api_site", func(c *Ctx) error {
		if !c.Superadmin() {
			return c.simpleJSONDenied()
		}
		site, err := a.Deps.simpleSiteByName(c.Args["name"])
		if err != nil {
			return c.apiJSON(500, api.Error{Error: err.Error()})
		}
		if site == nil {
			return c.apiJSON(404, api.Error{Error: "The site was not found. It may have been deleted in another session."})
		}
		item, err := decodeDTO[api.SimpleSite](site)
		if err != nil {
			return err
		}
		return c.apiJSON(200, api.SimpleSiteResult{OK: true, Site: item})
	})

	a.Handle("simple.api_dns_check", func(c *Ctx) error {
		if !c.Superadmin() {
			return c.simpleJSONDenied()
		}
		p, _ := pycompat.AsMap(c.silentJSONMap())
		if p == nil {
			p = pycompat.NewMap()
		}
		domain, err := validation.ValidateDomain(p.Value("domain"), "Site address", false)
		if err != nil {
			return c.apiJSON(400, api.Error{Error: "Enter the site address, for example blog.example.com."})
		}
		return c.apiJSON(200, a.Deps.siteDiagnostics().DNSCheck(domain))
	})

	a.Handle("simple.api_backend_probe", func(c *Ctx) error {
		if !c.Superadmin() {
			return c.simpleJSONDenied()
		}
		p, _ := pycompat.AsMap(c.silentJSONMap())
		if p == nil {
			p = pycompat.NewMap()
		}
		input := simpleSiteInput(p)
		input.Access = "everyone"
		req, msg := parseSimpleSiteInput(input, false)
		if msg != "" {
			return c.apiJSON(400, api.Error{Error: msg})
		}
		if req.Host == "" {
			return c.apiJSON(400, api.Error{Error: "Enter the address of the server the site runs on: an IP address or a host name."})
		}
		return c.apiJSON(200, a.Deps.simpleBackendProbe(req.Host, req.Port, pycompat.OrStr(p.Value("domain")), pycompat.OrStr(p.Value("site"))))
	})

	a.Handle("simple.api_create", func(c *Ctx) error {
		if !c.Superadmin() {
			return c.simpleJSONDenied()
		}
		p, _ := pycompat.AsMap(c.silentJSONMap())
		if p == nil {
			return c.apiJSON(400, api.Error{Error: "Invalid request"})
		}
		req, msg := parseSimpleSiteInput(simpleSiteInput(p), true)
		if msg != "" {
			return c.apiJSON(400, api.Error{Error: msg})
		}
		ok, msg, note := a.Deps.simpleCreateSite(c.op(), req)
		c.RecordRequest("site.create", AuditEntry{ObjectType: "site", ObjectID: req.Domain, Result: recordResult(ok),
			Summary: simpleSummary(req), Detail: detailIfFailed(ok, msg)})
		if !ok {
			return c.apiJSON(400, api.Error{Error: msg})
		}
		return c.apiJSON(200, api.SimpleChange{OK: true, Name: req.Domain, Message: msg, Detail: &note})
	})

	a.Handle("simple.api_update", func(c *Ctx) error {
		if !c.Superadmin() {
			return c.simpleJSONDenied()
		}
		name := c.Args["name"]
		p, _ := pycompat.AsMap(c.silentJSONMap())
		if p == nil {
			return c.apiJSON(400, api.Error{Error: "Invalid request"})
		}
		input := simpleSiteInput(p)
		req, msg := parseSimpleSiteInput(input, false)
		if msg != "" {
			return c.apiJSON(400, api.Error{Error: msg})
		}
		ok, msg, note, _, err := a.Deps.simpleUpdateSite(c.op(), name, req, input.Revision)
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
			return c.apiJSON(status, api.Error{Error: msg})
		}
		// The page stays open when the check after the apply fails, and its
		// next save has to start from what this one wrote.
		revision := ""
		if _, saved, _, err := a.Deps.sitesService().SiteRawAndEffective(name); err == nil && saved != nil {
			revision = haproxy.EntryRevision(saved)
		}
		return c.apiJSON(200, api.SimpleChange{OK: true, Message: msg, Detail: &note, Revision: revision})
	})

	a.Handle("simple.api_pause", func(c *Ctx) error {
		if !c.Superadmin() {
			return c.simpleJSONDenied()
		}
		name := c.Args["name"]
		p, _ := pycompat.AsMap(c.silentJSONMap())
		paused := p != nil && simpleBool(p.Value("paused"))
		ok, msg := a.Deps.sitesService().SetSitePause(c.op(), name, "paused", paused, false)
		action := "site.resume"
		if paused {
			action = "site.pause"
		}
		c.RecordRequest(action, AuditEntry{ObjectType: "site", ObjectID: name, Result: recordResult(ok), Detail: detailIfFailed(ok, msg)})
		if !ok {
			return c.apiJSON(400, api.Error{Error: msg})
		}
		return c.apiJSON(200, api.SimpleChange{OK: true, Message: msg})
	})

	a.Handle("simple.api_delete", func(c *Ctx) error {
		if !c.Superadmin() {
			return c.simpleJSONDenied()
		}
		name := c.Args["name"]
		ok, msg := a.Deps.sitesService().DeleteSiteByName(c.op(), name, false)
		c.RecordRequest("site.delete", AuditEntry{ObjectType: "site", ObjectID: name, Result: recordResult(ok), Detail: detailIfFailed(ok, msg)})
		if !ok {
			return c.apiJSON(400, api.Error{Error: msg})
		}
		return c.apiJSON(200, api.SimpleChange{OK: true, Message: msg})
	})
}
