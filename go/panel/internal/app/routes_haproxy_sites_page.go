package app

// Port of routes_haproxy_config.py: the site list page, the mail page and
// the Let's Encrypt account email.

import (
	"easy-ha-proxy/panel/internal/backendsets"
	"easy-ha-proxy/panel/internal/haproxy"
	"easy-ha-proxy/panel/shared/pycompat"
	"easy-ha-proxy/panel/shared/validation"
	"fmt"
	"log"
	"net/http"
	"strings"
)

var pauseActions = map[string]struct {
	key    string
	paused bool
}{
	"pause":                  {"paused", true},
	"pause_with_certificate": {"paused", true},
	"resume":                 {"paused", false},
	"pause_renewal":          {"cert_renewal_paused", true},
	"resume_renewal":         {"cert_renewal_paused", false},
}

func (a *App) registerSitesPage() {
	a.Handle("routes.haproxy_sites_page", func(c *Ctx) error {
		var errMsg, message any
		op := c.op()
		if c.R.Method == http.MethodPost {
			action := strings.TrimSpace(pycompat.OrStr(pycompat.OrValue(c.FormStr("action"), "add")))
			if pa, isPause := pauseActions[action]; isPause {
				name := c.FormStrip("name")
				ok, msg := false, "Site name is required"
				if name != "" {
					ok, msg = a.Deps.sitesService().SetSitePause(op, name, pa.key, pa.paused, action == "pause_with_certificate")
				}
				c.RecordRequest("site."+action, AuditEntry{ObjectType: "site", ObjectID: name, Result: recordResult(ok), Detail: detailIfFailed(ok, msg)})
				switch {
				case !ok:
					errMsg = msg
				case pa.key == "paused":
					if action == "pause_with_certificate" {
						message = "Apply the configuration to pause the site and disable its unused certificate and renewal."
					} else if pa.paused {
						message = "Publication paused. Apply the configuration to take the site off HAProxy."
					} else {
						message = "Publication resumed. Apply the configuration to serve the site again."
					}
				default:
					synced := a.Deps.sitesService().SyncRenewalPauses()
					m := "Certificate renewal resumed."
					if pa.paused {
						m = "Certificate renewal paused."
					}
					if !truthy(synced.Value("ok")) {
						m += " The certificate service could not be told yet: " + pyStr(pycompat.OrValue(synced.Value("error"), "unknown error")) + ". It will be told on the next apply."
					} else if pa.paused && truthy(synced.Value("without_lineage")) {
						m += " No certificate of its own was found for it here, so there is nothing for certbot to skip."
					}
					message = m
				}
			} else if action == "delete" {
				name := c.FormStrip("name")
				if name == "" {
					errMsg = "Site name is required for deletion"
				} else {
					ok, msg := a.Deps.sitesService().DeleteSiteByName(op, name, c.FormStr("disable_certificate") == "true")
					c.RecordRequest("site.delete", AuditEntry{ObjectType: "site", ObjectID: name, Result: recordResult(ok), Detail: detailIfFailed(ok, msg)})
					if ok {
						message = msg
					} else {
						errMsg = msg
					}
				}
			} else {
				domain := c.FormStrip("domain")
				siteType := strings.TrimSpace(pycompat.OrStr(pycompat.OrValue(c.FormStr("site_type"), "normal")))
				backendIP := c.FormStrip("backend_ip")
				portStr := c.FormStrip("backend_port")
				setName := c.FormStrip("servers_preset")
				var setExtra *pycompat.Map
				if setName != "" && siteType != "gate" {
					setExtra = pycompat.NewMap(backendsets.PresetField, setName)
				}
				isGate := siteType == "gate"
				if isGate {
					backendIP, portStr = "", ""
				}
				switch {
				case domain == "":
					errMsg = "The Domain field is required"
				case isGate:
				case (backendIP == "" && setName == "") || portStr == "":
					errMsg = "Backend IP and port are required for a proxy site. Use Service sites for a login page."
				default:
					if p, err := pycompat.ParseInt(portStr); err != nil {
						errMsg = "Port must be a number"
					} else if p < 1 || p > 65535 {
						errMsg = "Port must be between 1 and 65535"
					}
				}
				// An access page needs its address under a sign-in domain.
				// A proxy site is left to the site defaults even where its
				// sign-in cannot reach: it then refuses every visitor until
				// the editor, which warns about it, turns on zero trust.
				if valid, err := validation.ValidateDomain(domain, "domain", false); errMsg == nil && err == nil && isGate {
					if refusal := a.Deps.gateRefusal(valid); refusal != "" {
						errMsg = refusal
					}
				}
				if errMsg == nil {
					ok, msg := a.Deps.sitesService().AddSiteMinimal(op, domain, domain, backendIP, portStr, setExtra)
					summary := fmt.Sprintf("backend: %s:%s", backendIP, portStr)
					if isGate {
						summary = "access gate"
					} else if setName != "" {
						summary = fmt.Sprintf("backend set: %s (port %s)", setName, portStr)
					}
					c.RecordRequest("site.create", AuditEntry{ObjectType: "site", ObjectID: domain, Result: recordResult(ok), Summary: summary, Detail: detailIfFailed(ok, msg)})
					if ok {
						if note := a.Deps.syncNewSite(op, domain); note != "" && !isGate {
							c.RecordRequest("site.authelia_rule", AuditEntry{ObjectType: "site", ObjectID: domain,
								Result: recordResult(loginNoteOK(note)), Detail: pycompat.TruncateRunes(note, 500)})
						}
						return c.Redirect(c.URLFor("routes.haproxy_site_edit", "name", domain), 302)
					}
					errMsg = msg
				}
			}
		}
		cv, err := haproxy.LoadYAML(a.Deps.ConfigYAML)
		if err != nil {
			return err
		}
		defaults, sites, err := a.Deps.sitesService().SitesAndDefaultsForUI()
		if err != nil {
			return err
		}
		shown := []any{}
		for _, s := range sites {
			if pycompat.Get(s.(*pycompat.Map).Value("effective"), "access_gate") != true {
				shown = append(shown, s)
			}
		}
		a.Deps.annotateSiteLoginIssues(shown)
		for _, flash := range c.popFlashes() {
			if message == nil && flash.Category == "message" {
				message = flash.Message
			}
		}
		return c.Render("haproxy_sites.html", map[string]any{"sites": shown, "site_defaults": defaults, "config_vars": cv, "error": errMsg, "message": message})
	})
	a.Handle("routes.mail_settings_page", staticPage("mail_settings.html", nil))
	a.Handle("routes.acme_email_view", func(c *Ctx) error {
		res, err := a.Deps.GetACMEEmail()
		if err != nil {
			log.Printf("Unhandled exception in route: %v", err)
			return c.JSON(500, pycompat.NewMap("ok", false, "error", err.Error()))
		}
		return c.JSON(200, res)
	})
	a.Handle("routes.acme_email_save", func(c *Ctx) error {
		payload, ok := pycompat.AsMap(c.SilentJSON())
		valid := ok && payload.Len() == 2 && pycompat.Has(payload, "email") && pycompat.Has(payload, "revision")
		if !valid {
			return c.JSON(400, pycompat.NewMap("ok", false, "validation_error", true, "error", "email and revision are required"))
		}
		res, err := a.Deps.SaveACMEEmail(c.op(), payload.Value("email"), payload.Value("revision"))
		if err != nil {
			log.Printf("Unhandled exception in route: %v", err)
			c.RecordRequest("acme_email.update", AuditEntry{ObjectType: "haproxy", ObjectID: "acme_email", Result: auditResultFailure, Detail: pycompat.TruncateRunes(err.Error(), 500)})
			return c.JSON(500, pycompat.NewMap("ok", false, "error", err.Error()))
		}
		okRes := truthy(res.Value("ok"))
		summary := ""
		if okRes {
			summary = "address: changed"
		}
		c.RecordRequest("acme_email.update", AuditEntry{ObjectType: "haproxy", ObjectID: "acme_email", Result: recordResult(okRes), Summary: summary, Detail: detailIfFailed(okRes, pycompat.StrOrEmpty(res.Value("error")))})
		status := 500
		switch {
		case okRes:
			status = 200
		case truthy(res.Value("conflict")) || truthy(res.Value("pending")):
			status = 409
		case truthy(res.Value("validation_error")):
			status = 400
		}
		return c.JSON(status, res)
	})
}
