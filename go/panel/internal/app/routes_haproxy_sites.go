package app

// Port of routes_haproxy_sites.py.

import (
	"easy-ha-proxy/panel/shared/pycompat"
	"fmt"
	"io"

	websites "easy-ha-proxy/panel/internal/sites"
	"easy-ha-proxy/panel/shared/pyyaml"
)

// File is request.files.get(name): its name and bytes, ok=false when absent.
func (c *Ctx) File(name string) (string, []byte, bool, error) {
	if c.R.MultipartForm == nil {
		if err := c.R.ParseMultipartForm(32 * 1024 * 1024); err != nil {
			return "", nil, false, nil
		}
	}
	f, h, err := c.R.FormFile(name)
	if err != nil {
		return "", nil, false, nil
	}
	defer f.Close()
	raw, err := io.ReadAll(f)
	return h.Filename, raw, true, err
}

func (a *App) registerSiteRoutes() {
	a.Deps.trashRestorers["site"] = a.Deps.sitesService().RestoreSite
	a.Handle("routes.haproxy_site_save", func(c *Ctx) error {
		payloadV, err := c.JSONBody()
		if err != nil {
			return c.JSON(400, pycompat.NewMap("ok", false, "error", "Invalid JSON in request"))
		}
		payload, ok := pycompat.AsMap(payloadV)
		if !ok {
			return c.JSON(400, pycompat.NewMap("ok", false, "error", "Invalid request format"))
		}
		site, ok := pycompat.AsMap(pycompat.OrValue(payload.Value("site"), pyyaml.NewMap()))
		if !ok {
			return fmt.Errorf("site is not a dict")
		}
		origV := pycompat.OrValue(payload.Value("original_name"), nil)
		orig := ""
		if origV != nil {
			orig = pyStr(origV)
		}
		expected := pycompat.OrValue(payload.Value("revision"), nil)
		// The site's Authelia sign-in level and groups: they live in the access
		// rule, not in websites.yml, and are applied to it after the save.
		loginReq, loginErr := parseSiteLoginRequest(payload.Value("authelia_login"))
		if loginErr != "" {
			return c.JSON(400, pycompat.NewMap("ok", false, "error", loginErr))
		}
		name := pycompat.OrStr(pycompat.OrValue(site.Value("name"), origV))
		before := pyyaml.NewMap()
		var beforeEff *pycompat.Map
		revision := ""
		op := c.op()
		afterEff, err := a.Deps.EffectiveSiteSettings(site)
		if err != nil {
			return err
		}
		var cookies []string
		var cookiesKnown bool
		if siteLoginApplies(afterEff) {
			cookies, cookiesKnown = a.Deps.AutheliaCookieDomains()
		}
		release, err := op.Lock("websites")
		if err != nil {
			return err
		}
		var okSave bool
		var msg string
		var serr error
		var early error
		sent := site
		func() {
			defer release()
			if orig != "" {
				_, previous, eff, err := a.Deps.sitesService().SiteRawAndEffective(orig)
				if err != nil {
					serr = err
					return
				}
				if previous != nil {
					before = previous
					beforeEff = eff
					// The page sends only what it shows. The save below merges
					// what was sent by itself.
					site = websites.KeepUnshownSettings(sent, previous)
				}
				if eff != nil && eff.Value("access_gate") == true {
					early = c.JSON(400, pycompat.NewMap("ok", false, "error", "Use the service-site editor"))
					return
				}
			}
			if site.Value("access_gate") == true {
				early = c.JSON(400, pycompat.NewMap("ok", false, "error", "Use the service-site editor"))
				return
			}
			afterEff, err := a.Deps.EffectiveSiteSettings(site)
			if err != nil {
				serr = err
				return
			}
			if refusal := loginRefusalForCookies(beforeEff, afterEff, cookies, cookiesKnown); refusal != "" {
				early = c.JSON(400, pycompat.NewMap("ok", false, "error", refusal, "authelia_uncovered", true))
				return
			}
			okSave, msg, serr = a.Deps.sitesService().SaveSiteFromJSON(op, sent, orig, expected)
			if serr == nil && okSave {
				revision = a.Deps.sitesService().SiteRevision(name)
			}
		}()
		if c.written {
			return early
		}
		if serr != nil {
			if se, stale := serr.(*StaleEntry); stale {
				c.RecordRequest("site.update", AuditEntry{ObjectType: "site", ObjectID: name, Result: auditResultFailure, Detail: pycompat.TruncateRunes(se.Msg, 500)})
				return c.JSON(409, pycompat.NewMap("ok", false, "conflict", true, "error", se.Msg))
			}
			return serr
		}
		act := "site.create"
		if before.Len() > 0 {
			act = "site.update"
		}
		res, summary, detail := auditResultFailure, "", pycompat.TruncateRunes(msg, 500)
		if okSave {
			res, summary, detail = auditResultSuccess, AuditSummarize(before, site), ""
		}
		c.RecordRequest(act, AuditEntry{ObjectType: "site", ObjectID: name, Result: res, Summary: summary, Detail: detail})
		loginNote := ""
		if okSave {
			// Outside the websites lock: the rule change talks to configd and
			// restarts Authelia.
			if _, _, savedEff, err := a.Deps.sitesService().SiteRawAndEffective(name); err == nil && savedEff != nil {
				loginNote = a.Deps.SyncSiteLoginAfterSave(op, beforeEff, savedEff, loginReq)
				if loginNote != "" {
					c.RecordRequest("site.authelia_rule", AuditEntry{ObjectType: "site", ObjectID: name,
						Result: recordResult(loginNoteOK(loginNote)), Detail: pycompat.TruncateRunes(loginNote, 500)})
				}
			}
			now, has := site.Get("cert_renewal_paused")
			if !has {
				now = before.Value("cert_renewal_paused")
			}
			if (before.Value("cert_renewal_paused") == true) != (now == true) {
				synced := a.Deps.sitesService().SyncRenewalPauses()
				if !truthy(synced.Value("ok")) {
					msg = fmt.Sprintf("%s The certificate service could not be told about the renewal pause yet (%s); it will be told on the next apply.", msg, pyStr(pycompat.OrValue(synced.Value("error"), "unknown error")))
				}
			}
		}
		status := 400
		if okSave {
			status = 200
		}
		answer := pycompat.NewMap("ok", okSave, okKey(okSave), msg)
		if loginNote != "" {
			// Its own field, translated on its own: a sentence glued to the
			// save message would match no catalog entry.
			answer.Set("detail", loginNote)
		}
		if revision != "" {
			answer.Set("revision", revision)
		}
		return c.JSON(status, answer)
	})
	a.Handle("routes.haproxy_site_upload_cert", func(c *Ctx) error {
		siteName := c.Args["site_name"]
		filename, pem, ok, rerr := c.File("cert_file")
		if !ok || filename == "" {
			return c.JSON(400, pycompat.NewMap("ok", false, "error", "No file supplied"))
		}
		_, raw, eff, err := a.Deps.sitesService().SiteRawAndEffective(siteName)
		if err != nil {
			return err
		}
		if raw == nil {
			return c.JSON(404, pycompat.NewMap("ok", false, "error", "Site was not found"))
		}
		domain := pycompat.OrStr(pycompat.OrValue(eff.Value("domain"), eff.Value("name")))
		source, _ := raw.Value("certificate_source").(string)
		if source != "letsencrypt" && source != "external" && source != "internal" {
			le, has := raw.Get("le_managed")
			if !has {
				le = true
			}
			source = "external"
			if truthy(le) {
				source = "letsencrypt"
			}
		}
		if source != "external" {
			return c.JSON(400, pycompat.NewMap("ok", false, "error", "Select the external certificate authority mode before uploading a certificate."))
		}
		ext := pycompat.OrStr(raw.Value("external_ca_id"))
		if ext == "" {
			return c.JSON(400, pycompat.NewMap("ok", false, "error", "Select an imported external certificate authority."))
		}
		if rerr != nil {
			return c.JSON(400, pycompat.NewMap("ok", false, "error", "Failed to read uploaded file: "+rerr.Error()))
		}
		if len(pem) > maxCertUploadBytes {
			return c.JSON(413, pycompat.NewMap("ok", false, "error", "The certificate file is too large"))
		}
		if len(pem) == 0 {
			return c.JSON(400, pycompat.NewMap("ok", false, "error", "The file is empty"))
		}
		res := a.Deps.clients.CertdUpload(siteName, domain, pem, filename, ext)
		result, detail := auditResultFailure, pycompat.TruncateRunes(pycompat.StrOrEmpty(res.Value("error")), 500)
		if truthy(res.Value("ok")) {
			result, detail = auditResultSuccess, ""
		}
		c.RecordRequest("certificate.upload", AuditEntry{ObjectType: "site", ObjectID: siteName, Result: result,
			Summary: fmt.Sprintf("authority: %s, bytes: %d", ext, len(pem)), Detail: detail})
		return c.JSON(200, res)
	})
	a.Handle("routes.haproxy_site_delete", func(c *Ctx) error {
		name := c.Args["name"]
		payload := c.silentJSONMap()
		ok, msg := a.Deps.sitesService().DeleteSiteByName(c.op(), name, pycompat.Get(payload, "disable_certificate") == true)
		res, detail := auditResultFailure, pycompat.TruncateRunes(msg, 500)
		if ok {
			res, detail = auditResultSuccess, ""
		}
		c.RecordRequest("site.delete", AuditEntry{ObjectType: "site", ObjectID: name, Result: res, Detail: detail})
		return c.JSON(200, pycompat.NewMap("ok", ok, okKey(ok), msg))
	})
}
