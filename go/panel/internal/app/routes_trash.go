package app

// Port of routes_trash.py.

import (
	"easy-ha-proxy/panel/internal/trash"
	"easy-ha-proxy/panel/shared/pycompat"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"
)

func (c *Ctx) trashDenied(action, objectID string) error {
	c.RecordRequest(action, AuditEntry{ObjectType: "trash", ObjectID: objectID, Result: auditResultDenied, Detail: "superadmin required"})
	return c.JSON(403, pycompat.NewMap("ok", false, "error", "superadmin required"))
}

func (deps *Deps) certdTrashItems() *pycompat.Map {
	payload, err := deps.clients.CertdDNS("trash", pycompat.NewMap())
	if err != nil {
		log.Printf("certd unavailable: %v", err)
		return pycompat.NewMap("items", []any{}, "error", "The certificate service does not answer", "keep_days", nil)
	}
	if !truthy(payload.Value("ok")) {
		return pycompat.NewMap("items", []any{}, "error", pyStr(pycompat.OrValue(payload.Value("error"), "unknown error")), "keep_days", nil)
	}
	items := []any{}
	list, _ := pycompat.AsList(pycompat.OrValue(payload.Value("items"), []any{}))
	for _, it := range list {
		item, ok := pycompat.AsMap(it)
		if !ok {
			continue
		}
		details, ok := pycompat.AsMap(item.Value("details"))
		if !ok {
			details = pycompat.NewMap()
		}
		detail := ""
		shown := pycompat.OrValue(details.Value("domains"), []any{})
		if l, ok := pycompat.AsList(shown); ok {
			var parts []string
			for _, n := range l {
				if truthy(n) {
					parts = append(parts, pyStr(n))
				}
			}
			detail = strings.Join(parts, ", ")
		}
		for _, k := range []string{"provider", "lineage", "host"} {
			if detail == "" && truthy(details.Value(k)) {
				detail = pyStr(details.Value(k))
			}
		}
		items = append(items, pycompat.NewMap("source", "certd", "id", pycompat.StrOrEmpty(item.Value("id")), "kind", pycompat.StrOrEmpty(item.Value("kind")),
			"name", pycompat.StrOrEmpty(item.Value("name")), "detail", detail, "not_after", pycompat.OrValue(details.Value("not_after"), ""),
			"deleted_at", pycompat.IntOrDefaultZero(pycompat.OrValue(item.Value("deleted_at"), int64(0))), "deleted_by", pycompat.StrOrEmpty(item.Value("deleted_by")),
			"expires_at", pycompat.IntOrDefaultZero(pycompat.OrValue(item.Value("expires_at"), int64(0)))))
	}
	var keep any
	if n, ok := payload.Value("keep_days").(int64); ok {
		keep = n
	}
	return pycompat.NewMap("items", items, "error", "", "keep_days", keep)
}

func (c *Ctx) jsonBodyMap() *pycompat.Map {
	if m, ok := pycompat.AsMap(c.SilentJSON()); ok {
		return m
	}
	return pycompat.NewMap()
}

func (a *App) registerTrashRoutes() {
	a.Handle("routes.api_trash_list", func(c *Ctx) error {
		if !c.Superadmin() {
			return c.JSON(403, pycompat.NewMap("ok", false, "error", "superadmin required"))
		}
		items, keep, err := a.Deps.trashStore().TrashListWithTerm()
		panelErr := ""
		if err != nil {
			log.Printf("panel trash unreadable: %v", err)
			items, keep, panelErr = []any{}, a.Deps.trashStore().TrashKeepDays(), "The trash of sites and forwards cannot be read"
		}
		certd := a.Deps.certdTrashItems()
		merged := append(append([]any{}, items...), certd.Value("items").([]any)...)
		sort.SliceStable(merged, func(i, j int) bool {
			a, b := merged[i].(*pycompat.Map), merged[j].(*pycompat.Map)
			ad, bd := pycompat.IntOrDefaultZero(a.Value("deleted_at")), pycompat.IntOrDefaultZero(b.Value("deleted_at"))
			if ad != bd {
				return ad > bd
			}
			return pyStr(a.Value("id")) > pyStr(b.Value("id"))
		})
		errs := []any{}
		for _, m := range []string{panelErr, pyStr(certd.Value("error"))} {
			if m != "" {
				errs = append(errs, m)
			}
		}
		return c.JSON(200, pycompat.NewMap("ok", true, "items", merged, "keep_days", keep, "certd_keep_days", certd.Value("keep_days"), "errors", errs))
	})
	a.Handle("routes.api_trash_settings", func(c *Ctx) error {
		payload := c.jsonBodyMap()
		if !c.Superadmin() {
			return c.trashDenied("trash.settings", "settings")
		}
		days, err := trash.NormalizeKeepDays(payload.Value("keep_days"))
		if err != nil {
			return c.JSON(400, pycompat.NewMap("ok", false, "error", err.Error()))
		}
		var errText string
		lockErr := func() error {
			release, lerr := a.Deps.trashStore().TrashSettingsLock()
			if lerr != nil {
				return lerr
			}
			defer release()
			days, err = a.Deps.trashStore().SetTrashKeepDays(days)
			if err == nil {
				if answer, cerr := a.Deps.CertdDNSTimeout("trash/settings", pycompat.NewMap("keep_days", days), 15); cerr != nil {
					log.Printf("certd unavailable: %v", cerr)
					errText = "The certificate service does not answer"
				} else if !truthy(answer.Value("ok")) {
					errText = pyStr(pycompat.OrValue(answer.Value("error"), "certd refused"))
				}
			}
			return nil
		}()
		if lockErr != nil {
			log.Printf("trash settings not saved: %v", lockErr)
			return c.JSON(500, pycompat.NewMap("ok", false, "error", "The trash settings could not be saved"))
		}
		if err != nil {
			if _, isTrash := err.(*TrashError); isTrash {
				return c.JSON(400, pycompat.NewMap("ok", false, "error", err.Error()))
			}
			return c.JSON(500, pycompat.NewMap("ok", false, "error", "The trash settings could not be saved"))
		}
		summary := fmt.Sprintf("kept for %d days", days)
		if days == 0 {
			summary = "kept until emptied"
		}
		res := auditResultSuccess
		if errText != "" {
			res = auditResultFailure
		}
		c.RecordRequest("trash.settings", AuditEntry{ObjectType: "trash", ObjectID: "settings", Result: res, Summary: summary, Detail: pycompat.TruncateRunes(errText, 500)})
		if errText != "" {
			return c.JSON(502, pycompat.NewMap("ok", false, "keep_days", days, "error", "Saved for sites and forwards, but not for certificates: "+errText, "partial", true))
		}
		return c.JSON(200, pycompat.NewMap("ok", true, "keep_days", days))
	})
	target := func(c *Ctx) (string, string) {
		p := c.jsonBodyMap()
		return pycompat.StrOrEmpty(p.Value("source")), pycompat.StrOrEmpty(p.Value("id"))
	}
	validSource := func(s string) bool { return s == "panel" || s == "certd" }
	a.Handle("routes.api_trash_restore", func(c *Ctx) error {
		source, id := target(c)
		if !c.Superadmin() {
			return c.trashDenied("trash.restore", id)
		}
		if !validSource(source) || id == "" {
			return c.JSON(400, pycompat.NewMap("ok", false, "error", "source and id are required"))
		}
		var result *pycompat.Map
		var err error
		if source == "panel" {
			result, err = a.Deps.TrashRestore(c.op(), id)
		} else {
			result, err = a.Deps.clients.CertdDNS("trash/restore", pycompat.NewMap("id", id))
		}
		if err != nil {
			c.RecordRequest("trash.restore", AuditEntry{ObjectType: "trash", ObjectID: id, Result: auditResultFailure, Detail: pycompat.TruncateRunes(err.Error(), 500)})
			if _, isTrash := err.(*TrashError); isTrash {
				return c.JSON(404, pycompat.NewMap("ok", false, "error", err.Error()))
			}
			if _, unavailable := err.(*CertdUnavailable); unavailable {
				return c.JSON(503, pycompat.NewMap("ok", false, "unavailable", true, "error", err.Error()))
			}
			return err
		}
		ok := truthy(result.Value("ok"))
		c.RecordRequest("trash.restore", AuditEntry{ObjectType: pyStr(pycompat.OrValue(result.Value("kind"), "trash")), ObjectID: pyStr(pycompat.OrValue(result.Value("name"), id)),
			Result: recordResult(ok), Detail: detailIfFailed(ok, pycompat.StrOrEmpty(result.Value("error")))})
		if !ok {
			return c.JSON(409, result)
		}
		kind := result.Value("kind")
		if (source == "panel" && (kind == "site" && result.Value("page_only") != true || kind == "tcp")) || (source == "certd" && kind == "haproxy_cert") {
			result.Set("apply_needed", true)
		}
		return c.JSON(200, result)
	})
	a.Handle("routes.api_trash_delete", func(c *Ctx) error {
		source, id := target(c)
		if !c.Superadmin() {
			return c.trashDenied("trash.delete", id)
		}
		if !validSource(source) || id == "" {
			return c.JSON(400, pycompat.NewMap("ok", false, "error", "source and id are required"))
		}
		var result *pycompat.Map
		var err error
		if source == "panel" {
			result, err = a.Deps.trashStore().TrashRemove(id)
		} else {
			result, err = a.Deps.clients.CertdDNS("trash/purge", pycompat.NewMap("id", id))
		}
		if err != nil {
			c.RecordRequest("trash.delete", AuditEntry{ObjectType: "trash", ObjectID: id, Result: auditResultFailure, Detail: pycompat.TruncateRunes(err.Error(), 500)})
			if _, isTrash := err.(*TrashError); isTrash {
				return c.JSON(404, pycompat.NewMap("ok", false, "error", err.Error()))
			}
			if _, unavailable := err.(*CertdUnavailable); unavailable {
				return c.JSON(503, pycompat.NewMap("ok", false, "unavailable", true, "error", err.Error()))
			}
			return err
		}
		objType, objID := pyStr(pycompat.OrValue(result.Value("kind"), "trash")), pyStr(pycompat.OrValue(result.Value("name"), id))
		if !truthy(result.Value("ok")) {
			c.RecordRequest("trash.delete", AuditEntry{ObjectType: objType, ObjectID: objID, Result: auditResultFailure, Detail: pycompat.TruncateRunes(pycompat.StrOrEmpty(result.Value("error")), 500)})
			return c.JSON(400, result)
		}
		c.RecordRequest("trash.delete", AuditEntry{ObjectType: objType, ObjectID: objID, Detail: "deleted for good from the trash"})
		return c.JSON(200, result)
	})
	a.Handle("routes.api_trash_empty", func(c *Ctx) error {
		if !c.Superadmin() {
			return c.trashDenied("trash.empty", "")
		}
		var errs []string
		removed := int64(0)
		if n, failed, err := a.Deps.trashStore().TrashEmptyDetailed(); err != nil {
			errs = append(errs, err.Error())
		} else {
			removed += int64(n)
			if len(failed) > 0 {
				errs = append(errs, fmt.Sprintf("%d items could not be deleted: %s", len(failed), strings.Join(failed, "; ")))
			}
		}
		if answer, err := a.Deps.clients.CertdDNS("trash/purge", pycompat.NewMap("all", true)); err != nil {
			errs = append(errs, "certd unavailable: "+err.Error())
		} else {
			removed += pycompat.IntOrDefaultZero(pycompat.OrValue(answer.Value("removed"), int64(0)))
			if !truthy(answer.Value("ok")) {
				errs = append(errs, pyStr(pycompat.OrValue(answer.Value("error"), "certd refused")))
			}
		}
		detail := fmt.Sprintf("%d items deleted for good", removed)
		if len(errs) > 0 {
			detail += "; " + strings.Join(errs, "; ")
		}
		res, status := auditResultSuccess, 200
		if len(errs) > 0 {
			res, status = auditResultFailure, 502
		}
		c.RecordRequest("trash.empty", AuditEntry{ObjectType: "trash", ObjectID: "all", Result: res, Detail: pycompat.TruncateRunes(detail, 500)})
		return c.JSON(status, pycompat.NewMap("ok", len(errs) == 0, "removed", removed, "error", strings.Join(errs, "; ")))
	})
}

// CertdDNSTimeout is _dns_request with an explicit timeout in seconds.
func (deps *Deps) CertdDNSTimeout(path string, payload *pycompat.Map, seconds int) (*pycompat.Map, error) {
	return deps.clients.CertdDNSWithTimeout(path, payload, secondsDuration(seconds))
}

func secondsDuration(s int) time.Duration { return time.Duration(s) * time.Second }
