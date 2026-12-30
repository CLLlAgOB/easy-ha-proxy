package app

// Port of the runtime routes of routes.py (tables, unban, allow lists,
// attackers, connections, the address page, country batch, backends, IP
// authorization) and routes_runtime.py (server state and weight).

import (
	"easy-ha-proxy/panel/internal/proxyruntime"
	"easy-ha-proxy/panel/shared/pycompat"
	"easy-ha-proxy/panel/shared/validation"
	"errors"
	"fmt"
	"log"
)

func (c *Ctx) textResponse(text string, code int) error {
	return c.Text(code, "text/plain; charset=utf-8", text)
}

// recordOutcome is _record_outcome: a refusal from HAProxy is a failure even
// though no exception was raised.
func (c *Ctx) recordOutcome(action, ip, text string, code int, summary string) {
	detail := ""
	if !(code < 300 && (text == "OK" || text == "")) {
		detail = pycompat.TruncateRunes(text, 300)
	}
	result := auditResultSuccess
	if code >= 300 {
		result = auditResultFailure
	}
	c.RecordRequest(action, AuditEntry{ObjectType: "ip", ObjectID: ip, Result: result, Summary: summary, Detail: detail})
}

func (c *Ctx) serverTarget(payload *pycompat.Map) string {
	return pyStr(payload.Value("backend")) + "/" + pyStr(payload.Value("server"))
}

func (a *App) registerRuntimeTables() {
	a.Handle("routes.api_whitelists", func(c *Ctx) error {
		return c.JSON(200, a.Deps.runtime.GetWhitelists())
	})

	a.Handle("routes.api_tables", func(c *Ctx) error {
		if c.queryDefault("view", "") == "bans" {
			return c.JSON(200, a.Deps.runtime.GetTables(false))
		}
		return c.JSON(200, a.Deps.runtime.GetTables(true))
	})

	a.Handle("routes.api_tables_raw", func(c *Ctx) error {
		out, err := a.Deps.runtime.GetTablesRaw()
		if err != nil {
			log.Printf("Failed to read raw HAProxy tables: %v", err)
			return c.JSON(500, pycompat.NewMap("error", "Failed to read HAProxy tables"))
		}
		return c.JSON(200, out)
	})

	a.Handle("routes.api_unban", func(c *Ctx) error {
		ip := pycompat.StripSpace(c.FormStr("ip"))
		if !c.Superadmin() {
			c.RecordRequest("ban.lift", AuditEntry{ObjectType: "ip", ObjectID: pycompat.TruncateRunes(ip, 64), Result: auditResultDenied, Detail: "superadmin required"})
			return c.JSON(403, pycompat.NewMap("ok", false, "error", "superadmin required"))
		}
		if ip == "" {
			return c.textResponse("IP is required", 400)
		}
		text, code, err := a.Deps.runtime.UnbanIP(ip)
		if err != nil {
			c.RecordRequest("ban.lift", AuditEntry{ObjectType: "ip", ObjectID: ip, Result: auditResultFailure, Detail: err.Error()})
			return err
		}
		c.recordOutcome("ban.lift", ip, text, code, "")
		return c.textResponse(text, code)
	})

	whitelist := func(global bool) HandlerFunc {
		scope := "geo"
		if global {
			scope = "global"
		}
		return func(c *Ctx) error {
			ip := pycompat.StripSpace(c.FormStr("ip"))
			if !c.Superadmin() {
				c.RecordRequest("whitelist.add", AuditEntry{ObjectType: "ip", ObjectID: pycompat.TruncateRunes(ip, 64), Result: auditResultDenied, Summary: "scope: " + scope, Detail: "superadmin required"})
				return c.JSON(403, pycompat.NewMap("ok", false, "error", "superadmin required"))
			}
			if ip == "" {
				return c.textResponse("IP is required", 400)
			}
			text, code, removed := a.Deps.runtime.ToggleWhitelist(ip, global)
			action := "whitelist.add"
			if removed {
				action = "whitelist.remove"
			}
			c.recordOutcome(action, ip, text, code, "scope: "+scope)
			return c.textResponse(text, code)
		}
	}
	a.Handle("routes.api_whitelist", whitelist(false))
	a.Handle("routes.api_whitelist_global", whitelist(true))

	a.Handle("routes.api_attackers", func(c *Ctx) error {
		return c.JSON(200, a.Deps.runtime.GetAttackers())
	})

	a.Handle("routes.api_connections", func(c *Ctx) error {
		out, err := a.Deps.runtime.GetConnections()
		if err != nil {
			log.Printf("Failed to read HAProxy connections: %v", err)
			return c.JSON(500, pycompat.NewMap("error", "Failed to load HAProxy connections"))
		}
		return c.JSON(200, out)
	})

	a.Handle("routes.view_ip_logs", func(c *Ctx) error {
		ip := c.Args["ip"]
		if _, ok := validation.PyIPAddress(ip); !ok {
			return c.textResponse("Invalid IP", 400)
		}
		lines := a.Deps.GrepLastLogsForIP(ip, 30)
		status := a.Deps.addressStatus(ip)
		var history any
		if h, err := a.Deps.banHistory(ip); err != nil {
			log.Printf("Failed to read the ban history of %s: %v", ip, err)
		} else if h != nil {
			history = h
		}
		var autheliaBan any
		if b := a.Deps.autheliaSignInBan(ip); b != nil {
			autheliaBan = b
		}
		lineList := make([]any, len(lines))
		for i, l := range lines {
			lineList[i] = l
		}
		return c.Render("ip_logs.html", map[string]any{"ip": ip, "lines": lineList, "status": status,
			"history": history, "authelia_ban": autheliaBan})
	})

	a.Handle("routes.api_country_batch", func(c *Ctx) error {
		data := c.silentJSONMap()
		dm, ok := pycompat.AsMap(data)
		if !ok {
			return pycompat.MissingAttribute(data, "get")
		}
		ipsV, has := dm.Get("ips")
		if !has {
			ipsV = []any{}
		}
		ips, isList := ipsV.([]any)
		if !isList {
			return c.JSON(400, pycompat.NewMap("error", "ips must be a list"))
		}
		if len(ips) > 512 {
			return c.JSON(413, pycompat.NewMap("error", "at most 512 IP addresses are allowed"))
		}
		result := pycompat.NewMap()
		for _, v := range ips {
			x := pycompat.StripSpace(pyStr(v))
			if _, seen := result.Get(x); seen {
				continue
			}
			if _, ok := validation.PyIPAddress(x); ok {
				result.Set(x, a.Deps.runtime.GetCountryCode(x))
			} else {
				result.Set(x, "")
			}
		}
		return c.JSON(200, result)
	})

	a.Handle("routes.api_backends", func(c *Ctx) error {
		return c.JSON(200, a.Deps.runtime.GetBackendsStatus())
	})

	a.Handle("routes.api_ip_auth", func(c *Ctx) error {
		out, err := a.Deps.runtime.GetIPAuthTable()
		if err != nil {
			log.Printf("Unhandled exception in route: %v", err)
			return c.JSON(500, pycompat.NewMap("error", err.Error()))
		}
		return c.JSON(200, out)
	})

	a.Handle("routes.api_haproxy_backends", func(c *Ctx) error {
		if !c.Superadmin() {
			return c.JSON(403, pycompat.NewMap("ok", false, "error", "superadmin required"))
		}
		return c.JSON(200, pycompat.NewMap("ok", true, "backends", a.Deps.runtime.ListRuntimeBackends()))
	})

	change := func(action, field string, apply func(backend, server, value any) (*pycompat.Map, error)) HandlerFunc {
		return func(c *Ctx) error {
			entry := AuditEntry{ObjectType: "server"}
			if !c.Superadmin() {
				entry.Result, entry.Detail = auditResultDenied, "superadmin required"
				c.RecordRequest(action, entry)
				return c.JSON(403, pycompat.NewMap("ok", false, "error", "superadmin required"))
			}
			raw := c.silentJSONMap()
			payload, ok := pycompat.AsMap(raw)
			if !ok {
				return c.JSON(400, pycompat.NewMap("ok", false, "error", "Invalid request format"))
			}
			entry.ObjectID = c.serverTarget(payload)
			result, err := apply(payload.Value("backend"), payload.Value("server"), payload.Value(field))
			if err != nil {
				entry.Result, entry.Detail = auditResultFailure, err.Error()
				c.RecordRequest(action, entry)
				var refusal *proxyruntime.RuntimeRefusal
				if errors.As(err, &refusal) {
					return c.JSON(400, pycompat.NewMap("ok", false, "error", refusal.Msg))
				}
				log.Printf("runtime %s change failed: %v", field, err)
				return c.JSON(502, pycompat.NewMap("ok", false, "error", err.Error()))
			}
			c.RecordRequest(action, AuditEntry{ObjectType: "server",
				ObjectID: fmt.Sprintf("%s/%s", pyStr(result.Value("backend")), pyStr(result.Value("server"))),
				Summary:  fmt.Sprintf("%s: %s", field, pyStr(result.Value(field)))})
			return c.JSON(200, result)
		}
	}
	a.Handle("routes.api_haproxy_backend_state", change("backend.state", "state", a.Deps.runtime.SetServerState))
	a.Handle("routes.api_haproxy_backend_weight", change("backend.weight", "weight", a.Deps.runtime.SetServerWeight))

}
