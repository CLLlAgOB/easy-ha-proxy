package app

import (
	"easy-ha-proxy/panel/internal/pycompat"
	"log"
)

func (a *App) registerTCPRoutes() {
	a.Handle("routes.haproxy_tcp_save", func(c *Ctx) error {
		payloadV, err := c.JSONBody()
		if err != nil {
			return c.JSON(400, pycompat.NewMap("ok", false, "error", "Invalid JSON: "+err.Error()))
		}
		payload, ok := pycompat.AsMap(payloadV)
		if !ok {
			return c.JSON(400, pycompat.NewMap("ok", false, "error", "Expected a JSON object"))
		}
		tcp := payload.Value("tcp")
		orig := pycompat.OrStr(payload.Value("original_name"))
		if _, ok := pycompat.AsMap(tcp); !ok {
			return c.JSON(400, pycompat.NewMap("ok", false, "error", "The 'tcp' field must be an object"))
		}
		name := pycompat.OrStr(pycompat.OrValue(pycompat.Get(tcp, "name"), pycompat.NoneIfEmpty(orig)))
		expected := pycompat.OrValue(payload.Value("revision"), nil)
		op := c.op()
		var before any
		var okSave bool
		var msg, revision string
		err = func() error {
			release, lerr := op.Lock("tcp")
			if lerr != nil {
				return lerr
			}
			defer release()
			before = a.Deps.forwardsService().StoredTCP(orig)
			var serr error
			okSave, msg, serr = a.Deps.forwardsService().SaveTCPFromJSON(op, tcp, orig, expected)
			if serr == nil && okSave {
				revision = a.Deps.forwardsService().TCPRevision(name)
			}
			return serr
		}()
		if err != nil && !okSave && before == nil {
			if _, stale := err.(*StaleEntry); !stale {
				// Lock acquisition error before reading storedTCP.
				return err
			}
		}
		act := "tcp_proxy.create"
		if truthy(before) {
			act = "tcp_proxy.update"
		}
		if err != nil {
			if se, stale := err.(*StaleEntry); stale {
				c.RecordRequest("tcp_proxy.update", AuditEntry{ObjectType: "tcp_proxy", ObjectID: name, Result: auditResultFailure, Detail: pycompat.TruncateRunes(se.Msg, 500)})
				return c.JSON(409, pycompat.NewMap("ok", false, "conflict", true, "error", se.Msg))
			}
			log.Printf("Unhandled exception in route: %v", err)
			c.RecordRequest(act, AuditEntry{ObjectType: "tcp_proxy", ObjectID: name, Result: auditResultFailure, Detail: pycompat.TruncateRunes(err.Error(), 500)})
			return c.JSON(500, pycompat.NewMap("ok", false, "error", "Internal error while saving TCP proxy"))
		}
		res, summary, detail := auditResultFailure, "", pycompat.TruncateRunes(msg, 500)
		if okSave {
			res, summary, detail = auditResultSuccess, AuditSummarize(before, tcp), ""
		}
		c.RecordRequest(act, AuditEntry{ObjectType: "tcp_proxy", ObjectID: name, Result: res, Summary: summary, Detail: detail})
		answer := pycompat.NewMap("ok", okSave, okKey(okSave), msg)
		if revision != "" {
			answer.Set("revision", revision)
		}
		return c.JSON(200, answer)
	})
	a.Handle("routes.haproxy_tcp_delete", func(c *Ctx) error {
		name := c.Args["name"]
		ok, msg := a.Deps.forwardsService().DeleteTCPProxy(c.op(), name)
		res, detail := auditResultFailure, pycompat.TruncateRunes(msg, 500)
		if ok {
			res, detail = auditResultSuccess, ""
		}
		c.RecordRequest("tcp_proxy.delete", AuditEntry{ObjectType: "tcp_proxy", ObjectID: name, Result: res, Detail: detail})
		return c.JSON(200, pycompat.NewMap("ok", ok, okKey(ok), msg))
	})
}
