package app

// Port of services_haproxy_tcp.py and routes_haproxy_tcp.py.

import (
	"easy-ha-proxy/panel/internal/haproxy"
	"easy-ha-proxy/panel/internal/pycompat"
	"easy-ha-proxy/panel/internal/validation"
	"fmt"
	"log"

	"easy-ha-proxy/panel/shared/pyyaml"
)

func tcpProxiesOf(data *pycompat.Map) any {
	p := data.Value("tcp_proxies")
	if p == nil {
		p = data.Value("tcp")
	}
	return p
}

// GetTCPProxiesList is get_tcp_proxies_list.
func (deps *Deps) GetTCPProxiesList() ([]any, error) {
	data, err := haproxy.LoadYAML(deps.TCPYAML)
	if err != nil {
		return nil, err
	}
	list, ok := pycompat.AsList(tcpProxiesOf(data))
	if !ok {
		return []any{}, nil
	}
	return list, nil
}

func (deps *Deps) normalizeTCPEntry(rawV any) (bool, string, *pycompat.Map) {
	raw, ok := pycompat.AsMap(rawV)
	if !ok {
		return false, "Invalid TCP proxy format (expected a JSON object)", nil
	}
	out := pycompat.CopyMap(raw)
	name, err := validation.ValidateIdentifier(out.Value("name"), "name")
	if err != nil {
		return false, err.Error(), nil
	}
	out.Set("name", name)
	bindIP, err := validation.ValidateHost(pycompat.OrValue(out.Value("bind_ip"), "0.0.0.0"), "bind_ip")
	if err != nil {
		return false, err.Error(), nil
	}
	out.Set("bind_ip", bindIP)
	port, err := validation.ValidatePort(out.Value("bind_port"), "bind_port")
	if err != nil {
		return false, err.Error(), nil
	}
	out.Set("bind_port", port)
	getDef := func(key string, def any) any {
		if v, has := out.Get(key); has {
			return v
		}
		return def
	}
	out.Set("zero_trust", truthy(getDef("zero_trust", false)))
	out.Set("ban_check", truthy(getDef("ban_check", true)))
	balance := pycompat.OrStr(out.Value("balance"))
	if balance == "" {
		balance = "source"
	}
	if !validation.IsBalanceAlgorithm(balance) {
		return false, "Unsupported balance algorithm", nil
	}
	out.Set("balance", balance)
	if inter := out.Value("inter"); inter != nil {
		s := pycompat.Strip(inter)
		if s != "" {
			if !intervalRe.MatchString(s) {
				return false, "inter must look like 500ms, 5s, 2m, or 1h", nil
			}
			out.Set("inter", s)
		} else {
			out.Delete("inter")
		}
	}
	out.Set("ssl_check", truthy(getDef("ssl_check", false)))
	presets, err := deps.loadPresets()
	if err != nil {
		return false, err.Error(), nil
	}
	if err := ApplyPresetToTCP(out, presets); err != nil {
		return false, err.Error(), nil
	}
	var cleaned []any
	if servers, ok := pycompat.AsList(out.Value("servers")); ok {
		for i, s := range servers {
			idx := i + 1
			srv, ok := pycompat.AsMap(s)
			if !ok {
				continue
			}
			host := pycompat.OrStr(srv.Value("host"))
			if host == "" {
				continue
			}
			host, err := validation.ValidateHost(host, fmt.Sprintf("servers[%d].host", idx))
			if err != nil {
				return false, err.Error(), nil
			}
			p, err := validation.ValidatePort(srv.Value("port"), fmt.Sprintf("servers[%d].port", idx))
			if err != nil {
				return false, err.Error(), nil
			}
			sname := pycompat.OrStr(srv.Value("name"))
			if sname == "" {
				sname = fmt.Sprintf("srv%d", idx)
			}
			sname, err = validation.ValidateIdentifier(sname, fmt.Sprintf("servers[%d].name", idx))
			if err != nil {
				return false, err.Error(), nil
			}
			so := pycompat.NewMap("name", sname, "host", host, "port", p)
			if truthy(srv.Value("backup")) {
				so.Set("backup", true)
			}
			cleaned = append(cleaned, so)
		}
	}
	if len(cleaned) > 0 {
		out.Set("servers", cleaned)
	} else {
		out.Delete("servers")
	}
	bh := pycompat.OrStr(out.Value("backend_host"))
	bp := out.Value("backend_port")
	if bh != "" && bp != nil {
		h, err := validation.ValidateHost(bh, "backend_host")
		if err != nil {
			return false, err.Error(), nil
		}
		p, err := validation.ValidatePort(bp, "backend_port")
		if err != nil {
			return false, err.Error(), nil
		}
		out.Set("backend_host", h)
		out.Set("backend_port", p)
	} else {
		out.Delete("backend_host")
		out.Delete("backend_port")
	}
	if l, ok := pycompat.AsList(out.Value("servers")); ok && len(l) > 1 {
		out.Delete("backend_host")
		out.Delete("backend_port")
	}
	return true, "", out
}

// TCPRevision is tcp_revision ("" when absent).
func (deps *Deps) TCPRevision(name string) string {
	list, _ := deps.GetTCPProxiesList()
	for _, p := range list {
		if m, ok := pycompat.AsMap(p); ok && validation.PyEqual(m.Value("name"), name) {
			return haproxy.EntryRevision(m)
		}
	}
	return ""
}

func without(list []any, idx int) []any {
	out := make([]any, 0, len(list))
	out = append(out, list[:idx]...)
	return append(out, list[idx+1:]...)
}

// SaveTCPFromJSON is save_tcp_from_json; a StaleEntry error when the
// revision no longer matches.
func (deps *Deps) SaveTCPFromJSON(op *Op, tcp any, originalName string, expectedRevision any) (bool, string, error) {
	release, err := op.Lock("tcp")
	if err != nil {
		return false, "", err
	}
	defer release()
	ok, msg, out := deps.normalizeTCPEntry(tcp)
	if !ok || out == nil {
		return false, msg, nil
	}
	data, err := haproxy.LoadYAML(deps.TCPYAML)
	if err != nil {
		return false, "", err
	}
	proxies, ok := pycompat.AsList(tcpProxiesOf(data))
	if !ok {
		proxies = []any{}
	}
	if originalName != "" {
		idx := -1
		for i, t := range proxies {
			if validation.PyEqual(pycompat.Get(t, "name"), originalName) {
				idx = i
				break
			}
		}
		if idx < 0 {
			return false, fmt.Sprintf("TCP proxy with name=%s not found", pycompat.Repr(originalName)), nil
		}
		if err := haproxy.CheckEntryRevision(proxies[idx], expectedRevision, "This TCP proxy"); err != nil {
			return false, "", err
		}
		if c := validation.TCPIdentityConflict(out, without(proxies, idx)); c != "" {
			return false, c, nil
		}
		proxies[idx] = out
	} else {
		if c := validation.TCPIdentityConflict(out, proxies); c != "" {
			return false, c, nil
		}
		proxies = append(proxies, out)
	}
	data.Set("tcp_proxies", proxies)
	dumped, dumpErr := dumpYAML(data)
	if dumpErr != nil {
		return false, "Failed to serialize YAML: " + dumpErr.Error(), nil
	}
	ok, msg = deps.haproxyService().UpdateYAMLFile(op, "tcp", dumped)
	return ok, msg, nil
}

// DeleteTCPProxy is delete_tcp_proxy.
func (deps *Deps) DeleteTCPProxy(op *Op, name string) (bool, string) {
	release, err := op.Lock("tcp")
	if err != nil {
		return false, err.Error()
	}
	defer release()
	data, err := haproxy.LoadYAML(deps.TCPYAML)
	if err != nil {
		return false, err.Error()
	}
	proxies, ok := pycompat.AsList(tcpProxiesOf(data))
	if !ok {
		return false, "Invalid tcp.yml structure (expected a tcp_proxies/tcp list)"
	}
	newList := []any{}
	var removed any
	for _, t := range proxies {
		if removed == nil && validation.PyEqual(pycompat.Get(t, "name"), name) {
			removed = t
			continue
		}
		newList = append(newList, t)
	}
	if removed == nil {
		return false, fmt.Sprintf("TCP proxy with name=%s not found", pycompat.Repr(name))
	}
	data.Set("tcp_proxies", newList)
	content, err := dumpYAML(data)
	if err != nil {
		return false, "Failed to serialize YAML: " + err.Error()
	}
	kept, err := deps.TrashKeep(op, "tcp", name, removed, nil)
	if err != nil {
		return false, "The entry could not be kept in the trash, so nothing was deleted: " + err.Error()
	}
	ok, msg := deps.haproxyService().UpdateYAMLFile(op, "tcp", content)
	if !ok {
		if deps.trashStore().TrashSettle(kept, deps.tcpInSource(name)) {
			return false, msg + " The TCP proxy is gone from tcp.yml all the same; it was kept in the trash."
		}
		return ok, msg
	}
	deps.trashStore().TrashCommit(kept)
	return ok, msg + " The TCP proxy was moved to the trash and can be restored there."
}

func (deps *Deps) tcpInSource(name string) bool {
	data, err := haproxy.LoadYAML(deps.TCPYAML)
	if err != nil {
		return false
	}
	list, ok := pycompat.AsList(tcpProxiesOf(data))
	if !ok {
		return false
	}
	for _, p := range list {
		if m, ok := pycompat.AsMap(p); ok && validation.PyEqual(m.Value("name"), name) {
			return true
		}
	}
	return false
}

// RestoreTCPProxy is restore_tcp_proxy.
func (deps *Deps) RestoreTCPProxy(op *Op, entry *pycompat.Map, _ *pycompat.Map) (bool, string, *pycompat.Map) {
	release, err := op.Lock("tcp")
	if err != nil {
		return false, err.Error(), pyyaml.NewMap()
	}
	defer release()
	data, err := haproxy.LoadYAML(deps.TCPYAML)
	if err != nil {
		return false, err.Error(), pyyaml.NewMap()
	}
	p := tcpProxiesOf(data)
	if p == nil {
		p = []any{}
	}
	proxies, ok := pycompat.AsList(p)
	if !ok {
		return false, "Invalid tcp.yml structure (expected a tcp_proxies/tcp list)", pyyaml.NewMap()
	}
	if c := validation.TCPIdentityConflict(entry, proxies); c != "" {
		return false, c, pyyaml.NewMap()
	}
	proxies = append(proxies, entry)
	data.Set("tcp_proxies", proxies)
	dumped, dumpErr := dumpYAML(data)
	if dumpErr != nil {
		return false, "Failed to serialize YAML: " + dumpErr.Error(), pyyaml.NewMap()
	}
	ok, msg := deps.haproxyService().UpdateYAMLFile(op, "tcp", dumped)
	return ok, msg, pyyaml.NewMap()
}

func (deps *Deps) storedTCP(name string) any {
	if name == "" {
		return pyyaml.NewMap()
	}
	list, _ := deps.GetTCPProxiesList()
	for _, p := range list {
		if m, ok := pycompat.AsMap(p); ok && validation.PyEqual(m.Value("name"), name) {
			return m
		}
	}
	return pyyaml.NewMap()
}

func (a *App) registerTCPRoutes() {
	a.Deps.trashRestorers["tcp"] = a.Deps.RestoreTCPProxy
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
			before = a.Deps.storedTCP(orig)
			var serr error
			okSave, msg, serr = a.Deps.SaveTCPFromJSON(op, tcp, orig, expected)
			if serr == nil && okSave {
				revision = a.Deps.TCPRevision(name)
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
		ok, msg := a.Deps.DeleteTCPProxy(c.op(), name)
		res, detail := auditResultFailure, pycompat.TruncateRunes(msg, 500)
		if ok {
			res, detail = auditResultSuccess, ""
		}
		c.RecordRequest("tcp_proxy.delete", AuditEntry{ObjectType: "tcp_proxy", ObjectID: name, Result: res, Detail: detail})
		return c.JSON(200, pycompat.NewMap("ok", ok, okKey(ok), msg))
	})
}
