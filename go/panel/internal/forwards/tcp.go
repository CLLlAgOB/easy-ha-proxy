package forwards

// Port of services_haproxy_tcp.py and routes_haproxy_tcp.py.

import (
	"easy-ha-proxy/panel/internal/backendsets"
	"easy-ha-proxy/panel/internal/haproxy"
	"easy-ha-proxy/panel/shared/jinja"
	"easy-ha-proxy/panel/shared/pycompat"
	"easy-ha-proxy/panel/shared/validation"
	"fmt"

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
func (service *Service) GetTCPProxiesList() ([]any, error) {
	data, err := haproxy.LoadYAML(service.Proxy.TCPYAML)
	if err != nil {
		return nil, err
	}
	list, ok := pycompat.AsList(tcpProxiesOf(data))
	if !ok {
		return []any{}, nil
	}
	return list, nil
}

func (service *Service) normalizeTCPEntry(rawV any) (bool, string, *pycompat.Map) {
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
	port, err := validation.ValidateTCPBindPort(out.Value("bind_port"), "bind_port")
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
	out.Set("zero_trust", jinja.Truthy(getDef("zero_trust", false)))
	out.Set("ban_check", jinja.Truthy(getDef("ban_check", true)))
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
			if !validation.IntervalRe.MatchString(s) {
				return false, "inter must look like 500ms, 5s, 2m, or 1h", nil
			}
			out.Set("inter", s)
		} else {
			out.Delete("inter")
		}
	}
	out.Set("ssl_check", jinja.Truthy(getDef("ssl_check", false)))
	presets, err := service.loadPresets()
	if err != nil {
		return false, err.Error(), nil
	}
	if err := backendsets.ApplyToTCP(out, presets); err != nil {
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
			if jinja.Truthy(srv.Value("backup")) {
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
func (service *Service) TCPRevision(name string) string {
	list, _ := service.GetTCPProxiesList()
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
func (service *Service) SaveTCPFromJSON(op *haproxy.Op, tcp any, originalName string, expectedRevision any) (bool, string, error) {
	release, err := op.Lock("tcp")
	if err != nil {
		return false, "", err
	}
	defer release()
	ok, msg, out := service.normalizeTCPEntry(tcp)
	if !ok || out == nil {
		return false, msg, nil
	}
	data, err := haproxy.LoadYAML(service.Proxy.TCPYAML)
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
		if c := service.tcpConflict(out, without(proxies, idx)); c != "" {
			return false, c, nil
		}
		proxies[idx] = out
	} else {
		if c := service.tcpConflict(out, proxies); c != "" {
			return false, c, nil
		}
		proxies = append(proxies, out)
	}
	data.Set("tcp_proxies", proxies)
	dumped, dumpErr := dumpYAML(data)
	if dumpErr != nil {
		return false, "Failed to serialize YAML: " + dumpErr.Error(), nil
	}
	ok, msg = service.Proxy.UpdateYAMLFile(op, "tcp", dumped)
	return ok, msg, nil
}

// DeleteTCPProxy is delete_tcp_proxy.
func (service *Service) DeleteTCPProxy(op *haproxy.Op, name string) (bool, string) {
	release, err := op.Lock("tcp")
	if err != nil {
		return false, err.Error()
	}
	defer release()
	data, err := haproxy.LoadYAML(service.Proxy.TCPYAML)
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
	kept, err := service.keep(op, "tcp", name, removed, nil)
	if err != nil {
		return false, "The entry could not be kept in the trash, so nothing was deleted: " + err.Error()
	}
	ok, msg := service.Proxy.UpdateYAMLFile(op, "tcp", content)
	if !ok {
		if service.Trash.TrashSettle(kept, service.tcpInSource(name)) {
			return false, msg + " The TCP proxy is gone from tcp.yml all the same; it was kept in the trash."
		}
		return ok, msg
	}
	service.Trash.TrashCommit(kept)
	return true, "The TCP proxy configuration was saved. The TCP proxy was moved to the trash and can be restored there."
}

func (service *Service) tcpInSource(name string) bool {
	data, err := haproxy.LoadYAML(service.Proxy.TCPYAML)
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
func (service *Service) RestoreTCPProxy(op *haproxy.Op, entry *pycompat.Map, _ *pycompat.Map) (bool, string, *pycompat.Map) {
	release, err := op.Lock("tcp")
	if err != nil {
		return false, err.Error(), pyyaml.NewMap()
	}
	defer release()
	data, err := haproxy.LoadYAML(service.Proxy.TCPYAML)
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
	if c := service.tcpConflict(entry, proxies); c != "" {
		return false, c, pyyaml.NewMap()
	}
	presets, err := service.loadPresets()
	if err != nil {
		return false, err.Error(), pyyaml.NewMap()
	}
	entry, warning := backendsets.Refresh(entry, presets, func(e *pycompat.Map) error { return backendsets.ApplyToTCP(e, presets) })
	proxies = append(proxies, entry)
	data.Set("tcp_proxies", proxies)
	dumped, dumpErr := dumpYAML(data)
	if dumpErr != nil {
		return false, "Failed to serialize YAML: " + dumpErr.Error(), pyyaml.NewMap()
	}
	ok, msg := service.Proxy.UpdateYAMLFile(op, "tcp", dumped)
	return ok, msg, pycompat.NewMap("warning", warning)
}

// tcpConflict: the proxy db has the backend be_tcp_db, and so has a site
// tcp_db; the proxy db_tcp shares its backend with a passthrough site tcp_db.
func (service *Service) tcpConflict(proxy *pycompat.Map, others []any) string {
	if c := validation.TCPIdentityConflict(proxy, others); c != "" {
		return c
	}
	websites, err := haproxy.LoadYAML(service.Proxy.WebsitesYAML)
	if err != nil {
		return ""
	}
	sites, _ := pycompat.AsList(websites.Value("sites"))
	for _, site := range sites {
		if pycompat.Get(site, "paused") != true && validation.SiteBackendName(site) == "tcp_"+validation.HAProxyName(proxy.Value("name")) {
			return fmt.Sprintf("Choose another name: %s gives the same HAProxy backend name as the site %s.",
				pycompat.Repr(proxy.Value("name")), pycompat.Repr(pycompat.Get(site, "name")))
		}
	}
	return ""
}

func (service *Service) StoredTCP(name string) any {
	if name == "" {
		return pyyaml.NewMap()
	}
	list, _ := service.GetTCPProxiesList()
	for _, p := range list {
		if m, ok := pycompat.AsMap(p); ok && validation.PyEqual(m.Value("name"), name) {
			return m
		}
	}
	return pyyaml.NewMap()
}
