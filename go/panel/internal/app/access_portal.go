package app

import (
	"easy-ha-proxy/panel/internal/haproxy"
	"easy-ha-proxy/panel/internal/portal"
	"easy-ha-proxy/panel/internal/pycompat"
	"easy-ha-proxy/panel/internal/validation"
	"easy-ha-proxy/panel/shared/pyyaml"
	"os"
	"strings"
	"syscall"
)

type portalConflict = portal.Conflict
type portalNotFound = portal.NotFound

const portalMaxFileBytes = portal.MaxFileBytes

func (deps *Deps) portals() portal.Store {
	return portal.Store{Directory: deps.portalRootDir, ReferencedPages: deps.TrashReferencedPages}
}

func (deps *Deps) PortalDiscard(site string, now float64) (string, error) {
	return deps.portals().PortalDiscard(site, now)
}
func (deps *Deps) PortalRestore(site, stored string) (bool, error) {
	return deps.portals().PortalRestore(site, stored)
}
func (deps *Deps) PortalForget(site, stored string) (bool, error) {
	return deps.portals().PortalForget(site, stored)
}

// The page and every download ask which site a host name belongs to; the
// answer is worked out once per version of the YAML files.
type fileSig struct {
	ino   uint64
	mtime int64
	size  int64
}

type portalHostsEntry struct {
	key   [2]*fileSig
	hosts map[string]*pycompat.Map
}

func signatureOf(path string) *fileSig {
	fi, err := os.Stat(path)
	if err != nil {
		return nil
	}
	sig := &fileSig{mtime: fi.ModTime().UnixNano(), size: fi.Size()}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		sig.ino = uint64(st.Ino)
	}
	return sig
}

func sameSig(a, b *fileSig) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// iterNames is iteration over a YAML value the way a Python for loop sees it.
func iterNames(v any) []any {
	switch x := v.(type) {
	case []any:
		return x
	case string:
		out := []any{}
		for _, r := range x {
			out = append(out, string(r))
		}
		return out
	case *pycompat.Map:
		out := []any{}
		x.Each(func(k, _ any) { out = append(out, k) })
		return out
	}
	return nil
}

// portalGateHosts is _gate_hosts: host name -> site for the enabled access-gate sites.
func portalGateHosts(websites, variables string) (map[string]*pycompat.Map, error) {
	data, err := haproxy.LoadYAML(websites)
	if err != nil {
		return nil, err
	}
	vars, err := haproxy.LoadYAML(variables)
	if err != nil {
		return nil, err
	}
	defaults, _ := pycompat.AsMap(vars.Value("site_defaults"))
	hosts := map[string]*pycompat.Map{}
	sites, _ := data.Value("sites").([]any)
	for _, s := range sites {
		site, ok := pycompat.AsMap(s)
		if !ok {
			continue
		}
		effective := pyyaml.NewMap()
		if defaults != nil {
			defaults.Each(func(k, v any) { effective.Set(k, v) })
		}
		site.Each(func(k, v any) { effective.Set(k, v) })
		if effective.Value("access_gate") != true {
			continue
		}
		if e, has := effective.Get("enabled"); has && e == false {
			continue
		}
		names := append([]any{site.Value("domain")}, iterNames(pycompat.OrValue(site.Value("alt_names"), []any{}))...)
		for _, n := range names {
			if s, ok := n.(string); ok && s != "" {
				if _, taken := hosts[strings.ToLower(s)]; !taken {
					hosts[strings.ToLower(s)] = site
				}
			}
		}
	}
	return hosts, nil
}

func (deps *Deps) portalHostsOf(websites, variables string) (map[string]*pycompat.Map, error) {
	key := [2]*fileSig{signatureOf(websites), signatureOf(variables)}
	if key[0] == nil {
		return portalGateHosts(websites, variables)
	}
	deps.portalHostsMu.Lock()
	defer deps.portalHostsMu.Unlock()
	if kept, ok := deps.portalHosts[websites]; ok && sameSig(kept.key[0], key[0]) && sameSig(kept.key[1], key[1]) {
		return kept.hosts, nil
	}
	hosts, err := portalGateHosts(websites, variables)
	if err != nil {
		return nil, err
	}
	deps.portalHosts[websites] = portalHostsEntry{key: key, hosts: hosts}
	return hosts, nil
}

// portalSiteByHost is site_by_host: what HAProxy routes is the applied
// configuration; the draft answers for a gateway with no applied copy yet.
func (deps *Deps) portalSiteByHost(host string) (*pycompat.Map, error) {
	hostname, err := validation.ValidateDomain(host, "domain", false)
	if err != nil {
		return nil, &ValueError{Msg: err.Error()}
	}
	hostname = strings.ToLower(hostname)
	for _, pair := range [][2]string{{deps.StateWebsites, deps.StateVars}, {deps.WebsitesYAML, deps.ConfigYAML}} {
		hosts, err := deps.portalHostsOf(pair[0], pair[1])
		if err != nil {
			return nil, err
		}
		if site := hosts[hostname]; site != nil {
			return pycompat.CopyMap(site), nil
		}
	}
	return nil, &portalNotFound{Msg: "Access page not found"}
}

func (deps *Deps) initAccessPortal() {
	deps.accessPortalDiscard = func(name string) (string, error) { return deps.PortalDiscard(name, portal.UnixTime()) }
	deps.accessPortalRestore = deps.PortalRestore
	deps.accessPortalForget = func(name, page string) error {
		_, err := deps.PortalForget(name, page)
		return err
	}
}
