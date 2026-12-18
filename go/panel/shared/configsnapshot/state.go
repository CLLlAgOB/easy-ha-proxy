// Package configsnapshot defines the panel's last-applied HAProxy state.
package configsnapshot

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"time"

	"easy-ha-proxy/panel/shared/pyyaml"
)

type Spec struct {
	Sites      any
	TCP        any
	ConfigVars *pyyaml.Map
}

func FromDocuments(sitesDoc, tcpDoc, vars *pyyaml.Map) Spec {
	sites, _ := sitesDoc.Value("sites").([]any)
	if sites == nil {
		sites = []any{}
	}
	tcp := tcpDoc.Value("tcp_proxies")
	if tcp == nil {
		tcp = tcpDoc.Value("tcp")
	}
	proxies, _ := tcp.([]any)
	if proxies == nil {
		proxies = []any{}
	}
	if vars == nil || vars.Len() == 0 {
		vars = pyyaml.NewMap()
	}
	return Spec{Sites: sites, TCP: proxies, ConfigVars: vars}
}

func SourceHashes(sources map[string][]byte) *pyyaml.Map {
	names := make([]string, 0, len(sources))
	for name := range sources {
		names = append(names, name)
	}
	sort.Strings(names)
	hashes := pyyaml.NewMap()
	for _, name := range names {
		sum := sha256.Sum256(sources[name])
		hashes.Set(name, hex.EncodeToString(sum[:]))
	}
	return hashes
}

func Metadata(cfg []byte, sources map[string][]byte, spec Spec) *pyyaml.Map {
	now := time.Now().UTC()
	layout := "2006-01-02T15:04:05.000000Z"
	if now.Nanosecond()/1000 == 0 {
		layout = "2006-01-02T15:04:05Z"
	}
	sum := sha256.Sum256(cfg)
	state := pyyaml.NewMap()
	state.Set("ts", now.Format(layout))
	state.Set("haproxy_cfg_sha256", hex.EncodeToString(sum[:]))
	state.Set("haproxy_cfg_len", int64(len(cfg)))
	state.Set("source_sha256", SourceHashes(sources))
	state.Set("sites", spec.Sites)
	state.Set("tcp", spec.TCP)
	state.Set("config_vars", spec.ConfigVars)
	return state
}
