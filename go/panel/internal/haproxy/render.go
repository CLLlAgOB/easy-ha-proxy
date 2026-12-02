package haproxy

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"easy-ha-proxy/panel/internal/pycompat"
	"easy-ha-proxy/panel/internal/validation"
	"easy-ha-proxy/panel/shared/jinja"
	"easy-ha-proxy/panel/shared/pyyaml"
)

type TemplateCache struct {
	path  string
	mu    sync.Mutex
	env   *jinja.Environment
	mtime time.Time
	size  int64
}

func (service *Service) haproxyCfgEnv() *jinja.Environment {
	service.TemplateCache.mu.Lock()
	defer service.TemplateCache.mu.Unlock()
	info, err := os.Stat(service.HAPTemplate)
	if service.TemplateCache.env != nil && service.TemplateCache.path == service.HAPTemplate && err == nil && info.ModTime().Equal(service.TemplateCache.mtime) && info.Size() == service.TemplateCache.size {
		return service.TemplateCache.env
	}
	env := jinja.NewEnvironment(func(name string) (string, error) {
		raw, err := os.ReadFile(filepath.Join(filepath.Dir(service.HAPTemplate), filepath.Base(name)))
		if err != nil {
			return "", fmt.Errorf("haproxy.cfg.j2: %w", err)
		}
		return string(raw), nil
	})
	env.Autoescape = false
	env.TrimBlocks = true
	env.LstripBlocks = true
	env.Filters["regex_replace"] = jinja.RegexReplaceFilter
	env.Filters["combine"] = jinja.CombineFilter
	service.TemplateCache.env = env
	service.TemplateCache.path = service.HAPTemplate
	if err == nil {
		service.TemplateCache.mtime, service.TemplateCache.size = info.ModTime(), info.Size()
	}
	return env
}

// Spec is _spec_from_documents.
type Spec struct {
	Sites      any
	TCP        any
	ConfigVars *pycompat.Map
}

func specFromDocuments(sitesDoc, tcpDoc, configVars *pycompat.Map) Spec {
	sites, has := sitesDoc.Get("sites")
	if !has {
		sites = []any{}
	}
	if _, ok := pycompat.AsList(sites); !ok {
		sites = []any{}
	}
	tcp := tcpDoc.Value("tcp_proxies")
	if tcp == nil {
		tcp = tcpDoc.Value("tcp")
	}
	if _, ok := pycompat.AsList(tcp); !ok {
		tcp = []any{}
	}
	cv := configVars
	if cv == nil || cv.Len() == 0 {
		cv = pyyaml.NewMap()
	}
	return Spec{Sites: sites, TCP: tcp, ConfigVars: cv}
}

func sourceBundleDocuments(b Bundle) (*pycompat.Map, *pycompat.Map, *pycompat.Map, error) {
	if !bundleComplete(b) {
		return nil, nil, nil, &validation.ValueError{Msg: "The configuration source bundle is incomplete"}
	}
	w, err := loadYAMLBytes(b["websites.yml"], "websites.yml")
	if err != nil {
		return nil, nil, nil, err
	}
	t, err := loadYAMLBytes(b["tcp.yml"], "tcp.yml")
	if err != nil {
		return nil, nil, nil, err
	}
	v, err := loadYAMLBytes(b["vars.yml"], "vars.yml")
	if err != nil {
		return nil, nil, nil, err
	}
	return w, t, v, nil
}

func specFromSourceBundle(b Bundle) (Spec, error) {
	w, t, v, err := sourceBundleDocuments(b)
	if err != nil {
		return Spec{}, err
	}
	return specFromDocuments(w, t, v), nil
}

func (service *Service) renderHAProxyCfgFromDocuments(sitesDoc, tcpDoc, configVars *pycompat.Map, extra map[string]any) (string, error) {
	spec := specFromDocuments(sitesDoc, tcpDoc, configVars)
	ctx := map[string]any{}
	configVars.Each(func(k, v any) { ctx[jinja.Str(k)] = v })
	ctx["sites"] = spec.Sites
	ctx["tcp_proxies"] = spec.TCP
	ctx["tcp"] = spec.TCP
	ctx["easy_ha_proxy_runtime_vars"] = pyyaml.NewMap()
	ctx["easy_ha_proxy_runtime_websites"] = pyyaml.NewMap()
	ctx["easy_ha_proxy_runtime_tcp"] = pyyaml.NewMap()
	for k, v := range extra {
		ctx[k] = v
	}
	out, err := service.haproxyCfgEnv().Render(filepath.Base(service.HAPTemplate), ctx)
	if err != nil {
		return "", &RenderError{err.Error()}
	}
	return out, nil
}

// RenderError is a template failure while rendering haproxy.cfg.
type RenderError struct{ Msg string }

func (service *Service) renderHAProxyCfgFromSourceBundle(b Bundle, extra map[string]any) (string, error) {
	ctx := map[string]any{}
	for k, v := range extra {
		ctx[k] = v
	}
	gen, err := ConfigSourceGeneration(b)
	if err != nil {
		return "", err
	}
	ctx["easy_ha_proxy_config_generation"] = gen
	w, t, v, err := sourceBundleDocuments(b)
	if err != nil {
		return "", err
	}
	return service.renderHAProxyCfgFromDocuments(w, t, v, ctx)
}

// RenderHAProxyCfg is render_haproxy_cfg.
func (service *Service) RenderHAProxyCfg(extra map[string]any) (string, error) {
	b, err := ReadConfigSourceBundle(service.CurrentConfigSourcePaths(), "current")
	if err != nil {
		return "", err
	}
	return service.renderHAProxyCfgFromSourceBundle(b, extra)
}

func ConfigForOperationalComparison(cfgText string) string {
	return configGenerationDirectiveRe.ReplaceAllString(cfgText, "${1}<config-generation>${2}${3}")
}

// ConfigsOperationallyEqual is configs_operationally_equal.
func ConfigsOperationallyEqual(server, rendered string) bool {
	return ConfigForOperationalComparison(server) == ConfigForOperationalComparison(rendered)
}
