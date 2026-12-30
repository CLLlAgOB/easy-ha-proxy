package stages

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"easy-ha-proxy/panel/shared/jinja"
	"easy-ha-proxy/panel/shared/proxyargs"
	"easy-ha-proxy/panel/shared/pyyaml"
	"easy-ha-proxy/panel/shared/validation"
	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/apply/engine"
	certificates "github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/certd"
	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/haproxypolicy"
	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/hostfile"
)

// validateHaproxy is the handler chain a changed haproxy.cfg notifies first
// (haproxy -c, then the readable error); apply haproxy reloads after it.
const validateHaproxy = "validate haproxy"

// The copy tasks' content:, word for word.
const (
	haproxyEnvironment  = "HAPROXY_ADMIN_PROXY_SECRET={{ haproxy_admin_proxy_secret }}\n"
	haproxySecretDropIn = `[Service]
EnvironmentFile=/etc/haproxy/easy-ha-proxy.env
`
	haproxyStateGuard = `[Service]
ExecStartPre=-/usr/local/sbin/haproxy-state-dump
`
)

// The runtime source the panel writes, in the order the generation hashes it.
var runtimeSources = []string{"vars.yml", "websites.yml", "tcp.yml"}

var configGeneration = regexp.MustCompile(`^[0-9a-f]{64}$`)

// generation is easy_ha_proxy_config_generation: sha256 over the three
// files' base64 (slurp's content), joined as config.yml joins them.
func generation(raw [][]byte) string {
	text := "easy-ha-proxy-config-generation-v1|"
	for i, name := range runtimeSources {
		if i > 0 {
			text += "|"
		}
		text += name + ":" + base64.StdEncoding.EncodeToString(raw[i])
	}
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// The rendered template records the files it expects after resolving the
// managed or runtime source. Provision those files before validating it.
func renderedShieldDirectory(config string) (string, error) {
	var dir string
	for line := range strings.SplitSeq(config, "\n") {
		marker, ok := strings.CutPrefix(strings.TrimSpace(line), "# guardd-shield segments=")
		if !ok {
			continue
		}
		segments, otherLists, _ := strings.Cut(marker, " ")
		candidate, ok := strings.CutSuffix(segments, "/guardd-shield-segments.lst")
		if dir != "" || !ok || !proxyargs.ShieldDirectory(candidate) ||
			otherLists != "paths="+candidate+"/guardd-shield-paths.lst exempt="+candidate+"/guardd-shield-exempt.lst" {
			return "", fmt.Errorf("guardd_shield_dir must be a clean absolute path under /etc/haproxy shared by the path-shield lists")
		}
		dir = candidate
	}
	return dir, nil
}

func resumedConfigs(b *Builder) []string {
	if pending, _ := b.Shared[pendingHandlersKey].(*engine.Pending); pending != nil {
		return pending.Configs()
	}
	return nil
}

// truthy is a bare when: condition, as Jinja's {% if %} reads it.
func truthy(expr string) string { return "{{ true if (" + expr + ") else false }}" }

// eval is an assert's or a condition's expression at run time, when the
// facts earlier steps set are in place.
func (b *Builder) eval(expr string) (bool, error) {
	v, err := b.Set.Template("{{ " + expr + " }}")
	if err != nil {
		return false, fmt.Errorf("%q: %w", expr, err)
	}
	switch x := v.(type) {
	case bool:
		return x, nil
	case string:
		return x == "True" || x == "true", nil
	}
	return v != nil, nil
}

// assertAll is an assert task whose that: holds Jinja expressions read
// against the facts at run time.
func (b *Builder) assertAll(name string, when func(*engine.Run) bool, msg string, that ...string) engine.Step {
	return engine.Step{Name: name, When: when, Build: func(*engine.Run) (engine.Resource, error) {
		for _, expr := range that {
			ok, err := b.eval(expr)
			if err != nil {
				return nil, err
			}
			if !ok {
				return nil, fmt.Errorf("%s", msg)
			}
		}
		return nil, nil
	}}
}

// fact is a set_fact task: run at its turn, in plan mode too.
func fact(name string, when func(*engine.Run) bool, set func() error) engine.Step {
	return engine.Step{Name: name, When: when, Build: func(*engine.Run) (engine.Resource, error) { return nil, set() }}
}

type haproxyClientAuthConfig struct {
	*engine.File
	caRoot, mtlsDir string
	ids             []string
	sites           map[string][]string // the sites of each authority
	restored        bool
}

func sitesByAuthority(sites any) map[string][]string {
	names := map[string][]string{}
	for _, s := range siteMaps(sites) {
		if mode := jinja.Str(s.Value("mtls_mode")); mode == "optional" || mode == "required" {
			id := jinja.Str(s.Value("mtls_ca_id"))
			names[id] = append(names[id], jinja.Str(s.Value("name")))
		}
	}
	return names
}

func (cfg *haproxyClientAuthConfig) Check(sys *engine.System) (engine.Change, error) {
	change, err := cfg.File.Check(sys)
	change.Run = cfg.restored
	if err != nil || !change.Needed && !change.Run {
		return change, err
	}
	removed, err := certificates.RemovedClientAuthorities(certificates.Options{
		CARootDir: sys.Path(cfg.caRoot), MTLSDir: sys.Path(cfg.mtlsDir),
	}, cfg.ids)
	for _, id := range removed {
		change.Summary += fmt.Sprintf("; WARNING: the authority '%s' is no longer trusted for client certificates, so none is accepted on: %s. Trust it again on the Certificates page, or change these sites",
			id, strings.Join(cfg.sites[id], ", "))
	}
	return change, err
}

func (cfg *haproxyClientAuthConfig) Apply(sys *engine.System, change engine.Change) error {
	mtlsDir := sys.Path(cfg.mtlsDir)
	lock, err := certificates.LockClientAuthStores(mtlsDir)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := certificates.PrepareClientAuthMaterial(certificates.Options{
		CARootDir: sys.Path(cfg.caRoot), MTLSDir: mtlsDir,
	}, cfg.ids); err != nil {
		return err
	}
	return cfg.File.Apply(sys, change)
}

// haproxyConfig transcribes config.yml: the runtime source the panel writes
// (or else the managed one) and the configuration generation derived from
// it, HAProxy's private environment, the server-state dumper, the path
// shield's lists, and haproxy.cfg, checked by haproxy -c before it replaces
// the old one.
func haproxyConfig(b *Builder) []engine.Step {
	sync := b.Bool("{{ haproxy_admin_sync_managed_config | default(false) | bool }}")
	notSync := func(*engine.Run) bool { return !sync }
	stateOn := b.Bool(truthy("haproxy_server_state_enabled | default(true)"))
	onState := func(*engine.Run) bool { return stateOn }
	runtimeDir := b.S("{{ haproxy_runtime_config_dir }}")
	managedDir := b.S("{{ easy_ha_proxy_config_dir | default(playbook_dir) }}")
	whitelistGlobal := b.S("{{ whitelist_global_file | default('/etc/haproxy/whitelist.ip') }}")
	whitelistGeo := b.S("{{ whitelist_geo_file | default('/etc/haproxy/geoip/whitelist.geo') }}")
	adminAllow := b.S("{{ admin_ips_file | default('/etc/haproxy/admin.allow') }}")
	mtlsDir := b.S("{{ haproxy_mtls_dir | default('/etc/haproxy/mtls') }}")
	policyOpts := haproxypolicy.Options{
		AllowedListFiles: []string{whitelistGlobal, adminAllow, whitelistGeo},
		MTLSDir:          mtlsDir,
		StatsSocket:      b.S("{{ haproxy_socket | default('/run/haproxy/admin.sock', true) }}"),
		StatsGroup:       b.S("{{ haproxy_socket_group | default('hadmin', true) }}"),
		CertsDir:         b.S("{{ haproxy_certs_dir | default('/etc/haproxy/certs') }}"),
	}
	compressionTypes := b.S("{{ haproxy_compression_types | default('text/html') }}")
	secret := b.S("{{ haproxy_admin_proxy_secret }}")
	notify := []string{validateHaproxy, applyHaproxy}
	applyRestored := b.Bool("{{ haproxy_apply_restored_config | default(false) | bool }}")
	metrics := b.Bool("{{ metrics_export_enabled | default(false) | bool }}")

	var stats []os.FileInfo // nil entry: absent
	count := 0
	active := false
	gen := ""
	var runtimeRaw, managedRaw [][]byte
	complete := func(*engine.Run) bool { return !sync && count == 3 }
	isActive := func(*engine.Run) bool { return active }
	slurp := func(dir string, into *[][]byte) func() error {
		return func() error {
			*into = nil
			for _, name := range runtimeSources {
				raw, err := hostfile.ReadRegular(b.Sys.Path(filepath.Join(dir, name)), haProxySourceMaxBytes)
				if err != nil {
					return err
				}
				if len(raw) == 0 {
					return fmt.Errorf("empty HAProxy source: %s", name)
				}
				*into = append(*into, raw)
			}
			return nil
		}
	}

	caRoot := b.S("{{ haproxy_ca_root_dir | default('/etc/haproxy/certificate-authorities') }}")
	configGroup := "haproxy"
	if b.Bool("{{ haproxy_admin_use_docker | default(false) | bool }}") {
		configGroup = b.S("{{ app_group }}")
	}
	cfg := b.Template("haproxy.cfg.j2", "/etc/haproxy/haproxy.cfg", "root", configGroup, "0640", LstripBlocks)
	steps := []engine.Step{
		assertStep("Validate the HAProxy compression types", func(*engine.Run) bool {
			return proxyargs.CompressionTypes(compressionTypes)
		}, "haproxy_compression_types must be a space-separated list of MIME types."),
		b.assertAll("Prometheus export | The token is the second gate, so it cannot be empty",
			func(*engine.Run) bool { return metrics },
			"metrics_export_enabled is true but metrics_export_token is empty or too short. The allow-listed source is one "+
				"gate and the bearer token is the other; without it the endpoint would answer 401 to the scraper and the "+
				"export would look broken rather than unconfigured.",
			"(metrics_export_token | default('')) | length >= 24"),
		fact("Initialize the optional HAProxy Admin runtime source", nil, func() error {
			for _, name := range []string{"easy_ha_proxy_runtime_vars", "easy_ha_proxy_runtime_websites", "easy_ha_proxy_runtime_tcp"} {
				b.Set.SetFact(name, pyyaml.NewMap())
			}
			b.Set.SetFact("easy_ha_proxy_runtime_source_active", false)
			active = false
			return nil
		}),
		fact("Inspect HAProxy Admin runtime source files", notSync, func() error {
			stats = nil
			for _, name := range runtimeSources {
				fi, err := os.Lstat(b.Sys.Path(filepath.Join(runtimeDir, name)))
				if err != nil && !os.IsNotExist(err) {
					return err
				}
				stats = append(stats, fi)
			}
			return nil
		}),
		fact("Count available HAProxy Admin runtime source files", nil, func() error {
			count = 0
			for _, fi := range stats {
				if fi != nil {
					count++
				}
			}
			return nil
		}),
		assertStep("Reject incomplete HAProxy Admin runtime source",
			func(*engine.Run) bool { return sync || count == 0 || count == 3 },
			"The HAProxy Admin runtime configuration is incomplete. Restore vars.yml, websites.yml, and tcp.yml together before updating HAProxy."),
		assertStep("Validate HAProxy Admin runtime source file boundaries", func(*engine.Run) bool {
			for _, fi := range stats {
				if sync || fi == nil {
					continue
				}
				if !fi.Mode().IsRegular() || fi.Size() <= 0 || fi.Size() > haProxySourceMaxBytes {
					return false
				}
			}
			return true
		}, "Refusing an unsafe HAProxy Admin runtime source file. Runtime YAML must be a regular, non-symlink file between 1 byte and 2 MiB."),
		fact("Read the HAProxy Admin runtime source", complete, slurp(runtimeDir, &runtimeRaw)),
		fact("Decode the HAProxy Admin runtime source in a private namespace", complete, func() error {
			var documents [3]*pyyaml.Map
			for i, name := range []string{"easy_ha_proxy_runtime_vars", "easy_ha_proxy_runtime_websites", "easy_ha_proxy_runtime_tcp"} {
				v, err := validation.LoadHAProxyYAML(strings.TrimSuffix(runtimeSources[i], ".yml"), runtimeRaw[i])
				if err != nil {
					return fmt.Errorf("%s: %w", runtimeSources[i], err)
				}
				documents[i] = v
				b.Set.SetFactRaw(name, v)
			}
			if err := validation.ValidateEffectiveSites(documents[0], documents[1]); err != nil {
				return err
			}
			b.Set.SetFact("easy_ha_proxy_runtime_source_active", true)
			active = true
			return nil
		}),
		b.assertAll("Validate the decoded HAProxy Admin runtime source", isActive,
			"The HAProxy Admin runtime YAML has an invalid root, sites list, or TCP proxy list. No HAProxy configuration was changed.",
			"easy_ha_proxy_runtime_vars is mapping",
			"easy_ha_proxy_runtime_websites is mapping",
			"easy_ha_proxy_runtime_tcp is mapping",
			"easy_ha_proxy_runtime_vars.site_defaults | default({}) is mapping",
			"easy_ha_proxy_runtime_websites.sites | default([]) is sequence",
			"easy_ha_proxy_runtime_websites.sites | default([]) is not string",
			"easy_ha_proxy_runtime_tcp.tcp_proxies | default(easy_ha_proxy_runtime_tcp.tcp | default([])) is sequence",
			"easy_ha_proxy_runtime_tcp.tcp_proxies | default(easy_ha_proxy_runtime_tcp.tcp | default([])) is not string"),
		fact("Calculate the runtime HAProxy configuration generation", isActive, func() error {
			gen = generation(runtimeRaw)
			b.Set.SetFact("easy_ha_proxy_config_generation", gen)
			return nil
		}),
		fact("Read the managed HAProxy source for its configuration generation",
			func(*engine.Run) bool { return !active }, slurp(managedDir, &managedRaw)),
		fact("Calculate the managed HAProxy configuration generation", func(*engine.Run) bool { return !active }, func() error {
			gen = generation(managedRaw)
			b.Set.SetFact("easy_ha_proxy_config_generation", gen)
			return nil
		}),
		assertStep("Validate the HAProxy configuration generation", func(*engine.Run) bool { return configGeneration.MatchString(gen) },
			"The HAProxy configuration generation could not be derived from the exact vars.yml, websites.yml, and tcp.yml source bytes."),
		{Name: "Ensure HAProxy systemd drop-in directory exists", Resource: b.Dir("/etc/systemd/system/haproxy.service.d", "root", "root", "0755")},
		{Name: "Install private HAProxy runtime environment", Register: "haproxy_runtime_environment", Notify: notify,
			Build: b.CopyContent(haproxyEnvironment, "/etc/haproxy/easy-ha-proxy.env", "root", "root", "0600")},
		{Name: "Configure HAProxy to load its private environment", Register: "haproxy_secret_dropin", Notify: notify,
			Build: b.CopyContent(haproxySecretDropIn, "/etc/systemd/system/haproxy.service.d/easy-ha-proxy.conf", "root", "root", "0644")},
		{Name: "Reload systemd after HAProxy environment drop-in changed", When: Changed("haproxy_secret_dropin"), Resource: engine.DaemonReload{}},
		// The agent normalizes the dumps (easy-ha-proxy-agent server-state);
		// the Python copy earlier installers put here is not used any more.
		{Name: "server-state | Remove the former Python normalizer",
			Resource: &engine.Absent{Path: "/usr/local/libexec/easy-ha-proxy/haproxy-server-state.py"}},
		{Name: "server-state | Install the dump script", When: onState,
			Build: b.Template("haproxy-state-dump.sh.j2", "/usr/local/sbin/haproxy-state-dump", "root", "root", "0755")},
		{Name: "server-state | Normalize state before every cold start", When: onState, Register: "haproxy_state_start_guard",
			Build: b.CopyContent(haproxyStateGuard, "/etc/systemd/system/haproxy.service.d/server-state.conf", "root", "root", "0644")},
		{Name: "server-state | Remove startup guard when state loading is disabled", When: func(*engine.Run) bool { return !stateOn },
			Register: "haproxy_state_start_guard_removed", Resource: &engine.Absent{Path: "/etc/systemd/system/haproxy.service.d/server-state.conf"}},
		{Name: "server-state | Reload systemd after startup guard changed",
			When: Changed("haproxy_state_start_guard", "haproxy_state_start_guard_removed"), Resource: engine.DaemonReload{}},
	}
	for _, unit := range []string{"service", "timer"} {
		steps = append(steps, engine.Step{Name: "server-state | Install the dump unit and timer", When: onState, Register: "haproxy_state_units",
			Build: b.Template("haproxy-state-dump."+unit+".j2", "/etc/systemd/system/haproxy-state-dump."+unit, "root", "root", "0644")})
	}
	steps = append(steps,
		engine.Step{Name: "server-state | systemd daemon-reload if the units changed", When: Changed("haproxy_state_units"), Resource: engine.DaemonReload{}},
		engine.Step{Name: "server-state | Enable the refresh timer", When: onState, Resource: Unit("haproxy-state-dump.timer", engine.Bool(true), "started")},
		engine.Step{Name: "server-state | Seed an empty state file", When: onState,
			Build: b.CopyContent("1\n", "{{ haproxy_server_state_file }}", "root", "root", "0644", NoForce)},
	)
	var renderedConfig *engine.File
	var shieldDir string
	shieldOn := func(*engine.Run) bool { return shieldDir != "" }
	steps = append(steps,
		fact("Render HAProxy configuration and locate its path-shield files", nil, func() error {
			res, err := cfg(nil)
			if err != nil {
				return err
			}
			renderedConfig = res.(*engine.File)
			shieldDir, err = renderedShieldDirectory(string(renderedConfig.Content))
			if err != nil {
				return err
			}
			if err := haproxypolicy.ValidateWithOptions(renderedConfig.Content, policyOpts); err != nil {
				return fmt.Errorf("HAProxy configuration policy: %w", err)
			}
			return nil
		}),
		engine.Step{Name: "path shield | Ensure the Lua directory exists", When: shieldOn,
			Resource: b.Dir("/etc/haproxy/lua", "root", "root", "0755")},
		engine.Step{Name: "path shield | Install the path normalizer", When: shieldOn, Notify: notify,
			Build: b.CopyFile("path-shield.lua", "/etc/haproxy/lua/path-shield.lua", "root", "root", "0644")},
	)
	for _, list := range []string{"guardd-shield-segments.lst", "guardd-shield-paths.lst", "guardd-shield-exempt.lst"} {
		steps = append(steps, engine.Step{Name: "path shield | Ensure the empty list files exist", When: shieldOn,
			Build: func(*engine.Run) (engine.Resource, error) {
				return &engine.File{Path: filepath.Join(shieldDir, list), Owner: "root", Group: "root",
					Mode: 0644, OnlyIfMissing: true}, nil
			}})
	}
	return append(steps,
		engine.Step{Name: "Copy HAProxy configuration", Notify: notify, Build: func(r *engine.Run) (engine.Resource, error) {
			f := renderedConfig
			if applyRestored && b.Shared != nil {
				raw := managedRaw
				if active {
					raw = runtimeRaw
				}
				b.Shared[recordAppliedHAProxy] = &appliedHAProxyState{config: f.Content, sources: raw, syncPending: sync}
			} else if r.Mode == engine.Apply && active && b.Shared != nil &&
				trustedHAProxyUpdate(b.Sys, filepath.Join(b.S("{{ app_dir }}"), "backups", "haproxy"), f, runtimeRaw, resumedConfigs(b)) {
				b.Shared[recordAppliedHAProxy] = &appliedHAProxyState{config: f.Content, sources: runtimeRaw}
				if r.Pending != nil {
					if err := r.Pending.AddConfig(fmt.Sprintf("%x", sha256.Sum256(f.Content))); err != nil {
						return nil, err
					}
				}
				r.Notify(recordAppliedHAProxy)
			}
			f.Validate = func(sys *engine.System, tmp string) error {
				// The secret reaches haproxy -c in its environment, as the
				// task's environment: gives it, never in the argument list.
				out, code, err := sys.RunEnv([]string{"HAPROXY_ADMIN_PROXY_SECRET=" + secret},
					"/bin/sh", "-c", `exec /usr/sbin/haproxy -c -f "$1" 2>&1`, "haproxy-validate", tmp)
				if err != nil {
					return err
				}
				if code != 0 {
					return fmt.Errorf("haproxy -c refused the new configuration (exit %d); /etc/haproxy/haproxy.cfg was left as it was:\n%s", code, out)
				}
				return nil
			}
			ids := certificates.ClientAuthStoreIDs(f.Content, filepath.Clean(mtlsDir))
			if len(ids) != 0 {
				sites, err := b.Set.Get("sites")
				if err != nil {
					return nil, err
				}
				return &haproxyClientAuthConfig{
					File: f, caRoot: caRoot, mtlsDir: mtlsDir, ids: ids, sites: sitesByAuthority(sites), restored: applyRestored,
				}, nil
			}
			return f, nil
		}},
		// The archive can put the desired file on disk before reconciliation
		// sees it, while the running HAProxy still serves the old config.
		engine.Step{Name: "Apply restored HAProxy configuration",
			When: func(*engine.Run) bool { return applyRestored },
			Build: func(r *engine.Run) (engine.Resource, error) {
				r.Notify(validateHaproxy, applyHaproxy, recordAppliedHAProxy)
				return nil, nil
			}},
		engine.Step{Name: "server-state | Refresh administrative state without transport overrides", When: onState,
			Resource: &engine.Command{Argv: []string{"/usr/local/sbin/haproxy-state-dump"}}},
		engine.Step{Name: "Ensure HAProxy is enabled and running after configuration", Resource: Unit("haproxy", engine.Bool(true), "started")},
	)
}
