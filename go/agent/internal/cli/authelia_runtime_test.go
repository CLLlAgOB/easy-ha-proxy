package cli

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"easy-ha-proxy/panel/shared/pyyaml"
)

const managedAutheliaAtLastUpdate = `authelia_enabled: true
aut_domain: aut.old.example
authelia_notification_language: en
authelia_log_level: warn
authelia_session_name: authelia_session
authelia_session_same_site: lax
authelia_session_expiration: 12h
authelia_session_inactivity: 30m
authelia_session_remember_me: 3M
authelia_cookie_domain: old.example
authelia_portal_url: https://aut.old.example
authelia_default_redirection_url: https://aut.old.example/access_granted
authelia_regulation_modes: [ip]
authelia_regulation_max_retries: 5
authelia_regulation_find_time: 2m
authelia_regulation_ban_time: 1h
authelia_totp_issuer: old.example
authelia_totp_period: 30
authelia_totp_skew: 1
authelia_default_policy: deny
authelia_access_control_rules:
- domain: ha.old.example
  subject: ['group:superadmin']
  policy: one_factor
- domain: wiki.old.example
  policy: bypass
`

// What the panel saved since: wiki closed, crm added, sign-in made stricter.
const liveAutheliaFromPanel = `log: {level: info, format: json}
session:
  name: authelia_session
  secret: live-secret
  same_site: strict
  expiration: 1h
  inactivity: 5m
  remember_me: 1M
  cookies:
  - domain: old.example
    authelia_url: https://aut.old.example
    default_redirection_url: https://wiki.old.example/
  - domain: extra.example
    authelia_url: https://aut.extra.example
regulation: {modes: [ip, user], max_retries: 3, find_time: 10m, ban_time: 24h}
totp: {issuer: Gateway, period: 60, skew: 0}
access_control:
  default_policy: deny
  rules:
  - domain: ha.old.example
    subject: ['group:superadmin']
    policy: one_factor
  - domain: wiki.old.example
    policy: two_factor
  - domain: crm.old.example
    policy: one_factor
`

// panelEditedGateway is an installed gateway whose panel saved Authelia rules
// and settings after the last update.
func panelEditedGateway(t *testing.T, pending bool) (cfg string) {
	t.Helper()
	oc, orun, oaut, oroot, oplay, odns, orec, odeps, oca := configDirOverride, runtimeHAProxyConfigDir, runtimeAutheliaConfig,
		requireRootFn, runPlaybookFn, dnsPreflightFn, recordAppliedSourceFn, syncRuntimeDepsFn, genInternalCAFn
	t.Cleanup(func() {
		configDirOverride, runtimeHAProxyConfigDir, runtimeAutheliaConfig, requireRootFn, runPlaybookFn, dnsPreflightFn,
			recordAppliedSourceFn, syncRuntimeDepsFn, genInternalCAFn = oc, orun, oaut, oroot, oplay, odns, orec, odeps, oca
	})
	root := t.TempDir()
	cfg = filepath.Join(root, "etc")
	configDirOverride = cfg
	runtimeHAProxyConfigDir = filepath.Join(root, "runtime")
	runtimeAutheliaConfig = filepath.Join(root, "configuration.yml")
	requireRootFn = func() error { return nil }
	recordAppliedSourceFn = func(io.Writer, string) {}
	syncRuntimeDepsFn = func(io.Writer) error { return nil }
	dnsPreflightFn = func(io.Writer, string) (bool, error) { return true, nil }
	genInternalCAFn = func(io.Writer, string) (string, error) { return "", nil }
	t.Setenv(MaintenanceLockHeldEnv, "test")
	t.Setenv("EASY_HA_PROXY_ALLOW_STDIN", "1")
	pendingText := "false"
	if pending {
		pendingText = "true"
	}
	vars := "root_domain: old.example\nadmin_domain: ha.old.example\naut_domain: aut.old.example\ncertbot_email: a@old.example\n" +
		"haproxy_admin_timezone: UTC\nhaproxy_admin_image: clllagob/haproxy-admin-ui:latest\nadmin_allowed_ips: []\ngeoip_country_codes: []\nsite_defaults: {}\n"
	secret := strings.Repeat("a", 64)
	for path, text := range map[string]string{
		filepath.Join(cfg, "vars.yml"):     vars,
		filepath.Join(cfg, "websites.yml"): "sites: []\n",
		filepath.Join(cfg, "tcp.yml"):      "tcp_proxies: []\n",
		filepath.Join(cfg, "secrets.yml"): "haproxy_admin_proxy_secret: " + secret + "\nauthelia_session_secret: " + secret +
			"\nauthelia_jwt_secret: " + secret + "\nauthelia_storage_key: " + secret + "\n",
		filepath.Join(cfg, "inventory.ini"):              "[easy_ha_proxy]\nlocalhost ansible_connection=local\n",
		filepath.Join(cfg, "authelia_users_initial.yml"): "authelia_users:\n  admin: {password: x}\n",
		filepath.Join(cfg, "metadata.yml"): "installer_language: en\nsource_channel: local\nimage_channel: latest\ncertificate_source: letsencrypt\n" +
			"admin_domain: ha.old.example\nauthelia_domain: aut.old.example\ntest_mode: false\ninstallation_complete: true\nconfiguration_pending: " + pendingText + "\n",
		filepath.Join(cfg, "authelia.yml"):                     managedAutheliaAtLastUpdate,
		filepath.Join(runtimeHAProxyConfigDir, "vars.yml"):     vars + "authelia_extra_domains:\n- {domain: extra.example, portal: aut.extra.example}\n",
		filepath.Join(runtimeHAProxyConfigDir, "websites.yml"): "sites: []\n",
		filepath.Join(runtimeHAProxyConfigDir, "tcp.yml"):      "tcp_proxies: []\n",
		runtimeAutheliaConfig:                                  liveAutheliaFromPanel,
	} {
		if err := WriteText(path, text, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return cfg
}

func managedRulesText(m *pyyaml.Map) string {
	var out []string
	rules, _ := m.Value("authelia_access_control_rules").([]any)
	for _, rule := range rules {
		rm, _ := rule.(*pyyaml.Map)
		out = append(out, strVal(rm.Value("domain"))+"="+strVal(rm.Value("policy")))
	}
	return strings.Join(out, " ")
}

// Every command that renders Authelia must hand it what the panel saved, not
// the copy from the last update.
func TestCommandsKeepAutheliaRulesAndSettingsFromThePanel(t *testing.T) {
	acceptDefaults := func(in string, out io.Writer) *Context {
		ctx := NewContext(strings.NewReader(in), out, out)
		ctx.promptFn = func(_, def string, _ func(string) string) (string, error) { return def, nil }
		return ctx
	}
	cli := func(in string, argv ...string) func(io.Writer) error {
		return func(out io.Writer) error {
			var errOut bytes.Buffer
			if rc := RunCLI(argv, strings.NewReader(in), out, &errOut); rc != 0 {
				return installerErrorf("exit %d: %s", rc, errOut.String())
			}
			return nil
		}
	}
	for _, tc := range []struct {
		name    string
		domain  string
		reread  bool // the stage may take the live file again when it renders
		command func(io.Writer) error
	}{
		{"update", "old.example", true, cli("", "update", "--source-channel", "local")},
		{"language", "old.example", true, cli("", "language", "--language", "ru", "--apply")},
		{"install over an installed gateway", "old.example", true, cli("y\n", "install", "--skip-dns-check")},
		{"configure", "old.example", true, func(out io.Writer) error {
			return CommandConfigure(acceptDefaults("\n\n\n\n", out), ConfigureArgs{Apply: true})
		}},
		{"configure, then update", "old.example", false, func(out io.Writer) error {
			if err := CommandConfigure(acceptDefaults("\n\n\n\n", out), ConfigureArgs{}); err != nil {
				return err
			}
			return CommandUpdate(acceptDefaults("", out), UpdateArgs{Component: "all", NoFetch: true})
		}},
		{"migrate-domain", "new.example", false, cli("MIGRATE\n", "migrate-domain", "--new-domain", "new.example", "--skip-dns-check")},
		{"apply-restored", "old.example", true, func(out io.Writer) error {
			return CommandApplyRestored(acceptDefaults("", out), ApplyRestoredArgs{})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := panelEditedGateway(t, false)
			var rendered, vars *pyyaml.Map
			var extra map[string]any
			runPlaybookFn = func(_ *Context, tags string, opts PlaybookOptions) error {
				if opts.CheckMode || tags == "status" {
					return nil
				}
				if !strings.Contains(tags, "aut-install") && !strings.Contains(tags, "aut-cfg") {
					t.Fatalf("the run renders no Authelia: %s", tags)
				}
				directory := opts.Directory
				if directory == "" {
					directory = cfg
				}
				var err error
				rendered, err = LoadYAMLMapping(filepath.Join(directory, "authelia.yml"))
				if err != nil {
					return err
				}
				vars, err = LoadYAMLMapping(filepath.Join(directory, "vars.yml"))
				extra = opts.ExtraVars
				return err
			}
			var out bytes.Buffer
			if err := tc.command(&out); err != nil {
				t.Fatalf("%v\n%s", err, out.String())
			}
			if rendered == nil {
				t.Fatalf("nothing was applied:\n%s", out.String())
			}
			d := tc.domain
			if got, want := managedRulesText(rendered), "ha."+d+"=one_factor wiki."+d+"=two_factor crm."+d+"=one_factor"; got != want {
				t.Errorf("rules given to the render:\n got %s\nwant %s", got, want)
			}
			if got := AutheliaExtraDomainNames(vars); len(got) != 1 || got[0] != "extra.example" {
				t.Errorf("extra sign-in domains given to the render: %v", got)
			}
			for name, want := range map[string]any{
				"authelia_log_level":               "info",
				"authelia_session_same_site":       "strict",
				"authelia_session_expiration":      "1h",
				"authelia_session_inactivity":      "5m",
				"authelia_session_remember_me":     "1M",
				"authelia_cookie_domain":           d,
				"authelia_portal_url":              "https://aut." + d,
				"authelia_default_redirection_url": "https://wiki." + d + "/",
				"authelia_regulation_modes":        []any{"ip", "user"},
				"authelia_regulation_max_retries":  int64(3),
				"authelia_regulation_find_time":    "10m",
				"authelia_regulation_ban_time":     "24h",
				"authelia_totp_issuer":             "Gateway",
				"authelia_totp_period":             int64(60),
				"authelia_totp_skew":               int64(0),
				"authelia_default_policy":          "deny",
			} {
				if got := rendered.Value(name); !yamlValuesEqual(got, want) {
					t.Errorf("%s given to the render = %v, want %v", name, got, want)
				}
			}
			if got := truthy(extra["authelia_use_runtime_settings"]); got != tc.reread {
				t.Errorf("the stage reads the live file again = %v, want %v", got, tc.reread)
			}
		})
	}
}

// A managed configuration that waits to be applied, such as a restored one,
// is newer than the live file.
func TestPendingManagedAutheliaIsNotReplacedByTheLiveFile(t *testing.T) {
	for _, argv := range [][]string{
		{"update", "--source-channel", "local"},
		{"language", "--language", "ru", "--apply"},
		{"install", "--skip-dns-check"},
		{"configure", "--apply"},
	} {
		t.Run(argv[0], func(t *testing.T) {
			cfg := panelEditedGateway(t, true)
			ran := false
			runPlaybookFn = func(_ *Context, _ string, opts PlaybookOptions) error {
				ran = true
				if truthy(opts.ExtraVars["authelia_use_runtime_settings"]) {
					t.Error("the stage was told to prefer the live file")
				}
				return nil
			}
			answers := "y\n"
			if argv[0] == "configure" {
				answers = strings.Repeat("\n", 40) // every default
			}
			var out, errOut bytes.Buffer
			if rc := RunCLI(argv, strings.NewReader(answers), &out, &errOut); rc != 0 || !ran {
				t.Fatalf("exit %d, applied %v: %s", rc, ran, errOut.String())
			}
			managed, err := LoadYAMLMapping(filepath.Join(cfg, "authelia.yml"))
			if err != nil {
				t.Fatal(err)
			}
			if got := managedRulesText(managed); got != "ha.old.example=one_factor wiki.old.example=bypass" ||
				managed.Value("authelia_session_expiration") != "12h" {
				t.Errorf("the pending configuration was replaced: %s, expiration %v", got, managed.Value("authelia_session_expiration"))
			}
		})
	}
}

// A first installation must not adopt the live file an earlier one left.
func TestFirstInstallIgnoresALeftoverAutheliaConfiguration(t *testing.T) {
	cfg := panelEditedGateway(t, false)
	if err := os.RemoveAll(cfg); err != nil {
		t.Fatal(err)
	}
	old := configureIntFn
	t.Cleanup(func() { configureIntFn = old })
	configureIntFn = func(*Context, ConfigureOptions) (string, error) {
		_ = WriteText(filepath.Join(cfg, "authelia.yml"), managedAutheliaAtLastUpdate, 0o600)
		_ = WriteText(filepath.Join(cfg, "vars.yml"), "root_domain: old.example\n", 0o600)
		return cfg, WriteText(filepath.Join(cfg, "metadata.yml"), "configuration_pending: true\ncertificate_source: letsencrypt\n", 0o600)
	}
	ran := false
	runPlaybookFn = func(_ *Context, _ string, opts PlaybookOptions) error {
		ran = true
		if truthy(opts.ExtraVars["authelia_use_runtime_settings"]) {
			t.Error("a first installation was told to prefer the live file")
		}
		return nil
	}
	var out, errOut bytes.Buffer
	if rc := RunCLI([]string{"install", "--skip-dns-check"}, strings.NewReader("y\n"), &out, &errOut); rc != 0 || !ran {
		t.Fatalf("exit %d, applied %v: %s", rc, ran, errOut.String())
	}
	managed, _ := LoadYAMLMapping(filepath.Join(cfg, "authelia.yml"))
	if got := managedRulesText(managed); !strings.Contains(got, "wiki.old.example=bypass") {
		t.Errorf("the leftover rules were adopted: %s", got)
	}
}

func TestMigrationPlanUsesLiveAutheliaWithoutWriting(t *testing.T) {
	cfg := panelEditedGateway(t, false)
	var planned *pyyaml.Map
	runPlaybookFn = func(_ *Context, _ string, opts PlaybookOptions) error {
		if !opts.CheckMode {
			t.Error("a plan was applied")
		}
		var err error
		planned, err = LoadYAMLMapping(filepath.Join(opts.Directory, "authelia.yml"))
		return err
	}
	var out, errOut bytes.Buffer
	if rc := RunCLI([]string{"migrate-domain", "--new-domain", "new.example", "--skip-dns-check", "--plan-only"}, strings.NewReader(""), &out, &errOut); rc != 0 {
		t.Fatalf("exit %d: %s", rc, errOut.String())
	}
	if got := managedRulesText(planned); got != "ha.new.example=one_factor wiki.new.example=two_factor crm.new.example=one_factor" {
		t.Errorf("planned rules: %s", got)
	}
	if raw, _ := os.ReadFile(filepath.Join(cfg, "authelia.yml")); string(raw) != managedAutheliaAtLastUpdate {
		t.Error("a plan changed the managed file")
	}
}

// The confirmation can wait for a long time while the panel is still in use.
func TestMigrationStopsWhenThePanelSavedDuringTheConfirmation(t *testing.T) {
	for _, tc := range []struct{ name, file, old, new string }{
		{"access rule", "configuration.yml", "crm.old.example\n    policy: one_factor", "crm.old.example\n    policy: two_factor"},
		{"sign-in setting", "configuration.yml", "expiration: 1h", "expiration: 15m"},
		{"site setting", "runtime/vars.yml", "site_defaults: {}", "enable_http80: true\nsite_defaults: {}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := panelEditedGateway(t, false)
			path := filepath.Join(filepath.Dir(cfg), filepath.FromSlash(tc.file))
			runPlaybookFn = func(_ *Context, _ string, opts PlaybookOptions) error {
				if !opts.CheckMode {
					t.Error("the migration was applied over the panel's newer change")
					return nil
				}
				raw, err := os.ReadFile(path)
				if err != nil || !strings.Contains(string(raw), tc.old) {
					t.Fatalf("fixture: %v", err)
				}
				return WriteText(path, strings.Replace(string(raw), tc.old, tc.new, 1), 0o600)
			}
			var out, errOut bytes.Buffer
			rc := RunCLI([]string{"migrate-domain", "--new-domain", "new.example", "--skip-dns-check"}, strings.NewReader("MIGRATE\n"), &out, &errOut)
			if rc == 0 || !strings.Contains(errOut.String(), "changed in the panel") {
				t.Fatalf("exit %d: %s", rc, errOut.String())
			}
			vars, _ := LoadYAMLMapping(filepath.Join(cfg, "vars.yml"))
			if vars.Value("root_domain") != "old.example" {
				t.Errorf("the managed files were changed: %v", vars.Value("root_domain"))
			}
		})
	}
}

// Earlier releases saved the mail page's certificate choice to vars.yml, where
// authelia.yml overrides it.
func TestSyncMovesTheRelayCertificateChoice(t *testing.T) {
	for _, tc := range []struct{ vars, managed, want string }{
		{"true", "false", "true"}, {"true", "", "true"}, {"false", "true", "true"}, {"false", "", "false"}, {"", "true", "true"},
	} {
		dir := t.TempDir()
		runtime := filepath.Join(dir, "configuration.yml")
		line := func(value string) string {
			if value == "" {
				return ""
			}
			return "mail_smtp_tls_skip_verify: " + value + "\n"
		}
		_ = WriteText(filepath.Join(dir, "metadata.yml"), "{}\n", 0o600)
		_ = WriteText(runtime, "theme: light\n", 0o600)
		_ = WriteText(filepath.Join(dir, "vars.yml"), "root_domain: example.test\n"+line(tc.vars), 0o600)
		_ = WriteText(filepath.Join(dir, "authelia.yml"), "authelia_enabled: true\n"+line(tc.managed), 0o600)

		preview := map[string]*pyyaml.Map{}
		if _, err := syncRuntimeAuthelia(io.Discard, dir, runtime, preview); err != nil {
			t.Fatal(err)
		}
		if text, _ := os.ReadFile(filepath.Join(dir, "vars.yml")); tc.vars != "" && !strings.Contains(string(text), "tls_skip_verify") {
			t.Fatal("a preview changed vars.yml")
		}
		changed, err := SyncRuntimeAutheliaToManaged(io.Discard, dir, runtime)
		if err != nil || changed != (tc.vars != "") {
			t.Fatalf("%+v: changed=%v err=%v", tc, changed, err)
		}
		managed, _ := os.ReadFile(filepath.Join(dir, "authelia.yml"))
		vars, _ := os.ReadFile(filepath.Join(dir, "vars.yml"))
		if !strings.Contains(string(managed), "mail_smtp_tls_skip_verify: "+tc.want) || strings.Contains(string(vars), "tls_skip_verify") ||
			!strings.Contains(string(vars), "root_domain: example.test") {
			t.Errorf("%+v: authelia.yml %q, vars.yml %q", tc, managed, vars)
		}
		if changed, err := SyncRuntimeAutheliaToManaged(io.Discard, dir, runtime); err != nil || changed {
			t.Errorf("%+v: the second run changed=%v err=%v", tc, changed, err)
		}
	}
}

// A configuration that waits to be applied takes nothing from the live files,
// but the relay's certificate choice in it must not be lost either.
func TestAPendingConfigurationKeepsTheRelayCertificateChoice(t *testing.T) {
	dir := t.TempDir()
	_ = WriteText(filepath.Join(dir, "metadata.yml"), "configuration_pending: true\n", 0o600)
	_ = WriteText(filepath.Join(dir, "vars.yml"), "root_domain: example.test\nmail_smtp_tls_skip_verify: true\n", 0o600)
	_ = WriteText(filepath.Join(dir, "authelia.yml"), "mail_smtp_tls_skip_verify: false\n", 0o600)
	for range 2 {
		if _, err := SyncRuntimeAutheliaToManaged(io.Discard, dir, filepath.Join(dir, "live.yml")); err != nil {
			t.Fatal(err)
		}
		managed, _ := os.ReadFile(filepath.Join(dir, "authelia.yml"))
		vars, _ := os.ReadFile(filepath.Join(dir, "vars.yml"))
		if string(managed) != "mail_smtp_tls_skip_verify: true\n" || string(vars) != "root_domain: example.test\n" {
			t.Fatalf("authelia.yml %q, vars.yml %q", managed, vars)
		}
	}
}
