package validation

import (
	"easy-ha-proxy/panel/shared/pyyaml"
	"strings"
	"testing"
)

// HAProxy evaluates log-format %[...] inside a set-header value, so an
// add_headers value must not carry a '%' that could read a sample fetch
// (e.g. %[env(HAPROXY_ADMIN_PROXY_SECRET)]) into the response.
func TestAddHeadersRejectFormatStrings(t *testing.T) {
	site, _ := pyyaml.Load([]byte("name: app\ndomain: app.example.com\nadd_headers:\n  X-Leak: '%[env(HAPROXY_ADMIN_PROXY_SECRET)]'\n"))
	if err := ValidateSite(site, 0); err == nil || !strings.Contains(err.Error(), "unsafe characters") {
		t.Fatalf("a log-format header value was accepted: %v", err)
	}
	safe, _ := pyyaml.Load([]byte("name: app\ndomain: app.example.com\nadd_headers:\n  X-Ok: 'plain value'\n"))
	if err := ValidateSite(safe, 0); err != nil {
		t.Fatalf("a plain header value was refused: %v", err)
	}
}

func TestProtectedVarsIncludeHostOwnedPaths(t *testing.T) {
	for _, key := range []string{
		"haproxy_mtls_dir", "haproxy_socket", "metrics_export_enabled",
		"export_prometheus", "prometheus_port", "peers_enabled", "peers_bind", "peers_name", "localpeer",
	} {
		found := false
		for _, k := range protectedVarsKeys {
			if k == key {
				found = true
			}
		}
		if !found {
			t.Errorf("host-owned variable %s is not protected", key)
		}
	}
}

func TestSiteAndDefaultValidationCoverRenderedValues(t *testing.T) {
	for _, tc := range []struct{ kind, yaml, field string }{
		{"tcp", "tcp_proxies:\n- name: test\n  bind_port: 443\n", "Port 443 is reserved for HTTPS."},
		{"tcp", "tcp_proxies:\n- name: test\n  bind_port: 8444\n  backend_host: 127.0.0.1\n  backend_port: 443\n", ""},
		{"vars", "site_defaults:\n  health_uri: '/status extra'\n", "health_uri"},
		{"vars", "site_defaults:\n  err_window: '20s extra'\n", "err_window"},
		{"vars", "site_defaults:\n  add_headers:\n    X-Test: '100%'\n", "add_headers"},
		{"vars", "site_defaults:\n  other_err_exclude_exact:\n  - path: /health\n    methods: ['GET extra']\n", "methods"},
		{"websites", "sites:\n- name: test\n  domain: app.example.com\n  backend_sni: 'tls(example.com)'\n", "backend_sni"},
		{"websites", "sites:\n- name: test\n  domain: app.example.com\n  err_limit: many\n", "err_limit"},
		{"websites", "sites:\n- name: test\n  domain: app.example.com\n  err_exclude:\n  - path_beg: '/images extra'\n", "err_exclude"},
		{"vars", "site_defaults:\n  health_uri: /ready\n  rate_window: 20s\n  err_limit: 20\n  err_exclude:\n  - path_reg: '^/alt\\.[a-z]+$'\n    methods: [GET, HEAD]\n", ""},
	} {
		v, err := pyyaml.Load([]byte(tc.yaml))
		if err != nil {
			t.Fatal(err)
		}
		err = ValidateConfigData(tc.kind, v.(*pyyaml.Map))
		if tc.field == "" {
			if err != nil {
				t.Errorf("valid settings rejected: %v", err)
			}
		} else if err == nil || !strings.Contains(err.Error(), tc.field) {
			t.Errorf("invalid %s: %v", tc.field, err)
		}
	}
}

func TestLiteralIPsDoNotAcceptInterfaceScopes(t *testing.T) {
	if _, ok := PyIPAddress("fe80::1%eth0"); ok {
		t.Error("accepted a scoped address as a literal IP")
	}
	if _, ok := PyIPAddress("2001:db8::1"); !ok {
		t.Error("refused an unscoped IPv6 address")
	}
}

// A health_status left from before is refused only where HAProxy would get it,
// which site_defaults decide too.
func TestUnusedHealthCheckValuesDoNotStopTheConfiguration(t *testing.T) {
	site := "sites:\n- name: app\n  domain: app.example.com\n  backend_ip: 192.0.2.10\n  backend_port: 8080\n"
	bad := "  health_status: 52\n"
	for _, tc := range []struct {
		name, site, vars string
		refused          bool
	}{
		{"TCP check", bad + "  tcp_check: true\n", "{health_status: 200}", false},
		{"passed through", bad + "  tcp_passthrough: true\n", "{health_status: 200}", false},
		{"TCP check by default", bad, "{tcp_check: true}", false},
		{"HTTP check", bad + "  tcp_check: false\n", "{health_status: 200}", true},
		{"HTTP check by default", bad, "{health_status: 200}", true},
		{"HTTP check, no defaults", bad, "", true},
		{"HTTP check over a TCP default", bad + "  tcp_check: false\n", "{tcp_check: true}", true},
		{"no answer over a TCP default", bad + "  tcp_check:\n", "{tcp_check: true}", true},
		{"a bad default that is used", "  tcp_check: false\n", "{tcp_check: true, health_status: 52}", true},
		{"a bad address", "  health_uri: '/a b'\n", "", true},
		{"paused", bad + "  paused: true\n", "", false},
		{"paused by the defaults", bad, "{paused: true}", true},
		{"paused by a word", bad + "  paused: 'yes'\n", "", true},
		{"access page alone", "  health_status: 52\n  backend_ip: ''\n  access_gate: true\n", "", false},
		{"access page with a backend", bad + "  access_gate: true\n", "", true},
		{"CA of a plain backend", "  backend_ssl_ca: /root/ca.pem\n", "", false},
		{"CA that is not checked", "  backend_ssl_ca: /root/ca.pem\n  backend_ssl: true\n  backend_ssl_verify: false\n", "", false},
		{"CA that is used", "  backend_ssl_ca: /root/ca.pem\n  backend_ssl: true\n", "", true},
		{"CA from the defaults", "  backend_ssl: true\n", "{backend_ssl_ca: /root/ca.pem}", true},
	} {
		vars, err := LoadHAProxyYAML("vars", []byte("site_defaults: "+tc.vars+"\n"))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		base := site
		if strings.Contains(tc.site, "backend_ip") {
			base = strings.Replace(site, "  backend_ip: 192.0.2.10\n", "", 1)
		}
		sites, err := LoadHAProxyYAML("websites", []byte(base+tc.site))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if err := ValidateEffectiveSites(vars, sites); (err != nil) != tc.refused {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	// What the panel saves is refused at once.
	sites, _ := pyyaml.Load([]byte(site + bad))
	if err := ValidateConfigData("websites", sites.(*pyyaml.Map)); err == nil {
		t.Error("the panel saved a status HAProxy would get")
	}
}

// Port 443 of one address was allowed before it was reserved. What runs keeps
// running; the panel does not save it anew.
func TestAnOldForwardOnPort443DoesNotStopTheConfiguration(t *testing.T) {
	for _, tc := range []struct {
		address string
		loads   bool
	}{{"192.0.2.10", true}, {"0.0.0.0", false}, {"''", false}, {"'::'", false}, {"'[::]'", false}, {"'*'", false}} {
		text := "tcp_proxies:\n- name: test\n  bind_ip: " + tc.address + "\n  bind_port: 443\n  backend_host: 192.0.2.20\n  backend_port: 443\n"
		doc, err := LoadHAProxyYAML("tcp", []byte(text))
		if (err == nil) != tc.loads {
			t.Errorf("%s: loading gives %v", tc.address, err)
		}
		if err == nil && ValidateConfigData("tcp", doc) == nil {
			t.Errorf("%s: saved anew", tc.address)
		}
	}
}
