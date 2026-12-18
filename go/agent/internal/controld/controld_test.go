package controld

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"easy-ha-proxy/panel/shared/jinja"
	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/tools"
)

const goodConfig = `global
    user haproxy
    group haproxy
    chroot /var/lib/haproxy
    stats socket /run/haproxy/admin.sock mode 660
    .if version_atleast(3.1)
        tune.lua.bool-sample-conversion normal
    .endif

frontend fe
    acl host_admin hdr(host) -i admin.example.com
`

func TestConfigPolicy(t *testing.T) {
	if err := enforceConfigPolicy([]byte(goodConfig)); err != nil {
		t.Fatalf("good config refused: %v", err)
	}
	cases := map[string]string{
		strings.Replace(goodConfig, "user haproxy", "user root", 1):                "required HAProxy privilege-drop directives are missing",
		strings.Replace(goodConfig, "    chroot", "    setenv X 1\n    chroot", 1): "HAProxy directive 'setenv' is not allowed",
		strings.Replace(goodConfig, "/run/haproxy/admin.sock", "/tmp/a.sock", 1):   "HAProxy stats socket must stay under /run/haproxy",
		strings.Replace(goodConfig, "    .endif\n", "", 1):                         "HAProxy compatibility block must stay inside global",
		strings.Replace(goodConfig, "    .endif\n", "    .else\n", 1):              "invalid HAProxy compatibility block ending",
		goodConfig + "global\n": "multiple global sections are not allowed",
		goodConfig + "frontend fe_https\n    .if version_atleast(2.8)\n    timeout client 30s\n    .endif\n": "invalid HAProxy compatibility block body",
		goodConfig + "backend other\n    .if version_atleast(2.8)\n    .endif\n":                             "unapproved HAProxy conditional directive",
	}
	for cfg, want := range cases {
		if err := enforceConfigPolicy([]byte(cfg)); err == nil || err.Error() != want {
			t.Fatalf("want %q, got %v", want, err)
		}
	}
	if err := enforceConfigPolicy([]byte("global\n\xff")); err == nil || !strings.Contains(err.Error(), "can't decode byte 0xff in position 7") {
		t.Fatalf("utf-8: %v", err)
	}
}

// HAProxy opens files and creates Unix sockets as root before the privilege
// drop, in every section: a path outside the host directories lets a
// compromised panel container read root files or overwrite host files.
func TestConfigPolicyFilePaths(t *testing.T) {
	legit := goodConfig + `
defaults
    errorfile 403 /etc/haproxy/errors/403.http

frontend fe2
    bind 127.0.0.1:8443 ssl crt /etc/haproxy/certs/site.pem ca-file /etc/haproxy/mtls/clients-ca.pem
    bind /run/haproxy/extra.sock mode 660
    acl whitelist src -f /etc/haproxy/admin.allow
    http-request set-header X-Tier %[src,map_ip(/etc/haproxy/tiers.map,free)]
    http-request return errorfile /etc/haproxy/errors/access_granted.http if whitelist
    http-request return status 403 content-type text/html lf-file /etc/haproxy/errors/ban.html if whitelist
`
	if err := enforceConfigPolicy([]byte(legit)); err != nil {
		t.Fatalf("legitimate file directives refused: %v", err)
	}
	attacks := []string{
		goodConfig + "\nfrontend x\n    http-request return status 200 content-type text/plain file /etc/easy-ha-proxy/daemons.env\n",
		goodConfig + `    http-response return status 200 content-type "image/x-icon" file /etc/haproxy/errors/custom.ico` + "\n",
		goodConfig + "\ndefaults\n    errorfile 403 /etc/easy-ha-proxy/daemons.env\n",
		goodConfig + "\nfrontend x\n    http-request return errorfile /etc/easy-ha-proxy/daemons.env\n",
		goodConfig + "\nfrontend x\n    bind /etc/cron.d/pwned mode 660\n",
		goodConfig + "\nfrontend x\n    bind unix@../../etc/cron.d/pwned mode 660\n",
		goodConfig + "\nfrontend x\n    bind unix@relative.sock mode 660\n",
		goodConfig + "\nfrontend x\n    bind fd@3\n",
		goodConfig + "\nfrontend x\n    acl leak src -f /etc/easy-ha-proxy/secrets.yml\n",
		goodConfig + "\nfrontend x\n    bind 127.0.0.1:8443 ssl crt /etc/easy-ha-proxy/secrets.yml\n",
		goodConfig + "\nfrontend x\n    bind 127.0.0.1:8443 ssl crt ../../etc/shadow\n",
		goodConfig + "\nfrontend x\n    bind 127.0.0.1:8443 ssl crt-list /etc/easy-ha-proxy/secrets.yml\n",
		goodConfig + "\nfrontend x\n    bind 127.0.0.1:8443 ssl issuers-chain-path /etc/easy-ha-proxy/secrets.yml\n",
		goodConfig + "\nfrontend x\n    acl escape src -f /etc/haproxy/../../etc/shadow\n",
		goodConfig + "\nfrontend x\n    http-response set-header X-Leak %[hdr(host),map_str(/etc/shadow)]\n",
		goodConfig + "\nbackend b\n    \"external-check-command\" /bin/sh\n",
		goodConfig + "\nbackend b\n    option \"external-check\"\n",
		goodConfig + "\nfrontend x\n    http-request return status 200 \"lf-file\" \"/etc/shadow\"\n",
		goodConfig + "\nfrontend x\n    http-request return status 200 lf-file \"\\x2fetc\\x2fshadow\"\n",
		goodConfig + "\nfrontend x\n    acl leak src -f \"${HOME}/secret\"\n",
		goodConfig + "\ncrt-store s\n    load crt /etc/shadow\n",
		// HAProxy does not join lines, so this is a comment and a directive.
		goodConfig + "\nfrontend x\n    # comment \\\n    bind unix@/etc/cron.d/pwned\n",
		goodConfig + "\nfrontend x\n    # comment \\\r\n    bind unix@/etc/cron.d/pwned\r\n",
		// Characters that are a space, or the end of the line, only for one of the two parsers.
		goodConfig + "\nfrontend x\n    bind\vunix@/etc/cron.d/pwned\n",
		goodConfig + "\nfrontend x\n    bind\funix@/etc/cron.d/pwned\n",
		goodConfig + "\nfrontend x\n    # comment\rbind unix@/etc/cron.d/pwned\n",
		// "#" starts a comment inside a word too.
		goodConfig + "\nbackend b\n    option external-check#x\n",
		strings.Replace(goodConfig, "    chroot", "    ca-base /etc/haproxy/..#x\n    chroot", 1),
		// Every address of a bind line, and every way to write a Unix socket.
		goodConfig + "\nfrontend x\n    bind 127.0.0.1:8090,unix@/etc/cron.d/pwned\n",
		goodConfig + "\nfrontend x\n    bind 127.0.0.1:8090,/etc/cron.d/pwned\n",
		goodConfig + "\nfrontend x\n    bind uxst@/etc/cron.d/pwned\n",
		goodConfig + "\nfrontend x\n    bind stream+unix@/etc/cron.d/pwned\n",
		goodConfig + "\nfrontend x\n    bind stream+/etc/cron.d/pwned\n",
		goodConfig + "\nfrontend x\n    bind abnsz@name\n",
		goodConfig + "\nfrontend x\n    bind rhttp@server\n",
		goodConfig + "\nlog-forward x\n    dgram-bind uxdg@/etc/cron.d/pwned\n",
		goodConfig + "\npeers x\n    peer ha-local unix@/etc/cron.d/pwned\n",
		goodConfig + "\npeers x\n    server ha-local /etc/cron.d/pwned\n",
		// Other directives that open or create a file.
		goodConfig + "\nring r\n    backing-file /etc/cron.d/ring\n",
		goodConfig + "\nfrontend x\n    filter spoe engine e config /etc/shadow\n",
		goodConfig + "\nfrontend x\n    bind 127.0.0.1:8443 ssl crt /etc/haproxy/certs/a.pem tls-ticket-keys /etc/shadow\n",
		goodConfig + "\nfrontend x\n    bind 127.0.0.1:8443 ssl crt /etc/haproxy/certs/a.pem ca-verify-file /etc/shadow\n",
		goodConfig + "\nacme x\n    account-key /etc/cron.d/key\n",
		// A header value is text, but not the expression in it, nor the rest of the rule.
		goodConfig + "\nfrontend x\n    http-response set-header X-A \"%{+Q}[hdr(host),map_str(/etc/shadow)]\"\n",
		goodConfig + "\nfrontend x\n    http-response set-header X-A b if { hdr(host) -f /etc/shadow }\n",
		goodConfig + "\nfrontend x\n    http-response set-header X-A \"$HAPROXY_ADMIN_PROXY_SECRET\"\n",
		goodConfig + "\nfrontend x\n    http-response set-header X-A \"${HOME}\"\n",
		strings.Replace(goodConfig, "user haproxy", "user root\n    user haproxy", 1),
		strings.Replace(goodConfig, "    chroot", "    ca-base /etc/easy-ha-proxy\n    chroot", 1),
	}
	for _, cfg := range attacks {
		if err := enforceConfigPolicy([]byte(cfg)); err == nil {
			t.Errorf("accepted attack config:\n%s", cfg)
		}
	}
}

// What HAProxy takes as plain text is not a variable and not a file. A refused
// line would stop every later change from the panel, whatever it is about.
func TestConfigPolicyLeavesTextAlone(t *testing.T) {
	legit := goodConfig + `
frontend fe2
    bind ipv4@*:443,ipv6@:::443 ssl crt /etc/haproxy/certs
    bind 192.0.2.1:9000,[2001:db8::1]:9000,:9001
    bind quic4@:443 ssl crt /etc/haproxy/certs
    bind uxst@/run/haproxy/extra.sock
    acl php path_reg \.php$
    acl traversal path_sub ../
    acl either path_reg ^/(a|b)$name
    http-response set-header X-A "../login"
    http-response set-header X-A "/a/../b"
    http-response set-header X-A "crt"
    http-response add-header X-A -f
    http-response set-header X-A errorfile if { path /x }
    http-response set-header X-A "see map(x)"
    http-response set-header X-A "price \$USD # not a comment"
    http-request replace-value X-A file crt

peers cluster
    peer ha-local 127.0.0.1:10240
    peer other 192.0.2.7:10240

backend b
    filter compression
    server s1 192.0.2.8:80

userlist stats-auth
    # a comment that ends with a backslash \
    user one password $6$saltsalt$abc/def.ghi
    user two password $5$rounds=5000$saltsalt$abc
`
	for _, cfg := range []string{legit, strings.ReplaceAll(legit, "\n", "\r\n")} {
		if err := enforceConfigPolicy([]byte(cfg)); err != nil {
			t.Fatalf("plain text refused: %v", err)
		}
	}
	err := enforceConfigPolicy([]byte(goodConfig + "\nbackend be_shop\n    errorfile 503 /etc/shadow\n"))
	if want := "HAProxy errorfile must stay under /etc/haproxy (in 'backend be_shop')"; err == nil || err.Error() != want {
		t.Fatalf("want %q, got %v", want, err)
	}
}

// The vectors follow parse_line() in HAProxy's src/tools.c.
func TestPolicyTokensFollowHAProxy(t *testing.T) {
	for line, want := range map[string][]string{
		`a b#c d`:             {"a", "b"},
		`a "b#c" 'd#e' f\#g`:  {"a", "b#c", "d#e", "f#g"},
		`a b$c ${d} '$e' $`:   {"a", "b$c", "${d}", "$e", "$"},
		`a "\$b" \$c '\$d'`:   {"a", "$b", `\$c`, `\$d`},
		`a \. \1 "\d" \\ \ b`: {"a", `\.`, `\1`, `\d`, `\`, " b"},
		`a \x2fb "\x2f" '\x'`: {"a", "/b", "/", `\x`},
		`a "it's" 'a "b"' ""`: {"a", "it's", `a "b"`, ""},
		`a \" \' "\""`:        {"a", `"`, "'", `"`},
	} {
		got, err := haproxyPolicyTokens(line)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %q, %v; want %q", line, got, err, want)
		}
	}
	for _, line := range []string{`a "$b"`, `a "x${b}"`, `a "^b$"`, `a "b`, `a 'b`, `a \xzz`, `a \x2`, `a \x00`, `a \`} {
		if got, err := haproxyPolicyTokens(line); err == nil {
			t.Errorf("accepted %s as %q", line, got)
		}
	}
}

// The policy must accept the configuration the template actually renders, or
// every panel config save would break.
func TestConfigPolicyAcceptsTheRenderedTemplate(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(file), "..", "..", "..", "..")
	dir := filepath.Join(root, "ansible", "roles", "haproxy", "templates")
	if _, err := os.Stat(filepath.Join(dir, "haproxy.cfg.j2")); err != nil {
		t.Skip("haproxy.cfg.j2 not found")
	}
	env := jinja.NewEnvironment(func(name string) (string, error) {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		return string(raw), err
	})
	env.Autoescape = false
	env.TrimBlocks = true
	env.LstripBlocks = true
	jinja.AddAnsibleFilters(env)
	env.Filters["regex_replace"] = jinja.RegexReplaceFilter
	env.Filters["combine"] = jinja.CombineFilter
	rendered, err := env.Render("haproxy.cfg.j2", map[string]any{
		"sites": []any{map[string]any{
			"name": "site", "domain": "site.example.test", "backend_ip": "127.0.0.1", "backend_port": 8080,
			"max_req_rate": int64(3), "rate_ban": true,
			"add_headers": map[string]any{"X-Price": "5 $USD or $5", "X-Back": "../login", "X-Number": int64(7)},
		}},
		"admin_domain": "ha.example.test", "admin_password": "$6$saltsalt$abc/def.ghi",
		"tcp_proxies": []any{}, "ansible_processor_vcpus": int64(1),
	})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if !strings.Contains(rendered, "file /etc/haproxy/errors/default-favicon.ico") {
		t.Fatal("the template fixture did not render the default favicon rule")
	}
	for _, want := range []string{
		`http-response set-header X-Price "5 \$USD or \$5"`, // HAProxy sends it without the backslashes
		`http-response set-header X-Back "../login"`,
		`http-response set-header X-Number "7"`,
		"user admin password $6$saltsalt$abc/def.ghi",
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("the rendered config lacks: %s", want)
		}
	}
	if err := enforceConfigPolicy([]byte(rendered)); err != nil {
		t.Fatalf("the rendered template config is refused by the policy: %v", err)
	}
}

// Lua splits package.path on ";": a value under /etc/haproxy/lua may not
// carry another directory along, or a module from it would run as root
// during the configuration check.
func TestLuaSearchPathPolicy(t *testing.T) {
	withPaths := func(paths ...string) string {
		lines := ""
		for _, p := range paths {
			lines += "    lua-prepend-path " + p + "\n"
		}
		return strings.Replace(goodConfig, "    chroot", lines+"    lua-load /etc/haproxy/lua/auth-request.lua\n    chroot", 1)
	}
	if err := enforceConfigPolicy([]byte(withPaths("/etc/haproxy/lua/?/http.lua", "/etc/haproxy/lua/?.lua"))); err != nil {
		t.Fatalf("the template's own paths refused: %v", err)
	}
	for _, p := range []string{
		"/etc/haproxy/lua/none/?.lua;/tmp/?.lua",
		"/etc/haproxy/lua/x/../../../tmp/?.lua",
		"/etc/haproxy/lua/other/?.lua",
		`"/etc/haproxy/lua/?.lua;/var/tmp/?.lua"`,
	} {
		if err := enforceConfigPolicy([]byte(withPaths(p))); err == nil {
			t.Errorf("accepted %s", p)
		}
	}
}

func TestLineHasIP(t *testing.T) {
	if !lineHasIP("from 203.0.113.1:443", "203.0.113.1") || lineHasIP("from 203.0.113.10", "203.0.113.1") ||
		lineHasIP("x1.203.0.113.1", "203.0.113.1") || !lineHasIP("203.0.113.1", "203.0.113.1") {
		t.Fatal("address boundaries")
	}
}

func TestIPCanonical(t *testing.T) {
	for in, want := range map[string]string{"10.0.0.1/8": "10.0.0.0/8", "192.168.1.7/255.255.255.0": "192.168.1.0/24",
		"2001:db8::1/32": "2001:db8::/32"} {
		if got, err := pyIPNetwork(in); err != nil || got != want {
			t.Fatalf("%s: %s %v", in, got, err)
		}
	}
	if _, err := pyIPNetwork("10.0.0.0/33"); err == nil {
		t.Fatal("bad prefix accepted")
	}
	got, err := canonicalAdminAllowlistEntries([]any{" 10.0.0.1/8 ", "", "10.0.0.0/8", "192.0.2.1"})
	if err != nil || strings.Join(got, ",") != "10.0.0.0/8,192.0.2.1" {
		t.Fatalf("allow list: %v %v", got, err)
	}
}

func TestCanonicalGeoIPSelection(t *testing.T) {
	sel := map[string]any{"version": 1, "countries": []any{"DE", "RU"}, "access_filter_enabled": true}
	want := "{\n  \"access_filter_enabled\": true,\n  \"countries\": [\n    \"DE\",\n    \"RU\"\n  ],\n  \"version\": 1\n}\n"
	if got := string(canonicalConfigGeoIPSelection(sel)); got != want {
		t.Fatalf("selection:\n%s", got)
	}
	empty := map[string]any{"version": 1, "countries": []any{}, "access_filter_enabled": false}
	if got := string(canonicalConfigGeoIPSelection(empty)); got != "{\n  \"access_filter_enabled\": false,\n  \"countries\": [],\n  \"version\": 1\n}\n" {
		t.Fatalf("empty selection:\n%s", got)
	}
}

// The updater and the installer's GeoIP stage write selection.json through
// tools.SelectionJSON; a transaction must produce the same bytes, or the next
// update sees a change and rebuilds the GeoIP release.
func TestCanonicalGeoIPSelectionMatchesTheUpdater(t *testing.T) {
	for _, tc := range []struct {
		countries []string
		enabled   bool
	}{{[]string{}, false}, {[]string{"FR"}, false}, {[]string{"DE", "RU", "US"}, true}} {
		sel := map[string]any{"version": 1, "countries": stringsToAny(tc.countries), "access_filter_enabled": tc.enabled}
		if got, want := string(canonicalConfigGeoIPSelection(sel)), string(tools.SelectionJSON(tc.countries, tc.enabled)); got != want {
			t.Errorf("%v %v:\ncontrold %q\nupdater  %q", tc.countries, tc.enabled, got, want)
		}
	}
}

func TestSortLogLines(t *testing.T) {
	d := &Daemon{Opts: Options{LogTimeOrder: "asc"}}
	got, err := d.sortLogLinesByTime([]string{"2026-01-01T10:00:02+00:00 b", "no stamp", "2026-01-01T10:00:01+00:00 a"})
	if err != nil || strings.Join(got, "|") != "2026-01-01T10:00:01+00:00 a|2026-01-01T10:00:02+00:00 b|no stamp" {
		t.Fatalf("%v %v", got, err)
	}
	if _, err := d.sortLogLinesByTime([]string{"2026-01-01T10:00:02+00:00 b", "2026-01-01T10:00:01 a"}); err == nil {
		t.Fatal("naive and aware stamps compared")
	}
}

func TestTransactionStateRoundTrip(t *testing.T) {
	dir := t.TempDir()
	d := NewDaemon(Options{ConfigTransactionDir: filepath.Join(dir, "guard"), MaxTransactionStateBytes: 1 << 20})
	state := map[string]any{"version": 1, "transaction_id": "abc", "state": "pending_confirmation", "deadline_epoch": 1.5,
		"note": "é"}
	if err := d.persistConfigTransaction(state); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "guard", "transaction.json"))
	if !strings.Contains(string(raw), "\"note\":\"\\"+"u00e9\"") || strings.Contains(string(raw), " ") {
		t.Fatalf("state is not compact ASCII JSON: %s", raw)
	}
	loaded, err := d.loadConfigTransaction()
	if err != nil || loaded["transaction_id"] != "abc" {
		t.Fatalf("load: %v %v", loaded, err)
	}
	status := d.sanitizedStatus(loaded)
	if status["pending"] != true || status["ok"] != true || status["remaining_seconds"] != 0 {
		t.Fatalf("status: %v", status)
	}
}

func TestTLSPathPolicyRequiresAnAbsoluteFileName(t *testing.T) {
	for _, option := range []string{"crt", "ca-file", "crl-file", "issuers-chain-path"} {
		if err := policyFilePaths("frontend", "bind", []string{"bind", "127.0.0.1:8443", option, "test.pem"}, ""); err == nil {
			t.Fatalf("accepted a relative %s path", option)
		}
	}
	if err := policyFilePaths("backend", "default-server", []string{"default-server", "ca-file", "/etc/haproxy/ca/test.pem"}, ""); err != nil {
		t.Fatal(err)
	}
}
