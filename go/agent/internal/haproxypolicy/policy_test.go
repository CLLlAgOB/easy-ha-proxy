package haproxypolicy

import (
	"reflect"
	"testing"
)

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
		got, err := Tokens(line)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %q, %v; want %q", line, got, err, want)
		}
	}
	for _, line := range []string{`a "$b"`, `a "x${b}"`, `a "^b$"`, `a "b`, `a 'b`, `a \xzz`, `a \x2`, `a \x00`, `a \`} {
		if got, err := Tokens(line); err == nil {
			t.Errorf("accepted %s as %q", line, got)
		}
	}
}

func TestTLSPathPolicyRequiresAnAbsoluteFileName(t *testing.T) {
	for _, option := range []string{"crt", "ca-file", "crl-file", "issuers-chain-path"} {
		if err := policyFilePaths("frontend", "frontend example", "bind", []string{"bind", "127.0.0.1:8443", option, "test.pem"}, "", Options{}); err == nil {
			t.Fatalf("accepted a relative %s path", option)
		}
	}
	if err := policyFilePaths("backend", "backend example", "default-server", []string{"default-server", "ca-file", "/etc/haproxy/ca/test.pem"}, "", Options{}); err != nil {
		t.Fatal(err)
	}
}

func TestSharedPathShieldRequiresTheCompatibilityBlock(t *testing.T) {
	const base = "global\n    user haproxy\n    group haproxy\n    chroot /var/lib/haproxy\n"
	const load = "    lua-load /etc/haproxy/lua/path-shield.lua\n"
	const oldHAProxy = "    .if !version_atleast(2.8.0)\n"
	const end = "    .endif\n"
	if err := ValidateWithOptions([]byte(base+oldHAProxy+load+end), Options{}); err != nil {
		t.Fatal(err)
	}
	if err := ValidateWithOptions([]byte(base+load), Options{}); err == nil {
		t.Fatal("accepted a shared path-shield loader outside its compatibility block")
	}
	const perThread = "    lua-load-per-thread /etc/haproxy/lua/path-shield.lua\n"
	const newHAProxy = "    .if version_atleast(2.8.0)\n"
	if err := ValidateWithOptions([]byte(base+newHAProxy+perThread+end), Options{}); err != nil {
		t.Fatal(err)
	}
	// Pre-alpha.16 configs load the per-thread shield standalone; guarded
	// rollbacks must still accept them.
	if err := ValidateWithOptions([]byte(base+perThread), Options{}); err != nil {
		t.Fatalf("rejected standalone pre-alpha.16 per-thread path-shield loader: %v", err)
	}
	if err := ValidateWithOptions([]byte(base+oldHAProxy+perThread+end), Options{}); err == nil {
		t.Fatal("accepted per-thread path-shield loader inside old-HAProxy compatibility block")
	}
	const evilPerThread = "    lua-load-per-thread /tmp/evil.lua\n"
	if err := ValidateWithOptions([]byte(base+evilPerThread), Options{}); err == nil {
		t.Fatal("accepted unapproved standalone lua-load-per-thread entry point")
	}
	if err := ValidateWithOptions([]byte(base+newHAProxy+evilPerThread+end), Options{}); err == nil {
		t.Fatal("accepted unapproved lua-load-per-thread entry point inside compatibility block")
	}
}

func TestOperatorConfiguredPublicListsAreAllowedWhileSecretsStayBlocked(t *testing.T) {
	opts := Options{
		AllowedListFiles: []string{
			"/etc/haproxy/custom/whitelist.ip",
			"/etc/haproxy/custom/admin.allow",
			"/etc/haproxy/custom/whitelist.geo",
			"/etc/haproxy/easy-ha-proxy.env",
			"/etc/haproxy/certs/site.pem",
		},
		GeoIPDir: "/etc/haproxy/custom-geoip",
		MTLSDir:  "/etc/haproxy/custom-mtls",
	}
	for _, allowed := range []string{
		"/etc/haproxy/custom/whitelist.ip",
		"/etc/haproxy/custom/admin.allow",
		"/etc/haproxy/custom/whitelist.geo",
		"/etc/haproxy/custom-geoip/current/allowed.geo",
		"/etc/haproxy/custom-geoip/current/US.cidr",
		"/etc/haproxy/custom-mtls/revoked.list",
		"/etc/haproxy/custom-mtls/issuers-corp.list",
	} {
		if err := policyFilePaths("frontend", "frontend example", "acl", []string{"acl", "x", "src", "-f", allowed}, "", opts); err != nil {
			t.Fatalf("rejected configured public list %s: %v", allowed, err)
		}
	}
	for _, blocked := range []string{
		"/etc/haproxy/easy-ha-proxy.env",
		"/etc/haproxy/certs/site.pem",
		"/etc/haproxy/ca/internal/ca.key",
		"/etc/haproxy/custom-mtls/clients.pem",
		"/etc/haproxy/custom-mtls/guardd-shield-paths.lst",
		"/etc/shadow",
	} {
		if err := policyFilePaths("frontend", "frontend example", "acl", []string{"acl", "x", "src", "-f", blocked}, "", opts); err == nil {
			t.Fatalf("accepted forbidden path %s", blocked)
		}
	}
}

func TestPrivateMTLSBind(t *testing.T) {
	parts := []string{"bind", "unix@/var/lib/haproxy/mtls-12.sock", "mode", "0600", "user", "haproxy", "ssl", "ca-file", "/etc/haproxy/mtls/trust-office.pem"}
	if err := policyFilePaths("frontend", "frontend fe_https", "bind", parts, "", Options{}); err != nil {
		t.Fatal(err)
	}
	withDuplicateMode := append(append([]string(nil), parts...), "mode", "0666")
	if err := policyFilePaths("frontend", "frontend fe_https", "bind", withDuplicateMode, "", Options{}); err == nil {
		t.Fatal("accepted repeated socket ownership permissions")
	}
	for i, value := range map[int]string{1: "unix@/other/directory/mtls-12.sock", 3: "0666", 8: "/etc/haproxy/mtls/alternate.pem"} {
		bind := append([]string(nil), parts...)
		bind[i] = value
		if err := policyFilePaths("frontend", "frontend fe_https", "bind", bind, "", Options{}); err == nil {
			t.Errorf("accepted an unapproved mTLS bind value at position %d", i)
		}
	}
}
