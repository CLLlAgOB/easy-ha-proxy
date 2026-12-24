package contract

import (
	"strings"
	"testing"
)

// HAProxy 2.6 of Debian 12 accepts "Host: a,b": the host ACLs match either
// name while Authelia is asked about the last one, so a protected site was
// served under an open site's rule. Both HTTP frontends refuse such a request
// before anything decides by the name. The package smoke sends one to a real
// HAProxy of every supported distribution.
func TestAHostHeaderNamingTwoSitesIsRefusedFirst(t *testing.T) {
	const rule = "    http-request deny status 400 if { req.fhdr(host) -m sub , } || { req.fhdr_cnt(host) gt 1 }\n"
	rendered := extraDomainsHAProxyWith(t, map[string]any{"enable_http80": true})
	for _, frontend := range []string{"\nfrontend fe_https\n", "\nfrontend fe_http80\n"} {
		_, section, ok := strings.Cut(rendered, frontend)
		if !ok {
			t.Fatalf("no %s", strings.TrimSpace(frontend))
		}
		if end := strings.Index(section, "\nbackend "); end >= 0 {
			section = section[:end]
		}
		before, after, ok := strings.Cut(section, rule)
		if !ok {
			t.Errorf("%s does not refuse a Host header with two names", strings.TrimSpace(frontend))
			continue
		}
		if !strings.Contains(before, "deny status 429 if { sc0_http_req_rate(") {
			t.Errorf("%s refuses before the request ceiling counts", strings.TrimSpace(frontend))
		}
		for _, line := range strings.Split(before, "\n") {
			line = strings.TrimSpace(line)
			decides := strings.HasPrefix(line, "acl ") && strings.Contains(line, "hdr(host)") ||
				strings.HasPrefix(line, "use_backend") || strings.HasPrefix(line, "http-request redirect")
			if decides {
				t.Errorf("%s decides by the name before the check: %s", strings.TrimSpace(frontend), line)
			}
		}
		if !strings.Contains(after, "hdr(host) -i ") {
			t.Errorf("%s: no host ACL after the check; update this test", strings.TrimSpace(frontend))
		}
	}
}
