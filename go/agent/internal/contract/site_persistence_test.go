package contract

import (
	"regexp"
	"strings"
	"testing"
)

func persistenceBackend(t *testing.T, settings map[string]any) string {
	t.Helper()
	site := map[string]any{"name": "shop", "domain": "shop.example.test", "balance": "leastconn", "servers": []any{
		map[string]any{"name": "a", "host": "192.0.2.10", "port": 80}, map[string]any{"name": "b", "host": "192.0.2.11", "port": 80}}}
	for k, v := range settings {
		site[k] = v
	}
	out := extraDomainsHAProxyWith(t, map[string]any{"sites": []any{site}})
	_, backend, found := strings.Cut(out, "\nbackend be_shop\n")
	if !found {
		t.Fatal("the site has no backend")
	}
	if end := regexp.MustCompile(`(?m)^(backend|frontend|listen) `).FindStringIndex(backend); end != nil {
		backend = backend[:end[0]]
	}
	return backend
}

// The page offers three kinds of persistence; each has to reach HAProxy with
// either kind of health check.
func TestSitePersistenceReachesHAProxy(t *testing.T) {
	for _, tcpCheck := range []bool{false, true} {
		cookie := persistenceBackend(t, map[string]any{"sticky": "cookie", "cookie_name": "NODE", "tcp_check": tcpCheck})
		if !strings.Contains(cookie, "\n    cookie NODE insert nocache\n") || !strings.Contains(cookie, "server a 192.0.2.10:80 weight 100 check cookie a\n") ||
			!strings.Contains(cookie, "    balance leastconn\n") {
			t.Errorf("tcp_check=%v, cookie:\n%s", tcpCheck, cookie)
		}
		for _, name := range []string{"source", "ip"} {
			source := persistenceBackend(t, map[string]any{"sticky": name, "tcp_check": tcpCheck})
			if !strings.Contains(source, "    balance source\n    hash-type consistent\n") || strings.Count(source, "balance ") != 1 || strings.Contains(source, "cookie") {
				t.Errorf("tcp_check=%v, %s:\n%s", tcpCheck, name, source)
			}
		}
		none := persistenceBackend(t, map[string]any{"sticky": "none", "tcp_check": tcpCheck})
		if !strings.Contains(none, "    balance leastconn\n") || strings.Contains(none, "hash-type") || strings.Contains(none, "cookie") {
			t.Errorf("tcp_check=%v, none:\n%s", tcpCheck, none)
		}
	}
}
