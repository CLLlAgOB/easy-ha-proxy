package app

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"easy-ha-proxy/panel/internal/security"
	"easy-ha-proxy/panel/shared/pycompat"
)

// The list says which forward was left out because its backend's name does
// not resolve, and says it of that one only.
func TestUDPPageShowsAForwardThatDoesNotRun(t *testing.T) {
	simpleFixture(t, accessBaseYML, "sites: []\n")
	a := testApp(t)
	forward := func(name string) *pycompat.Map {
		m := pycompat.NewMap()
		m.Set("name", name)
		m.Set("listen_port", "53")
		m.Set("backend_host", name+".example.com")
		m.Set("backend_port", "53")
		return m
	}
	skipped, status := pycompat.NewMap(), pycompat.NewMap()
	skipped.Set("dns", "dns.example.com")
	status.Set("ok", true)
	const mark = "Not running: the backend name does not resolve"
	for _, want := range []int{0, 1} {
		if want == 1 {
			status.Set("skipped", skipped)
		}
		a.Handle("routes.haproxy_udp_page", func(c *Ctx) error {
			return c.Render("haproxy_udp.html", map[string]any{"udp_forwards": []any{forward("wg"), forward("dns")}, "udp_status": status})
		})
		req := httptest.NewRequest(http.MethodGet, "/haproxy/udp", nil)
		id := &security.Identity{User: "alice", IsSuperadmin: true, Groups: map[string]struct{}{"admins": {}}}
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, req.WithContext(security.WithIdentity(req.Context(), id)))
		if got := strings.Count(rec.Body.String(), mark); rec.Code != 200 || got != want {
			t.Fatalf("status %d, marked %d forwards, want %d", rec.Code, got, want)
		}
	}
}
