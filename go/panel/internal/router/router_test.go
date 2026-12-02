package router

import (
	"slices"
	"testing"
)

func TestRouterStaticAndDynamicDispatch(t *testing.T) {
	rt := NewRouter(Routes())
	if len(rt.static) < 150 {
		t.Fatalf("expected static index to cover most routes, got %d", len(rt.static))
	}
	if len(rt.dynamic) == 0 || len(rt.dynamic) > 40 {
		t.Fatalf("unexpected dynamic rule count: %d", len(rt.dynamic))
	}

	// Static route matches in O(1).
	m := rt.Match("GET", "/api/health/status")
	if m.Endpoint != "routes.api_health_status" {
		t.Fatalf("static match failed: %+v", m)
	}
	// Dynamic route extracts argument.
	m = rt.Match("GET", "/haproxy/sites/example/edit")
	if m.Endpoint != "routes.haproxy_site_edit" || m.Args["name"] != "example" {
		t.Fatalf("dynamic match failed: %+v", m)
	}
	// Strict-slashes redirect for static trailing-slash rule.
	m = rt.Match("GET", "/system/backups")
	if m.Redirect != "/system/backups/" {
		t.Fatalf("expected strict-slash redirect to /system/backups/, got %+v", m)
	}
	// Wrong method returns Allowed list (405 / OPTIONS).
	m = rt.Match("DELETE", "/api/unban")
	if m.Endpoint != "" || !slices.Contains(m.Allowed, "POST") {
		t.Fatalf("expected POST in Allowed for /api/unban, got %+v", m)
	}
}
