package app

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"testing"

	"easy-ha-proxy/panel/internal/config"
	"easy-ha-proxy/panel/internal/i18n"
	"easy-ha-proxy/panel/internal/security"
)

func TestRouterStaticAndDynamicDispatch(t *testing.T) {
	rt := NewRouter(flaskRules)
	if len(rt.static) < 150 {
		t.Fatalf("expected static index to cover most routes, got %d", len(rt.static))
	}
	if len(rt.dynamic) == 0 || len(rt.dynamic) > 40 {
		t.Fatalf("unexpected dynamic rule count: %d", len(rt.dynamic))
	}

	// Static route matches in O(1).
	m := rt.Match("GET", "/api/health/status")
	if m.Rule == nil || m.Rule.endpoint != "routes.api_health_status" {
		t.Fatalf("static match failed: %+v", m)
	}
	// Dynamic route extracts argument.
	m = rt.Match("GET", "/haproxy/sites/example/edit")
	if m.Rule == nil || m.Rule.endpoint != "routes.haproxy_site_edit" || m.Args["name"] != "example" {
		t.Fatalf("dynamic match failed: %+v", m)
	}
	// Strict-slashes redirect for static trailing-slash rule.
	m = rt.Match("GET", "/system/backups")
	if m.Redirect != "/system/backups/" {
		t.Fatalf("expected strict-slash redirect to /system/backups/, got %+v", m)
	}
	// Wrong method returns Allowed list (405 / OPTIONS).
	m = rt.Match("DELETE", "/api/unban")
	if m.Rule != nil || !slices.Contains(m.Allowed, "POST") {
		t.Fatalf("expected POST in Allowed for /api/unban, got %+v", m)
	}
}

// adminAllowedPostEndpoints is the complete, explicit allowlist of POST
// endpoints that regular (non-superadmin) admins may invoke. Every other POST
// endpoint in flaskRules MUST reject a regular admin with 403 Forbidden.
var adminAllowedPostEndpoints = map[string]bool{
	"routes.api_country_batch":    true, // read-only GeoIP batch lookup
	"set_language":                true, // per-browser language cookie
	"routes.api_alerts_quieten":   true, // operational alert mute by admin
	"routes.api_alerts_dismiss":   true, // operational alert dismiss by admin
	"routes.api_alerts_mail_retry": true, // operational mail retry by admin
}

var sampleRuleArgRe = regexp.MustCompile(`<(?:[a-z]+:)?([a-z_][a-z0-9_]*)>`)

func TestAllMutatingRoutesEnforceSuperadminRBAC(t *testing.T) {
	cfg := &config.Config{
		ProxySecret:   "test-proxy-secret",
		SecretKey:     "test-signing-key",
		SessionSecure: false,
	}
	cat, _ := i18n.LoadDir("", "en")
	application := New(cfg, cat, t.TempDir())
	boundary := security.NewBoundary(cfg.ProxySecret, cfg.SecretKey, cfg.SessionSecure, cat.TranslateRequest)
	handler := boundary.Wrap(application)

	// Mint a valid session cookie + CSRF token for a regular (non-superadmin) admin.
	sid := "0123456789abcdef0123456789abcdef0123456789abcdef"
	cookie := boundary.MakeSessionCookieForUser(sid, "alice")
	csrf := boundary.CSRFTokenForSessionUser(sid, "alice")

	seenAllowed := map[string]bool{}
	checkedSuperadmin := 0
	for _, r := range flaskRules {
		if !slices.Contains(r.methods, http.MethodPost) {
			continue
		}
		if adminAllowedPostEndpoints[r.endpoint] {
			seenAllowed[r.endpoint] = true
			continue
		}
		checkedSuperadmin++
		samplePath := sampleRuleArgRe.ReplaceAllString(r.rule, "sample")
		req := httptest.NewRequest(http.MethodPost, samplePath, bytes.NewBufferString(`{}`))
		req.Header.Set(security.ProxySecretHeader, cfg.ProxySecret)
		req.Header.Set("Remote-User", "alice")
		req.Header.Set("Remote-Groups", "admins")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(security.CSRFHeaderPrimary, csrf)
		req.AddCookie(cookie)

		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("POST %s (%s) returned %d for regular admin; want 403 Forbidden (body=%q)",
				samplePath, r.endpoint, rec.Code, rec.Body.String())
		}
	}

	if checkedSuperadmin < 80 {
		t.Fatalf("expected at least 80 superadmin POST endpoints checked, got %d", checkedSuperadmin)
	}
	for ep := range adminAllowedPostEndpoints {
		if !seenAllowed[ep] {
			t.Errorf("stale endpoint in adminAllowedPostEndpoints: %s", ep)
		}
	}
}
