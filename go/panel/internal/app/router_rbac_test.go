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
	"easy-ha-proxy/panel/internal/router"
	"easy-ha-proxy/panel/internal/security"
)

// adminAllowedPostEndpoints is the complete, explicit allowlist of POST
// endpoints that regular (non-superadmin) admins may invoke. Every other POST
// endpoint in the route table MUST reject a regular admin with 403 Forbidden.
var adminAllowedPostEndpoints = map[string]bool{
	"routes.api_country_batch":     true, // read-only GeoIP batch lookup
	"set_language":                 true, // per-browser language cookie
	"routes.api_alerts_quieten":    true, // operational alert mute by admin
	"routes.api_alerts_dismiss":    true, // operational alert dismiss by admin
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
	for _, r := range router.Routes() {
		if !slices.Contains(r.Methods, http.MethodPost) {
			continue
		}
		if adminAllowedPostEndpoints[r.Endpoint] {
			seenAllowed[r.Endpoint] = true
			continue
		}
		checkedSuperadmin++
		samplePath := sampleRuleArgRe.ReplaceAllString(r.Path, "sample")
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
				samplePath, r.Endpoint, rec.Code, rec.Body.String())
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
