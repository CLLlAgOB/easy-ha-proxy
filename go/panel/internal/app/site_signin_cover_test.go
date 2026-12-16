package app

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"easy-ha-proxy/panel/internal/haproxy"
	"easy-ha-proxy/panel/internal/pycompat"
	"easy-ha-proxy/panel/internal/security"
)

// The pages that create or rename sites refuse what Authelia's sign-in cannot
// reach, and nothing else: the handlers, not only the helpers.

const outsideGateYAML = `sites:
- name: access.example.test
  domain: access.example.test
  access_gate: true
  authelia_enabled: true
- name: old.other.test
  domain: old.other.test
  access_gate: true
  authelia_enabled: true
`

func coverServe(t *testing.T, method, path, contentType, body string) *httptest.ResponseRecorder {
	t.Helper()
	a := testApp(t)
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	id := &security.Identity{User: "alice", IsSuperadmin: true, Groups: map[string]struct{}{"admins": {}}}
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req.WithContext(security.WithIdentity(req.Context(), id)))
	return rec
}

func coverForm(t *testing.T, path string, fields url.Values) *httptest.ResponseRecorder {
	t.Helper()
	return coverServe(t, http.MethodPost, path, "application/x-www-form-urlencoded", fields.Encode())
}

func coverSite(t *testing.T, name string) map[string]any {
	t.Helper()
	_, raw, _, err := testDeps.sitesService().SiteRawAndEffective(name)
	if err != nil {
		t.Fatal(err)
	}
	if raw == nil {
		return nil
	}
	out := map[string]any{}
	for _, k := range raw.Keys() {
		out[pycompat.StrOrEmpty(k)] = raw.Value(k)
	}
	return out
}

// A quick-added site follows the site defaults even outside the sign-in
// domains: it fails closed (refuses every visitor) instead of opening up, and
// the editor, which warns about it, can still save it unchanged.
func TestQuickAddLeavesAnOutsideSiteToTheDefaults(t *testing.T) {
	simpleFixture(t, "root_domain: example.test\nsite_defaults: {authelia_enabled: true}\n", "sites: []\n")
	newLoginFixture(t, adminRules, "example.test")
	add := func(domain string) *httptest.ResponseRecorder {
		return coverForm(t, "/haproxy/sites", url.Values{"action": {"add"}, "domain": {domain},
			"backend_ip": {"192.0.2.10"}, "backend_port": {"80"}})
	}
	if rec := add("abc.other.test"); rec.Code != http.StatusFound {
		t.Fatalf("the quick add must not be a dead end: %d %s", rec.Code, rec.Body.String())
	}
	s := coverSite(t, "abc.other.test")
	if s == nil {
		t.Fatal("not created")
	}
	if _, has := s["authelia_enabled"]; has {
		t.Fatalf("the site keeps the default, it is not opened up: %v", s)
	}
	_, _, eff, _ := testDeps.sitesService().SiteRawAndEffective("abc.other.test")
	if testDeps.loginRefusal(eff, eff) != "" {
		t.Fatal("the editor must be able to save it unchanged")
	}
}

// The simple choices "Everyone" and the access page mean no sign-in, even
// where the site defaults turn Authelia on.
func TestSimpleCreateDoesNotTakeAutheliaFromTheDefaults(t *testing.T) {
	simpleFixture(t, "root_domain: example.test\nsite_defaults: {authelia_enabled: true}\n", "sites:\n"+simpleGateYAML)
	newLoginFixture(t, adminRules, "example.test")
	for _, tc := range []struct{ domain, access string }{
		{"open.other.test", "everyone"}, {"zt.other.test", "gate"}, {"open.example.test", "everyone"},
	} {
		req := &simpleSiteRequest{Domain: tc.domain, Host: "192.0.2.4", Port: 80, Access: tc.access}
		if ok, msg, _ := testDeps.simpleCreateSite(testDeps.NewOp(), req); !ok {
			t.Fatalf("%s: %s", tc.domain, msg)
		}
		_, raw, eff, _ := testDeps.sitesService().SiteRawAndEffective(tc.domain)
		if raw.Value("authelia_enabled") != false || siteLoginApplies(eff) {
			t.Fatalf("%s (%s): Authelia is off: %v", tc.domain, tc.access, raw)
		}
	}
	simpleFixture(t, accessBaseYML, "sites: []\n")
	if ok, msg, _ := testDeps.simpleCreateSite(testDeps.NewOp(), &simpleSiteRequest{Domain: "plain.example.test", Host: "192.0.2.4", Port: 80, Access: "everyone"}); !ok {
		t.Fatal(msg)
	}
	if _, raw, _, _ := testDeps.sitesService().SiteRawAndEffective("plain.example.test"); raw.Value("authelia_enabled") != nil {
		t.Fatalf("without such defaults no key is added: %v", raw)
	}
}

func TestQuickAddAndServiceSitesRefuseAnOutsideAccessPage(t *testing.T) {
	simpleFixture(t, accessBaseYML, "sites: []\n")
	newLoginFixture(t, adminRules, "example.test")
	rec := coverForm(t, "/haproxy/sites", url.Values{"action": {"add"}, "site_type": {"gate"}, "domain": {"gate.other.test"}})
	if !strings.Contains(rec.Body.String(), gateUncoveredError) || coverSite(t, "gate.other.test") != nil {
		t.Fatalf("quick add of an outside gate: %d", rec.Code)
	}
	rec = coverForm(t, "/haproxy/sites", url.Values{"action": {"add"}, "site_type": {"gate"}, "domain": {"gate.other.test/"}})
	if strings.Contains(rec.Body.String(), gateUncoveredError) {
		t.Fatal("an invalid address gets the validation error, not the sign-in refusal")
	}
	rec = coverForm(t, "/haproxy/access-sites", url.Values{"domain": {"gate.other.test"}})
	if !strings.Contains(rec.Body.String(), gateUncoveredError) || coverSite(t, "gate.other.test") != nil {
		t.Fatalf("service site page with an outside address: %d", rec.Code)
	}
}

func TestRenamingAnAccessPageKeepsItUnderASignInDomain(t *testing.T) {
	simpleFixture(t, accessBaseYML, outsideGateYAML)
	newLoginFixture(t, adminRules, "example.test")
	rename := func(name, domain string, paused string) *httptest.ResponseRecorder {
		_, raw, _, _ := testDeps.sitesService().SiteRawAndEffective(name)
		return coverForm(t, "/haproxy/sites/"+name+"/portal", url.Values{"action": {"save_identity"}, "domain": {domain},
			"paused": {paused}, "revision": {haproxy.EntryRevision(raw)}})
	}
	if rec := rename("access.example.test", "access.other.test", "false"); !strings.Contains(rec.Body.String(), gateUncoveredError) {
		t.Fatalf("an outside new address is refused: %d", rec.Code)
	}
	if s := coverSite(t, "access.example.test"); s == nil || s["domain"] != "access.example.test" {
		t.Fatalf("the gate keeps its address: %v", s)
	}
	if rec := rename("access.example.test", "ACCESS.example.test.", "false"); strings.Contains(rec.Body.String(), gateUncoveredError) {
		t.Fatal("the same address in another case is not a new one")
	}
	// A gate already outside, kept at its address (in any spelling), is not
	// held hostage.
	if rec := rename("old.other.test", "OLD.other.test.", "true"); strings.Contains(rec.Body.String(), gateUncoveredError) {
		t.Fatal("an unchanged outside gate was refused")
	}
	if s := coverSite(t, "old.other.test"); s == nil || s["paused"] != true {
		t.Fatalf("pausing it went through: %v", s)
	}
}

func TestSimpleAccessPageRefusesAnOutsideAddress(t *testing.T) {
	simpleFixture(t, accessBaseYML, "sites: []\n")
	newLoginFixture(t, adminRules, "example.test")
	rec := coverServe(t, http.MethodPost, "/api/haproxy/simple/access-page", "application/json", `{"domain":"access.other.test"}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), simpleGateUncovered) || coverSite(t, "access.other.test") != nil {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
}
