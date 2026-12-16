package app

import (
	"context"
	"easy-ha-proxy/panel/internal/haproxy"
	"easy-ha-proxy/panel/internal/pycompat"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"easy-ha-proxy/panel/internal/security"
)

const (
	accessSite    = "{name: app.example.test, domain: app.example.test, backend_ip: 192.0.2.1, backend_port: 80"
	accessSignIn  = accessSite + ", authelia_enabled: true"
	groupRule     = "- domain: app.example.test\n  policy: two_factor\n  subject: ['group:finance', 'group:audit']\n"
	plainTwoRule  = "- domain: app.example.test\n  policy: two_factor\n"
	wildcardRule  = "- domain: '*.example.test'\n  policy: two_factor\n"
	accessBaseYML = "root_domain: example.test\nsite_defaults: {}\n"
)

// A simple save changes the sign-in only when asked to, and never loses what
// the simple page does not show.
func TestSimpleSaveKeepsTheSignInRule(t *testing.T) {
	port := []any{"host", "192.0.2.1", "port", int64(81)}
	with := func(extra ...any) *pycompat.Map {
		return pycompat.NewMap(append(append([]any{}, port...), extra...)...)
	}
	both := []string{"audit", "finance"}
	for _, tc := range []struct {
		name, vars, site, rules string
		payload                 *pycompat.Map
		policy                  string
		groups                  []string
		signIn                  bool
		writes                  int
	}{
		{name: "a port change keeps the groups", site: accessSignIn + "}", rules: groupRule,
			payload: with("access", "signin", "two_factor", true), policy: "two_factor", groups: both, signIn: true},
		{name: "a level change keeps the groups", site: accessSignIn + "}", rules: groupRule,
			payload: with("access", "signin", "two_factor", false), policy: "one_factor", groups: both, signIn: true, writes: 1},
		{name: "no level keeps the level", site: accessSignIn + "}", rules: groupRule,
			payload: with("access", "signin"), policy: "two_factor", groups: both, signIn: true},
		{name: "no access keeps the site closed", site: accessSignIn + "}", rules: plainTwoRule,
			payload: with(), policy: "two_factor", signIn: true},
		{name: "a level without access changes the level", site: accessSignIn + "}", rules: plainTwoRule,
			payload: pycompat.NewMap("two_factor", false), policy: "one_factor", signIn: true, writes: 1},
		{name: "an address list keeps the second factor", site: accessSignIn + ", allow_ips: [192.0.2.0/24]}", rules: plainTwoRule,
			payload: with("access", "signin", "two_factor", false), policy: "two_factor", signIn: true},
		{name: "an address list keeps the sign-in", site: accessSignIn + ", allow_ips: [192.0.2.0/24]}", rules: plainTwoRule,
			payload: with("access", "everyone"), policy: "two_factor", signIn: true},
		{name: "a hand-written rule, no access", site: accessSignIn + "}", rules: wildcardRule,
			payload: with(), policy: "two_factor", signIn: true},
		{name: "a hand-written rule, asked to open", site: accessSignIn + "}", rules: wildcardRule,
			payload: with("access", "everyone", "two_factor", false), policy: "two_factor", signIn: true},
		{name: "a missing rule is added", site: accessSignIn + "}", rules: "[]\n",
			payload: with("access", "signin", "two_factor", true), policy: "two_factor", signIn: true, writes: 1},
		{name: "a missing rule is not guessed", site: accessSignIn + "}", rules: "[]\n", payload: with(), signIn: true},
		{name: "closing keeps the groups of a rule already there", site: accessSite + "}", rules: groupRule,
			payload: with("access", "signin"), policy: "two_factor", groups: both, signIn: true},
		{name: "opening is still possible", site: accessSignIn + "}", rules: groupRule,
			payload: with("access", "everyone", "two_factor", false), writes: 1},
		{name: "Authelia off: a port change still works", vars: "authelia_enabled: false\n", site: accessSignIn + "}",
			rules: plainTwoRule, payload: with("access", "signin", "two_factor", true), policy: "two_factor", signIn: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			simpleFixture(t, accessBaseYML+tc.vars, "sites:\n- "+tc.site+"\n")
			f := newLoginFixture(t, tc.rules, "example.test")
			_, raw, _, err := testDeps.sitesService().SiteRawAndEffective("app.example.test")
			if err != nil || raw == nil {
				t.Fatal(err)
			}
			req, msg := parseSimpleSiteFixture(tc.payload, false)
			if msg != "" {
				t.Fatal(msg)
			}
			ok, msg, _, _, err := testDeps.simpleUpdateSite(testDeps.NewOp(), "app.example.test", req, haproxy.EntryRevision(raw))
			if err != nil || !ok {
				t.Fatalf("update: %v %s", err, msg)
			}
			_, saved, _, _ := testDeps.sitesService().SiteRawAndEffective("app.example.test")
			if got := truthy(saved.Value("authelia_enabled")); got != tc.signIn {
				t.Errorf("authelia_enabled = %v, want %v", got, tc.signIn)
			}
			if tc.payload.Value("port") != nil && saved.Value("backend_port") != int64(81) {
				t.Errorf("the port was not changed: %v", saved)
			}
			rule := analyzeSiteLogin(f.ruleList(t), []string{"app.example.test"})
			groups := append([]string{}, rule.Groups...)
			want := append([]string{}, tc.groups...)
			if rule.Policy != tc.policy || !sameNameSet(groups, want) {
				t.Errorf("rule: policy %q groups %v, want %q %v", rule.Policy, groups, tc.policy, want)
			}
			if len(f.saved) != tc.writes || f.restarts != tc.writes {
				t.Errorf("rule writes %d, restarts %d, want %d", len(f.saved), f.restarts, tc.writes)
			}
		})
	}
}

func TestSimpleSaveLeavesAnUnreadableRuleAlone(t *testing.T) {
	for name, payload := range map[string]*pycompat.Map{
		"open":  pycompat.NewMap("access", "everyone", "two_factor", false),
		"level": pycompat.NewMap("access", "signin", "two_factor", false),
	} {
		t.Run(name, func(t *testing.T) {
			simpleFixture(t, accessBaseYML, "sites:\n- "+accessSignIn+"}\n")
			f := newLoginFixture(t, groupRule, "example.test")
			testDeps.autheliaLoadRulesYAML = func() (string, error) { return "", errors.New("configd is down") }
			_, raw, _, err := testDeps.sitesService().SiteRawAndEffective("app.example.test")
			if err != nil {
				t.Fatal(err)
			}
			payload.Set("host", "192.0.2.1")
			payload.Set("port", int64(81))
			req, msg := parseSimpleSiteFixture(payload, false)
			if msg != "" {
				t.Fatal(msg)
			}
			if ok, msg, _, _, err := testDeps.simpleUpdateSite(testDeps.NewOp(), "app.example.test", req, haproxy.EntryRevision(raw)); err != nil || !ok {
				t.Fatalf("update: %v %s", err, msg)
			}
			_, saved, _, _ := testDeps.sitesService().SiteRawAndEffective("app.example.test")
			if saved.Value("authelia_enabled") != true || saved.Value("backend_port") != int64(81) || len(f.saved) != 0 {
				t.Fatalf("saved %v, rules written %v", saved, f.saved)
			}
			if got := simpleSummary(req); strings.Contains(got, "access") || strings.Contains(got, "two_factor") {
				t.Fatalf("the audit names a change that was not made: %s", got)
			}
		})
	}
}

// The rule can become unreadable between the check and the save.
func TestSimpleSaveDoesNotRewriteARuleThatBecameUnreadable(t *testing.T) {
	simpleFixture(t, accessBaseYML, "sites:\n- "+accessSignIn+"}\n")
	f := newLoginFixture(t, groupRule, "example.test")
	reads := 0
	testDeps.autheliaLoadRulesYAML = func() (string, error) {
		if reads++; reads == 2 {
			return "", errors.New("configd is restarting")
		}
		return f.rules, nil
	}
	_, raw, _, _ := testDeps.sitesService().SiteRawAndEffective("app.example.test")
	req, _ := parseSimpleSiteFixture(pycompat.NewMap("access", "signin", "two_factor", false), false)
	ok, _, note, _, err := testDeps.simpleUpdateSite(testDeps.NewOp(), "app.example.test", req, haproxy.EntryRevision(raw))
	if err != nil || !ok || note != simpleLoginUnread || len(f.saved) != 0 {
		t.Fatalf("ok %v, note %q, written %v, %v", ok, note, f.saved, err)
	}
}

func TestSimpleCreateKeepsTheGroupsOfARuleAlreadyThere(t *testing.T) {
	simpleFixture(t, accessBaseYML, "sites: []\n")
	f := newLoginFixture(t, groupRule, "example.test")
	req, msg := parseSimpleSiteFixture(pycompat.NewMap("domain", "app.example.test", "host", "192.0.2.1", "port", int64(80),
		"access", "signin", "two_factor", true), true)
	if msg != "" {
		t.Fatal(msg)
	}
	if ok, msg, _ := testDeps.simpleCreateSite(testDeps.NewOp(), req); !ok {
		t.Fatal(msg)
	}
	if got := analyzeSiteLogin(f.ruleList(t), []string{"app.example.test"}).Groups; len(got) != 2 {
		t.Fatalf("groups: %v", got)
	}
}

func TestSimpleSignInIsRefusedOutsideTheSignInDomains(t *testing.T) {
	simpleFixture(t, accessBaseYML, "sites: []\n")
	f := newLoginFixture(t, groupRule, "example.test")
	req, msg := parseSimpleSiteFixture(pycompat.NewMap("domain", "abc.other.test", "host", "192.0.2.1", "port", int64(80),
		"access", "signin"), true)
	if msg != "" {
		t.Fatal(msg)
	}
	if ok, msg, _ := testDeps.simpleCreateSite(testDeps.NewOp(), req); ok || msg != simpleLoginUncovered {
		t.Fatalf("a site outside the sign-in domains cannot ask for sign-in: %v %q", ok, msg)
	}
	if _, raw, _, _ := testDeps.sitesService().SiteRawAndEffective("abc.other.test"); raw != nil || len(f.saved) != 0 {
		t.Fatalf("nothing is written: %v %v", raw, f.saved)
	}
	req.Access = "everyone"
	if ok, msg, _ := testDeps.simpleCreateSite(testDeps.NewOp(), req); !ok {
		t.Fatal(msg)
	}
	if testDeps.simpleSignInCovered("abc.other.test") {
		t.Fatal("the site page must not offer sign-in for it")
	}
	_, raw, _, _ := testDeps.sitesService().SiteRawAndEffective("abc.other.test")
	upd, _ := parseSimpleSiteFixture(pycompat.NewMap("access", "signin"), false)
	ok, msg, _, _, err := testDeps.simpleUpdateSite(testDeps.NewOp(), "abc.other.test", upd, haproxy.EntryRevision(raw))
	if err != nil || ok || msg != simpleLoginUncovered {
		t.Fatalf("nor can it be switched to sign-in later: %v %q %v", ok, msg, err)
	}
	if testDeps.simpleSignInCovered("app.example.test") != true {
		t.Fatal("an unknown site does not hide the choice")
	}
}

func TestSimpleRequestAccessDefaults(t *testing.T) {
	server := func(extra ...any) *pycompat.Map {
		return pycompat.NewMap(append([]any{"domain", "app.example.test", "host", "192.0.2.1", "port", int64(80)}, extra...)...)
	}
	if req, msg := parseSimpleSiteFixture(server(), true); msg != "" || req.Access != "everyone" {
		t.Fatalf("a new site is open by default: %+v %q", req, msg)
	}
	if req, msg := parseSimpleSiteFixture(server(), false); msg != "" || req.Access != "" || req.TwoFactor != nil {
		t.Fatalf("a save keeps what it leaves out: %+v %q", req, msg)
	}
	for _, bad := range []*pycompat.Map{server("two_factor", "false"), server("access", "friends")} {
		for _, create := range []bool{true, false} {
			if _, msg := parseSimpleSiteFixture(bad, create); msg == "" {
				t.Errorf("accepted %v (create %v)", bad, create)
			}
		}
	}
}

func TestSimpleGeoOfferNamesEveryCountryLetIn(t *testing.T) {
	for _, tc := range []struct {
		countries []any
		suggested string
		want      []any
	}{
		{[]any{}, "PL", []any{"PL"}},
		{[]any{"PL"}, "PL", []any{"PL"}},
		{[]any{"de", "PL", "FR"}, "PL", []any{"PL", "DE", "FR"}},
		{[]any{"DE"}, "", []any{"DE"}},
	} {
		if got := simpleGeoOffer(tc.countries, tc.suggested); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%v + %q = %v, want %v", tc.countries, tc.suggested, got, tc.want)
		}
	}
}

// The button promises "only this country" only when that is what happens.
func TestSimpleGeoPagePromisesWhatTheFilterDoes(t *testing.T) {
	savedLookup := testDeps.diagnosticLookup
	testDeps.diagnosticLookup = func(context.Context, string) ([]string, error) { return nil, errors.New("offline") }
	t.Cleanup(func() { testDeps.diagnosticLookup = savedLookup })
	const only, these = "Let in only visitors from this country", "Let in visitors from these countries"
	for _, tc := range []struct {
		vars, want, not string
		countries       []any
	}{
		{accessBaseYML, only, these, []any{}},
		{accessBaseYML + "geoip_country_codes: [DE]\n", these, only, []any{"DE"}},
	} {
		simpleFixture(t, tc.vars, "sites: []\n")
		a := testApp(t)
		a.Handle("simple.protection", func(c *Ctx) error {
			state, err := testDeps.simpleProtectionState("")
			if err != nil {
				return err
			}
			// What a gateway with a country database and a known country shows.
			geo := asMapOr(state.Value("geo"))
			geo.Set("database", true)
			geo.Set("suggested", "PL")
			geo.Set("offer", simpleGeoOffer(tc.countries, "PL"))
			return c.Render("simple_protection.html", map[string]any{"state": state})
		})
		req := httptest.NewRequest(http.MethodGet, "/haproxy/simple/protection", nil)
		id := &security.Identity{User: "alice", IsSuperadmin: true, Groups: map[string]struct{}{"admins": {}}}
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, req.WithContext(security.WithIdentity(req.Context(), id)))
		body := rec.Body.String()
		if rec.Code != 200 || !strings.Contains(body, tc.want) || strings.Contains(body, tc.not) {
			t.Fatalf("%q: status %d, wanted %q without %q", tc.vars, rec.Code, tc.want, tc.not)
		}
		if listed := strings.Contains(body, `data-countries="PL,DE"`); listed != (len(tc.countries) > 0) {
			t.Fatalf("%q: countries listed = %v", tc.vars, listed)
		}
	}
}
