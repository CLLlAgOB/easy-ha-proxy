package app

import (
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"

	"easy-ha-proxy/panel/shared/pycompat"
)

func draftText(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	for name, path := range map[string]string{"websites.yml": testDeps.WebsitesYAML, "vars.yml": testDeps.ConfigYAML} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		out[name] = string(raw)
	}
	return out
}

// A renamed site is rolled back, its rules are cleaned up, and the kept version
// is loaded again: its name must not go live under a weaker rule.
func TestALoadedVersionBringsItsAccessRulesAlong(t *testing.T) {
	for kind, rule := range ruleKinds {
		for _, end := range []string{"applied", "renamed too", "dropped"} {
			t.Run(kind+"/"+end, func(t *testing.T) {
				const target = "new.example.org"
				f := newLoginFixture(t, adminRules+"- {domain: '*.example.org', policy: one_factor}\n"+rule+"\n", "example.test", "example.org")
				before, after := site("app", "app.example.test", true), site("app", target, true)
				if end == "renamed too" { // known by a host name it keeps
					before, after = site("app", "app.example.test", true, "www.app.example.test"), site("other", target, true, "www.app.example.test")
				}
				useApplied(t, before)
				settled(t, before)
				applied := draftText(t)
				want, had := answers(t, f.ruleList(t), "app.example.test"), f.rules

				testDeps.SyncSiteLoginAfterSave(nil, before, after, nil)
				setSites(t, testDeps.WebsitesYAML, after)
				version := draftText(t)
				setSites(t, testDeps.WebsitesYAML, before) // the rollback
				if _, warning := testDeps.SettleSiteLoginRules(nil, false); warning != "" {
					t.Fatal(warning)
				}

				setSites(t, testDeps.WebsitesYAML, after)
				note, problem := testDeps.SyncLoadedSites(nil, applied, version)
				if note != loginLevelsNotInVersion || problem != "" {
					t.Fatalf("%q %q", note, problem)
				}
				if got := answers(t, f.ruleList(t), "app.example.test"); got != want {
					t.Errorf("the running site changed:\n%s\n%s\n%s", want, got, f.rules)
				}
				if end == "dropped" { // the apply was refused, the files are back
					setSites(t, testDeps.WebsitesYAML, before)
					testDeps.SyncLoadedSites(nil, version, applied)
					settled(t, before)
					if answers(t, f.ruleList(t), "app.example.test") != want || len(f.ruleList(t)) != len(loginRules(t, had)) {
						t.Errorf("rules left behind:\n%s", f.rules)
					}
					return
				}
				settled(t, after)
				// Rules of only some of its names cannot always be joined: closed is right then.
				closed := end == "renamed too" && !strings.Contains(answers(t, f.ruleList(t), target), "factor")
				if got := answers(t, f.ruleList(t), target); got != want && !closed {
					t.Errorf("the loaded name differs:\n%s\n%s\n%s", want, got, f.rules)
				}
			})
		}
	}
}

func TestALoadedVersionWithTheSameSitesTouchesNoRule(t *testing.T) {
	f := newLoginFixture(t, adminRules, "example.test")
	app := site("app", "app.example.test", true)
	useApplied(t, app)
	settled(t, app)
	from := draftText(t)
	changed := pycompat.CopyMap(app)
	changed.Set("max_req_rate", int64(5))
	setSites(t, testDeps.WebsitesYAML, changed)
	was := f.rules
	if note, problem := testDeps.SyncLoadedSites(nil, from, draftText(t)); note != "" || problem != "" || f.rules != was || f.restarts != 0 {
		t.Fatalf("%q %q, %d restarts", note, problem, f.restarts)
	}
}

// Through the page's own address: what it shows can be cleared, what it does
// not show stays.
func TestTheEditorsSaveKeepsOnlyWhatItDoesNotShow(t *testing.T) {
	simpleFixture(t, "root_domain: example.test\nsite_defaults: {}\n", `sites:
- {name: shop, domain: shop.example.test, backend_ip: 192.0.2.4, backend_port: 80, geo_disable: true, balance: leastconn, note_by_hand: stays}
`)
	rec := coverServe(t, http.MethodPost, "/haproxy/sites/save", "application/json",
		`{"original_name":"shop","site":{"name":"shop","domain":"shop.example.test","backend_ip":"192.0.2.4","backend_port":80,"geo_disable":false}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	s := coverSite(t, "shop")
	if s["geo_disable"] != nil || s["balance"] != nil || s["note_by_hand"] != "stays" {
		t.Fatalf("saved: %s", strings.TrimPrefix(fmt.Sprint(s), "map"))
	}
}
