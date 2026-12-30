package app

import (
	"fmt"
	"maps"
	"math/rand"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"easy-ha-proxy/panel/internal/haproxy"
	"easy-ha-proxy/panel/shared/pycompat"
)

// useApplied gives the test its own applied configuration with these sites.
func useApplied(t *testing.T, sites ...*pycompat.Map) {
	t.Helper()
	dir := t.TempDir()
	old, pending := testDeps.Paths, testDeps.signInPending
	t.Cleanup(func() { testDeps.Paths, testDeps.signInPending = old, pending })
	testDeps.signInPending = func(*Op) (bool, string) { return false, "" }
	testDeps.StatePath = filepath.Join(dir, "last_applied_state.json")
	testDeps.StateWebsites = filepath.Join(dir, "last_applied_websites.yml")
	testDeps.StateVars = filepath.Join(dir, "last_applied_vars.yml")
	setSites(t, testDeps.StateWebsites, sites...)
	setSites(t, testDeps.StateVars)
}

func setSites(t *testing.T, path string, sites ...*pycompat.Map) {
	t.Helper()
	list := make([]any, len(sites))
	for i, s := range sites {
		list[i] = s
	}
	text, err := dumpYAML(pycompat.NewMap("sites", list))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// settled makes sites both the draft and the applied configuration.
func settled(t *testing.T, sites ...*pycompat.Map) {
	t.Helper()
	dir := t.TempDir()
	testDeps.WebsitesYAML, testDeps.ConfigYAML = filepath.Join(dir, "websites.yml"), filepath.Join(dir, "vars.yml")
	for _, p := range []string{testDeps.WebsitesYAML, testDeps.StateWebsites} {
		setSites(t, p, sites...)
	}
	setSites(t, testDeps.ConfigYAML)
	if _, warning := testDeps.SettleSiteLoginRules(nil, false); warning != "" {
		t.Fatal(warning)
	}
	if _, err := os.Stat(testDeps.ruleJournalPath()); !os.IsNotExist(err) {
		t.Fatalf("the journal is still there: %v", err)
	}
}

func site(name, domain string, on bool, alts ...string) *pycompat.Map {
	m := siteEff(domain, on, alts...)
	m.Set("name", name)
	return m
}

// decide is Authelia's own order: the first rule that fits decides, and
// nobody gets in when none does.
func decide(t *testing.T, rules []any, host, who, address, path string) string {
	t.Helper()
	for _, r := range rules {
		rule, _ := pycompat.AsMap(r)
		if !ruleCoversHost(rule, host) {
			continue
		}
		if list, ok := pycompat.AsList(rule.Value("subject")); ok && !slices.ContainsFunc(list, func(s any) bool {
			all, isList := pycompat.AsList(s)
			if !isList {
				all = []any{s}
			}
			return !slices.ContainsFunc(all, func(x any) bool { return !strings.Contains(" "+who+" ", " "+x.(string)+" ") })
		}) {
			continue
		}
		if list, ok := pycompat.AsList(rule.Value("networks")); ok && !slices.Contains(list, any(address)) {
			continue
		}
		if list, ok := pycompat.AsList(rule.Value("resources")); ok && !slices.ContainsFunc(list, func(p any) bool {
			return regexp.MustCompile(p.(string)).MatchString(path)
		}) {
			continue
		}
		return pycompat.StrOrEmpty(rule.Value("policy"))
	}
	return "deny"
}

// answers is what every kind of visitor gets at host.
func answers(t *testing.T, rules []any, host string) string {
	var out []string
	for _, who := range []string{"user:boss group:admins", "user:ann group:staff", "user:gus group:guests", "user:boss group:staff", "user:nobody"} {
		for _, address := range []string{"10.0.0.1", "192.0.2.1"} {
			for _, path := range []string{"/", "/api/x"} {
				out = append(out, decide(t, rules, host, who, address, path))
			}
		}
	}
	return strings.Join(out, " ")
}

var ruleKinds = map[string]string{
	"one factor":        "- {domain: app.example.test, policy: one_factor}",
	"groups":            "- {domain: app.example.test, policy: two_factor, subject: ['group:admins', 'group:staff']}",
	"user":              "- {domain: app.example.test, policy: two_factor, subject: ['user:boss']}",
	"group and user":    "- {domain: app.example.test, policy: one_factor, subject: [['group:admins', 'user:boss']]}",
	"shared":            "- {domain: [app.example.test, wiki.example.test], policy: two_factor, subject: ['group:admins']}",
	"deny then allow":   "- {domain: app.example.test, policy: deny, subject: ['group:guests']}\n- {domain: app.example.test, policy: two_factor}",
	"networks":          "- {domain: app.example.test, policy: one_factor, networks: ['10.0.0.1']}\n- {domain: app.example.test, policy: two_factor, subject: ['group:staff']}",
	"paths":             "- {domain: app.example.test, policy: bypass, resources: ['^/api']}\n- {domain: app.example.test, policy: two_factor, subject: ['group:admins']}",
	"wildcard":          "- {domain: '*.example.test', policy: two_factor, subject: ['group:staff']}",
	"wildcard and own":  "- {domain: app.example.test, policy: two_factor, subject: ['user:boss']}\n- {domain: '*.example.test', policy: one_factor, subject: ['group:staff']}\n- {domain: app.example.test, policy: one_factor, networks: ['10.0.0.1']}",
	"expression":        "- {domain_regex: '^app\\.', policy: two_factor, subject: ['group:admins']}",
	"deny for everyone": "- {domain: app.example.test, policy: deny}",
}

// Whatever the rule looks like, a rename changes nobody's rights: the running
// site keeps its answers until the apply, the new name has the same ones, and
// after an apply or a discard only the right name is left.
func TestARenameKeepsEveryKindOfRule(t *testing.T) {
	around := map[string]string{
		"nothing else":               "",
		"a leftover of the name":     "- {domain: new.example.org, policy: one_factor}\n",
		"a leftover bypass":          "- {domain: new.example.org, policy: bypass, resources: ['^/']}\n",
		"a wildcard for the name":    "- {domain: '*.example.org', policy: one_factor}\n",
		"an expression for the name": "- {domain_regex: '^new\\.', policy: one_factor}\n",
	}
	for _, target := range []string{"new.example.org", "new.example.test"} {
		renameKeepsRules(t, target, around)
	}
}

func renameKeepsRules(t *testing.T, target string, around map[string]string) {
	t.Helper()
	for kind, rule := range ruleKinds {
		for other, extra := range around {
			extra = strings.ReplaceAll(extra, "new.example.org", target)
			if target != "new.example.org" && other == "a wildcard for the name" {
				continue // it would be a rule of the old name too
			}
			for _, first := range []bool{true, false} {
				for _, end := range []string{"applied", "discarded", "renamed twice", "renamed back"} {
					text := adminRules + extra + rule + "\n"
					if !first {
						text = adminRules + rule + "\n" + extra
					}
					name := target + "/" + kind + "/" + other + "/" + end
					f := newLoginFixture(t, text, "example.test", "example.org")
					before, after := site("app", "app.example.test", true), site("app", target, true)
					useApplied(t, before)
					want := answers(t, f.ruleList(t), "app.example.test")
					testDeps.SyncSiteLoginAfterSave(nil, before, after, nil)
					if got := answers(t, f.ruleList(t), "app.example.test"); got != want {
						t.Errorf("%s: the running site changed:\n%s\n%s\n%s", name, want, got, f.rules)
					}
					if got := answers(t, f.ruleList(t), target); got != want {
						t.Errorf("%s: the new name differs:\n%s\n%s\n%s", name, want, got, f.rules)
					}
					switch end {
					case "applied":
						settled(t, after)
						if got := answers(t, f.ruleList(t), target); got != want {
							t.Errorf("%s: after the apply:\n%s\n%s\n%s", name, want, got, f.rules)
						}
					case "discarded":
						settled(t, before)
						if got := answers(t, f.ruleList(t), "app.example.test"); got != want {
							t.Errorf("%s: after the discard:\n%s\n%s\n%s", name, want, got, f.rules)
						}
					case "renamed twice":
						third := site("app", "third.example.org", true)
						testDeps.SyncSiteLoginAfterSave(nil, after, third, nil)
						if got := answers(t, f.ruleList(t), "third.example.org"); got != want {
							t.Errorf("%s: the third name differs:\n%s\n%s\n%s", name, want, got, f.rules)
						}
						settled(t, third)
						if got := answers(t, f.ruleList(t), "third.example.org"); got != want {
							t.Errorf("%s: applied:\n%s\n%s\n%s", name, want, got, f.rules)
						}
					case "renamed back":
						testDeps.SyncSiteLoginAfterSave(nil, after, before, nil)
						settled(t, before)
						if got := answers(t, f.ruleList(t), "app.example.test"); got != want {
							t.Errorf("%s: back:\n%s\n%s\n%s", name, want, got, f.rules)
						}
					}
					// The draft leaves no rules behind that pile up.
					if n, had := len(f.ruleList(t)), len(loginRules(t, text)); end == "discarded" || end == "renamed back" {
						if n > had || (other == "nothing else" && n != had) {
							t.Errorf("%s: %d rules, had %d:\n%s", name, n, had, f.rules)
						}
					}
				}
			}
		}
	}
}

func TestADraftThatTurnsAutheliaOffKeepsTheRunningSitesRule(t *testing.T) {
	rule := "- {domain: app.example.test, policy: two_factor, subject: ['group:finance']}\n"
	on, off := site("app", "app.example.test", true), site("app", "app.example.test", false)
	start := func() *loginFixture {
		f := newLoginFixture(t, adminRules+rule, "example.test")
		useApplied(t, on)
		if note := testDeps.SyncSiteLoginAfterSave(nil, on, off, nil); note != loginRuleKept || f.restarts != 0 || len(f.ruleList(t)) != 3 {
			t.Fatalf("draft: %q, %d restarts\n%s", note, f.restarts, f.rules)
		}
		return f
	}
	f := start()
	settled(t, off)
	if len(f.ruleList(t)) != 2 || f.restarts != 1 {
		t.Fatalf("after the apply:\n%s", f.rules)
	}
	f = start()
	settled(t, on)
	if got := testDeps.LoadSiteLogin(on); got.State != loginStateSimple || got.Policy != "two_factor" || strings.Join(got.Groups, ",") != "finance" || f.restarts != 0 {
		t.Fatalf("after the discard: %+v\n%s", got, f.rules)
	}
	// Turned on again before any apply: the same rule, not a new one.
	f = start()
	if got := testDeps.LoadSiteLogin(off); got.Policy != "two_factor" || strings.Join(got.Groups, ",") != "finance" {
		t.Fatalf("the editor shows %+v", got)
	}
	testDeps.SyncSiteLoginAfterSave(nil, off, on, nil)
	settled(t, on)
	if got := testDeps.LoadSiteLogin(on); got.State != loginStateSimple || got.Policy != "two_factor" || len(f.ruleList(t)) != 3 {
		t.Fatalf("turned on again: %+v\n%s", got, f.rules)
	}
	// Turned on again under another name.
	f = start()
	moved := site("app", "new.example.test", true)
	testDeps.SyncSiteLoginAfterSave(nil, off, moved, nil)
	settled(t, moved)
	if got := testDeps.LoadSiteLogin(moved); got.State != loginStateSimple || got.Policy != "two_factor" || strings.Join(got.Groups, ",") != "finance" || len(f.ruleList(t)) != 3 {
		t.Fatalf("turned on under a new name: %+v\n%s", got, f.rules)
	}
}

func TestNothingIsCleanedUpWhileAChangeWaits(t *testing.T) {
	f := newLoginFixture(t, adminRules+"- {domain: app.example.test, policy: two_factor}\n", "example.test")
	on, off := site("app", "app.example.test", true), site("app", "app.example.test", false)
	useApplied(t, on)
	testDeps.SyncSiteLoginAfterSave(nil, on, off, nil)
	dir := t.TempDir()
	testDeps.WebsitesYAML, testDeps.ConfigYAML = filepath.Join(dir, "websites.yml"), filepath.Join(dir, "vars.yml")
	setSites(t, testDeps.WebsitesYAML, off)
	setSites(t, testDeps.ConfigYAML)
	if changed, warning := testDeps.SettleSiteLoginRules(nil, false); changed || warning != "" || len(f.ruleList(t)) != 3 {
		t.Fatalf("a waiting draft was settled: %v %q\n%s", changed, warning, f.rules)
	}
	setSites(t, testDeps.StateWebsites, off)
	testDeps.signInPending = func(*Op) (bool, string) { return true, "waiting for confirmation" }
	if changed, _ := testDeps.SettleSiteLoginRules(nil, false); changed || len(f.ruleList(t)) != 3 {
		t.Fatalf("settled before the confirmation:\n%s", f.rules)
	}
	testDeps.signInPending = func(*Op) (bool, string) { return false, "" }
	save := testDeps.autheliaSaveRulesFromYAML
	testDeps.autheliaSaveRulesFromYAML = func(*Op, string, []any) (bool, string) { return false, "configd is down" }
	if changed, warning := testDeps.SettleSiteLoginRules(nil, false); changed || warning != loginRulesNotSettled {
		t.Fatalf("a failure went unnoticed: %v %q", changed, warning)
	}
	testDeps.autheliaSaveRulesFromYAML = save
	if changed, warning := testDeps.SettleSiteLoginRules(nil, false); !changed || warning != "" || len(f.ruleList(t)) != 2 {
		t.Fatalf("the second try: %v %q\n%s", changed, warning, f.rules)
	}
}

func TestARenameTakesTheEditorsLevelForTheNewNameOnly(t *testing.T) {
	f := newLoginFixture(t, adminRules+"- {domain: new.example.test, policy: one_factor}\n- {domain: app.example.test, policy: one_factor}\n", "example.test")
	before, after := site("app", "app.example.test", true), site("app", "new.example.test", true)
	useApplied(t, before)
	req := &siteLoginRequest{Policy: "two_factor", Groups: []string{"admins"}}
	if note := testDeps.SyncSiteLoginAfterSave(nil, before, after, req); note != loginRuleCarried {
		t.Fatalf("note %q", note)
	}
	if got := decide(t, f.ruleList(t), "new.example.test", "user:gus", "192.0.2.1", "/"); got != "deny" {
		t.Fatalf("a leftover rule lets everybody in: %s\n%s", got, f.rules)
	}
	if got := decide(t, f.ruleList(t), "app.example.test", "user:gus", "192.0.2.1", "/"); got != "one_factor" {
		t.Fatalf("the running site changed: %s", got)
	}
	if got := testDeps.LoadSiteLogin(after); got.State != loginStateSimple || got.Policy != "two_factor" {
		t.Fatalf("the editor shows %+v\n%s", got, f.rules)
	}
	// Renamed once more without the level: the draft's one goes along.
	third := site("app", "third.example.test", true)
	testDeps.SyncSiteLoginAfterSave(nil, after, third, nil)
	if got := testDeps.LoadSiteLogin(third); got.Policy != "two_factor" || strings.Join(got.Groups, ",") != "admins" {
		t.Fatalf("the third name has %+v\n%s", got, f.rules)
	}
	testDeps.SyncSiteLoginAfterSave(nil, third, after, nil)
	// Another change of the level before the apply stays with the draft.
	req.Policy = "one_factor"
	testDeps.SyncSiteLoginAfterSave(nil, after, after, req)
	settled(t, before)
	if got := testDeps.LoadSiteLogin(before); got.State != loginStateSimple || got.Policy != "one_factor" || len(got.Groups) != 0 || len(f.ruleList(t)) > 4 {
		t.Fatalf("after the discard: %+v\n%s", got, f.rules)
	}
}

func TestANewAlternativeNameHasTheSitesRules(t *testing.T) {
	for kind, rule := range ruleKinds {
		f := newLoginFixture(t, adminRules+rule+"\n", "example.test")
		before, after := site("app", "app.example.test", true), site("app", "app.example.test", true, "www.example.org")
		useApplied(t, before)
		want := answers(t, f.ruleList(t), "app.example.test")
		was := testDeps.LoadSiteLogin(before).State
		testDeps.SyncSiteLoginAfterSave(nil, before, after, nil)
		// The rule kept for the running site is not shown as a second one.
		if got := testDeps.LoadSiteLogin(after).State; got != was {
			t.Errorf("%s: the editor shows %s, had %s\n%s", kind, got, was, f.rules)
		}
		settled(t, after)
		for _, host := range []string{"app.example.test", "www.example.org"} {
			if got := answers(t, f.ruleList(t), host); got != want {
				t.Errorf("%s: %s differs:\n%s\n%s\n%s", kind, host, want, got, f.rules)
			}
		}
	}
}

func TestRulesThatCannotBeCopiedCloseTheNewName(t *testing.T) {
	for name, tc := range map[string]struct {
		rules string
		alts  []string
	}{
		"names with different rules": {"- {domain: app.example.test, policy: one_factor}\n- {domain: adm.example.test, policy: two_factor, subject: ['user:boss']}\n", []string{"adm.example.test"}},
		"the visitor's own name":     {"- {domain: '{user}.example.test', policy: one_factor}\n", nil},
		"a group in the expression":  {"- {domain_regex: '^(?P<Group>\\w+)\\.example\\.test$', policy: one_factor}\n", nil},
	} {
		f := newLoginFixture(t, adminRules+tc.rules+"- {domain: '*.example.org', policy: one_factor}\n", "example.test")
		before, after := site("app", "app.example.test", true, tc.alts...), site("app", "new.example.org", true, tc.alts...)
		useApplied(t, before)
		if note := testDeps.SyncSiteLoginAfterSave(nil, before, after, nil); note != loginRuleClosed {
			t.Errorf("%s: note %q", name, note)
		}
		if got := answers(t, f.ruleList(t), "new.example.org"); strings.Contains(got, "factor") {
			t.Errorf("%s: the new name is open: %s\n%s", name, got, f.rules)
		}
	}
}

func TestAHandMadeRuleFollowsASiteRenamedWhileAutheliaIsOff(t *testing.T) {
	f := newLoginFixture(t, adminRules+ruleKinds["user"]+"\n", "example.test")
	on, off := site("app", "app.example.test", true), site("app", "app.example.test", false)
	movedOff, movedOn := site("app", "new.example.test", false), site("app", "new.example.test", true)
	useApplied(t, on)
	want := answers(t, f.ruleList(t), "app.example.test")
	testDeps.SyncSiteLoginAfterSave(nil, on, off, nil)
	testDeps.SyncSiteLoginAfterSave(nil, off, movedOff, nil)
	testDeps.SyncSiteLoginAfterSave(nil, movedOff, movedOn, nil)
	if got := answers(t, f.ruleList(t), "new.example.test"); got != want {
		t.Fatalf("the new name differs:\n%s\n%s\n%s", want, got, f.rules)
	}
}

func TestADeletedSiteKeepsItsAnswersUntilTheApply(t *testing.T) {
	for _, order := range [][2]string{{"app", "new"}, {"new", "app"}} {
		text := adminRules
		for _, n := range order {
			text += map[string]string{"app": "- {domain: app.example.test, policy: two_factor, subject: ['group:admins']}\n",
				"new": "- {domain: new.example.test, policy: one_factor}\n"}[n]
		}
		f := newLoginFixture(t, text, "example.test")
		app, deleted, moved := site("app", "app.example.test", true), site("other", "new.example.test", true), site("app", "new.example.test", true)
		useApplied(t, app, deleted)
		want, wantNew := answers(t, f.ruleList(t), "app.example.test"), answers(t, f.ruleList(t), "new.example.test")
		testDeps.SyncSiteLoginAfterSave(nil, app, moved, nil)
		if got := answers(t, f.ruleList(t), "new.example.test"); got != wantNew {
			t.Errorf("the running site changed:\n%s\n%s\n%s", wantNew, got, f.rules)
		}
		settled(t, moved)
		if got := answers(t, f.ruleList(t), "new.example.test"); got != want || len(f.ruleList(t)) != 3 {
			t.Errorf("after the apply:\n%s\n%s\n%s", want, got, f.rules)
		}
	}
}

// The real path of the access pages list: the page's new address asks for no
// less than the old one did.
func TestAnAccessPageKeepsItsRulesAtANewAddress(t *testing.T) {
	for kind, rule := range ruleKinds {
		f := newLoginFixture(t, adminRules+rule+"\n", "example.test")
		dir := t.TempDir()
		config := filepath.Join(dir, "config")
		if err := os.MkdirAll(config, 0o755); err != nil {
			t.Fatal(err)
		}
		testDeps.BaseDir, testDeps.WebsitesYAML, testDeps.ConfigYAML = dir, filepath.Join(config, "websites.yml"), filepath.Join(config, "vars.yml")
		testDeps.TCPYAML, testDeps.UDPYAML = filepath.Join(config, "tcp.yml"), filepath.Join(config, "udp.yml")
		page := pycompat.NewMap("name", "gate", "domain", "app.example.test", "access_gate", true, "authelia_enabled", true)
		setSites(t, testDeps.StateWebsites, page)
		setSites(t, testDeps.WebsitesYAML, page)
		if err := os.WriteFile(testDeps.ConfigYAML, []byte("root_domain: example.test\nsite_defaults: {}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		want := answers(t, f.ruleList(t), "app.example.test")
		_, raw, _, err := testDeps.sitesService().SiteRawAndEffective("gate")
		if err != nil {
			t.Fatal(err)
		}
		ok, msg, err := testDeps.sitesService().SaveAccessSiteIdentity(testDeps.NewOp(), "gate", "new.example.test", false, haproxy.EntryRevision(raw), false, nil, false)
		if !ok || err != nil {
			t.Fatalf("%s: %v %q %v", kind, ok, msg, err)
		}
		for _, host := range []string{"app.example.test", "new.example.test"} {
			if got := answers(t, f.ruleList(t), host); got != want {
				t.Errorf("%s: %s differs:\n%s\n%s\n%s", kind, host, want, got, f.rules)
			}
		}
		if strings.Contains(msg, "one_factor") {
			t.Errorf("%s: %q", kind, msg)
		}
	}
}

func TestARuleEditedMeanwhileIsNotRemoved(t *testing.T) {
	f := newLoginFixture(t, adminRules+"- {domain: app.example.test, policy: one_factor}\n", "example.test")
	before, after := site("app", "app.example.test", true), site("app", "new.example.test", true)
	useApplied(t, before)
	testDeps.SyncSiteLoginAfterSave(nil, before, after, nil)
	f.rules = strings.Replace(f.rules, "domain: new.example.test\n  policy: one_factor", "domain: new.example.test\n  policy: two_factor", 1)
	third := site("app", "third.example.test", true)
	testDeps.SyncSiteLoginAfterSave(nil, after, third, nil)
	if got := decide(t, f.ruleList(t), "third.example.test", "user:gus", "192.0.2.1", "/"); got != "two_factor" {
		t.Fatalf("the administrator's level was lost: %s\n%s", got, f.rules)
	}
	testDeps.SyncSiteLoginAfterSave(nil, third, before, nil)
	settled(t, before)
	if got := testDeps.LoadSiteLogin(before); got.State != loginStateSimple || got.Policy != "one_factor" || len(f.ruleList(t)) != 3 {
		t.Fatalf("back at the applied name: %+v\n%s", got, f.rules)
	}
}

func TestAPausedCopyDoesNotTakeTheRunningSitesRule(t *testing.T) {
	f := newLoginFixture(t, adminRules+"- {domain: app.example.test, policy: two_factor, subject: ['group:admins']}\n", "example.test")
	live, copyOn, copyOff := site("app", "app.example.test", true), site("copy", "app.example.test", true), site("copy", "app.example.test", false)
	useApplied(t, live, copyOn)
	testDeps.SyncSiteLoginAfterSave(nil, copyOn, copyOff, nil)
	settled(t, live, copyOff)
	if got := testDeps.LoadSiteLogin(live); got.State != loginStateSimple || got.Policy != "two_factor" {
		t.Fatalf("the running site lost its rule: %+v\n%s", got, f.rules)
	}
}

func TestAnotherSiteCanTakeTheNameInTheSameDraft(t *testing.T) {
	f := newLoginFixture(t, adminRules+"- {domain: app.example.test, policy: one_factor}\n- {domain: b.example.test, policy: two_factor, subject: ['group:staff']}\n", "example.test")
	a, b := site("a", "app.example.test", true), site("b", "b.example.test", true)
	a2, b2 := site("a", "old.example.test", true), site("b", "app.example.test", true)
	useApplied(t, a, b)
	testDeps.SyncSiteLoginAfterSave(nil, a, a2, nil)
	testDeps.SyncSiteLoginAfterSave(nil, b, b2, nil)
	if got := decide(t, f.ruleList(t), "app.example.test", "user:gus", "192.0.2.1", "/"); got != "one_factor" {
		t.Fatalf("the running site changed: %s\n%s", got, f.rules)
	}
	settled(t, a2, b2)
	if x, y := testDeps.LoadSiteLogin(a2), testDeps.LoadSiteLogin(b2); x.Policy != "one_factor" || x.State != loginStateSimple || y.Policy != "two_factor" || y.State != loginStateSimple || len(f.ruleList(t)) != 4 {
		t.Fatalf("after the apply: %+v %+v\n%s", x, y, f.rules)
	}
}

// A save whose rules could not follow is made up for by the next one.
func TestARenameWhoseRuleSaveFailedIsCarriedOverLater(t *testing.T) {
	for kind, rule := range ruleKinds {
		for _, how := range []string{"save", "load", "apply"} {
			f := newLoginFixture(t, adminRules+rule+"\n", "example.test")
			before, after := site("app", "app.example.test", true), site("app", "new.example.org", true)
			useApplied(t, before)
			want, was := answers(t, f.ruleList(t), "app.example.test"), f.rules
			load, save := testDeps.autheliaLoadRulesYAML, testDeps.autheliaSaveRulesFromYAML
			if how == "load" {
				testDeps.autheliaLoadRulesYAML = func() (string, error) { return "", os.ErrDeadlineExceeded }
			} else {
				testDeps.autheliaSaveRulesFromYAML = func(*Op, string, []any) (bool, string) { return false, "no" }
			}
			if note := testDeps.SyncSiteLoginAfterSave(nil, before, after, nil); !strings.HasPrefix(note, "The site's Authelia access rule could not be ") || f.rules != was {
				t.Fatalf("%s %s: note %q", kind, how, note)
			}
			testDeps.autheliaLoadRulesYAML, testDeps.autheliaSaveRulesFromYAML = load, save
			if how != "apply" {
				testDeps.SyncSiteLoginAfterSave(nil, after, after, nil)
				if got := answers(t, f.ruleList(t), "new.example.org"); got != want {
					t.Errorf("%s %s: the new name differs:\n%s\n%s\n%s", kind, how, want, got, f.rules)
				}
			}
			settled(t, after)
			if got := answers(t, f.ruleList(t), "new.example.org"); got != want {
				t.Errorf("%s %s: applied:\n%s\n%s\n%s", kind, how, want, got, f.rules)
			}
		}
	}
}

// The panel stopped between the new rules and the end of the journal.
func TestAJournalCutShortFollowsTheRules(t *testing.T) {
	f := newLoginFixture(t, adminRules+"- {domain: app.example.test, policy: two_factor}\n", "example.test")
	before, after := site("app", "app.example.test", true), site("app", "new.example.test", true)
	useApplied(t, before)
	was := f.rules
	var cut []byte
	save := testDeps.autheliaSaveRulesFromYAML
	testDeps.autheliaSaveRulesFromYAML = func(op *Op, text string, expected []any) (bool, string) {
		cut, _ = os.ReadFile(testDeps.ruleJournalPath())
		return save(op, text, expected)
	}
	testDeps.SyncSiteLoginAfterSave(nil, before, after, nil)
	for _, saved := range []bool{true, false} {
		if !saved {
			f.rules = was
		}
		if err := os.WriteFile(testDeps.ruleJournalPath(), cut, 0o600); err != nil {
			t.Fatal(err)
		}
		if s, err := testDeps.loadSiteRules(); err != nil || rulesRevision(s.base) != rulesRevision(loginRules(t, was)) || len(s.journal.Changes) != map[bool]int{true: 1, false: 0}[saved] {
			t.Fatalf("saved %v: %v %+v", saved, err, s)
		}
	}
}

func startSites(t *testing.T, rules string, sites ...*pycompat.Map) *loginFixture {
	t.Helper()
	f := newLoginFixture(t, adminRules+rules, "example.test")
	useApplied(t, sites...)
	return f
}

const (
	ruleA    = "- {domain: a.example.test, policy: two_factor, subject: ['group:admins']}\n"
	ruleB    = "- {domain: b.example.test, policy: one_factor}\n"
	ruleBoss = "- {domain: a.example.test, policy: two_factor, subject: ['user:boss']}\n"
)

func syncRules(before, after *pycompat.Map, req *siteLoginRequest) string {
	return testDeps.SyncSiteLoginAfterSave(nil, before, after, req)
}

func wantAnswers(t *testing.T, f *loginFixture, when, host, want string) {
	t.Helper()
	if got := answers(t, f.ruleList(t), host); got != want {
		t.Errorf("%s: %s:\nwant %s\ngot  %s\n%s", when, host, want, got, f.rules)
	}
}

func TestTwoSitesSwapTheirNamesInOneDraft(t *testing.T) {
	a, b := site("a", "a.example.test", true), site("b", "b.example.test", true)
	for _, rules := range []string{ruleA + ruleB, ruleB + ruleA, ruleBoss + ruleB, ruleB + ruleBoss} {
		for _, last := range []string{"b.example.test", "u.example.test", "off"} {
			for _, req := range []*siteLoginRequest{nil, {Policy: "two_factor", Groups: []string{"admins"}}} {
				if req != nil && strings.Contains(rules, "user:") {
					continue // the editor sends no level for such a rule
				}
				f := startSites(t, rules, a, b)
				wantA, wantB := answers(t, f.ruleList(t), "a.example.test"), answers(t, f.ruleList(t), "b.example.test")
				a2, b2, a3 := site("a", "t.example.test", true), site("b", "a.example.test", true), site("a", last, true)
				if last == "off" {
					a3 = site("a", "t.example.test", false)
				}
				syncRules(a, a2, req)
				if note := syncRules(b, b2, nil); note != loginRuleWaits {
					t.Errorf("note %q", note)
				}
				syncRules(a2, a3, req)
				wantAnswers(t, f, "draft", "a.example.test", wantA)
				wantAnswers(t, f, "draft", "b.example.test", wantB)
				settled(t, a3, b2)
				wantAnswers(t, f, "applied", "a.example.test", wantB)
				if last != "off" {
					wantAnswers(t, f, "applied", last, wantA)
				}
			}
		}
	}
}

func TestANewSitesHandMadeRuleSurvivesTwoRenames(t *testing.T) {
	for _, applied := range [][]*pycompat.Map{nil, {site("a", "a.example.test", false)}} {
		f := startSites(t, ruleBoss, applied...)
		want := answers(t, f.ruleList(t), "a.example.test")
		var before *pycompat.Map
		if len(applied) > 0 {
			before = applied[0]
		}
		a, x, y := site("a", "a.example.test", true), site("a", "x.example.test", true), site("a", "y.example.test", true)
		syncRules(before, a, nil)
		syncRules(a, x, nil)
		wantAnswers(t, f, "once", "x.example.test", want)
		syncRules(x, y, nil)
		wantAnswers(t, f, "twice", "y.example.test", want)
		settled(t, y)
		wantAnswers(t, f, "applied", "y.example.test", want)
	}
	// Under a wildcard the level chosen for the new site still holds.
	f := startSites(t, "- {domain: '*.example.org', policy: one_factor}\n")
	a, x := site("a", "a.example.test", true), site("a", "a.example.org", true)
	syncRules(nil, a, &siteLoginRequest{Policy: "two_factor", Groups: []string{"admins"}})
	want := answers(t, f.ruleList(t), "a.example.test")
	syncRules(a, x, nil)
	wantAnswers(t, f, "wildcard", "a.example.org", want)
	settled(t, x)
	wantAnswers(t, f, "wildcard applied", "a.example.org", want)
}

func TestADroppedNameComesBackWithItsRule(t *testing.T) {
	both, a := site("a", "a.example.test", true, "www.example.test"), site("a", "a.example.test", true)
	www, x, off := site("a", "www.example.test", true), site("a", "x.example.test", true), site("a", "www.example.test", false)
	rules := "- {domain: a.example.test, policy: one_factor}\n- {domain: www.example.test, policy: two_factor, subject: ['group:admins']}\n"
	for name, steps := range map[string][]*pycompat.Map{"back": {both, a, both}, "renamed": {both, www, x}, "off": {both, www, off}} {
		f := startSites(t, rules, both)
		was := f.rules
		wantA, wantW := answers(t, f.ruleList(t), "a.example.test"), answers(t, f.ruleList(t), "www.example.test")
		for i := 1; i < len(steps); i++ {
			syncRules(steps[i-1], steps[i], nil)
			wantAnswers(t, f, name, "a.example.test", wantA)
			wantAnswers(t, f, name, "www.example.test", wantW)
		}
		if name == "renamed" {
			wantAnswers(t, f, name, "x.example.test", wantW)
		}
		settled(t, both)
		if rulesRevision(f.ruleList(t)) != rulesRevision(loginRules(t, was)) {
			t.Errorf("%s: the discard left\n%s", name, f.rules)
		}
	}
}

func TestANewSiteAtARunningSitesNameWaits(t *testing.T) {
	for _, rules := range []string{ruleA + ruleB, ruleB + ruleA} {
		f := startSites(t, rules, site("a", "a.example.test", true), site("b", "b.example.test", true))
		want := answers(t, f.ruleList(t), "a.example.test")
		syncRules(site("a", "a.example.test", true), site("a", "t.example.test", true), nil)
		if note := syncRules(nil, site("new", "a.example.test", true), nil); note != loginRuleWaits {
			t.Errorf("note %q", note)
		}
		wantAnswers(t, f, "draft", "a.example.test", want)
		settled(t, site("a", "t.example.test", true), site("b", "b.example.test", true), site("new", "a.example.test", true))
		wantAnswers(t, f, "applied", "t.example.test", want)
		if got := testDeps.LoadSiteLogin(site("new", "a.example.test", true)); got.State != loginStateSimple || got.Policy != "one_factor" || len(got.Groups) != 0 {
			t.Errorf("the new site has %+v\n%s", got, f.rules)
		}
	}
}

func TestASiteTakesTheDeletedSitesConfigurationName(t *testing.T) {
	a, b := site("a", "a.example.test", true), site("b", "b.example.test", true)
	f := startSites(t, ruleA+ruleB, a, b)
	want := answers(t, f.ruleList(t), "a.example.test")
	named, moved := site("b", "a.example.test", true), site("b", "x.example.test", true)
	syncRules(a, named, nil)
	syncRules(named, moved, nil)
	wantAnswers(t, f, "draft", "a.example.test", want)
	wantAnswers(t, f, "draft", "x.example.test", want)
	settled(t, moved)
	wantAnswers(t, f, "applied", "x.example.test", want)
	if i := strings.Index(f.rules, " a.example.test"); i >= 0 {
		t.Errorf("the old rule is still there:\n%s", f.rules)
	}
	// The same with Authelia off in between.
	aOff := site("a", "a.example.test", false)
	f = startSites(t, ruleBoss+ruleB, aOff, b)
	want = answers(t, f.ruleList(t), "a.example.test")
	namedOff := site("b", "a.example.test", false)
	syncRules(aOff, namedOff, nil)
	syncRules(namedOff, moved, nil)
	wantAnswers(t, f, "off", "x.example.test", want)
	settled(t, moved)
	wantAnswers(t, f, "off, applied", "x.example.test", want)
}

func TestADiscardKeepsTheRuleOfADeletedSite(t *testing.T) {
	b, taken := site("b", "b.example.test", true), site("b", "a.example.test", true)
	f := startSites(t, ruleA+ruleB, b)
	was := f.rules
	wantB := answers(t, f.ruleList(t), "b.example.test")
	syncRules(b, taken, nil)
	wantAnswers(t, f, "draft", "a.example.test", wantB)
	settled(t, b)
	if rulesRevision(f.ruleList(t)) != rulesRevision(loginRules(t, was)) {
		t.Fatalf("the discard left\n%s", f.rules)
	}
}

func TestARenameAfterAnApplyThatWasNotCleanedUp(t *testing.T) {
	for kind, rule := range ruleKinds {
		a, b, c := site("app", "app.example.test", true), site("app", "b.example.org", true), site("app", "c.example.org", true)
		f := startSites(t, rule+"\n", a)
		want := answers(t, f.ruleList(t), "app.example.test")
		syncRules(a, b, nil)
		setSites(t, testDeps.StateWebsites, b) // applied, but nothing settled
		syncRules(b, c, nil)
		wantAnswers(t, f, kind, "b.example.org", want)
		wantAnswers(t, f, kind, "c.example.org", want)
		settled(t, c)
		wantAnswers(t, f, kind+" applied", "c.example.org", want)
	}
}

func TestAnAccessPageAtAnAliasGetsItsOwnRule(t *testing.T) {
	both, a := site("a", "a.example.test", true, "login.example.test"), site("a", "a.example.test", true)
	gate := pycompat.NewMap("name", "login.example.test", "domain", "login.example.test", "access_gate", true, "authelia_enabled", true)
	f := startSites(t, "- {domain: [a.example.test, login.example.test], policy: two_factor, subject: ['group:admins']}\n", both)
	syncRules(both, a, nil)
	syncRules(nil, gate, nil)
	settled(t, a, gate)
	if got := decide(t, f.ruleList(t), "login.example.test", "user:gus", "192.0.2.1", "/"); got != "one_factor" {
		t.Fatalf("the access page answers %s\n%s", got, f.rules)
	}
}

// breakRules makes every rule save fail until the returned func is called.
func breakRules() func() {
	save := testDeps.autheliaSaveRulesFromYAML
	testDeps.autheliaSaveRulesFromYAML = func(*Op, string, []any) (bool, string) { return false, "down" }
	return func() { testDeps.autheliaSaveRulesFromYAML = save }
}

func draftIs(t *testing.T, applied []*pycompat.Map, draft ...*pycompat.Map) {
	t.Helper()
	dir := t.TempDir()
	testDeps.WebsitesYAML, testDeps.ConfigYAML = filepath.Join(dir, "websites.yml"), filepath.Join(dir, "vars.yml")
	setSites(t, testDeps.WebsitesYAML, draft...)
	setSites(t, testDeps.StateWebsites, applied...)
	setSites(t, testDeps.ConfigYAML)
}

func TestADiscardedDraftIsForgottenWhenTheRulesCannotFollow(t *testing.T) {
	a := site("a", "a.example.test", true)
	f := startSites(t, ruleA, a)
	want := answers(t, f.ruleList(t), "a.example.test")
	other, moved := site("n", "n.example.test", true), site("n", "a2.example.test", true)
	syncRules(nil, other, nil)
	draftIs(t, []*pycompat.Map{a}, a)
	repair := breakRules()
	testDeps.SettleSiteLoginRules(nil, true)
	repair()
	// The dropped site's name is taken by the applied one.
	named := site("n", "a.example.test", true)
	syncRules(a, named, nil)
	syncRules(named, moved, nil)
	wantAnswers(t, f, "draft", "a2.example.test", want)
	if strings.Contains(f.rules, " n.example.test") {
		t.Errorf("a rule of the dropped draft is left:\n%s", f.rules)
	}
}

func TestANewSitesDefaultLevelGoesAlong(t *testing.T) {
	f := startSites(t, "- {domain: '*.example.org', policy: bypass}\n")
	a, x := site("a", "a.example.test", true), site("a", "a.example.org", true)
	syncRules(nil, a, nil)
	syncRules(a, x, nil)
	if got := decide(t, f.ruleList(t), "a.example.org", "user:gus", "192.0.2.1", "/"); got != "one_factor" {
		t.Fatalf("the renamed site answers %s\n%s", got, f.rules)
	}
}

func TestADeletedDraftSiteLeavesTheOthersAlone(t *testing.T) {
	a, b := site("a", "a.example.test", true), site("b", "b.example.test", true)
	deny := "- {domain: b.example.test, policy: deny, subject: ['group:guests']}\n- {domain: b.example.test, policy: two_factor}\n"
	// A new site is made and deleted; an applied one takes its name.
	f := startSites(t, ruleBoss, a)
	want := answers(t, f.ruleList(t), "a.example.test")
	syncRules(nil, site("n", "n.example.test", true), nil)
	named := site("n", "a.example.test", true)
	syncRules(a, named, nil)
	settled(t, named)
	wantAnswers(t, f, "name taken", "a.example.test", want)
	// A renamed site is deleted; an applied one keeps the host it had taken.
	f = startSites(t, ruleA+deny, a, b)
	want = answers(t, f.ruleList(t), "b.example.test")
	syncRules(b, site("b", "x.example.test", true), nil)
	syncRules(a, site("a", "b.example.test", true), nil)
	back := site("b", "x.example.test", true, "b.example.test")
	draftIs(t, []*pycompat.Map{a, b}, back)
	syncRules(site("b", "x.example.test", true), back, nil)
	settled(t, back)
	wantAnswers(t, f, "host taken", "b.example.test", want)
	wantAnswers(t, f, "host taken", "x.example.test", want)
}

func TestTheRuleOfASiteMadeAndDeletedWaitsForTheTrash(t *testing.T) {
	for _, discarded := range []bool{false, true} {
		f := startSites(t, "")
		syncRules(nil, site("a", "a.example.test", true), &siteLoginRequest{Policy: "two_factor", Groups: []string{"admins"}})
		want := answers(t, f.ruleList(t), "a.example.test")
		draftIs(t, nil)
		testDeps.SettleSiteLoginRules(nil, discarded)
		if discarded {
			if len(f.ruleList(t)) != 2 {
				t.Errorf("the discard left\n%s", f.rules)
			}
			continue
		}
		wantAnswers(t, f, "deleted", "a.example.test", want)
	}
}

func TestACopiedRuleTakenAwayByHandStaysAway(t *testing.T) {
	a, x := site("app", "app.example.test", true), site("app", "x.example.test", true)
	f := startSites(t, ruleKinds["paths"]+"\n", a)
	syncRules(a, x, nil)
	list := f.ruleList(t)
	i := slices.IndexFunc(list, func(r any) bool {
		rule, _ := pycompat.AsMap(r)
		return ruleCoversHost(rule, "x.example.test") && rule.Value("policy") == "bypass"
	})
	text, err := dumpYAML(slices.Delete(list, i, i+1))
	if err != nil {
		t.Fatal(err)
	}
	f.rules = text
	syncRules(x, x, nil)
	settled(t, x)
	if got := decide(t, f.ruleList(t), "x.example.test", "user:gus", "192.0.2.1", "/api/x"); got != "deny" {
		t.Fatalf("the bypass is back: %s\n%s", got, f.rules)
	}
	if got := decide(t, f.ruleList(t), "x.example.test", "user:boss group:admins", "192.0.2.1", "/"); got != "two_factor" {
		t.Fatalf("the other rule went: %s\n%s", got, f.rules)
	}
}

func TestASiteIsFoundAgainByTheNameItWasAppliedUnder(t *testing.T) {
	a, b, c := site("a", "a.example.test", true), site("b", "b.example.test", true), site("c", "c.example.test", true)
	f := startSites(t, ruleA, a)
	want := answers(t, f.ruleList(t), "a.example.test")
	syncRules(a, b, nil)
	draftIs(t, []*pycompat.Map{b}, c)
	repair := breakRules()
	syncRules(b, c, nil)
	repair()
	syncRules(c, c, nil)
	wantAnswers(t, f, "running", "b.example.test", want)
	wantAnswers(t, f, "draft", "c.example.test", want)
}

// editRules is an edit on the access rules page.
func editRules(t *testing.T, f *loginFixture, change func([]any) []any) {
	t.Helper()
	text, err := dumpYAML(change(f.ruleList(t)))
	if err != nil {
		t.Fatal(err)
	}
	f.rules = text
}

func ruleAt(t *testing.T, list []any, host string) int {
	t.Helper()
	i := slices.IndexFunc(list, func(r any) bool {
		rule, _ := pycompat.AsMap(r)
		return slices.Contains(ruleDomainList(rule), host)
	})
	if i < 0 {
		t.Fatalf("no rule for %s", host)
	}
	return i
}

func handRule(t *testing.T, text string) any {
	t.Helper()
	return loginRules(t, "- "+text+"\n")[0]
}

// Whatever the administrator does to the rules while a draft waits holds, for
// the draft's names and for the running ones, after another save and the apply.
func TestHandEditsHoldWhileADraftWaits(t *testing.T) {
	const a, x, w = "a.example.test", "x.example.test", "w.example.test"
	set := func(host, text string) func(*testing.T, []any) []any {
		return func(t *testing.T, l []any) []any { l[ruleAt(t, l, host)] = handRule(t, text); return l }
	}
	del := func(host string) func(*testing.T, []any) []any {
		return func(t *testing.T, l []any) []any { i := ruleAt(t, l, host); return slices.Delete(l, i, i+1) }
	}
	first := func(text string) func(*testing.T, []any) []any {
		return func(t *testing.T, l []any) []any { return append([]any{handRule(t, text)}, l...) }
	}
	last := func(text string) func(*testing.T, []any) []any {
		return func(t *testing.T, l []any) []any { return append(l, handRule(t, text)) }
	}
	renamed, alias := site("a", x, true), site("a", a, true, w)
	one, admins := &siteLoginRequest{Policy: "one_factor"}, &siteLoginRequest{Policy: "two_factor", Groups: []string{"admins"}}
	for name, tc := range map[string]struct {
		rules  string
		after  *pycompat.Map
		req    *siteLoginRequest
		edit   func(*testing.T, []any) []any
		follow bool // the draft's name follows the running one
	}{
		"a deny before the new rule":       {rules: "- {domain: a.example.test, policy: one_factor}\n", after: renamed, req: one, edit: first("{domain: x.example.test, policy: deny, subject: ['group:guests']}")},
		"a rule after the new one":         {rules: ruleA, after: renamed, req: admins, edit: last("{domain: x.example.test, policy: one_factor, subject: ['group:guests']}")},
		"the old rule deleted":             {rules: ruleBoss, after: renamed, edit: del(a)},
		"the old rule under a wildcard":    {rules: ruleA + "- {domain: '*.example.test', policy: one_factor}\n", after: renamed, edit: del(a)},
		"the level of an alias":            {rules: ruleA, after: alias, req: admins, edit: set(w, "{domain: w.example.test, policy: one_factor}")},
		"the user of an alias":             {rules: ruleA, after: alias, req: admins, edit: set(w, "{domain: w.example.test, policy: two_factor, subject: ['user:boss']}")},
		"the rule of an alias deleted":     {rules: ruleA, after: alias, edit: del(w)},
		"the running rule beside an alias": {rules: "- {domain: a.example.test, policy: one_factor}\n", after: alias, req: one, edit: set(a, "{domain: a.example.test, policy: two_factor, subject: ['group:admins']}"), follow: true},
		"the running rule tightened":       {rules: "- {domain: a.example.test, policy: one_factor}\n", after: renamed, req: admins, edit: set(a, "{domain: a.example.test, policy: two_factor, subject: ['user:boss']}"), follow: true},
		"closed, with a leftover rule":     {rules: ruleA + "- {domain: x.example.test, policy: one_factor}\n", after: renamed, req: admins, edit: set(x, "{domain: x.example.test, policy: deny}")},
		"the new rule deleted":             {rules: ruleA, after: renamed, req: admins, edit: del(x)},
	} {
		for _, save := range []bool{false, true} {
			f := startSites(t, tc.rules, site("a", a, true))
			syncRules(site("a", a, true), tc.after, tc.req)
			editRules(t, f, func(l []any) []any { return tc.edit(t, l) })
			want := map[string]string{}
			for _, h := range siteLoginNames(tc.after) {
				want[h] = answers(t, f.ruleList(t), h)
				if tc.follow {
					want[h] = answers(t, f.ruleList(t), a)
				}
			}
			if save {
				running := answers(t, f.ruleList(t), a)
				syncRules(nil, site("other", "other.example.test", true), nil)
				syncRules(tc.after, tc.after, nil)
				wantAnswers(t, f, name+", saved, running", a, running)
				for h := range want {
					wantAnswers(t, f, name+", saved", h, want[h])
				}
				settled(t, tc.after, site("other", "other.example.test", true))
			} else {
				settled(t, tc.after)
			}
			for h := range want {
				wantAnswers(t, f, name+", applied", h, want[h])
			}
		}
	}
	// A kept rule that fits as it is, tightened after Authelia was turned on.
	f := startSites(t, "- {domain: a.example.test, policy: one_factor}\n", site("a", a, false))
	syncRules(site("a", a, false), site("a", a, true), one)
	editRules(t, f, func(l []any) []any {
		return set(a, "{domain: a.example.test, policy: two_factor, subject: ['group:admins']}")(t, l)
	})
	want := answers(t, f.ruleList(t), a)
	settled(t, site("a", a, true))
	wantAnswers(t, f, "turned on", a, want)
}

// The new name of a site goes on with what the administrator made of the old.
func TestAHandEditedRuleGoesAlongToTheNextName(t *testing.T) {
	a, x, y := site("a", "a.example.test", true), site("a", "x.example.test", true), site("a", "y.example.test", true)
	for name, edit := range map[string]func([]any) []any{
		"level": func(l []any) []any {
			l[ruleAt(t, l, "x.example.test")] = handRule(t, "{domain: x.example.test, policy: two_factor}")
			return l
		},
		"user": func(l []any) []any {
			l[ruleAt(t, l, "x.example.test")] = handRule(t, "{domain: x.example.test, policy: two_factor, subject: ['user:boss']}")
			return l
		},
		"deleted": func(l []any) []any { i := ruleAt(t, l, "x.example.test"); return slices.Delete(l, i, i+1) },
	} {
		f := startSites(t, "- {domain: a.example.test, policy: one_factor}\n", a)
		syncRules(a, x, nil)
		editRules(t, f, edit)
		want := answers(t, f.ruleList(t), "x.example.test")
		syncRules(x, y, nil)
		wantAnswers(t, f, name, "y.example.test", want)
		settled(t, y)
		wantAnswers(t, f, name+", applied", "y.example.test", want)
	}
}

func TestATwinRenamedByItsConfigurationNameKeepsTheSharedRule(t *testing.T) {
	s1, s2 := site("s1", "a.example.test", true), site("s2", "a.example.test", true)
	twin := site("s2b", "a.example.test", true)
	for _, moved := range []*pycompat.Map{site("s1", "x.example.test", true), site("s1", "a.example.test", false)} {
		for _, order := range []bool{true, false} {
			f := startSites(t, ruleA, s1, s2)
			want := answers(t, f.ruleList(t), "a.example.test")
			req := &siteLoginRequest{Policy: "two_factor", Groups: []string{"admins"}}
			if order {
				syncRules(s1, moved, req)
			}
			syncRules(s2, twin, req)
			if !order {
				syncRules(s1, moved, req)
			}
			settled(t, moved, twin)
			wantAnswers(t, f, "applied", "a.example.test", want)
			if siteUsesRules(moved) {
				wantAnswers(t, f, "applied", "x.example.test", want)
			}
		}
	}
}

func TestADifferentlyRuledAliasClosesItsNewNameUnderAWildcard(t *testing.T) {
	f := startSites(t, "- {domain: w.example.test, policy: deny, subject: ['group:guests']}\n- {domain: w.example.test, policy: two_factor}\n- {domain: '*.example.test', policy: one_factor}\n", site("a", "a.example.test", true, "w.example.test"))
	after := site("a", "a.example.test", true, "x.example.test")
	if note := syncRules(site("a", "a.example.test", true, "w.example.test"), after, nil); note != loginRuleClosed {
		t.Errorf("note %q", note)
	}
	for _, when := range []string{"draft", "applied"} {
		if got := answers(t, f.ruleList(t), "x.example.test"); strings.Contains(got, "factor") {
			t.Errorf("%s: the new name is open: %s\n%s", when, got, f.rules)
		}
		settled(t, after)
	}
}

func TestANewAccessPageUnderAWildcardLetsPeopleSignIn(t *testing.T) {
	gate := pycompat.NewMap("name", "login.example.test", "domain", "login.example.test", "access_gate", true, "authelia_enabled", true)
	for _, rule := range []string{"- {domain: '*.example.test', policy: bypass, resources: ['^/api']}\n", "- {domain: '*.example.test', policy: two_factor, subject: ['group:staff']}\n"} {
		for _, applied := range [][]*pycompat.Map{nil, {gate}} { // new, and back from the trash
			f := startSites(t, rule, applied...)
			for i := 0; i < 3; i++ {
				if got := decide(t, f.ruleList(t), "login.example.test", "user:gus", "192.0.2.1", "/"); i > 0 && got != "one_factor" {
					t.Fatalf("the access page answers %s\n%s", got, f.rules)
				}
				if i == 0 {
					if note := syncRules(nil, gate, nil); note != loginRuleAdded {
						t.Errorf("note %q", note)
					}
				} else {
					settled(t, gate)
				}
			}
		}
	}
}

// Renamed before its first apply, the page still lets everybody sign in.
func TestANewAccessPageRenamedUnderAWildcardLetsPeopleSignIn(t *testing.T) {
	page := func(host string) *pycompat.Map {
		return pycompat.NewMap("name", "gate", "domain", host, "access_gate", true, "authelia_enabled", true)
	}
	for _, target := range []string{"signin.example.test", "signin.example.org"} {
		f := startSites(t, "- {domain: '*.example.test', policy: two_factor, subject: ['group:staff']}\n")
		syncRules(nil, page("login.example.test"), nil)
		syncRules(page("login.example.test"), page(target), nil)
		for _, when := range []string{"draft", "applied"} {
			if got := decide(t, f.ruleList(t), target, "user:gus", "192.0.2.1", "/"); got != "one_factor" {
				t.Errorf("%s: %s answers %s\n%s", when, target, got, f.rules)
			}
			settled(t, page(target))
		}
	}
}

// The editor sends the level it shows. Back at the running name that level,
// shown for the other name, must not reach the running site's rule.
func TestTheLevelShownForADraftNameStaysThere(t *testing.T) {
	a, x := site("a", "a.example.test", true), site("a", "x.example.test", true)
	shown := func(s *pycompat.Map) *siteLoginRequest {
		view := testDeps.LoadSiteLogin(s).view(false, nil)
		req, msg := parseSiteLoginRequest(pycompat.NewMap("policy", view["policy"], "groups", view["groups"]))
		if msg != "" {
			t.Fatal(msg)
		}
		return req
	}
	for _, byHand := range []bool{true, false} {
		f := startSites(t, ruleA, a)
		want := answers(t, f.ruleList(t), "a.example.test")
		if byHand {
			syncRules(a, x, shown(a))
			editRules(t, f, func(l []any) []any { i := ruleAt(t, l, "x.example.test"); return slices.Delete(l, i, i+1) })
		} else {
			syncRules(a, x, &siteLoginRequest{Policy: "one_factor"})
		}
		syncRules(x, a, shown(x))
		wantAnswers(t, f, "back", "a.example.test", want)
		settled(t, a)
		wantAnswers(t, f, "applied", "a.example.test", want)
	}
}

// What the editor shows for a site that waits for a name is what it gets.
func TestTheEditorShowsWhatTheApplyLeaves(t *testing.T) {
	old, fresh := site("old", "b.example.test", true), site("new", "b.example.test", true)
	admins := &siteLoginRequest{Policy: "two_factor", Groups: []string{"admins"}}
	for rules, want := range map[string]string{
		"- {domain: '*.example.test', policy: one_factor}\n": loginRuleManaged,
		"- {domain: b.example.test, policy: one_factor}\n":   loginRuleWaits,
	} {
		startSites(t, rules, old)
		draftIs(t, []*pycompat.Map{old}, fresh)
		if note := syncRules(nil, fresh, admins); note != want {
			t.Errorf("note %q", note)
		}
		before := testDeps.LoadSiteLogin(fresh)
		settled(t, fresh)
		if after := testDeps.LoadSiteLogin(fresh); before.State != after.State || before.Policy != after.Policy || !sameNameSet(before.Groups, after.Groups) {
			t.Errorf("shown %+v, got %+v", before, after)
		}
	}
}

func TestTheRuleKeptForADeletedSiteOutlivesADraftAtItsName(t *testing.T) {
	kept := "- {domain: x.example.test, policy: two_factor, subject: ['group:admins']}\n"
	n, off := site("n", "x.example.test", true), site("n", "a.example.test", false)
	one := &siteLoginRequest{Policy: "one_factor"}
	f := startSites(t, kept)
	want := answers(t, f.ruleList(t), "x.example.test")
	syncRules(nil, n, one)
	settled(t) // deleted again, nothing to apply
	wantAnswers(t, f, "made and deleted", "x.example.test", want)
	f = startSites(t, kept)
	syncRules(nil, off, nil)
	syncRules(off, n, one)
	if got := decide(t, f.ruleList(t), "x.example.test", "user:gus", "192.0.2.1", "/"); got != "one_factor" {
		t.Errorf("the new site answers %s\n%s", got, f.rules)
	}
	draftIs(t, nil)
	testDeps.SettleSiteLoginRules(nil, true)
	wantAnswers(t, f, "discarded", "x.example.test", want)
}

// A fresh installation has no applied configuration before the first apply.
func TestSitesSavedBeforeTheFirstApply(t *testing.T) {
	f := startSites(t, "")
	for _, p := range []string{testDeps.StateWebsites, testDeps.StateVars} {
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	a, b := site("a", "a.example.test", true), site("b", "b.example.test", true)
	moved := site("a", "c.example.test", true)
	gate := pycompat.NewMap("name", "login.example.test", "domain", "login.example.test", "access_gate", true, "authelia_enabled", true)
	syncRules(nil, a, &siteLoginRequest{Policy: "one_factor"})
	syncRules(a, a, &siteLoginRequest{Policy: "two_factor", Groups: []string{"admins"}})
	syncRules(nil, b, nil)
	syncRules(nil, gate, nil)
	syncRules(a, moved, nil)
	for _, when := range []string{"draft", "applied"} {
		if got := testDeps.LoadSiteLogin(moved); got.State != loginStateSimple || got.Policy != "two_factor" || strings.Join(got.Groups, ",") != "admins" {
			t.Errorf("%s: the editor shows %+v", when, got)
		}
		for host, want := range map[string]string{"c.example.test": "deny", "b.example.test": "one_factor", "login.example.test": "one_factor"} {
			if got := decide(t, f.ruleList(t), host, "user:gus", "192.0.2.1", "/"); got != want {
				t.Errorf("%s: %s answers %s\n%s", when, host, got, f.rules)
			}
		}
		if when == "draft" {
			setSites(t, testDeps.StateVars)
			settled(t, moved, b, gate)
		}
	}
}

func TestARenameOvertakenByItsApplyKeepsTheRules(t *testing.T) {
	a, x := site("a", "a.example.test", true), site("a", "x.example.test", true)
	for _, rules := range []string{ruleBoss, ruleBoss + "- {domain: '*.example.test', policy: one_factor}\n"} {
		for _, broken := range []bool{false, true} {
			f := startSites(t, rules, a)
			want := answers(t, f.ruleList(t), "a.example.test")
			draftIs(t, []*pycompat.Map{x}, x)
			if broken {
				repair := breakRules()
				syncRules(a, x, nil)
				repair()
			} else {
				syncRules(a, x, nil)
			}
			settled(t, x)
			wantAnswers(t, f, "applied", "x.example.test", want)
		}
	}
}

// The rules cannot be read at the save, and nothing else is saved before the
// apply. Another site's waiting change must not suffer either.
func TestARenameNotedWithoutTheRulesIsMadeUpForAtTheApply(t *testing.T) {
	a, b := site("a", "a.example.test", true), site("b", "b.example.test", true)
	x, y := site("a", "x.example.test", true), site("b", "y.example.test", true)
	f := startSites(t, ruleBoss+ruleB, a, b)
	wantA, wantB := answers(t, f.ruleList(t), "a.example.test"), answers(t, f.ruleList(t), "b.example.test")
	syncRules(b, y, nil)
	load := testDeps.autheliaLoadRulesYAML
	testDeps.autheliaLoadRulesYAML = func() (string, error) { return "", os.ErrDeadlineExceeded }
	syncRules(a, x, nil)
	testDeps.autheliaLoadRulesYAML = load
	settled(t, x, y)
	wantAnswers(t, f, "applied", "x.example.test", wantA)
	wantAnswers(t, f, "applied", "y.example.test", wantB)
	if len(f.ruleList(t)) != 5 { // a rule by user is not the site editor's to remove
		t.Errorf("rules are left:\n%s", f.rules)
	}
}

// The alias stays with the site; its other name got rules by hand and moved on.
func TestTheNameThatStaysKeepsItsRuleBesideAHandEditedOne(t *testing.T) {
	a := site("a", "a.example.test", true, "alias.example.test")
	x, y := site("a", "x.example.test", true, "alias.example.test"), site("a", "y.example.test", true, "alias.example.test")
	f := startSites(t, "- {domain: [a.example.test, alias.example.test], policy: two_factor, subject: ['group:admins']}\n", a)
	want := answers(t, f.ruleList(t), "alias.example.test")
	syncRules(a, x, nil)
	editRules(t, f, func(l []any) []any {
		l[ruleAt(t, l, "x.example.test")] = handRule(t, "{domain: x.example.test, policy: two_factor, subject: ['user:ann'], resources: ['^/api']}")
		return l
	})
	byHand := answers(t, f.ruleList(t), "x.example.test")
	syncRules(x, y, nil)
	settled(t, y)
	wantAnswers(t, f, "applied", "alias.example.test", want)
	wantAnswers(t, f, "applied", "y.example.test", byHand)
}

// The rule was taken away by hand, so a wildcard decides; the next rename is
// saved while the rules cannot follow.
func TestALostSourceIsNotMistakenForTheOldOne(t *testing.T) {
	a, x, y := site("a", "a.example.test", true), site("a", "x.example.test", true), site("a", "y.example.org", true)
	f := startSites(t, ruleA+"- {domain: '*.example.test', policy: one_factor, subject: ['group:guests']}\n", a)
	syncRules(a, x, nil)
	editRules(t, f, func(l []any) []any {
		return slices.DeleteFunc(l, func(r any) bool {
			rule, _ := pycompat.AsMap(r)
			return slices.Contains(ruleDomainList(rule), "x.example.test")
		})
	})
	want := answers(t, f.ruleList(t), "x.example.test")
	repair := breakRules()
	syncRules(x, y, nil)
	repair()
	settled(t, y)
	wantAnswers(t, f, "applied", "y.example.org", want)
}

// A new site under the configuration name of one renamed and deleted in the
// same draft has nothing of it.
func TestANewSiteUnderAReusedNameStartsAfresh(t *testing.T) {
	a, x, y := site("a", "a.example.test", true), site("a", "x.example.test", true), site("a", "y.example.test", true)
	f := startSites(t, ruleA, a)
	want := answers(t, f.ruleList(t), "a.example.test")
	syncRules(a, x, nil)
	syncRules(nil, y, nil)
	wantAnswers(t, f, "draft", "a.example.test", want)
	settled(t, y)
	if got := decide(t, f.ruleList(t), "y.example.test", "user:gus", "192.0.2.1", "/"); got != "one_factor" {
		t.Errorf("the new site answers %s\n%s", got, f.rules)
	}
}

// The running site's rule is edited by hand after a level was chosen for the
// new name: the edit is the later word.
func TestAnEditOfTheRunningSitesRuleReachesTheDraftName(t *testing.T) {
	a, x, b := site("a", "a.example.test", true), site("a", "x.example.test", true), site("b", "b.example.test", true)
	f := startSites(t, ruleA+ruleB, a, b)
	syncRules(a, x, &siteLoginRequest{Policy: "one_factor"})
	editRules(t, f, func(l []any) []any {
		l[ruleAt(t, l, "a.example.test")] = handRule(t, "{domain: a.example.test, policy: two_factor, subject: ['group:guests']}")
		return l
	})
	want := answers(t, f.ruleList(t), "a.example.test")
	syncRules(b, b, nil)
	wantAnswers(t, f, "draft", "x.example.test", want)
	settled(t, x, b)
	wantAnswers(t, f, "applied", "x.example.test", want)
}

// The running site's rule is deleted by hand while its next name is still in
// use by another site: that name is closed, not opened to everybody.
func TestADeletedSourceRuleClosesANameThatWaits(t *testing.T) {
	a, b := site("a", "a.example.test", true), site("b", "b.example.test", true)
	next, moved := site("a", "b.example.test", true), site("b", "c.example.test", true)
	f := startSites(t, ruleA+ruleB, a, b)
	syncRules(b, moved, nil)
	syncRules(a, next, nil)
	editRules(t, f, func(l []any) []any { i := ruleAt(t, l, "a.example.test"); return slices.Delete(l, i, i+1) })
	syncRules(moved, moved, nil)
	settled(t, next, moved)
	if got := decide(t, f.ruleList(t), "b.example.test", "user:gus", "192.0.2.1", "/"); got != "deny" {
		t.Errorf("answers %s\n%s", got, f.rules)
	}
}

// Two sites share a name, one of them without Authelia. The rule goes with the
// site that had it.
func TestTheRuleLeavesWithTheSiteThatUsedIt(t *testing.T) {
	a, off := site("a", "a.example.test", true), site("copy", "a.example.test", false)
	x, on := site("a", "x.example.test", true), site("copy", "a.example.test", true)
	f := startSites(t, ruleA, a, off)
	want := answers(t, f.ruleList(t), "a.example.test")
	syncRules(a, x, nil)
	syncRules(off, on, nil)
	wantAnswers(t, f, "draft", "a.example.test", want)
	settled(t, x, on)
	wantAnswers(t, f, "applied", "x.example.test", want)
	if got := decide(t, f.ruleList(t), "a.example.test", "user:gus", "192.0.2.1", "/"); got != "one_factor" {
		t.Errorf("the other site answers %s\n%s", got, f.rules)
	}
}

func TestANameWithoutARuleBesideOneWithHandMadeRulesGetsItsOwn(t *testing.T) {
	fresh := site("new", "b.example.test", true, "c.example.test")
	f := startSites(t, "- {domain: b.example.test, policy: two_factor, subject: ['user:boss'], resources: ['^/api']}\n")
	want := answers(t, f.ruleList(t), "b.example.test")
	syncRules(nil, fresh, nil)
	for _, when := range []string{"draft", "applied"} {
		wantAnswers(t, f, when, "b.example.test", want)
		if got := decide(t, f.ruleList(t), "c.example.test", "user:gus", "192.0.2.1", "/"); got != "one_factor" {
			t.Errorf("%s: %s\n%s", when, got, f.rules)
		}
		settled(t, fresh)
	}
}

// The level of a discarded draft must not come back with the next one.
func TestALevelOfADiscardedDraftIsForgotten(t *testing.T) {
	a, x, z := site("a", "a.example.test", true), site("a", "x.example.test", true), site("a", "z.example.test", true)
	f := startSites(t, ruleA, a)
	want := answers(t, f.ruleList(t), "a.example.test")
	syncRules(a, x, &siteLoginRequest{Policy: "one_factor"})
	draftIs(t, []*pycompat.Map{a}, a)
	repair := breakRules()
	testDeps.SettleSiteLoginRules(nil, true)
	repair()
	syncRules(a, z, nil)
	wantAnswers(t, f, "draft", "z.example.test", want)
	settled(t, z)
	wantAnswers(t, f, "applied", "z.example.test", want)
}

// One name has rules made by hand, the other none. The rule the second one got
// when Authelia was switched on stays when the first one goes.
func TestANameKeepsItsNewRuleWhenItsNeighbourGoes(t *testing.T) {
	const rules = "- {domain: a.example.test, policy: one_factor, networks: ['10.0.0.1']}\n"
	both, one := site("a", "a.example.test", true, "b.example.test"), site("a", "b.example.test", true)
	for _, known := range []bool{true, false} {
		f := startSites(t, rules)
		if known {
			off := site("a", "a.example.test", false, "b.example.test")
			f = startSites(t, rules, off)
			syncRules(off, both, nil)
		} else {
			syncRules(nil, both, nil)
		}
		syncRules(both, one, nil)
		for _, when := range []string{"draft", "applied"} {
			if got := decide(t, f.ruleList(t), "b.example.test", "user:gus", "192.0.2.1", "/"); got != "one_factor" {
				t.Errorf("%v, %s: %s\n%s", known, when, got, f.rules)
			}
			settled(t, one)
		}
	}
}

// A running name that Authelia refuses for want of a rule is not opened by the
// loss of its neighbour.
func TestARunningNameWithoutARuleStaysClosed(t *testing.T) {
	both, one := site("a", "a.example.test", true, "b.example.test"), site("a", "b.example.test", true)
	f := startSites(t, ruleBoss, both)
	want := answers(t, f.ruleList(t), "b.example.test")
	syncRules(both, one, nil)
	settled(t, one)
	wantAnswers(t, f, "applied", "b.example.test", want)
}

// Authelia is out of reach after an apply. Whoever takes the configuration name
// of the renamed site meanwhile must not make its rules forgotten.
func TestAnOwedRenameOutlivesTheReuseOfItsConfigurationName(t *testing.T) {
	a, b := site("a", "a.example.test", true), site("b", "b.example.test", true)
	x, y := site("a", "x.example.test", true), site("a", "y.example.test", true)
	c := site("b", "c.example.test", true)
	for _, taker := range []string{"a new site", "another site", "another renamed site"} {
		f := startSites(t, ruleA+ruleB+"- {domain: x.example.test, policy: one_factor}\n", a, b)
		want := answers(t, f.ruleList(t), "a.example.test")
		b := b
		if taker == "another renamed site" {
			syncRules(b, c, nil)
			b = c
		}
		syncRules(a, x, nil)
		draftIs(t, []*pycompat.Map{x, b}, x, b)
		repair := breakRules()
		testDeps.SettleSiteLoginRules(nil, false)
		draft := []*pycompat.Map{b, y}
		if taker == "a new site" {
			syncRules(nil, y, nil)
		} else {
			renamed := site("a", siteLoginNames(b)[0], true)
			draft = draft[1:]
			draft[0] = y
			syncRules(b, renamed, nil)
			syncRules(renamed, y, nil)
		}
		setSites(t, testDeps.WebsitesYAML, draft...)
		repair()
		syncRules(y, y, nil)
		wantAnswers(t, f, taker, "x.example.test", want)
		settled(t, draft...)
		if got := decide(t, f.ruleList(t), siteLoginNames(y)[0], "user:gus", "192.0.2.1", "/"); got != "one_factor" {
			t.Errorf("%s answers %s\n%s", taker, got, f.rules)
		}
	}
}

// The same through two applies: the new site is the one that runs now.
func TestTwoOwedChangesOfOneNameAreToldApart(t *testing.T) {
	a, x, y := site("a", "a.example.test", true), site("a", "x.example.test", true), site("a", "y.example.test", true)
	f := startSites(t, ruleA, a)
	repair := breakRules()
	syncRules(a, x, nil)
	draftIs(t, []*pycompat.Map{x}, x)
	testDeps.SettleSiteLoginRules(nil, false)
	syncRules(nil, y, nil)
	draftIs(t, []*pycompat.Map{y}, y)
	testDeps.SettleSiteLoginRules(nil, false)
	repair()
	settled(t, y)
	if got := decide(t, f.ruleList(t), "y.example.test", "user:gus", "192.0.2.1", "/"); got != "one_factor" {
		t.Errorf("the new site answers %s\n%s", got, f.rules)
	}
}

var adminsLevel = &siteLoginRequest{Policy: "two_factor", Groups: []string{"admins"}}

func wantAdminsOnly(t *testing.T, f *loginFixture, when, host string) {
	t.Helper()
	wantAnswers(t, f, when, host, answers(t, []any{buildSiteLoginRule([]string{host}, *adminsLevel)}, host))
}

// The running site has no rule the chosen level could be left to.
func TestALevelChosenWithAutheliaSwitchedOnOutlivesAnAliasDroppedAgain(t *testing.T) {
	off, on := site("a", "a.example.test", false), site("a", "a.example.test", true)
	for _, level := range []*siteLoginRequest{adminsLevel, nil} { // nil: saved without the editor
		for _, running := range []*pycompat.Map{off, on} {
			f := startSites(t, "", running)
			both := site("a", "a.example.test", true, "www.example.test")
			if running == on {
				both = site("a", "x.example.test", true)
				if level == nil {
					continue
				}
			}
			syncRules(running, both, adminsLevel)
			syncRules(both, on, level)
			wantAdminsOnly(t, f, "draft", "a.example.test")
			settled(t, on)
			wantAdminsOnly(t, f, "applied", "a.example.test")
		}
	}
}

func TestTheLevelOfADraftNameStaysThereAfterAConfigurationRename(t *testing.T) {
	a, x, back := site("a", "a.example.test", true), site("s5", "x.example.test", true), site("s5", "a.example.test", true)
	f := startSites(t, ruleA, a)
	open := &siteLoginRequest{Policy: "one_factor"}
	syncRules(a, x, open)
	syncRules(x, back, open)
	wantAdminsOnly(t, f, "draft", "a.example.test")
	settled(t, back)
	wantAdminsOnly(t, f, "applied", "a.example.test")
}

func TestANewSiteWithoutAutheliaDoesNotTakeADeletedSitesRule(t *testing.T) {
	a, x, z := site("a", "a.example.test", true), site("a", "x.example.test", true), site("a", "z.example.test", false)
	f := startSites(t, ruleA, a)
	syncRules(a, x, nil)
	syncRules(nil, z, nil)
	settled(t, z)
	wantAdminsOnly(t, f, "applied", "a.example.test")
}

// The apply is owed when the next name and its level are chosen.
func TestALevelForTheNextNameStaysOffTheOneJustApplied(t *testing.T) {
	a, x, y := site("a", "a.example.test", true), site("a", "x.example.test", true), site("a", "y.example.test", true)
	for _, discard := range []bool{true, false} {
		f := startSites(t, ruleA, a)
		syncRules(a, x, nil)
		draftIs(t, []*pycompat.Map{x}, x)
		repair := breakRules()
		testDeps.SettleSiteLoginRules(nil, false)
		setSites(t, testDeps.WebsitesYAML, y)
		syncRules(x, y, &siteLoginRequest{Policy: "one_factor"})
		if discard {
			setSites(t, testDeps.WebsitesYAML, x)
			testDeps.SettleSiteLoginRules(nil, true)
		}
		repair()
		testDeps.SettleSiteLoginRules(nil, false)
		wantAdminsOnly(t, f, "repaired", "x.example.test")
		if !discard {
			settled(t, y)
			if got := decide(t, f.ruleList(t), "y.example.test", "user:gus", "192.0.2.1", "/"); got != "one_factor" {
				t.Errorf("the next name answers %s\n%s", got, f.rules)
			}
		}
	}
}

// The copy of a wildcard's rule is one the editor can show and change.
func TestALevelChosenForACopiedRuleIsUsed(t *testing.T) {
	a, x, y := site("a", "a.example.test", true), site("a", "x.example.org", true), site("a", "y.example.org", true)
	for _, next := range []*pycompat.Map{x, y} {
		f := startSites(t, "- {domain: '*.example.test', policy: one_factor}\n", a)
		want := answers(t, f.ruleList(t), "a.example.test")
		syncRules(a, x, nil)
		syncRules(x, next, adminsLevel)
		host := siteLoginNames(next)[0]
		wantAdminsOnly(t, f, "draft", host)
		wantAnswers(t, f, "draft", "a.example.test", want)
		settled(t, next)
		wantAdminsOnly(t, f, "applied", host)
	}
}

// Switched off, renamed and on again: the editor goes on showing the level.
func TestTheEditorRemembersTheLevelWhileAutheliaIsOff(t *testing.T) {
	on, off := site("n", "n.example.test", true), site("n", "n.example.test", false)
	movedOff, moved := site("n", "m.example.test", false), site("n", "m.example.test", true)
	f := startSites(t, "")
	syncRules(nil, on, adminsLevel)
	syncRules(on, off, nil)
	syncRules(off, movedOff, nil)
	if got := testDeps.LoadSiteLogin(movedOff); got.State != loginStateSimple || got.Policy != "two_factor" || !sameNameSet(got.Groups, adminsLevel.Groups) {
		t.Errorf("the editor shows %+v", got)
	}
	syncRules(movedOff, moved, nil)
	wantAdminsOnly(t, f, "draft", "m.example.test")
}

func TestANameWithItsNewRuleCanMoveOn(t *testing.T) {
	both, one, next := site("a", "a.example.test", true, "b.example.test"), site("a", "b.example.test", true), site("a", "d.example.test", true)
	for _, level := range []*siteLoginRequest{adminsLevel, nil} {
		f := startSites(t, "- {domain: a.example.test, policy: one_factor, networks: ['10.0.0.1']}\n")
		syncRules(nil, both, nil)
		syncRules(both, one, nil)
		syncRules(one, next, level)
		for _, when := range []string{"draft", "applied"} {
			if level != nil {
				wantAdminsOnly(t, f, when, "d.example.test")
			} else if got := decide(t, f.ruleList(t), "d.example.test", "user:gus", "192.0.2.1", "/"); got != "one_factor" {
				t.Errorf("%s: %s\n%s", when, got, f.rules)
			}
			settled(t, next)
		}
	}
}

// Two renames, each applied, while the rules cannot be saved.
func TestTwoOwedRenamesFollowOneAnother(t *testing.T) {
	a, x, y := site("a", "a.example.test", true), site("a", "x.example.test", true), site("a", "y.example.test", true)
	f := startSites(t, ruleA+"- {domain: x.example.test, policy: bypass}\n", a)
	repair := breakRules()
	syncRules(a, x, nil)
	draftIs(t, []*pycompat.Map{x}, x)
	testDeps.SettleSiteLoginRules(nil, false)
	syncRules(x, y, nil)
	draftIs(t, []*pycompat.Map{y}, y)
	testDeps.SettleSiteLoginRules(nil, false)
	repair()
	settled(t, y)
	wantAdminsOnly(t, f, "applied", "y.example.test")
}

// Saved again while an apply waits for its confirmation: what runs then is an
// earlier form of the draft.
func TestAnApplyOfAnEarlierFormOfTheDraft(t *testing.T) {
	a, b, c := site("a", "a.example.test", true), site("b", "b.example.test", true), site("c", "c.example.test", true)
	f := startSites(t, ruleA, a)
	syncRules(a, b, nil)
	syncRules(b, c, nil)
	draftIs(t, []*pycompat.Map{b}, c)
	testDeps.SettleSiteLoginRules(nil, false)
	wantAdminsOnly(t, f, "running", "b.example.test")
	wantAdminsOnly(t, f, "draft", "c.example.test")
	settled(t, c)
	wantAdminsOnly(t, f, "applied", "c.example.test")
}

// A new site that had the configuration name of a running one for a while and
// was deleted has no say in that one's rules.
func TestAConfigurationNamePassedThroughIsNotTheSites(t *testing.T) {
	a, renamed, fresh := site("a", "a.example.test", true), site("r", "a.example.test", true), site("n", "n.example.test", true)
	passing, gone := site("a", "n.example.test", true), site("z", "n.example.test", true)
	f := startSites(t, ruleA, a)
	syncRules(nil, fresh, &siteLoginRequest{Policy: "one_factor"})
	syncRules(a, renamed, nil)
	syncRules(fresh, passing, nil)
	syncRules(passing, gone, nil)
	syncRules(renamed, a, nil)
	settled(t, a)
	wantAdminsOnly(t, f, "applied", "a.example.test")
}

// The first rename is saved while an apply of the old form waits for its
// confirmation.
func TestARenameDuringAnApplyOfTheOldForm(t *testing.T) {
	a, b, other := site("a", "a.example.test", true), site("b", "b.example.test", true), site("o", "o.example.test", false)
	f := startSites(t, ruleA, a)
	syncRules(a, b, nil)
	draftIs(t, []*pycompat.Map{a, other}, b, other)
	testDeps.SettleSiteLoginRules(nil, false)
	wantAdminsOnly(t, f, "running", "a.example.test")
	wantAdminsOnly(t, f, "draft", "b.example.test")
	draftIs(t, []*pycompat.Map{a, other}, a, other)
	testDeps.SettleSiteLoginRules(nil, true)
	if len(covering(f.ruleList(t), []string{"b.example.test"})) > 0 {
		t.Errorf("the discarded name keeps a rule:\n%s", f.rules)
	}
}

// The form saved last is discarded while the rules cannot follow; the next
// draft of another site must not bring it back.
func TestADiscardedFormDoesNotComeBack(t *testing.T) {
	a, b, c := site("a", "a.example.test", true), site("b", "b.example.test", true), site("c", "c.example.test", true)
	other, moved := site("o", "o.example.test", true), site("o", "p.example.test", true)
	f := startSites(t, ruleA+"- {domain: o.example.test, policy: one_factor}\n", a, other)
	syncRules(a, b, nil)
	syncRules(b, c, nil)
	draftIs(t, []*pycompat.Map{b, other}, b, other)
	repair := breakRules()
	testDeps.SettleSiteLoginRules(nil, true)
	repair()
	setSites(t, testDeps.WebsitesYAML, b, moved)
	syncRules(other, moved, nil)
	wantAdminsOnly(t, f, "running", "b.example.test")
	if len(covering(f.ruleList(t), []string{"c.example.test"})) > 0 {
		t.Errorf("a rule for the discarded name:\n%s", f.rules)
	}
}

func TestARenameToADeletedDraftSitesNameKeepsItsOwnRules(t *testing.T) {
	a, x := site("a", "a.example.test", true), site("a", "x.example.test", true)
	named, y := site("n", "x.example.test", true), site("n", "y.example.test", true)
	f := startSites(t, ruleA, a)
	syncRules(a, x, nil)
	syncRules(nil, site("n", "n.example.test", true), &siteLoginRequest{Policy: "one_factor"})
	syncRules(x, named, nil)
	syncRules(named, y, nil)
	wantAdminsOnly(t, f, "draft", "y.example.test")
	settled(t, y)
	wantAdminsOnly(t, f, "applied", "y.example.test")
}

// The site runs without Authelia, but its name has a rule.
func TestARuleOfANameWithoutAutheliaSurvivesADraftOfAnotherOne(t *testing.T) {
	off, x, on := site("a", "a.example.test", false), site("a", "x.example.test", true), site("a", "a.example.test", true)
	open := &siteLoginRequest{Policy: "one_factor"}
	for _, sent := range []*siteLoginRequest{nil, open} {
		f := startSites(t, ruleA, off)
		syncRules(off, x, open)
		syncRules(x, on, sent)
		settled(t, on)
		wantAdminsOnly(t, f, "applied", "a.example.test")
	}
}

func TestALevelForAnAliasThatWaitsIsNotCalledManaged(t *testing.T) {
	a, b, moved := site("a", "a.example.test", true), site("b", "b.example.test", true), site("b", "c.example.test", true)
	both := site("a", "a.example.test", true, "b.example.test")
	f := startSites(t, ruleA+"- {domain: b.example.test, policy: two_factor, subject: ['user:boss']}\n", a, b)
	syncRules(b, moved, nil)
	if note := syncRules(a, both, &siteLoginRequest{Policy: "one_factor"}); note != loginRuleWaits {
		t.Errorf("note %q", note)
	}
	settled(t, both, moved)
	if got := decide(t, f.ruleList(t), "b.example.test", "user:gus", "192.0.2.1", "/"); got != "one_factor" {
		t.Errorf("the alias answers %s\n%s", got, f.rules)
	}
}

// A service site put in the place of a deleted one waits for the apply: until
// then the old site runs there.
func TestAnAccessPageInPlaceOfADeletedSiteWaits(t *testing.T) {
	old := site("app", "app.example.test", true)
	page := pycompat.NewMap("name", "app", "domain", "app.example.test", "access_gate", true, "authelia_enabled", true)
	f := startSites(t, "- {domain: '*.example.test', policy: two_factor, subject: ['group:admins']}\n", old)
	draftIs(t, []*pycompat.Map{old}, page)
	syncRules(nil, page, nil)
	wantAdminsOnly(t, f, "draft", "app.example.test")
	settled(t, page)
	if got := decide(t, f.ruleList(t), "app.example.test", "user:gus", "192.0.2.1", "/"); got != "one_factor" {
		t.Errorf("the page answers %s\n%s", got, f.rules)
	}
}

// The rule the new site found at its name leaves with another site.
func TestALevelSentForANewSiteOutlivesTheRuleItFound(t *testing.T) {
	off, moved, fresh := site("s", "app.example.test", false), site("s", "x.example.test", true), site("n", "app.example.test", true)
	f := startSites(t, "- {domain: app.example.test, policy: two_factor, subject: ['group:admins']}\n", off)
	syncRules(off, moved, nil)
	syncRules(nil, fresh, adminsLevel)
	settled(t, moved, fresh)
	wantAdminsOnly(t, f, "applied", "app.example.test")
	wantAdminsOnly(t, f, "applied", "x.example.test")
}

// The configuration name is free again, but its former site still runs under
// another host name. No journal exists yet.
func TestASiteAddedAtADeletedSitesConfigurationNameIsNotThatSite(t *testing.T) {
	for _, restored := range []bool{false, true} {
		old := site("old.example.test", "app.example.test", true)
		f := startSites(t, "- {domain: app.example.test, policy: two_factor, subject: ['group:admins']}\n", old)
		simpleFixture(t, accessBaseYML, "sites: []\n")
		off, on := site("old.example.test", "old.example.test", false), site("old.example.test", "old.example.test", true)
		if restored {
			if ok, msg, _ := testDeps.restoreSite(testDeps.NewOp(), off, nil); !ok {
				t.Fatal(msg)
			}
		} else {
			req, msg := parseSimpleSiteFixture(pycompat.NewMap("domain", "old.example.test", "host", "192.0.2.1", "port", int64(80), "access", "everyone"), true)
			if msg != "" {
				t.Fatal(msg)
			}
			if ok, msg, _ := testDeps.simpleCreateSite(testDeps.NewOp(), req); !ok {
				t.Fatal(msg)
			}
		}
		syncRules(off, on, &siteLoginRequest{Policy: "one_factor"})
		for _, when := range []string{"draft", "applied"} {
			wantAdminsOnly(t, f, when, "app.example.test")
			if got := decide(t, f.ruleList(t), "old.example.test", "user:gus", "192.0.2.1", "/"); got != "one_factor" {
				t.Errorf("%s: the new site answers %s\n%s", when, got, f.rules)
			}
			settled(t, on)
		}
	}
}

// The site's rule went to its alias, which then is the only name.
func TestARuleCarriedToAFormerAliasGoesFurther(t *testing.T) {
	both, one := site("a", "a.example.test", true, "c.example.test"), site("a", "a.example.test", true)
	alias, next := site("a", "c.example.test", true), site("a", "d.example.test", true)
	f := startSites(t, ruleBoss, both)
	want := answers(t, f.ruleList(t), "a.example.test")
	syncRules(both, one, nil)
	syncRules(one, alias, nil)
	syncRules(alias, next, nil)
	wantAnswers(t, f, "draft", "d.example.test", want)
	settled(t, next)
	wantAnswers(t, f, "applied", "d.example.test", want)
}

// Random drafts: a running site never notices one, a discard leaves the rules
// as they were, and after an apply every site has the answers it always had.
func TestRandomDraftsKeepEverySitesAnswers(t *testing.T) {
	type model struct {
		id    int
		name  string
		hosts []string
		on    bool
		want  string // the answers at every name, "" when they may be anything
		bare  bool   // left without any rule by hand: a save after the apply adds one
	}
	eff := func(m model) *pycompat.Map { return site(m.name, m.hosts[0], m.on, m.hosts[1:]...) }
	copyOf := func(list []model) []model {
		out := slices.Clone(list)
		for i := range out {
			out[i].hosts = slices.Clone(out[i].hosts)
		}
		return out
	}
	kinds := slices.Sorted(maps.Keys(ruleKinds))
	hosts := []string{"app.example.test", "b.example.test", "c.example.test", "d.example.org", "e.example.org", "f.example.net"}
	names := []string{"s1", "s2", "s3", "s4", "s5"}
	for seed := int64(0); seed < 40 && !t.Failed(); seed++ {
		r := rand.New(rand.NewSource(seed))
		text := adminRules
		var draft []model
		for i := 0; i < 1+r.Intn(3); i++ {
			kind := kinds[r.Intn(len(kinds))]
			text += strings.ReplaceAll(strings.ReplaceAll(ruleKinds[kind], "app.example.test", hosts[i]), "'^app", "'^"+hosts[i][:strings.Index(hosts[i], ".")]) + "\n"
			draft = append(draft, model{id: i, name: names[i], hosts: []string{hosts[i]}, on: true})
		}
		for _, extra := range []string{"- {domain: '*.example.org', policy: one_factor, subject: ['group:guests']}\n", "- {domain: d.example.org, policy: one_factor}\n", "- {domain: f.example.net, policy: bypass}\n"} {
			if r.Intn(3) == 0 {
				text = extra + text
			}
		}
		f := newLoginFixture(t, text, "example.test")
		for i := range draft {
			draft[i].want = answers(t, f.ruleList(t), draft[i].hosts[0])
		}
		list := func(m []model) (out []*pycompat.Map) {
			for _, s := range m {
				out = append(out, eff(s))
			}
			return out
		}
		useApplied(t, list(draft)...)
		dir := t.TempDir()
		testDeps.WebsitesYAML, testDeps.ConfigYAML = filepath.Join(dir, "websites.yml"), filepath.Join(dir, "vars.yml")
		setSites(t, testDeps.ConfigYAML)
		live, base := copyOf(draft), f.rules
		var trail []string
		fail := func(format string, args ...any) {
			t.Helper()
			t.Errorf("seed %d\n%s\n%s\nstart:\n%s\nnow:\n%s", seed, strings.Join(trail, "\n"), fmt.Sprintf(format, args...), text, f.rules)
		}
		free := func(all []string, used func(model) []string) string {
			for _, i := range r.Perm(len(all)) {
				if !slices.ContainsFunc(draft, func(m model) bool { return slices.Contains(used(m), all[i]) }) {
					return all[i]
				}
			}
			return ""
		}
		freeHost := func() string { return free(hosts, func(m model) []string { return m.hosts }) }
		freeName := func() string { return free(names, func(m model) []string { return []string{m.name} }) }
		save, broken, behind := testDeps.autheliaSaveRulesFromYAML, false, false
		byHand := map[string]bool{}
		followed, edited := true, false // the rules know the last save; were edited by hand
		chosen := false                 // a level went into the rules of a running site
		// What the editor sends: the level it shows, or another one. want are the
		// answers of a new choice.
		levels := []siteLoginRequest{{Policy: "one_factor"}, {Policy: "two_factor", Groups: []string{"staff"}}, {Policy: "two_factor", Groups: []string{"admins", "guests"}}}
		told := func(note string) bool { // the answer says that the rules by hand decide
			return note == loginRuleManaged || note == loginRuleCopied || note == loginRuleClosed
		}
		level := func(eff *pycompat.Map, on bool) (req *siteLoginRequest, want string) {
			view := testDeps.LoadSiteLogin(eff).view(false, nil)
			kind := r.Intn(3)
			if !on || view["editable"] != true || kind == 0 {
				return nil, ""
			}
			req, msg := parseSiteLoginRequest(pycompat.NewMap("policy", view["policy"], "groups", view["groups"]))
			if msg != "" {
				t.Fatal(msg)
			}
			if next := levels[r.Intn(len(levels))]; kind == 1 && !broken && followed && !behind && !edited &&
				(next.Policy != req.Policy || !sameNameSet(next.Groups, req.Groups)) {
				trail = append(trail, fmt.Sprintf("choose %v", next))
				return &next, answers(t, []any{buildSiteLoginRule([]string{"any.example.test"}, next)}, "any.example.test")
			}
			return req, ""
		}
		same := func(m model) *model {
			for i := range live {
				if live[i].id == m.id {
					return &live[i]
				}
			}
			return nil
		}
		for step := 0; step < 12 && !t.Failed(); step++ {
			broken = r.Intn(8) == 0
			testDeps.autheliaSaveRulesFromYAML = save
			if broken {
				testDeps.autheliaSaveRulesFromYAML = func(*Op, string, []any) (bool, string) { return false, "down" }
			}
			op := r.Intn(14)
			if op > 11 {
				i := 0
				if len(draft) > 0 {
					i = r.Intn(len(draft))
				}
				if len(draft) == 0 || !followed || behind || !draft[i].on || len(draft[i].hosts) > 1 ||
					slices.ContainsFunc(live, func(m model) bool { return m.on && slices.Contains(m.hosts, draft[i].hosts[0]) }) {
					continue
				}
				m := &draft[i]
				if byHand[m.hosts[0]] { // a site that left the name may still take its rules along
					for k := range draft {
						if s := same(draft[k]); s == nil || !sameNameSet(s.hosts, draft[k].hosts) {
							draft[k].want = ""
						}
					}
				}
				byHand[m.hosts[0]] = true
				edit := []string{"{domain: %s, policy: deny, subject: ['group:guests']}", "{domain: %s, policy: two_factor, subject: ['user:boss']}",
					"{domain: %s, policy: two_factor, subject: ['group:staff']}", "{domain: %s, policy: one_factor}", ""}[r.Intn(5)]
				trail = append(trail, fmt.Sprintf("by hand at %s: %s", m.hosts[0], edit))
				editRules(t, f, func(l []any) []any {
					if edit == "" || r.Intn(2) == 0 { // in place of the site's own
						l = slices.DeleteFunc(l, func(v any) bool {
							rule, _ := pycompat.AsMap(v)
							return sameNameSet(ruleDomainList(rule), m.hosts)
						})
					}
					if edit != "" {
						l = slices.Insert(l, r.Intn(len(l)+1), handRule(t, fmt.Sprintf(edit, m.hosts[0])))
					}
					return l
				})
				m.want, edited = answers(t, f.ruleList(t), m.hosts[0]), true
				m.bare = analyzeSiteLogin(f.ruleList(t), m.hosts).State == loginStateNone
				continue
			}
			if len(draft) == 0 && op < 9 {
				op = 9
			}
			if op < 9 {
				i := r.Intn(len(draft))
				before, m := copyOf(draft)[i], &draft[i]
				switch host := freeHost(); {
				case op < 3 && host != "":
					m.hosts[0] = host
				case op == 3 && host != "":
					m.hosts = append(m.hosts, host)
				case op == 4 && len(m.hosts) > 1:
					m.hosts = m.hosts[1:]
				case op == 5:
					m.on = !m.on
				case op == 6 && freeName() != "":
					m.name = freeName()
				case op == 7:
					trail = append(trail, "delete "+m.name)
					draft = slices.Delete(draft, i, i+1)
					setSites(t, testDeps.WebsitesYAML, list(draft)...)
					continue
				}
				trail = append(trail, fmt.Sprintf("%s %v %v -> %s %v %v broken=%v", before.name, before.hosts, before.on, m.name, m.hosts, m.on, broken))
				setSites(t, testDeps.WebsitesYAML, list(draft)...)
				if s := same(*m); s != nil && s.on && sameNameSet(s.hosts, m.hosts) {
					m.want, m.bare = s.want, false
				} else if edited && slices.ContainsFunc(live, func(l model) bool { return overlaps(l.hosts, m.hosts) }) {
					m.want = "" // a name that ran keeps its rules, the others have the edited ones
				}
				req, want := level(eff(before), m.on)
				if note := syncRules(eff(before), eff(*m), req); want != "" && !told(note) {
					m.want, m.bare = want, false
					if s := same(*m); s != nil && s.on && sameNameSet(s.hosts, m.hosts) {
						s.want, chosen = want, true
					}
				}
				if before.on || m.on { // any other save leaves the rules alone
					followed = !broken
				}
			} else if op == 9 {
				host, name := freeHost(), freeName()
				if host == "" || name == "" {
					continue
				}
				m := model{id: 100 + step, name: name, hosts: []string{host}, on: r.Intn(4) > 0}
				for _, l := range live { // back from the trash
					if l.name == name && sameNameSet(l.hosts, m.hosts) {
						m.id = l.id
					}
				}
				trail = append(trail, fmt.Sprintf("new %s %s %v broken=%v", name, host, m.on, broken))
				req, want := level(eff(m), m.on)
				draft = append(draft, m)
				setSites(t, testDeps.WebsitesYAML, list(draft)...)
				if note := syncRules(nil, eff(m), req); !told(note) {
					draft[len(draft)-1].want = want
					if s := same(m); want != "" && s != nil && s.on && m.on {
						s.want, chosen = want, true
					}
				}
				if m.on {
					followed = !broken
				}
			} else {
				shown := map[string]siteLogin{}
				if followed && !behind {
					for _, m := range draft {
						if m.on {
							shown[m.name] = testDeps.LoadSiteLogin(eff(m))
						}
					}
				}
				followed = !broken
				if op == 10 {
					trail = append(trail, fmt.Sprintf("discard broken=%v", broken))
					draft = copyOf(live)
				} else {
					trail = append(trail, fmt.Sprintf("apply broken=%v", broken))
					for i := range draft {
						if !draft[i].on || draft[i].bare {
							draft[i].want = "" // its own rule goes
						}
					}
					live = copyOf(draft)
					setSites(t, testDeps.StateWebsites, list(live)...)
				}
				setSites(t, testDeps.WebsitesYAML, list(draft)...)
				testDeps.SettleSiteLoginRules(nil, op == 10)
				if op == 11 {
					behind = true
				}
				if broken {
					continue
				}
				for _, m := range draft {
					before, ok := shown[m.name]
					if after := testDeps.LoadSiteLogin(eff(m)); op == 11 && ok && (before.State != after.State || before.Policy != after.Policy || !sameNameSet(before.Groups, after.Groups)) {
						fail("the editor showed %+v for %s, now %+v", before, m.name, after)
					}
				}
				if op == 10 && !behind && !edited && !chosen && rulesRevision(f.ruleList(t)) != rulesRevision(loginRules(t, base)) {
					fail("the discard changed the rules")
				}
				for i := range live {
					m := &live[i]
					if !m.on {
						m.want = ""
						continue
					}
					first := answers(t, f.ruleList(t), m.hosts[0])
					for _, h := range m.hosts {
						if got := answers(t, f.ruleList(t), h); m.want != "" && got != m.want {
							fail("%s at %s:\nwant %s\ngot  %s", m.name, h, m.want, got)
						} else if got != first {
							first = ""
						}
					}
					m.want = first
					if analyzeSiteLogin(f.ruleList(t), m.hosts).State == loginStateNone {
						m.want = "" // the next save adds the missing rule
					}
				}
				draft, base, behind, chosen = copyOf(live), f.rules, false, false
				continue
			}
			if broken && behind {
				continue
			}
			if !broken {
				if behind { // the page asks for the state and that tries again
					testDeps.SettleSiteLoginRules(nil, false)
					behind = false
					s, err := testDeps.loadSiteRules()
					if err != nil {
						t.Fatal(err)
					}
					base, err = dumpYAML(s.base)
					if err != nil {
						t.Fatal(err)
					}
				}
			}
			for _, m := range live {
				for _, h := range m.hosts {
					if got := answers(t, f.ruleList(t), h); m.on && m.want != "" && got != m.want {
						fail("the running %s at %s:\nwant %s\ngot  %s", m.name, h, m.want, got)
					}
				}
			}
			if s, err := testDeps.loadSiteRules(); err != nil || (!edited && !chosen && rulesRevision(s.base) != rulesRevision(loginRules(t, base))) {
				fail("the rules of the running sites changed (%v)", err)
			}
		}
	}
}

// The trash page restores a site the way its handler is registered: with the
// access rule of the site following it.
func TestASiteRestoredFromTheTrashTakesItsRuleAlong(t *testing.T) {
	restorer := testDeps.trashRestorers["site"]
	t.Cleanup(func() { testDeps.trashRestorers["site"] = restorer })
	f := startSites(t, "- {domain: app.example.test, policy: two_factor, subject: ['group:admins']}\n", site("old", "app.example.test", true))
	simpleFixture(t, accessBaseYML, "sites: []\n")
	app := testApp(t)
	app.registerSiteRoutes()
	back := site("back", "back.example.test", true)
	if ok, msg, _ := app.Deps.trashRestorers["site"](testDeps.NewOp(), back, nil); !ok {
		t.Fatal(msg)
	}
	if got := decide(t, f.ruleList(t), "back.example.test", "user:gus", "192.0.2.1", "/"); got != "one_factor" {
		t.Errorf("the restored site answers %s\n%s", got, f.rules)
	}
}
