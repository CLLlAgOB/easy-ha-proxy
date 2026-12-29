package app

// Access rules and drafts. A saved site changes websites.yml only; HAProxy
// follows when the configuration is applied. Authelia, though, loads a changed
// rule at once. So the rules that exist stay as they are while a change of a
// site's names, or of Authelia being on, waits to be applied. Rules made for
// the draft are added for names no running site answers to, so they cannot
// change what a running site does. A journal beside the applied-state snapshot
// holds the changed sites and the added rules. Every save works the added rules
// out again from the existing ones. Once the configuration is applied the
// changes are made for good, and after a discard the added rules just go.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"easy-ha-proxy/panel/internal/haproxy"
	"easy-ha-proxy/panel/shared/jinja"
	"easy-ha-proxy/panel/shared/pycompat"
	"easy-ha-proxy/panel/shared/pyyaml"
)

// ruleChange is a site whose draft differs from the applied configuration.
type ruleChange struct {
	Site   string            // its name in the draft
	Since  string            // the applied configuration it started from
	Past   []string          // what it was in the draft before, see draftForm
	Live   string            // its name in the applied configuration, "" for a new site
	Old    []string          // the host names its own rule was for before the change
	Src    []string          // the host names whose rules it takes along
	Names  []string          // its host names in the draft
	On     bool              // the draft asks Authelia
	Used   bool              // the applied configuration or a draft asked Authelia
	Ran    bool              // the applied configuration asked Authelia
	Gate   bool              // an access page
	Held   []string          // names whose rules the administrator edited since: they are left alone
	Lost   bool              // the administrator removed the rules it takes along
	Alone  bool              // Req is all it takes along: Src has no rules of its own
	Req    *siteLoginRequest // the level chosen for the draft, nil: as the rules it takes along
	Seen   map[string]string // the rules of each name only the draft has, when last saved
	Source string            // the rules it takes along, when last saved
}

// addedRule is a rule added for the draft, recognised by its content.
type addedRule struct {
	Site string
	Rule *pycompat.Map
}

type ruleJournal struct {
	Changes []ruleChange
	Added   []addedRule
}

// ruleSite is what the rules need to know about an applied site.
type ruleSite struct {
	Names []string
	Uses  bool // Authelia is asked for it, as a site or as an access page
	Gate  bool // it is an access page
}

type siteRules struct {
	original []any       // what Authelia has
	base     []any       // the same without the rules added for the draft
	stored   ruleJournal // as read
	journal  ruleJournal
	applied  map[string]ruleSite
	stamp    string          // of the applied configuration
	draft    map[string]bool // the names of the sites in the draft, nil when not known
	blind    bool            // the rules could not be read: only note what was saved
}

func (deps *Deps) ruleJournalPath() string {
	return filepath.Join(filepath.Dir(deps.StatePath), "authelia_rule_changes.yml")
}

// siteUsesRules: Authelia decides who enters, on the site or its access page.
func siteUsesRules(eff *pycompat.Map) bool {
	return siteLoginApplies(eff) || (eff != nil && eff.Value("access_gate") == true)
}

func siteKey(eff *pycompat.Map) string {
	if eff == nil {
		return ""
	}
	return pycompat.StrOrEmpty(eff.Value("name"))
}

func sameRule(a, b any) bool { return rulesRevision([]any{a}) == rulesRevision([]any{b}) }

func without(names, drop []string) []string {
	return slices.DeleteFunc(slices.Clone(names), func(n string) bool { return slices.Contains(drop, n) })
}

func overlaps(a, b []string) bool {
	return slices.ContainsFunc(a, func(n string) bool { return slices.Contains(b, n) })
}

func (j ruleJournal) empty() bool { return len(j.Changes) == 0 && len(j.Added) == 0 }

// behind: a configuration was applied since a change was noted.
func (j ruleJournal) behind(stamp string) bool {
	return slices.ContainsFunc(j.Changes, func(c ruleChange) bool { return c.Since != stamp })
}

func (j ruleJournal) clone() ruleJournal {
	return ruleJournal{Changes: slices.Clone(j.Changes), Added: slices.Clone(j.Added)}
}

func (j ruleJournal) dump() *pycompat.Map {
	changes, added := make([]any, len(j.Changes)), make([]any, len(j.Added))
	for i, c := range j.Changes {
		m := pycompat.NewMap("site", c.Site, "since", c.Since, "past", pycompat.StrList(c.Past...), "live", c.Live, "old", pycompat.StrList(c.Old...),
			"source", pycompat.StrList(c.Src...), "names", pycompat.StrList(c.Names...), "on", c.On, "used", c.Used, "ran", c.Ran,
			"gate", c.Gate, "held", pycompat.StrList(c.Held...), "lost", c.Lost, "alone", c.Alone, "source_rules", c.Source)
		seen := pycompat.NewMap()
		for _, h := range slices.Sorted(maps.Keys(c.Seen)) {
			seen.Set(h, c.Seen[h])
		}
		m.Set("name_rules", seen)
		if c.Req != nil {
			m.Set("policy", c.Req.Policy)
			m.Set("groups", pycompat.StrList(c.Req.Groups...))
		}
		changes[i] = m
	}
	for i, r := range j.Added {
		added[i] = pycompat.NewMap("site", r.Site, "rule", pyyaml.DeepCopy(r.Rule))
	}
	return pycompat.NewMap("changes", changes, "added", added)
}

func readRuleJournal(m *pycompat.Map) (j ruleJournal) {
	text := func(m *pycompat.Map, k string) string { return pycompat.StrOrEmpty(m.Value(k)) }
	texts := func(m *pycompat.Map, k string) (out []string) {
		list, _ := pycompat.AsList(m.Value(k))
		for _, v := range list {
			out = append(out, pycompat.StrOrEmpty(v))
		}
		return out
	}
	changes, _ := pycompat.AsList(m.Value("changes"))
	for _, v := range changes {
		if c, ok := pycompat.AsMap(v); ok {
			change := ruleChange{Site: text(c, "site"), Since: text(c, "since"), Past: texts(c, "past"), Live: text(c, "live"), Old: texts(c, "old"), Src: texts(c, "source"),
				Names: texts(c, "names"), On: c.Value("on") == true, Used: c.Value("used") == true, Ran: c.Value("ran") == true,
				Gate: c.Value("gate") == true, Held: texts(c, "held"), Lost: c.Value("lost") == true, Alone: c.Value("alone") == true, Source: text(c, "source_rules"), Seen: map[string]string{}}
			if seen, ok := pycompat.AsMap(c.Value("name_rules")); ok {
				for _, k := range seen.Keys() {
					change.Seen[pycompat.StrOrEmpty(k)] = pycompat.StrOrEmpty(seen.Value(k))
				}
			}
			if p := text(c, "policy"); p != "" {
				change.Req = &siteLoginRequest{Policy: p, Groups: texts(c, "groups")}
			}
			j.Changes = append(j.Changes, change)
		}
	}
	added, _ := pycompat.AsList(m.Value("added"))
	for _, v := range added {
		if r, ok := pycompat.AsMap(v); ok {
			if rule, ok := pycompat.AsMap(r.Value("rule")); ok {
				j.Added = append(j.Added, addedRule{Site: text(r, "site"), Rule: rule})
			}
		}
	}
	return j
}

// loadRuleJournal: while the rules are being replaced the file holds the state
// before and after, and the rules themselves tell which of the two is true.
func (deps *Deps) loadRuleJournal(rules []any) (ruleJournal, error) {
	raw, err := os.ReadFile(deps.ruleJournalPath())
	if errors.Is(err, os.ErrNotExist) {
		return ruleJournal{}, nil
	}
	if err != nil {
		return ruleJournal{}, err
	}
	v, err := pyyaml.Load(raw)
	if err != nil {
		return ruleJournal{}, &ValueError{Msg: haproxy.PyYAMLErrorText(err)}
	}
	m, ok := pycompat.AsMap(v)
	if !ok {
		return ruleJournal{}, &ValueError{Msg: "the journal of access rule changes is not a mapping"}
	}
	if next, ok := pycompat.AsMap(m.Value("next")); ok && pycompat.StrOrEmpty(m.Value("next_rules")) == rulesRevision(rules) {
		return readRuleJournal(next), nil
	}
	return readRuleJournal(m), nil
}

func (deps *Deps) writeRuleJournal(m *pycompat.Map) error {
	text, err := dumpYAML(m)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(deps.ruleJournalPath()), 0o755); err != nil {
		return err
	}
	return haproxy.AtomicWriteSnapshot(deps.ruleJournalPath(), []byte(text), 0o600)
}

func (deps *Deps) saveRuleJournal(j ruleJournal) error {
	if !j.empty() {
		return deps.writeRuleJournal(j.dump())
	}
	if err := os.Remove(deps.ruleJournalPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// appliedStamp tells one applied configuration from another; "" without one.
func (deps *Deps) appliedStamp() (string, error) {
	sum := sha256.New()
	for _, p := range []string{deps.StateWebsites, deps.StateVars} {
		raw, err := os.ReadFile(p)
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		if err != nil {
			return "", err
		}
		part := sha256.Sum256(raw)
		sum.Write(part[:])
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

// appliedSites are the sites of the last applied configuration.
func (deps *Deps) appliedSites() (map[string]ruleSite, string, error) {
	stamp, err := deps.appliedStamp()
	if err != nil || stamp == "" {
		return nil, "", err
	}
	data, err := haproxy.LoadYAML(deps.StateWebsites)
	if err != nil {
		return nil, "", err
	}
	vars, err := haproxy.LoadYAML(deps.StateVars)
	if err != nil {
		return nil, "", err
	}
	out := map[string]ruleSite{}
	sites, _ := pycompat.AsList(data.Value("sites"))
	for _, s := range sites {
		site, ok := pycompat.AsMap(s)
		if !ok {
			continue
		}
		eff, err := effectiveSite(vars, site)
		if err != nil {
			return nil, "", err
		}
		out[siteKey(eff)] = ruleSite{Names: siteLoginNames(eff), Uses: siteUsesRules(eff), Gate: eff.Value("access_gate") == true}
	}
	return out, stamp, nil
}

func effectiveSite(vars, site *pycompat.Map) (*pycompat.Map, error) {
	defaults, ok := pycompat.AsMap(pycompat.OrValue(vars.Value("site_defaults"), pyyaml.NewMap()))
	if !ok {
		defaults = pyyaml.NewMap()
	}
	effV, err := jinja.CombineFilter(nil, defaults, []any{site}, pycompat.NewMap("recursive", true))
	if err != nil {
		return nil, err
	}
	eff, ok := effV.(*pycompat.Map)
	if !ok {
		return nil, &ValueError{Msg: "the site's effective settings are not a mapping"}
	}
	return eff, nil
}

func (deps *Deps) draftSiteNames() map[string]bool {
	if !haproxy.FileExists(deps.WebsitesYAML) {
		return nil
	}
	data, err := haproxy.LoadYAML(deps.WebsitesYAML)
	if err != nil {
		return nil
	}
	out := map[string]bool{}
	sites, _ := pycompat.AsList(data.Value("sites"))
	for _, s := range sites {
		out[pycompat.StrOrEmpty(pycompat.Get(s, "name"))] = true
	}
	return out
}

// loadSiteRules reads the rules and takes the ones added for the draft out.
// Changes applied since they were noted are worked into base.
func (deps *Deps) loadSiteRules() (*siteRules, error) {
	rules, err := deps.loadAutheliaRuleList()
	if err != nil {
		return nil, err
	}
	s, err := deps.siteRulesFrom(rules)
	if err != nil {
		return nil, err
	}
	s.takeOut()
	s.catchUp()
	return s, nil
}

func (deps *Deps) siteRulesFrom(rules []any) (*siteRules, error) {
	stored, err := deps.loadRuleJournal(rules)
	if err != nil {
		return nil, err
	}
	s := &siteRules{original: rules, base: slices.Clone(rules), stored: stored, journal: stored.clone(), draft: deps.draftSiteNames()}
	if s.applied, s.stamp, err = deps.appliedSites(); err != nil {
		return nil, err
	}
	// Before the first apply nothing runs yet, and changes start from nothing.
	if s.stamp == "" && slices.ContainsFunc(stored.Changes, func(c ruleChange) bool { return c.Since != "" }) {
		return nil, &ValueError{Msg: "the last applied configuration is not there"}
	}
	return s, nil
}

func (s *siteRules) find(rule any) int {
	return slices.IndexFunc(s.base, func(r any) bool { return sameRule(r, rule) })
}

func covering(list []any, names []string) (out []any) {
	for _, r := range list {
		if rule, ok := pycompat.AsMap(r); ok && coversAny(rule, names) {
			out = append(out, r)
		}
	}
	return out
}

// named: a rule lists one of names itself, not by a wildcard or an expression.
func named(list []any, names []string) bool {
	return slices.ContainsFunc(list, func(r any) bool {
		rule, ok := pycompat.AsMap(r)
		return ok && overlaps(ruleDomainList(rule), names)
	})
}

const namedSource = "named "

// sourceRules stands for the rules a change takes along: the site's own rule
// when it has one, otherwise all that cover its names. "" when these are the
// rules of another running site.
func (s *siteRules) sourceRules(list []any, c *ruleChange) string {
	if !s.ownSource(c) {
		return ""
	}
	if i := ownRule(list, c.Src); i >= 0 {
		return namedSource + rulesRevision(list[i:i+1])
	}
	rules := covering(list, c.Src)
	switch {
	case len(rules) == 0:
		return "none"
	case named(rules, c.Src):
		return namedSource + rulesRevision(rules)
	}
	return rulesRevision(rules)
}

func (s *siteRules) ownSource(c *ruleChange) bool {
	return !sameNameSet(c.Src, c.Names) || !overlaps(c.Src, s.liveNames(c.Live))
}

// noticeEdits finds what was edited on the access rules page since the rules
// were last saved for the draft. The rules of a name edited there are the
// administrator's from then on.
func (s *siteRules) noticeEdits() {
	for i := range s.journal.Changes {
		c := &s.journal.Changes[i]
		hold := func(h string) {
			if slices.Contains(c.Names, h) && !slices.Contains(c.Held, h) {
				c.Held = append(slices.Clone(c.Held), h)
			}
		}
		names := slices.Sorted(maps.Keys(c.Seen))
		for _, h := range names {
			if rulesRevision(covering(s.original, []string{h})) != c.Seen[h] {
				hold(h)
			}
		}
		source := s.sourceRules(s.original, c)
		if c.Source == "" || source == "" || source == c.Source {
			continue
		}
		c.Req = nil
		if source == "none" || (strings.HasPrefix(c.Source, namedSource) && !strings.HasPrefix(source, namedSource)) {
			// The rules it came from were removed; the ones it has stay.
			c.Lost = true
			for _, h := range names {
				hold(h)
			}
		}
	}
}

// takeOut removes the added rules from base, except for the names held.
func (s *siteRules) takeOut() {
	s.noticeEdits()
	var added []addedRule
	for _, r := range s.journal.Added {
		var held []string
		for _, c := range s.journal.Changes {
			if c.Site == r.Site {
				held = append(held, c.Held...)
			}
		}
		domains := ruleDomainList(r.Rule)
		if len(without(domains, held)) > 0 {
			added = append(added, r)
		}
		i := s.find(r.Rule)
		if i < 0 {
			continue
		}
		switch keep := without(domains, without(domains, held)); {
		case len(keep) == 0:
			s.base = slices.Delete(s.base, i, i+1)
		case len(keep) < len(domains):
			s.base[i] = ruleCopy(r.Rule, keep)
		}
	}
	s.journal.Added = added
}

// changeOf is the newest change noted for a site; one that is owed comes last.
func (s *siteRules) changeOf(site string) *ruleChange {
	var owed *ruleChange
	for i := len(s.journal.Changes) - 1; i >= 0; i-- {
		c := &s.journal.Changes[i]
		if c.Site == site && !s.owed(c) {
			return c
		}
		if c.Site == site && owed == nil {
			owed = c
		}
	}
	return owed
}

// ownRule is the position of the rule of the editor's shape for exactly names.
func ownRule(list []any, names []string) int {
	return slices.IndexFunc(list, func(r any) bool {
		rule, ok := pycompat.AsMap(r)
		if !ok || !sameNameSet(ruleDomainList(rule), names) {
			return false
		}
		_, _, simple := simpleLoginRule(rule)
		return simple
	})
}

// catchUp makes the noted changes for good when the configuration was applied
// since. A change saved after that apply stays, now starting from it.
func (s *siteRules) catchUp() {
	var changes, later []ruleChange
	for _, c := range s.journal.Changes {
		if c.Since == s.stamp {
			later = append(later, c)
		} else {
			changes = append(changes, c)
		}
	}
	if len(changes) == 0 {
		return
	}
	for { // those of an earlier apply first: the next ones start from them
		n := slices.IndexFunc(changes, func(c ruleChange) bool { return c.Since != changes[0].Since })
		if n < 0 {
			break
		}
		then := maps.Clone(s.applied)
		for _, c := range changes {
			delete(then, c.Site)
			delete(then, c.Live)
		}
		for _, c := range changes[:n] {
			then[c.Site] = ruleSite{Names: c.Names, Uses: c.On}
		}
		s.settleChanges(changes[:n], then)
		changes = changes[n:]
	}
	at := s.settleChanges(changes, s.applied)
	s.journal.Changes = later
	for i, c := range changes {
		site, ok := s.applied[at[i]]
		if at[i] == "" || !ok || (at[i] == c.Site && site.Uses == c.On && sameNameSet(site.Names, c.Names)) {
			continue
		}
		c.Since, c.Live, c.Old, c.Src, c.Past = s.stamp, at[i], site.Names, site.Names, nil
		s.journal.Changes = append(s.journal.Changes, c)
	}
}

// ruleGap marks the place of a rule that was removed.
type ruleGap struct{ change int }

// draftForm tells a site from another one that has its configuration name later.
func draftForm(site string, names []string) string {
	return site + " " + strings.Join(slices.Sorted(slices.Values(names)), " ")
}

// placesOf finds the site of each change in now, "" for one that is gone. taken
// are the sites found.
func placesOf(changes []ruleChange, now map[string]ruleSite) (at []string, taken map[string]bool) {
	at, taken = make([]string, len(changes)), map[string]bool{}
	for _, exact := range []bool{true, false} { // two sites may have had the name, one after the other
		for i, c := range changes {
			if site, ok := now[c.Site]; ok && at[i] == "" && !taken[c.Site] && (!exact || sameNameSet(site.Names, c.Names)) {
				at[i], taken[c.Site] = c.Site, true
			}
		}
	}
	for i, c := range changes {
		if at[i] != "" {
			continue
		}
		for _, form := range append(slices.Clone(c.Past), draftForm(c.Live, c.Old)) {
			for _, name := range slices.Sorted(maps.Keys(now)) {
				if at[i] == "" && !taken[name] && draftForm(name, now[name].Names) == form {
					at[i], taken[name] = name, true
				}
			}
		}
	}
	return at, taken
}

// settleChanges makes changes for good in base, for the sites as now has them.
// The result is each site's name there, "" for one that is gone; a deleted
// site keeps its rule for the day it is restored.
func (s *siteRules) settleChanges(changes []ruleChange, now map[string]ruleSite) []string {
	at, taken := placesOf(changes, now)
	var others []string // names of sites that did not change
	for name, site := range now {
		if site.Uses && !taken[name] {
			others = append(others, site.Names...)
		}
	}
	type job struct {
		change ruleChange
		at     string
		kept   []string
		rules  carriedRules
		own    int // the position of the one rule the site editor owns, or -1
	}
	jobs := make([]job, len(changes))
	for i, c := range changes {
		if at[i] != "" {
			c.Names, c.On = now[at[i]].Names, now[at[i]].Uses
		}
		jobs[i] = job{change: c, at: at[i], rules: s.carried(c), own: analyzeSiteLogin(s.base, c.Old).Index}
	}
	for i, j := range jobs {
		c := j.change
		if j.own < 0 || !c.Used || (at[i] == "" && !c.On) || (c.On && sameNameSet(c.Names, c.Old)) || overlaps(c.Old, others) ||
			slices.ContainsFunc(jobs, func(twin job) bool { // another site keeps the names
				return twin.at != "" && twin.at != j.at && twin.change.Ran && twin.change.On && sameNameSet(twin.change.Names, twin.change.Old) && overlaps(c.Old, twin.change.Names)
			}) {
			continue
		}
		kept := without(c.Old, without(c.Old, c.Names))
		if c.On && len(kept) > 0 && (!j.rules.simple || len(without(kept, c.Src)) > 0 || overlaps(kept, c.Held)) {
			// The new names' rules are not the ones of the names that stay.
			if own, ok := pycompat.AsMap(s.base[j.own]); ok {
				s.base[j.own] = ruleCopy(own, kept)
			}
			jobs[i].kept = kept
			continue
		}
		s.base[j.own] = &ruleGap{i}
	}
	for i, j := range jobs {
		if c := j.change; at[i] != "" && c.On && j.rules.found {
			// A rule left from another site of the new name.
			fresh := without(without(without(without(c.Names, c.Src), others), c.Held), j.kept)
			s.base = slices.DeleteFunc(s.base, func(r any) bool {
				rule, ok := pycompat.AsMap(r)
				if !ok {
					return false
				}
				_, _, simple := simpleLoginRule(rule)
				domains := ruleDomainList(rule)
				return simple && len(domains) > 0 && len(without(domains, fresh)) == 0
			})
		}
	}
	claimed := others
	for _, gone := range []bool{false, true} {
		for i, j := range jobs {
			c := j.change
			if !c.On || (at[i] == "") != gone {
				continue
			}
			hosts := without(c.Names, claimed)
			claimed = append(slices.Clone(claimed), hosts...)
			hosts = without(without(hosts, c.Held), j.kept)
			if gone { // a rule kept for a deleted site stays as it is
				hosts = slices.DeleteFunc(hosts, func(h string) bool { return len(covering(s.base, []string{h})) > 0 })
			}
			near := slices.IndexFunc(s.base, func(r any) bool { g, ok := r.(*ruleGap); return ok && g.change == i })
			s.base, _ = s.fit(s.base, c, j.rules, hosts, near, true)
		}
	}
	s.base = slices.DeleteFunc(s.base, func(r any) bool { _, ok := r.(*ruleGap); return ok })
	return at
}

// carriedRules are the rules a site takes along to other names.
type carriedRules struct {
	found  bool // there is something to take along
	simple bool // it is the one rule the site editor owns
	closed bool // the rules cannot be copied: the new names are closed
	mixed  bool // the names have different rules
	rules  []*pycompat.Map
	own    []*pycompat.Map // the rules the copies are of
}

func (s *siteRules) carried(c ruleChange) carriedRules {
	if sameNameSet(c.Src, c.Names) {
		return carriedRules{}
	}
	if c.Alone && c.Req != nil {
		return carriedRules{found: true, simple: true, rules: []*pycompat.Map{buildSiteLoginRule(c.Src, *c.Req)}}
	}
	level := analyzeSiteLogin(s.base, c.Src)
	if c.Lost && c.Req == nil {
		return carriedRules{found: true, closed: true, mixed: true, rules: []*pycompat.Map{denyRule(c.Src)}}
	}
	if c.Gate && c.Live == "" && !named(s.base, c.Src) {
		return carriedRules{} // a new page has no rules of its own yet
	}
	switch level.State {
	case loginStateNone:
		if c.Req == nil {
			return carriedRules{}
		}
		return carriedRules{found: true, simple: true, rules: []*pycompat.Map{buildSiteLoginRule(c.Src, *c.Req)}}
	case loginStateSimple:
		want := siteLoginRequest{Policy: level.Policy, Groups: level.Groups}
		if c.Req != nil {
			want = *c.Req
		}
		return carriedRules{found: true, simple: true, rules: []*pycompat.Map{buildSiteLoginRule(c.Src, want)}}
	}
	base := s.base
	if i := ownRule(base, c.Src); i >= 0 && c.Req != nil {
		// Other rules were added since the level was chosen.
		base = slices.Clone(base)
		base[i] = buildSiteLoginRule(c.Src, *c.Req)
	}
	out := carriedRules{found: true}
	for i, n := range c.Src {
		rules, own, ok := rulesOf(base, n)
		if i == 0 {
			out.rules, out.own = rules, own
		}
		out.mixed = out.mixed || rulesRevision(anyRules(rules)) != rulesRevision(anyRules(out.rules))
		out.closed = out.closed || !ok || out.mixed
	}
	if out.closed || len(out.rules) == 0 {
		out.rules = []*pycompat.Map{denyRule(c.Src)}
	}
	return out
}

// rulesOf are the rules that decide for host, without their domains, so that
// two names can be compared; ok is false when they cannot be copied. own are
// the rules themselves.
func rulesOf(list []any, host string) (rules, own []*pycompat.Map, ok bool) {
	ok = true
	for _, r := range list {
		rule, isMap := pycompat.AsMap(r)
		if !isMap || !ruleCoversHost(rule, host) {
			continue
		}
		own = append(own, rule)
		if n := len(rules); n > 0 && openToAll(rules[n-1]) {
			continue // never reached
		}
		ok = ok && copyable(rule, host)
		plain := pycompat.CopyMap(rule)
		plain.Delete("domain")
		plain.Delete("domain_regex")
		rules = append(rules, plain)
	}
	// Nobody gets in without a rule, so a last "deny" says nothing.
	if n := len(rules); n > 0 && openToAll(rules[n-1]) && rules[n-1].Value("policy") == "deny" {
		rules = rules[:n-1]
	}
	return rules, own, ok
}

func anyRules(rules []*pycompat.Map) []any {
	out := make([]any, len(rules))
	for i, r := range rules {
		out[i] = r
	}
	return out
}

// fit gives a changed site its rules for hosts in list and returns the ones it
// put there. Whoever the site's rules refuse must not get in by another rule
// that covers the same name, so they come before any such rule and close behind
// themselves. With replace, for good, the site's own rule may be rewritten.
func (s *siteRules) fit(list []any, c ruleChange, carry carriedRules, hosts []string, near int, replace bool) ([]any, []*pycompat.Map) {
	if !carry.simple && carry.found {
		bare := slices.DeleteFunc(without(hosts, without(hosts, c.Src)), func(h string) bool { return len(covering(list, []string{h})) > 0 })
		hosts = without(hosts, c.Src)
		if len(bare) > 0 && !c.Ran {
			// Authelia was not in use there yet, so nobody was refused by design.
			list, own := s.fit(list, c, carriedRules{}, bare, -1, replace)
			list, put := s.fit(list, c, carry, hosts, near, replace)
			return list, append(own, put...)
		}
	}
	if len(hosts) == 0 {
		return list, nil
	}
	var covered []int
	for i, r := range list {
		if rule, ok := pycompat.AsMap(r); ok && coversAny(rule, hosts) {
			covered = append(covered, i)
		}
	}
	rules := carry.rules
	if !carry.found {
		level := analyzeSiteLogin(list, hosts)
		want := siteLoginRequest{Policy: "one_factor"}
		if c.Req != nil {
			want = *c.Req
		}
		switch {
		case c.Gate && level.State == loginStateManaged:
			return pageRule(list, hosts)
		case level.State == loginStateManaged:
			// The rules there are its rules; a name without any gets its own.
			hosts = slices.DeleteFunc(slices.Clone(hosts), func(h string) bool { return len(covering(list, []string{h})) > 0 })
			if len(hosts) == 0 {
				return list, nil
			}
			covered = nil
		case level.State == loginStateSimple && (c.Req == nil || (want.Policy == level.Policy && sameNameSet(want.Groups, level.Groups))):
			return list, nil // the rules there are its rules
		case level.State == loginStateSimple && replace:
			list[level.Index] = buildSiteLoginRule(hosts, want)
			return list, nil
		}
		rules = []*pycompat.Map{buildSiteLoginRule(hosts, want)}
	} else if !carry.simple && !carry.mixed && len(covered) == len(carry.own) {
		// Do the very rules of the old names cover the new ones as well?
		same := !slices.ContainsFunc(carry.own, func(rule *pycompat.Map) bool {
			return slices.ContainsFunc(hosts, func(h string) bool { return !ruleCoversHost(rule, h) })
		})
		for k, i := range covered {
			same = same && list[i] == any(carry.own[k])
		}
		if same {
			return list, nil
		}
	}
	if near < 0 || near > len(list) {
		near = len(list)
	}
	if len(covered) > 0 {
		near = min(near, covered[0])
	}
	var put []*pycompat.Map
	for _, r := range rules {
		put = append(put, ruleCopy(r, hosts))
	}
	if len(covered) > 0 && !openToAll(put[len(put)-1]) {
		put = append(put, denyRule(hosts))
	}
	return slices.Insert(slices.Clone(list), near, anyRules(put)...), put
}

// pageRule lets people sign in on a new access page that only a wildcard or an
// expression covers so far: such a rule need not let everybody in.
func pageRule(list []any, hosts []string) ([]any, []*pycompat.Map) {
	last := -1
	for i, r := range list {
		if rule, ok := pycompat.AsMap(r); ok && coversAny(rule, hosts) {
			if openToAll(rule) || named([]any{r}, hosts) {
				return list, nil
			}
			last = i
		}
	}
	rule := buildSiteLoginRule(hosts, siteLoginRequest{Policy: "one_factor"})
	return slices.Insert(slices.Clone(list), last+1, any(rule)), []*pycompat.Map{rule}
}

// liveNames are the host names whose rules are in use by the applied sites,
// except the one named.
func (s *siteRules) liveNames(except string) (out []string) {
	for name, site := range s.applied {
		if site.Uses && (except == "" || name != except) {
			out = append(out, site.Names...)
		}
	}
	return out
}

// render adds the draft's rules to base.
func (s *siteRules) render() []any {
	list := slices.Clone(s.base)
	s.journal.Added = nil
	claimed := s.liveNames("")
	for _, gone := range []bool{false, true} { // sites deleted in the draft come last
		for i := range s.journal.Changes {
			c := &s.journal.Changes[i]
			if !c.On || (s.draft != nil && !s.draft[c.Site]) != gone {
				continue
			}
			hosts := without(c.Names, claimed)
			claimed = append(claimed, hosts...)
			hosts = without(hosts, c.Held)
			carry := s.carried(*c)
			var put []*pycompat.Map
			list, put = s.fit(list, *c, carry, hosts, -1, false)
			if len(put) > 0 && !carry.found && c.Req == nil && !c.Gate {
				c.Req = &siteLoginRequest{Policy: "one_factor"} // goes along to its next name
			}
			for _, r := range put {
				s.journal.Added = append(s.journal.Added, addedRule{c.Site, r})
			}
		}
	}
	live := s.liveNames("")
	for i := range s.journal.Changes {
		c := &s.journal.Changes[i]
		c.Seen = map[string]string{}
		for _, h := range without(c.Names, live) {
			c.Seen[h] = rulesRevision(covering(list, []string{h}))
		}
		c.Alone = c.Req != nil && (c.Alone || !s.ownSource(c) || len(covering(s.base, c.Src)) == 0)
		c.Source = ""
		if !c.Alone && len(covering(s.base, c.Src)) > 0 {
			c.Source = s.sourceRules(list, c)
		}
	}
	return list
}

// login is the sign-in the draft of a site has: what an apply would leave, or
// would if Authelia were switched on.
func (s *siteRules) login(site string, names []string) siteLogin {
	c := s.changeOf(site)
	if c == nil || !sameNameSet(c.Names, names) {
		return analyzeSiteLogin(s.base, names)
	}
	inDraft := func(name string) bool { return s.draft == nil || s.draft[name] }
	now := map[string]ruleSite{}
	for name, live := range s.applied {
		if inDraft(name) {
			now[name] = live
		}
	}
	for _, other := range s.journal.Changes {
		delete(now, other.Live)
	}
	changes := slices.Clone(s.journal.Changes)
	for i := range changes {
		other := &changes[i]
		if other.Site == site {
			other.On, other.Used = true, true
		}
		if other.Site == site || inDraft(other.Site) {
			now[other.Site] = ruleSite{Names: other.Names, Uses: other.On}
		}
	}
	after := *s
	after.base = slices.Clone(s.base)
	after.settleChanges(changes, now)
	return analyzeSiteLogin(after.base, names)
}

// chose tells whether req is another level than the editor showed for a site;
// the editor sends the one it shows with every save.
func (s *siteRules) chose(before *pycompat.Map, req *siteLoginRequest) bool {
	shown := s.login(siteKey(before), siteLoginNames(before))
	if shown.State == loginStateNone {
		shown.Policy = "one_factor"
	}
	return shown.State != loginStateManaged && (shown.Policy != req.Policy || !sameNameSet(shown.Groups, req.Groups))
}

// track notes a saved site. now: a new level goes into its rule at once, for a
// site that is as in the applied configuration, is not known there, or has
// rules the administrator edited.
func (s *siteRules) track(before, after *pycompat.Map, req *siteLoginRequest) (c *ruleChange, now bool) {
	site, names, on := siteKey(after), siteLoginNames(after), siteUsesRules(after)
	oldSite, oldNames, wasOn := siteKey(before), siteLoginNames(before), siteUsesRules(before)
	chosen := before != nil && req != nil && s.base != nil && s.chose(before, req)
	if before == nil {
		oldSite = site
		// A new site may take the name of one deleted in the same draft.
		if old := s.changeOf(site); old != nil && (!sameNameSet(old.Names, names) || old.Since != s.stamp) {
			s.drop(site)
		}
	} else if oldSite != site {
		s.drop(site) // noted for a site that was deleted
	}
	c = s.changeOf(oldSite)
	owed := s.owed(c)
	if owed {
		c = nil // it stays as it was applied; this is the next one
	}
	fresh := c == nil
	if live, ok := s.applied[site]; fresh && !owed && before != nil && on && wasOn && ok && live.Uses && sameNameSet(live.Names, names) &&
		!sameNameSet(oldNames, names) && (s.blind || !named(s.base, names)) {
		// An apply overtook this save: its rules go along for good.
		late := ruleChange{Site: site, Since: "-", Old: oldNames, Src: oldNames, Names: names, On: true, Used: true, Req: req}
		s.journal.Changes = append(s.journal.Changes, late)
		if !s.blind {
			s.catchUp()
		}
		return nil, false
	}
	var took []string // the names whose rules it took along until now
	if !fresh {
		took = c.Src
	}
	isNew := func() {
		c = &ruleChange{Src: names}
		if req == nil && !s.blind && analyzeSiteLogin(s.base, without(names, s.liveNames(""))).State == loginStateNone {
			req = &siteLoginRequest{Policy: "one_factor"}
		}
	}
	switch {
	case fresh && before == nil:
		if live, ok := s.applied[site]; ok && sameNameSet(live.Names, names) && live.Gate == (after.Value("access_gate") == true) {
			c = &ruleChange{Old: names, Src: names, Live: site} // back from the trash
		} else {
			isNew()
		}
	case fresh:
		c = &ruleChange{Old: oldNames, Src: oldNames}
		if live, ok := s.applied[oldSite]; ok {
			c.Live, c.Old = oldSite, live.Names
			// The rules may not know the draft yet, after a save that failed.
			if !sameNameSet(live.Names, oldNames) && analyzeSiteLogin(s.base, oldNames).State == loginStateNone {
				c.Src = live.Names
			}
		} else if !wasOn && on {
			isNew()
		}
	case !sameNameSet(c.Names, names):
		left, all := without(c.Held, names), len(c.Held) > 0 && len(without(c.Names, c.Held)) == 0
		if (len(left) > 0 || all) && len(without(names, c.Names)) > 0 {
			// The new name takes along what the administrator made of the old one.
			level := analyzeSiteLogin(s.base, c.Names)
			c.Src, c.Req, c.Lost, c.Alone = left, nil, false, false
			if all {
				c.Src = c.Names
			}
			if s.blind {
			} else if level.State == loginStateSimple && all {
				c.Held = nil
				c.Req = &siteLoginRequest{Policy: level.Policy, Groups: level.Groups}
				s.base = slices.Delete(s.base, level.Index, level.Index+1)
			} else {
				c.Lost = len(covering(s.base, c.Src)) == 0
			}
		} else if live, _ := s.liveOf(c); len(c.Held) == 0 && live.Uses && len(without(c.Names, live.Names)) == 0 && len(without(c.Names, c.Src)) == 0 &&
			analyzeSiteLogin(s.base, live.Names).State == loginStateManaged {
			c.Src, c.Alone = c.Names, false // some of the names went: only the rules of the others matter
		} else if len(c.Held) == 0 && !c.Ran && s.base != nil && len(without(c.Names, c.Src)) == 0 && len(covering(s.base, c.Names)) == 0 {
			// Only names without a rule of their own are left, see fit.
			if c.Src, c.Alone = c.Names, true; c.Req == nil {
				c.Req = &siteLoginRequest{Policy: "one_factor"}
			}
		}
		c.Held = without(c.Held, left)
	}
	if fresh {
		c.Since = s.stamp
		s.journal.Changes = append(s.journal.Changes, *c)
		c = &s.journal.Changes[len(s.journal.Changes)-1]
	} else if form := draftForm(c.Site, c.Names); form != draftForm(site, names) {
		c.Past = append([]string{form}, c.Past...)
	}
	c.Site, c.Names, c.On, c.Gate = site, names, on, after.Value("access_gate") == true
	live, isLive := s.liveOf(c)
	c.Used = c.Used || on || wasOn || (isLive && live.Uses)
	if isLive {
		c.Ran = live.Uses
		if sameNameSet(live.Names, names) {
			c.Src, c.Held, c.Lost, c.Alone = names, nil, false, false
			if live.Uses || analyzeSiteLogin(s.base, names).State != loginStateNone {
				c.Req = nil
			}
		}
	}
	if !sameNameSet(c.Src, took) {
		c.Source = "" // it was of the other names
	}
	if req != nil {
		c.Req, c.Lost = req, false
		// The editor sends the level with every save. One that is not a new one
		// goes on following the rules it comes from.
		if !s.blind && !c.Alone && s.ownSource(c) {
			level := analyzeSiteLogin(s.base, c.Src)
			if level.State == loginStateManaged && chosen {
				c.Alone = true // a copy the editor can show became a rule of its own
			} else if level.State == loginStateManaged {
				c.Req = nil
			}
		}
	}
	switch {
	case isLive && live.Uses == on && sameNameSet(live.Names, names):
		c.Req = nil
		if c.Live == site {
			s.drop(site)
		}
		return nil, true
	case fresh && c.Live == "" && wasOn && !s.blind && !overlaps(append(slices.Clone(names), oldNames...), s.liveNames("")):
		// Not known in the applied configuration, but it has its rule.
		change := *c
		if on && sameNameSet(oldNames, names) {
			s.drop(site)
			return nil, true
		}
		if s.stamp != "" { // it does not run
			s.drop(site)
			s.settleChanges([]ruleChange{change}, map[string]ruleSite{site: {Names: names, Uses: on}})
			return nil, false
		}
	}
	return c, req != nil && len(c.Held) > 0
}

// liveOf is the site of a change in the applied configuration; not known while
// an apply has not been caught up with.
func (s *siteRules) liveOf(c *ruleChange) (ruleSite, bool) {
	if c.Since != s.stamp {
		return ruleSite{}, false
	}
	live, ok := s.applied[c.Live]
	return live, ok
}

// owed: the change was applied, but the rules could not follow yet and cannot
// now either.
func (s *siteRules) owed(c *ruleChange) bool {
	return s.blind && c != nil && c.Since != s.stamp
}

func (s *siteRules) drop(site string) {
	s.journal.Changes = slices.DeleteFunc(s.journal.Changes, func(c ruleChange) bool { return c.Site == site && !s.owed(&c) })
}

// ensure gives a site the rule req asks for at once; with req nil it keeps a
// rule the site already has and otherwise adds one_factor for every user. A
// managed rule is never touched.
func (s *siteRules) ensure(names []string, req *siteLoginRequest, newPage bool) string {
	level := analyzeSiteLogin(s.base, names)
	if newPage && level.State == loginStateManaged {
		var put []*pycompat.Map
		if s.base, put = pageRule(s.base, names); len(put) > 0 {
			return loginRuleAdded
		}
		return ""
	}
	switch level.State {
	case loginStateManaged:
		if req != nil && (req.Policy != level.Policy || len(req.Groups) > 0) {
			return loginRuleManaged
		}
		return ""
	case loginStateSimple:
		if req == nil || (req.Policy == level.Policy && sameNameSet(req.Groups, level.Groups)) {
			return ""
		}
		s.base[level.Index] = buildSiteLoginRule(names, *req)
		return loginRuleUpdated
	}
	if req == nil {
		req = &siteLoginRequest{Policy: "one_factor"}
	}
	s.base = append(s.base, buildSiteLoginRule(names, *req))
	return loginRuleAdded
}

// change brings the rules in line with a saved site and returns them with the
// sentence for the answer, "" when there is nothing to tell.
func (s *siteRules) change(before, after *pycompat.Map, req *siteLoginRequest) (rules []any, note string) {
	names, on, wasOn := siteLoginNames(after), siteUsesRules(after), siteUsesRules(before)
	if len(names) == 0 {
		return s.original, ""
	}
	oldNames := siteLoginNames(orEmptyMap(before))
	was := analyzeSiteLogin(s.base, oldNames).State
	running := s.applied[siteKey(before)]
	if c := s.changeOf(siteKey(before)); c != nil {
		running = s.applied[c.Live]
	}
	if before != nil && req != nil && sameNameSet(running.Names, names) && !sameNameSet(oldNames, names) &&
		analyzeSiteLogin(s.base, names).State != loginStateNone {
		// Back at the running name: the level shown for the other name was not
		// chosen for this one.
		if !s.chose(before, req) {
			req = nil
		}
	}
	c, now := s.track(before, after, req)
	if now && on {
		note = s.ensure(names, req, before == nil && after.Value("access_gate") == true)
	}
	rules = s.render()
	changed := rulesRevision(s.original) != rulesRevision(rules)
	moved := before == nil || wasOn != on || !sameNameSet(siteLoginNames(before), names)
	switch {
	case note != "":
	case !on:
		if c != nil && wasOn && s.applied[c.Live].Uses && analyzeSiteLogin(s.base, c.Old).State == loginStateSimple {
			note = loginRuleKept
		} else if changed {
			note = loginRuleRemoved
		}
	case c == nil || !moved:
		if changed {
			note = loginRuleUpdated
			if c == nil && was == loginStateNone {
				note = loginRuleAdded
			}
			if c == nil && was == loginStateManaged {
				note = loginRuleCopied
			}
		} else if c != nil && req != nil && s.login(c.Site, names).State == loginStateManaged {
			note = loginRuleManaged
		}
	default:
		carry := s.carried(*c)
		added := slices.ContainsFunc(s.journal.Added, func(r addedRule) bool { return r.Site == c.Site })
		switch {
		case !added && len(without(names, s.liveNames(c.Live))) < len(names):
			note = loginRuleWaits
			if req != nil && !carry.found && s.login(c.Site, names).State == loginStateManaged {
				note = loginRuleManaged
			}
		case !added:
			if req != nil && !carry.found && s.login(c.Site, names).State == loginStateManaged {
				note = loginRuleManaged
			}
		case carry.closed:
			note = loginRuleClosed
		case carry.found && !carry.simple:
			note = loginRuleCopied
		case carry.found && s.applied[c.Live].Uses:
			note = loginRuleCarried
		case carry.found:
			note = loginRuleUpdated
		default:
			note = loginRuleAdded
		}
		if note == "" && changed {
			note = loginRuleUpdated
		}
	}
	return rules, note
}

func orEmptyMap(m *pycompat.Map) *pycompat.Map {
	if m == nil {
		return pyyaml.NewMap()
	}
	return m
}

// openToAll: nobody falls through this rule to a later one.
func openToAll(rule *pycompat.Map) bool {
	for _, k := range rule.Keys() {
		if k != "domain" && k != "policy" && (k != "subject" || truthy(rule.Value(k))) {
			return false
		}
	}
	return true
}

func coversAny(rule *pycompat.Map, names []string) bool {
	return slices.ContainsFunc(names, func(n string) bool { return ruleCoversHost(rule, n) })
}

// ruleCopy shares nothing with rule: the YAML writer turns a shared list into
// an alias, which authelia-configd refuses.
func ruleCopy(rule *pycompat.Map, names []string) *pycompat.Map {
	out, _ := pycompat.AsMap(pyyaml.DeepCopy(rule))
	out.Delete("domain_regex")
	out.Set("domain", buildSiteLoginRule(names, siteLoginRequest{}).Value("domain"))
	return out
}

func denyRule(names []string) *pycompat.Map {
	return buildSiteLoginRule(names, siteLoginRequest{Policy: "deny"})
}

// copyable: the rule covers host by a plain name or a wildcard, or by an
// expression that takes nothing from the name.
func copyable(rule *pycompat.Map, host string) bool {
	for _, d := range ruleDomainList(rule) {
		if d == host || (strings.HasPrefix(d, "*.") && strings.HasSuffix(host, d[1:])) {
			return true
		}
	}
	patterns, ok := pycompat.AsList(rule.Value("domain_regex"))
	if !ok {
		patterns = []any{rule.Value("domain_regex")}
	}
	for _, p := range patterns {
		text := pycompat.StrOrEmpty(p)
		if text == "" {
			continue
		}
		if re, err := regexp.Compile(text); err == nil && re.MatchString(host) && !strings.Contains(text, "(?P<") && !strings.Contains(text, "(?<") {
			return true
		}
	}
	return false
}

// commitSiteRules writes the journal and the rules and restarts Authelia when
// a rule changed. problem is "" when all went through; saved is false when the
// rules are still the old ones.
func (deps *Deps) commitSiteRules(op *Op, s *siteRules, rules []any) (problem string, saved bool) {
	const failed = "The site's Authelia access rule could not be changed: "
	if rulesRevision(s.original) == rulesRevision(rules) {
		if err := deps.saveRuleJournal(s.journal); err != nil {
			return failed + err.Error(), false
		}
		return "", true
	}
	both := s.stored.dump()
	both.Set("next", s.journal.dump())
	both.Set("next_rules", rulesRevision(rules))
	if err := deps.writeRuleJournal(both); err != nil {
		return failed + err.Error(), false
	}
	problem, saved = deps.saveAutheliaRulesAndRestart(op, s.original, rules)
	state := s.journal
	if !saved {
		state = s.stored
	}
	if err := deps.saveRuleJournal(state); err != nil {
		log.Printf("the journal of access rule changes could not be written: %v", err)
	}
	return problem, saved
}

// noteSiteChange keeps a saved change for the next save, apply or discard when
// the rules could not follow it.
func (deps *Deps) noteSiteChange(rules []any, before, after *pycompat.Map, req *siteLoginRequest) {
	s, err := deps.siteRulesFrom(rules)
	if err == nil {
		s.blind = true
		if rules != nil {
			s.takeOut()
		}
		s.track(before, after, req)
		err = deps.saveRuleJournal(s.journal)
	}
	if err != nil {
		log.Printf("a change of a site's names could not be noted for its access rules: %v", err)
	}
}

// syncNewSite is SyncSiteLoginAfterSave for a site that was just added.
func (deps *Deps) syncNewSite(op *Op, name string) string {
	_, _, eff, err := deps.sitesService().SiteRawAndEffective(name)
	if err != nil || eff == nil {
		return ""
	}
	return deps.SyncSiteLoginAfterSave(op, nil, eff, nil)
}

// takesRunningName: a new site has the configuration name of a deleted one that
// still runs under other host names.
func (deps *Deps) takesRunningName(eff *pycompat.Map) bool {
	applied, _, err := deps.appliedSites()
	live, ok := applied[siteKey(eff)]
	return err == nil && ok && !sameNameSet(live.Names, siteLoginNames(eff))
}

// SyncSiteLoginAfterSave changes the access rules to match a saved site:
// before and after are the site's effective settings (before nil for a new
// site), req the editor's authelia_login. The result is a sentence for the
// answer's detail, "" when there is nothing to tell.
func (deps *Deps) SyncSiteLoginAfterSave(op *Op, before, after *pycompat.Map, req *siteLoginRequest) string {
	if after == nil {
		return ""
	}
	uses := siteUsesRules(before) || siteUsesRules(after)
	if !uses && !deps.changesNames(before, after) {
		return ""
	}
	deps.loginRulesMu.Lock()
	defer deps.loginRulesMu.Unlock()
	s, err := deps.loadSiteRules()
	if err != nil {
		deps.noteSiteChange(nil, before, after, req)
		if !uses {
			return ""
		}
		return "The site's Authelia access rule could not be read: " + err.Error()
	}
	rules, note := s.change(before, after, req)
	problem, saved := deps.commitSiteRules(op, s, rules)
	if !saved {
		deps.noteSiteChange(s.original, before, after, req)
	}
	if problem != "" {
		return problem
	}
	if !uses {
		return ""
	}
	return note
}

// changesNames: a saved site without Authelia is only of interest when another
// change may be noted for it.
func (deps *Deps) changesNames(before, after *pycompat.Map) bool {
	if before == nil {
		return haproxy.FileExists(deps.ruleJournalPath()) || deps.takesRunningName(after)
	}
	return siteKey(before) != siteKey(after) || !sameNameSet(siteLoginNames(before), siteLoginNames(after))
}

const loginLevelsNotInVersion = "A version does not hold sign-in levels: the sites it changes have the level and groups of the running site. Check them in the site editor."

const loadedRulesFailed = "The Authelia access rules could not follow the version. Check the rules of the sites it changes on the Authelia access rules page."

// SyncLoadedSites does what SyncSiteLoginAfterSave does for every site in which
// the draft of a loaded version (to) differs from the one before it (from),
// both as the texts of the managed files. The note is "" when no access rule
// had anything to follow.
func (deps *Deps) SyncLoadedSites(op *Op, from, to map[string]string) (note, problem string) {
	was, order, err := effectiveSites(from)
	if err != nil {
		return "", "The sites before the change could not be read: " + err.Error()
	}
	is, names, err := effectiveSites(to)
	if err != nil {
		return "", "The sites of the version could not be read: " + err.Error()
	}
	type pair struct{ before, after *pycompat.Map }
	var changed []pair
	for _, name := range names {
		after, before := is[name], was[name]
		if before == nil { // it may have another name here
			for _, other := range order {
				if is[other] == nil && overlaps(siteLoginNames(was[other]), siteLoginNames(after)) {
					before = was[other]
					delete(was, other)
					order = without(order, []string{other})
					break
				}
			}
		}
		uses := siteUsesRules(before) || siteUsesRules(after)
		same := before != nil && siteUsesRules(before) == siteUsesRules(after) && !deps.changesNames(before, after)
		if same || (!uses && !deps.changesNames(before, after)) {
			continue
		}
		changed = append(changed, pair{before, after})
		if uses {
			note = loginLevelsNotInVersion
		}
	}
	if len(changed) == 0 {
		return "", ""
	}
	deps.loginRulesMu.Lock()
	defer deps.loginRulesMu.Unlock()
	noteAll := func(rules []any) {
		for _, c := range changed {
			deps.noteSiteChange(rules, c.before, c.after, nil)
		}
	}
	s, err := deps.loadSiteRules()
	if err != nil {
		noteAll(nil)
		if note == "" {
			return "", ""
		}
		return note, "The site's Authelia access rule could not be read: " + err.Error()
	}
	rules := s.original
	for _, c := range changed {
		if len(siteLoginNames(c.after)) > 0 {
			rules, _ = s.change(c.before, c.after, nil)
		}
	}
	problem, saved := deps.commitSiteRules(op, s, rules)
	if !saved {
		noteAll(s.original)
	}
	return note, problem
}

// effectiveSites are the sites of the managed files with their defaults, by
// name, and the names in order.
func effectiveSites(sources map[string]string) (map[string]*pycompat.Map, []string, error) {
	vars := historyLoad(sources["vars.yml"])
	out, order := map[string]*pycompat.Map{}, []string{}
	sites, _ := pycompat.AsList(historyLoad(sources["websites.yml"]).Value("sites"))
	for _, raw := range sites {
		site, ok := pycompat.AsMap(raw)
		if !ok {
			continue
		}
		eff, err := effectiveSite(vars, site)
		if err != nil {
			return nil, nil, err
		}
		if key := siteKey(eff); out[key] == nil {
			out[key], order = eff, append(order, key)
		}
	}
	return out, order, nil
}

const loginRulesNotSettled = "The Authelia access rules of sites that were renamed or no longer use Authelia could not be cleaned up; this will be tried again."

// SettleSiteLoginRules follows an apply or a discard: the changes that waited
// are made for good or dropped. It does nothing while they still wait. changed
// tells whether a rule changed; warning is "" when all is well.
func (deps *Deps) SettleSiteLoginRules(op *Op, discarded bool) (changed bool, warning string) {
	if !haproxy.FileExists(deps.ruleJournalPath()) {
		return false, ""
	}
	deps.loginRulesMu.Lock()
	defer deps.loginRulesMu.Unlock()
	if pending, _ := deps.signInPending(op); pending {
		return false, ""
	}
	clean := true
	for _, pair := range [][2]string{{deps.WebsitesYAML, deps.StateWebsites}, {deps.ConfigYAML, deps.StateVars}} {
		current, err := os.ReadFile(pair[0])
		applied, aerr := os.ReadFile(pair[1])
		clean = clean && err == nil && aerr == nil && string(current) == string(applied)
	}
	stored, err := deps.loadRuleJournal(nil)
	stamp, serr := deps.appliedStamp()
	if err != nil || serr != nil {
		log.Printf("the journal of access rule changes could not be read: %v", errors.Join(err, serr))
		return false, loginRulesNotSettled
	}
	if !clean && !stored.behind(stamp) {
		return false, ""
	}
	if clean && len(stored.Added) == 0 && !slices.ContainsFunc(stored.Changes, func(c ruleChange) bool { return c.Used }) {
		// Only sites without Authelia: no rule to look at.
		if raw, err := os.ReadFile(deps.ruleJournalPath()); err == nil && !strings.Contains(string(raw), "next_rules:") {
			_ = deps.saveRuleJournal(ruleJournal{})
			return false, ""
		}
	}
	s, err := deps.loadSiteRules()
	if err != nil {
		log.Printf("the access rules of changed sites could not be read: %v", err)
		if clean {
			deps.forgetDraft(stored, stamp, discarded)
		}
		return false, loginRulesNotSettled
	}
	if clean {
		if !discarded {
			// Sites made and deleted again before an apply: their rules wait
			// in case one is restored.
			s.settleChanges(slices.DeleteFunc(slices.Clone(s.journal.Changes), func(c ruleChange) bool { return c.Live != "" }), s.applied)
		}
		s.journal = ruleJournal{}
	}
	rules := s.render()
	changed = rulesRevision(s.original) != rulesRevision(rules)
	if problem, saved := deps.commitSiteRules(op, s, rules); problem != "" {
		log.Printf("the access rules of changed sites were not cleaned up: %s", problem)
		if saved {
			return changed, problem
		}
		if clean {
			deps.forgetDraft(s.stored, s.stamp, discarded)
		}
		return false, loginRulesNotSettled
	}
	return changed, ""
}

// forgetDraft: the draft is gone, but the rules could not follow. A later draft
// must not start from the one that was dropped.
func (deps *Deps) forgetDraft(j ruleJournal, stamp string, discarded bool) {
	applied, _, err := deps.appliedSites()
	if err == nil {
		var changes, waiting []ruleChange
		for _, c := range j.Changes {
			if c.Since != stamp {
				changes = append(changes, c)
			} else if !discarded && c.Live == "" {
				waiting = append(waiting, c)
			}
		}
		at, _ := placesOf(changes, applied)
		for i := range changes {
			if live, ok := applied[at[i]]; ok {
				changes[i].Names, changes[i].On = live.Names, live.Uses
			}
		}
		changes = append(changes, waiting...)
		j.Changes = changes
		err = deps.saveRuleJournal(j)
	}
	if err != nil {
		log.Printf("the journal of access rule changes could not be written: %v", err)
	}
}

// StartLoginRuleSettler looks every minute whether the configuration was
// applied without this panel's confirmation, as an update does, or whether the
// rules could not follow an apply.
func (deps *Deps) StartLoginRuleSettler(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			deps.settleAppliedElsewhere()
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

func (deps *Deps) settleAppliedElsewhere() {
	defer func() {
		if rec := recover(); rec != nil {
			log.Printf("the access rules of changed sites could not be looked at: %v", rec)
		}
	}()
	if !haproxy.FileExists(deps.ruleJournalPath()) {
		return
	}
	op := deps.NewOp()
	if err := deps.haproxyService().NoticeLoadedConfiguration(op, deps.SOCKET); err != nil {
		log.Printf("whether the configuration was applied is not known: %v", err)
	}
	deps.SettleSiteLoginRules(op, false)
}
