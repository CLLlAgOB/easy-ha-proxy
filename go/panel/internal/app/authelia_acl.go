package app

// Ports of authelia_config_client.py (the configd transport) and
// authelia_acl.py (the access rules editor).

import (
	"bytes"
	"compress/zlib"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"easy-ha-proxy/panel/internal/haproxy"
	"easy-ha-proxy/panel/shared/pycompat"
	"easy-ha-proxy/panel/shared/validation"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"easy-ha-proxy/panel/shared/pyyaml"
)

const configdMaxResponse = 2 * 1024 * 1024

func (deps *Deps) autheliaConfigSocket() string {
	return deps.autheliaConfigdSocket
}

// configdSend is _send_request / _configd_request: one JSON line each way.
func (deps *Deps) configdSend(payload *pycompat.Map, connectTimeout, timeout time.Duration, invalidPrefix string) *pycompat.Map {
	text, err := pycompat.PyJSON(payload, pycompat.JSONOpts{})
	if err != nil {
		return pycompat.NewMap("ok", false, "error", err.Error())
	}
	conn, err := net.DialTimeout("unix", deps.autheliaConfigSocket(), connectTimeout)
	if err != nil {
		return pycompat.NewMap("ok", false, "error", "socket error: "+pyOSError(err))
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte(text + "\n")); err != nil {
		return pycompat.NewMap("ok", false, "error", "socket error: "+pyOSError(err))
	}
	var buf []byte
	chunk := make([]byte, 4096)
	for !bytes.Contains(buf, []byte("\n")) {
		n, err := conn.Read(chunk)
		buf = append(buf, chunk[:n]...)
		if len(buf) > configdMaxResponse {
			return pycompat.NewMap("ok", false, "error", "response from authelia-configd is too large")
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return pycompat.NewMap("ok", false, "error", "socket error: "+pyOSError(err))
		}
	}
	if len(buf) == 0 {
		return pycompat.NewMap("ok", false, "error", "empty response from authelia-configd")
	}
	line, _, _ := bytes.Cut(buf, []byte("\n"))
	l := strings.TrimSpace(strings.ToValidUTF8(string(line), "�"))
	if l == "" {
		if invalidPrefix == "acl" {
			return pycompat.NewMap("ok", false, "error", "empty JSON line from authelia-configd")
		}
		return pycompat.NewMap("ok", false, "error", "empty JSON from authelia-configd")
	}
	v, err := pyyaml.JSONLoads([]byte(l))
	if err != nil {
		if invalidPrefix == "acl" {
			return pycompat.NewMap("ok", false, "error", "invalid json from daemon: Expecting value: line 1 column 1 (char 0)")
		}
		return pycompat.NewMap("ok", false, "error", "invalid json from authelia-configd: Expecting value: line 1 column 1 (char 0)")
	}
	m, ok := pycompat.AsMap(v)
	if !ok {
		return pycompat.NewMap("ok", false, "error", "invalid response from authelia-configd")
	}
	return m
}

// ConfigdRequest is authelia_acl._configd_request.
func (deps *Deps) ConfigdRequest(payload *pycompat.Map) *pycompat.Map {
	timeout := 10 * time.Second
	if a := payload.Value("action"); a == "rules_set" || a == "restart" {
		timeout = 90 * time.Second
	}
	return deps.configdSend(payload, 2*time.Second, timeout, "acl")
}

// ConfigClient is authelia_config_client._send_request.
func (deps *Deps) ConfigClient(payload *pycompat.Map, timeout time.Duration) *pycompat.Map {
	return deps.configdSend(payload, timeout, timeout, "client")
}

// LoadRulesYAML is load_rules_yaml.
func (deps *Deps) LoadRulesYAML() (string, error) {
	resp := deps.ConfigdRequest(pycompat.NewMap("action", "rules_get"))
	if !truthy(resp.Value("ok")) {
		return "", fmt.Errorf("%s", pyStr(pycompat.OrValue(resp.Value("error"), "authelia-configd rules_get failed")))
	}
	if s, ok := resp.Value("rules_yaml").(string); ok {
		return s, nil
	}
	if l, ok := pycompat.AsList(resp.Value("rules")); ok {
		return dumpYAML(l)
	}
	return "", fmt.Errorf("invalid rules response from authelia-configd")
}

// SaveRulesFromYAML is save_rules_from_yaml.
func (deps *Deps) SaveRulesFromYAML(rulesYAML string, expectedRevision string) (bool, string) {
	payload := pycompat.NewMap("action", "rules_set", "rules_yaml", rulesYAML, "expected_revision", expectedRevision)
	resp := deps.ConfigdRequest(payload)
	if !truthy(resp.Value("ok")) {
		return false, pyStr(pycompat.OrValue(resp.Value("error"), "Failed to save rules via authelia-configd"))
	}
	return true, pyStr(pycompat.OrValue(resp.Value("message"), "Authelia rules updated successfully via authelia-configd."))
}

func (deps *Deps) initAutheliaACL() {
	deps.autheliaLoadRulesYAML = deps.LoadRulesYAML
	deps.autheliaSaveRulesFromYAML = func(_ *Op, text string, original []any) (bool, string) {
		return deps.SaveRulesFromYAML(text, rulesRevision(original))
	}
	deps.autheliaConfigdRequest = func(p *pycompat.Map) (*pycompat.Map, error) { return deps.ConfigdRequest(p), nil }
}

func waitForAutheliaHealthy(timeout time.Duration) bool {
	url := strings.TrimSpace(os.Getenv("AUTHELIA_HEALTHCHECK_URL"))
	if url == "" {
		url = "http://127.0.0.1:9091/api/health"
	}
	log.Printf("Waiting for Authelia health at %s", url)
	client := &http.Client{Timeout: 2 * time.Second}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if resp, err := client.Get(url); err == nil {
			resp.Body.Close()
			if resp.StatusCode < 400 {
				return true
			}
		}
		time.Sleep(time.Second)
	}
	return false
}

func rulesRevision(rules []any) string {
	out, err := pyyaml.Dump(rules, pyyaml.Options{AllowUnicode: true, SortKeys: true})
	if err != nil {
		return ""
	}
	sum := sha256.Sum256([]byte(out))
	return hex.EncodeToString(sum[:])
}

func (deps *Deps) loadBackendRules() ([]any, error) {
	text, err := deps.LoadRulesYAML()
	if err != nil {
		return nil, err
	}
	var v any
	if text != "" {
		if v, err = pyyaml.Load([]byte(text)); err != nil {
			return nil, err
		}
	}
	if v == nil {
		return []any{}, nil
	}
	rules, ok := pycompat.AsList(v)
	if !ok {
		return nil, fmt.Errorf("Authelia rules YAML is not a list of rules")
	}
	for _, r := range rules {
		if _, ok := pycompat.AsMap(r); !ok {
			return nil, fmt.Errorf("Authelia rules YAML is not a list of rules")
		}
	}
	return rules, nil
}

// ---- URL-safe HMAC-SHA256 snapshot serializer ----

const maxSignedPayloadBytes = 4 * 1024 * 1024

func itsKey(secret []byte, salt string) []byte {
	h := sha256.New()
	h.Write([]byte(salt))
	h.Write([]byte("signer-v2"))
	h.Write(secret)
	return h.Sum(nil)
}

func itsSign(secret []byte, salt, value string) string {
	mac := hmac.New(sha256.New, itsKey(secret, salt))
	mac.Write([]byte(value))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func itsDumps(secret []byte, salt string, obj any) string {
	payload := base64.RawURLEncoding.EncodeToString([]byte(pycompat.MustJSON(obj, pycompat.JSONOpts{EnsureASCII: true, Compact: true})))
	return payload + "." + itsSign(secret, salt, payload)
}

func itsLoads(secret []byte, salt, token string) (any, bool) {
	i := strings.LastIndex(token, ".")
	if i < 0 {
		return nil, false
	}
	value, sig := token[:i], token[i+1:]
	if !hmac.Equal([]byte(sig), []byte(itsSign(secret, salt, value))) {
		return nil, false
	}
	compressed := strings.HasPrefix(value, ".")
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(value, "."))
	if err != nil {
		return nil, false
	}
	if compressed {
		zr, err := zlib.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, false
		}
		defer zr.Close()
		if raw, err = io.ReadAll(io.LimitReader(zr, maxSignedPayloadBytes+1)); err != nil || len(raw) > maxSignedPayloadBytes {
			return nil, false
		}
	}
	v, err := pyyaml.JSONLoads(raw)
	if err != nil {
		return nil, false
	}
	return v, true
}

func tokenURLSafe(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

const aclSalt = "authelia-acl-snapshot"

func (c *Ctx) aclSnapshotToken(rules []any, uiRules []*pycompat.Map) string {
	nonce := c.SessionSetDefault("authelia_acl_nonce", tokenURLSafe(24))
	sources := make([]any, len(uiRules))
	for i, u := range uiRules {
		if v, has := u.Get("source_index"); has {
			sources[i] = v
		} else {
			sources[i] = ""
		}
	}
	return itsDumps(c.App.secret, aclSalt, pycompat.NewMap("revision", rulesRevision(rules), "nonce", nonce, "user", c.User(), "sources", sources))
}

func (c *Ctx) verifyACLSnapshot(token string, rules []any) (bool, error) {
	v, ok := itsLoads(c.App.secret, aclSalt, token)
	if !ok {
		return false, Abort(400, "Invalid access rules form. Reload the page.")
	}
	snap, isMap := pycompat.AsMap(v)
	nonce := c.SessionGet("authelia_acl_nonce")
	if !isMap || nonce == "" || !validation.PyEqual(snap.Value("nonce"), nonce) || !validation.PyEqual(snap.Value("user"), c.User()) {
		return false, Abort(400, "Invalid access rules form. Reload the page.")
	}
	ui, err := c.collectUIRules()
	if err != nil {
		return false, err
	}
	sources := make([]any, len(ui))
	for i, u := range ui {
		sources[i] = u.Value("source_index")
	}
	if !validation.PyEqual(snap.Value("sources"), sources) {
		return false, Abort(400, "Invalid access rule references. Reload the page.")
	}
	return validation.PyEqual(snap.Value("revision"), rulesRevision(rules)), nil
}

func ruleIsEditable(rule *pycompat.Map) bool {
	for _, k := range rule.Keys() {
		switch pyStr(k) {
		case "domain", "policy", "subject", "resources":
		default:
			return false
		}
	}
	doms := rule.Value("domain")
	list, isList := pycompat.AsList(doms)
	if !isList {
		list = []any{doms}
	}
	if len(list) == 0 {
		return false
	}
	for _, d := range list {
		s, ok := d.(string)
		if !ok || strings.TrimSpace(s) == "" || strings.Contains(s, ",") {
			return false
		}
	}
	policy, ok := rule.Value("policy").(string)
	if !ok || !(policy == "one_factor" || policy == "two_factor" || policy == "bypass" || policy == "deny") {
		return false
	}
	subj := rule.Value("subject")
	subjects, isList := pycompat.AsList(subj)
	if !isList {
		subjects = []any{subj}
	}
	for _, it := range subjects {
		if it == nil {
			continue
		}
		s, ok := it.(string)
		if !ok || !(strings.HasPrefix(s, "group:") || strings.HasPrefix(s, "user:")) {
			return false
		}
		name := strings.SplitN(s, ":", 2)[1]
		if name == "" || name != strings.TrimSpace(name) || strings.ContainsAny(name, ",\r\n") || s == "group:authenticated" {
			return false
		}
	}
	res := rule.Value("resources")
	resources, isList := pycompat.AsList(res)
	if !isList {
		resources = []any{res}
	}
	for _, r := range resources {
		if _, ok := r.(string); r != nil && !ok {
			return false
		}
	}
	return true
}

func normalizeRuleDomain(rule *pycompat.Map) string {
	switch d := rule.Value("domain").(type) {
	case string:
		return d
	case []any:
		var parts []string
		for _, x := range d {
			if truthy(x) {
				parts = append(parts, pyStr(x))
			}
		}
		return strings.Join(parts, ", ")
	}
	return ""
}

func subjectPairs(m *pycompat.Map) []string {
	var tmp []string
	m.Each(func(k, v any) {
		ks, vs := pyStr(k), pyStr(v)
		switch ks {
		case "group":
			tmp = append(tmp, "group:"+vs)
		case "user":
			tmp = append(tmp, "user:"+vs)
		default:
			tmp = append(tmp, ks+":"+vs)
		}
	})
	return tmp
}

func parseSubjectForUI(subject any) ([]string, []string, bool, bool) {
	var groups, users []string
	auth, anon := false, false
	var inter [][]string
	switch x := subject.(type) {
	case nil:
		return nil, nil, false, false
	case string:
		inter = append(inter, []string{x})
	case []any:
		for _, it := range x {
			switch y := it.(type) {
			case string:
				inter = append(inter, []string{y})
			case []any:
				var inner []string
				for _, z := range y {
					inner = append(inner, pyStr(z))
				}
				inter = append(inter, inner)
			case *pycompat.Map:
				if tmp := subjectPairs(y); len(tmp) > 0 {
					inter = append(inter, tmp)
				}
			}
		}
	case *pycompat.Map:
		if tmp := subjectPairs(x); len(tmp) > 0 {
			inter = append(inter, tmp)
		}
	default:
		return nil, nil, false, false
	}
	for _, and := range inter {
		for _, s := range and {
			switch {
			case strings.HasPrefix(s, "group:"):
				g := strings.TrimSpace(strings.SplitN(s, ":", 2)[1])
				if g == "" {
					continue
				}
				switch g {
				case "authenticated":
					auth = true
				case "anonymous":
					anon = true
				default:
					groups = append(groups, g)
				}
			case strings.HasPrefix(s, "user:"):
				if u := strings.TrimSpace(strings.SplitN(s, ":", 2)[1]); u != "" {
					users = append(users, u)
				}
			default:
				groups = append(groups, strings.TrimSpace(s))
			}
		}
	}
	return uniqSorted(groups), uniqSorted(users), auth, anon
}

func uniqSorted(in []string) []string {
	set := map[string]bool{}
	for _, s := range in {
		if s != "" {
			set[s] = true
		}
	}
	return haproxy.SortedKeys(set)
}

func parseResourcesForUI(res any) string {
	switch x := res.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(x)
	case []any:
		var lines []string
		for _, r := range x {
			if pycompat.Strip(r) != "" {
				lines = append(lines, pycompat.Strip(r))
			}
		}
		return strings.Join(lines, "\n")
	}
	return pycompat.Strip(res)
}

func backendRuleToUI(rule *pycompat.Map, sourceIndex int) *pycompat.Map {
	groups, users, auth, anon := parseSubjectForUI(rule.Value("subject"))
	res := strings.ReplaceAll(strings.ReplaceAll(parseResourcesForUI(rule.Value("resources")), "\r\n", "\n"), "\r", "\n")
	policy := pycompat.OrStr(rule.Value("policy"))
	if policy == "" {
		policy = "one_factor"
	}
	src := ""
	if sourceIndex >= 0 {
		src = strconv.Itoa(sourceIndex)
	}
	return pycompat.NewMap("domains", strings.TrimSpace(normalizeRuleDomain(rule)), "policy", policy,
		"groups", strings.Join(groups, ", "), "users", strings.Join(users, ", "),
		"flag_authenticated", auth, "flag_anonymous", anon, "resources", res, "source_index", src,
		"advanced", !ruleIsEditable(rule), "original_yaml", dumpYAMLBestEffort(rule))
}

func emptyUIRule() *pycompat.Map {
	return pycompat.NewMap("domains", "", "policy", "one_factor", "groups", "", "users", "",
		"flag_authenticated", false, "flag_anonymous", false, "resources", "", "source_index", "")
}

func parseFormBool(v string, present bool) bool {
	if !present {
		return false
	}
	switch strings.ToLower(v) {
	case "1", "true", "on", "yes":
		return true
	}
	return false
}

func (c *Ctx) collectUIRules() ([]*pycompat.Map, error) {
	totalText, has := c.Form("total_rules")
	if !has {
		totalText = "0"
	}
	total, err := pycompat.ParseInt(totalText)
	if err != nil {
		return nil, Abort(400, "Invalid access rules count.")
	}
	if total < 0 || total > 500 {
		return nil, Abort(400, "At most 500 access rules are allowed.")
	}
	var out []*pycompat.Map
	for i := int64(0); i < total; i++ {
		p := fmt.Sprintf("rule-%d-", i)
		policy := c.FormStrip(p + "policy")
		if policy == "" {
			policy = "one_factor"
		}
		fa, faOK := c.Form(p + "flag_authenticated")
		fn, fnOK := c.Form(p + "flag_anonymous")
		src, srcOK := c.Form(p + "source_index")
		if !srcOK {
			src = ""
		}
		res := strings.ReplaceAll(strings.ReplaceAll(c.FormStrip(p+"resources"), "\r\n", "\n"), "\r", "\n")
		out = append(out, pycompat.NewMap("domains", c.FormStrip(p+"domains"), "policy", policy, "groups", c.FormStrip(p+"groups"),
			"users", c.FormStrip(p+"users"), "flag_authenticated", parseFormBool(fa, faOK), "flag_anonymous", parseFormBool(fn, fnOK),
			"resources", res, "source_index", src))
	}
	return out, nil
}

func originalRuleForUI(ui *pycompat.Map, rules []any, seen map[int64]bool) (*pycompat.Map, error) {
	src := pyStr(ui.Value("source_index"))
	if src == "" {
		return nil, nil
	}
	idx, err := pycompat.ParseInt(src)
	if err != nil || idx < 0 || idx >= int64(len(rules)) || seen[idx] {
		return nil, Abort(400, "Invalid access rule reference. Reload the page.")
	}
	seen[idx] = true
	return rules[idx].(*pycompat.Map), nil
}

func (c *Ctx) translateNumber(msg string, number int) string {
	return strings.ReplaceAll(c.T(msg), "{number}", strconv.Itoa(number))
}

func splitTrim(s, sep string) []string {
	var out []string
	for _, p := range strings.Split(s, sep) {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func (c *Ctx) convertFormToBackendRules(original []any) ([]any, []*pycompat.Map, []string, error) {
	ui, err := c.collectUIRules()
	if err != nil {
		return nil, nil, nil, err
	}
	backend := []any{}
	var errs []string
	seen := map[int64]bool{}
	for idx, u := range ui {
		orig, err := originalRuleForUI(u, original, seen)
		if err != nil {
			return nil, nil, nil, err
		}
		var origUI *pycompat.Map
		if orig != nil {
			origUI = backendRuleToUI(orig, -1)
			same := true
			for _, k := range []string{"domains", "policy", "groups", "users", "flag_anonymous", "resources"} {
				if !validation.PyEqual(u.Value(k), origUI.Value(k)) {
					same = false
				}
			}
			if same {
				backend = append(backend, pyyaml.DeepCopy(orig))
				continue
			}
			if !ruleIsEditable(orig) {
				errs = append(errs, c.translateNumber("Rule #{number}: advanced rules cannot be edited in this form. Reload the page and use the configuration file to edit this rule.", idx+1))
				continue
			}
		}
		domainsRaw := strings.TrimSpace(pyStr(u.Value("domains")))
		policy := strings.TrimSpace(pyStr(u.Value("policy")))
		if policy == "" {
			policy = "one_factor"
		}
		groupsRaw := strings.TrimSpace(pyStr(u.Value("groups")))
		usersRaw := strings.TrimSpace(pyStr(u.Value("users")))
		resRaw := strings.TrimSpace(pyStr(u.Value("resources")))
		anon := truthy(u.Value("flag_anonymous"))
		if domainsRaw == "" && groupsRaw == "" && usersRaw == "" && resRaw == "" && !anon {
			continue
		}
		if domainsRaw == "" {
			errs = append(errs, fmt.Sprintf("Rule #%d: the 'Domain(s)' field is empty.", idx+1))
			continue
		}
		switch policy {
		case "one_factor", "two_factor", "bypass", "deny":
		default:
			errs = append(errs, c.translateNumber("Rule #{number}: invalid access policy.", idx+1))
			continue
		}
		rule := pyyaml.NewMap()
		doms := splitTrim(domainsRaw, ",")
		if len(doms) == 1 {
			rule.Set("domain", doms[0])
		} else if len(doms) > 1 {
			rule.Set("domain", pycompat.StrList(doms...))
		}
		rule.Set("policy", policy)
		var subj []any
		for _, g := range splitTrim(groupsRaw, ",") {
			subj = append(subj, "group:"+g)
		}
		for _, us := range splitTrim(usersRaw, ",") {
			subj = append(subj, "user:"+us)
		}
		if anon {
			subj = append(subj, "group:anonymous")
		}
		if len(subj) > 0 {
			rule.Set("subject", subj)
		}
		if resRaw != "" {
			var lines []any
			for _, l := range pycompat.SplitLines(resRaw) {
				if strings.TrimSpace(l) != "" {
					lines = append(lines, strings.TrimSpace(l))
				}
			}
			if len(lines) > 0 {
				rule.Set("resources", lines)
			}
		}
		if orig != nil {
			merged := pyyaml.DeepCopy(orig).(*pycompat.Map)
			for _, fg := range []struct {
				key    string
				fields []string
			}{{"domain", []string{"domains"}}, {"policy", []string{"policy"}}, {"subject", []string{"groups", "users", "flag_anonymous"}}, {"resources", []string{"resources"}}} {
				changed := false
				for _, f := range fg.fields {
					if !validation.PyEqual(u.Value(f), origUI.Value(f)) {
						changed = true
					}
				}
				if changed {
					merged.Delete(fg.key)
					if v, has := rule.Get(fg.key); has {
						merged.Set(fg.key, v)
					}
				}
			}
			rule = merged
		}
		backend = append(backend, rule)
	}
	return backend, ui, errs, nil
}

func restoreRuleMetadata(ui []*pycompat.Map, original []any) error {
	seen := map[int64]bool{}
	for _, u := range ui {
		orig, err := originalRuleForUI(u, original, seen)
		if err != nil {
			return err
		}
		if orig != nil {
			u.Set("advanced", !ruleIsEditable(orig))
			u.Set("original_yaml", dumpYAMLBestEffort(orig))
		}
	}
	return nil
}

func moveRule(rules []*pycompat.Map, i int, dir string) {
	if dir == "up" && i > 0 {
		rules[i-1], rules[i] = rules[i], rules[i-1]
	} else if dir == "down" && i < len(rules)-1 {
		rules[i+1], rules[i] = rules[i], rules[i+1]
	}
}

func (c *Ctx) renderACL(status int, ui []*pycompat.Map, activeDomain *string, loadError any, original []any) error {
	if len(ui) == 0 && loadError == nil {
		ui = []*pycompat.Map{emptyUIRule()}
	}
	snapshot := ""
	if original != nil {
		if err := restoreRuleMetadata(ui, original); err != nil {
			return err
		}
		snapshot = c.aclSnapshotToken(original, ui)
	}
	rules := make([]any, len(ui))
	order := []string{}
	byDomain := map[string][]any{}
	cookieDomains, cookiesKnown := c.App.Deps.AutheliaCookieDomains()
	for i, u := range ui {
		u.Set("idx", int64(i))
		u.Delete("uncovered")
		if cookiesKnown {
			if unc := UncoveredNames(splitRuleDomains(pyStr(pycompat.OrValue(u.Value("domains"), ""))), cookieDomains); len(unc) > 0 {
				u.Set("uncovered", strings.Join(unc, ", "))
			}
		}
		rules[i] = u
		d := pyStr(pycompat.OrValue(u.Value("domains"), ""))
		if _, seen := byDomain[d]; !seen {
			order = append(order, d)
		}
		byDomain[d] = append(byDomain[d], u)
	}
	groups := []any{}
	for _, d := range order {
		groups = append(groups, pycompat.NewMap("domain", d, "rules", byDomain[d]))
	}
	active := ""
	if activeDomain != nil {
		active = *activeDomain
	} else if len(groups) > 0 {
		active = pyStr(pycompat.OrValue(groups[0].(*pycompat.Map).Value("domain"), ""))
	}
	html, err := c.RenderString("authelia_acl_edit.html", map[string]any{"rules": rules, "groups": groups, "total_rules": int64(len(ui)),
		"active_group_domain": active, "acl_load_error": loadError, "acl_snapshot": snapshot})
	if err != nil {
		return err
	}
	return c.HTML(status, html)
}

func (a *App) registerAutheliaACL() {
	a.Handle("authelia_acl.edit_rules", func(c *Ctx) error {
		original, err := a.Deps.loadBackendRules()
		if err != nil {
			log.Printf("Failed to load Authelia rules: %v", err)
			return c.renderACL(200, nil, nil, err.Error(), nil)
		}
		if c.R.Method == http.MethodPost {
			ok, err := c.verifyACLSnapshot(c.FormStr("acl_snapshot"), original)
			if err != nil {
				return err
			}
			if !ok {
				return c.renderACL(409, nil, nil, c.T("Access rules changed since this page was loaded. Reload before editing."), nil)
			}
		}
		render := func(ui []*pycompat.Map, active *string) error { return c.renderACL(200, ui, active, nil, original) }
		if c.R.Method == http.MethodGet {
			ui := make([]*pycompat.Map, len(original))
			for i, r := range original {
				ui[i] = backendRuleToUI(r.(*pycompat.Map), i)
			}
			return render(ui, nil)
		}
		active := c.FormStrip("active_group_domain")
		inForm := func(k string) bool { _, ok := c.Form(k); return ok }
		intForm := func(k string) int {
			v, has := c.Form(k)
			if !has {
				v = "-1"
			}
			n, err := pycompat.ParseInt(v)
			if err != nil {
				return -1
			}
			return int(n)
		}
		if inForm("add_rule") {
			ui, err := c.collectUIRules()
			if err != nil {
				return err
			}
			if len(ui) >= 500 {
				c.Flash(c.T("At most 500 access rules are allowed."), "danger")
				return render(ui, &active)
			}
			empty := ""
			return render(append(ui, emptyUIRule()), &empty)
		}
		for _, mv := range []struct{ key, dir string }{{"delete_rule", ""}, {"move_rule_up", "up"}, {"move_rule_down", "down"}} {
			if !inForm(mv.key) {
				continue
			}
			ui, err := c.collectUIRules()
			if err != nil {
				return err
			}
			idx := intForm(mv.key)
			if idx >= 0 && idx < len(ui) {
				if mv.dir == "" {
					ui = append(ui[:idx], ui[idx+1:]...)
				} else {
					moveRule(ui, idx, mv.dir)
				}
			}
			return render(ui, &active)
		}
		submit, _ := c.Form("submit_action")
		if submit == "save" || submit == "apply" {
			backend, ui, errs, err := c.convertFormToBackendRules(original)
			if err != nil {
				return err
			}
			if len(errs) > 0 {
				for _, m := range errs {
					c.Flash(m, "danger")
				}
				return render(ui, &active)
			}
			dumped, err := dumpYAML(backend)
			if err != nil {
				return err
			}
			ok, msg := a.Deps.SaveRulesFromYAML(dumped, rulesRevision(original))
			c.RecordRequest("authelia_acl.update", AuditEntry{ObjectType: "authelia_acl", Result: recordResult(ok)})
			cat := "danger"
			if ok {
				cat = "success"
			}
			c.Flash(c.T(msg), cat)
			if !ok {
				return render(ui, &active)
			}
			if submit == "apply" {
				c.Flash("Authelia rules saved successfully. Restarting Authelia...", "success")
				restart := a.Deps.ConfigdRequest(pycompat.NewMap("action", "restart"))
				if !truthy(restart.Value("ok")) {
					c.Flash("Rules were saved, but Authelia could not be restarted: "+pyStr(pycompat.OrValue(restart.Value("error"), "unknown error")), "warning")
				} else if !waitForAutheliaHealthy(30 * time.Second) {
					c.Flash("Authelia was restarted, but did not become ready before the health-check timed out. If the page does not open, refresh it in a few seconds.", "warning")
				} else {
					c.Flash("Rules saved and Authelia restarted successfully.", "success")
				}
			}
			return c.Redirect(c.URLFor("authelia_acl.edit_rules"), 302)
		}
		ui, err := c.collectUIRules()
		if err != nil {
			return err
		}
		return render(ui, &active)
	})
}
