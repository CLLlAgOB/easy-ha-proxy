package app

// Ports of the Authelia user and ban routes in routes.py and their services
// in services.py (authelia-usersd, authelia-bansd, the Authelia log reader).

import (
	"bytes"
	"easy-ha-proxy/panel/shared/pycompat"
	"easy-ha-proxy/panel/shared/validation"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"easy-ha-proxy/panel/shared/pyyaml"
)

func envBounded(name string, def, lo, hi int64) int64 {
	v := def
	if raw, ok := os.LookupEnv(name); ok {
		if n, err := pycompat.ParseInt(raw); err == nil {
			v = n
		}
	}
	return max(lo, min(v, hi))
}

var (
	autheliaUsernameRe    = regexp.MustCompile(`^[a-zA-Z0-9._@-]+$`)
	autheliaNewUsernameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._@-]{0,63}$`)
	autheliaIPCIDRRe      = regexp.MustCompile(`^[0-9a-fA-F:./]+$`)
)

// jsonLineCall is the shared body of _call_authelia_usersd and _call_authelia_bansd:
// connect within 2 s, one JSON line each way, any failure as {"ok": False, "error": str(exc)}.
func jsonLineCall(socketPath string, payload *pycompat.Map, timeout time.Duration, maxResponse int64, name string) *pycompat.Map {
	text, err := pycompat.PyJSON(payload, pycompat.JSONOpts{})
	if err != nil {
		return pycompat.NewMap("ok", false, "error", err.Error())
	}
	conn, err := net.DialTimeout("unix", socketPath, 2*time.Second)
	if err != nil {
		return pycompat.NewMap("ok", false, "error", pyOSError(err))
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte(text + "\n")); err != nil {
		return pycompat.NewMap("ok", false, "error", pyOSError(err))
	}
	var buf []byte
	chunk := make([]byte, 4096)
	for !bytes.Contains(buf, []byte("\n")) {
		n, err := conn.Read(chunk)
		buf = append(buf, chunk[:n]...)
		if int64(len(buf)) > maxResponse {
			return pycompat.NewMap("ok", false, "error", "reply from "+name+" is too large")
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return pycompat.NewMap("ok", false, "error", pyOSError(err))
		}
	}
	if len(buf) == 0 {
		if name == "authelia-usersd" {
			return pycompat.NewMap("ok", false, "error", "empty reply from authelia-usersd")
		}
		return pycompat.NewMap("ok", false, "error", "empty reply from daemon")
	}
	line, _, _ := bytes.Cut(buf, []byte("\n"))
	v, err := pyyaml.JSONLoads(line)
	if err != nil {
		return pycompat.NewMap("ok", false, "error", err.Error())
	}
	m, ok := pycompat.AsMap(v)
	if !ok {
		return pycompat.NewMap("ok", false, "error", "invalid reply from "+name)
	}
	return m
}

func (deps *Deps) callUsersd(payload *pycompat.Map) *pycompat.Map {
	if deps.autheliaUsersSocket == "" {
		return pycompat.NewMap("ok", false, "error", "AUTHELIA_USERS_SOCKET not set")
	}
	return jsonLineCall(deps.autheliaUsersSocket, payload, time.Duration(deps.autheliaUsersTimeout)*time.Second, deps.autheliaUsersMaxResp, "authelia-usersd")
}

func (deps *Deps) callBansd(action string, kv ...any) *pycompat.Map {
	if deps.autheliaBansSocket == "" {
		return pycompat.NewMap("ok", false, "error", "AUTHELIA_BANS_SOCKET not set")
	}
	req := pycompat.NewMap(append([]any{"action", action}, kv...)...)
	return jsonLineCall(deps.autheliaBansSocket, req, time.Duration(deps.autheliaBansTimeout)*time.Second, deps.autheliaBansMaxResponse, "authelia-bansd")
}

func usersdError(resp *pycompat.Map, def string) string {
	return pyStr(pycompat.OrValue(resp.Value("error"), def))
}

func normalizeGroups(v any) []any {
	g := pycompat.OrValue(v, []any{})
	if l, ok := pycompat.AsList(g); ok {
		out := make([]any, len(l))
		for i, x := range l {
			out[i] = pyStr(x)
		}
		return out
	}
	return []any{pyStr(g)}
}

func getOr(m *pycompat.Map, key string, def any) any {
	if v, ok := m.Get(key); ok {
		return v
	}
	return def
}

// GetAutheliaUsers is get_authelia_users: (users, all_groups, error).
func (deps *Deps) GetAutheliaUsers() ([]any, []any, any) {
	resp := deps.callUsersd(pycompat.NewMap("action", "list"))
	if !truthy(resp.Value("ok")) {
		return []any{}, []any{}, usersdError(resp, "authelia-usersd list failed")
	}
	users, ok := pycompat.AsList(pycompat.OrValue(resp.Value("users"), []any{}))
	if !ok {
		users = nil
	}
	seen := map[string]bool{}
	var all []string
	out := []any{}
	for _, it := range users {
		u, ok := pycompat.AsMap(it)
		if !ok {
			continue
		}
		groups := normalizeGroups(u.Value("groups"))
		for _, g := range groups {
			if s := g.(string); !seen[s] {
				seen[s] = true
				all = append(all, s)
			}
		}
		out = append(out, pycompat.NewMap("username", pyStr(getOr(u, "username", "")), "displayname", pycompat.OrValue(getOr(u, "displayname", ""), ""),
			"email", pycompat.OrValue(getOr(u, "email", ""), ""), "groups", groups, "disabled", truthy(getOr(u, "disabled", false))))
	}
	sort.Strings(all)
	allAny := make([]any, len(all))
	for i, s := range all {
		allAny[i] = s
	}
	return out, allAny, nil
}

// GetAutheliaUser is get_authelia_user: (user, error).
func (deps *Deps) GetAutheliaUser(username string) (*pycompat.Map, string) {
	username = strings.TrimFunc(username, pycompat.IsSpace)
	if username == "" {
		return nil, "username is required"
	}
	resp := deps.callUsersd(pycompat.NewMap("action", "get", "username", username))
	if !truthy(resp.Value("ok")) {
		return nil, usersdError(resp, "authelia-usersd get failed")
	}
	u, ok := pycompat.AsMap(pycompat.OrValue(resp.Value("user"), pycompat.NewMap()))
	if !ok {
		return nil, "invalid user payload from authelia-usersd"
	}
	return pycompat.NewMap("username", pyStr(getOr(u, "username", username)), "displayname", pycompat.OrValue(getOr(u, "displayname", ""), ""),
		"email", pycompat.OrValue(getOr(u, "email", ""), ""), "groups", normalizeGroups(u.Value("groups")), "disabled", truthy(getOr(u, "disabled", false))), ""
}

func (deps *Deps) usersdWrite(action, username string, fields *pycompat.Map, password string, hasPassword bool) string {
	username = strings.TrimFunc(username, pycompat.IsSpace)
	if username == "" {
		return "username is required"
	}
	payload := pycompat.NewMap("action", action, "username", username, "fields", fields)
	if hasPassword {
		payload.Set("password_plain", password)
	}
	resp := deps.callUsersd(payload)
	if !truthy(resp.Value("ok")) {
		return usersdError(resp, "authelia-usersd "+action+" failed")
	}
	if _, ok := pycompat.AsMap(pycompat.OrValue(resp.Value("user"), pycompat.NewMap())); !ok {
		return "invalid user payload from authelia-usersd"
	}
	return ""
}

func (deps *Deps) deleteAutheliaUser(username string) string {
	username = strings.TrimFunc(username, pycompat.IsSpace)
	if username == "" {
		return "username is required"
	}
	resp := deps.callUsersd(pycompat.NewMap("action", "delete", "username", username))
	if !truthy(resp.Value("ok")) {
		return usersdError(resp, "authelia-usersd delete failed")
	}
	return ""
}

// ---- bans ----

func autheliaBansError(resp *pycompat.Map) string {
	errText := pycompat.StripSpace(pyStr(pycompat.OrValue(resp.Value("error"), "authelia-bansd error")))
	var details []string
	for _, kl := range [][2]string{{"rc_users", "users"}, {"rc_ips", "ips"}} {
		v := resp.Value(kl[0])
		if v == nil || validation.PyEqual(v, int64(0)) || v == "0" {
			continue
		}
		details = append(details, kl[1]+" rc="+pyStr(v))
	}
	for _, kl := range [][2]string{{"stderr_users", "users"}, {"stderr_ips", "ips"}, {"stdout_users", "users output"}, {"stdout_ips", "ips output"}} {
		v := strings.Join(strings.FieldsFunc(pyStr(pycompat.OrValue(resp.Value(kl[0]), "")), pycompat.IsSpace), " ")
		if v != "" {
			details = append(details, kl[1]+": "+pycompat.TruncateRunes(v, 1000))
		}
	}
	if len(details) > 0 {
		return errText + ": " + strings.Join(details, "; ")
	}
	return errText
}

func parseAutheliaBanList(output any, subjectHeader string) ([]any, string) {
	text := pycompat.StripSpace(pyStr(pycompat.OrValue(output, "")))
	if text == "" {
		return []any{}, ""
	}
	if strings.TrimRight(strings.ToLower(text), ".") == "no results" {
		return []any{}, ""
	}
	var lines [][]rune
	for _, l := range pycompat.SplitLines(text) {
		if pycompat.StripSpace(l) != "" {
			lines = append(lines, []rune(strings.TrimRightFunc(l, pycompat.IsSpace)))
		}
	}
	if len(lines) < 2 {
		return []any{}, text
	}
	header := lines[0]
	var starts []int
	var words []string
	for i := 0; i < len(header); {
		if pycompat.IsSpace(header[i]) {
			i++
			continue
		}
		j := i
		for j < len(header) && !pycompat.IsSpace(header[j]) {
			j++
		}
		starts = append(starts, i)
		words = append(words, strings.ToLower(string(header[i:j])))
		i = j
	}
	expected := []string{"id", strings.ToLower(subjectHeader), "expires", "source", "reason"}
	if strings.Join(words, "\x00") != strings.Join(expected, "\x00") {
		return []any{}, text
	}
	entries := []any{}
	for _, line := range lines[1:] {
		values := make([]string, len(starts))
		for i, st := range starts {
			end := len(line)
			if i+1 < len(starts) {
				end = min(starts[i+1], len(line))
			}
			if st > len(line) {
				st = len(line)
			}
			if end < st {
				end = st
			}
			values[i] = pycompat.StripSpace(string(line[st:end]))
		}
		if len(values) != 5 || values[0] == "" || values[1] == "" {
			return []any{}, text
		}
		entries = append(entries, pycompat.NewMap("id", values[0], "subject", values[1], "expires", values[2], "source", values[3], "reason", values[4]))
	}
	return entries, ""
}

func autheliaBansResult(usersOut, ipsOut any) *pycompat.Map {
	users, usersRaw := parseAutheliaBanList(usersOut, "Username")
	ips, ipsRaw := parseAutheliaBanList(ipsOut, "IP")
	return pycompat.NewMap("users", users, "ips", ips, "users_raw", usersRaw, "ips_raw", ipsRaw, "error", nil)
}

func emptyBans(errText string) *pycompat.Map {
	return pycompat.NewMap("users", []any{}, "ips", []any{}, "users_raw", "", "ips_raw", "", "error", errText)
}

// GetAutheliaBans is get_authelia_bans.
func (deps *Deps) GetAutheliaBans() *pycompat.Map {
	if deps.autheliaBansSocket == "" {
		return emptyBans("AUTHELIA_BANS_SOCKET is not configured")
	}
	resp := deps.callBansd("list")
	if !truthy(resp.Value("ok")) {
		return emptyBans(autheliaBansError(resp))
	}
	return autheliaBansResult(getOr(resp, "users", ""), getOr(resp, "ips", ""))
}

func (deps *Deps) autheliaUnban(kind, value string) (string, int) {
	if deps.autheliaBansSocket == "" {
		return "AUTHELIA_BANS_SOCKET is not configured", 500
	}
	var resp *pycompat.Map
	if kind == "user" {
		resp = deps.callBansd("revoke-user", "username", value)
	} else {
		resp = deps.callBansd("revoke-ip", "ip", value)
	}
	if !truthy(resp.Value("ok")) {
		return pyStr(getOr(resp, "error", "authelia-bansd daemon error")), 500
	}
	def := "User unbanned (if a ban existed)"
	if kind == "ip" {
		def = "IP unbanned (if a ban existed)"
	}
	return pyStr(pycompat.OrValue(resp.Value("message"), def)), 200
}

func (deps *Deps) autheliaUnbanUser(username string) (string, int) {
	username = strings.TrimFunc(username, pycompat.IsSpace)
	if username == "" {
		return "Empty username", 400
	}
	if !autheliaUsernameRe.MatchString(username) {
		return "Invalid characters in username", 400
	}
	return deps.autheliaUnban("user", username)
}

func (deps *Deps) autheliaUnbanIP(ip string) (string, int) {
	ip = strings.TrimFunc(ip, pycompat.IsSpace)
	if ip == "" {
		return "IP is required", 400
	}
	if !autheliaIPCIDRRe.MatchString(ip) {
		return "Invalid IP/CIDR", 400
	}
	if _, ok := validation.PyIPNetwork(ip); !ok {
		return "Invalid IP/CIDR", 400
	}
	return deps.autheliaUnban("ip", ip)
}

// ---- Authelia log ----

// shlexSplit is shlex.split(s) (POSIX mode, no comments).
func shlexSplit(s string) ([]string, error) {
	var out []string
	var tok strings.Builder
	inTok := false
	rs := []rune(s)
	for i := 0; i < len(rs); i++ {
		c := rs[i]
		switch {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			if inTok {
				out = append(out, tok.String())
				tok.Reset()
				inTok = false
			}
		case c == '\\':
			if i+1 >= len(rs) {
				return nil, &ValueError{Msg: "No escaped character"}
			}
			i++
			tok.WriteRune(rs[i])
			inTok = true
		case c == '\'':
			inTok = true
			j := i + 1
			for j < len(rs) && rs[j] != '\'' {
				j++
			}
			if j >= len(rs) {
				return nil, &ValueError{Msg: "No closing quotation"}
			}
			tok.WriteString(string(rs[i+1 : j]))
			i = j
		case c == '"':
			inTok = true
			j := i + 1
			for ; j < len(rs) && rs[j] != '"'; j++ {
				if rs[j] == '\\' {
					if j+1 >= len(rs) {
						return nil, &ValueError{Msg: "No closing quotation"}
					}
					if rs[j+1] == '"' || rs[j+1] == '\\' {
						j++
						tok.WriteRune(rs[j])
						continue
					}
				}
				tok.WriteRune(rs[j])
			}
			if j >= len(rs) {
				return nil, &ValueError{Msg: "No closing quotation"}
			}
			i = j
		default:
			tok.WriteRune(c)
			inTok = true
		}
	}
	if inTok {
		out = append(out, tok.String())
	}
	return out, nil
}

// autheliaLogLinesReverse is _iter_authelia_log_lines_reverse.
func (deps *Deps) autheliaLogLinesReverse(f *os.File, yield func(string) bool) error {
	end, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return err
	}
	position := end
	remaining := min(position, deps.autheliaLogMaxScan)
	const chunk = 64 * 1024
	var pending []byte
	for position > 0 && remaining > 0 {
		size := min(chunk, position, remaining)
		position -= size
		remaining -= size
		block := make([]byte, size)
		if _, err := f.ReadAt(block, position); err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		block = append(block, pending...)
		parts := bytes.Split(block, []byte("\n"))
		pending = parts[0]
		for k := len(parts) - 1; k >= 1; k-- {
			if len(parts[k]) > 0 {
				if !yield(strings.TrimRight(pycompat.DecodeReplace(parts[k]), "\r")) {
					return nil
				}
			}
		}
	}
	if position == 0 && len(pending) > 0 {
		yield(strings.TrimRight(pycompat.DecodeReplace(pending), "\r"))
	}
	return nil
}

func parseAutheliaTextLogLine(line string) *pycompat.Map {
	if !strings.Contains(line, "=") {
		return pycompat.NewMap()
	}
	tokens, err := shlexSplit(line)
	if err != nil {
		return pycompat.NewMap()
	}
	res := pycompat.NewMap()
	for _, t := range tokens {
		k, v, ok := strings.Cut(t, "=")
		if ok && k != "" {
			res.Set(k, v)
		}
	}
	if pycompat.Has(res, "time") || pycompat.Has(res, "level") || pycompat.Has(res, "msg") {
		return res
	}
	return pycompat.NewMap()
}

func parseAutheliaLogLine(line string) *pycompat.Map {
	var parsed *pycompat.Map
	if v, err := pyyaml.JSONLoads([]byte(line)); err == nil {
		if m, ok := pycompat.AsMap(v); ok {
			parsed = m
		} else {
			parsed = pycompat.NewMap()
		}
	} else {
		parsed = parseAutheliaTextLogLine(line)
	}
	parsed.Set("raw", line)
	return parsed
}

func autheliaLogText(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case *pycompat.Map, []any, bool, int64, int, float64:
		if s, err := pycompat.PyJSON(x, pycompat.JSONOpts{SortKeys: true}); err == nil {
			return s
		}
	}
	return pyStr(v)
}

var autheliaLogPrimary = map[string]bool{"time": true, "level": true, "remote_ip": true, "method": true, "path": true,
	"username": true, "msg": true, "error": true, "raw": true}

func autheliaLogEntry(data *pycompat.Map, line string) *pycompat.Map {
	type detail struct{ name, value string }
	var details []detail
	data.Each(func(k, v any) {
		name := pyStr(k)
		if autheliaLogPrimary[name] || v == nil || v == "" {
			return
		}
		details = append(details, detail{name, autheliaLogText(v)})
	})
	rank := func(n string) int {
		if n == "provider" || n == "providers" {
			return 0
		}
		return 1
	}
	sort.SliceStable(details, func(i, j int) bool {
		if ri, rj := rank(details[i].name), rank(details[j].name); ri != rj {
			return ri < rj
		}
		return details[i].name < details[j].name
	})
	dl := make([]any, len(details))
	for i, d := range details {
		dl[i] = pycompat.NewMap("name", d.name, "value", d.value)
	}
	e := pycompat.NewMap()
	for _, k := range []string{"time", "level", "remote_ip", "method", "path", "username", "msg", "error"} {
		e.Set(k, autheliaLogText(data.Value(k)))
	}
	e.Set("details", dl)
	e.Set("raw", line)
	return e
}

// GetAutheliaLogs is get_authelia_logs.
func (deps *Deps) GetAutheliaLogs(ip, username, level string) ([]any, any) {
	if deps.autheliaLogFile == "" {
		return []any{}, "AUTHELIA_LOG_FILE is not configured (no path to Authelia logs)"
	}
	limit := deps.autheliaLogLimit
	st, err := os.Stat(deps.autheliaLogFile)
	if err != nil {
		return []any{}, "Cannot access Authelia log file: " + pyFileError(err, deps.autheliaLogFile)
	}
	if st.Size() == 0 {
		return []any{}, nil
	}
	ip = pycompat.StripSpace(ip)
	username = pycompat.StripSpace(username)
	level = strings.ToLower(pycompat.StripSpace(level))
	userFolded := strings.ToLower(username)
	entries := []any{}
	f, err := os.Open(deps.autheliaLogFile)
	if err != nil {
		return []any{}, "Cannot read Authelia log file: " + pyFileError(err, deps.autheliaLogFile)
	}
	defer f.Close()
	err = deps.autheliaLogLinesReverse(f, func(line string) bool {
		if pycompat.StripSpace(line) == "" {
			return true
		}
		entry := autheliaLogEntry(parseAutheliaLogLine(line), line)
		if level != "" && strings.ToLower(entry.Value("level").(string)) != level {
			return true
		}
		if ip != "" {
			remote := pycompat.StripSpace(entry.Value("remote_ip").(string))
			if remote != "" {
				if ip != remote {
					return true
				}
			} else if !strings.Contains(line, ip) {
				return true
			}
		}
		if userFolded != "" {
			searchable := strings.ToLower(entry.Value("username").(string) + "\n" + entry.Value("msg").(string) + "\n" + entry.Value("error").(string))
			if !strings.Contains(searchable, userFolded) {
				return true
			}
		}
		entries = append(entries, entry)
		return int64(len(entries)) < limit
	})
	if err != nil {
		return []any{}, "Cannot read Authelia log file: " + pyFileError(err, deps.autheliaLogFile)
	}
	return entries, nil
}

// ---- routes ----

func sortedUnique(items []string) []any {
	seen := map[string]bool{}
	var out []string
	for _, s := range items {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	res := make([]any, len(out))
	for i, s := range out {
		res[i] = s
	}
	return res
}

func (a *App) registerAutheliaUsers() {
	a.Handle("routes.authelia_users", func(c *Ctx) error {
		users, all, errV := a.Deps.GetAutheliaUsers()
		return c.Render("authelia_users.html", map[string]any{"users": users, "all_groups": all, "error": errV})
	})
	a.Handle("routes.authelia_user_new", func(c *Ctx) error {
		_, all, usersErr := a.Deps.GetAutheliaUsers()
		if c.R.Method == http.MethodGet {
			return c.Render("authelia_user_new.html", map[string]any{"all_groups": all, "error": usersErr})
		}
		username := c.FormStrip("username")
		displayname := c.FormStrip("displayname")
		email := c.FormStrip("email")
		selected := c.FormList("groups")
		extraRaw := c.FormStrip("groups_extra")
		groups := append([]string{}, selected...)
		for _, g := range strings.Split(extraRaw, ",") {
			if t := pycompat.Strip(g); t != "" {
				groups = append(groups, t)
			}
		}
		groupList := sortedUnique(groups)
		password, _ := c.Form("password")
		password2, _ := c.Form("password2")
		selAny := make([]any, len(selected))
		for i, s := range selected {
			selAny[i] = s
		}
		form := pycompat.NewMap("username", username, "displayname", displayname, "email", email, "selected_groups", selAny, "groups_extra", extraRaw)
		fail := func(msg string) error {
			return c.Render("authelia_user_new.html", map[string]any{"error": msg, "form": form, "all_groups": all})
		}
		switch {
		case username == "":
			return fail("Enter the username")
		case !autheliaNewUsernameRe.MatchString(username):
			return fail("Invalid characters in username")
		case displayname == "":
			return fail("Enter the user display name")
		case email == "":
			return fail("Enter the user email")
		case password == "":
			return fail("Enter a password")
		case password != password2:
			return fail("Password and confirmation do not match")
		}
		fields := pycompat.NewMap("displayname", displayname, "email", email, "disabled", false, "groups", groupList)
		if e := a.Deps.usersdWrite("create", username, fields, password, true); e != "" {
			c.RecordRequest("user.create", AuditEntry{ObjectType: "user", ObjectID: username, Result: auditResultFailure, Detail: e})
			return fail("Creation error: " + e)
		}
		after := pycompat.CopyMap(fields)
		after.Set("password", "set")
		c.RecordRequest("user.create", AuditEntry{ObjectType: "user", ObjectID: username, Summary: AuditSummarize(pycompat.NewMap(), after)})
		c.Flash("User "+username+" created", "success")
		return c.Redirect(c.URLFor("routes.authelia_users"), 303)
	})
	a.Handle("routes.authelia_user_edit", func(c *Ctx) error {
		username := strings.TrimFunc(c.Args["username"], pycompat.IsSpace)
		if username == "" {
			c.Flash("Empty username", "danger")
			return c.Redirect(c.URLFor("routes.authelia_users"), 302)
		}
		if c.R.Method == http.MethodPost {
			displayname := c.FormStrip("displayname")
			email := c.FormStrip("email")
			dis, _ := c.Form("disabled")
			disabled := dis != ""
			groups := append([]string{}, c.FormList("groups")...)
			if extra := c.FormStrip("groups_extra"); extra != "" {
				for _, g := range strings.Split(extra, ",") {
					g = pycompat.Strip(g)
					if g != "" && !containsStr(groups, g) {
						groups = append(groups, g)
					}
				}
			}
			groupList := sortedUnique(groups)
			password, _ := c.Form("password")
			confirm, _ := c.Form("password2")
			var required []string
			if displayname == "" {
				required = append(required, "Enter the user display name.")
			}
			if email == "" {
				required = append(required, "Enter the user email.")
			}
			if password != confirm {
				required = append(required, "Password and confirmation do not match")
			}
			if disabled && strings.EqualFold(username, strings.TrimFunc(c.User(), pycompat.IsSpace)) {
				required = append(required, "The currently authenticated user cannot be disabled")
			}
			renderErr := func(errV any) error {
				_, all, _ := a.Deps.GetAutheliaUsers()
				names := make([]string, 0, len(all)+len(groupList))
				for _, g := range all {
					names = append(names, g.(string))
				}
				for _, g := range groupList {
					if !containsStr(names, g.(string)) {
						names = append(names, g.(string))
					}
				}
				sort.Strings(names)
				allAny := make([]any, len(names))
				for i, s := range names {
					allAny[i] = s
				}
				user := pycompat.NewMap("username", username, "displayname", displayname, "email", email, "groups", groupList, "disabled", disabled)
				return c.Render("authelia_user_edit.html", map[string]any{"user": user, "all_groups": allAny, "error": errV, "is_new": false})
			}
			if len(required) > 0 {
				return renderErr(strings.Join(required, " "))
			}
			fields := pycompat.NewMap("displayname", displayname, "email", email, "disabled", disabled, "groups", groupList)
			previous, _ := a.Deps.GetAutheliaUser(username)
			if previous == nil {
				previous = pycompat.NewMap()
			}
			before := pycompat.NewMap()
			for _, k := range []string{"displayname", "email", "disabled", "groups"} {
				before.Set(k, previous.Value(k))
			}
			after := pycompat.CopyMap(fields)
			if password != "" {
				before.Set("password", "kept")
				after.Set("password", "changed")
			}
			if e := a.Deps.usersdWrite("update", username, fields, password, password != ""); e != "" {
				c.RecordRequest("user.update", AuditEntry{ObjectType: "user", ObjectID: username, Result: auditResultFailure, Detail: e})
				return renderErr(e)
			}
			c.RecordRequest("user.update", AuditEntry{ObjectType: "user", ObjectID: username, Summary: AuditSummarize(before, after)})
			c.Flash("User "+username+" updated", "success")
			return c.Redirect(c.URLFor("routes.authelia_users"), 303)
		}
		user, e := a.Deps.GetAutheliaUser(username)
		if e != "" {
			c.Flash(e, "danger")
			return c.Redirect(c.URLFor("routes.authelia_users"), 302)
		}
		_, all, _ := a.Deps.GetAutheliaUsers()
		return c.Render("authelia_user_edit.html", map[string]any{"user": user, "all_groups": all, "error": nil, "is_new": false})
	})
	a.Handle("routes.authelia_user_delete", func(c *Ctx) error {
		username := strings.TrimFunc(c.Args["username"], pycompat.IsSpace)
		if username == "" {
			c.Flash("Empty username", "danger")
			return c.Redirect(c.URLFor("routes.authelia_users"), 302)
		}
		if strings.EqualFold(username, strings.TrimFunc(c.User(), pycompat.IsSpace)) {
			c.Flash("The currently authenticated user cannot be deleted", "danger")
			return c.Redirect(c.URLFor("routes.authelia_users"), 303)
		}
		if e := a.Deps.deleteAutheliaUser(username); e != "" {
			c.RecordRequest("user.delete", AuditEntry{ObjectType: "user", ObjectID: username, Result: auditResultFailure, Detail: e})
			c.Flash("Deletion error: "+username+": "+e, "danger")
			return c.Redirect(c.URLFor("routes.authelia_users"), 302)
		}
		c.RecordRequest("user.delete", AuditEntry{ObjectType: "user", ObjectID: username})
		c.Flash("User "+username+" deleted", "success")
		return c.Redirect(c.URLFor("routes.authelia_users"), 303)
	})
	a.Handle("routes.authelia_bans", func(c *Ctx) error {
		logIP := pycompat.TruncateRunes(pycompat.StripSpace(c.QueryStr("log_ip")), 256)
		logUser := pycompat.TruncateRunes(pycompat.StripSpace(c.QueryStr("log_user")), 256)
		logLevel := pycompat.TruncateRunes(pycompat.StripSpace(c.QueryStr("log_level")), 64)
		if c.R.Method == http.MethodPost {
			action, _ := c.Form("action")
			target := ""
			var message string
			var code int
			switch action {
			case "unban_user":
				target, _ = c.Form("username")
				message, code = a.Deps.autheliaUnbanUser(target)
			case "unban_ip":
				target, _ = c.Form("ip")
				message, code = a.Deps.autheliaUnbanIP(target)
			default:
				message, code = "Unknown unban action", 400
			}
			if action == "unban_user" || action == "unban_ip" {
				objType := "ip"
				if action == "unban_user" {
					objType = "user"
				}
				detail := ""
				if code != 200 {
					detail = pycompat.TruncateRunes(message, 500)
				}
				c.RecordRequest("authelia_ban.lift", AuditEntry{ObjectType: objType, ObjectID: target, Result: recordResult(code == 200), Detail: detail})
			}
			cat := "error"
			if code == 200 {
				cat = "success"
			}
			c.Flash(message, cat)
			var args []any
			for _, kv := range [][2]string{{"log_ip", logIP}, {"log_user", logUser}, {"log_level", logLevel}} {
				if kv[1] != "" {
					args = append(args, kv[0], kv[1])
				}
			}
			return c.Redirect(c.URLFor("routes.authelia_bans", args...), 303)
		}
		// The ban list comes from authelia-bansd, the log from a file: read both at once.
		var bans *pycompat.Map
		var logs []any
		var logsErr any
		pycompat.Concurrently(func() { bans = a.Deps.GetAutheliaBans() },
			func() { logs, logsErr = a.Deps.GetAutheliaLogs(logIP, logUser, logLevel) })
		return c.Render("authelia_bans.html", map[string]any{"bans": bans, "bans_error": bans.Value("error"), "logs": logs,
			"logs_error": logsErr, "log_ip": logIP, "log_user": logUser, "log_level": logLevel})
	})
}

func containsStr(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
