package proxyruntime

// Port of the runtime half of services.py (ban/err tables, the allow lists,
// sessions, backend states, threat analytics), cache.get_country_code and
// services_runtime.py.

import (
	"easy-ha-proxy/panel/internal/daemon"
	"easy-ha-proxy/panel/internal/geoip"
	"easy-ha-proxy/panel/internal/haproxy"
	"easy-ha-proxy/panel/shared/allowlist"
	"easy-ha-proxy/panel/shared/jinja"
	"easy-ha-proxy/panel/shared/pycompat"
	"easy-ha-proxy/panel/shared/validation"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
)

type Config struct {
	Socket               string
	WhitelistFile        string
	WhitelistGlobalFile  string
	ControlSocket        string
	ExcludeExact         string
	ExcludePrefix        string
	CountryReader        *geoip.Reader
	Clients              daemon.Clients
	DisplayNames         func() map[string]string
	ReloadHAProxy        func() string
	ControldGetAttackers func(time.Duration) *pycompat.Map
}

type Service struct {
	config            Config
	excludeExact      []string
	excludePrefix     []string
	protectedBackends map[string]bool

	tablesMu      sync.Mutex
	tableCache    *pycompat.Map
	cacheTime     time.Time
	banTableCache *pycompat.Map
	banCacheTime  time.Time
}

func New(config Config) *Service {
	protected := map[string]bool{
		"authelia_backend": true, "be_access_granted": true, "be_access_portal": true, "be_maintenance": true,
	}
	exact := splitCommas(config.ExcludeExact)
	for _, name := range exact {
		protected[name] = true
	}
	return &Service{
		config: config, excludeExact: exact, excludePrefix: splitCommas(config.ExcludePrefix),
		protectedBackends: protected,
	}
}

// ---- cache.get_country_code ----

func mustPrefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(list))
	for i, s := range list {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// Python 3.12's ipaddress tables of what is not globally reachable.
var (
	v4Private = mustPrefixes("0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.0.0.0/24", "192.0.0.170/31", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
		"203.0.113.0/24", "240.0.0.0/4", "255.255.255.255/32")
	v4PrivateExceptions = mustPrefixes("192.0.0.9/32", "192.0.0.10/32")
	v4Shared            = netip.MustParsePrefix("100.64.0.0/10")
	v6Private           = mustPrefixes("::1/128", "::/128", "::ffff:0:0/96", "64:ff9b:1::/48", "100::/64", "2001::/23",
		"2001:db8::/32", "2002::/16", "3fff::/20", "fc00::/7", "fe80::/10")
	v6PrivateExceptions = mustPrefixes("2001:1::1/128", "2001:1::2/128", "2001:3::/32", "2001:4:112::/48",
		"2001:20::/28", "2001:30::/28")
)

func inAny(a netip.Addr, list []netip.Prefix) bool {
	for _, p := range list {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// PyIsGlobal is ipaddress' is_global (Python 3.12).
func PyIsGlobal(a netip.Addr) bool {
	a = a.WithZone("")
	if a.Is4In6() {
		a = a.Unmap()
	}
	if a.Is4() {
		private := inAny(a, v4Private) && !inAny(a, v4PrivateExceptions)
		return !v4Shared.Contains(a) && !private
	}
	return !(inAny(a, v6Private) && !inAny(a, v6PrivateExceptions))
}

// GetCountryCode is cache.get_country_code: an uppercase ISO code, or "??".
func (service *Service) GetCountryCode(ip string) string {
	a, ok := validation.PyIPAddress(pycompat.StripSpace(ip))
	if !ok {
		return "??"
	}
	if a.Is4In6() {
		a = a.Unmap()
	}
	if !PyIsGlobal(a) {
		return "??"
	}
	iso, found := service.config.CountryReader.CountryISO(a.String())
	if !found {
		return "??"
	}
	if iso == nil {
		return "??"
	}
	code := strings.ToUpper(pycompat.StripSpace(jinja.Str(iso)))
	rs := []rune(code)
	if len(rs) == 2 && unicode.IsLetter(rs[0]) && unicode.IsLetter(rs[1]) {
		return code
	}
	return "??"
}

// ---- stick tables ----

var (
	tableNameRe1 = regexp.MustCompile(`\btable:\s*([^\s,]+)`)
	tableNameRe2 = regexp.MustCompile(`\btable=([^\s,]+)`)
)

var adaptiveBanCodes = []string{"40", "41"}

func (service *Service) RuntimeCmd(command string) (string, error) {
	return haproxy.HAProxyRuntimeCommand(command, service.config.Socket, 2*time.Second)
}

func (service *Service) listAllTables() ([]string, error) {
	out, err := service.RuntimeCmd("show table")
	if err != nil {
		return nil, err
	}
	names := map[string]bool{}
	for _, ln := range pycompat.SplitLines(out) {
		ln = pycompat.StripSpace(ln)
		if ln == "" || (strings.HasPrefix(ln, "#") && !strings.Contains(ln, "table")) {
			continue
		}
		m := tableNameRe1.FindStringSubmatch(ln)
		if m == nil {
			m = tableNameRe2.FindStringSubmatch(ln)
		}
		if m != nil {
			names[m[1]] = true
		}
	}
	return haproxy.SortedKeys(names), nil
}

func (service *Service) listErrTables() ([]string, error) {
	all, err := service.listAllTables()
	if err != nil {
		return nil, err
	}
	var errs []string
	has := false
	for _, n := range all {
		if n == "tbl_err_nosni" || strings.HasPrefix(n, "tbl_err_") {
			errs = append(errs, n)
		}
		has = has || n == "tbl_err"
	}
	if len(errs) == 0 && has {
		errs = []string{"tbl_err"}
	}
	sort.Strings(errs)
	return errs, nil
}

func TableRows(t any) []any {
	l, _ := pycompat.AsList(pycompat.Get(t, "rows"))
	return l
}

func RowAt(row any, i int) any {
	l, _ := pycompat.AsList(row)
	if i < len(l) {
		return l[i]
	}
	return nil
}

func RowLen(row any) int {
	l, _ := pycompat.AsList(row)
	return len(l)
}

func intStr(v any) int64 {
	n, err := pycompat.ParseInt(jinja.Str(v))
	if err != nil {
		return 0
	}
	return n
}

func aggregateErrTables(tables []any) *pycompat.Map {
	type acc struct{ cnt, exp int64 }
	var order []string
	byIP := map[string]*acc{}
	for _, t := range tables {
		if !jinja.Truthy(t) || !jinja.Truthy(pycompat.Get(t, "rows")) {
			continue
		}
		for _, row := range TableRows(t) {
			ip := jinja.Str(RowAt(row, 0))
			cur := byIP[ip]
			if cur == nil {
				cur = &acc{}
				byIP[ip] = cur
				order = append(order, ip)
			}
			cur.cnt += intStr(RowAt(row, 1))
			cur.exp = max(cur.exp, intStr(RowAt(row, 2)))
		}
	}
	sort.SliceStable(order, func(i, j int) bool { return byIP[order[i]].cnt > byIP[order[j]].cnt })
	if len(order) > 50 {
		order = order[:50]
	}
	rows := []any{}
	for _, ip := range order {
		rows = append(rows, []any{ip, byIP[ip].cnt, byIP[ip].exp})
	}
	return pycompat.NewMap("headers", pycompat.StrList("IP Address", "Error Count", "Expires"), "rows", rows,
		"meta", pycompat.NewMap("name", "tbl_err_all", "used", int64(len(rows)), "size", int64(len(rows))))
}

// applyAdaptiveExpiry is _apply_adaptive_expiry: an adaptive ban's real end.
func (service *Service) applyAdaptiveExpiry(ban *pycompat.Map) error {
	if ban == nil || !jinja.Truthy(ban.Value("rows")) {
		return nil
	}
	rows := TableRows(ban)
	any40 := false
	for _, row := range rows {
		if RowLen(row) >= 4 && slices.Contains(adaptiveBanCodes, jinja.Str(RowAt(row, 2))) {
			any40 = true
		}
	}
	if !any40 {
		return nil
	}
	schedule, err := service.config.Clients.GuarddBanSchedule()
	if err != nil {
		return nil
	}
	if !jinja.Truthy(schedule.Value("enforcing")) {
		return nil
	}
	held := pycompat.OrValue(schedule.Value("bans"), pycompat.NewMap())
	heldMap, ok := pycompat.AsMap(held)
	if !ok {
		return pycompat.MissingAttribute(held, "get")
	}
	now, err := pycompat.IntOrZero(schedule.Value("now"))
	if err != nil {
		return err
	}
	fromSchedule := []any{}
	for _, row := range rows {
		if RowLen(row) < 4 || !slices.Contains(adaptiveBanCodes, jinja.Str(RowAt(row, 2))) {
			continue
		}
		until := heldMap.Value(jinja.Str(RowAt(row, 0)))
		if !jinja.Truthy(until) || now == 0 {
			continue
		}
		n, err := pycompat.Int(until)
		if err != nil {
			return err
		}
		l, _ := pycompat.AsList(row)
		l[3] = strconv.FormatInt(max(0, n-now), 10)
		fromSchedule = append(fromSchedule, RowAt(row, 0))
	}
	meta, ok := pycompat.AsMap(ban.Value("meta"))
	if !ok {
		meta = pycompat.NewMap()
		ban.Set("meta", meta)
	}
	meta.Set("expiry_from_schedule", fromSchedule)
	return nil
}

func (service *Service) InvalidateTableCache() {
	service.tablesMu.Lock()
	service.cacheTime, service.banCacheTime = time.Time{}, time.Time{}
	service.tablesMu.Unlock()
}

func (service *Service) parseBanTable() (*pycompat.Map, error) {
	raw, err := service.RuntimeCmd("show table tbl_ban")
	if err != nil {
		return nil, err
	}
	ban := haproxy.ParseTableOutput(raw)
	if err := service.applyAdaptiveExpiry(ban); err != nil {
		return nil, err
	}
	return ban, nil
}

func mapOrNil(m *pycompat.Map) any {
	if m == nil {
		return nil
	}
	return m
}

// GetTables is get_tables: tbl_ban plus the totals of every tbl_err_*, cached 5 s.
func (service *Service) GetTables(includeErrors bool) *pycompat.Map {
	service.tablesMu.Lock()
	defer service.tablesMu.Unlock()
	fresh := func(t time.Time) bool { return !t.IsZero() && time.Since(t) <= 5*time.Second }
	if !includeErrors {
		if fresh(service.cacheTime) {
			return pycompat.NewMap("ban", service.tableCache.Value("ban"))
		}
		if fresh(service.banCacheTime) {
			return service.banTableCache
		}
		ban, err := service.parseBanTable()
		if err != nil {
			log.Printf("parse ban table: %v", err)
			service.banTableCache = pycompat.NewMap("ban", nil)
		} else {
			service.banTableCache = pycompat.NewMap("ban", mapOrNil(ban))
		}
		service.banCacheTime = time.Now()
		return service.banTableCache
	}
	if fresh(service.cacheTime) {
		return service.tableCache
	}
	build := func() (*pycompat.Map, error) {
		ban, err := service.parseBanTable()
		if err != nil {
			return nil, err
		}
		names, err := service.listErrTables()
		if err != nil {
			return nil, err
		}
		multi := []any{}
		tables := []any{}
		for _, name := range names {
			raw, err := service.RuntimeCmd("show table " + name)
			if err != nil {
				return nil, err
			}
			parsed := mapOrNil(haproxy.ParseTableOutput(raw))
			multi = append(multi, pycompat.NewMap("name", name, "table", parsed))
			tables = append(tables, parsed)
		}
		return pycompat.NewMap("ban", mapOrNil(ban), "err", aggregateErrTables(tables), "err_multi", multi), nil
	}
	if t, err := build(); err != nil {
		log.Printf("parse tables: %v", err)
		service.tableCache = pycompat.NewMap("ban", nil, "err", nil, "err_multi", []any{})
	} else {
		service.tableCache = t
	}
	service.cacheTime = time.Now()
	return service.tableCache
}

func (service *Service) GetTablesRaw() (*pycompat.Map, error) {
	safe := func(command string) string {
		out, err := service.RuntimeCmd(command)
		if err != nil {
			log.Printf("raw table error: %v", err)
			return "ERROR: " + err.Error()
		}
		return out
	}
	banRaw := safe("show table tbl_ban")
	ipAuthRaw := safe("show table tbl_ip_auth")
	names, err := service.listErrTables()
	if err != nil {
		return nil, err // _list_err_tables raised: so did get_tables_raw
	}
	if len(names) == 0 {
		return pycompat.NewMap("ban_raw", banRaw, "err_raw", safe("show table tbl_err")+"\n\n"+ipAuthRaw), nil
	}
	errRaw := pycompat.NewMap()
	for _, n := range names {
		errRaw.Set(n, safe("show table "+n))
	}
	errRaw.Set("tbl_ip_auth", ipAuthRaw)
	return pycompat.NewMap("ban_raw", banRaw, "err_raw", errRaw), nil
}

func ipAuthEmpty(errText string) *pycompat.Map {
	return pycompat.NewMap("headers", pycompat.StrList("IP", "Flag (gpc0)", "TTL (sec)"), "rows", []any{},
		"meta", pycompat.NewMap("name", "tbl_ip_auth", "used", int64(0), "size", int64(0), "error", errText))
}

// GetIPAuthTable is get_ip_auth_table.
func (service *Service) GetIPAuthTable() (*pycompat.Map, error) {
	raw, err := service.RuntimeCmd("show table tbl_ip_auth")
	if err != nil {
		log.Printf("ip_auth table error: %v", err)
		return ipAuthEmpty("exception: " + err.Error()), nil
	}
	rawStrip := pycompat.StripSpace(raw)
	if rawStrip == "" || strings.Contains(rawStrip, "Unknown table") || strings.Contains(rawStrip, "No such table") {
		return ipAuthEmpty("table_missing"), nil
	}
	rows := []any{}
	var size, used int64
	for _, line := range pycompat.SplitLines(rawStrip) {
		line = pycompat.StripSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "# table:") {
			for _, p := range strings.Split(line, ",") {
				p = pycompat.StripSpace(p)
				if v, ok := strings.CutPrefix(p, "size="); ok {
					if n, err := pycompat.ParseInt(v); err == nil {
						size = n
					}
				} else if v, ok := strings.CutPrefix(p, "used="); ok {
					if n, err := pycompat.ParseInt(v); err == nil {
						used = n
					}
				}
			}
			continue
		}
		ip := ""
		var flag, ttl int64
		for _, token := range strings.Fields(line) {
			switch {
			case strings.HasPrefix(token, "key="):
				ip = token[4:]
			case strings.HasPrefix(token, "gpc0="):
				flag, _ = pycompat.ParseInt(token[5:])
			case strings.HasPrefix(token, "exp="):
				if ms, err := pycompat.ParseInt(token[4:]); err == nil {
					ttl = max(0, pyFloorDiv(ms, 1000))
				} else {
					ttl = 0
				}
			}
		}
		if ip != "" {
			rows = append(rows, []any{ip, flag, ttl})
		}
	}
	identities := pycompat.NewMap()
	if id, err := service.config.Clients.GuarddIdentities(); err != nil {
		var unavailable *daemon.Unavailable
		if !errors.As(err, &unavailable) {
			return nil, err
		}
	} else {
		v := pycompat.OrValue(id.Value("users_by_ip"), pycompat.NewMap())
		m, ok := pycompat.AsMap(v)
		if !ok {
			return nil, pycompat.MissingAttribute(v, "get")
		}
		identities = m
	}
	usersByIP := pycompat.NewMap()
	for _, row := range rows {
		r := row.([]any)
		if r[1].(int64) > 0 {
			users, found := identities.Get(r[0])
			if !found {
				users = []any{}
			}
			usersByIP.Set(r[0], users)
		}
	}
	if used == 0 {
		used = int64(len(rows))
	}
	if size == 0 {
		size = int64(len(rows))
	}
	return pycompat.NewMap("users_by_ip", usersByIP, "headers", pycompat.StrList("IP", "Flag (gpc0)", "TTL (sec)"), "rows", rows,
		"meta", pycompat.NewMap("name", "tbl_ip_auth", "used", used, "size", size, "error", nil)), nil
}

func pyFloorDiv(a, b int64) int64 {
	q := a / b
	if (a%b != 0) && ((a < 0) != (b < 0)) {
		q--
	}
	return q
}

// ---- allow lists ----

func ReadTextUniversal(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	text := strings.ToValidUTF8(string(raw), "�")
	return strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n"), nil
}

func (service *Service) aclIDFor(filePath string) (string, error) {
	out, err := service.RuntimeCmd("show acl")
	if err != nil {
		return "", err
	}
	for _, line := range pycompat.SplitLines(out) {
		parts := strings.Fields(pycompat.StripSpace(line))
		if len(parts) < 2 {
			continue
		}
		if strings.Trim(parts[1], "()") == filePath && validation.IsDigits(parts[0]) {
			return "#" + parts[0], nil
		}
	}
	return "", nil
}

func (service *Service) aclDumpFor(filePath string) (string, error) {
	id, err := service.aclIDFor(filePath)
	if err != nil {
		return "", err
	}
	if id == "" {
		return fmt.Sprintf("(ACL for %s was not found in memory)", filePath), nil
	}
	body, err := service.RuntimeCmd("show acl " + id)
	if err != nil {
		return "", err
	}
	if t := pycompat.StripSpace(body); t != "" {
		return t, nil
	}
	return fmt.Sprintf("(ACL %s is empty)", id), nil
}

func (service *Service) GetWhitelists() *pycompat.Map {
	file := func(path string) string {
		if _, err := os.Stat(path); err != nil {
			return "(file is missing)"
		}
		text, err := ReadTextUniversal(path)
		if err != nil {
			return "(read error: " + daemon.FormatFileError(err, path) + ")"
		}
		return text
	}
	runtime := func(path string) string {
		out, err := service.aclDumpFor(path)
		if err != nil {
			return "(runtime ACL read error: " + err.Error() + ")"
		}
		return out
	}
	global, err := service.ReadGlobalWhitelist()
	if errors.Is(err, os.ErrNotExist) {
		global = "(file is missing)"
	} else if err != nil {
		global = "(read error: " + err.Error() + ")"
	}
	return pycompat.NewMap("geo_file_path", service.config.WhitelistFile, "geo_file", file(service.config.WhitelistFile), "geo_runtime", runtime(service.config.WhitelistFile),
		"global_file_path", service.config.WhitelistGlobalFile, "global_file", global,
		"global_runtime", runtime(service.config.WhitelistGlobalFile))
}

func runtimeOK(response string) bool { return pycompat.StripSpace(response) == "" }

var reloadOKRe = regexp.MustCompile(`\breload ok\b`)

func reloadOK(result string) bool { return reloadOKRe.MatchString(strings.ToLower(result)) }

var ipv4DottedRe = regexp.MustCompile(`^\d{1,3}(?:\.\d{1,3}){3}$`)

func IsDottedIPv4(value string) bool { return ipv4DottedRe.MatchString(value) }

// UnbanIP is unban_ip: (text, status).
func (service *Service) UnbanIP(ip string) (string, int, error) {
	addr, ok := validation.PyIPAddress(ip)
	if !ok || addr.Zone() != "" {
		return "Invalid IP", 400, nil
	}
	ip = addr.Unmap().String()
	engineNote := ""
	answer, err := service.config.Clients.GuarddForgetBan(ip)
	if err != nil {
		log.Printf("adaptive engine not reachable while unbanning %s: %v", ip, err)
		engineNote = "Lifted in HAProxy, but the adaptive engine did not answer: a ban it scheduled may come back."
	}
	if m, ok := pycompat.AsMap(answer); ok && err == nil {
		if jinja.Truthy(m.Value("cleared")) {
			service.InvalidateTableCache()
			return "OK", 200, nil
		}
		if jinja.Truthy(m.Value("refused")) {
			return "HAProxy did not lift the ban: " + pycompat.TruncateRunes(jinja.Str(m.Value("refused")), 200), 502, nil
		}
	}
	response, err := service.RuntimeCmd(fmt.Sprintf("set table tbl_ban key %s data.gpc0 0", ip))
	if err != nil {
		var oe *daemon.OSError
		if errors.As(err, &oe) {
			return "HAProxy did not lift the ban: " + oe.Msg, 502, nil
		}
		return "", 0, err
	}
	if !runtimeOK(response) {
		return "HAProxy did not lift the ban: " + pycompat.TruncateRunes(pycompat.StripSpace(response), 200), 502, nil
	}
	service.InvalidateTableCache()
	if engineNote != "" {
		return engineNote, 200, nil
	}
	return "OK", 200, nil
}

func whitelistOutcome(done, cidr, runtime, reload string) (string, int) {
	if reloadOK(reload) {
		return done + ": " + cidr, 200
	}
	if runtimeOK(runtime) {
		return fmt.Sprintf("%s in the running HAProxy: %s. The reload failed, so it is in the file but the next restart may not have it: %s", done, cidr, reload), 200
	}
	rt := pycompat.StripSpace(runtime)
	if rt == "" {
		rt = "no answer"
	}
	return fmt.Sprintf("Saved to the file, but HAProxy did not take it: %s. Runtime: %s; reload: %s", cidr, rt, reload), 502
}

func (service *Service) aclRuntime(filePath, verb, cidr string) (string, error) {
	canonical, _, valid := ParseCIDR(cidr)
	if !valid || (verb != "add" && verb != "del") {
		return "", fmt.Errorf("invalid runtime ACL change")
	}
	cidr = canonical
	id, err := service.aclIDFor(filePath)
	if err != nil {
		return "", err
	}
	if id == "" {
		return "ACL-id not found; skipped runtime update", nil
	}
	out, err := service.RuntimeCmd(fmt.Sprintf("%s acl %s %s", verb, id, cidr))
	if err != nil {
		return "", err
	}
	return pycompat.StripSpace(out), nil
}

func (service *Service) safeRuntimeACL(action, filePath, verb, cidr string) string {
	out, err := service.aclRuntime(filePath, verb, cidr)
	if err != nil {
		log.Printf("whitelist runtime ACL %s failed for %s: %v", action, cidr, err)
		return fmt.Sprintf("runtime ACL %s failed: %s", action, err.Error())
	}
	return out
}

// CanonicalCIDR is the network as the allow lists store it, if it may be added.
func CanonicalCIDR(value string) (string, bool) {
	cidr, addable, ok := ParseCIDR(value)
	return cidr, ok && addable
}

// ParseCIDR is the network as the allow lists store it, and whether it is
// narrow enough to be added. An earlier release may have stored a wider one,
// and that still has to be removable.
func ParseCIDR(value string) (cidr string, addable, ok bool) {
	text := pycompat.StripSpace(value)
	if text == "" {
		return "", false, false
	}
	if strings.Contains(text, "/") {
		p, ok := validation.PyIPNetwork(text)
		if !ok {
			return "", false, false
		}
		return p.String(), allowlist.MayAdd(p), true
	}
	a, ok := validation.PyIPAddress(text)
	if !ok {
		return "", false, false
	}
	return fmt.Sprintf("%s/%d", a.String(), a.BitLen()), true, true
}

func ensureFile(path, header, label string) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o777); err != nil {
		log.Printf("%s: cannot create dir %q: %v", label, dir, err)
		return
	}
	if _, err := os.Stat(path); err == nil {
		return
	}
	if err := os.WriteFile(path, []byte(header), 0o644); err != nil {
		log.Printf("%s: cannot create file %q: %v", label, path, err)
		return
	}
	_ = os.Chmod(path, 0o644)
}

func (service *Service) ensureWhitelistGlobalFile() {
	ensureFile(service.config.WhitelistGlobalFile, allowlist.Header, "ensure_whitelist_global_file")
}

// rewriteLocked is the open(path, "r+") + flock read-modify-write.
func rewriteLocked(path string, edit func(lines []string) ([]string, bool)) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return &daemon.OSError{Msg: daemon.FormatFileError(err, path)}
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return &daemon.OSError{Msg: daemon.FormatOSError(err)}
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	raw, err := io.ReadAll(f)
	if err != nil {
		return &daemon.OSError{Msg: daemon.FormatOSError(err)}
	}
	kept, write := edit(allowlist.Lines(string(raw)))
	if !write {
		return nil
	}
	if _, err := f.Seek(0, 0); err != nil {
		return &daemon.OSError{Msg: daemon.FormatOSError(err)}
	}
	if _, err := f.WriteString(strings.Join(kept, "")); err != nil {
		return &daemon.OSError{Msg: daemon.FormatOSError(err)}
	}
	pos, _ := f.Seek(0, 1)
	if err := f.Truncate(pos); err != nil {
		return &daemon.OSError{Msg: daemon.FormatOSError(err)}
	}
	return f.Sync()
}

// ToggleCIDRInFile removes the network if the file has it, and otherwise adds
// it when it may be added. Neither means it was refused.
func ToggleCIDRInFile(path, cidr string, addable bool) (removed, added bool, err error) {
	err = rewriteLocked(path, func(lines []string) ([]string, bool) {
		kept, result := allowlist.Toggle(lines, cidr, addable)
		removed, added = len(result.Removed) != 0, result.Added
		return kept, removed || added
	})
	return removed, added, err
}

// ToggleWhitelist also says whether the address was removed rather than added.
func (service *Service) ToggleWhitelist(ip string, global bool) (text string, code int, removed bool) {
	cidr, addable, ok := ParseCIDR(ip)
	if !ok {
		return "Invalid IP/network", 400, false
	}
	path, action := service.config.WhitelistFile, ""
	var added bool
	var err error
	if global {
		path = service.config.WhitelistGlobalFile
		action = "-global"
		removed, added, err = service.toggleGlobalWhitelist(cidr, addable)
	} else {
		service.EnsureWhitelistFile()
		removed, added, err = ToggleCIDRInFile(path, cidr, addable)
	}
	if err != nil {
		if global {
			return "Global allow-list file write error: " + err.Error(), 500, false
		}
		return "Allow-list file write error: " + err.Error(), 500, false
	}
	if !removed && !added {
		return "Invalid IP/network", 400, false
	}
	if removed {
		rt := service.safeRuntimeACL("remove"+action, path, "del", cidr)
		rl := service.config.ReloadHAProxy()
		label := "Removed"
		if global {
			label = "Removed from global allow list"
		}
		text, code = whitelistOutcome(label, cidr, rt, rl)
		return text, code, true
	}
	rt := service.safeRuntimeACL("add"+action, path, "add", cidr)
	rl := service.config.ReloadHAProxy()
	if global {
		text, code = whitelistOutcome("Added to global allow list", cidr, rt, rl)
		return text, code, false
	}
	if !reloadOK(rl) {
		text, code = whitelistOutcome("Added", cidr, rt, rl)
		return text, code, false
	}
	return "Added: " + cidr, 200, false
}

// RemoveHostFromGlobalWhitelist is remove_host_from_global_whitelist.
func (service *Service) RemoveHostFromGlobalWhitelist(ip string) (bool, string) {
	text := pycompat.StripSpace(ip)
	a, ok := validation.PyIPAddress(text)
	if !ok {
		return false, "Invalid IP"
	}
	removedForms, err := service.removeGlobalWhitelistHost(a)
	if err != nil {
		log.Printf("remove_host_from_global_whitelist: file error: %v", err)
		return false, err.Error()
	}
	for _, form := range removedForms {
		service.safeRuntimeACL("remove-global", service.config.WhitelistGlobalFile, "del", form)
	}
	if len(removedForms) > 0 {
		service.config.ReloadHAProxy()
	}
	return len(removedForms) > 0, ""
}

// ---- sessions, backends, attackers ----

func (service *Service) allAdminSockets() []string {
	dir := filepath.Dir(service.config.Socket)
	if dir == "" || dir == "." {
		dir = "/run/haproxy"
	}
	base := filepath.Base(service.config.Socket)
	if base == "" || base == "." {
		base = "admin.sock"
	}
	re := regexp.MustCompile(`^` + regexp.QuoteMeta(base) + `(\.\d+)?$`)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return []string{service.config.Socket}
	}
	var out []string
	for _, e := range entries {
		if re.MatchString(e.Name()) {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	sort.Strings(out)
	if len(out) == 0 {
		return []string{service.config.Socket}
	}
	return out
}

func (service *Service) GetConnections() (*pycompat.Map, error) {
	var all []*pycompat.Map
	for _, sock := range service.allAdminSockets() {
		raw, err := haproxy.HAProxyRuntimeCommand("show sess", sock, 2*time.Second)
		if err != nil {
			return nil, err
		}
		if strings.HasPrefix(raw, "Command") {
			continue
		}
		for _, c := range haproxy.ParseSessions(raw) {
			m, _ := pycompat.AsMap(c)
			if m == nil || !jinja.Truthy(m.Value("src_ip")) || strings.HasPrefix(jinja.Str(m.Value("src_ip")), "unix:") ||
				strings.ToUpper(jinja.Str(pycompat.OrValue(m.Value("fe"), ""))) == "GLOBAL" {
				continue
			}
			all = append(all, m)
		}
	}
	var order []string
	counts := map[string]int64{}
	for _, c := range all {
		ip := jinja.Str(c.Value("src_ip"))
		if _, seen := counts[ip]; !seen {
			order = append(order, ip)
		}
		counts[ip]++
	}
	sort.SliceStable(order, func(i, j int) bool {
		if counts[order[i]] != counts[order[j]] {
			return counts[order[i]] > counts[order[j]]
		}
		return order[i] < order[j]
	})
	items := []any{}
	for _, ip := range order {
		items = append(items, pycompat.NewMap("src_ip", ip, "count", counts[ip], "country", service.GetCountryCode(ip)))
	}
	return pycompat.NewMap("list", items, "total", int64(len(all))), nil
}

func showStat(sock string) string {
	out, err := haproxy.HAProxyRuntimeCommand("show stat", sock, 2*time.Second)
	if err != nil {
		log.Printf("show stat failed on %s: %v", sock, err)
		return ""
	}
	return out
}

// statRow is one csv.DictReader row: missing columns are None.
type statRow map[string]*string

func (r statRow) get(key string) string {
	if v := r[key]; v != nil {
		return *v
	}
	return ""
}

func (r statRow) has(key string) bool { return r[key] != nil }

// parseShowStat is _parse_show_stat (csv.DictReader over the CSV).
func parseShowStat(text string) []statRow {
	if pycompat.StripSpace(text) == "" {
		return nil
	}
	var lines []string
	for _, ln := range pycompat.SplitLines(text) {
		if pycompat.StripSpace(ln) != "" {
			lines = append(lines, ln)
		}
	}
	header := pycompat.StripSpace(strings.TrimLeft(lines[0], "# "))
	r := csv.NewReader(strings.NewReader(strings.Join(append([]string{header}, lines[1:]...), "\n")))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	records, _ := r.ReadAll()
	if len(records) == 0 {
		return nil
	}
	fields := records[0]
	var out []statRow
	for _, rec := range records[1:] {
		row := statRow{}
		for i, f := range fields {
			if i < len(rec) {
				v := rec[i]
				row[f] = &v
			} else if _, set := row[f]; !set {
				row[f] = nil
			}
		}
		out = append(out, row)
	}
	return out
}

var (
	systemBackend = map[string]string{"authelia_backend": "Authelia", "be_access_granted": "Authelia"}
	siteHostRe    = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)
)

func splitCommas(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func (service *Service) isServiceBackend(px string) bool {
	if px == "" || slices.Contains(service.excludeExact, px) {
		return true
	}
	for _, p := range service.excludePrefix {
		if strings.HasPrefix(px, p) {
			return true
		}
	}
	return false
}

func prettyBackend(px string) string {
	return strings.ReplaceAll(strings.TrimPrefix(px, "be_"), "_", ".")
}

func backendKind(px string) string {
	if _, ok := systemBackend[px]; ok {
		return "system"
	}
	if strings.HasPrefix(px, "be_tcp_") {
		return "tcp"
	}
	return "site"
}

func siteHosts(display string) []any {
	hosts := []any{}
	seen := map[string]bool{}
	for _, part := range strings.Split(display, ",") {
		host := strings.TrimRight(strings.ToLower(pycompat.StripSpace(part)), ".")
		if d := strings.ReplaceAll(host, ".", ""); d != "" && pycompat.IsDigit(d) {
			continue
		}
		if len(host) >= 1 && len(host) <= 253 && siteHostRe.MatchString(host) && !seen[host] {
			seen[host] = true
			hosts = append(hosts, host)
		}
	}
	return hosts
}

func (service *Service) GetBackendsStatus() *pycompat.Map {
	var rows []statRow
	for _, sock := range service.allAdminSockets() {
		if txt := showStat(sock); txt != "" {
			rows = append(rows, parseShowStat(txt)...)
		}
	}
	type key struct {
		px, sv  string
		hp, hsv bool
	}
	seen := map[key]bool{}
	var dedup []statRow
	for _, r := range rows {
		k := key{r.get("pxname"), r.get("svname"), r.has("pxname"), r.has("svname")}
		if seen[k] {
			continue
		}
		seen[k] = true
		dedup = append(dedup, r)
	}
	byBE := map[string][]statRow{}
	for _, r := range dedup {
		if sv := r.get("svname"); r.has("svname") && (sv == "FRONTEND" || sv == "BACKEND") {
			continue
		}
		be := pycompat.StripSpace(r.get("pxname"))
		if be == "" || service.isServiceBackend(be) {
			continue
		}
		byBE[be] = append(byBE[be], r)
	}
	names := service.config.DisplayNames()
	isUp := func(status string) bool {
		s := strings.ToLower(pycompat.StripSpace(status))
		return strings.HasPrefix(s, "up") || s == "no check" || s == "open" || strings.HasPrefix(s, "ready")
	}
	keys := make([]string, 0, len(byBE))
	for k := range byBE {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	items := []any{}
	for _, be := range keys {
		lst := byBE[be]
		total := int64(len(lst))
		var ups int64
		for _, r := range lst {
			if isUp(r.get("status")) {
				ups++
			}
		}
		downs := total - ups
		color := "green"
		if total == 0 || ups == 0 {
			color = "red"
		} else if downs > 0 {
			color = "yellow"
		}
		kind := backendKind(be)
		if kind == "system" && color == "green" {
			continue
		}
		display := names[be]
		if display == "" {
			display = systemBackend[be]
		}
		if display == "" {
			display = prettyBackend(be)
		}
		hosts, checks := []any{}, []any{}
		if kind == "site" {
			hosts = siteHosts(names[be])
			for _, r := range lst {
				checks = append(checks, pycompat.NewMap("server", r.get("svname"), "status", pycompat.StripSpace(r.get("status")),
					"check_status", pycompat.StripSpace(r.get("check_status")), "check_code", toIntLoose(r.get("check_code"))))
			}
		}
		items = append(items, pycompat.NewMap("backend", be, "site", display, "up", ups, "down", downs, "total", total,
			"status", color, "kind", kind, "hosts", hosts, "checks", checks))
	}
	return pycompat.NewMap("items", items)
}

func (service *Service) normalizeAttackers(src any) []any {
	if m, ok := pycompat.AsMap(src); ok {
		var list []any
		m.Each(func(k, v any) { list = append(list, pycompat.NewMap("ip", k, "count", v)) })
		src = list
	}
	list, ok := src.([]any)
	if !ok {
		return []any{}
	}
	type item struct {
		m   *pycompat.Map
		cnt int64
	}
	var out []item
	for _, it := range list {
		m, ok := pycompat.AsMap(it)
		if !ok {
			continue
		}
		ipV, found := m.Get("ip")
		if !found {
			ipV = ""
		}
		ip := pycompat.StripSpace(jinja.Str(ipV))
		if ip == "" {
			continue
		}
		cnt, err := pycompat.Int(pycompat.OrValue(m.Value("count"), m.Value("cnt"), m.Value("hits"), int64(0)))
		if err != nil {
			cnt = 0
		}
		country := pycompat.OrValue(m.Value("country"))
		if !jinja.Truthy(country) {
			country = service.GetCountryCode(ip)
		}
		out = append(out, item{pycompat.NewMap("ip", ip, "count", cnt, "country", country), cnt})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].cnt > out[j].cnt })
	res := []any{}
	for i, it := range out {
		if i < 10 {
			res = append(res, it.m)
		}
	}
	return res
}

func (service *Service) GetAttackers() *pycompat.Map {
	if counted, err := service.config.Clients.GuarddAttackers(); err == nil && jinja.Truthy(counted.Value("ok")) {
		since, ferr := PyFloatStrict(pycompat.OrValue(counted.Value("since"), int64(0)))
		if ferr == nil && since <= float64(time.Now().UnixNano())/1e9-3600 {
			return pycompat.NewMap("code_400", service.normalizeAttackers(counted.Value("code_400")),
				"code_451", service.normalizeAttackers(counted.Value("code_451")),
				"diagnostic", pycompat.NewMap("source", "guardd", "since", counted.Value("since")))
		}
	}
	data := service.config.ControldGetAttackers(10 * time.Second)
	diagFor := func() any {
		diag := pycompat.OrValue(data.Value("diagnostic"), pycompat.NewMap())
		if m, ok := pycompat.AsMap(diag); ok {
			if _, has := m.Get("source"); !has {
				m.Set("source", "controld")
			}
		}
		return diag
	}
	if jinja.Truthy(data.Value("error")) {
		return pycompat.NewMap("error", data.Value("error"), "diagnostic", diagFor())
	}
	raw400 := pycompat.OrValue(data.Value("code_400"), data.Value("a400"), data.Value("400"), []any{})
	raw451 := pycompat.OrValue(data.Value("code_451"), data.Value("a451"), data.Value("451"), []any{})
	return pycompat.NewMap("code_400", service.normalizeAttackers(raw400), "code_451", service.normalizeAttackers(raw451), "diagnostic", diagFor())
}

// PyFloatStrict is float(value) for a JSON value, with its errors.
func PyFloatStrict(v any) (float64, error) {
	switch x := v.(type) {
	case float64:
		return x, nil
	case int64:
		return float64(x), nil
	case bool:
		if x {
			return 1, nil
		}
		return 0, nil
	case string:
		f, err := strconv.ParseFloat(pycompat.StripSpace(x), 64)
		if err != nil {
			return 0, &validation.ValueError{Msg: fmt.Sprintf("could not convert string to float: %s", pycompat.Repr(x))}
		}
		return f, nil
	}
	return 0, &pycompat.TypeError{Msg: "float() argument must be a string or a real number"}
}

// ---- services_runtime ----

var runtimeStates = []string{"ready", "drain", "maint"}

// RuntimeRefusal is services_runtime.RuntimeError_: safe to show.
type RuntimeRefusal struct{ Msg string }

func (e *RuntimeRefusal) Error() string { return e.Msg }

func (service *Service) isOperable(px string) bool {
	if px == "" || service.protectedBackends[px] {
		return false
	}
	for _, p := range service.excludePrefix {
		if strings.HasPrefix(px, p) {
			return false
		}
	}
	return true
}

func adminState(status string) string {
	v := strings.ToUpper(pycompat.StripSpace(status))
	switch {
	case strings.HasPrefix(v, "MAINT"):
		return "maint"
	case strings.HasPrefix(v, "DRAIN"):
		return "drain"
	}
	return "ready"
}

func toIntLoose(s string) int64 {
	n, err := pycompat.ParseInt(s)
	if err != nil {
		return 0
	}
	return n
}

func (service *Service) ListRuntimeBackends() []any {
	return service.runtimeBackends(showStat(service.config.Socket))
}

// RuntimeBackends is ListRuntimeBackends for a caller that must know whether
// HAProxy answered.
func (service *Service) RuntimeBackends() ([]any, error) {
	out, err := haproxy.HAProxyRuntimeCommand("show stat", service.config.Socket, 2*time.Second)
	if err != nil {
		return nil, err
	}
	return service.runtimeBackends(out), nil
}

func (service *Service) runtimeBackends(stat string) []any {
	rows := parseShowStat(stat)
	names := service.config.DisplayNames()
	grouped := map[string][]*pycompat.Map{}
	for _, r := range rows {
		px := pycompat.StripSpace(r.get("pxname"))
		sv := pycompat.StripSpace(r.get("svname"))
		if sv == "FRONTEND" || sv == "BACKEND" || !service.isOperable(px) {
			continue
		}
		status := pycompat.StripSpace(r.get("status"))
		weight := "None"
		if r.has("weight") {
			weight = r.get("weight")
		}
		scur := "None"
		if r.has("scur") {
			scur = r.get("scur")
		}
		grouped[px] = append(grouped[px], pycompat.NewMap("server", sv, "address", pycompat.StripSpace(r.get("addr")), "status", status,
			"admin_state", adminState(status), "weight", toIntLoose(weight), "sessions", toIntLoose(scur),
			"check_status", pycompat.StripSpace(r.get("check_status"))))
	}
	keys := make([]string, 0, len(grouped))
	for k := range grouped {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := []any{}
	for _, px := range keys {
		servers := grouped[px]
		sort.SliceStable(servers, func(i, j int) bool {
			return servers[i].Value("server").(string) < servers[j].Value("server").(string)
		})
		list := make([]any, len(servers))
		for i, s := range servers {
			list[i] = s
		}
		display := names[px]
		if display == "" {
			display = prettyBackend(px)
		}
		out = append(out, pycompat.NewMap("backend", px, "label", display, "servers", list))
	}
	return out
}

func (service *Service) resolveServer(backend, server any) (string, string, error) {
	wb, ws := pycompat.OrStr(backend), pycompat.OrStr(server)
	for _, e := range service.ListRuntimeBackends() {
		if pycompat.Get(e, "backend") != wb {
			continue
		}
		for _, s := range pycompat.ListEntries(e.(*pycompat.Map), "servers") {
			if pycompat.Get(s, "server") == ws {
				return wb, ws, nil
			}
		}
	}
	return "", "", &RuntimeRefusal{"unknown backend or server"}
}

func (service *Service) runRuntime(command string) error {
	reply, err := haproxy.HAProxyRuntimeCommand(command, service.config.Socket, 5*time.Second)
	if err != nil {
		return err
	}
	if r := pycompat.StripSpace(reply); r != "" {
		return &RuntimeRefusal{pycompat.TruncateRunes(pycompat.SplitLines(r)[0], 200)}
	}
	return nil
}

func (service *Service) SetServerState(backend, server, state any) (*pycompat.Map, error) {
	wanted := strings.ToLower(pycompat.OrStr(state))
	if !slices.Contains(runtimeStates, wanted) {
		return nil, &RuntimeRefusal{"state must be one of " + strings.Join(runtimeStates, ", ")}
	}
	name, srv, err := service.resolveServer(backend, server)
	if err != nil {
		return nil, err
	}
	if err := service.runRuntime(fmt.Sprintf("set server %s/%s state %s", name, srv, wanted)); err != nil {
		return nil, err
	}
	log.Printf("Runtime state of %s/%s set to %s", name, srv, wanted)
	return pycompat.NewMap("ok", true, "backend", name, "server", srv, "state", wanted), nil
}

func (service *Service) SetServerWeight(backend, server, weight any) (*pycompat.Map, error) {
	value, err := pycompat.ParseInt(jinja.Str(weight))
	if err != nil {
		return nil, &RuntimeRefusal{"weight must be a whole number"}
	}
	if value < 0 || value > 256 {
		return nil, &RuntimeRefusal{"weight must be between 0 and 256"}
	}
	name, srv, err := service.resolveServer(backend, server)
	if err != nil {
		return nil, err
	}
	if err := service.runRuntime(fmt.Sprintf("set server %s/%s weight %d", name, srv, value)); err != nil {
		return nil, err
	}
	log.Printf("Runtime weight of %s/%s set to %d", name, srv, value)
	return pycompat.NewMap("ok", true, "backend", name, "server", srv, "weight", value), nil
}

// EnsureWhitelistFile is utils.ensure_whitelist_file, run at start-up.
func (service *Service) EnsureWhitelistFile() {
	dir := filepath.Dir(service.config.WhitelistFile)
	if err := os.MkdirAll(dir, 0o777); err != nil {
		log.Printf("ensure_whitelist_file: cannot create dir %q: %v", dir, err)
		return
	}
	if _, err := os.Stat(service.config.WhitelistFile); err == nil {
		return
	}
	if err := os.WriteFile(service.config.WhitelistFile, []byte("# HAProxy whitelist\n"), 0o644); err != nil {
		log.Printf("ensure_whitelist_file: cannot create file %q: %v", service.config.WhitelistFile, err)
		return
	}
	_ = os.Chmod(service.config.WhitelistFile, 0o644)
	log.Printf("Created whitelist file %s", service.config.WhitelistFile)
}
