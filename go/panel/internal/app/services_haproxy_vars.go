package app

// Port of services_haproxy_vars.py: the schema-driven vars.yml editor.

import (
	"crypto/sha256"
	"easy-ha-proxy/panel/internal/backendsets"
	"easy-ha-proxy/panel/internal/haproxy"
	"easy-ha-proxy/panel/shared/pycompat"
	"easy-ha-proxy/panel/shared/validation"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"

	"easy-ha-proxy/panel/shared/pyyaml"
)

const (
	maxVarsBytes       = 2 * 1024 * 1024
	hstsDefaultSeconds = 15552000
	intervalPattern    = `^[1-9][0-9]*(?:ms|s|m|h|d)$`
)

var (
	hstsLegacyRe = regexp.MustCompile(`^([0-9]+)([smhd])$`)
	hstsUnit     = map[string]int64{"s": 1, "m": 60, "h": 3600, "d": 86400}
	listSplitRe  = regexp.MustCompile(`[\n,]+`)
	acmeEmailRe  = regexp.MustCompile(`^[^@\s]{1,64}@[^@\s]{1,253}\.[A-Za-z0-9-]{2,63}$`)
)

type fieldOpt struct {
	help     string
	readonly bool
	options  []string
	min, max any
	pattern  string
	rows     int64
	def      any
}

func vfield(path, label, typ string, o fieldOpt) *pycompat.Map {
	return pycompat.NewMap("path", path, "label", label, "type", typ, "help", o.help, "readonly", o.readonly,
		"options", pycompat.StrList(o.options...), "minimum", o.min, "maximum", o.max, "pattern", o.pattern,
		"rows", o.rows, "default", o.def)
}

func (deps *Deps) initVarsEditor() {
	iv := func(path, label string, o fieldOpt) *pycompat.Map {
		o.pattern = intervalPattern
		return vfield(path, label, "interval", o)
	}
	n := func(v int64) any { return v }
	sec := func(title, desc string, fields ...*pycompat.Map) *pycompat.Map {
		list := make([]any, len(fields))
		for i, f := range fields {
			list[i] = f
		}
		return pycompat.NewMap("title", title, "description", desc, "fields", list)
	}
	deps.editableFields = map[string]*pycompat.Map{}
	deps.varsSections = []*pycompat.Map{
		sec("Frontends and access", "Global switches used directly by the HAProxy template.",
			vfield("enable_http80", "Listen on HTTP port 80", "boolean", fieldOpt{help: "Keep enabled when HTTP redirects or ACME challenges are required."}),
			vfield("admin_ips_enabled", "Restrict the admin frontend by IP list", "boolean", fieldOpt{help: "Configure the list below while this restriction is disabled. Save settings, then validate and apply the HAProxy configuration. When Authelia is enabled, both checks must pass."}),
			vfield("admin_allowed_ips", "Admin frontend allowed IPs and networks", "list", fieldOpt{rows: 4, def: []any{}, help: "Enter one IP address or CIDR network per line. Add the current connection IP before enabling the restriction. These addresses are trusted admin sources and may bypass HAProxy filtering, bans, or rate limits."}),
			vfield("admin_authelia_enabled", "HAProxy Admin authentication via Authelia", "boolean", fieldOpt{readonly: true, help: "Required for the administration control plane and inherited from global Authelia. Use the IP allow list as an additional access gate."}),
			vfield("enable_geoip", "Enable GeoIP filtering subsystem", "boolean", fieldOpt{def: false, help: "Master switch for configured HTTP sites; HAProxy Admin and Authelia are not filtered. Sites are covered only when the default below or their per-site override is enabled."}),
			vfield("site_defaults.enable_geoip", "Apply GeoIP filtering to sites by default", "boolean", fieldOpt{def: true, help: "Affects every HTTP site without an explicit GeoIP override, not only new sites. Warning: when the master switch is on and this default is off, only sites explicitly enabled in their editor are filtered."}),
			vfield("geoip_mode", "GeoIP mode", "choice", fieldOpt{options: []string{"allow", "deny"}, def: "allow"}),
			vfield("haproxy_nbthread", "HAProxy worker threads", "integer", fieldOpt{min: n(1), max: n(256), help: "The installer may recalculate this value during a full stack update."}),
		),
		sec("Default backend", "Defaults inherited by newly created HTTP sites.",
			vfield("site_defaults.balance", "Load-balancing algorithm", "choice", fieldOpt{options: []string{"roundrobin", "leastconn", "source", "first", "random"}}),
			vfield("site_defaults.sticky", "Sticky sessions", "choice", fieldOpt{options: []string{"none", "cookie", "source"}}),
			vfield("site_defaults.backend_port", "Backend port", "integer", fieldOpt{min: n(1), max: n(65535)}),
			vfield("site_defaults.backend_ssl", "Use TLS to the backend", "boolean", fieldOpt{}),
			vfield("site_defaults.backend_ssl_verify", "Verify backend TLS certificate", "boolean", fieldOpt{}),
			vfield("site_defaults.redirect_to_https", "Redirect HTTP to HTTPS", "boolean", fieldOpt{}),
			vfield("site_defaults.maintenance", "Maintenance mode by default", "boolean", fieldOpt{}),
			vfield("site_defaults.hsts", "HSTS max-age", "integer", fieldOpt{min: n(0), max: n(63072000), def: int64(hstsDefaultSeconds), help: "Default: 15552000 seconds (180 days). Set to 0 to disable HSTS."}),
			vfield("site_defaults.compress", "Enable response compression", "boolean", fieldOpt{}),
			vfield("site_defaults.default_favicon", "Serve a neutral favicon", "boolean", fieldOpt{def: true, help: "When a site answers /favicon.ico with 404, the gateway returns a neutral icon instead. A site's own icon always wins."}),
			vfield("site_defaults.certificate_source", "Default certificate source", "choice", fieldOpt{options: []string{"letsencrypt", "internal", "external"}}),
			vfield("site_defaults.le_managed", "Manage Let's Encrypt renewal", "boolean", fieldOpt{}),
		),
		sec("Health checks", "Default checks and request timeout for HTTP sites.",
			vfield("site_defaults.tcp_check", "Enable backend health check", "boolean", fieldOpt{}),
			vfield("site_defaults.health_uri", "Health-check URI", "string", fieldOpt{}),
			vfield("site_defaults.health_status", "Expected HTTP status", "integer", fieldOpt{min: n(100), max: n(599)}),
			iv("site_defaults.http_request_timeout", "HTTP request timeout", fieldOpt{help: "Examples: 500ms, 5s, 2m."}),
			iv("site_defaults.frontend_keepalive_timeout", "Client keep-alive timeout", fieldOpt{def: "30s", help: "How long an idle browser connection is kept for its next request. Default: 30s."}),
		),
		sec("Rate and connection protection", "Default limits inherited by HTTP sites.",
			vfield("site_defaults.ban_policy", "Ban policy", "choice", fieldOpt{options: []string{"legacy", "u02"}, def: "legacy", help: "legacy: HAProxy bans an address itself for too many errors and, where rate_ban is on, for its request rate. u02: an ordinary excess is refused on that site while it lasts (429), signed-in addresses are let through with a warning, and bans come only from adaptive protection or an operator. A new installation starts on u02; a gateway installed earlier stays on legacy until it is switched here."}),
			vfield("site_defaults.max_req_rate", "Maximum request rate", "integer", fieldOpt{min: n(0), max: n(1000000)}),
			iv("site_defaults.rate_window", "Request-rate window", fieldOpt{}),
			vfield("site_defaults.rate_ban", "Ban clients that exceed the request rate", "boolean", fieldOpt{help: "Has no effect under the u02 ban policy."}),
			iv("site_defaults.conn_table_expire", "Connection table expiry", fieldOpt{}),
			iv("site_defaults.conn_rate_window", "Connection-rate window", fieldOpt{}),
			vfield("site_defaults.conn_rate_burst", "Connection burst limit", "integer", fieldOpt{min: n(0), max: n(1000000), def: int64(200), help: "New connections from one address per window, for addresses that are neither whitelisted, admin nor signed in. Default: 200."}),
			vfield("site_defaults.conn_rate_burst_trusted", "Hard connection burst limit", "integer", fieldOpt{min: n(1), max: n(1000000), def: int64(1000), help: "New connections from one address per window for everyone, trusted addresses included. Default: 1000."}),
			vfield("site_defaults.conn_cur_limit", "Concurrent connection limit", "integer", fieldOpt{min: n(1), max: n(1000000), def: int64(500), help: "Open connections from one address, for everyone. Default: 500."}),
			vfield("site_defaults.hard_req_rate", "Hard request limit", "integer", fieldOpt{min: n(1), max: n(1000000), def: int64(1000), help: "Requests from one address across all sites per hard window, for everyone; the excess is refused, nobody is banned. Default: 1000."}),
			iv("site_defaults.hard_req_window", "Hard request window", fieldOpt{def: "10s", help: "Default: 10s."}),
			vfield("site_defaults.err_limit", "Per-site error limit", "integer", fieldOpt{min: n(0), max: n(1000000)}),
			iv("site_defaults.err_window", "Per-site error window", fieldOpt{}),
			vfield("site_defaults.other_err_limit", "Other error limit", "integer", fieldOpt{min: n(0), max: n(1000000)}),
			iv("site_defaults.other_err_window", "Other error window", fieldOpt{}),
			vfield("site_defaults.other_err_exclude_enabled", "Ignore selected harmless errors", "boolean", fieldOpt{}),
		),
		sec("Control plane (read-only)", "Protected domains and host paths are shown for reference. Use the installer migration workflow to change service domains.",
			vfield("root_domain", "Root domain", "string", fieldOpt{readonly: true}),
			vfield("admin_domain", "HAProxy Admin domain", "string", fieldOpt{readonly: true}),
			vfield("aut_domain", "Authelia domain", "string", fieldOpt{readonly: true}),
			vfield("haproxy_certs_dir", "Certificate directory", "string", fieldOpt{readonly: true}),
			vfield("haproxy_socket", "HAProxy runtime socket", "string", fieldOpt{readonly: true}),
			vfield("haproxy_socket_group", "HAProxy socket group", "string", fieldOpt{readonly: true}),
		),
	}
	for _, s := range deps.varsSections {
		for _, f := range s.Value("fields").([]any) {
			fm := f.(*pycompat.Map)
			path := fm.Value("path").(string)
			if fm.Value("readonly") != true {
				deps.editableFields[path] = fm
			}
		}
	}
}

func (deps *Deps) readVarsBytes() ([]byte, error) {
	raw, err := os.ReadFile(deps.ConfigYAML)
	if err != nil {
		if os.IsNotExist(err) {
			return []byte("{}\n"), nil
		}
		return nil, err
	}
	if len(raw) > maxVarsBytes {
		return nil, &ValueError{Msg: "vars.yml exceeds the 2 MB size limit"}
	}
	return raw, nil
}

func varsRevision(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func parseVars(raw []byte) (*pycompat.Map, error) {
	if !utf8.Valid(raw) {
		return nil, validation.ValueErr("vars.yml is not valid YAML: 'utf-8' codec can't decode bytes")
	}
	v, err := pyyaml.Load(raw)
	if err != nil {
		return nil, validation.ValueErr("vars.yml is not valid YAML: %s", haproxy.PyYAMLErrorText(err))
	}
	if !truthy(v) {
		v = pyyaml.NewMap()
	}
	data, ok := pycompat.AsMap(v)
	if !ok {
		return nil, &ValueError{Msg: "The vars.yml root must be a mapping"}
	}
	if err := validation.ValidateConfigData("vars", data); err != nil {
		return nil, err
	}
	return data, nil
}

func getPath(data *pycompat.Map, path string) any {
	var cur any = data
	for _, k := range strings.Split(path, ".") {
		m, ok := pycompat.AsMap(cur)
		if !ok {
			return nil
		}
		v, has := m.Get(k)
		if !has {
			return nil
		}
		cur = v
	}
	return cur
}

func setPath(data *pycompat.Map, path string, value any) {
	keys := strings.Split(path, ".")
	cur := data
	for _, k := range keys[:len(keys)-1] {
		nested, ok := pycompat.AsMap(cur.Value(k))
		if !ok {
			nested = pyyaml.NewMap()
			cur.Set(k, nested)
		}
		cur = nested
	}
	cur.Set(keys[len(keys)-1], value)
}

func displayValue(v any, typ string) any {
	if typ == "list" {
		list, ok := pycompat.AsList(v)
		if !ok {
			if v == nil {
				return ""
			}
			return pyStr(v)
		}
		parts := make([]string, len(list))
		for i, it := range list {
			parts[i] = pyStr(it)
		}
		return strings.Join(parts, "\n")
	}
	return v
}

// ValidateAdminAccessForClient is validate_admin_access_for_client.
func ValidateAdminAccessForClient(data *pycompat.Map, clientIP string) error {
	return validation.ValidateAdminAccessForClient(data, clientIP)
}

func hstsEditorValue(v any) int64 {
	switch x := v.(type) {
	case nil:
		return hstsDefaultSeconds
	case bool:
		if x {
			return 31536000
		}
		return 0
	case int64:
		return x
	}
	text := strings.ToLower(pycompat.Strip(v))
	if n, err := pycompat.ParseInt(text); err == nil {
		return n
	}
	if m := hstsLegacyRe.FindStringSubmatch(text); m != nil {
		n, _ := strconv.ParseInt(m[1], 10, 64)
		return n * hstsUnit[m[2]]
	}
	return hstsDefaultSeconds
}

// GetVarsEditorModel is get_vars_editor_model.
func (deps *Deps) GetVarsEditorModel() (*pycompat.Map, error) {
	raw, err := deps.readVarsBytes()
	if err != nil {
		return nil, err
	}
	data, err := parseVars(raw)
	if err != nil {
		return nil, err
	}
	ga, has := data.Get("authelia_enabled")
	if !has {
		ga = true
	}
	globalAuthelia := truthy(ga)
	count := int64(0)
	if l, ok := pycompat.AsList(data.Value("admin_allowed_ips")); ok {
		for _, e := range l {
			if s, ok := e.(string); ok && strings.TrimSpace(s) != "" {
				count++
			}
		}
	}
	sections := []any{}
	for _, s := range deps.varsSections {
		sec := pyyaml.DeepCopy(s).(*pycompat.Map)
		for _, f := range sec.Value("fields").([]any) {
			field := f.(*pycompat.Map)
			path := field.Value("path").(string)
			stored := getPath(data, path)
			value := stored
			if path == "admin_authelia_enabled" {
				field.Set("inherited", true)
				field.Set("global_authelia_enabled", globalAuthelia)
				value = globalAuthelia
				field.Set("effective_value", globalAuthelia)
			} else if path == "admin_ips_enabled" {
				field.Set("admin_ip_count", count)
			}
			if value == nil && field.Value("default") != nil {
				value = field.Value("default")
			}
			if path == "site_defaults.hsts" {
				value = hstsEditorValue(value)
			}
			field.Set("value", displayValue(value, field.Value("type").(string)))
			field.Set("present", stored != nil)
		}
		sections = append(sections, sec)
	}
	return pycompat.NewMap("sections", sections, "yaml", string(raw), "revision", varsRevision(raw)), nil
}

func coerceValue(field *pycompat.Map, value any) (any, error) {
	typ := field.Value("type").(string)
	label := pyStr(field.Value("label"))
	if typ == "integer" && (value == nil || pycompat.Strip(value) == "") && field.Value("default") != nil {
		value = field.Value("default")
	}
	switch typ {
	case "boolean":
		if b, ok := value.(bool); ok {
			return b, nil
		}
		switch strings.ToLower(pycompat.OrStr(value)) {
		case "1", "true", "yes", "on":
			return true, nil
		case "0", "false", "no", "off", "":
			return false, nil
		}
		return nil, validation.ValueErr("%s: expected true or false", label)
	case "integer":
		n, err := pycompat.ParseInt(pyStr(value))
		if err != nil || value == nil {
			return nil, validation.ValueErr("%s: expected an integer", label)
		}
		if mn, ok := field.Value("minimum").(int64); ok && n < mn {
			return nil, validation.ValueErr("%s: minimum value is %d", label, mn)
		}
		if mx, ok := field.Value("maximum").(int64); ok && n > mx {
			return nil, validation.ValueErr("%s: maximum value is %d", label, mx)
		}
		return n, nil
	case "list":
		if field.Value("path") == "admin_allowed_ips" {
			return validation.NormalizeAdminAllowedIPs(value)
		}
		var items []any
		if l, ok := pycompat.AsList(value); ok {
			items = l
		} else {
			for _, s := range listSplitRe.Split(pycompat.StrOrEmpty(value), -1) {
				items = append(items, s)
			}
		}
		out := []any{}
		for _, it := range items {
			if pycompat.Strip(it) != "" {
				out = append(out, pycompat.Strip(it))
			}
		}
		return out, nil
	}
	text := ""
	if value != nil {
		text = pycompat.Strip(value)
	}
	bad := pycompat.Len(text) > 16384
	for _, r := range text {
		if r < 32 {
			bad = true
		}
	}
	if bad {
		return nil, validation.ValueErr("%s: invalid text value", label)
	}
	if typ == "choice" {
		found := false
		for _, o := range field.Value("options").([]any) {
			if o == text {
				found = true
			}
		}
		if !found {
			return nil, validation.ValueErr("%s: unsupported value %s", label, pycompat.Repr(text))
		}
	}
	if typ == "interval" && !validation.IntervalRe.MatchString(text) {
		return nil, validation.ValueErr("%s: use a value such as 500ms, 5s, 2m or 1h", label)
	}
	return text, nil
}

func atomicWriteKeepMode(path string, content []byte) error {
	mode := os.FileMode(0o640)
	if info, err := os.Stat(path); err == nil {
		mode = info.Mode().Perm()
	}
	if err := haproxy.AtomicWriteSnapshot(path, content, mode); err != nil {
		return err
	}
	if fd, err := syscall.Open(filepath.Dir(path), syscall.O_RDONLY|syscall.O_DIRECTORY, 0); err == nil {
		_ = syscall.Fsync(fd)
		syscall.Close(fd)
	}
	return nil
}

func (deps *Deps) saveWithRevision(op *Op, content []byte, expected any, clientIP ...string) (*pycompat.Map, error) {
	if pending, msg := deps.ConfigTransactionIsPending(op); pending {
		return pycompat.NewMap("ok", false, "pending", true, "error", msg), nil
	}
	exp, ok := expected.(string)
	if !ok || len(exp) != 64 {
		return pycompat.NewMap("ok", false, "conflict", true, "error", "The vars.yml revision is missing or invalid"), nil
	}
	if len(content) == 0 || len(content) > maxVarsBytes {
		return pycompat.NewMap("ok", false, "error", "vars.yml must be between 1 byte and 2 MB"), nil
	}
	release, err := op.Lock("vars")
	if err != nil {
		return nil, err
	}
	defer release()
	current, err := deps.readVarsBytes()
	if err != nil {
		return nil, err
	}
	rev := varsRevision(current)
	if rev != exp {
		return pycompat.NewMap("ok", false, "conflict", true, "error", "vars.yml changed in another session; reload the page before saving", "revision", rev), nil
	}
	existing, err := parseVars(current)
	if err == nil {
		var candidate *pycompat.Map
		if candidate, err = parseVars(content); err == nil {
			if _, aliases, _ := pyyaml.LoadAliases(content); aliases {
				err = validation.ValueErr("YAML aliases are not allowed")
			}
		}
		if err == nil {
			err = backendsets.CheckChanged(existing, candidate)
		}
		if err == nil {
			err = validation.ValidateProtectedVarsUnchanged(existing, candidate)
			if err == nil && len(clientIP) > 0 && clientIP[0] != "" &&
				(!validation.PyEqual(existing.Value("admin_ips_enabled"), candidate.Value("admin_ips_enabled")) ||
					!validation.PyEqual(existing.Value("admin_allowed_ips"), candidate.Value("admin_allowed_ips"))) {
				err = ValidateAdminAccessForClient(candidate, clientIP[0])
			}
		}
	}
	if err != nil {
		if _, isVE := err.(*ValueError); isVE {
			return pycompat.NewMap("ok", false, "error", err.Error(), "revision", rev), nil
		}
		return nil, err
	}
	if string(content) == string(current) {
		return pycompat.NewMap("ok", true, "unchanged", true, "message", "No vars.yml changes were detected", "revision", rev, "vars_yaml", string(current)), nil
	}
	if err := atomicWriteKeepMode(deps.ConfigYAML, content); err != nil {
		return nil, err
	}
	return pycompat.NewMap("ok", true, "message", "vars.yml was saved. Validate and apply the pending configuration.", "revision", varsRevision(content), "vars_yaml", string(content)), nil
}

func dumpYAMLWide(data any) (string, error) {
	return pyyaml.Dump(data, pyyaml.Options{AllowUnicode: true, Width: 1000})
}

// SaveGuidedVars is save_guided_vars.
func (deps *Deps) SaveGuidedVars(op *Op, valuesV any, expected any, clientIP string) (*pycompat.Map, error) {
	values, ok := pycompat.AsMap(valuesV)
	if !ok {
		return pycompat.NewMap("ok", false, "error", "The values payload must be an object"), nil
	}
	var unknown []string
	for _, k := range values.Keys() {
		if _, ok := deps.editableFields[pyStr(k)]; !ok {
			unknown = append(unknown, pyStr(k))
		}
	}
	sort.Strings(unknown)
	if len(unknown) > 0 {
		return pycompat.NewMap("ok", false, "error", "Unsupported or read-only vars.yml fields: "+strings.Join(unknown, ", ")), nil
	}
	raw, err := deps.readVarsBytes()
	if err != nil {
		return nil, err
	}
	rev := varsRevision(raw)
	if !validation.PyEqual(rev, expected) {
		return pycompat.NewMap("ok", false, "conflict", true, "error", "vars.yml changed in another session; reload the page before saving", "revision", rev), nil
	}
	data, err := parseVars(raw)
	if err != nil {
		return nil, err
	}
	changed := []any{}
	var cerr error
	values.Each(func(k, supplied any) {
		if cerr != nil {
			return
		}
		path := pyStr(k)
		parsed, err := coerceValue(deps.editableFields[path], supplied)
		if err != nil {
			cerr = err
			return
		}
		if !validation.PyEqual(getPath(data, path), parsed) {
			setPath(data, path, parsed)
			changed = append(changed, path)
		}
	})
	if cerr != nil {
		return pycompat.NewMap("ok", false, "error", cerr.Error(), "revision", rev), nil
	}
	touched := false
	for _, c := range changed {
		if c == "admin_ips_enabled" || c == "admin_allowed_ips" {
			touched = true
		}
	}
	if touched {
		if err := ValidateAdminAccessForClient(data, clientIP); err != nil {
			return pycompat.NewMap("ok", false, "error", err.Error(), "field_errors", pycompat.NewMap("admin_allowed_ips", err.Error()), "revision", rev), nil
		}
	}
	dumped, err := dumpYAMLWide(data)
	if err != nil {
		return nil, err
	}
	result, err := deps.saveWithRevision(op, []byte(dumped), expected)
	if err != nil {
		return nil, err
	}
	result.Set("changed_fields", changed)
	return result, nil
}

// SaveRawVars is save_raw_vars.
func (deps *Deps) SaveRawVars(op *Op, content any, expected any, clientIP ...string) (*pycompat.Map, error) {
	s, ok := content.(string)
	if !ok {
		return pycompat.NewMap("ok", false, "error", "The YAML content must be text"), nil
	}
	return deps.saveWithRevision(op, []byte(s), expected, clientIP...)
}

// GetACMEEmail is get_acme_email.
func (deps *Deps) GetACMEEmail() (*pycompat.Map, error) {
	raw, err := deps.readVarsBytes()
	if err != nil {
		return nil, err
	}
	data, err := parseVars(raw)
	if err != nil {
		return nil, err
	}
	return pycompat.NewMap("ok", true, "email", pycompat.StrOrEmpty(data.Value("certbot_email")), "revision", varsRevision(raw)), nil
}

// SaveACMEEmail is save_acme_email.
func (deps *Deps) SaveACMEEmail(op *Op, email any, expected any) (*pycompat.Map, error) {
	text := ""
	if email != nil {
		text = pycompat.Strip(email)
	}
	if pycompat.Len(text) > 254 || !acmeEmailRe.MatchString(text) {
		return pycompat.NewMap("ok", false, "validation_error", true, "error", "Enter a valid Let's Encrypt account email address"), nil
	}
	raw, err := deps.readVarsBytes()
	if err != nil {
		return nil, err
	}
	rev := varsRevision(raw)
	if !validation.PyEqual(rev, expected) {
		return pycompat.NewMap("ok", false, "conflict", true, "error", "vars.yml changed in another session; reload the page before saving", "revision", rev), nil
	}
	data, err := parseVars(raw)
	if err != nil {
		return nil, err
	}
	if pycompat.StrOrEmpty(data.Value("certbot_email")) == text {
		return pycompat.NewMap("ok", true, "unchanged", true, "message", "The Let's Encrypt email is already up to date", "email", text, "revision", rev), nil
	}
	data.Set("certbot_email", text)
	dumped, err := dumpYAMLWide(data)
	if err != nil {
		return nil, err
	}
	result, err := deps.saveWithRevision(op, []byte(dumped), expected)
	if err != nil {
		return nil, err
	}
	if truthy(result.Value("ok")) {
		result.Set("email", text)
		result.Set("message", "The Let's Encrypt email was saved. It applies to future certificate registrations and renewals.")
	}
	result.Delete("vars_yaml")
	return result, nil
}
