package validation

// Port of validation.py: validation shared by the UI editors and
// whole-file YAML uploads.

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"easy-ha-proxy/panel/shared/jinja"
	"easy-ha-proxy/panel/shared/proxyargs"
	"easy-ha-proxy/panel/shared/pycompat"
	"easy-ha-proxy/panel/shared/pyyaml"
)

var (
	identifierRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	domainBodyRe     = regexp.MustCompile(`^(?:\*\.)?(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.?$`)
	hostRe           = regexp.MustCompile(`^[A-Za-z0-9_.:%-]{1,253}$`)
	hostnameLabelRe  = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?$`)
	isoAlpha2Re      = regexp.MustCompile(`^[A-Z]{2}$`)
	DnsProfileRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
	CaIDRe           = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,119}$`)
	IntervalRe       = regexp.MustCompile(`^[1-9][0-9]*(?:ms|s|m|h|d)$`)
	emailRe          = regexp.MustCompile(`^[^@\s]{1,64}@[^@\s]{1,253}\.[A-Za-z0-9-]{2,63}$`)
	ControlRe        = regexp.MustCompile(`[\x00-\x1f\x7f]`)
	balanceAlgRe     = regexp.MustCompile(`^([a-z_-]+)(?:\([A-Za-z0-9_.-]{1,64}\))?$`)
	balanceArgRe     = regexp.MustCompile(`^[A-Za-z0-9_.,=/:()-]{1,128}$`)
	haproxyTimeRe    = regexp.MustCompile(`^[0-9]{1,9}(?:us|ms|s|m|h|d)?$`)
	haproxySizeRe    = regexp.MustCompile(`^[1-9][0-9]{0,9}[kmgKMG]?$`)
	cookieNameRe     = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	cookieValueRe    = regexp.MustCompile(`^[A-Za-z0-9_.=;:/-]{1,128}$`)
	alpnRe           = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,32}(?:,[A-Za-z0-9._/-]{1,32}){0,7}$`)
	controlPlaneACL  = regexp.MustCompile(`(?m)^\s*acl\s+(host_admin|host_authelia)\s+hdr\(host\)\s+-i\s+(.+?)\s*$`)
	unsafePathChars  = regexp.MustCompile("[\\s#\"'`]")
	headerNameRe     = regexp.MustCompile(`^[A-Za-z0-9-]{1,128}$`)
	httpMethodRe     = regexp.MustCompile(`^[A-Z][A-Z0-9_-]{0,31}$`)
	httpStatusRe     = regexp.MustCompile(`^[1-5][0-9]{2}$`)
	haproxyNameStrip = regexp.MustCompile(`[^A-Za-z0-9_]`)
)

var balanceValues = map[string]bool{
	"roundrobin": true, "static-rr": true, "leastconn": true, "first": true, "source": true,
	"uri": true, "url_param": true, "hdr": true, "random": true, "rdp-cookie": true,
}

var httpReuseValues = map[string]bool{"never": true, "safe": true, "aggressive": true, "always": true}

var cookieFlags = map[string]bool{"rewrite": true, "insert": true, "prefix": true, "indirect": true, "nocache": true,
	"postonly": true, "preserve": true, "httponly": true, "secure": true, "dynamic": true}

var cookieOptionsWithValue = map[string]bool{"domain": true, "maxidle": true, "maxlife": true, "attr": true}

func ValueErr(format string, args ...any) error { return &ValueError{fmt.Sprintf(format, args...)} }

// domainRe is DOMAIN_RE's fullmatch, lookahead included: 1-253 characters
// before an optional final dot.
func domainMatch(text string) bool {
	if strings.ContainsAny(text, "\n") {
		return false
	}
	core := strings.TrimSuffix(text, ".")
	n := pycompat.Len(core)
	if n < 1 || n > 253 {
		return false
	}
	return domainBodyRe.MatchString(text)
}

func ValidateIdentifier(value any, label string) (string, error) {
	text := pycompat.OrStr(value)
	if !identifierRe.MatchString(text) {
		return "", ValueErr("%s: only Latin letters, digits, '.', '_', and '-' are allowed (up to 128 characters)", label)
	}
	return text, nil
}

func ValidateDomain(value any, label string, allowWildcard bool) (string, error) {
	text := strings.ToLower(pycompat.OrStr(value))
	if !domainMatch(text) {
		return "", ValueErr("%s: invalid DNS name", label)
	}
	text = strings.TrimRight(text, ".")
	if strings.HasPrefix(text, "*.") {
		if !allowWildcard {
			return "", ValueErr("%s: a wildcard is only allowed among the extra certificate names, and only with DNS-01 validation", label)
		}
		if len(strings.Split(text, ".")) < 3 {
			return "", ValueErr("%s: a wildcard needs at least two labels beneath it", label)
		}
	}
	return text, nil
}

// pyIPAddress is ipaddress.ip_address(text).
func PyIPAddress(text string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(text)
	if err != nil || strings.Contains(text, "%") {
		return netip.Addr{}, false
	}
	if a.Is4() && strings.Contains(text, ":") {
		return netip.Addr{}, false
	}
	return a, true
}

func ValidateHost(value any, label string) (string, error) {
	text := pycompat.OrStr(value)
	if !hostRe.MatchString(text) || ControlRe.MatchString(text) {
		return "", ValueErr("%s: invalid IP address or hostname", label)
	}
	literal := text
	if strings.HasPrefix(literal, "[") && strings.HasSuffix(literal, "]") && len(literal) >= 2 {
		literal = literal[1 : len(literal)-1]
	}
	literal, _, _ = strings.Cut(literal, "%")
	if _, ok := PyIPAddress(literal); ok {
		return text, nil
	}
	if strings.Contains(text, ":") {
		return "", ValueErr("%s: invalid IP address or hostname", label)
	}
	allDigits := true
	for _, part := range strings.Split(text, ".") {
		if !pycompat.IsDigit(part) {
			allDigits = false
			break
		}
	}
	if allDigits {
		return "", ValueErr("%s: invalid IP address or hostname", label)
	}
	if !domainMatch(text) && !hostnameLabelRe.MatchString(text) {
		return "", ValueErr("%s: invalid IP address or hostname", label)
	}
	return text, nil
}

// pyIPNetwork is ipaddress.ip_network(text, strict=False).
func PyIPNetwork(text string) (netip.Prefix, bool) {
	addrText, maskText, _ := strings.Cut(text, "/")
	addr, ok := PyIPAddress(addrText)
	if !ok || addr.Zone() != "" {
		return netip.Prefix{}, false
	}
	bits := addr.BitLen()
	if maskText != "" {
		if IsDigits(maskText) {
			n, err := strconv.Atoi(maskText)
			if err != nil || n > addr.BitLen() {
				return netip.Prefix{}, false
			}
			bits = n
		} else if addr.Is4() {
			mask, ok := PyIPAddress(maskText)
			if !ok || !mask.Is4() {
				return netip.Prefix{}, false
			}
			n, ok := maskBits(mask.As4())
			if !ok {
				return netip.Prefix{}, false
			}
			bits = n
		} else {
			return netip.Prefix{}, false
		}
	} else if strings.Contains(text, "/") {
		return netip.Prefix{}, false
	}
	p, err := addr.Prefix(bits)
	if err != nil {
		return netip.Prefix{}, false
	}
	return p, true
}

// maskBits reads a netmask (255.255.255.0) or a hostmask (0.0.0.255).
func maskBits(b [4]byte) (int, bool) {
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	for n := 0; n <= 32; n++ {
		netmask := ^uint32(0) << (32 - n)
		if n == 0 {
			netmask = 0
		}
		if v == netmask {
			return n, true
		}
	}
	for n := 0; n <= 32; n++ {
		host := uint32(0)
		if n < 32 {
			host = ^uint32(0) >> n
		}
		if v == host {
			return n, true
		}
	}
	return 0, false
}

func ValidateCIDR(value any, label string) (string, error) {
	text := pycompat.OrStr(value)
	if text == "" || ControlRe.MatchString(text) || pycompat.Len(text) > 64 {
		return "", ValueErr("%s: invalid IP address or network", label)
	}
	if strings.Contains(text, "/") {
		p, ok := PyIPNetwork(text)
		if !ok {
			return "", ValueErr("%s: invalid IP address or network (%s)", label, pycompat.Repr(text))
		}
		if p.Bits() == p.Addr().BitLen() {
			return p.Addr().String(), nil
		}
		return p.String(), nil
	}
	a, ok := PyIPAddress(text)
	if !ok {
		return "", ValueErr("%s: invalid IP address or network (%s)", label, pycompat.Repr(text))
	}
	return a.String(), nil
}

func ValidatePort(value any, label string) (int64, error) {
	port, err := pycompat.Int(value)
	if err != nil {
		return 0, ValueErr("%s must be a number", label)
	}
	if port < 1 || port > 65535 {
		return 0, ValueErr("%s must be between 1 and 65535", label)
	}
	return port, nil
}

// ValidateTCPBindPort reserves the public HTTPS listener for HAProxy's sites and panel.
func ValidateTCPBindPort(value any, label string) (int64, error) {
	port, err := ValidatePort(value, label)
	if err != nil {
		return 0, err
	}
	if port == 443 {
		return 0, ValueErr("Port 443 is reserved for HTTPS. Choose a different listening port for the TCP proxy.")
	}
	return port, nil
}

func ControlPlaneDomains(configText string) map[string][]string {
	domains := map[string][]string{}
	for _, m := range controlPlaneACL.FindAllStringSubmatch(configText, -1) {
		set := map[string]bool{}
		for _, v := range strings.Fields(m[2]) {
			v = strings.TrimRight(strings.ToLower(strings.TrimSpace(v)), ".")
			set[v] = true
		}
		var values []string
		for v := range set {
			values = append(values, v)
		}
		sort.Strings(values)
		if len(values) > 0 {
			domains[m[1]] = values
		}
	}
	return domains
}

// ValidateControlPlaneTransition is validate_control_plane_transition.
func ValidateControlPlaneTransition(active, candidate string) error {
	act := ControlPlaneDomains(active)
	if len(act) == 0 {
		return nil
	}
	cand := ControlPlaneDomains(candidate)
	labels := map[string]string{"host_admin": "HAProxy Admin", "host_authelia": "Authelia"}
	for _, name := range []string{"host_admin", "host_authelia"} {
		activeDomains, ok := act[name]
		if !ok {
			continue
		}
		candidateDomains := cand[name]
		if strings.Join(candidateDomains, "\x00") == strings.Join(activeDomains, "\x00") && candidateDomains != nil {
			continue
		}
		proposed := "missing"
		if len(candidateDomains) > 0 {
			proposed = strings.Join(candidateDomains, ", ")
		}
		return ValueErr("Protected domain %s changed: %s -> %s. The change was blocked. Service domains can only be changed with easy-ha-proxy migrate-domain.",
			labels[name], strings.Join(activeDomains, ", "), proposed)
	}
	return nil
}

// RejectUnsafeScalars is reject_unsafe_scalars.
// LoadHAProxyYAML validates a panel-managed configuration even when it did
// not pass through a web editor, for example after restoring a backup.
func LoadHAProxyYAML(kind string, raw []byte) (*pyyaml.Map, error) {
	value, aliases, err := pyyaml.LoadAliases(raw)
	if err != nil {
		return nil, err
	}
	if aliases {
		return nil, ValueErr("YAML aliases are not allowed")
	}
	doc, ok := value.(*pyyaml.Map)
	if !ok || doc == nil {
		return nil, ValueErr("expected a YAML mapping")
	}
	// Whether a site has an HTTP check at all can depend on site_defaults in
	// another file: ValidateEffectiveSites, which follows, judges its values.
	return doc, validateConfigData(kind, doc, false)
}

// TemplateSyntax reports whether s carries a Jinja expression. Values that
// reach root-run renders must reject it (the agent enforces the same rule on
// its side of the socket).
func TemplateSyntax(s string) bool {
	return strings.Contains(s, "{{") || strings.Contains(s, "{%") || strings.Contains(s, "{#")
}

func RejectUnsafeScalars(value any) error {
	_, err := rejectUnsafe(value, "root", 0, map[any]bool{})
	return err
}

func rejectUnsafe(value any, path string, depth int, seen map[any]bool) (int, error) {
	if depth > 20 {
		return 0, ValueErr("%s: structure is too deeply nested", path)
	}
	switch x := value.(type) {
	case string:
		if pycompat.Len(x) > 16384 {
			return 0, ValueErr("%s: string is too long", path)
		}
		if ControlRe.MatchString(x) {
			return 0, ValueErr("%s: control characters and line breaks are forbidden", path)
		}
		if TemplateSyntax(x) {
			return 0, ValueErr("%s: template expressions are forbidden", path)
		}
		return 1, nil
	case *pyyaml.Map:
		if seen[x] {
			return 0, ValueErr("%s: YAML aliases are not allowed", path)
		}
		seen[x] = true
		count := 1
		var err error
		for _, k := range x.Keys() {
			ks, ok := k.(string)
			if !ok || ControlRe.MatchString(ks) || TemplateSyntax(ks) || pycompat.Len(ks) > 128 {
				return 0, ValueErr("%s: invalid key", path)
			}
			n, e := rejectUnsafe(x.Value(k), path+"."+ks, depth+1, seen)
			if e != nil {
				return 0, e
			}
			count += n
			if count > 10000 {
				return 0, ValueErr("YAML contains too many items")
			}
		}
		return count, err
	case []any:
		if len(x) > 0 {
			key := &x[0]
			if seen[key] {
				return 0, ValueErr("%s: YAML aliases are not allowed", path)
			}
			seen[key] = true
		}
		count := 1
		for i, item := range x {
			n, err := rejectUnsafe(item, fmt.Sprintf("%s[%d]", path, i), depth+1, seen)
			if err != nil {
				return 0, err
			}
			count += n
			if count > 10000 {
				return 0, ValueErr("YAML contains too many items")
			}
		}
		return count, nil
	case nil, bool, int64, float64:
		return 1, nil
	}
	return 0, ValueErr("%s: unsupported value type", path)
}

// fieldText is _field_text: the field's text, or "" (None) when unset or empty.
func fieldText(values *pycompat.Map, key string) (string, bool) {
	v, ok := values.Get(key)
	if !ok || v == nil {
		return "", false
	}
	t := pycompat.Strip(v)
	return t, t != ""
}

func validateBalance(value, label string) error {
	words := strings.Fields(value)
	m := balanceAlgRe.FindStringSubmatch(words[0])
	ok := m != nil && (balanceValues[m[1]] || m[1] == "hash") && len(words) <= 8
	if ok {
		for _, w := range words[1:] {
			if !balanceArgRe.MatchString(w) {
				ok = false
			}
		}
	}
	if !ok {
		return ValueErr("%s: unsupported algorithm", label)
	}
	return nil
}

func validateCookieAttrs(value, label string) error {
	words := strings.Fields(value)
	if len(words) > 24 {
		return ValueErr("%s: too many cookie options", label)
	}
	waiting := ""
	for _, w := range words {
		switch {
		case waiting != "":
			if !cookieValueRe.MatchString(w) {
				return ValueErr("%s: invalid value for %s", label, waiting)
			}
			waiting = ""
		case cookieOptionsWithValue[w]:
			waiting = w
		case !cookieFlags[w]:
			return ValueErr("%s: unknown cookie option %s", label, pycompat.Repr(w))
		}
	}
	if waiting != "" {
		return ValueErr("%s: %s needs a value", label, waiting)
	}
	return nil
}

// ValidateBackendTuning is validate_backend_tuning.
func ValidateBackendTuning(values *pycompat.Map, prefix string) error {
	if t, ok := fieldText(values, "balance"); ok {
		if err := validateBalance(t, prefix+".balance"); err != nil {
			return err
		}
	}
	if t, ok := fieldText(values, "http_reuse"); ok && !httpReuseValues[t] {
		return ValueErr("%s.http_reuse: must be never, safe, aggressive or always", prefix)
	}
	for _, key := range []string{"session_timeout", "http_keepalive_timeout"} {
		if t, ok := fieldText(values, key); ok && !haproxyTimeRe.MatchString(t) {
			return ValueErr("%s.%s: must be a time such as 30s, 5m or 1h", prefix, key)
		}
	}
	for _, key := range []string{"err_size", "rate_size"} {
		if t, ok := fieldText(values, key); ok && !haproxySizeRe.MatchString(t) {
			return ValueErr("%s.%s: must be a size such as 50k or 1m", prefix, key)
		}
	}
	if t, ok := fieldText(values, "cookie_name"); ok && !cookieNameRe.MatchString(t) {
		return ValueErr("%s.cookie_name: may use Latin letters, digits, '.', '_' and '-' (up to 64 characters)", prefix)
	}
	if t, ok := fieldText(values, "cookie_attrs"); ok {
		if err := validateCookieAttrs(t, prefix+".cookie_attrs"); err != nil {
			return err
		}
	}
	if t, ok := fieldText(values, "backend_alpn"); ok && !alpnRe.MatchString(t) {
		return ValueErr("%s.backend_alpn: must be a comma-separated list of protocols such as h2,http/1.1", prefix)
	}
	return nil
}

func IsBool(v any) bool {
	_, ok := v.(bool)
	return ok
}

func ValidateSite(siteV any, index int) error { return validateSite(siteV, index, true) }

// validateSite: strict also judges the values whose use depends on
// site_defaults; without it validateUsed does, on the merged site.
func validateSite(siteV any, index int, strict bool) error {
	site, ok := pycompat.AsMap(siteV)
	if !ok {
		return ValueErr("sites[%d] must be an object", index)
	}
	p := fmt.Sprintf("sites[%d]", index)
	if _, err := ValidateIdentifier(pycompat.OrValue(site.Value("name"), site.Value("domain")), p+".name"); err != nil {
		return err
	}
	if _, err := ValidateDomain(pycompat.OrValue(site.Value("domain"), site.Value("name")), p+".domain", false); err != nil {
		return err
	}
	if strict {
		if err := validateHealthCheck(site, p); err != nil {
			return err
		}
		if err := validateBackendCA(site, p); err != nil {
			return err
		}
	}
	return validateSiteFields(site, p)
}

// validateUsed checks the values that HAProxy gets only from some sites. One
// left from before where it is not used must not stop an update.
func validateUsed(site *pycompat.Map, paused bool, p string) error {
	given := func(key string) bool { return jinja.Truthy(site.Value(key)) }
	gateStub := given("access_gate") && !given("servers") && !given("backend_ip") && !given("backend_host")
	if paused || gateStub || given("tcp_passthrough") {
		return nil
	}
	if err := validateHealthCheck(site, p); err != nil {
		return err
	}
	if verify, set := site.Get("backend_ssl_verify"); !given("backend_ssl") || (set && !jinja.Truthy(verify)) {
		return nil
	}
	return validateBackendCA(site, p)
}

func validateBackendCA(site *pycompat.Map, p string) error {
	if v := site.Value("backend_ssl_ca"); v != nil && pycompat.Strip(v) != "" {
		if ca, ok := v.(string); !ok || !proxyargs.BackendCAFile(ca) {
			return ValueErr("%s.backend_ssl_ca: use an absolute file path under /etc/haproxy/ca or /etc/ssl/certs", p)
		}
	}
	return nil
}

// validateHealthCheck: the address and the answer of the HTTP check. They are
// not rendered for a TCP check or a passed-through site.
func validateHealthCheck(site *pycompat.Map, p string) error {
	if jinja.Truthy(site.Value("tcp_check")) || jinja.Truthy(site.Value("tcp_passthrough")) {
		return nil
	}
	if v := site.Value("health_uri"); v != nil && pycompat.Strip(v) != "" {
		u := pycompat.Strip(v)
		if !strings.HasPrefix(u, "/") || pycompat.Len(u) > 512 || unsafePathChars.MatchString(u) || strings.ContainsRune(u, '\\') {
			return ValueErr("%s.health_uri: must start with '/' and contain no spaces", p)
		}
	}
	if v := site.Value("health_status"); v != nil && pycompat.Strip(v) != "" {
		if !httpStatusRe.MatchString(pycompat.Strip(v)) {
			return ValueErr("%s.health_status: must be an HTTP status code (100-599)", p)
		}
	}
	return nil
}

func validateSiteFields(site *pycompat.Map, p string) error {
	if jinja.Truthy(site.Value("backend_ip")) {
		if _, err := ValidateHost(site.Value("backend_ip"), p+".backend_ip"); err != nil {
			return err
		}
	}
	if site.Value("backend_port") != nil {
		if _, err := ValidatePort(site.Value("backend_port"), p+".backend_port"); err != nil {
			return err
		}
	}
	if gc := site.Value("geo_countries"); gc != nil {
		list, ok := pycompat.AsList(gc)
		if !ok || len(list) > 249 {
			return ValueErr("%s.geo_countries must be a list of at most 249 ISO alpha-2 codes", p)
		}
		for ci, c := range list {
			cs, ok := c.(string)
			if !ok || !isoAlpha2Re.MatchString(strings.TrimSpace(cs)) {
				return ValueErr("%s.geo_countries[%d] must be an uppercase ISO alpha-2 code", p, ci)
			}
		}
	}
	dnsProfile := site.Value("dns_profile")
	if profile := pycompat.Strip(dnsProfile); profile != "" && !DnsProfileRe.MatchString(strings.ToLower(profile)) {
		return ValueErr("%s.dns_profile: may use a-z, 0-9 and dashes", p)
	}
	for _, kv := range []struct {
		key      string
		wildcard bool
	}{{"alt_names", false}, {"cert_alt_names", true}} {
		names := site.Value(kv.key)
		if names == nil {
			continue
		}
		list, ok := pycompat.AsList(names)
		if !ok || len(list) > 100 {
			return ValueErr("%s.%s must be a list of at most 100 DNS names", p, kv.key)
		}
		for ni, n := range list {
			if _, err := ValidateDomain(n, fmt.Sprintf("%s.%s[%d]", p, kv.key, ni), kv.wildcard && jinja.Truthy(dnsProfile)); err != nil {
				return err
			}
		}
	}
	if ai := site.Value("allow_ips"); ai != nil {
		list, ok := pycompat.AsList(ai)
		if !ok || len(list) > 64 {
			return ValueErr("%s.allow_ips must be a list of at most 64 addresses or networks", p)
		}
		for ei, e := range list {
			if _, err := ValidateCIDR(e, fmt.Sprintf("%s.allow_ips[%d]", p, ei)); err != nil {
				return err
			}
		}
	}
	mtls := site.Value("mtls_mode")
	if mtls != nil && !(mtls == "disabled" || mtls == "optional" || mtls == "required") {
		return ValueErr("%s.mtls_mode must be disabled, optional or required", p)
	}
	ca := site.Value("mtls_ca_id")
	if ca != nil && ca != "" {
		if text, ok := ca.(string); !ok || !CaIDRe.MatchString(text) {
			return ValueErr("%s.mtls_ca_id: invalid identifier", p)
		}
	}
	if (mtls == "optional" || mtls == "required") && (ca == nil || ca == "") {
		return ValueErr("%s.mtls_ca_id is required when client certificates are enabled", p)
	}
	for _, key := range []string{"access_gate", "access_portal_enabled", "alert_enabled"} {
		if v := site.Value(key); v != nil && !IsBool(v) {
			return ValueErr("%s.%s must be true or false", p, key)
		}
	}
	if v := site.Value("alert_mode"); v != nil && v != "down" && v != "degraded" {
		return ValueErr("%s.alert_mode must be down or degraded", p)
	}
	if v := site.Value("alert_after"); v != nil && !IntervalRe.MatchString(jinja.Str(v)) {
		return ValueErr("%s.alert_after must be an interval such as 5m or 300s", p)
	}
	if v := site.Value("alert_email"); v != nil {
		email := pycompat.Strip(v)
		if pycompat.Len(email) > 254 || !emailRe.MatchString(email) {
			return ValueErr("%s.alert_email must be a valid email", p)
		}
	}
	if v := site.Value("alert_slow_ms"); v != nil {
		n, isInt := v.(int64)
		if !isInt || n < 0 || n > 600000 {
			return ValueErr("%s.alert_slow_ms must be a number of milliseconds from 0 to 600000", p)
		}
	}
	servers := []any{}
	if sv := site.Value("servers"); jinja.Truthy(sv) {
		items, err := iterAny(sv)
		if err != nil {
			return err
		}
		servers = items
	}
	for si, sv := range servers {
		srv, ok := pycompat.AsMap(sv)
		if !ok {
			return ValueErr("%s.servers[%d] must be an object", p, si)
		}
		sp := fmt.Sprintf("%s.servers[%d]", p, si)
		if _, err := ValidateIdentifier(pycompat.OrValue(srv.Value("name"), fmt.Sprintf("srv%d", si+1)), sp+".name"); err != nil {
			return err
		}
		if _, err := ValidateHost(srv.Value("host"), sp+".host"); err != nil {
			return err
		}
		if _, err := ValidatePort(srv.Value("port"), sp+".port"); err != nil {
			return err
		}
		if w := srv.Value("weight"); w != nil {
			if IsBool(w) {
				return ValueErr("%s.weight must be an integer", sp)
			}
			n, err := pycompat.Int(w)
			if err != nil {
				return ValueErr("%s.weight must be an integer", sp)
			}
			if n < 0 || n > 256 {
				return ValueErr("%s.weight must be between 0 and 256", sp)
			}
		}
	}
	for _, key := range []string{"backend_host", "backend_sni", "verify_host"} {
		v := site.Value(key)
		if v != nil && pycompat.Strip(v) != "" {
			text := pycompat.Strip(v)
			if !hostRe.MatchString(text) || strings.ContainsRune(text, '%') {
				return ValueErr("%s.%s: invalid hostname", p, key)
			}
		}
	}
	for _, key := range []string{"err_window", "rate_window"} {
		if t, ok := fieldText(site, key); ok && !haproxyTimeRe.MatchString(t) {
			return ValueErr("%s.%s: must be a time such as 20s", p, key)
		}
	}
	if err := validateCounterLimit(site, "err_limit", p); err != nil {
		return err
	}
	if err := validateErrorExclusions(site.Value("err_exclude"), p+".err_exclude", false); err != nil {
		return err
	}
	if v := site.Value("add_headers"); v != nil {
		hdrs, ok := pycompat.AsMap(v)
		if !ok || hdrs.Len() > 64 {
			return ValueErr("%s.add_headers must be a mapping of at most 64 headers", p)
		}
		var err error
		hdrs.Each(func(k, hv any) {
			if err != nil {
				return
			}
			name := pycompat.OrStr(k)
			val := ""
			if hv != nil {
				val = jinja.Str(hv)
			}
			if !headerNameRe.MatchString(name) {
				err = ValueErr("%s.add_headers: invalid header name %s", p, pycompat.Repr(name))
				return
			}
			if pycompat.Len(val) > 2048 || strings.ContainsAny(val, "\"\\#%") {
				// HAProxy evaluates log-format %[...] inside a set-header
				// value, so a '%' could read %[env(HAPROXY_ADMIN_PROXY_SECRET)]
				// or another sample fetch into the response header.
				err = ValueErr("%s.add_headers[%s]: header value contains unsafe characters", p, pycompat.Repr(name))
			}
		})
		if err != nil {
			return err
		}
	}
	return ValidateBackendTuning(site, p)
}

func validateCounterLimit(fields *pycompat.Map, key, prefix string) error {
	if raw := fields.Value(key); raw != nil {
		n, err := strconv.ParseInt(pycompat.Strip(raw), 10, 64)
		if err != nil || n < 0 || n > 1_000_000 {
			return ValueErr("%s.%s must be an integer from 0 to 1000000", prefix, key)
		}
	}
	return nil
}

func validateErrorExclusions(raw any, label string, exact bool) error {
	if raw == nil {
		return nil
	}
	rules, ok := pycompat.AsList(raw)
	if !ok || len(rules) > 128 {
		return ValueErr("%s must be a list of at most 128 rules", label)
	}
	for i, entry := range rules {
		rule, ok := pycompat.AsMap(entry)
		p := fmt.Sprintf("%s[%d]", label, i)
		if !ok {
			return ValueErr("%s must be an object", p)
		}
		matches := 0
		for _, key := range []string{"path", "path_beg", "path_reg"} {
			value := rule.Value(key)
			if value == nil || value == "" {
				continue
			}
			text, ok := value.(string)
			if !ok || len(text) > 512 || unsafePathChars.MatchString(text) ||
				exact && key != "path" || strings.HasPrefix(text, "-") || strings.HasPrefix(text, "\\") || strings.HasSuffix(text, "\\") ||
				key != "path_reg" && (!strings.HasPrefix(text, "/") || strings.ContainsRune(text, '\\')) {
				return ValueErr("%s.%s must be a single safe path or pattern", p, key)
			}
			matches++
		}
		if matches != 1 {
			return ValueErr("%s must specify exactly one path matcher", p)
		}
		if rawMethods := rule.Value("methods"); rawMethods != nil {
			methods, ok := pycompat.AsList(rawMethods)
			if !ok || len(methods) > 32 {
				return ValueErr("%s.methods must be a list of at most 32 HTTP methods", p)
			}
			for _, method := range methods {
				text, ok := method.(string)
				if !ok || !httpMethodRe.MatchString(text) {
					return ValueErr("%s.methods contains an invalid HTTP method", p)
				}
			}
		}
	}
	return nil
}

func validateSiteDefaults(defaults *pycompat.Map, strict bool) error {
	const label = "site_defaults"
	for _, key := range []string{"name", "domain"} {
		if v := defaults.Value(key); v != nil && v != "" {
			return ValueErr("%s.%s may only be set on an individual site", label, key)
		}
	}
	if err := validateHealthCheck(defaults, label); err != nil {
		return err
	}
	if strict {
		if err := validateBackendCA(defaults, label); err != nil {
			return err
		}
	}
	if err := validateSiteFields(defaults, label); err != nil {
		return err
	}
	for _, key := range []string{"auth_ip_expire", "ban_expire", "conn_table_expire", "conn_rate_window", "frontend_client_timeout",
		"frontend_keepalive_timeout", "hard_req_window", "http_request_timeout", "nosni_tcp_window", "other_err_window"} {
		if t, ok := fieldText(defaults, key); ok && !haproxyTimeRe.MatchString(t) {
			return ValueErr("%s.%s: must be a time such as 30s", label, key)
		}
	}
	for _, key := range []string{"conn_cur_limit", "conn_rate_burst", "nosni_tcp_limit", "other_err_limit"} {
		if err := validateCounterLimit(defaults, key, label); err != nil {
			return err
		}
	}
	if size, ok := fieldText(defaults, "other_err_size"); ok && !haproxySizeRe.MatchString(size) {
		return ValueErr("%s.other_err_size: must be a size such as 50k", label)
	}
	return validateErrorExclusions(defaults.Value("other_err_exclude_exact"), label+".other_err_exclude_exact", true)
}

// iterAny is iter(v) for the values YAML yields.
func iterAny(v any) ([]any, error) {
	switch x := v.(type) {
	case []any:
		return x, nil
	case *pycompat.Map:
		return x.Keys(), nil
	case string:
		out := []any{}
		for _, r := range x {
			out = append(out, string(r))
		}
		return out, nil
	}
	return nil, &pycompat.TypeError{Msg: fmt.Sprintf("'%s' object is not iterable", pycompat.TypeName(v))}
}

func validateTCP(proxyV any, index int, strict bool) error {
	proxy, ok := pycompat.AsMap(proxyV)
	if !ok {
		return ValueErr("tcp_proxies[%d] must be an object", index)
	}
	p := fmt.Sprintf("tcp_proxies[%d]", index)
	if _, err := ValidateIdentifier(proxy.Value("name"), p+".name"); err != nil {
		return err
	}
	bindIP, err := ValidateHost(pycompat.OrValue(proxy.Value("bind_ip"), "0.0.0.0"), p+".bind_ip")
	if err != nil {
		return err
	}
	bindPort := ValidateTCPBindPort
	if !strict && bindIP != "0.0.0.0" && bindIP != "::" && bindIP != "[::]" {
		// Saved before the port was reserved: next to the sites' listener an
		// address of its own works, and must not stop an update.
		bindPort = ValidatePort
	}
	if _, err := bindPort(proxy.Value("bind_port"), p+".bind_port"); err != nil {
		return err
	}
	balance := pycompat.Strip(pycompat.OrValue(proxy.Value("balance"), "source"))
	if !balanceValues[balance] {
		return ValueErr("%s.balance: unsupported algorithm", p)
	}
	if v := proxy.Value("inter"); jinja.Truthy(v) && !IntervalRe.MatchString(jinja.Str(v)) {
		return ValueErr("%s.inter: invalid interval", p)
	}
	if v := proxy.Value("backend_host"); jinja.Truthy(v) {
		if _, err := ValidateHost(v, p+".backend_host"); err != nil {
			return err
		}
		if _, err := ValidatePort(proxy.Value("backend_port"), p+".backend_port"); err != nil {
			return err
		}
	}
	servers := []any{}
	if sv := proxy.Value("servers"); jinja.Truthy(sv) {
		items, err := iterAny(sv)
		if err != nil {
			return err
		}
		servers = items
	}
	for si, sv := range servers {
		srv, ok := pycompat.AsMap(sv)
		if !ok {
			return ValueErr("%s.servers[%d] must be an object", p, si)
		}
		sp := fmt.Sprintf("%s.servers[%d]", p, si)
		if _, err := ValidateIdentifier(pycompat.OrValue(srv.Value("name"), fmt.Sprintf("srv%d", si+1)), sp+".name"); err != nil {
			return err
		}
		if _, err := ValidateHost(srv.Value("host"), sp+".host"); err != nil {
			return err
		}
		if _, err := ValidatePort(srv.Value("port"), sp+".port"); err != nil {
			return err
		}
	}
	return nil
}

// HAProxyName is haproxy_name: the template's san().
func HAProxyName(name any) string {
	return haproxyNameStrip.ReplaceAllString(pycompat.OrStr(name), "_")
}

func RoutingNames(site *pycompat.Map) map[string]bool {
	names := []any{site.Value("domain")}
	if alt, ok := pycompat.AsList(site.Value("alt_names")); ok {
		names = append(names, alt...)
	}
	out := map[string]bool{}
	for _, n := range names {
		if pycompat.OrStr(n) != "" {
			out[strings.ToLower(pycompat.Strip(n))] = true
		}
	}
	return out
}

// SiteBackendName is the backend of a site in haproxy.cfg without the "be_":
// a passthrough site x has be_x_tcp, and so has a site x_tcp.
func SiteBackendName(site any) string {
	name := HAProxyName(pycompat.Get(site, "name"))
	if jinja.Truthy(pycompat.Get(site, "tcp_passthrough")) {
		return name + "_tcp"
	}
	return name
}

// SiteIdentityConflict is site_identity_conflict ("" for none).
func SiteIdentityConflict(candidate *pycompat.Map, others []any, portalConflict func(*pycompat.Map) string) string {
	name := pycompat.OrStr(candidate.Value("name"))
	serving := candidate.Value("paused") != true
	routing := RoutingNames(candidate)
	if serving && portalConflict != nil {
		if c := portalConflict(candidate); c != "" {
			return c
		}
	}
	for _, o := range others {
		other, ok := pycompat.AsMap(o)
		if !ok {
			continue
		}
		otherName := pycompat.OrStr(other.Value("name"))
		if otherName == name {
			return fmt.Sprintf("A site named %s already exists", pycompat.Repr(name))
		}
		if HAProxyName(otherName) == HAProxyName(name) || serving && other.Value("paused") != true && SiteBackendName(other) == SiteBackendName(candidate) {
			return fmt.Sprintf("Choose another name: %s gives the same HAProxy backend name as the site %s.", pycompat.Repr(name), pycompat.Repr(otherName))
		}
		if serving && other.Value("paused") != true {
			var shared []string
			for n := range RoutingNames(other) {
				if routing[n] {
					shared = append(shared, n)
				}
			}
			sort.Strings(shared)
			if len(shared) > 0 {
				return fmt.Sprintf("This domain is already served by another site: %s belongs to the site %s.", pycompat.Repr(shared[0]), pycompat.Repr(otherName))
			}
		}
	}
	return ""
}

var anyAddress = map[string]bool{"": true, "*": true, "0.0.0.0": true, "::": true, "[::]": true}

// TCPIdentityConflict is tcp_identity_conflict ("" for none).
func TCPIdentityConflict(candidate *pycompat.Map, others []any) string {
	name := pycompat.OrStr(candidate.Value("name"))
	address := pycompat.OrStr(candidate.Value("bind_ip"))
	port := pycompat.OrStr(candidate.Value("bind_port"))
	for _, o := range others {
		other, ok := pycompat.AsMap(o)
		if !ok {
			continue
		}
		otherName := pycompat.OrStr(other.Value("name"))
		if otherName == name {
			return fmt.Sprintf("TCP proxy with name=%s already exists", pycompat.Repr(name))
		}
		if HAProxyName(otherName) == HAProxyName(name) {
			return fmt.Sprintf("Choose another name: %s gives the same HAProxy backend name as the TCP proxy %s.", pycompat.Repr(name), pycompat.Repr(otherName))
		}
		otherAddress := pycompat.OrStr(other.Value("bind_ip"))
		if port != "" && pycompat.OrStr(other.Value("bind_port")) == port && (address == otherAddress || anyAddress[address] || anyAddress[otherAddress]) {
			shown := address
			if shown == "" {
				shown = "*"
			}
			return fmt.Sprintf("This listening address is already taken by another TCP proxy: %s:%s belongs to the TCP proxy %s.", shown, port, pycompat.Repr(otherName))
		}
	}
	return ""
}

func noSharedHAProxyNames(entries []any, label string) error {
	seen := map[string]string{}
	for _, e := range entries {
		m, ok := pycompat.AsMap(e)
		if !ok {
			continue
		}
		name := pycompat.OrStr(m.Value("name"))
		key := HAProxyName(name)
		if prev, dup := seen[key]; dup {
			return ValueErr("%s: %s and %s give the same HAProxy name", label, pycompat.Repr(name), pycompat.Repr(prev))
		}
		seen[key] = name
	}
	return nil
}

var protectedVarsKeys = []string{"admin_authelia_enabled", "admin_domain", "admin_ips_file", "admin_password",
	"aut_domain", "authelia_enabled", "authelia_extra_domains", "backend_ssl_verify_ca_file", "export_prometheus", "guardd_shield_dir", "haproxy_compression_types",
	"haproxy_certs_dir", "haproxy_mtls_dir", "haproxy_server_state_file", "haproxy_socket", "haproxy_socket_group",
	"localpeer", "metrics_export_enabled", "metrics_scrape_sources", "peers_bind", "peers_enabled", "peers_name",
	"prometheus_port", "root_domain", "whitelist_geo_file", "whitelist_global_file"}

// ValidateProtectedVarsUnchanged is validate_protected_vars_unchanged.
func ValidateProtectedVarsUnchanged(existing, candidate *pycompat.Map, allow ...string) error {
	for _, key := range protectedVarsKeys {
		if slices.Contains(allow, key) {
			continue
		}
		if !PyEqual(existing.Value(key), candidate.Value(key)) {
			return ValueErr("Protected variable %s cannot be modified from the web interface", pycompat.Repr(key))
		}
	}
	return nil
}

func PyEqual(a, b any) bool { return pycompat.Equal(a, b) }

// ValidateConfigData is validate_config_data.
// ValidateEffectiveSites checks the same recursive merge that the template uses.
func ValidateEffectiveSites(config, websites *pyyaml.Map) error {
	defaults := config.Value("site_defaults")
	sites, _ := websites.Value("sites").([]any)
	if defaults == nil {
		for i, item := range sites {
			if site, ok := pycompat.AsMap(item); ok {
				if err := validateUsed(site, site.Value("paused") == true, fmt.Sprintf("sites[%d]", i)); err != nil {
					return err
				}
			}
		}
		return nil
	}
	sd, ok := defaults.(*pyyaml.Map)
	if !ok {
		return ValueErr("site_defaults must be a mapping")
	}
	if err := validateSiteDefaults(sd, false); err != nil {
		return err
	}
	for i, site := range sites {
		target, err := jinja.CombineFilter(nil, sd, []any{site, true}, nil)
		if err != nil {
			return err
		}
		if err := validateSite(target, i, false); err != nil {
			return err
		}
		if merged, ok := pycompat.AsMap(target); ok {
			// The template drops a paused site before the defaults join it.
			own, _ := pycompat.AsMap(site)
			if err := validateUsed(merged, own != nil && own.Value("paused") == true, fmt.Sprintf("sites[%d]", i)); err != nil {
				return err
			}
		}
	}
	return nil
}

// ValidateSites judges websites.yml together with the site_defaults of
// vars.yml, as an update does: a value the merged site does not use is no error.
func ValidateSites(config, websites *pyyaml.Map) error {
	if err := validateConfigData("websites", websites, false); err != nil {
		return err
	}
	return ValidateEffectiveSites(config, websites)
}

func ValidateConfigData(kind string, data *pycompat.Map) error {
	return validateConfigData(kind, data, true)
}

func validateConfigData(kind string, data *pycompat.Map, strict bool) error {
	if err := RejectUnsafeScalars(data); err != nil {
		return err
	}
	switch kind {
	case "websites":
		sitesV := data.Value("sites")
		if _, has := data.Get("sites"); !has {
			sitesV = []any{}
		}
		sites, ok := pycompat.AsList(sitesV)
		if !ok || len(sites) > 500 {
			return ValueErr("sites must be a list of at most 500 items")
		}
		for i, s := range sites {
			if err := validateSite(s, i, strict); err != nil {
				return err
			}
		}
		return noSharedHAProxyNames(sites, "sites")
	case "tcp":
		var pv any = []any{}
		if v, has := data.Get("tcp_proxies"); has {
			pv = v
		} else if v, has := data.Get("tcp"); has {
			pv = v
		}
		proxies, ok := pycompat.AsList(pv)
		if !ok || len(proxies) > 500 {
			return ValueErr("tcp_proxies must be a list of at most 500 items")
		}
		for i, p := range proxies {
			if err := validateTCP(p, i, strict); err != nil {
				return err
			}
		}
		return noSharedHAProxyNames(proxies, "tcp_proxies")
	case "vars":
		if v := data.Value("guardd_shield_dir"); v != nil {
			if dir, ok := v.(string); !ok || !proxyargs.ShieldDirectory(dir) {
				return ValueErr("guardd_shield_dir must be a clean absolute path under /etc/haproxy")
			}
		}
		if v := data.Value("haproxy_compression_types"); v != nil {
			if types, ok := v.(string); !ok || !proxyargs.CompressionTypes(types) {
				return ValueErr("haproxy_compression_types must be a space-separated list of MIME types")
			}
		}
		if v, has := data.Get("admin_allowed_ips"); has && v != nil {
			if _, ok := pycompat.AsList(v); !ok {
				return ValueErr("admin_allowed_ips must be a list")
			}
			if _, err := NormalizeAdminAllowedIPs(v); err != nil {
				return err
			}
		}
		for _, k := range []string{"peers_name", "localpeer"} {
			if v, has := data.Get(k); has && v != nil {
				s, ok := v.(string)
				if !ok || (s != "" && !identifierRe.MatchString(s)) {
					return ValueErr("%s must be a valid HAProxy identifier", k)
				}
			}
		}
		if v := data.Value("site_defaults"); v != nil {
			d, ok := pycompat.AsMap(v)
			if !ok {
				return ValueErr("site_defaults must be a mapping")
			}
			return validateSiteDefaults(d, strict)
		}
	}
	return nil
}

type ValueError struct{ Msg string }

func (e *ValueError) Error() string { return e.Msg }

func NormalizeAdminAllowedIPs(value any) ([]any, error) {
	var items []any
	if l, ok := pycompat.AsList(value); ok {
		items = l
	} else {
		for _, s := range adminIPSplit.Split(pycompat.StrOrEmpty(value), -1) {
			items = append(items, s)
		}
	}
	if len(items) > 256 {
		return nil, &ValueError{"Admin frontend allowed IPs and networks: at most 256 entries"}
	}
	out := []any{}
	seen := map[string]bool{}
	for _, raw := range items {
		text := pycompat.Strip(raw)
		if text == "" {
			continue
		}
		var parsed string
		if strings.Contains(text, "/") {
			p, ok := PyIPNetwork(text)
			if !ok {
				return nil, ValueErr("Admin frontend allowed IPs and networks: invalid IP/network %s", pycompat.Repr(text))
			}
			parsed = p.String()
		} else {
			a, ok := PyIPAddress(text)
			if !ok {
				return nil, ValueErr("Admin frontend allowed IPs and networks: invalid IP/network %s", pycompat.Repr(text))
			}
			parsed = a.String()
		}
		if !seen[parsed] {
			out = append(out, parsed)
			seen[parsed] = true
		}
	}
	return out, nil
}

var adminIPSplit = regexp.MustCompile(`[\n,]+`)

func IsDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func ClientInAdminAllowlist(clientIP string, entries []any) bool {
	addr, ok := PyIPAddress(strings.TrimSpace(clientIP))
	if !ok {
		return false
	}
	for _, e := range entries {
		text := jinja.Str(e)
		if !strings.Contains(text, "/") {
			bits := 32
			if !addr.Is4() {
				bits = 128
			}
			text = fmt.Sprintf("%s/%d", text, bits)
		}
		p, ok := PyIPNetwork(text)
		if !ok {
			continue
		}
		a := addr
		if p.Addr().Is4() != a.Is4() {
			continue
		}
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func ValidateAdminAccessForClient(data *pycompat.Map, clientIP string) error {
	if data.Value("admin_ips_enabled") != true {
		return nil
	}
	entries, err := NormalizeAdminAllowedIPs(data.Value("admin_allowed_ips"))
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		return &ValueError{Msg: "Add at least one trusted IP address or network before enabling the admin IP restriction"}
	}
	if !ClientInAdminAllowlist(clientIP, entries) {
		return &ValueError{Msg: "Add the current connection IP to the admin allow list before enabling or applying this restriction"}
	}
	return nil
}

func IsBalanceAlgorithm(value string) bool { return balanceValues[value] }
