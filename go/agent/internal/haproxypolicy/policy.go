// Package haproxypolicy protects privileged HAProxy configuration loading.
package haproxypolicy

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"easy-ha-proxy/panel/shared/proxyargs"
)

func normalizedPrefixPath(raw, allowedPrefix string) bool {
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.Contains(raw, "\x00") {
		return false
	}
	for _, p := range pyPathParts(raw) {
		if p == ".." {
			return false
		}
	}
	normalized := filepath.Clean(raw)
	if strings.HasPrefix(raw, "//") && !strings.HasPrefix(raw, "///") {
		normalized = "/" + normalized
	}
	return strings.HasPrefix(normalized, strings.TrimRight(allowedPrefix, "/")+"/")
}

// policyPathUnder reports whether an absolute file path stays under one of the
// allowed host prefixes (the directory itself or a child, no ".." escape).
func policyPathUnder(raw string, prefixes ...string) bool {
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.Contains(raw, "\x00") {
		return false
	}
	for _, p := range pyPathParts(raw) {
		if p == ".." {
			return false
		}
	}
	normalized := filepath.Clean(raw)
	for _, p := range prefixes {
		base := strings.TrimRight(p, "/")
		if normalized == base || strings.HasPrefix(normalized, base+"/") {
			return true
		}
	}
	return false
}

// The template serves the host-installed binary icon only for a missing favicon.
const defaultFaviconResponse = `http-response return status 200 content-type "image/x-icon" file /etc/haproxy/errors/default-favicon.ico hdr Cache-Control "public, max-age=86400" if { var(txn.favicon_req) -m bool } { status 404 }`

var mtlsListenerPath = regexp.MustCompile("^unix@/var/lib/haproxy/mtls-(default|[1-9][0-9]{0,2})\\.sock$")
var mtlsTrustFileName = regexp.MustCompile("^trust-[a-z0-9][a-z0-9_.-]{0,119}\\.pem$")

var envFetchRe = regexp.MustCompile(`(?i)(?:^|[,\[(\s])env\(`)

var mapConverterPathRe = regexp.MustCompile(`(?i)(?:^|[,\[(\s])map(?:_[a-z0-9]+)*\(([^,)]+)`)

func hasDotDotSegment(raw string) bool {
	trimmed := strings.TrimPrefix(raw, "unix@")
	for _, part := range strings.FieldsFunc(trimmed, func(r rune) bool { return r == '/' || r == '\\' }) {
		if part == ".." {
			return true
		}
	}
	return false
}

func hexValByte(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
}

// Tokens splits a configuration line the same way HAProxy's
// parse_line unquotes and unescapes words: "#" starts a comment anywhere
// outside quotes, "$" expands a variable only inside double quotes, and a
// backslash before any other character stays. Expansion and quoted or escaped
// directive names are refused.
func Tokens(line string) ([]string, error) {
	rawFields := pyFields(line)
	if len(rawFields) > 0 && strings.ContainsAny(rawFields[0], "\"'\\$") {
		return nil, vErr("HAProxy directive may not be quoted or escaped")
	}
	var tokens []string
	var cur []byte
	inToken, inSingle, inDouble := false, false, false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inSingle {
			if c == '\'' {
				inSingle = false
			} else {
				cur = append(cur, c)
			}
			continue
		}
		if !inDouble {
			if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f' {
				if inToken {
					tokens = append(tokens, string(cur))
					cur = cur[:0]
					inToken = false
				}
				continue
			}
			if c == '#' {
				break
			}
			if c == '\'' {
				inSingle = true
				inToken = true
				continue
			}
		}
		if c == '"' {
			inDouble = !inDouble
			inToken = true
			continue
		}
		if c == '$' && inDouble {
			return nil, vErr("HAProxy environment variable expansion is not allowed")
		}
		if c == '\\' {
			inToken = true
			if i+1 >= len(line) {
				return nil, vErr("unterminated escape in HAProxy configuration")
			}
			next := line[i+1]
			if next == 'x' {
				if i+3 >= len(line) {
					return nil, vErr("invalid hex escape in HAProxy configuration")
				}
				hi, ok1 := hexValByte(line[i+2])
				lo, ok2 := hexValByte(line[i+3])
				if !ok1 || !ok2 {
					return nil, vErr("invalid hex escape in HAProxy configuration")
				}
				decoded := (hi << 4) | lo
				if decoded == 0 {
					return nil, vErr("NUL byte is not allowed in HAProxy configuration")
				}
				cur = append(cur, decoded)
				i += 3
				continue
			}
			switch {
			case next == 'r':
				cur = append(cur, '\r')
			case next == 'n':
				cur = append(cur, '\n')
			case next == 't':
				cur = append(cur, '\t')
			case strings.IndexByte(" \\#'\"", next) >= 0, next == '$' && inDouble:
				cur = append(cur, next)
			default:
				// Not an escape sequence: the next character is read on its own.
				cur = append(cur, c)
				continue
			}
			i++
			continue
		}
		inToken = true
		cur = append(cur, c)
	}
	if inSingle || inDouble {
		return nil, vErr("unclosed quote in HAProxy configuration")
	}
	if inToken {
		tokens = append(tokens, string(cur))
	}
	return tokens, nil
}

// policyFreeText reports whether argument i is the name or the value of a
// header that the rule sets. It is text, never a file.
func policyFreeText(token string, parts []string, i int) bool {
	if len(parts) < 2 || (token != "http-request" && token != "http-response" && token != "http-after-response") {
		return false
	}
	switch parts[1] {
	case "set-header", "add-header":
		return i == 2 || i == 3
	case "replace-header", "replace-value":
		return i >= 2 && i <= 4
	}
	return false
}

var policyNetworkFamilies = map[string]bool{"ip": true, "ipv4": true, "ipv6": true, "tcp": true, "tcp4": true, "tcp6": true,
	"udp": true, "udp4": true, "udp6": true, "mptcp": true, "mptcp4": true, "mptcp6": true, "quic4": true, "quic6": true}

// policyListenAddress allows network addresses, and Unix sockets under
// /run/haproxy. HAProxy accepts several addresses separated by commas and
// spells a Unix socket in several ways, so an unknown family is refused.
func policyListenAddress(value, statsSocket string) error {
	for _, addr := range strings.Split(value, ",") {
		for _, kind := range []string{"stream+", "dgram+", "quic+"} {
			if rest, ok := strings.CutPrefix(addr, kind); ok {
				addr = rest
				break
			}
		}
		family, rest, named := strings.Cut(addr, "@")
		switch {
		case named && policyNetworkFamilies[family]:
			continue
		case named && (family == "unix" || family == "uxst" || family == "uxdg"):
			addr = rest
		case named:
			return vErr("HAProxy bind address family is not allowed")
		case !strings.HasPrefix(addr, "/"):
			continue
		}
		if filepath.Clean(addr) == statsSocket || filepath.Clean(addr) == "/run/haproxy/admin.sock" {
			return vErr("HAProxy bind cannot reuse the administrative stats socket")
		}
		if !policyPathUnder(addr, "/run/haproxy/") {
			return vErr("HAProxy unix bind socket must stay under /run/haproxy")
		}
	}
	return nil
}

// Options names operator-configured public list locations from host-owned settings.
type Options struct {
	AllowedListFiles []string
	GeoIPDir         string
	MTLSDir          string
	CertsDir         string
	StatsSocket      string
	StatsGroup       string
}

// policyFilePaths guards file-bearing directives in EVERY section. HAProxy
// starts as UID 0 and opens files / creates Unix sockets before the chroot and
// privilege drop, so a path outside the host-owned directories in any section
// lets a compromised panel container read arbitrary root files (errorfile,
// acl -f, crt, ca-file, map, return ... file) or overwrite host files (unix bind).
func policyFilePaths(section, sectionLine, token string, parts []string, rawLine string, opts Options) error {
	// No path argument or converter argument may climb out with "..". The
	// directives that take a relative path check it themselves below.
	for i, p := range parts {
		if i == 0 {
			continue
		}
		if policyFreeText(token, parts, i) {
			if !strings.Contains(p, "%") {
				continue // only a "%[...]" expression in it could name a map
			}
		} else if (strings.HasPrefix(p, "/") || strings.HasPrefix(p, "unix@")) && hasDotDotSegment(p) {
			return vErr("HAProxy file path may not contain '..'")
		}
		for _, m := range mapConverterPathRe.FindAllStringSubmatch(p, -1) {
			mapPath := strings.TrimSpace(m[1])
			if !publicList(mapPath, opts) {
				return vErr("HAProxy map file is outside the public list locations")
			}
		}
	}
	switch token {
	case "lua-load-per-thread":
		if section != "global" || len(parts) != 2 || parts[1] != "/etc/haproxy/lua/path-shield.lua" {
			return vErr("unapproved HAProxy Lua entry point")
		}
	case "errorfile":
		if len(parts) < 3 || !errorResponseFile(parts[2]) {
			return vErr("HAProxy errorfile must stay under /etc/haproxy/errors")
		}
	case "ca-base", "crt-base":
		if len(parts) < 2 || hasDotDotSegment(parts[1]) ||
			!policyPathUnder(parts[1], "/etc/haproxy/", "/etc/ssl/certs/", "/etc/ssl/private/") {
			return vErr("HAProxy %s must stay under /etc/haproxy or /etc/ssl", token)
		}
	case "server-state-base", "server-state-file":
		if len(parts) != 2 || !policyPathUnder(parts[1], "/var/lib/haproxy/") {
			return vErr("HAProxy server state file must stay under /var/lib/haproxy")
		}
	case "bind", "dgram-bind":
		// Only the bind address can be a Unix socket; crt/ca-file options are
		// file paths checked by the embedded-keyword scan below.
		if len(parts) >= 2 {
			privateMTLS := sectionLine == "frontend fe_https" && token == "bind" && mtlsListenerPath.MatchString(parts[1])
			if privateMTLS {
				if len(parts) < 6 || strings.Join(parts[2:6], " ") != "mode 0600 user haproxy" {
					return vErr("HAProxy mTLS bind socket must be private")
				}
				for _, opt := range parts[6:] {
					switch strings.ToLower(opt) {
					case "mode", "user", "group", "uid", "gid":
						return vErr("HAProxy mTLS bind socket ownership and mode may be set only once")
					}
				}
			} else if err := policyListenAddress(parts[1], opts.StatsSocket); err != nil {
				return err
			}
		}
	case "peer", "server":
		// The local peer's address is one HAProxy listens on.
		if section == "peers" && len(parts) >= 3 {
			if err := policyListenAddress(parts[2], opts.StatsSocket); err != nil {
				return err
			}
		}
	case "filter":
		// Its configuration file could be any file; parse errors quote it.
		if len(parts) >= 2 && strings.ToLower(parts[1]) == "spoe" {
			return vErr("HAProxy filter 'spoe' is not allowed")
		}
	}
	// Skip fixed arguments such as a server name before scanning options.
	for i, p := range parts {
		if i < firstOption(token) || policyFreeText(token, parts, i) {
			continue
		}
		lp := strings.ToLower(p)
		switch lp {
		case "crt":
			certsDir := cleanConfiguredAbsPath(opts.CertsDir)
			if certsDir == "" {
				certsDir = "/etc/haproxy/certs"
			}
			if i+1 >= len(parts) || !cleanTLSPath(parts[i+1]) ||
				!policyPathUnder(parts[i+1], certsDir+"/") {
				return vErr("HAProxy crt must stay under its certificate directory")
			}
		case "ca-file":
			if i+1 >= len(parts) || !publicCAFile(token, parts[i+1], opts.MTLSDir) {
				return vErr("HAProxy ca-file is outside the public CA locations")
			}
		case "crt-list", "tls-ticket-keys", "ca-verify-file", "ca-sign-file", "crl-file", "issuers-chain-path":
			return vErr("HAProxy option '%s' is not allowed", lp)
		case "-f":
			if i+1 >= len(parts) || !publicList(parts[i+1], opts) {
				return vErr("HAProxy ACL file is outside the public list locations")
			}
		case "errorfile":
			if i > 0 && (i+1 >= len(parts) || !errorResponseFile(parts[i+1])) {
				return vErr("HAProxy errorfile must stay under /etc/haproxy/errors")
			}
		case "file":
			// Limit raw file responses to the template's fixed favicon rule.
			if strings.Join(pyFields(rawLine), " ") != defaultFaviconResponse {
				return vErr("HAProxy %s ... file is not allowed", token)
			}
		case "lf-file":
			if i+1 >= len(parts) || !errorResponseFile(parts[i+1]) {
				return vErr("HAProxy lf-file must stay under /etc/haproxy/errors")
			}
		}
	}
	return nil
}

var (
	// The lua-prepend-path values haproxy.cfg.j2 writes.
	approvedLuaSearchPaths = map[string]bool{
		"/etc/haproxy/lua/?/http.lua": true,
		"/etc/haproxy/lua/?.lua":      true,
	}
	policyForbidden = map[string]bool{"program": true, "pidfile": true, "module-load": true, "setuid": true, "setgid": true,
		"uid": true, "gid": true, "external-check": true, "external-check-path": true, "external-check-command": true,
		"setenv": true, "presetenv": true, "ssl-engine": true, "insecure-fork-wanted": true,
		"insecure-setuid-wanted": true, "crt-store": true, "fcgi-app": true,
		"acme": true, "backing-file": true, "http-error": true, "http-errors": true, "errorfiles": true,
		"issuers-chain-path": true}
	policySections = map[string]bool{"defaults": true, "frontend": true, "backend": true, "listen": true, "resolvers": true,
		"mailers": true, "peers": true, "userlist": true, "cache": true, "program": true, "ring": true, "log-forward": true,
		"fcgi-app": true, "crt-store": true, "traces": true, "http-errors": true, "acme": true}
	policyAllowedGlobal = map[string]bool{"log": true, "nbthread": true, "maxconn": true, "chroot": true, "stats": true,
		"user": true, "group": true, "daemon": true, "ca-base": true, "crt-base": true, "ssl-default-bind-ciphersuites": true,
		"ssl-default-bind-ciphers": true, "ssl-default-bind-options": true, "localpeer": true, "lua-prepend-path": true,
		"lua-load": true, "lua-load-per-thread": true, "server-state-file": true, "server-state-base": true}
	policyCompatBlocks = map[string]string{".if version_atleast(3.1)": "tune.lua.bool-sample-conversion normal",
		".if version_atleast(2.8)":    "tune.stick-counters 4",
		".if !feature(OPENSSL_AWSLC)": "tune.ssl.default-dh-param 2048",
		".if version_atleast(2.8.0)":  "lua-load-per-thread /etc/haproxy/lua/path-shield.lua",
		".if !version_atleast(2.8.0)": "lua-load /etc/haproxy/lua/path-shield.lua"}
	policyRateCompatBlocks = map[string]*regexp.Regexp{
		".if version_atleast(2.8)":  regexp.MustCompile(`^(http-request track-sc3 src table tbl_rate_\w+ if host_\w+ .+|acl rate_ban_\w+ src_http_req_rate\(tbl_rate_\w+\) gt [0-9]+)$`),
		".if !version_atleast(2.8)": regexp.MustCompile(`^(http-request (track-sc2 src table tbl_rate_\w+|deny status 429) if host_\w+ .+|acl rate_ban_\w+ src_http_req_rate\(tbl_rate_\w+\) ge [0-9]+)$`),
	}
)

func startsWithSpace(s string) bool {
	r, size := utf8DecodeFirst(s)
	return size > 0 && pySpace(r)
}

func utf8DecodeFirst(s string) (rune, int) {
	for _, r := range s {
		return r, len(string(r))
	}
	return 0, 0
}

// Validate checks whether HAProxy may load the rendered configuration as root.
func Validate(raw []byte) error {
	return ValidateWithOptions(raw, Options{})
}

func allowedTune(parts []string) bool {
	if len(parts) != 2 {
		return false
	}
	switch parts[0] {
	case "tune.idle-pool.shared":
		return parts[1] == "on" || parts[1] == "off"
	case "tune.lua.bool-sample-conversion":
		return parts[1] == "normal"
	case "tune.http.logurilen", "tune.bufsize", "tune.recv_enough", "tune.ssl.default-dh-param", "tune.ssl.cachesize", "tune.ssl.lifetime", "tune.stick-counters":
		value, err := strconv.Atoi(parts[1])
		return err == nil && value >= 0 && value <= 1_000_000
	}
	return false
}

// ValidateWithOptions checks whether HAProxy may load the rendered configuration
// as root, permitting host-configured public list locations in opts.
func ValidateWithOptions(raw []byte, opts Options) error {
	if err := utf8Check(raw); err != nil {
		return err
	}
	for _, c := range raw {
		if (c < ' ' && c != '\t' && c != '\n' && c != '\r') || c == 0x7f {
			return vErr("control characters are not allowed in HAProxy configuration")
		}
	}
	if strings.Contains(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\r") {
		// HAProxy stops reading the line there.
		return vErr("control characters are not allowed in HAProxy configuration")
	}
	inGlobal, inHTTPS, sawGlobal, sawStatsSocket := false, false, false, false
	if opts.StatsSocket == "" {
		opts.StatsSocket = "/run/haproxy/admin.sock"
	}
	if opts.StatsGroup == "" {
		opts.StatsGroup = "hadmin"
	}
	section, sectionLine := "", ""
	// The line may hold a secret; the section is enough to find it.
	inSection := func(err error) error {
		if sectionLine == "" {
			return err
		}
		return vErr("%v (in '%s')", err, sectionLine)
	}
	required := map[string]bool{"user": false, "group": false, "chroot": false}
	seenPrivDrop := map[string]bool{}
	conditionalBody, conditionalOpen, bodySeen := "", false, false
	var rateRule *regexp.Regexp
	// Only "\n" ends a line for HAProxy, and a backslash before it does not
	// join the next line: joined here, a directive could hide in a comment.
	for _, rawLine := range strings.Split(string(raw), "\n") {
		line := pyStrip(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts, err := Tokens(line)
		if err != nil {
			return inSection(err)
		}
		if len(parts) == 0 {
			continue
		}
		token := strings.ToLower(parts[0])
		if conditionalOpen {
			if !startsWithSpace(rawLine) {
				return vErr("HAProxy compatibility block must stay inside global")
			}
			if bodySeen {
				if line != ".endif" {
					return vErr("invalid HAProxy compatibility block ending")
				}
				conditionalOpen, bodySeen = false, false
				continue
			}
			if line != conditionalBody && (rateRule == nil || !rateRule.MatchString(line)) {
				return vErr("invalid HAProxy compatibility block body")
			}
			bodySeen = true
		} else if strings.HasPrefix(token, ".") {
			conditionalBody, rateRule = "", nil
			if inGlobal {
				conditionalBody = policyCompatBlocks[line]
			} else if inHTTPS {
				rateRule = policyRateCompatBlocks[line]
			}
			if !startsWithSpace(rawLine) || (conditionalBody == "" && rateRule == nil) {
				return vErr("unapproved HAProxy conditional directive")
			}
			conditionalOpen = true
			continue
		}
		if policyForbidden[token] {
			return vErr("HAProxy directive '%s' is not allowed", token)
		}
		if token == "option" && len(parts) >= 2 && strings.ToLower(parts[1]) == "external-check" {
			return vErr("HAProxy directive 'option external-check' is not allowed")
		}
		if token == "global" || policySections[token] {
			section, sectionLine = token, strings.Join(parts, " ")
		}
		if err := policyEnvironmentFetch(sectionLine, line, parts); err != nil {
			return inSection(err)
		}
		if err := policyFilePaths(section, sectionLine, token, parts, line, opts); err != nil {
			return inSection(err)
		}
		if token == "global" {
			if sawGlobal {
				return vErr("multiple global sections are not allowed")
			}
			inGlobal, sawGlobal = true, true
			continue
		}
		if policySections[token] {
			inGlobal = false
			inHTTPS = token == "frontend" && len(parts) == 2 && parts[1] == "fe_https"
			continue
		}
		if !inGlobal {
			continue
		}
		if strings.HasPrefix(token, "tune.") {
			if !allowedTune(parts) {
				return vErr("global directive %q or its value is not allowed", token)
			}
			continue
		}
		if !policyAllowedGlobal[token] {
			return vErr("global directive '%s' is not allowed", token)
		}
		switch {
		case token == "user":
			required["user"] = !seenPrivDrop["user"] && len(parts) == 2 && parts[1] == "haproxy"
			seenPrivDrop["user"] = true
		case token == "group":
			required["group"] = !seenPrivDrop["group"] && len(parts) == 2 && parts[1] == "haproxy"
			seenPrivDrop["group"] = true
		case token == "chroot":
			required["chroot"] = !seenPrivDrop["chroot"] && len(parts) == 2 && parts[1] == "/var/lib/haproxy"
			seenPrivDrop["chroot"] = true
		case token == "stats":
			if len(parts) == 3 && parts[1] == "timeout" {
				continue
			}
			if !slices.Equal(parts, []string{"stats", "socket", opts.StatsSocket, "mode", "660", "user", "root", "group", opts.StatsGroup, "level", "admin", "expose-fd", "listeners"}) ||
				sawStatsSocket || !cleanTLSPath(opts.StatsSocket) || !normalizedPrefixPath(opts.StatsSocket, "/run/haproxy/") {
				return vErr("HAProxy stats socket must stay under /run/haproxy and use the configured private administrative settings")
			}
			sawStatsSocket = true
		case token == "lua-load":
			sharedShield := conditionalOpen && conditionalBody == "lua-load /etc/haproxy/lua/path-shield.lua"
			if len(parts) != 2 || (parts[1] != "/etc/haproxy/lua/auth-request.lua" && !sharedShield) {
				return vErr("unapproved HAProxy Lua entry point")
			}
		case token == "lua-load-per-thread":
			// Pre-alpha.16 configs load the per-thread shield outside a
			// compatibility block and must stay accepted so guarded rollbacks
			// of an existing haproxy.cfg still pass policy; inside a
			// conditional block the body check above still pins it to
			// version_atleast(2.8.0).
			if len(parts) != 2 || parts[1] != "/etc/haproxy/lua/path-shield.lua" {
				return vErr("unapproved HAProxy Lua entry point")
			}
		case token == "lua-prepend-path":
			// Lua splits package.path on ";", so a prefix check would let
			// one value carry further directories; only the template's
			// own entries are accepted, as for lua-load.
			if len(parts) != 2 || !approvedLuaSearchPaths[parts[1]] {
				return vErr("HAProxy Lua search path must stay under /etc/haproxy/lua")
			}
		case token == "server-state-file":
			if len(parts) != 2 || !normalizedPrefixPath(parts[1], "/var/lib/haproxy/") {
				return vErr("HAProxy server state file must stay under /var/lib/haproxy")
			}
		}
	}
	if conditionalOpen {
		return vErr("unclosed HAProxy compatibility block")
	}
	if !sawGlobal || !required["user"] || !required["group"] || !required["chroot"] {
		return vErr("required HAProxy privilege-drop directives are missing")
	}
	return nil
}

func firstOption(token string) int {
	switch token {
	case "server", "peer":
		return 3
	case "server-template":
		return 4
	case "acl", "bind", "dgram-bind":
		return 2
	default:
		return 1
	}
}

func policyEnvironmentFetch(section, line string, parts []string) error {
	if !envFetchRe.MatchString(strings.Join(parts, " ")) {
		return nil
	}
	const inject = "http-request set-header X-Easy-HA-Proxy-Secret %[env(HAPROXY_ADMIN_PROXY_SECRET)]"
	const check = "http-check send meth GET uri /api/access-portal-health ver HTTP/1.1 hdr Host localhost hdr X-Easy-HA-Proxy-Secret %[env(HAPROXY_ADMIN_PROXY_SECRET)] hdr Remote-User easy-ha-proxy-healthcheck hdr Remote-Groups healthcheck"
	line = strings.Join(pyFields(line), " ")
	if (section == "frontend fe_https" && line == inject+" if host_admin") ||
		(section == "backend be_access_portal" && (line == inject || line == check)) {
		return nil
	}
	return vErr("HAProxy environment fetch is not allowed here")
}

func cleanTLSPath(file string) bool {
	return cleanConfiguredAbsPath(file) == file && file != "" && !strings.ContainsAny(file, ",@")
}

func publicCAFile(token, file, mtlsDir string) bool {
	if file == "@system-ca" {
		return true
	}
	if !cleanTLSPath(file) || strings.HasSuffix(strings.ToLower(file), ".key") {
		return false
	}
	if proxyargs.BackendCAFile(file) {
		return true
	}
	if token != "bind" {
		return false
	}
	if mtlsDir = cleanConfiguredAbsPath(mtlsDir); mtlsDir == "" {
		mtlsDir = "/etc/haproxy/mtls"
	}
	return filepath.Dir(file) == mtlsDir && (filepath.Base(file) == "clients-ca.pem" || mtlsTrustFileName.MatchString(filepath.Base(file)))
}

func cleanConfiguredAbsPath(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.Contains(raw, "\x00") || hasDotDotSegment(raw) {
		return ""
	}
	clean := filepath.Clean(raw)
	if clean == "/" {
		return ""
	}
	return clean
}

func secretListPath(file string, opts Options) bool {
	if dir := cleanConfiguredAbsPath(opts.CertsDir); dir != "" && policyPathUnder(file, dir) {
		return true
	}
	if file == "/etc/haproxy/easy-ha-proxy.env" ||
		policyPathUnder(file, "/etc/haproxy/ca/", "/etc/haproxy/certs/", "/etc/haproxy/certs-available/", "/etc/easy-ha-proxy/") {
		return true
	}
	lower := strings.ToLower(file)
	return strings.HasSuffix(lower, ".env") || strings.HasSuffix(lower, ".key") || strings.HasSuffix(lower, ".pem")
}

func publicList(file string, opts Options) bool {
	if file == "" || !strings.HasPrefix(file, "/") || strings.Contains(file, "\x00") || hasDotDotSegment(file) || filepath.Clean(file) != file {
		return false
	}
	if secretListPath(file, opts) {
		return false
	}
	mtlsDir := cleanConfiguredAbsPath(opts.MTLSDir)
	if mtlsDir == "" || secretListPath(mtlsDir, opts) {
		mtlsDir = "/etc/haproxy/mtls"
	}
	geoipDir := cleanConfiguredAbsPath(opts.GeoIPDir)
	if geoipDir == "" || secretListPath(geoipDir, opts) {
		geoipDir = "/etc/haproxy/geoip"
	}
	switch file {
	case "/etc/haproxy/whitelist.ip", "/etc/haproxy/admin.allow", "/etc/haproxy/mtls/revoked.list", filepath.Join(mtlsDir, "revoked.list"):
		return true
	}
	for _, allowed := range opts.AllowedListFiles {
		if clean := cleanConfiguredAbsPath(allowed); clean != "" && !secretListPath(clean, opts) && file == clean {
			return true
		}
	}
	dir, name := filepath.Dir(file), filepath.Base(file)
	switch name {
	case "guardd-shield-exempt.lst", "guardd-shield-segments.lst", "guardd-shield-paths.lst":
		return proxyargs.ShieldDirectory(dir) && !secretListDirectory(dir, mtlsDir)
	}
	if (strings.HasPrefix(file, "/etc/haproxy/geoip/") || policyPathUnder(file, geoipDir+"/")) &&
		(strings.HasSuffix(name, ".geo") || strings.HasSuffix(name, ".cidr")) {
		return true
	}
	if dir == "/etc/haproxy/maps" && strings.HasSuffix(name, ".map") {
		return true
	}
	return (dir == "/etc/haproxy/mtls" || dir == mtlsDir) && strings.HasPrefix(name, "issuers-") && strings.HasSuffix(name, ".list")
}

func secretListDirectory(dir, mtlsDir string) bool {
	return policyPathUnder(dir, "/etc/haproxy/ca/", "/etc/haproxy/certs/", "/etc/haproxy/certs-available/", "/etc/haproxy/mtls/", mtlsDir+"/")
}

func errorResponseFile(file string) bool {
	return filepath.Clean(file) == file && strings.HasPrefix(file, "/etc/haproxy/errors/")
}

// pySpace is str.isspace() for one rune.
func pySpace(r rune) bool {
	switch r {
	case ' ', '\t', '\n', '\r', '\v', '\f', 0x1c, 0x1d, 0x1e, 0x1f, 0x85:
		return true
	}
	return unicode.IsSpace(r)
}

func pyStrip(s string) string { return strings.TrimFunc(s, pySpace) }

func pyFields(s string) []string { return strings.FieldsFunc(s, pySpace) }

// utf8Check is bytes.decode("utf-8") raising UnicodeDecodeError.
func utf8Check(raw []byte) error {
	for i := 0; i < len(raw); {
		r, size := utf8.DecodeRune(raw[i:])
		if r == utf8.RuneError && size <= 1 {
			reason := "invalid start byte"
			c := raw[i]
			if c >= 0xc2 && c <= 0xf4 {
				need := 1
				if c >= 0xe0 {
					need = 2
				}
				if c >= 0xf0 {
					need = 3
				}
				if i+need >= len(raw)+0 && func() bool {
					for j := i + 1; j < len(raw); j++ {
						if raw[j]&0xc0 != 0x80 {
							return false
						}
					}
					return true
				}() {
					return vErr("'utf-8' codec can't decode byte 0x%02x in position %d: unexpected end of data", c, i)
				}
				reason = "invalid continuation byte"
			}
			return vErr("'utf-8' codec can't decode byte 0x%02x in position %d: %s", c, i, reason)
		}
		i += size
	}
	return nil
}

func pyPathParts(name string) []string {
	parts := []string{}
	for _, p := range strings.Split(name, "/") {
		if p == "" || p == "." {
			continue
		}
		parts = append(parts, p)
	}
	return parts
}

func vErr(format string, args ...any) error {
	if len(args) == 0 {
		return errors.New(format)
	}
	return fmt.Errorf(format, args...)
}
