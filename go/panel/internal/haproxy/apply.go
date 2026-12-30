package haproxy

import (
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"easy-ha-proxy/panel/internal/daemon"
	"easy-ha-proxy/panel/shared/configsnapshot"
	"easy-ha-proxy/panel/shared/jinja"
	"easy-ha-proxy/panel/shared/pycompat"
	"easy-ha-proxy/panel/shared/pyyaml"
	"easy-ha-proxy/panel/shared/validation"
)

// Paths specifies the template, active configuration, sources and snapshots.
type Paths struct {
	BaseDir                                                                            string
	HAPTemplate, HAProxyCfgPath, WebsitesYAML, TCPYAML, UDPYAML, ConfigYAML, StatePath string
	StateWebsites, StateTCP, StateVars, PendingTxPath                                  string
}

// Service coordinates rendering, source storage and the controld transaction.
type Service struct {
	Paths
	ControlSocket                                  string
	ControlTimeout, GuardedTimeout, ConfirmTimeout int
	TemplateCache                                  *TemplateCache
	MarkBackendSets                                func(*Op, string)
	FollowBackendSets                              func(*Op, string, *pycompat.Map, bool) string
}

const (
	ConfigGenerationHeader = "X-Easy-HAProxy-Config-Generation"
	configGenerationPrefix = "easy-ha-proxy-config-generation-v1|"
	maxYAMLBackups         = 14
)

var ConfigSourceOrder = []string{"vars.yml", "websites.yml", "tcp.yml"}

var configGenerationDirectiveRe = regexp.MustCompile(`(?im)^([ \t]*http-request[ \t]+set-header[ \t]+X-Easy-HAProxy-Config-Generation[ \t]+)([0-9a-f]{64})([ \t]+if[ \t]+host_admin[ \t]*)(\r?)$`)

var (
	txIDRe       = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)
	Hex64Re      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	IsoCountryRe = regexp.MustCompile(`^[A-Z]{2}$`)
)

// ConfigApplyPreparationError is ConfigApplyPreparationError.
type ConfigApplyPreparationError struct {
	Msg       string
	ErrorCode string
	Details   *pycompat.Map
}

func (e *ConfigApplyPreparationError) Error() string { return e.Msg }

func FileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// PyB64DecodeStrict is base64.b64decode(s, validate=True).
func PyB64DecodeStrict(s string) ([]byte, error) {
	for _, c := range s {
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=') {
			return nil, errors.New("Only base64 data is allowed")
		}
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, errors.New("Incorrect padding")
	}
	return raw, nil
}

func ReadControldReply(reader io.Reader) ([]byte, error) {
	const maxReply = 32 * 1024 * 1024
	raw, err := io.ReadAll(io.LimitReader(reader, maxReply+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxReply {
		return nil, errors.New("haproxy-controld response is too large")
	}
	return raw, nil
}

func (service *Service) controldRaw(command string, timeout time.Duration) ([]byte, error) {
	conn, err := net.DialTimeout("unix", service.ControlSocket, timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte(command + "\n")); err != nil {
		return nil, err
	}
	return ReadControldReply(conn)
}

// ControldJSONRequest is _controld_json_request.
func (service *Service) ControldJSONRequest(command string, timeout int) *pycompat.Map {
	fail := func(msg string) *pycompat.Map { return pycompat.NewMap("ok", false, "error", msg) }
	if service.ControlSocket == "" || !FileExists(service.ControlSocket) {
		return fail("haproxy-controld is unavailable; no configuration was changed")
	}
	if strings.ContainsAny(command, "\n\r") {
		return fail("invalid control command")
	}
	for _, r := range command {
		if r > 127 {
			return fail("haproxy-controld request failed: 'ascii' codec can't encode character")
		}
	}
	raw, err := service.controldRaw(command, time.Duration(timeout)*time.Second)
	if err != nil {
		return fail("haproxy-controld request failed: " + daemon.FormatOSError(err))
	}
	response := strings.TrimSpace(strings.ToValidUTF8(string(raw), "�"))
	prefix, payloadB64, found := strings.Cut(response, " ")
	var payload *pycompat.Map
	var perr string
	switch {
	case !found:
		perr = "not enough values to unpack (expected 2, got 1)"
	case prefix != "OK" && prefix != "ERROR":
		perr = "unexpected response prefix"
	default:
		decoded, err := PyB64DecodeStrict(payloadB64)
		if err != nil {
			perr = err.Error()
			break
		}
		if !utf8.Valid(decoded) {
			perr = "'utf-8' codec can't decode bytes"
			break
		}
		v, err := pyyaml.JSONLoads(decoded)
		if err != nil {
			perr = "Expecting value: line 1 column 1 (char 0)"
			break
		}
		m, ok := pycompat.AsMap(v)
		if !ok {
			perr = "response payload is not an object"
			break
		}
		payload = m
	}
	if perr != "" {
		shown := pycompat.TruncateRunes(response, 300)
		if shown == "" {
			shown = "empty"
		}
		return fail(fmt.Sprintf("Invalid haproxy-controld response: %s (%s)", shown, perr))
	}
	if _, ok := payload.Get("ok"); !ok {
		payload.Set("ok", prefix == "OK")
	}
	if prefix == "ERROR" {
		payload.Set("ok", false)
		if _, ok := payload.Get("error"); !ok {
			payload.Set("error", pycompat.OrValue(payload.Value("failure"), "control request failed"))
		}
	}
	return payload
}

func transactionState(result *pycompat.Map) string {
	return strings.ToLower(pycompat.OrStr(pycompat.OrValue(result.Value("state"), result.Value("status"))))
}

func (service *Service) writePendingTransactionMarker(result *pycompat.Map, generation string) error {
	txID := pycompat.OrStr(pycompat.OrValue(result.Value("transaction_id"), result.Value("id")))
	if txID == "" {
		return nil
	}
	gen := strings.ToLower(pycompat.OrStr(generation))
	if !Hex64Re.MatchString(gen) {
		return &validation.ValueError{Msg: "invalid HAProxy configuration generation"}
	}
	marker := pycompat.NewMap("transaction_id", txID, "candidate_sha256", result.Value("candidate_sha256"),
		"confirm_by", pycompat.OrValue(result.Value("confirm_by"), result.Value("deadline")), "config_generation", gen)
	text, err := pycompat.PyJSON(marker, pycompat.JSONOpts{EnsureASCII: true, Compact: true})
	if err != nil {
		return err
	}
	return AtomicWriteSnapshot(service.PendingTxPath, []byte(text), 0o600)
}

func (service *Service) clearPendingTransactionMarker() { _ = os.Remove(service.PendingTxPath) }

func (service *Service) readPendingTransactionMarker() *pycompat.Map {
	raw, err := os.ReadFile(service.PendingTxPath)
	if err != nil {
		return pyyaml.NewMap()
	}
	v, err := pyyaml.JSONLoads(raw)
	if err != nil {
		return pyyaml.NewMap()
	}
	if m, ok := pycompat.AsMap(v); ok {
		return m
	}
	return pyyaml.NewMap()
}

// CandidateRequestReachable is candidate_request_reachable.
func (service *Service) CandidateRequestReachable(transactionID, requestGeneration string) bool {
	clean := strings.TrimSpace(transactionID)
	gen := strings.ToLower(strings.TrimSpace(requestGeneration))
	if !txIDRe.MatchString(clean) || !Hex64Re.MatchString(gen) {
		return false
	}
	marker := service.readPendingTransactionMarker()
	markerID := pycompat.OrStr(marker.Value("transaction_id"))
	markerGen := strings.ToLower(pycompat.OrStr(marker.Value("config_generation")))
	if !Hex64Re.MatchString(markerGen) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(markerID), []byte(clean)) == 1 &&
		subtle.ConstantTimeCompare([]byte(markerGen), []byte(gen)) == 1
}

// checkCfgViaControld is check_cfg_via_controld (ok=false: fall back).
func (service *Service) checkCfgViaControld(cfgText string) (int, string, string, bool) {
	if service.ControlSocket == "" || !FileExists(service.ControlSocket) {
		return 0, "", "", false
	}
	payload := base64.StdEncoding.EncodeToString([]byte(cfgText))
	raw, err := service.controldRaw("check-config "+payload, time.Duration(service.ControlTimeout)*time.Second)
	if err != nil {
		return 0, "", "", false
	}
	lines := pycompat.SplitLines(strings.ToValidUTF8(string(raw), "�"))
	if len(lines) == 0 {
		return 0, "", "", false
	}
	first := strings.TrimSpace(lines[0])
	if !strings.HasPrefix(first, "OK ") {
		return 1, "", strings.Join(lines, "\n"), true
	}
	rc := 1
	if n, err := strconv.Atoi(strings.TrimSpace(strings.SplitN(first, " ", 2)[1])); err == nil {
		rc = n
	}
	dec := func(i int) string {
		if i >= len(lines) {
			return ""
		}
		s := strings.TrimSpace(lines[i])
		if s == "" {
			return ""
		}
		b, err := PyB64Decode(s)
		if err != nil {
			return ""
		}
		return strings.ToValidUTF8(string(b), "�")
	}
	return rc, dec(1), dec(2), true
}

func CriticalControlPlaneChecks(cfgText string) ([]any, error) {
	domains := validation.ControlPlaneDomains(cfgText)
	admin := domains["host_admin"]
	if len(admin) != 1 {
		return nil, &validation.ValueError{Msg: "The rendered HAProxy configuration must contain exactly one protected HAProxy Admin domain"}
	}
	checks := []any{pycompat.NewMap("service", "admin", "domain", admin[0])}
	auth := domains["host_authelia"]
	if len(auth) > 1 {
		return nil, &validation.ValueError{Msg: "The rendered HAProxy configuration contains multiple Authelia domains"}
	}
	if len(auth) == 1 {
		checks = append(checks, pycompat.NewMap("service", "authelia", "domain", auth[0]))
	}
	return checks, nil
}

func formatCheckLine(kind string, check any) string {
	status := pycompat.Get(check, "status")
	outcome := "FAILED"
	if jinja.Truthy(pycompat.Get(check, "ok")) {
		outcome = "OK"
	}
	var suffix string
	if status != nil {
		suffix = "HTTP " + jinja.Str(status)
	} else {
		suffix = jinja.Str(pycompat.OrValue(pycompat.Get(check, "failure"), "no response"))
	}
	return fmt.Sprintf("%s %s (%s): %s — %s", kind, jinja.Str(pycompat.Get(check, "service")), jinja.Str(pycompat.Get(check, "domain")), outcome, suffix)
}

func formatGuardDiagnostics(result *pycompat.Map) string {
	lines := []string{
		"Candidate SHA256: " + jinja.Str(pycompat.OrValue(result.Value("candidate_sha256"), "unknown")),
		"Previous SHA256: " + jinja.Str(pycompat.OrValue(result.Value("previous_sha256"), "unknown")),
	}
	if jinja.Truthy(result.Value("backup_path")) {
		lines = append(lines, "Pre-apply backup: "+jinja.Str(result.Value("backup_path")))
	}
	if checks, ok := pycompat.AsList(pycompat.OrValue(result.Value("checks"), []any{})); ok {
		for _, c := range checks {
			lines = append(lines, formatCheckLine("Critical check", c))
		}
	}
	if jinja.Truthy(result.Value("failure")) {
		lines = append(lines, "Apply failure: "+jinja.Str(result.Value("failure")))
	}
	if jinja.Truthy(result.Value("rolled_back")) {
		rollback := pycompat.OrValue(result.Value("rollback"), pyyaml.NewMap())
		outcome := "FAILED"
		if jinja.Truthy(pycompat.Get(rollback, "ok")) {
			outcome = "OK"
		}
		lines = append(lines, "Automatic rollback: "+outcome)
		if jinja.Truthy(pycompat.Get(rollback, "failure")) {
			lines = append(lines, "Rollback failure: "+jinja.Str(pycompat.Get(rollback, "failure")))
		}
		if checks, ok := pycompat.AsList(pycompat.OrValue(pycompat.Get(rollback, "checks"), []any{})); ok {
			for _, c := range checks {
				lines = append(lines, formatCheckLine("Rollback check", c))
			}
		}
	}
	return strings.Join(lines, "\n")
}

// GetConfigTransactionStatus is get_config_transaction_status.
func (service *Service) GetConfigTransactionStatus(op *Op, transactionID string) *pycompat.Map {
	clean := strings.TrimSpace(transactionID)
	if clean != "" && !txIDRe.MatchString(clean) {
		return pycompat.NewMap("ok", false, "error", "invalid configuration transaction id")
	}
	command := "config-transaction-status"
	if clean != "" {
		command += " " + clean
	}
	result := service.ControldJSONRequest(command, service.ControlTimeout)
	state := transactionState(result)
	if state == "confirmed" || state == "rolled_back" || state == "none" {
		marker := service.readPendingTransactionMarker()
		markerID := pycompat.StrOrEmpty(marker.Value("transaction_id"))
		resultID := pycompat.StrOrEmpty(pycompat.OrValue(result.Value("transaction_id"), result.Value("id")))
		if markerID == "" || resultID == "" || markerID == resultID {
			if marker.Len() > 0 {
				service.MarkBackendSets(op, "a transaction that ended "+state)
			}
			service.clearPendingTransactionMarker()
		}
	}
	service.FollowBackendSets(op, "a status check", result, false)
	return result
}

// tellsTheState is false for a request controld refused or did not answer.
func tellsTheState(result *pycompat.Map) bool {
	state := transactionState(result)
	return state != "" && state != "error"
}

// ConfigTransactionIsPending is config_transaction_is_pending.
func (service *Service) ConfigTransactionIsPending(op *Op) (bool, string) {
	marker := service.readPendingTransactionMarker()
	markerID := pycompat.OrStr(marker.Value("transaction_id"))
	result := service.GetConfigTransactionStatus(op, markerID)
	if markerID != "" && !tellsTheState(result) {
		// controld keeps one change at a time. When it answers about another
		// one, or about none, the noted change is over: a restore set it aside.
		current := service.GetConfigTransactionStatus(op, "")
		if pycompat.StrOrEmpty(pycompat.OrValue(current.Value("transaction_id"), current.Value("id"))) == markerID {
			// Only the first question failed: the noted change is still there.
			result = current
		} else if tellsTheState(current) {
			if pycompat.OrStr(service.readPendingTransactionMarker().Value("transaction_id")) == markerID {
				service.MarkBackendSets(op, "a transaction that is gone")
				service.clearPendingTransactionMarker()
			}
			result, markerID = current, ""
		}
	}
	switch transactionState(result) {
	case "prepared", "pending", "pending_confirmation", "rolling_back":
		return true, "A configuration confirmation is pending"
	case "rollback_failed":
		return true, "Automatic configuration rollback failed; inspect and restore HAProxy from the server console before editing again"
	}
	if markerID != "" && !jinja.Truthy(result.Value("ok")) {
		return true, "A configuration confirmation may still be pending; haproxy-controld status is unavailable"
	}
	return false, ""
}

func configGeoIPSelection(b Bundle) (*pycompat.Map, error) {
	if !bundleComplete(b) {
		return nil, &validation.ValueError{Msg: "The configuration source bundle is incomplete"}
	}
	v, err := loadYAMLDoc(b["vars.yml"], "The candidate vars.yml is invalid")
	if err != nil {
		return nil, err
	}
	if !jinja.Truthy(v) {
		v = pyyaml.NewMap()
	}
	variables, ok := pycompat.AsMap(v)
	if !ok {
		return nil, &validation.ValueError{Msg: "The candidate vars.yml root must be a mapping"}
	}
	enabledV, has := variables.Get("enable_geoip")
	if !has {
		enabledV = false
	}
	enabled, ok := enabledV.(bool)
	if !ok {
		return nil, &validation.ValueError{Msg: "enable_geoip must be boolean"}
	}
	rawCountries := pycompat.OrValue(variables.Value("geoip_country_codes"), []any{})
	list, ok := pycompat.AsList(rawCountries)
	if !ok || len(list) > 249 {
		return nil, &validation.ValueError{Msg: "geoip_country_codes must be a list of at most 249 codes"}
	}
	countries := map[string]bool{}
	for _, r := range list {
		s, ok := r.(string)
		if !ok {
			return nil, &validation.ValueError{Msg: "GeoIP country codes must be strings"}
		}
		code := strings.ToUpper(strings.TrimSpace(s))
		if !IsoCountryRe.MatchString(code) {
			return nil, validation.ValueErr("Invalid ISO GeoIP country code: %s", pycompat.Repr(s))
		}
		countries[code] = true
	}
	selected := SortedKeys(countries)
	if enabled && len(selected) == 0 {
		return nil, &validation.ValueError{Msg: "Select at least one GeoIP country before enabling GeoIP filtering"}
	}
	w, err := loadYAMLDoc(b["websites.yml"], "The candidate websites.yml is invalid")
	if err != nil {
		return nil, err
	}
	if !jinja.Truthy(w) {
		w = pyyaml.NewMap()
	}
	websites, ok := pycompat.AsMap(w)
	if !ok {
		return nil, &validation.ValueError{Msg: "The candidate websites.yml root must be a mapping"}
	}
	sites, ok := pycompat.AsList(pycompat.OrValue(websites.Value("sites"), []any{}))
	if !ok {
		return nil, &validation.ValueError{Msg: "The candidate websites.yml sites value must be a list"}
	}
	for i, s := range sites {
		site, ok := pycompat.AsMap(s)
		if !ok {
			return nil, validation.ValueErr("sites[%d] must be an object", i)
		}
		sc := site.Value("geo_countries")
		if l, isList := sc.([]any); sc == nil || (isList && len(l) == 0) {
			continue
		}
		scl, ok := pycompat.AsList(sc)
		if !ok || len(scl) > 249 {
			return nil, validation.ValueErr("sites[%d].geo_countries must be a list of at most 249 ISO alpha-2 codes", i)
		}
		norm := map[string]bool{}
		for ci, r := range scl {
			s, ok := r.(string)
			if !ok {
				return nil, validation.ValueErr("sites[%d].geo_countries[%d] must be a string", i, ci)
			}
			code := strings.ToUpper(strings.TrimSpace(s))
			if !IsoCountryRe.MatchString(code) {
				return nil, validation.ValueErr("Invalid site GeoIP country code: %s", pycompat.Repr(s))
			}
			norm[code] = true
		}
		var unavailable []string
		for c := range norm {
			if !countries[c] {
				unavailable = append(unavailable, c)
			}
		}
		sort.Strings(unavailable)
		if len(unavailable) > 0 {
			label := jinja.Str(pycompat.OrValue(site.Value("domain"), site.Value("name"), int64(i)))
			return nil, validation.ValueErr("Site %s uses GeoIP countries not selected globally: %s", pycompat.Repr(label), strings.Join(unavailable, ", "))
		}
	}
	return pycompat.NewMap("version", int64(1), "countries", pycompat.StrList(selected...), "access_filter_enabled", enabled), nil
}

func SortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func configAdminAllowlist(b Bundle) ([]any, bool, error) {
	if !bundleComplete(b) {
		return nil, false, &validation.ValueError{Msg: "The configuration source bundle is incomplete"}
	}
	v, err := loadYAMLDoc(b["vars.yml"], "The candidate vars.yml is invalid")
	if err != nil {
		return nil, false, err
	}
	if !jinja.Truthy(v) {
		v = pyyaml.NewMap()
	}
	variables, ok := pycompat.AsMap(v)
	if !ok {
		return nil, false, &validation.ValueError{Msg: "The candidate vars.yml root must be a mapping"}
	}
	rawV, has := variables.Get("admin_allowed_ips")
	if !has {
		return nil, false, nil
	}
	list, ok := pycompat.AsList(rawV)
	if !ok || len(list) > 256 {
		return nil, false, &validation.ValueError{Msg: "admin_allowed_ips must be a list of at most 256 entries"}
	}
	entries := []any{}
	seen := map[string]bool{}
	for _, r := range list {
		s, ok := r.(string)
		if !ok {
			return nil, false, &validation.ValueError{Msg: "admin_allowed_ips entries must be strings"}
		}
		text := strings.TrimSpace(s)
		if text == "" {
			continue
		}
		var canonical string
		if strings.Contains(text, "/") {
			p, ok := validation.PyIPNetwork(text)
			if !ok {
				return nil, false, validation.ValueErr("Invalid admin_allowed_ips entry: %s", pycompat.Repr(text))
			}
			canonical = p.String()
		} else {
			a, ok := validation.PyIPAddress(text)
			if !ok {
				return nil, false, validation.ValueErr("Invalid admin_allowed_ips entry: %s", pycompat.Repr(text))
			}
			canonical = a.String()
		}
		if !seen[canonical] {
			entries = append(entries, canonical)
			seen[canonical] = true
		}
	}
	return entries, true, nil
}

func stateSourceHashesMatch(state *pycompat.Map, b Bundle) bool {
	expected, ok := pycompat.AsMap(state.Value("source_sha256"))
	if !ok {
		return false
	}
	return pycompat.Equal(expected, configsnapshot.SourceHashes(b))
}

func stateSpecMatchesSourceBundle(state *pycompat.Map, b Bundle) bool {
	spec, err := specFromSourceBundle(b)
	if err != nil {
		return false
	}
	sites, has := state.Get("sites")
	if !has {
		sites = []any{}
	}
	tcp, has := state.Get("tcp")
	if !has {
		tcp = []any{}
	}
	cv := pycompat.OrValue(state.Value("config_vars"), pyyaml.NewMap())
	return pycompat.Equal(sites, spec.Sites) && pycompat.Equal(tcp, spec.TCP) && pycompat.Equal(cv, spec.ConfigVars)
}

func (service *Service) reconcileAppliedStateForCandidate(cfgText string, current, previous Bundle, allowDrift bool, expectedActive string) (Bundle, string, error) {
	active := readFileText(service.HAProxyCfgPath)
	if active == "" {
		return nil, "", &validation.ValueError{Msg: "The active HAProxy configuration is unavailable; no transaction was started"}
	}
	activeSHA := Sha256Hex(active)
	state := service.loadAppliedState()
	if state != nil && previous != nil {
		expected := pycompat.StrOrEmpty(state.Value("haproxy_cfg_sha256"))
		liveMatches := expected == activeSHA
		sourcesMatch := stateSourceHashesMatch(state, previous)
		legacyMatch := stateSpecMatchesSourceBundle(state, previous)
		if liveMatches && (sourcesMatch || legacyMatch) {
			if !sourcesMatch {
				if err := service.persistAppliedStateBundle(active, previous); err != nil {
					return nil, "", err
				}
				return previous, "legacy_snapshot_metadata", nil
			}
			return previous, "trusted_snapshot", nil
		}
		savedRender, err := service.renderHAProxyCfgFromSourceBundle(previous, nil)
		if err != nil {
			savedRender = ""
		}
		if savedRender == active {
			if err := service.persistAppliedStateBundle(active, previous); err != nil {
				return nil, "", err
			}
			return previous, "saved_render", nil
		}
	}
	currentRender, err := service.renderHAProxyCfgFromSourceBundle(current, nil)
	if err != nil {
		return nil, "", err
	}
	if currentRender == cfgText && currentRender == active {
		if err := service.persistAppliedStateBundle(active, current); err != nil {
			return nil, "", err
		}
		return current, "current_render", nil
	}
	details := pycompat.NewMap("external_drift_confirmation_required", true, "active_cfg_sha256", activeSHA)
	if allowDrift {
		expected := strings.ToLower(strings.TrimSpace(expectedActive))
		if !Hex64Re.MatchString(expected) {
			return nil, "", &ConfigApplyPreparationError{Msg: "Explicit confirmation of the active HAProxy configuration is invalid.", ErrorCode: "haproxy_config_unknown_drift", Details: details}
		}
		if expected != activeSHA {
			return nil, "", &ConfigApplyPreparationError{Msg: "The active HAProxy configuration changed after it was reviewed. Review and confirm the new version before applying.", ErrorCode: "haproxy_config_unknown_drift", Details: details}
		}
		return current, "external_drift_override", nil
	}
	return nil, "", &ConfigApplyPreparationError{Msg: "The active HAProxy configuration contains external changes. Explicit confirmation is required before overwriting it.", ErrorCode: "haproxy_config_unknown_drift", Details: details}
}

func (service *Service) configSourcePayload(cfgText string, allowDrift bool, expectedActive string) (*pycompat.Map, string, error) {
	current, err := ReadConfigSourceBundle(service.CurrentConfigSourcePaths(), "current")
	if err != nil {
		return nil, "", err
	}
	// Only for the candidate: a value already in the safe snapshot, such as a
	// date, must not stand in the way of the configuration that removes it.
	for _, name := range ConfigSourceOrder {
		document, err := loadYAMLBytes(current[name], name)
		if err != nil {
			return nil, "", err
		}
		if err := validation.RejectUnsafeScalars(document); err != nil {
			return nil, "", validation.ValueErr("%s: %s", name, err.Error())
		}
	}
	rendered, err := service.renderHAProxyCfgFromSourceBundle(current, nil)
	if err != nil {
		return nil, "", err
	}
	if rendered != cfgText {
		return nil, "", &ConfigApplyPreparationError{Msg: "The configuration sources changed while the candidate was being prepared. Validate again before applying.", ErrorCode: "haproxy_config_sources_changed"}
	}
	previous, err := ReadConfigSourceBundle(service.AppliedConfigSourcePaths(), "safe snapshot")
	if err != nil {
		previous = nil
	}
	previous, baseline, err := service.reconcileAppliedStateForCandidate(cfgText, current, previous, allowDrift, expectedActive)
	if err != nil {
		return nil, "", err
	}
	geo, err := configGeoIPSelection(current)
	if err != nil {
		return nil, "", err
	}
	payload := pycompat.NewMap("candidate", encodeBundle(current), "previous", encodeBundle(previous), "geoip_selection", geo)
	allow, has, err := configAdminAllowlist(current)
	if err != nil {
		return nil, "", err
	}
	if has {
		payload.Set("admin_allowlist", allow)
	}
	return payload, baseline, nil
}

func configPreparationFailure(err error) *pycompat.Map {
	code := "config_snapshot_invalid"
	var details *pycompat.Map
	var pe *ConfigApplyPreparationError
	if errors.As(err, &pe) {
		code = pe.ErrorCode
		details = pe.Details
	}
	f := pycompat.NewMap("ok", false, "error", err.Error(), "error_code", code, "stdout", "", "stderr", err.Error())
	if details != nil {
		details.Each(func(k, v any) { f.Set(k, v) })
	}
	return f
}

func isValueError(err error) bool {
	var ve *validation.ValueError
	var pe *ConfigApplyPreparationError
	return errors.As(err, &ve) || errors.As(err, &pe)
}

// PreflightCfgConfirmation is preflight_cfg_confirmation.
func (service *Service) PreflightCfgConfirmation(cfgText string, allowDrift bool, expectedActive string) (*pycompat.Map, error) {
	_, baseline, err := service.configSourcePayload(cfgText, allowDrift, expectedActive)
	if err != nil {
		if isValueError(err) {
			return configPreparationFailure(err), nil
		}
		return nil, err
	}
	return pycompat.NewMap("ok", true, "baseline_source", baseline, "external_drift_overridden", baseline == "external_drift_override"), nil
}

// BeginCfgConfirmation is begin_cfg_confirmation.
func (service *Service) BeginCfgConfirmation(op *Op, cfgText string, confirmTimeout int, allowDrift bool, expectedActive string) (*pycompat.Map, error) {
	rc, out, errText, err := service.CheckCfg(cfgText)
	if err != nil {
		return nil, err
	}
	if rc != 0 {
		return pycompat.NewMap("ok", false, "error", "HAProxy configuration validation failed", "stdout", out, "stderr", errText), nil
	}
	var checks []any
	var sources *pycompat.Map
	var baseline, generation string
	prep := func() error {
		var err error
		if checks, err = CriticalControlPlaneChecks(cfgText); err != nil {
			return err
		}
		if sources, baseline, err = service.configSourcePayload(cfgText, allowDrift, expectedActive); err != nil {
			return err
		}
		if baseline == "external_drift_override" {
			nowSHA := Sha256Hex(readFileText(service.HAProxyCfgPath))
			if nowSHA != expectedActive {
				return &ConfigApplyPreparationError{Msg: "The active HAProxy configuration changed after it was reviewed. Review and confirm the new version before applying.",
					ErrorCode: "haproxy_config_unknown_drift", Details: pycompat.NewMap("external_drift_confirmation_required", true, "active_cfg_sha256", nowSHA)}
			}
		}
		cand, ok := pycompat.AsMap(sources.Value("candidate"))
		if !ok {
			return &validation.ValueError{Msg: "The candidate configuration source bundle is missing"}
		}
		b := Bundle{}
		var derr error
		cand.Each(func(k, v any) {
			raw, e := PyB64DecodeStrict(jinja.Str(v))
			if e != nil {
				derr = &validation.ValueError{Msg: e.Error()}
			}
			b[jinja.Str(k)] = raw
		})
		if derr != nil {
			return derr
		}
		generation, err = ConfigSourceGeneration(b)
		return err
	}
	if err := prep(); err != nil {
		if isValueError(err) {
			return configPreparationFailure(err), nil
		}
		return nil, err
	}
	timeout := confirmTimeout
	if timeout == 0 {
		timeout = service.ConfirmTimeout
	}
	timeout = max(30, min(timeout, 300))
	cfgB64 := base64.StdEncoding.EncodeToString([]byte(cfgText))
	checksB64 := base64.StdEncoding.EncodeToString([]byte(pycompat.MustJSON(checks, pycompat.JSONOpts{Compact: true, EnsureASCII: true})))
	sourcesB64 := base64.StdEncoding.EncodeToString([]byte(pycompat.MustJSON(sources, pycompat.JSONOpts{Compact: true, EnsureASCII: true})))
	result := service.ControldJSONRequest(fmt.Sprintf("begin-config-transaction %s %s %s %d", cfgB64, checksB64, sourcesB64, timeout), service.GuardedTimeout)
	state := transactionState(result)
	if jinja.Truthy(result.Value("ok")) && (state == "pending" || state == "pending_confirmation") {
		result.Set("pending_confirmation", true)
		if err := service.writePendingTransactionMarker(result, generation); err != nil {
			return nil, err
		}
	} else if state == "rolled_back" || jinja.Truthy(result.Value("rolled_back")) {
		service.FollowBackendSets(op, "an apply that was rolled back", result, true)
	}
	result.Set("baseline_source", baseline)
	result.Set("baseline_reconciled", baseline == "legacy_snapshot_metadata" || baseline == "saved_render" || baseline == "current_render")
	result.Set("external_drift_overridden", baseline == "external_drift_override")
	diagSource, ok := pycompat.AsMap(result.Value("safety"))
	if !ok {
		diagSource = result
	}
	diagnostics := formatGuardDiagnostics(diagSource)
	if _, has := result.Get("stdout"); !has {
		if jinja.Truthy(result.Value("ok")) {
			result.Set("stdout", diagnostics)
		} else {
			result.Set("stdout", "")
		}
	}
	if _, has := result.Get("stderr"); !has {
		if jinja.Truthy(result.Value("ok")) {
			result.Set("stderr", "")
		} else {
			result.Set("stderr", diagnostics)
		}
	}
	return result, nil
}

// ConfirmCfgTransaction is confirm_cfg_transaction.
func (service *Service) ConfirmCfgTransaction(op *Op, transactionID, candidateSHA string) *pycompat.Map {
	clean := pycompat.OrStr(transactionID)
	sha := strings.ToLower(pycompat.OrStr(candidateSHA))
	if !txIDRe.MatchString(clean) {
		return pycompat.NewMap("ok", false, "error", "invalid configuration transaction id")
	}
	if !Hex64Re.MatchString(sha) {
		return pycompat.NewMap("ok", false, "error", "invalid candidate SHA256")
	}
	result := service.ControldJSONRequest(fmt.Sprintf("confirm-config-transaction %s %s", clean, sha), service.GuardedTimeout)
	if jinja.Truthy(result.Value("ok")) && transactionState(result) == "confirmed" {
		service.MarkBackendSets(op, "a confirmed transaction")
		service.clearPendingTransactionMarker()
		service.FollowBackendSets(op, "a confirmed transaction", result, true)
	} else if transactionState(result) == "rolled_back" {
		service.FollowBackendSets(op, "a late confirmation that was rolled back", result, true)
	}
	return result
}

// RollbackCfgTransaction is rollback_cfg_transaction.
func (service *Service) RollbackCfgTransaction(op *Op, transactionID string) *pycompat.Map {
	clean := pycompat.OrStr(transactionID)
	if !txIDRe.MatchString(clean) {
		return pycompat.NewMap("ok", false, "error", "invalid configuration transaction id")
	}
	result := service.ControldJSONRequest("rollback-config-transaction "+clean, service.GuardedTimeout)
	if transactionState(result) == "rolled_back" {
		service.MarkBackendSets(op, "a transaction rollback")
		service.clearPendingTransactionMarker()
		service.FollowBackendSets(op, "a transaction rollback", result, true)
	}
	return result
}

// UDPListenPortConflict is udp_listen_port_conflict ("" for none).
func (service *Service) UDPListenPortConflict(start, end int64) string {
	if service.ControlSocket == "" || !FileExists(service.ControlSocket) {
		return ""
	}
	raw, err := service.controldRaw(fmt.Sprintf("udp-port-check %d %d", start, end), time.Duration(service.ControlTimeout)*time.Second)
	if err != nil {
		return ""
	}
	resp := strings.TrimSpace(strings.ToValidUTF8(string(raw), "�"))
	if strings.HasPrefix(resp, "OK busy") {
		parts := strings.Fields(resp)
		busy := strconv.FormatInt(start, 10)
		if len(parts) >= 3 {
			busy = parts[2]
		}
		return fmt.Sprintf("Port %s/udp is already in use on the host", busy)
	}
	return ""
}

// ApplyUDPForwards is apply_udp_forwards.
func (service *Service) ApplyUDPForwards() (bool, *pycompat.Map, string) {
	result := service.ControldJSONRequest("udp-apply-json", 70)
	if result.Value("ok") == true {
		return true, result, ""
	}
	return false, pyyaml.NewMap(), jinja.Str(pycompat.OrValue(result.Value("error"), "UDP forwarding apply failed"))
}

// GetUDPRuntimeStatus is get_udp_runtime_status.
func (service *Service) GetUDPRuntimeStatus() *pycompat.Map {
	result := service.ControldJSONRequest("udp-status", service.ControlTimeout)
	if result.Value("ok") == true {
		return result
	}
	return pycompat.NewMap("ok", false, "error", jinja.Str(pycompat.OrValue(result.Value("error"), "UDP forwarding runtime status is unavailable")))
}

func (e *RenderError) Error() string { return e.Msg }

// CheckCfg is check_cfg.
func (service *Service) CheckCfg(cfgText string) (int, string, string, error) {
	if active := readFileText(service.HAProxyCfgPath); active != "" {
		if err := validation.ValidateControlPlaneTransition(active, cfgText); err != nil {
			return 1, "", err.Error(), nil
		}
	}
	if rc, out, errText, ok := service.checkCfgViaControld(cfgText); ok {
		return rc, out, errText, nil
	}
	return 1, "", "haproxy-controld socket is unavailable for config validation", nil
}

func (e *StaleEntry) Error() string { return e.Msg }

func PyB64Decode(s string) ([]byte, error) {
	var b strings.Builder
	for _, c := range s {
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=' {
			b.WriteRune(c)
		}
	}
	clean := strings.TrimRight(b.String(), "=")
	raw, err := base64.RawStdEncoding.DecodeString(clean)
	if err != nil {
		return nil, errors.New("Incorrect padding")
	}
	return raw, nil
}

func pyFileError(err error, path string) string {
	return daemon.FormatOSError(err) + ": '" + path + "'"
}
