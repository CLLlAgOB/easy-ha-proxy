package fullbackup

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"easy-ha-proxy/panel/shared/pyyaml"
	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/hostfile"
)

// The installer reads every top-level key of these files as one of its own
// variables: where the agent comes from, which image runs, what root renders
// into units and scripts. An archive may come from the panel's container, so on
// an installed gateway it brings only the settings named here. Every other key
// keeps this gateway's value.
const (
	archivedSettingsDir = "/etc/easy-ha-proxy"
	settingsFileMax     = 4 * 1024 * 1024
)

func keySet(names string) map[string]bool {
	set := map[string]bool{}
	for _, name := range strings.Fields(names) {
		set[name] = true
	}
	return set
}

var (
	// GatewaySettings are the data keys of vars.yml, authelia.yml and
	// secrets.yml. Never add a key that names a path, a socket, a binary, an
	// image, an account or a download source.
	GatewaySettings = keySet(`
		root_domain admin_domain aut_domain certbot_email
		easy_ha_proxy_certificate_source easy_ha_proxy_test_mode easy_ha_proxy_test_ip
		haproxy_admin_default_language haproxy_admin_timezone authelia_timezone panel_default_ui_mode
		admin_password admin_allowed_ips admin_ips_enabled admin_dyn_enabled admin_dyn_hostname
		authelia_enabled admin_authelia_enabled authelia_extra_domains zero_trust
		enable_http80 enable_geoip geoip_mode geoip_country_codes aut_geoip_enabled aut_geoip_mode
		site_defaults haproxy_nbthread haproxy_nbthread_max log_user_agent request_id_enabled export_prometheus
		cert_key_type rsa_key_size ecdsa_curve
		haproxy_server_state_enabled geoip_database_enabled
		guardd_mode guardd_shield guardd_trusted_networks guardd_event_retention_days
		guardd_request_log_enabled guardd_request_log_retention_days guardd_request_log_max_bytes
		metrics_export_enabled metrics_export_token metrics_scrape_sources
		metricsd_retention_one_minute_days metricsd_retention_one_hour_days metricsd_retention_one_minute_server_hours
		metricsd_enabled metricsd_alert_error_ratio_percent metricsd_alert_slow_response_ms metricsd_alert_min_requests
		alertd_gateway_name alertd_recipient alertd_email_enabled alertd_min_severity alertd_rules
		updates_auto_check_hours
		mail_notify_enabled mail_notify_only_for mail_notify_to mail_notify_from mail_relay_server mail_subject
		mail_smtp_host mail_smtp_server mail_smtp_port mail_smtp_user mail_smtp_username mail_smtp_auth
		mail_smtp_ssl_mode mail_smtp_ssl_authelia mail_smtp_timeout mail_smtp_tls_skip_verify
		mail_smtp_disable_require_tls mail_smtp_disable_starttls mail_smtp_pass mail_smtp_password
		authelia_access_control_rules authelia_default_policy authelia_cookie_domain authelia_portal_url
		authelia_default_redirection_url authelia_log_level authelia_notification_language authelia_notifier_type
		authelia_password_algorithm authelia_regulation_modes authelia_regulation_max_retries
		authelia_regulation_find_time authelia_regulation_ban_time authelia_session_name
		authelia_session_same_site authelia_session_expiration authelia_session_inactivity
		authelia_session_remember_me authelia_totp_issuer authelia_totp_period authelia_totp_skew
		authelia_session_secret authelia_jwt_secret authelia_storage_key haproxy_admin_proxy_secret`)

	settingsFiles = []struct {
		name string
		keys map[string]bool
	}{
		{"vars.yml", GatewaySettings},
		{"authelia.yml", GatewaySettings},
		{"secrets.yml", GatewaySettings},
		{"websites.yml", keySet("sites disabled_site_certificates")},
		{"tcp.yml", keySet("tcp_proxies tcp")},
		{"authelia_users_initial.yml", keySet("authelia_users")},
		{"metadata.yml", keySet(`admin_domain authelia_domain certificate_source test_mode test_server_ip installer_language
			configuration_pending`)},
	}
	// Kept whole: the inventory carries variables too, and the services read
	// daemons.env as their environment. The installer renders it again.
	hostSettingsFiles = []string{"inventory.ini", "daemons.env"}

	// A restore that leaves out one of these is refused. The restored Authelia
	// database opens only with its own key, and the archive's sites belong to
	// the archive's domains.
	settingsRequired = keySet(`authelia_session_secret authelia_jwt_secret authelia_storage_key
		haproxy_admin_proxy_secret mail_smtp_pass mail_smtp_password
		root_domain admin_domain aut_domain sites tcp_proxies tcp disabled_site_certificates`)

	// The installer never templates these (vars.Get), so braces are plain text.
	settingsRaw = keySet(`authelia_access_control_rules mail_subject mail_smtp_host mail_smtp_user mail_smtp_pass
		mail_notify_from mail_notify_to mail_notify_only_for mail_smtp_timeout`)

	settingsReference = regexp.MustCompile(`\{\{ *(root_domain|admin_domain|aut_domain|authelia_enabled) *\}\}`)
	domainSetting     = regexp.MustCompile(`^([A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?)?$`)
	zoneSetting       = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9_+/-]*)?$`)
	wordSetting       = regexp.MustCompile(`^[A-Za-z0-9_-]*$`)
	// Printed without quotes into JSON and YAML.
	numberSetting  = regexp.MustCompile(`^[0-9]*$`)
	settingsShapes = map[string]*regexp.Regexp{
		"root_domain": domainSetting, "admin_domain": domainSetting, "aut_domain": domainSetting,
		"admin_dyn_hostname": domainSetting, "authelia_domain": domainSetting,
		"haproxy_admin_timezone": zoneSetting, "authelia_timezone": zoneSetting,
		"haproxy_admin_default_language": wordSetting,
		"certbot_email":                  regexp.MustCompile(`^([A-Za-z0-9][^\s@]*@[^\s@]+)?$`),
		"guardd_event_retention_days":    numberSetting, "guardd_request_log_retention_days": numberSetting,
		"guardd_request_log_max_bytes": numberSetting, "metricsd_retention_one_minute_days": numberSetting,
		"metricsd_retention_one_hour_days": numberSetting, "metricsd_retention_one_minute_server_hours": numberSetting,
		"authelia_regulation_max_retries": numberSetting, "authelia_totp_period": numberSetting,
		"authelia_totp_skew": numberSetting, "rsa_key_size": numberSetting,
	}
)

// restoredSettings is what the settings files hold after the restore.
type restoredSettings struct {
	files   map[string][]byte
	skipped []string
}

func isSettingsFile(name string) bool {
	rel, ok := strings.CutPrefix(name, archivedSettingsDir+"/")
	if !ok {
		return false
	}
	base, _, _ := strings.Cut(rel, "/")
	for _, f := range settingsFiles {
		if base == f.name {
			return true
		}
	}
	return contains(hostSettingsFiles, base)
}

// withoutSettingsFiles drops the files planRestoredSettings writes.
func withoutSettingsFiles(payload string, members []string) ([]string, error) {
	kept := []string{}
	for _, name := range members {
		if !isSettingsFile("/" + pyNormpath(name)) {
			kept = append(kept, name)
		}
	}
	return kept, eachMember(payload, func(h *tar.Header, _ map[string]string, _ io.Reader) error {
		if target := resolvedLinkName(h); target != "" && isSettingsFile("/"+target) {
			return backupErrorf("Backup link targets the gateway settings: %s", h.Name)
		}
		return nil
	})
}

// planRestoredSettings joins the archive's data keys with this gateway's own
// keys. It changes nothing.
func planRestoredSettings(payload string) (*restoredSettings, error) {
	archived := map[string][]byte{}
	err := eachMember(payload, func(h *tar.Header, _ map[string]string, body io.Reader) error {
		name := "/" + pyNormpath(h.Name)
		if !isSettingsFile(name) {
			return nil
		}
		base := strings.TrimPrefix(name, archivedSettingsDir+"/")
		if !isRegularMember(h) || h.Size > settingsFileMax || strings.Contains(base, "/") {
			return backupErrorf("Invalid settings file in backup: %s", h.Name)
		}
		raw, err := io.ReadAll(io.LimitReader(body, settingsFileMax+1))
		archived[base] = raw
		return err
	})
	if err != nil {
		return nil, err
	}
	plan := &restoredSettings{files: map[string][]byte{}}
	readHost := func(name string) ([]byte, bool, error) {
		p := filepath.Join(managedConfigDir(), name)
		raw, err := hostfile.ReadRegular(p, settingsFileMax)
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		if err != nil {
			return nil, false, backupErrorf("Cannot read this gateway's %s: %v", p, err)
		}
		return raw, true, nil
	}
	for _, name := range hostSettingsFiles {
		raw, ok, err := readHost(name)
		if err != nil {
			return nil, err
		}
		if ok {
			plan.files[name] = raw
		}
	}
	for _, f := range settingsFiles {
		hostRaw, onHost, err := readHost(f.name)
		if err != nil {
			return nil, err
		}
		raw, inArchive := archived[f.name]
		if !inArchive {
			if onHost {
				plan.files[f.name] = hostRaw
			}
			continue
		}
		host, err := settingsMapping(hostRaw, "this gateway's "+f.name)
		if err != nil {
			return nil, err
		}
		source, err := settingsMapping(raw, f.name+" in the backup")
		if err != nil {
			return nil, err
		}
		merged, skipped, err := mergeSettings(host, source, f.keys)
		if err != nil {
			return nil, backupErrorf("%s in the backup: %v", f.name, err)
		}
		for _, key := range skipped {
			plan.skipped = append(plan.skipped, f.name+": "+key)
		}
		text, err := pyyaml.Dump(merged, pyyaml.Options{AllowUnicode: true, SortKeys: false})
		if err != nil {
			return nil, err
		}
		plan.files[f.name] = []byte(text)
	}
	return plan, nil
}

func settingsMapping(raw []byte, label string) (*pyyaml.Map, error) {
	if strings.TrimSpace(string(raw)) == "" {
		return pyyaml.NewMap(), nil
	}
	loaded, err := pyyaml.Load(raw)
	if err != nil {
		return nil, backupErrorf("Cannot read %s: %v", label, err)
	}
	if loaded == nil {
		return pyyaml.NewMap(), nil
	}
	m, ok := loaded.(*pyyaml.Map)
	if !ok {
		return nil, backupErrorf("Expected a YAML mapping in %s.", label)
	}
	return m, nil
}

// mergeSettings returns the host's document with the data keys of the archive,
// and the names of the archive's differing keys that were left out.
func mergeSettings(host, source *pyyaml.Map, keys map[string]bool) (*pyyaml.Map, []string, error) {
	merged := pyyaml.NewMap()
	host.Each(func(k, v any) {
		name, _ := k.(string)
		if _, archived := source.Get(k); !keys[name] || archived {
			merged.Set(k, v)
		}
	})
	var skipped []string
	var failed error
	source.Each(func(k, v any) {
		name, isName := k.(string)
		current, onHost := host.Get(k)
		if failed != nil || onHost && sameSetting(current, v) {
			return
		}
		if !isName || !keys[name] {
			skipped = append(skipped, printableKey(k))
			return
		}
		if err := checkSetting(name, v); err != nil {
			if settingsRequired[name] {
				failed = fmt.Errorf("%s %v", name, err)
			}
			skipped = append(skipped, name)
			return
		}
		merged.Set(k, v)
	})
	sort.Strings(skipped)
	return merged, skipped, failed
}

func sameSetting(a, b any) bool {
	left, errLeft := pyyaml.Dump(a, pyyaml.Options{})
	right, errRight := pyyaml.Dump(b, pyyaml.Options{})
	return errLeft == nil && errRight == nil && left == right
}

// The job log shows these names: one line each, whatever the archive holds.
func printableKey(k any) string {
	text := fmt.Sprintf("%.64q", fmt.Sprint(k))
	return strings.Trim(text, `"`)
}

// checkSetting refuses what could leave its place in a file root renders from
// the value: a line break, or a template other than a plain reference to the
// gateway's own names.
func checkSetting(name string, value any) error {
	switch value.(type) {
	case *pyyaml.Map, []any:
		if settingsShapes[name] != nil {
			return fmt.Errorf("has an unsupported value")
		}
	}
	return walkSettings(value, func(text string) error {
		plain := settingsReference.ReplaceAllString(text, "x")
		if !settingsRaw[name] && (strings.Contains(plain, "{{") || strings.Contains(plain, "{%") || strings.Contains(plain, "{#")) {
			return fmt.Errorf("contains a template")
		}
		for _, r := range text {
			if r < 0x20 || r >= 0x7f && r < 0xa0 || r == 0x2028 || r == 0x2029 {
				return fmt.Errorf("contains a control character")
			}
		}
		if shape := settingsShapes[name]; shape != nil && !shape.MatchString(plain) {
			return fmt.Errorf("has an unsupported value")
		}
		return nil
	})
}

func walkSettings(value any, visit func(string) error) error {
	switch v := value.(type) {
	case string:
		return visit(v)
	case []any:
		for _, item := range v {
			if err := walkSettings(item, visit); err != nil {
				return err
			}
		}
	case *pyyaml.Map:
		var err error
		v.Each(func(key, item any) {
			if err == nil {
				err = walkSettings(key, visit)
			}
			if err == nil {
				err = walkSettings(item, visit)
			}
		})
		return err
	}
	return nil
}

func (s *restoredSettings) write() error {
	dir := managedConfigDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for _, name := range sortedSettings(s.files) {
		if err := hostfile.WriteAtomic(filepath.Join(dir, name), s.files[name], 0o600); err != nil {
			return err
		}
	}
	return nil
}

func sortedSettings(files map[string][]byte) []string {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func (s *restoredSettings) report() {
	if len(s.skipped) == 0 {
		return
	}
	fmt.Println("Settings of the backup that were not taken, this gateway keeps its own:")
	for _, name := range s.skipped {
		fmt.Printf("  %s\n", name)
	}
}
