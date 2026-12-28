package authelia

import (
	"bytes"
	"io"
	"reflect"

	"easy-ha-proxy/panel/shared/pyyaml"
	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/hostfile"
	"gopkg.in/yaml.v3"
)

// RulesVariable is the managed variable that holds the access rules.
const RulesVariable = "authelia_access_control_rules"

// panelSettings are the managed variables of what the panel's Authelia page
// saves straight into configuration.yml, with their place in that file. They
// must stay the ones configuration.yml.j2 only quotes or prints as numbers:
// the file is writable by the Authelia container.
var panelSettings = []struct {
	name  string
	path  []any
	valid func(any) bool
}{
	{"authelia_log_level", []any{"log", "level"}, isText},
	{"authelia_session_name", []any{"session", "name"}, isText},
	{"authelia_session_same_site", []any{"session", "same_site"}, isText},
	{"authelia_session_expiration", []any{"session", "expiration"}, isDuration},
	{"authelia_session_inactivity", []any{"session", "inactivity"}, isDuration},
	{"authelia_session_remember_me", []any{"session", "remember_me"}, isDuration},
	{"authelia_cookie_domain", []any{"session", "cookies", 0, "domain"}, isText},
	{"authelia_portal_url", []any{"session", "cookies", 0, "authelia_url"}, isText},
	{"authelia_default_redirection_url", []any{"session", "cookies", 0, "default_redirection_url"}, isText},
	{"authelia_regulation_modes", []any{"regulation", "modes"}, isTextList},
	{"authelia_regulation_max_retries", []any{"regulation", "max_retries"}, isInteger},
	{"authelia_regulation_find_time", []any{"regulation", "find_time"}, isDuration},
	{"authelia_regulation_ban_time", []any{"regulation", "ban_time"}, isDuration},
	{"authelia_totp_issuer", []any{"totp", "issuer"}, isText},
	{"authelia_totp_period", []any{"totp", "period"}, isInteger},
	{"authelia_totp_skew", []any{"totp", "skew"}, isInteger},
}

func isText(v any) bool {
	_, ok := v.(string)
	return ok && rejectUnsafeValues(v, false) == nil
}

func isInteger(v any) bool {
	switch v.(type) {
	case int, int64:
		return true
	}
	return false
}

func isDuration(v any) bool { return isText(v) || isInteger(v) }

func isTextList(v any) bool {
	list, ok := v.([]any)
	if !ok {
		return false
	}
	for _, item := range list {
		if !isText(item) {
			return false
		}
	}
	return true
}

// RuntimeVariables reads the live configuration.yml and returns, under their
// managed names, the access rules and settings the panel owns. A value that is
// missing or invalid is left out, so the managed one stays; so do nonempty
// managed rules when the live list is empty.
func RuntimeVariables(path string, managedRules any) *pyyaml.Map {
	variables := pyyaml.NewMap()
	raw, err := hostfile.ReadRegular(path, 2*1024*1024)
	if err != nil {
		return variables
	}
	data, aliases, err := pyyaml.LoadAliases(raw)
	if err != nil || aliases || configMapping(raw) == nil {
		return variables
	}
	config, _ := data.(*pyyaml.Map)
	if config == nil {
		return variables
	}
	if rules, ok := runtimeAccessRules(config, managedRules); ok {
		variables.Set(RulesVariable, rules)
	}
	for _, setting := range panelSettings {
		if value := nestedValue(config, setting.path); value != nil && setting.valid(value) {
			variables.Set(setting.name, value)
		}
	}
	return variables
}

func nestedValue(value any, path []any) any {
	for _, key := range path {
		switch node := value.(type) {
		case *pyyaml.Map:
			value = node.Value(key)
		case []any:
			index, ok := key.(int)
			if !ok || index >= len(node) {
				return nil
			}
			value = node[index]
		default:
			return nil
		}
	}
	return value
}

func runtimeAccessRules(config *pyyaml.Map, managed any) ([]any, bool) {
	access, _ := config.Value("access_control").(*pyyaml.Map)
	if access == nil {
		return nil, false
	}
	rules, ok := access.Value("rules").([]any)
	if !ok || (len(rules) == 0 && truthy(managed)) {
		return nil, false
	}
	for _, rule := range rules {
		if _, ok := rule.(*pyyaml.Map); !ok {
			return nil, false
		}
	}
	if ValidateAccessRuleValues(rules) != nil {
		return nil, false
	}
	return rules, true
}

// EquivalentConfig compares what Authelia reads, keeping the order of rules
// and other lists and distinguishing scalar types.
func EquivalentConfig(current, rendered []byte) bool {
	a := configMapping(current)
	return a != nil && reflect.DeepEqual(a, configMapping(rendered))
}

func configMapping(raw []byte) map[string]any {
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	var config map[string]any
	if err := decoder.Decode(&config); err != nil {
		return nil
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return nil
	}
	return config
}
