package authelia

import (
	"bytes"
	"io"
	"reflect"

	"easy-ha-proxy/panel/shared/pyyaml"
	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/hostfile"
	"gopkg.in/yaml.v3"
)

// RuntimeAccessRules returns the panel-owned rules that a plan or update can
// take from the live file. Keep nonempty managed rules when the live list is empty.
func RuntimeAccessRules(path string, managed any) ([]any, bool) {
	raw, err := hostfile.ReadRegular(path, 2*1024*1024)
	if err != nil {
		return nil, false
	}
	// Refuse malformed documents before taking their rules as the live input.
	if configMapping(raw) == nil {
		return nil, false
	}
	data, err := pyyaml.Load(raw)
	if err != nil {
		return nil, false
	}
	config, _ := data.(*pyyaml.Map)
	if config == nil {
		return nil, false
	}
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
