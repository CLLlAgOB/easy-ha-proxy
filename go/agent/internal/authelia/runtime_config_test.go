package authelia

import (
	"os"
	"path/filepath"
	"testing"

	"easy-ha-proxy/panel/shared/pyyaml"
)

func TestEquivalentConfigRecognizesFormattingOnly(t *testing.T) {
	current := []byte(`access_control:
  default_policy: deny
  rules:
  - domain: secure.example.test
    policy: one_factor
  - domain: secure.example.test
    policy: deny
enabled: true
`)
	reordered := []byte(`enabled: true
access_control:
  rules: [{policy: one_factor, domain: secure.example.test}, {policy: deny, domain: secure.example.test}]
  default_policy: "deny"
`)
	if !EquivalentConfig(current, reordered) {
		t.Fatal("equivalent live and rendered configuration caused drift")
	}
	for _, different := range []string{
		"enabled: true\naccess_control: {default_policy: deny, rules: [{policy: deny, domain: secure.example.test}, {policy: one_factor, domain: secure.example.test}]}",
		"enabled: 'true'\naccess_control: {default_policy: deny, rules: [{policy: one_factor, domain: secure.example.test}, {policy: deny, domain: secure.example.test}]}",
		string(current) + "enabled: true\n",
		string(current) + "---\nenabled: true\n",
	} {
		if EquivalentConfig(current, []byte(different)) {
			t.Fatalf("configuration differences or errors were ignored: %s", different)
		}
	}
}

func TestRuntimeVariablesPreserveLiveRuleOrderAndRejectInvalidRules(t *testing.T) {
	path := filepath.Join(t.TempDir(), "configuration.yml")
	existing := []any{pyyaml.NewMap()}
	for _, test := range []struct {
		name, yaml string
		managed    any
		good       bool
	}{
		{"live ordered rules", "access_control: {rules: [{policy: one_factor}, {policy: deny}]}\n", existing, true},
		{"invalid rule", "access_control: {rules: [one_factor]}\n", existing, false},
		{"duplicate rules key", "access_control: {rules: [], rules: [{policy: deny}]}\n", existing, false},
		{"empty runtime with managed rules", "access_control: {rules: []}\n", existing, false},
		{"empty runtime and managed rules", "access_control: {rules: []}\n", nil, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(test.yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			value, ok := RuntimeVariables(path, test.managed).Get(RulesVariable)
			rules, _ := value.([]any)
			if ok != test.good {
				t.Fatalf("read returned ok=%v, want %v", ok, test.good)
			}
			if len(rules) == 2 && rules[0].(*pyyaml.Map).Value("policy") != "one_factor" {
				t.Fatalf("unexpected rule order: %v", rules)
			}
		})
	}
}
