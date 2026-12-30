package backendsets

import (
	"strings"
	"testing"

	"easy-ha-proxy/panel/shared/pycompat"
	"easy-ha-proxy/panel/shared/pyyaml"
)

func yamlMap(t *testing.T, text string) *pycompat.Map {
	t.Helper()
	v, err := pyyaml.Load([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	m, ok := pycompat.AsMap(v)
	if !ok {
		t.Fatalf("not a mapping: %q", text)
	}
	return m
}

const (
	goodSet = "backend_presets:\n- {name: office, id: 0123456789ab, servers: [{host: 192.0.2.5}]}\n"
	badSet  = "backend_presets:\n- {name: office, id: 0123456789ab, servers: [192.0.2.6]}\n"
)

func TestAHandWrittenBackendSetIsCheckedOnlyWhenItChanges(t *testing.T) {
	for _, tc := range []struct {
		name, before, after string
		ok                  bool
	}{
		{"a good set", "{}", goodSet, true},
		{"an address without host:", "{}", badSet, false},
		{"not a list", goodSet, "backend_presets: office\n", false},
		{"an old bad set beside another change", badSet, badSet + "x: 1\n", true},
		{"a bad set beside an old bad one", badSet, badSet + "- {name: lab, servers: []}\n", false},
		{"the sets removed", goodSet, "x: 1\n", true},
	} {
		if err := CheckChanged(yamlMap(t, tc.before), yamlMap(t, tc.after)); (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

func TestABadStoredSetIsAnErrorForItsUsers(t *testing.T) {
	sets := FromVars(yamlMap(t, badSet))
	for name, apply := range map[string]func(*pycompat.Map, []*pycompat.Map) error{"site": ApplyToSite, "tcp": ApplyToTCP, "udp": ApplyToUDP} {
		entry := pycompat.NewMap("name", "x", PresetField, "office", PortField, int64(80), "backend_port", int64(80))
		if err := apply(entry, sets); err == nil || !strings.Contains(err.Error(), "backend set") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAnEntryFromTheTrashTakesItsSetAsItIsNow(t *testing.T) {
	entry := func() *pycompat.Map {
		return pycompat.NewMap("name", "x", PresetField, "old name", IDField, "0123456789ab", PortField, int64(80),
			"servers", []any{pycompat.NewMap("host", "192.0.2.1", "port", int64(80))})
	}
	refresh := func(vars string) (*pycompat.Map, string) {
		sets := FromVars(yamlMap(t, vars))
		return Refresh(entry(), sets, func(e *pycompat.Map) error { return ApplyToTCP(e, sets) })
	}
	host := func(e *pycompat.Map) any {
		servers, _ := pycompat.AsList(e.Value("servers"))
		return pycompat.Get(servers[0], "host")
	}
	got, warning := refresh(goodSet)
	if host(got) != "192.0.2.5" || got.Value(PresetField) != "office" || warning != "" {
		t.Errorf("renamed and changed set: %v, %q", got, warning)
	}
	for _, vars := range []string{"{}", badSet} {
		got, warning = refresh(vars)
		if host(got) != "192.0.2.1" || got.Value(PresetField) != nil || got.Value(IDField) != nil || got.Value(PortField) != nil || warning == "" {
			t.Errorf("%s: %v, %q", vars, got, warning)
		}
	}
}
