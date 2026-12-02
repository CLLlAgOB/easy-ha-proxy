package app

import (
	"easy-ha-proxy/panel/internal/proxyruntime"
	"os"
	"path/filepath"
	"testing"
)

func TestCanonicalCIDRRejectsOverbroadPrefixes(t *testing.T) {
	for _, bad := range []string{"0.0.0.0/0", "128.0.0.0/1", "10.0.0.0/7", "::/0", "2000::/3", "2001:db8::/31"} {
		if got, ok := proxyruntime.CanonicalCIDR(bad); ok {
			t.Errorf("expected %q to be rejected, got %q", bad, got)
		}
	}
	for in, want := range map[string]string{
		"10.0.0.0/8":    "10.0.0.0/8",
		"203.0.113.55":  "203.0.113.55/32",
		"2001:db8::/32": "2001:db8::/32",
		"2001:db8::1":   "2001:db8::1/128",
	} {
		if got, ok := proxyruntime.CanonicalCIDR(in); !ok || got != want {
			t.Errorf("proxyruntime.CanonicalCIDR(%q) = (%q, %v), want (%q, true)", in, got, ok, want)
		}
	}
}

// An earlier release stored networks that are too wide to be added now: they
// can be removed, and nothing else in the file changes.
func TestAllowListKeepsTooWideNetworksRemovable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "whitelist")
	const before = "# HAProxy whitelist\nfd00::/8\n192.0.2.0/24\n"
	if err := os.WriteFile(path, []byte(before), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		value          string
		removed, added bool
		content        string
	}{
		{"8.0.0.0/7", false, false, before},
		{"fd12:3456::/8", true, false, "# HAProxy whitelist\n192.0.2.0/24\n"}, // the same network as fd00::/8
		{"fd00::/8", false, false, "# HAProxy whitelist\n192.0.2.0/24\n"},
		{"198.51.100.7", false, true, "# HAProxy whitelist\n192.0.2.0/24\n198.51.100.7/32\n"},
		{"198.51.100.7", true, false, "# HAProxy whitelist\n192.0.2.0/24\n"},
	} {
		cidr, addable, ok := proxyruntime.ParseCIDR(step.value)
		if !ok {
			t.Fatalf("%s is not a network", step.value)
		}
		removed, added, err := proxyruntime.ToggleCIDRInFile(path, cidr, addable)
		raw, _ := os.ReadFile(path)
		if err != nil || removed != step.removed || added != step.added || string(raw) != step.content {
			t.Fatalf("%s: removed %v, added %v, %v, file %q", step.value, removed, added, err, raw)
		}
	}
}
