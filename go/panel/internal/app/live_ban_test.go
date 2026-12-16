package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBanAddressAdminAllowlistCheckedBeforeGlobalWhitelistAndFallsBackToVars(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "haproxy.cfg")
	wlPath := filepath.Join(dir, "whitelist.ip")
	stateVars := filepath.Join(dir, "last_applied_vars.yml")
	if err := os.WriteFile(cfgPath, []byte("# guardd-ban-exempt allow-list admin-list\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wlPath, []byte("203.0.113.10\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stateVars, []byte("admin_allowed_ips:\n  - 203.0.113.10/32\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	deps := &Deps{
		WhitelistGlobalFile: wlPath,
		// Missing/unreadable admin.allow simulates 0640 root:haproxy in container.
		AdminAllowlistFile: filepath.Join(dir, "unreadable-admin.allow"),
	}
	deps.HAProxyCfgPath = cfgPath
	deps.StateVars = stateVars

	res, err := deps.banAddress("203.0.113.10", "", true)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res == nil || !strings.Contains(res.Error, "admin allow list") {
		t.Fatalf("expected admin allow-list refusal, got %+v", res)
	}
	if res.AllowListed {
		t.Fatalf("should not prompt to drop global whitelist when admin allow list blocks ban: %+v", res)
	}
	raw, err := os.ReadFile(wlPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "203.0.113.10") {
		t.Fatalf("whitelist.ip was modified even though admin allow list refused ban: %q", string(raw))
	}
}
