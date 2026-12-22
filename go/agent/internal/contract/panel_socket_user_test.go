package contract

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Every helper daemon that admits socket clients by SO_PEERCRED UID learns
// the panel's account from EASY_HA_PROXY_PANEL_SOCKET_USER and falls back to
// haproxyadmin. A unit that forgets the variable works on a default install
// and silently shuts the panel out wherever app_user was changed: guardd did
// exactly that when it gained the peer check.

const panelSocketUserLine = `Environment="EASY_HA_PROXY_PANEL_SOCKET_USER={{ app_user | default('haproxyadmin') | systemd_escape }}"`

// panelPeerUnits maps each Go package whose daemon wraps its listener in
// unixrpc.PanelListener to the unit template it runs in.
var panelPeerUnits = map[string]string{
	"alertd":   "ansible/roles/haproxy-admin/templates/easy-ha-proxy-alertd.service.j2",
	"certd":    "ansible/roles/haproxy-admin/templates/haproxy-certd.service.j2",
	"controld": "ansible/roles/haproxy-admin/templates/haproxy-controld.service.j2",
	"healthd":  "ansible/roles/haproxy-admin/templates/haproxy-healthd.service.j2",
	"metricsd": "ansible/roles/haproxy-admin/templates/easy-ha-proxy-metricsd.service.j2",
	"authelia": "", // three daemons, three units: listed below
}

var autheliaPeerUnits = []string{
	"ansible/roles/authelia/templates/authelia-bansd.service.j2",
	"ansible/roles/authelia/templates/authelia-configd.service.j2",
	"ansible/roles/authelia/templates/authelia-usersd.service.j2",
}

const guarddUnit = "ansible/roles/haproxy-admin/templates/easy-ha-proxy-guardd.service.j2"

func packagesUsingPanelListener(t *testing.T) []string {
	t.Helper()
	root := repoRoot(t)
	entries, err := os.ReadDir(filepath.Join(root, agentInternal))
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, pkg := range entries {
		if !pkg.IsDir() || pkg.Name() == "unixrpc" {
			continue
		}
		dir := filepath.Join(root, agentInternal, pkg.Name())
		files, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			name := f.Name()
			if f.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(raw), "PanelListener(") {
				found = append(found, pkg.Name())
				break
			}
		}
	}
	return found
}

func TestEveryPeerCheckingUnitNamesThePanelAccount(t *testing.T) {
	var units []string
	packages := packagesUsingPanelListener(t)
	if len(packages) < 5 {
		t.Fatalf("found only %v using PanelListener; the scan is broken and would protect nothing", packages)
	}
	for _, pkg := range packages {
		unit, ok := panelPeerUnits[pkg]
		if !ok {
			t.Fatalf("%s checks socket peers with PanelListener; add its unit to panelPeerUnits", pkg)
		}
		if pkg == "authelia" {
			units = append(units, autheliaPeerUnits...)
		} else {
			units = append(units, unit)
		}
	}
	// guardd is Rust; it reads the same variable for the same check.
	if !strings.Contains(read(t, "rust/guardd/src/api.rs"), `"EASY_HA_PROXY_PANEL_SOCKET_USER"`) {
		t.Fatal("guardd no longer reads EASY_HA_PROXY_PANEL_SOCKET_USER; update this test")
	}
	units = append(units, guarddUnit)
	for _, unit := range units {
		if !strings.Contains(read(t, unit), panelSocketUserLine) {
			t.Errorf("%s does not pass app_user as EASY_HA_PROXY_PANEL_SOCKET_USER; with a custom app_user the panel is refused", unit)
		}
	}
}
