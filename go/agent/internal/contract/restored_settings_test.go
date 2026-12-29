package contract

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/cli"
	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/fullbackup"
)

// A restore over an installed gateway takes only the keys fullbackup names. A
// setting the installer writes has to be sorted here, or a restored gateway
// would silently miss it.
func TestEverySettingTheInstallerWritesIsSortedForRestore(t *testing.T) {
	hostOwned := map[string]bool{
		"admin_ips_file": true, "haproxy_admin_debug_routes": true, "haproxy_admin_image": true, "haproxy_certs_dir": true,
		"haproxy_socket": true, "haproxy_socket_group": true, "mail_smtp_tls_trust_file": true,
		"authelia_log_file_path": true, "authelia_notifier_filesystem_filename": true, "authelia_server_address": true,
		"authelia_storage_local_path": true, "authelia_users_file_path": true,
	}
	written := regexp.MustCompile(`(?:\b(?:variables|authelia|secretValues|secretsData)\.Set\(|SetMigrationValue\((?:variables|authelia), )"([a-z0-9_]+)"`)
	found := 0
	for _, name := range []string{"wizard.go", "domain.go", "config.go", "legacy_config.go"} {
		raw, err := os.ReadFile(filepath.Join("..", "cli", name))
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range written.FindAllStringSubmatch(string(raw), -1) {
			found++
			if fullbackup.GatewaySettings[m[1]] == hostOwned[m[1]] {
				t.Errorf("%s writes %s: name it in fullbackup.GatewaySettings, or here when it belongs to the host", name, m[1])
			}
		}
	}
	if found < 60 {
		t.Fatalf("only %d settings found", found)
	}
	for key := range cli.RuntimeHAProxyVarKeys {
		if !fullbackup.GatewaySettings[key] {
			t.Errorf("%s is the panel's setting and is not restored", key)
		}
	}
	raw, err := os.ReadFile(filepath.Join("..", "authelia", "runtime_config.go"))
	if err != nil {
		t.Fatal(err)
	}
	synced := regexp.MustCompile(`(?m)^\t\{"(authelia_[a-z_]+)", \[\]any\{`).FindAllStringSubmatch(string(raw), -1)
	if len(synced) < 16 {
		t.Fatalf("only %d Authelia settings of the panel found", len(synced))
	}
	for _, m := range append(synced, []string{"", "authelia_access_control_rules"}) {
		if !fullbackup.GatewaySettings[m[1]] {
			t.Errorf("%s is the panel's Authelia setting and is not restored", m[1])
		}
	}
	unsafe := regexp.MustCompile(`^native_|_(image|bin|dir|path|file|socket|group|uid|gid|user_id|container_name|url)$`)
	for key := range fullbackup.GatewaySettings {
		if unsafe.MatchString(key) && key != "authelia_portal_url" && key != "authelia_default_redirection_url" {
			t.Errorf("%s belongs to the host", key)
		}
	}
}
