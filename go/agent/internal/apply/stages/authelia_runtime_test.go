package stages

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"easy-ha-proxy/panel/shared/pyyaml"
	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/apply/engine"
)

// The panel can save rules and settings while an update runs, after the
// installer copied them into the managed files.
func TestAutheliaStageKeepsWhatThePanelSavedDuringTheRun(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode engine.Mode
		use  bool
		want bool
	}{
		{"update", engine.Apply, true, true},
		{"plan", engine.Plan, true, true},
		{"restore or migration", engine.Apply, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "opt/authelia")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			sys := &engine.System{Root: root,
				LookupUser:  func(string) (int, error) { return os.Getuid(), nil },
				LookupGroup: func(string) (int, error) { return os.Getgid(), nil },
				Exec:        func(string, ...string) (string, int, error) { return "", 0, nil }}
			rule := pyyaml.NewMap()
			rule.Set("domain", "app.example.test")
			rule.Set("policy", "one_factor")
			step := func(use bool) []engine.Step {
				b := &Builder{Set: mustSetWith(t, repoRoot(t), parts["authelia/install"], map[string]any{
					"authelia_enabled": true, "root_domain": "example.test", "sites": []any{},
					"authelia_default_policy": "deny",
					"authelia_session_secret": "s", "authelia_storage_key": "k", "authelia_jwt_secret": "j",
					"authelia_server_address": "tcp://0.0.0.0:9091", "authelia_storage_local_path": "/config/db.sqlite3",
					"authelia_password_algorithm": "argon2id", "authelia_notifier_type": "filesystem",
					"authelia_notifier_filesystem_filename": "/config/n.txt",
					"authelia_totp_issuer":                  "example.test", "authelia_totp_period": 30, "authelia_totp_skew": 1,
				}), Sys: sys, Shared: map[string]any{}, RoleDir: filepath.Join(repoRoot(t), "ansible/roles/authelia")}
				b.Set.SetFact("authelia_access_control_rules", []any{rule})
				b.Set.SetFact("authelia_use_runtime_settings", use)
				return pick(t, autheliaConfig(b, "install"), "Deploy Authelia configuration")
			}
			if err := engine.NewRun(engine.Apply, sys, nil).Do("authelia", step(false)); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "configuration.yml")
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			saved := strings.Replace(string(raw), "policy: one_factor", "policy: two_factor", 1)
			saved = strings.Replace(saved, `ban_time: "12h"`, `ban_time: "{{ 7 * 7 }}h"`, 1) // never a template, never taken
			saved = strings.Replace(saved, "max_retries: 3", "max_retries: 2", 1)
			saved = strings.Replace(saved, `expiration: "1h"`, `expiration: "10m"`, 1)
			if strings.Count(saved, "two_factor") != 1 || !strings.Contains(saved, "max_retries: 2") ||
				!strings.Contains(saved, `"10m"`) || !strings.Contains(saved, "7 * 7") {
				t.Fatalf("fixture:\n%s", saved)
			}
			if err := os.WriteFile(path, []byte(saved), 0o640); err != nil {
				t.Fatal(err)
			}

			engine.RenderDir = t.TempDir()
			t.Cleanup(func() { engine.RenderDir = "" })
			if err := engine.NewRun(tc.mode, sys, nil).Do("authelia", step(tc.use)); err != nil {
				t.Fatal(err)
			}
			raw, err = os.ReadFile(filepath.Join(engine.RenderDir, "opt_authelia_configuration.yml"))
			if err != nil {
				t.Fatal(err)
			}
			text := string(raw)
			for _, value := range []string{"two_factor", "max_retries: 2", `expiration: "10m"`} {
				if strings.Contains(text, value) != tc.want {
					t.Errorf("rendered file has %q = %v, want %v\n%s", value, !tc.want, tc.want, text)
				}
			}
			if !strings.Contains(text, `ban_time: "12h"`) {
				t.Errorf("an unsafe live value replaced the managed one:\n%s", text)
			}
		})
	}
}
