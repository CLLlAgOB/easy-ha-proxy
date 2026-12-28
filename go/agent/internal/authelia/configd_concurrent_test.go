package authelia

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An update can replace configuration.yml while configd validates its own
// copy. The save must build on the new file, not put the old one back.
func TestConfigdSaveKeepsAFileReplacedDuringValidation(t *testing.T) {
	for _, tc := range []struct{ name, request, want string }{
		{"rules", `{"action":"rules_set","rules_yaml":"- domain: b.example.com\n  policy: two_factor\n","expected_revision":"REV"}`, "policy: two_factor"},
		{"settings", `{"action":"settings_update","config":{"session":{"expiration":"15m"}}}`, "expiration: 15m"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := newTestConfigd(t)
			got, err := c.HandleRequest(req(t, `{"action":"rules_get"}`), 0)
			if err != nil {
				t.Fatal(err)
			}
			old := syncTempFile
			t.Cleanup(func() { syncTempFile = old })
			replaced := false
			syncTempFile = func(f *os.File) error {
				if !replaced {
					replaced = true
					raw, err := os.ReadFile(c.Opts.ConfigFile)
					if err != nil {
						return err
					}
					if err := os.WriteFile(c.Opts.ConfigFile, []byte(strings.Replace(string(raw), "theme: light", "theme: dark", 1)), 0o640); err != nil {
						return err
					}
				}
				return old(f)
			}
			resp, err := c.HandleRequest(req(t, strings.Replace(tc.request, "REV", got["revision"].(string), 1)), 0)
			if err != nil || resp["ok"] != true {
				t.Fatalf("save: %v %v", resp, err)
			}
			raw, _ := os.ReadFile(c.Opts.ConfigFile)
			if !strings.Contains(string(raw), "theme: dark") || !strings.Contains(string(raw), tc.want) {
				t.Errorf("one of the two changes is lost:\n%s", raw)
			}
		})
	}
}

// Rules that changed meanwhile are a conflict for the person editing them.
func TestConfigdRulesReplacedDuringValidationAreAConflict(t *testing.T) {
	c, _ := newTestConfigd(t)
	got, _ := c.HandleRequest(req(t, `{"action":"rules_get"}`), 0)
	old := syncTempFile
	t.Cleanup(func() { syncTempFile = old })
	syncTempFile = func(f *os.File) error {
		raw, _ := os.ReadFile(c.Opts.ConfigFile)
		_ = os.WriteFile(c.Opts.ConfigFile, []byte(strings.Replace(string(raw), "one_factor", "deny", 1)), 0o640)
		return old(f)
	}
	resp, _ := c.HandleRequest(req(t, `{"action":"rules_set","rules_yaml":"[]","expected_revision":"`+got["revision"].(string)+`"}`), 0)
	if resp["conflict"] != true {
		t.Fatalf("a newer rule list was overwritten: %v", resp)
	}
}

// replaceDuringValidation changes the file on every attempt of a save.
func replaceDuringValidation(t *testing.T, c *Configd, change func(string) string) {
	t.Helper()
	old := syncTempFile
	t.Cleanup(func() { syncTempFile = old })
	syncTempFile = func(f *os.File) error {
		raw, err := os.ReadFile(c.Opts.ConfigFile)
		if err != nil {
			return err
		}
		if err := os.WriteFile(c.Opts.ConfigFile, []byte(change(string(raw))), 0o640); err != nil {
			return err
		}
		return old(f)
	}
}

// The settings page sends every sign-in cookie as it read them: after a domain
// migration they would bring the old domain back.
func TestConfigdSettingsDoNotRestoreReplacedCookies(t *testing.T) {
	c, _ := newTestConfigd(t)
	set := func(domain string) string {
		return `{"action":"settings_update","config":{"session":{"cookies":[{"domain":"` + domain + `","authelia_url":"https://aut.` + domain + `"}]}}}`
	}
	if resp, err := c.HandleRequest(req(t, set("old.example.com")), 0); err != nil || resp["ok"] != true {
		t.Fatalf("fixture: %v %v", resp, err)
	}
	replaceDuringValidation(t, c, func(s string) string { return strings.ReplaceAll(s, "old.example.com", "new.example.com") })
	resp, err := c.HandleRequest(req(t, set("old.example.com")), 0)
	if err != nil || resp["ok"] != false || resp["conflict"] != true {
		t.Errorf("reply: %v %v", resp, err)
	}
	if raw, _ := os.ReadFile(c.Opts.ConfigFile); strings.Contains(string(raw), "old.example.com") || !strings.Contains(string(raw), "aut.new.example.com") {
		t.Errorf("the replaced cookies came back:\n%s", raw)
	}
}

// A file replaced on every attempt is left as it is, and the save says so.
func TestConfigdSaveGivesUpOnAFileThatKeepsChanging(t *testing.T) {
	c, _ := newTestConfigd(t)
	attempts := 0
	replaceDuringValidation(t, c, func(s string) string { attempts++; return s + "# replaced\n" })
	resp, err := c.HandleRequest(req(t, `{"action":"settings_update","config":{"session":{"expiration":"15m"}}}`), 0)
	if err != nil || resp["ok"] != false || !strings.Contains(resp["error"].(string), "was replaced while it was being saved") {
		t.Errorf("reply: %v %v", resp, err)
	}
	raw, _ := os.ReadFile(c.Opts.ConfigFile)
	if attempts != 3 || strings.Count(string(raw), "# replaced") != 3 || strings.Contains(string(raw), "expiration: 15m") {
		t.Errorf("%d attempts left:\n%s", attempts, raw)
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(c.Opts.ConfigFile), ".configuration.*")); len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}
}
