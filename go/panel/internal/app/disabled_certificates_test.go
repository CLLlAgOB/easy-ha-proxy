package app

import (
	"os"
	"path/filepath"
	"testing"
)

// A deleted site can leave its names in disabled_site_certificates. Every way
// a site takes such a name again must drop it from the list, or the site's own
// "Keep certificate" would be ignored at its next pause.
func TestASiteTakingANameAgainEndsItsDisabledCertificate(t *testing.T) {
	const taken, alias, other = "app.example.test", "www.app.example.test", "gone.example.test"
	existing := func(domain string) string {
		return "- {name: site, domain: " + domain + ", backend_ip: 192.0.2.1, backend_port: 80}\n"
	}
	for _, tc := range []struct {
		name, sites string
		save        func() (bool, string)
	}{
		{"created", "", func() (bool, string) {
			return AddSiteMinimal(NewOp(), taken, taken, "192.0.2.1", int64(80), newMap("alt_names", strList(alias)))
		}},
		{"restored from the trash", "", func() (bool, string) {
			ok, msg, _ := RestoreSite(NewOp(), newMap("name", taken, "domain", taken, "alt_names", strList(alias),
				"backend_ip", "192.0.2.1", "backend_port", int64(80), "paused", true), nil)
			return ok, msg
		}},
		{"renamed in the raw entry", existing("old.example.test"), func() (bool, string) {
			return SaveSiteRaw(NewOp(), "site", newMap("name", "site", "domain", taken, "alt_names", strList(alias),
				"backend_ip", "192.0.2.1", "backend_port", int64(80)))
		}},
		{"renamed in the editor", existing("old.example.test"), func() (bool, string) {
			_, raw, _, err := SiteRawAndEffective("site")
			if err != nil {
				return false, err.Error()
			}
			ok, msg, err := SaveSiteFromJSON(NewOp(), newMap("name", "site", "domain", taken, "alt_names", strList(alias),
				"backend_ip", "192.0.2.1", "backend_port", int64(80)), "site", EntryRevision(raw))
			if err != nil {
				return false, err.Error()
			}
			return ok, msg
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			base, cfg, web, tcp, udp := BaseDir, ConfigYAML, WebsitesYAML, TCPYAML, UDPYAML
			t.Cleanup(func() { BaseDir, ConfigYAML, WebsitesYAML, TCPYAML, UDPYAML = base, cfg, web, tcp, udp })
			config := filepath.Join(dir, "config")
			BaseDir, ConfigYAML, WebsitesYAML = dir, filepath.Join(config, "vars.yml"), filepath.Join(config, "websites.yml")
			TCPYAML, UDPYAML = filepath.Join(config, "tcp.yml"), filepath.Join(config, "udp.yml")
			if err := os.MkdirAll(config, 0o755); err != nil {
				t.Fatal(err)
			}
			sites := "sites: []\n"
			if tc.sites != "" {
				sites = "sites:\n" + tc.sites
			}
			for path, text := range map[string]string{
				ConfigYAML:   "root_domain: example.test\nsite_defaults: {}\n",
				WebsitesYAML: sites + "disabled_site_certificates: [" + taken + ", " + alias + ", " + other + "]\n",
			} {
				if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if ok, msg := tc.save(); !ok {
				t.Fatal(msg)
			}
			data, err := loadYAML(WebsitesYAML)
			if err != nil {
				t.Fatal(err)
			}
			left, _ := asList(data.Value(disabledSiteCertificatesKey))
			if len(left) != 1 || left[0] != other {
				t.Fatalf("the list should keep only the site that is still deleted: %v", left)
			}
		})
	}
}
