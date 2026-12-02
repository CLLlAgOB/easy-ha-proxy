package app

import (
	"easy-ha-proxy/panel/internal/haproxy"
	"easy-ha-proxy/panel/internal/pycompat"
	websites "easy-ha-proxy/panel/internal/sites"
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
			return testDeps.sitesService().AddSiteMinimal(testDeps.NewOp(), taken, taken, "192.0.2.1", int64(80), pycompat.NewMap("alt_names", pycompat.StrList(alias)))
		}},
		{"restored from the trash", "", func() (bool, string) {
			ok, msg, _ := testDeps.sitesService().RestoreSite(testDeps.NewOp(), pycompat.NewMap("name", taken, "domain", taken, "alt_names", pycompat.StrList(alias),
				"backend_ip", "192.0.2.1", "backend_port", int64(80), "paused", true), nil)
			return ok, msg
		}},
		{"renamed in the raw entry", existing("old.example.test"), func() (bool, string) {
			return testDeps.sitesService().SaveSiteRaw(testDeps.NewOp(), "site", pycompat.NewMap("name", "site", "domain", taken, "alt_names", pycompat.StrList(alias),
				"backend_ip", "192.0.2.1", "backend_port", int64(80)))
		}},
		{"renamed in the editor", existing("old.example.test"), func() (bool, string) {
			_, raw, _, err := testDeps.sitesService().SiteRawAndEffective("site")
			if err != nil {
				return false, err.Error()
			}
			ok, msg, err := testDeps.sitesService().SaveSiteFromJSON(testDeps.NewOp(), pycompat.NewMap("name", "site", "domain", taken, "alt_names", pycompat.StrList(alias),
				"backend_ip", "192.0.2.1", "backend_port", int64(80)), "site", haproxy.EntryRevision(raw))
			if err != nil {
				return false, err.Error()
			}
			return ok, msg
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			base, cfg, web, tcp, udp := testDeps.BaseDir, testDeps.ConfigYAML, testDeps.WebsitesYAML, testDeps.TCPYAML, testDeps.UDPYAML
			t.Cleanup(func() {
				testDeps.BaseDir, testDeps.ConfigYAML, testDeps.WebsitesYAML, testDeps.TCPYAML, testDeps.UDPYAML = base, cfg, web, tcp, udp
			})
			config := filepath.Join(dir, "config")
			testDeps.BaseDir, testDeps.ConfigYAML, testDeps.WebsitesYAML = dir, filepath.Join(config, "vars.yml"), filepath.Join(config, "websites.yml")
			testDeps.TCPYAML, testDeps.UDPYAML = filepath.Join(config, "tcp.yml"), filepath.Join(config, "udp.yml")
			if err := os.MkdirAll(config, 0o755); err != nil {
				t.Fatal(err)
			}
			sites := "sites: []\n"
			if tc.sites != "" {
				sites = "sites:\n" + tc.sites
			}
			for path, text := range map[string]string{
				testDeps.ConfigYAML:   "root_domain: example.test\nsite_defaults: {}\n",
				testDeps.WebsitesYAML: sites + "disabled_site_certificates: [" + taken + ", " + alias + ", " + other + "]\n",
			} {
				if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if ok, msg := tc.save(); !ok {
				t.Fatal(msg)
			}
			data, err := haproxy.LoadYAML(testDeps.WebsitesYAML)
			if err != nil {
				t.Fatal(err)
			}
			left, _ := pycompat.AsList(data.Value(websites.DisabledSiteCertificatesKey))
			if len(left) != 1 || left[0] != other {
				t.Fatalf("the list should keep only the site that is still deleted: %v", left)
			}
		})
	}
}
