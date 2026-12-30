package stages

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"easy-ha-proxy/panel/shared/pyyaml"
	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/apply/engine"
)

func TestAnUpdateNamesTheSitesOfARemovedClientAuthority(t *testing.T) {
	sys := &engine.System{Root: t.TempDir(),
		LookupUser:  func(string) (int, error) { return os.Getuid(), nil },
		LookupGroup: func(string) (int, error) { return os.Getgid(), nil }}
	write := func(path, text string) {
		t.Helper()
		path = sys.Path(path)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("/ca/client-auth.json", `{"version": 1, "ids": []}`)
	write("/etc/haproxy/mtls/revoked.list", "")
	sites, err := pyyaml.Load([]byte("- {name: shop, mtls_mode: optional, mtls_ca_id: office}\n- {name: wiki, mtls_mode: required, mtls_ca_id: office}\n" +
		"- {name: blog, mtls_mode: disabled, mtls_ca_id: office}\n- {name: plain}\n"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &haproxyClientAuthConfig{
		File:   &engine.File{Path: "/etc/haproxy/haproxy.cfg", Content: []byte("# new\n"), Mode: 0o640},
		caRoot: "/ca", mtlsDir: "/etc/haproxy/mtls", ids: []string{"office"}, sites: sitesByAuthority(sites),
	}
	change, err := cfg.Check(sys)
	if err != nil || !change.Needed || !strings.Contains(change.Summary, "'office'") || !strings.Contains(change.Summary, ": shop, wiki.") {
		t.Fatalf("%+v, %v", change, err)
	}
	if err := cfg.Apply(sys, change); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"haproxy.cfg", "mtls/trust-office.pem"} {
		if _, err := os.Stat(sys.Path("/etc/haproxy/" + name)); err != nil {
			t.Error(err)
		}
	}
}
