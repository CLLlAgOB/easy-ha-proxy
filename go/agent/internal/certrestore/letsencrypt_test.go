package certrestore

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenewalPolicy(t *testing.T) {
	const root = "/etc/letsencrypt"
	const standalone = "version = 5.5.0\narchive_dir = /etc/letsencrypt/archive/example.test\n" +
		"privkey = /etc/letsencrypt/live/example.test/privkey.pem\n[renewalparams]\nauthenticator = standalone\n"
	const profile = "[renewalparams]\nauthenticator = dns-cloudflare\ndns_cloudflare_credentials = "
	for _, data := range []string{standalone + "[[webroot_map]]\n\n[acme_renewal_info]\nari_retry_after = 2026-12-18T16:01:00.123456\n", standalone + "http01_address = 0.0.0.0\nhttp01_port = 8000\nautorenew = False\n", standalone + "server = https://acme-v02.api.letsencrypt.org/directory\n", profile + DefaultDNSCredentialsDir + "/operator.ini\n"} {
		if !SafeRenewal([]byte(data), root, DefaultDNSCredentialsDir, "example.test") {
			t.Errorf("refused supported renewal config %q", data)
		}
	}
	for _, data := range []string{
		standalone + "# line\r\n",
		standalone + "# line\u2028",
		standalone + "# line\xff",
		standalone + "server = https://acme.example.test/directory\n",
		standalone + "manual-auth-hook = disabled\n",
		strings.Replace(standalone, "= standalone", "= webroot", 1),
		standalone + "[[webroot_map]]\nexample.test = /unmanaged\n",
		strings.Replace(standalone, "live/example.test", "live/other.test", 1),
		profile + "/unmanaged/credentials.ini\n",
	} {
		if SafeRenewal([]byte(data), root, DefaultDNSCredentialsDir, "example.test") {
			t.Errorf("accepted unsupported renewal config %q", data)
		}
	}
}

func TestDNSBindingPolicy(t *testing.T) {
	rel := []string{DNSBindingsDir, "example.test.json"}
	if !AllowedLEPath(rel) || AllowedLEPath([]string{DNSBindingsDir, ".hidden.json"}) || AllowedLEPath([]string{DNSBindingsDir, "a", "b.json"}) || AllowedLEPath([]string{DNSBindingsDir, "a.sh"}) {
		t.Fatal("wrong binding paths accepted")
	}
	for data, want := range map[string]bool{
		`{"profile": "aws-main"}`: true, `{"profile": "../aws"}`: false, `{"profile": "AWS"}`: false, `{"profile": ""}`: false,
		`{"profile": 1}`: false, `{}`: false, `[]`: false, `{"profile": "aws", "env": "x"}`: false, `{"profile": "aws"} x`: false,
	} {
		if got := SafeLEFile(rel, []byte(data), "/etc/letsencrypt", DefaultDNSCredentialsDir); got != want {
			t.Errorf("%s: %v", data, got)
		}
	}
	if SafeLEFile([]string{"renewal", "example.test.conf"}, []byte("[renewalparams]\nauthenticator = manual\n"), "/etc/letsencrypt", DefaultDNSCredentialsDir) {
		t.Error("accepted an unsafe renewal")
	}
}

func TestRelinkUsesTheNewestMatchingVersion(t *testing.T) {
	root := t.TempDir()
	put := func(name, data string) {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, kind := range liveKinds {
		put("live/example.test/"+kind+".pem", kind+" ten")
		for version, data := range map[string]string{"2": " two", "9": " ten", "10": " ten", "11": " ten"} {
			put("archive/example.test/"+kind+version+".pem", kind+data)
		}
	}
	put("archive/example.test/privkey11.pem", "another key")
	if broken := RelinkLive(root, []string{"example.test"}); len(broken) != 0 {
		t.Fatalf("broken: %v", broken)
	}
	for _, kind := range liveKinds {
		if got, _ := os.Readlink(filepath.Join(root, "live/example.test", kind+".pem")); got != "../../archive/example.test/"+kind+"10.pem" {
			t.Fatalf("%s -> %q", kind, got)
		}
	}
}

func TestRestorePreservesCertbotLiveLink(t *testing.T) {
	root := t.TempDir()
	rel := []string{"live", "example.test", "privkey.pem"}
	live := filepath.Join(append([]string{root}, rel...)...)
	if err := os.MkdirAll(filepath.Dir(live), 0o700); err != nil {
		t.Fatal(err)
	}
	const link = "../../archive/example.test/privkey2.pem"
	if err := os.Symlink(link, live); err != nil {
		t.Fatal(err)
	}
	if err := WriteLEFile(root, rel, []byte("restored")); err != nil {
		t.Fatal(err)
	}
	if got, err := os.Readlink(live); err != nil || got != link {
		t.Fatalf("link = %q, %v", got, err)
	}
	if got, err := os.ReadFile(live); err != nil || string(got) != "restored" {
		t.Fatalf("certificate = %q, %v", got, err)
	}
	if err := os.Remove(live); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../archive/other.test/privkey2.pem", live); err != nil {
		t.Fatal(err)
	}
	if err := WriteLEFile(root, rel, []byte("refused")); err == nil {
		t.Fatal("accepted a cross-lineage link")
	}
}
