package fullbackup

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestImportedCertbotDataExcludesLocalSettings(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "payload.tar.gz")
	renewal := "etc/letsencrypt/renewal/example.test.conf"
	writeTar(t, archive, []tarEntry{
		file("etc/letsencrypt/cli.ini", "local setting"),
		file(renewal, "cert = /etc/letsencrypt/live/example.test/cert.pem\n[renewalparams]\nauthenticator = standalone\n"),
	})
	for _, selectMembers := range []func(string) ([]string, error){candidatePayloadMembers, configScopeMembers} {
		members, err := selectMembers(archive)
		if err != nil || !reflect.DeepEqual(members, []string{renewal}) {
			t.Fatalf("selected %v, error %v", members, err)
		}
	}
	writeTar(t, archive, []tarEntry{file(renewal, "[renewalparams]\nauthenticator = standalone\ndeploy_hook = placeholder\n")})
	for _, selectMembers := range []func(string) ([]string, error){candidatePayloadMembers, configScopeMembers} {
		if _, err := selectMembers(archive); err == nil {
			t.Fatal("import accepted a renewal with a hook")
		}
	}
}

func TestImportedCertbotRenewalHonorsConfiguredDNSCredentialsDir(t *testing.T) {
	tmp := t.TempDir()
	dnsDir := filepath.Join(tmp, "dns-custom")
	archive := filepath.Join(tmp, "payload.tar.gz")
	renewal := "etc/letsencrypt/renewal/example.test.conf"
	content := "cert = /etc/letsencrypt/live/example.test/cert.pem\n[renewalparams]\nauthenticator = dns-cloudflare\ndns_cloudflare_credentials = " + filepath.Join(dnsDir, "prod.ini") + "\n"
	writeTar(t, archive, []tarEntry{file(renewal, content)})

	// Host managed vars.yml override.
	cfgDir := filepath.Join(tmp, "etc-managed")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "vars.yml"), []byte("dns_credentials_dir: "+dnsDir+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("EASY_HA_PROXY_CONFIG_DIR", cfgDir)
	t.Setenv("HAPROXY_DNS_CREDENTIALS_DIR", "")
	for _, selectMembers := range []func(string) ([]string, error){candidatePayloadMembers, configScopeMembers} {
		members, err := selectMembers(archive)
		if err != nil || !reflect.DeepEqual(members, []string{renewal}) {
			t.Fatalf("vars.yml dns_credentials_dir rejected valid renewal: %v, %v", members, err)
		}
	}

	// Environment override takes precedence over vars.yml.
	envDNSDir := filepath.Join(tmp, "dns-env")
	t.Setenv("HAPROXY_DNS_CREDENTIALS_DIR", envDNSDir)
	for _, selectMembers := range []func(string) ([]string, error){candidatePayloadMembers, configScopeMembers} {
		if _, err := selectMembers(archive); err == nil {
			t.Fatal("accepted renewal outside HAPROXY_DNS_CREDENTIALS_DIR")
		}
	}
	envContent := "cert = /etc/letsencrypt/live/example.test/cert.pem\n[renewalparams]\nauthenticator = dns-cloudflare\ndns_cloudflare_credentials = " + filepath.Join(envDNSDir, "prod.ini") + "\n"
	writeTar(t, archive, []tarEntry{file(renewal, envContent)})
	for _, selectMembers := range []func(string) ([]string, error){candidatePayloadMembers, configScopeMembers} {
		members, err := selectMembers(archive)
		if err != nil || !reflect.DeepEqual(members, []string{renewal}) {
			t.Fatalf("env HAPROXY_DNS_CREDENTIALS_DIR rejected valid renewal: %v, %v", members, err)
		}
	}
}
