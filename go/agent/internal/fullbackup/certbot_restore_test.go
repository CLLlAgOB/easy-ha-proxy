package fullbackup

import (
	"archive/tar"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestImportedCertbotDataExcludesLocalSettings(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "payload.tar.gz")
	renewal := "etc/letsencrypt/renewal/example.test.conf"
	writeTar(t, archive, []tarEntry{
		file("etc/letsencrypt/cli.ini", "local setting"),
		file(renewal, "cert = /etc/letsencrypt/live/example.test/cert.pem\n[renewalparams]\nauthenticator = standalone\n"),
	})
	for _, selectMembers := range []func(string) ([]string, []string, error){candidatePayloadMembers, configScopeMembers} {
		members, _, err := selectMembers(archive)
		if err != nil || !reflect.DeepEqual(members, []string{renewal}) {
			t.Fatalf("selected %v, error %v", members, err)
		}
	}
	// What certbot, its plugins and editors leave there does not refuse the
	// whole backup; only the file itself stays out, a hook above all.
	const plain = "[renewalparams]\nauthenticator = standalone\n"
	for name, content := range map[string]string{
		"etc/letsencrypt/.updated-options-ssl-nginx-conf-digest.txt": "digest",
		"etc/letsencrypt/renewal/example.test.conf.bak":              plain,
		"etc/letsencrypt/renewal/hook.example.test.conf":             plain + "deploy_hook = placeholder\n",
		"etc/letsencrypt/renewal/old.example.test.conf":              plain + "renew_hook = placeholder\n",
		"etc/letsencrypt/renewal/nginx.example.test.conf":            "[renewalparams]\nauthenticator = nginx\n",
		"etc/letsencrypt/renewal/empty.example.test.conf":            "",
	} {
		writeTar(t, archive, []tarEntry{file(renewal, plain), file(name, content)})
		for _, selectMembers := range []func(string) ([]string, []string, error){candidatePayloadMembers, configScopeMembers} {
			members, leftOut, err := selectMembers(archive)
			if err != nil || !reflect.DeepEqual(members, []string{renewal}) || !reflect.DeepEqual(leftOut, []string{"/" + name}) {
				t.Errorf("%s: selected %v, left out %v, error %v", name, members, leftOut, err)
			}
		}
		var leftOut []string
		output := captureStdout(t, func() { leftOut, _, _ = restoreForecast(archive) })
		if len(leftOut) != 1 || !strings.Contains(output, "/"+name) {
			t.Errorf("%s: forecast %v, %q", name, leftOut, output)
		}
	}
	writeTar(t, archive, []tarEntry{file(renewal, plain+"renew_before_expiry = 30 days\npreferred_chain = ISRG Root X1\n")})
	if members, leftOut, err := candidatePayloadMembers(archive); err != nil || len(members) != 1 || len(leftOut) != 0 {
		t.Fatalf("harmless settings: %v %v %v", members, leftOut, err)
	}
	writeTar(t, archive, []tarEntry{{name: "etc/letsencrypt/live/example.test/cert.pem", typ: tar.TypeSymlink, link: "../../../passwd"}})
	var problem string
	captureStdout(t, func() { _, _, problem = restoreForecast(archive) })
	if problem == "" {
		t.Fatal("a refused backup was not reported")
	}
}

func TestALongListOfLeftOutFilesIsCut(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "payload.tar.gz")
	entries := []tarEntry{}
	for i := range 30 {
		entries = append(entries, file(fmt.Sprintf("etc/letsencrypt/.git/%02d", i), "x"))
	}
	writeTar(t, archive, append(entries, file("etc/letsencrypt/renewal/example.test.conf", "x")))
	var named []string
	var total int
	captureStdout(t, func() { named, total, _ = restoreForecast(archive) })
	if len(named) != namedLeftOut || total != 31 || named[0] != "/etc/letsencrypt/renewal/example.test.conf" {
		t.Fatalf("%d of %d: %v", len(named), total, named)
	}
}

// A file name with wildcards in the archive must not keep other files out of
// the snapshot a rollback needs.
func TestALeftOutNameIsNoPattern(t *testing.T) {
	requireTools(t, "tar")
	root := t.TempDir()
	own := filepath.Join(root, "renewal", "example.test.conf")
	writeText(t, own, "the server's own")
	swap(t, &DefaultBackupRoot, filepath.Join(root, "backups"))
	swap(t, &validateRollbackPayload, func(string, bool) error { return nil })
	swap(t, &restoreLeavesOut, []string{filepath.Join(root, "renewal", "*.conf"), filepath.Join(root, "renewal", "[a-z]xample.test.conf")})
	archive, err := createPreRestoreBackup([]string{filepath.Join(root, "renewal")})
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("tar", "-tzf", archive).Output()
	if err != nil || !strings.Contains(string(out), "renewal/example.test.conf") {
		t.Fatalf("%s %v", out, err)
	}
}

// A snapshot that cannot be put back is found before anything is replaced, not
// by the rollback that needs it.
func TestASnapshotTheRollbackWouldRefuseStopsTheRestore(t *testing.T) {
	requireTools(t, "tar")
	root := t.TempDir()
	writeText(t, filepath.Join(root, "authelia", "configuration.yml"), "x")
	swap(t, &DefaultBackupRoot, filepath.Join(root, "backups"))
	swap(t, &validateRollbackPayload, func(archive string, _ bool) error {
		if !isFile(archive) {
			t.Fatal("nothing to check")
		}
		return backupErrorf("Unsafe bundle link: opt/authelia/ca.pem")
	})
	if _, err := createPreRestoreBackup([]string{filepath.Join(root, "authelia")}); err == nil ||
		!strings.Contains(err.Error(), "Unsafe bundle link: opt/authelia/ca.pem") {
		t.Fatalf("err %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(DefaultBackupRoot, "pre-restore-*")); len(left) != 0 {
		t.Fatalf("left behind: %v", left)
	}
}

// The renewal file a restore leaves out stays on the server as it was.
func TestALeftOutRenewalFileStays(t *testing.T) {
	root := t.TempDir()
	kept := filepath.Join(root, "renewal", "example.test.conf")
	writeText(t, kept, "the server's own")
	writeText(t, filepath.Join(root, "renewal", "gone.example.test.conf"), "x")
	swap(t, &restoreLeavesOut, []string{kept})
	if err := clearConfigRoots([]string{root}, map[string]bool{root: true}); err != nil {
		t.Fatal(err)
	}
	if readText(t, kept) != "the server's own" || lexists(filepath.Join(root, "renewal", "gone.example.test.conf")) {
		t.Fatal("wrong files kept")
	}
}

// A gateway with a Route53 certificate could not restore its own backup.
func TestImportedCertbotDataKeepsRoute53Bindings(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "payload.tar.gz")
	binding := "etc/letsencrypt/easy-ha-proxy-dns/example.test.json"
	dir := tarEntry{name: "etc/letsencrypt/easy-ha-proxy-dns", typ: tar.TypeDir}
	writeTar(t, archive, []tarEntry{dir, file(binding, `{"profile": "aws-main"}`)})
	for _, selectMembers := range []func(string) ([]string, []string, error){candidatePayloadMembers, configScopeMembers} {
		members, _, err := selectMembers(archive)
		if err != nil || !slices.Contains(members, binding) {
			t.Fatalf("selected %v, error %v", members, err)
		}
	}
	writeTar(t, archive, []tarEntry{file(binding, `{"profile": "../other"}`)})
	members, leftOut, err := candidatePayloadMembers(archive)
	if err != nil || len(members) != 0 || !slices.Contains(leftOut, "/"+binding) {
		t.Fatalf("a binding outside the DNS profiles: selected %v, left out %v, error %v", members, leftOut, err)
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
	for _, selectMembers := range []func(string) ([]string, []string, error){candidatePayloadMembers, configScopeMembers} {
		members, _, err := selectMembers(archive)
		if err != nil || !reflect.DeepEqual(members, []string{renewal}) {
			t.Fatalf("vars.yml dns_credentials_dir rejected valid renewal: %v, %v", members, err)
		}
	}

	// Environment override takes precedence over vars.yml.
	envDNSDir := filepath.Join(tmp, "dns-env")
	t.Setenv("HAPROXY_DNS_CREDENTIALS_DIR", envDNSDir)
	for _, selectMembers := range []func(string) ([]string, []string, error){candidatePayloadMembers, configScopeMembers} {
		if members, _, err := selectMembers(archive); err != nil || len(members) != 0 {
			t.Fatal("accepted renewal outside HAPROXY_DNS_CREDENTIALS_DIR")
		}
	}
	envContent := "cert = /etc/letsencrypt/live/example.test/cert.pem\n[renewalparams]\nauthenticator = dns-cloudflare\ndns_cloudflare_credentials = " + filepath.Join(envDNSDir, "prod.ini") + "\n"
	writeTar(t, archive, []tarEntry{file(renewal, envContent)})
	for _, selectMembers := range []func(string) ([]string, []string, error){candidatePayloadMembers, configScopeMembers} {
		members, _, err := selectMembers(archive)
		if err != nil || !reflect.DeepEqual(members, []string{renewal}) {
			t.Fatalf("env HAPROXY_DNS_CREDENTIALS_DIR rejected valid renewal: %v, %v", members, err)
		}
	}
}
