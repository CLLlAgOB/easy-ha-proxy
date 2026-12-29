//go:build unix

package certd

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// Certbot 3 removed --dns-route53-propagation-seconds and ends at once when it
// is given; the other plugins still take their option.
func TestDNSChallengeFlagsPerProvider(t *testing.T) {
	dir := t.TempDir()
	certbot := filepath.Join(dir, "certbot")
	script := "#!/bin/sh\n"
	for _, spec := range dnsProviders {
		script += "echo '* " + spec.Plugin + "'\n"
	}
	if err := os.WriteFile(certbot, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	d := &Daemon{Opts: Options{CertbotBin: certbot, DNSCredentialsDir: dir}}
	for provider, spec := range dnsProviders {
		path := filepath.Join(dir, provider+".ini")
		if err := os.WriteFile(path, []byte("# provider: "+provider+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		want := []string{"--" + spec.Plugin, "--preferred-challenges", "dns-01"}
		if provider != "route53" {
			want = append(want, "--"+spec.Plugin+"-credentials", path, "--"+spec.Plugin+"-propagation-seconds", "90")
		}
		got, err := d.dnsChallengeFlags(provider, 90.0)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: %q %v, want %q", provider, got, err, want)
		}
	}
}
