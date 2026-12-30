package controld

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
)

func TestCertificateArchiveRestoresCertbotLinksOnANewHost(t *testing.T) {
	root := t.TempDir()
	le := filepath.Join(root, "letsencrypt")
	d := NewDaemon(Options{CertsHAPDir: filepath.Join(root, "certs"), CertsLEDir: le, MaxArchiveBytes: 1 << 20,
		MaxArchiveExpandedBytes: 1 << 20, MaxArchiveFiles: 100, MaxCompressionRatio: 1000})
	kinds := []string{"cert", "chain", "fullchain", "privkey"}
	link := func(kind string) string { return "../../archive/example.test/" + kind + "2.pem" }
	live, archive := filepath.Join(le, "live", "example.test"), filepath.Join(le, "archive", "example.test")
	for _, dir := range []string{live, archive} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, kind := range kinds {
		if err := os.WriteFile(filepath.Join(archive, kind+"2.pem"), []byte(kind), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(link(kind), filepath.Join(live, kind+".pem")); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	if err := d.writeCertsBackup(&out); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(le); err != nil {
		t.Fatal(err)
	}
	if msg, err := d.certsRestoreB64(base64.StdEncoding.EncodeToString(out.Bytes())); err != nil || msg != "restored 8 files" {
		t.Fatalf("%q %v", msg, err)
	}
	for _, kind := range kinds {
		if got, err := os.Readlink(filepath.Join(live, kind+".pem")); err != nil || got != link(kind) {
			t.Fatalf("%s -> %q, %v", kind, got, err)
		}
	}
}
