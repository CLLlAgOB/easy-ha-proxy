package certd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCombinedImportKeepsActiveCertificateWhenSavingCAFails(t *testing.T) {
	root := t.TempDir()
	d := &Daemon{Opts: Options{HAProxyCertsDir: filepath.Join(root, "certs"), CertsAvailableDir: filepath.Join(root, "available"), DryRun: true}}
	ca := filepath.Join(root, "ca", "office.pem")
	leaf := filepath.Join(d.Opts.HAProxyCertsDir, "office.example.test.pem")

	// The CA that appeared after planning must win the exclusive create.
	writeTestFile(t, ca, "another import's CA")
	writeTestFile(t, leaf, "previous server PEM")
	status, err := d.installImportedCertificates(leaf, []byte("new server PEM"), ca, nil, []byte("new CA"))
	if status != 409 || err == nil {
		t.Fatalf("CA conflict returned %d, %v", status, err)
	}
	for path, want := range map[string]string{ca: "another import's CA", leaf: "previous server PEM"} {
		if got, err := os.ReadFile(path); err != nil || string(got) != want {
			t.Errorf("%s changed after CA conflict, read error %v", filepath.Base(path), err)
		}
	}
}

func TestCombinedImportRestoresCAWhenServerCertificateFails(t *testing.T) {
	for _, tc := range []struct {
		name     string
		previous []byte
	}{
		{name: "new authority"},
		{name: "replaced authority", previous: []byte("previous CA")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			d := &Daemon{Opts: Options{HAProxyCertsDir: filepath.Join(root, "certs"), CertsAvailableDir: filepath.Join(root, "available"), DryRun: true}}
			ca := filepath.Join(root, "ca", "office.pem")
			if err := os.Mkdir(filepath.Dir(ca), 0o700); err != nil {
				t.Fatal(err)
			}
			if tc.previous != nil {
				writeTestFile(t, ca, string(tc.previous))
			}
			leaf := filepath.Join(d.Opts.HAProxyCertsDir, "office.example.test.pem")
			if err := os.MkdirAll(leaf, 0o700); err != nil {
				t.Fatal(err)
			}
			status, err := d.installImportedCertificates(leaf, []byte("new server PEM"), ca, tc.previous, []byte("new CA"))
			if status != 500 || err == nil || !strings.Contains(err.Error(), "not a regular file") {
				t.Fatalf("could not exercise the server PEM error: %d, %v", status, err)
			}
			got, err := os.ReadFile(ca)
			if tc.previous == nil {
				if !os.IsNotExist(err) {
					t.Fatalf("new CA remained after failure: %v", err)
				}
			} else if err != nil || string(got) != string(tc.previous) {
				t.Fatalf("previous CA was not restored: %v", err)
			}
		})
	}
}
