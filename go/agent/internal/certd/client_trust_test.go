package certd

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func testAuthority(t *testing.T) (*x509.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Easy HA Proxy Local Root CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func writeTestFile(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The internal CA is not rotated or deleted while it vouches for clients
// (F19): rotating it left HAProxy trusting the old root. This is what the
// refusal rests on; it was tested against the Python certd, and that test
// skipped itself once the file was gone.
func TestInternalCAClientTrust(t *testing.T) {
	root := t.TempDir()
	d := &Daemon{Opts: Options{
		CARootDir: filepath.Join(root, "ca"), MTLSDir: filepath.Join(root, "mtls"),
		AppliedWebsites: filepath.Join(root, "applied.yml"), ConfigYAML: filepath.Join(root, "config", "vars.yml"),
	}}
	authority, authorityPEM := testAuthority(t)

	if got := d.internalCAClientTrust(authority); got != nil {
		t.Fatalf("an internal CA nobody trusts for clients is held back: %v", got)
	}

	writeTestFile(t, filepath.Join(root, "ca", mtlsTrustFile), `{"ids": ["internal"]}`)
	writeTestFile(t, filepath.Join(root, "config", "websites.yml"), "sites:\n"+
		"  - {name: shop, mtls_ca_id: internal, mtls_mode: required}\n"+
		"  - {name: blog, mtls_ca_id: internal, mtls_mode: disabled}\n"+
		"  - {name: wiki, mtls_ca_id: external-1, mtls_mode: required}\n")
	got := d.internalCAClientTrust(authority)
	want := map[string]any{"trust_list": true, "bundle": false, "sites": []string{"shop"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("on the trust list: got %v, want %v", got, want)
	}

	if err := os.Remove(filepath.Join(root, "ca", mtlsTrustFile)); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(root, "mtls", mtlsBundleName), string(authorityPEM))
	got = d.internalCAClientTrust(authority)
	if got == nil || got["trust_list"] != false || got["bundle"] != true {
		t.Fatalf("a root still in the bundle counts though off the list: %v", got)
	}
}

func TestPrepareClientTrustKeepsTheLegacyBundle(t *testing.T) {
	root := t.TempDir()
	caDir, mtlsDir := filepath.Join(root, "ca"), filepath.Join(root, "mtls")
	_, authorityPEM := testAuthority(t)
	writeTestFile(t, filepath.Join(caDir, "external", "office.pem"), string(authorityPEM))
	writeTestFile(t, filepath.Join(caDir, mtlsTrustFile), `{"ids": ["office"]}`)
	legacy := filepath.Join(mtlsDir, mtlsBundleName)
	writeTestFile(t, legacy, "existing bundle")
	opts := Options{CARootDir: caDir, MTLSDir: mtlsDir}
	lock, err := LockClientAuthStores(mtlsDir)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := PrepareClientAuthMaterial(opts, []string{"office"}); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(mtlsDir, "trust-office.pem")); err != nil || string(got) != string(authorityPEM) {
		t.Fatalf("wrong public trust material, read error %v", err)
	}
	if got, err := os.ReadFile(legacy); err != nil || string(got) != "existing bundle" {
		t.Fatalf("legacy bundle modified, read error %v", err)
	}
}

// Releases before 1.3.4 let an authority be taken off the list, or deleted,
// under a site that names it. Such a gateway must update, and nobody may get
// in with a certificate of that authority.
func TestARemovedAuthorityGetsAStoreThatAcceptsNobody(t *testing.T) {
	root := t.TempDir()
	caDir, mtlsDir := filepath.Join(root, "ca"), filepath.Join(root, "mtls")
	authority, authorityPEM := testAuthority(t)
	external := filepath.Join(caDir, "external")
	writeTestFile(t, filepath.Join(external, "office.pem"), string(authorityPEM))
	writeTestFile(t, filepath.Join(external, "unticked.pem"), string(authorityPEM))
	list := filepath.Join(caDir, mtlsTrustFile)
	writeTestFile(t, list, `{"ids": ["office", "deleted"]}`)
	writeTestFile(t, filepath.Join(mtlsDir, mtlsRevokedName), "")
	opts := Options{CARootDir: caDir, MTLSDir: mtlsDir}
	ids := []string{"deleted", "office", "unticked"}
	if removed, err := RemovedClientAuthorities(opts, ids); err != nil || !reflect.DeepEqual(removed, []string{"deleted", "unticked"}) {
		t.Fatalf("removed %v, %v", removed, err)
	}
	if err := PrepareClientAuthMaterial(opts, ids); err != nil {
		t.Fatal(err)
	}
	for id, trusted := range map[string]bool{"office": true, "deleted": false, "unticked": false} {
		raw, err := os.ReadFile(filepath.Join(mtlsDir, "trust-"+id+".pem"))
		if err != nil {
			t.Fatal(err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(raw) {
			t.Fatalf("%s: HAProxy needs a certificate in the store", id)
		}
		_, err = authority.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
		if (err == nil) != trusted {
			t.Errorf("%s: trusted %v, want %v", id, err == nil, trusted)
		}
	}

	// A damaged or missing list is no reason to shut everybody out.
	for _, text := range []string{"{", `{"version": 1}`} {
		writeTestFile(t, list, text)
		if err := PrepareClientAuthMaterial(opts, []string{"office"}); err == nil {
			t.Errorf("list %q: taken for an empty one", text)
		}
	}
	if err := os.Remove(list); err != nil {
		t.Fatal(err)
	}
	if err := PrepareClientAuthMaterial(opts, []string{"office"}); err == nil {
		t.Error("a missing list: taken for an empty one")
	}
}
