package controld

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"
)

func TestCertificateNamesCountTheCommonName(t *testing.T) {
	byCN := &x509.Certificate{Subject: pkix.Name{CommonName: "admin.example.com"}}
	bySAN := &x509.Certificate{Subject: pkix.Name{CommonName: "Example gateway"}, DNSNames: []string{"*.example.com"}}
	for _, c := range []struct {
		cert   *x509.Certificate
		domain string
		want   bool
	}{{byCN, "admin.example.com", true}, {byCN, "auth.example.com", false},
		{bySAN, "admin.example.com", true}, {bySAN, "example.org", false}} {
		if got := certificateNames(c.cert, c.domain); got != c.want {
			t.Errorf("%v for %s: got %t", c.cert.Subject, c.domain, got)
		}
	}
	if len(byCN.DNSNames) != 0 {
		t.Fatal("the certificate was changed")
	}
}
