package engine

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestGetURLPublishesOnlyVerifiedHTTPSDownloads(t *testing.T) {
	const document = "fixture data"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/wrong-protocol" {
			http.Redirect(w, r, "http://downloads.example.test/", http.StatusFound)
			return
		}
		fmt.Fprint(w, document)
	}))
	defer server.Close()
	dir := t.TempDir()
	dest := filepath.Join(dir, "download")
	sys := Host()
	g := GetURL{URL: server.URL, Dest: dest, Mode: 0o600, Client: server.Client()}
	if _, err := g.Check(sys); err == nil {
		t.Fatal("download accepted without a checksum")
	}
	g.SHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte(document)))
	if err := g.Apply(sys, Change{}); err != nil {
		t.Fatal(err)
	}
	g.URL = server.URL + "/wrong-protocol"
	if err := g.Apply(sys, Change{}); err == nil {
		t.Fatal("accepted an HTTP redirect")
	}
	g.URL = server.URL
	g.SHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte("other data")))
	if err := g.Apply(sys, Change{}); err == nil {
		t.Fatal("accepted a mismatched checksum")
	}
	data, err := os.ReadFile(dest)
	if err != nil || string(data) != document {
		t.Fatalf("verified download changed: %q, %v", data, err)
	}
}
