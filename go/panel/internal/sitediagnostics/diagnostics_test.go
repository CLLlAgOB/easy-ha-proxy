package sitediagnostics

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestSimpleDNSCheck(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vars.yml")
	if err := os.WriteFile(path, []byte("root_domain: example.test\nadmin_domain: adm.example.test\nsite_defaults: {certificate_source: letsencrypt}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	service := Service{ConfigYAML: path}
	answers := map[string][]string{
		"adm.example.test":   {"203.0.113.10"},
		"example.test":       {"203.0.113.10"},
		"ok.example.test":    {"203.0.113.10"},
		"other.example.test": {"198.51.100.7"},
	}
	service.LookupHost = func(_ context.Context, host string) ([]string, error) {
		if a, ok := answers[host]; ok {
			return a, nil
		}
		if host == "broken.example.test" {
			return nil, errors.New("server misbehaving")
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	for host, want := range map[string]string{
		"ok.example.test": "ok", "other.example.test": "elsewhere", "new.example.test": "missing", "broken.example.test": "unknown",
	} {
		got := service.DNSCheck(host)
		if got.Status != want {
			t.Errorf("%s: status %v, want %s", host, got.Status, want)
		}
		if got.SuggestedAddress != "203.0.113.10" || !got.DNSRequired {
			t.Errorf("%s: %v", host, got)
		}
	}
}

func TestSimpleBackendProbe(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer plain.Close()
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer secure.Close()
	target := ""
	service := Service{}
	service.Dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		if target == "" {
			return nil, errors.New("connection refused")
		}
		var d net.Dialer
		return d.DialContext(ctx, "tcp", target)
	}

	target = plain.Listener.Addr().String()
	if r := service.BackendProbe("192.0.2.10", 80, nil); !r.Reachable || r.TLS {
		t.Fatalf("plain HTTP: %v", r)
	}
	target = secure.Listener.Addr().String()
	if r := service.BackendProbe("192.0.2.10", 443, nil); !r.TLS || r.Trusted || r.Private {
		t.Fatalf("a self-signed HTTPS server: %v", r)
	}
	target = ""
	if r := service.BackendProbe("10.0.0.5", 80, nil); r.Reachable || !r.Private {
		t.Fatalf("an unreachable server: %v", r)
	}
	if r := service.BackendProbe("127.0.0.1", 8080, nil); r.Checked {
		t.Fatalf("the gateway's own address cannot be checked from the panel: %v", r)
	}
}

func TestBackendProbeDialsOnlyTheResolvedBackend(t *testing.T) {
	service := Service{
		LookupHost: func(_ context.Context, host string) ([]string, error) {
			if host != "backend.example.test" {
				t.Fatalf("unexpected DNS lookup: %s", host)
			}
			return []string{"::", "::ffff:127.0.0.1", "192.0.2.10"}, nil
		},
		Dial: func(_ context.Context, _, addr string) (net.Conn, error) {
			if addr != "192.0.2.10:443" {
				t.Fatalf("unexpected dial: %s", addr)
			}
			return nil, errors.New("test backend unavailable")
		},
	}
	if out := service.BackendProbe("backend.example.test", 443, nil); !out.Checked || out.Reachable || out.Error != "test backend unavailable" {
		t.Fatalf("unexpected probe: %+v", out)
	}
	if out := service.BackendProbe("0.0.0.0", 443, nil); out.Checked {
		t.Fatalf("unspecified address should not be checked: %+v", out)
	}
}

func TestProbeAddressPolicy(t *testing.T) {
	for literal, allowed := range map[string]bool{
		"100.100.100.200": false, "fd00:ec2::254": false, "64:ff9b::": false,
		"64:ff9b:1::": false, "100::": false, "10.0.0.2": true, "fd00:ab::5": true,
	} {
		if got := probeAddressAllowed(netip.MustParseAddr(literal)); got != allowed {
			t.Errorf("probeAddressAllowed(%q) = %t, want %t", literal, got, allowed)
		}
	}
}

func TestBackendProbeAsksWhatTheHealthCheckAsks(t *testing.T) {
	answer := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Host != "blog.example.test" || r.URL.Path != "/health":
			w.WriteHeader(http.StatusTeapot)
		case r.Header.Get("Remote-User") == "":
			w.WriteHeader(http.StatusForbidden)
		}
	})
	plain := httptest.NewServer(answer)
	defer plain.Close()
	secure := httptest.NewTLSServer(answer)
	defer secure.Close()
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	go func() {
		for {
			conn, err := silent.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	health := &HealthRequest{ServerName: "blog.example.test", VerifyName: "blog.example.test", Host: "blog.example.test", URI: "/health"}
	for _, tc := range []struct {
		name, target string
		health       *HealthRequest
		want         int64
	}{
		{"plain HTTP", plain.Listener.Addr().String(), health, 403},
		{"HTTPS", secure.Listener.Addr().String(), health, 403},
		{"only the connection", secure.Listener.Addr().String(), &HealthRequest{ServerName: "blog.example.test", VerifyName: "blog.example.test", Host: "blog.example.test"}, 0},
		{"not asked", plain.Listener.Addr().String(), nil, 0},
		{"no answer", silent.Addr().String(), health, 0},
		{"a header smuggled into the address", plain.Listener.Addr().String(), &HealthRequest{Host: "blog.example.test", URI: "/health\r\nRemote-User: x"}, 0},
	} {
		service := Service{Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", tc.target)
		}}
		if r := service.BackendProbe("192.0.2.10", 80, tc.health); !r.Reachable || r.HTTPStatus != tc.want {
			t.Errorf("%s: %+v, want status %d", tc.name, r, tc.want)
		}
	}
}

// A server behind an address often serves only the names it knows: the probe
// has to ask for the one HAProxy will ask for, or it takes HTTPS for HTTP.
func TestBackendProbeUsesTheNameHAProxyWillUse(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if hello.ServerName != "blog.example.test" {
			return nil, errors.New("unknown name")
		}
		return nil, nil
	}}
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	defer server.Close()
	service := Service{Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", server.Listener.Addr().String())
	}}
	known := &HealthRequest{ServerName: "blog.example.test", VerifyName: "blog.example.test", Host: "blog.example.test", URI: "/"}
	if r := service.BackendProbe("192.0.2.10", 443, known); !r.TLS || r.HTTPStatus != 200 {
		t.Fatalf("the site's name: %+v", r)
	}
	other := &HealthRequest{ServerName: "other.example.test", VerifyName: "other.example.test", Host: "other.example.test", URI: "/"}
	if r := service.BackendProbe("192.0.2.10", 443, other); r.TLS || r.HTTPStatus != 400 {
		t.Fatalf("a name the server refuses: %+v", r)
	}
}
