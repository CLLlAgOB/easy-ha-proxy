package daemon

import (
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestClientsUseTheirOwnConfiguration(t *testing.T) {
	start := func(label string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "daemon.sock")
		listener, err := net.Listen("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, `{"label":%q,"path":%q,"token":%q}`, label, r.URL.Path, r.Header.Get("X-Guardd-Token"))
		})}
		go func() { _ = server.Serve(listener) }()
		t.Cleanup(func() { _ = server.Close() })
		return path
	}
	left, right := start("left"), start("right")
	first := New(Config{GuarddSocket: left, GuarddToken: "first-token", CertdSocket: right})
	second := New(Config{GuarddSocket: right, GuarddToken: "second-token", CertdSocket: left})
	for _, test := range []struct {
		client                       Clients
		guardLabel, certLabel, token string
	}{
		{first, "left", "right", "first-token"},
		{second, "right", "left", "second-token"},
	} {
		guard, err := asObject(test.client.GuarddSetMode("monitor"))
		if err != nil || guard.Value("label") != test.guardLabel || guard.Value("token") != test.token {
			t.Fatalf("guardd configuration for %s: %v, %v", test.guardLabel, guard, err)
		}
		cert, err := test.client.CertdDNS("dns-providers", nil)
		if err != nil || cert.Value("label") != test.certLabel || cert.Value("path") != "/api/v1/certs/dns-providers" {
			t.Fatalf("certd configuration for %s: %v, %v", test.certLabel, cert, err)
		}
	}
}

// Each call to a daemon builds its own Transport, so a connection it keeps
// alive is never reused: it must be closed with the answer, or every panel
// request leaves a socket open in the panel and a goroutine in the daemon.
func TestUnixSocketClientClosesEachConnection(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "d.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var opened, closed atomic.Int32
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok": true}`))
		}),
		ConnState: func(_ net.Conn, s http.ConnState) {
			switch s {
			case http.StateNew:
				opened.Add(1)
			case http.StateClosed, http.StateHijacked:
				closed.Add(1)
			}
		},
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	client := &UnixHTTP{Service: "test", SocketPath: sock}
	const calls = 5
	for i := 0; i < calls; i++ {
		if _, err := client.Get("/x", HTTPOptions{Timeout: 5 * time.Second}); err != nil {
			t.Fatal(err)
		}
	}
	resp, err := unixSocketClient(sock, 5*time.Second).Get("http://localhost/x")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()

	deadline := time.Now().Add(5 * time.Second)
	for closed.Load() < calls+1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if o, c := opened.Load(), closed.Load(); o != calls+1 || c != calls+1 {
		t.Fatalf("connections opened %d, closed %d; want %d each", o, c, calls+1)
	}
}
