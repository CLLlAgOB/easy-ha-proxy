package stages

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/haproxy"
)

func holdExpires(t *testing.T, path string) time.Time {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sec, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return time.Unix(sec, 0)
}

// A slow spool migration or database copy can outlast the marker's TTL; the
// refresh keeps it alive while the updater works, and stops with it.
func TestRefreshAutheliaHoldExtendsTheMarker(t *testing.T) {
	path := filepath.Join(t.TempDir(), "authelia-restarting")
	ttl := 2 * time.Second
	if err := writeAutheliaHoldMarker(path, ttl); err != nil {
		t.Fatal(err)
	}
	first := holdExpires(t, path)
	stop := refreshAutheliaHold(path, ttl)
	// The marker stores whole seconds; with a ttl/3 tick a sleep past 1.5s
	// guarantees a refresh at least one second after the initial write.
	time.Sleep(1800 * time.Millisecond)
	second := holdExpires(t, path)
	if !second.After(first) {
		t.Fatalf("the marker was not extended: first=%v second=%v", first, second)
	}
	stop()
	frozen := holdExpires(t, path)
	time.Sleep(1800 * time.Millisecond)
	if got := holdExpires(t, path); !got.Equal(frozen) {
		t.Fatalf("the refresh continued after stop: %v -> %v", frozen, got)
	}
}

func TestWaitAutheliaSkipsTheProxyGateWhenHAProxyIsDown(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	dir := t.TempDir()

	proxy := haproxy.NewClient(filepath.Join(dir, "missing.sock"))
	proxy.Timeout = 200 * time.Millisecond
	if err := waitAutheliaAt(server.URL, 2*time.Second, proxy); err != nil {
		t.Fatalf("a missing stats socket must skip the gate: %v", err)
	}

	sock := filepath.Join(dir, "refused.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
	proxy = haproxy.NewClient(sock)
	proxy.Timeout = 200 * time.Millisecond
	if err := waitAutheliaAt(server.URL, 2*time.Second, proxy); err != nil {
		t.Fatalf("a refused stats socket must skip the gate: %v", err)
	}

	if err := waitAutheliaAt(server.URL, 2*time.Second, nil); err != nil {
		t.Fatal(err)
	}
}

// With HAProxy running, a healthy Authelia alone is not enough: the gate
// waits until the backend is UP, and times out otherwise.
func TestWaitAutheliaWaitsForTheBackendUp(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	sock := filepath.Join(t.TempDir(), "stats.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
	proxy := haproxy.NewClient(sock)
	proxy.Timeout = 200 * time.Millisecond
	err = waitAutheliaAt(server.URL, 400*time.Millisecond, proxy)
	if err == nil || !strings.Contains(err.Error(), "HAProxy backend") {
		t.Fatalf("a running HAProxy without an UP backend must keep the gate: %v", err)
	}
}