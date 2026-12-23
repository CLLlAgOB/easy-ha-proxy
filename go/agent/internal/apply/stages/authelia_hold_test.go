package stages

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/apply/engine"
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
	stop() // idempotent: must not panic on a second call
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

func TestHoldAutheliaClearsPreviousCleanupOnWriteError(t *testing.T) {
	root := t.TempDir()
	cfgDir := filepath.Join(root, "etc", "haproxy")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "haproxy.cfg"), []byte("http-request lua.wait-for-authelia \n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sys := &engine.System{Root: root}
	b := &Builder{
		Set: mustSetWith(t, repoRoot(t), parts["authelia/install"], nil),
		Sys: sys,
	}
	prevCalls := 0
	b.autheliaHold = func() error {
		prevCalls++
		return nil
	}
	// /var/lib/haproxy does not exist, so writeAutheliaHoldMarker fails.
	err := engine.NewRun(engine.Apply, sys, nil).Do("hold", []engine.Step{b.holdAuthelia()})
	if err == nil {
		t.Fatal("expected holdAuthelia to fail when marker directory is missing")
	}
	if prevCalls != 1 {
		t.Fatalf("previous cleanup called %d times, want 1", prevCalls)
	}
	if b.autheliaHold != nil {
		t.Fatal("b.autheliaHold must be cleared when replacing the marker fails")
	}
}

func TestWaitAutheliaSurvivesTransientProxySocketRestart(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "stats.sock")
	var polls atomic.Int32
	var startProxy sync.Once
	var upSent atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// Poll 1 sees ENOENT (socket absent); on poll 2 start the listener
		// synchronously before answering so the test never races the scheduler.
		if polls.Add(1) == 2 {
			startProxy.Do(func() {
				ln, err := net.Listen("unix", sock)
				if err != nil {
					t.Errorf("listen %s: %v", sock, err)
					return
				}
				t.Cleanup(func() { _ = ln.Close() })
				go func() {
					var connCount atomic.Int32
					for {
						conn, err := ln.Accept()
						if err != nil {
							return
						}
						buf := make([]byte, 256)
						_, _ = conn.Read(buf)
						n := connCount.Add(1)
						status := "DOWN"
						if n >= 2 {
							status = "UP"
							upSent.Store(true)
						}
						_, _ = conn.Write([]byte("# pxname,svname,status\nauthelia_backend,authelia," + status + "\n"))
						conn.Close()
					}
				}()
			})
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	proxy := haproxy.NewClient(sock)
	proxy.Timeout = 200 * time.Millisecond
	if err := waitAutheliaAt(server.URL, 3*time.Second, proxy); err != nil {
		t.Fatalf("waitAutheliaAt failed during transient socket restart: %v", err)
	}
	if !upSent.Load() {
		t.Fatal("waitAutheliaAt returned before the proxy reported UP")
	}
}

func TestHoldAutheliaReplacesMarkerWithoutUnlinking(t *testing.T) {
	root := t.TempDir()
	cfgDir := filepath.Join(root, "etc", "haproxy")
	markerDir := filepath.Join(root, "var", "lib", "haproxy")
	for _, dir := range []string{cfgDir, markerDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "haproxy.cfg"), []byte("http-request lua.wait-for-authelia \n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sys := &engine.System{Root: root}
	b := &Builder{
		Set: mustSetWith(t, repoRoot(t), parts["authelia/install"], nil),
		Sys: sys,
	}
	t.Cleanup(func() {
		if b.autheliaHold != nil {
			_ = b.autheliaHold()
		}
	})
	if err := engine.NewRun(engine.Apply, sys, nil).Do("hold-1", []engine.Step{b.holdAuthelia()}); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(markerDir, "authelia-restarting")
	stopReader := make(chan struct{})
	readerDone := make(chan error, 1)
	go func() {
		for {
			select {
			case <-stopReader:
				readerDone <- nil
				return
			default:
				if _, err := os.ReadFile(marker); err != nil {
					readerDone <- err
					return
				}
			}
		}
	}()
	for i := 0; i < 15; i++ {
		if err := engine.NewRun(engine.Apply, sys, nil).Do("hold-replace", []engine.Step{b.holdAuthelia()}); err != nil {
			close(stopReader)
			t.Fatal(err)
		}
	}
	close(stopReader)
	if err := <-readerDone; err != nil {
		t.Fatalf("marker disappeared while replacing an active hold: %v", err)
	}
	if err := b.autheliaHold(); err != nil {
		t.Fatal(err)
	}
	b.autheliaHold = nil
	if _, err := os.Lstat(marker); !os.IsNotExist(err) {
		t.Fatalf("marker was not removed on release: %v", err)
	}
}
