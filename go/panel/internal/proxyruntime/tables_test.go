package proxyruntime

import (
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestTableCachesAreIsolated(t *testing.T) {
	newRuntime := func(label string, code int64) (*Service, *atomic.Int64) {
		t.Helper()
		path := filepath.Join(t.TempDir(), label+".sock")
		listener, err := net.Listen("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		current := &atomic.Int64{}
		current.Store(code)
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				_, _ = io.Copy(io.Discard, conn)
				_, _ = fmt.Fprintf(conn, "# table: tbl_ban, type: ip, size:10, used:1\n0: key=192.0.2.1 exp=1000 gpc0=1 gpt0=%d\n", current.Load())
				_ = conn.Close()
			}
		}()
		t.Cleanup(func() {
			_ = listener.Close()
			<-done
		})
		return New(Config{Socket: path}), current
	}
	check := func(service *Service, wanted string) {
		t.Helper()
		rows := TableRows(service.GetTables(false).Value("ban"))
		if len(rows) != 1 || RowAt(rows[0], 2) != wanted {
			t.Fatalf("want ban code %s, got %v", wanted, rows)
		}
	}

	first, firstCode := newRuntime("one", 10)
	second, secondCode := newRuntime("two", 20)
	check(first, "10")
	check(second, "20")
	firstCode.Store(11)
	secondCode.Store(21)
	first.InvalidateTableCache()
	check(first, "11")
	check(second, "20")
}

func TestDisplayNamesAreCachedPerConfiguration(t *testing.T) {
	newDisplay := func(label string) *DisplayNames {
		t.Helper()
		path := filepath.Join(t.TempDir(), "haproxy.cfg")
		if err := os.WriteFile(path, []byte("backend be_site\n  # display-name: "+label+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		stamp := time.Unix(1000, 0)
		if err := os.Chtimes(path, stamp, stamp); err != nil {
			t.Fatal(err)
		}
		return &DisplayNames{Path: path}
	}
	first, second := newDisplay("first"), newDisplay("second")
	if a, b := first.Label("be_site"), second.Label("be_site"); a != "first" || b != "second" {
		t.Fatalf("display names = %q and %q", a, b)
	}
}
