package haproxy

import (
	"bufio"
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseShowStatAndClassify(t *testing.T) {
	csv := "# pxname,svname,scur,stot,bin,bout,hrsp_2xx,hrsp_5xx,status\n" +
		"fe_https,FRONTEND,5,100,4096,8192,98,2,OPEN\n" +
		"be_app,srv1,2,50,1024,2048,49,1,UP\n" +
		"be_app,BACKEND,2,50,1024,2048,49,1,UP\n"

	rows := ParseShowStat(csv)
	if len(rows) != 3 {
		t.Fatalf("expected 3 rows, got %d", len(rows))
	}
	key0, ok := Classify(rows[0])
	if !ok || key0.Kind != "frontend" || key0.Proxy != "fe_https" || key0.Server != "" {
		t.Fatalf("unexpected row 0 classification: %+v ok=%v", key0, ok)
	}
	key1, ok := Classify(rows[1])
	if !ok || key1.Kind != "server" || key1.Proxy != "be_app" || key1.Server != "srv1" {
		t.Fatalf("unexpected row 1 classification: %+v ok=%v", key1, ok)
	}
	key2, ok := Classify(rows[2])
	if !ok || key2.Kind != "backend" || key2.Proxy != "be_app" || key2.Server != "" {
		t.Fatalf("unexpected row 2 classification: %+v ok=%v", key2, ok)
	}
}

func TestUnixSocketShowStatAndInfo(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "admin.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				line, _ := bufio.NewReader(c).ReadString('\n')
				switch strings.TrimSpace(line) {
				case "show stat":
					_, _ = c.Write([]byte("# pxname,svname,status\nbe_site,srv1,UP\n"))
				case "show info":
					_, _ = c.Write([]byte("Name: HAProxy\nVersion: 2.8.12\nUptime_sec: 3600\n"))
				}
			}(conn)
		}
	}()

	client := NewClient(sock)
	rows, err := client.ShowStat(context.Background())
	if err != nil {
		t.Fatalf("ShowStat failed: %v", err)
	}
	if len(rows) != 1 || rows[0]["pxname"] != "be_site" || rows[0]["status"] != "UP" {
		t.Fatalf("unexpected stat rows: %+v", rows)
	}
	info, err := client.ShowInfo(context.Background())
	if err != nil {
		t.Fatalf("ShowInfo failed: %v", err)
	}
	if info["Version"] != "2.8.12" || info["Uptime_sec"] != "3600" {
		t.Fatalf("unexpected info: %+v", info)
	}
}

func TestCommandLargeStream(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "s.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	chunk := strings.Repeat("x", 1024*1024)
	const chunks = 9 // 9 MiB > DefaultMaxBytes (8 MiB)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = bufio.NewReader(conn).ReadString('\n')
		for i := 0; i < chunks; i++ {
			_, _ = conn.Write([]byte(chunk))
		}
	}()

	client := NewClient(sock)
	client.MaxBytes = 16 * 1024 * 1024
	out, err := client.Command(context.Background(), "show table tbl_ban")
	if err != nil {
		t.Fatalf("expected 9 MiB reply to succeed with raised MaxBytes, got %v", err)
	}
	if len(out) != chunks*len(chunk) {
		t.Fatalf("got %d bytes, want %d", len(out), chunks*len(chunk))
	}
}

// The timeout counts silence, not the whole transfer: a dump that keeps
// streaming for longer than Timeout finishes, a pause longer than it fails.
func TestCommandTimeoutCountsSilence(t *testing.T) {
	serve := func(pause time.Duration) string {
		sock := filepath.Join(t.TempDir(), "s.sock")
		ln, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatalf("listen unix: %v", err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = bufio.NewReader(conn).ReadString('\n')
			for i := 0; i < 6; i++ {
				_, _ = conn.Write([]byte("0x1: key=192.0.2.1 gpc0=1\n"))
				time.Sleep(pause)
			}
		}()
		return sock
	}
	client := NewClient(serve(150 * time.Millisecond))
	client.Timeout = 400 * time.Millisecond
	out, err := client.Command(context.Background(), "show table tbl_ban")
	if err != nil {
		t.Fatalf("a reply streaming for ~0.9 s with 0.15 s pauses must finish under a 0.4 s timeout: %v", err)
	}
	if strings.Count(out, "\n") != 6 {
		t.Fatalf("got %q", out)
	}

	client = NewClient(serve(time.Second))
	client.Timeout = 200 * time.Millisecond
	if _, err := client.Command(context.Background(), "show table tbl_ban"); err == nil {
		t.Fatal("a pause longer than the timeout must fail")
	}
}
