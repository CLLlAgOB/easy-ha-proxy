package haproxy

import (
	"net"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// An answer is whole only when HAProxy closes the connection: a read that
// times out after part of a table is an error, not a shorter table.
func TestRuntimeAnswerEndsOnlyAtEOF(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Unix sockets")
	}
	sock := filepath.Join(t.TempDir(), "admin.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	stall := make(chan struct{})
	go func() {
		for i := 0; ; i++ {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			buf := make([]byte, 256)
			_, _ = c.Read(buf)
			_, _ = c.Write([]byte("# table: tbl_ban, type: ip, size:1024, used:2\n0x1: key=198.51.100.9 use=0 exp=1 gpt0=40 gpc0=1\n"))
			if i == 0 {
				c.Close() // whole answer
				continue
			}
			<-stall // part of the answer, then nothing
			c.Close()
		}
	}()
	defer close(stall)

	if out, err := HAProxyRuntimeCommand("show table tbl_ban", sock, 2*time.Second); err != nil || out == "" {
		t.Fatalf("whole answer: %q %v", out, err)
	}
	if out, err := HAProxyRuntimeCommand("show table tbl_ban", sock, 300*time.Millisecond); err == nil {
		t.Fatalf("a stalled answer was taken as whole: %q", out)
	}
}
