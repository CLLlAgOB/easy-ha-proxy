//go:build unix

package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestACommandWithItsOwnLimitCleansUpBeforeItEnds(t *testing.T) {
	note := filepath.Join(t.TempDir(), "note")
	script := `trap 'sleep 0.3; echo restored > "$1"; exit 3' TERM; while :; do sleep 0.05; done`
	_, code, err := execCommandLimit(300*time.Millisecond, "/bin/sh", "-c", script, "sh", note)
	if err == nil || code != 124 || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("code=%d err=%v", code, err)
	}
	if raw, _ := os.ReadFile(note); strings.TrimSpace(string(raw)) != "restored" {
		t.Fatalf("the command was killed before it cleaned up: %q", raw)
	}
}
