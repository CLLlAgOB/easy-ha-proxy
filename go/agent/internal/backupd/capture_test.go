package backupd

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestARemoteCommandIsBounded(t *testing.T) {
	quick := func(t *testing.T, fn func()) {
		t.Helper()
		began := time.Now()
		fn()
		if took := time.Since(began); took > 4*time.Second {
			t.Fatalf("took %s", took)
		}
	}
	t.Run("a helper that outlives the command", func(t *testing.T) {
		pidFile := filepath.Join(t.TempDir(), "pid")
		quick(t, func() {
			_, _, _, err := runCapture(time.Second, nil, nil, "sh", "-c", "sleep 60 & echo $! > "+pidFile+"; wait")
			if !errors.Is(err, errCommandTimeout) {
				t.Fatalf("err %v", err)
			}
		})
		raw, _ := os.ReadFile(pidFile)
		for i := 0; ; i++ {
			stat, err := os.ReadFile("/proc/" + strings.TrimSpace(string(raw)) + "/stat")
			if err != nil || strings.Contains(string(stat), ") Z ") {
				break
			}
			if i > 100 {
				t.Fatal("the helper is still running")
			}
			time.Sleep(20 * time.Millisecond)
		}
	})
	for _, stream := range []string{"", " >&2"} {
		t.Run("endless output"+stream, func(t *testing.T) {
			quick(t, func() {
				_, out, errb, err := runCapture(30*time.Second, nil, nil, "sh", "-c", "yes"+stream)
				if !errors.Is(err, errTooMuchOutput) || len(out)+len(errb) > maxCaptured {
					t.Fatalf("kept %d, err %v", len(out)+len(errb), err)
				}
			})
		})
	}
	t.Run("a download longer than announced", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "verify.bin")
		quick(t, func() {
			_, _, _, err := runWatched(30*time.Second, nil, nil, &watchFile{path: path, limit: 1000}, "sh", "-c",
				"head -c 1001 /dev/zero > "+path+"; sleep 60")
			if !errors.Is(err, errTooMuchOutput) {
				t.Fatalf("err %v", err)
			}
		})
		_ = os.Remove(path)
		if rc, _, _, err := runWatched(30*time.Second, nil, nil, &watchFile{path: path, limit: 1000}, "sh", "-c",
			"head -c 1000 /dev/zero > "+path+"; sleep 0.5; exit 3"); rc != 3 || err != nil {
			t.Fatalf("rc %d err %v", rc, err)
		}
	})
}

func TestTheManifestKeepsWhatARestoreLeavesOut(t *testing.T) {
	names := make([]any, 30)
	for i := range names {
		names[i] = "/etc/letsencrypt/renewal/example.test.conf"
	}
	got, err := sanitizeManifest(map[string]any{"format": "easy-ha-proxy-full-backup", "restore_problem": "x", "restore_leaves_out": names, "restore_leaves_out_total": 30.0})
	if err != nil || got["restore_problem"] != "x" || got["restore_leaves_out_total"] != 30.0 || !reflect.DeepEqual(got["restore_leaves_out"], names[:20]) {
		t.Fatalf("%v %v", got, err)
	}
}
