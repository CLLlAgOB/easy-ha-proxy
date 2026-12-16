package metricsd

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/alerts"
)

func TestGuarddProblem(t *testing.T) {
	now := int64(1_800_000_000)
	wrap := func(h map[string]any) map[string]any { return map[string]any{"ok": true, "engine": h} }
	fresh := map[string]any{"running": true, "last_cycle_ts": json.Number("1799999990"), "consecutive_failures": json.Number("0")}
	if p, _ := guarddProblem(wrap(fresh), nil, true, now); p != "" {
		t.Errorf("fresh cycle: %q", p)
	}
	stale := map[string]any{"running": true, "last_cycle_ts": json.Number("1799999000"), "consecutive_failures": json.Number("0")}
	if p, _ := guarddProblem(wrap(stale), nil, true, now); !strings.Contains(p, "16 min") {
		t.Errorf("stale cycle: %q", p)
	}
	// An older guardd reports only its last successful poll.
	old := map[string]any{"running": true, "last_poll_ts": json.Number("1799999990")}
	if p, _ := guarddProblem(wrap(old), nil, true, now); p != "" {
		t.Errorf("last_poll_ts fallback: %q", p)
	}
	stopped := map[string]any{"running": false, "last_cycle_ts": json.Number("1799999990")}
	if p, _ := guarddProblem(wrap(stopped), nil, true, now); p == "" {
		t.Error("a collector that is not running is a problem")
	}
	if p, _ := guarddProblem(nil, errors.New("connection refused"), true, now); !strings.Contains(p, "does not answer") {
		t.Errorf("unreachable: %q", p)
	}
	if p, _ := guarddProblem(nil, errors.New("connection refused"), false, now); p != "" {
		t.Errorf("idle by design: %q", p)
	}
	// The top level alone (no "engine") is not a healthy answer.
	if p, _ := guarddProblem(fresh, nil, true, now); p == "" {
		t.Error("fields outside engine must not pass")
	}
}

func TestGuarddExpected(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "guardd.json")
	idle := filepath.Join(dir, "guardd-idle")
	if !guarddExpected(path, idle) {
		t.Error("a missing file is guardd's default, monitor")
	}
	// Protection off, no marker: guardd runs for a request log switched on
	// in the panel (kept in its database, not in this file) and must answer.
	_ = os.WriteFile(path, []byte(`{"mode": "off"}`), 0o600)
	if !guarddExpected(path, idle) {
		t.Error("mode off without the idle marker runs")
	}
	// guardd idles and says so, even with the file's request log on (the
	// panel switched it off in the database).
	_ = os.WriteFile(idle, []byte("off\n"), 0o600)
	_ = os.WriteFile(path, []byte(`{"mode": "off", "request_log": {"enabled": true}}`), 0o600)
	if guarddExpected(path, idle) {
		t.Error("an idling guardd is not expected to answer")
	}
	_ = os.WriteFile(path, []byte(`{"mode": "enforce"}`), 0o600)
	if !guarddExpected(path, idle) {
		t.Error("enforce runs, whatever a stale marker says")
	}
}

type recordingSink struct {
	mu  sync.Mutex
	obs []alerts.Observation
}

func (s *recordingSink) Enabled() bool { return true }
func (s *recordingSink) Observe(_ context.Context, o alerts.Observation) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.obs = append(s.obs, o)
	return true
}

// A guardd that stops finishing cycles raises engine_failing; once it runs
// again the alert raised here is cleared, but not over guardd's own report.
func TestWatchGuarddRaisesAndClears(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "guardd.sock")
	var mu sync.Mutex
	health := map[string]any{}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Skipf("unix socket: %v", err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "engine": health})
	})}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	set := func(h map[string]any) {
		mu.Lock()
		health = h
		mu.Unlock()
	}
	sink := &recordingSink{}
	c := &Collector{guarddSocket: sock, storage: &StorageGuard{alerts: sink}}
	saved := GuarddConfigPath
	GuarddConfigPath = filepath.Join(dir, "missing.json")
	t.Cleanup(func() { GuarddConfigPath = saved })
	now := time.Now().Unix()
	step := func(h map[string]any) []alerts.Observation {
		set(h)
		c.guardd.last = time.Time{}
		before := len(sink.obs)
		c.watchGuardd(now)
		return sink.obs[before:]
	}
	if got := step(map[string]any{"running": true, "last_cycle_ts": now - 600, "consecutive_failures": 0}); len(got) != 1 || !*got[0].Active {
		t.Fatalf("stale guardd: %+v", got)
	}
	// Running again, but guardd itself reports failing polls: left to it.
	if got := step(map[string]any{"running": true, "last_cycle_ts": now, "consecutive_failures": 5}); len(got) != 0 {
		t.Fatalf("guardd's own report kept: %+v", got)
	}
	// Still inside guardd's startup blind-log holdoff: do not clear prematurely.
	if got := step(map[string]any{"running": true, "last_cycle_ts": now, "consecutive_failures": 0, "startup_clear_pending": true}); len(got) != 0 {
		t.Fatalf("must wait for guardd startup holdoff: %+v", got)
	}
	if got := step(map[string]any{"running": true, "last_cycle_ts": now, "consecutive_failures": 0, "startup_clear_pending": false}); len(got) != 1 || *got[0].Active {
		t.Fatalf("cleared: %+v", got)
	}
	if got := step(map[string]any{"running": true, "last_cycle_ts": now, "consecutive_failures": 0}); len(got) != 0 {
		t.Fatalf("nothing more to say: %+v", got)
	}
}
