package metricsd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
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
	if p := guarddProblem(wrap(fresh), nil, true, now); p != "" {
		t.Errorf("fresh cycle: %q", p)
	}
	stale := map[string]any{"running": true, "last_cycle_ts": json.Number("1799999000"), "consecutive_failures": json.Number("0")}
	if p := guarddProblem(wrap(stale), nil, true, now); !strings.Contains(p, "16 min") {
		t.Errorf("stale cycle: %q", p)
	}
	// An older guardd reports only its last successful poll.
	old := map[string]any{"running": true, "last_poll_ts": json.Number("1799999990")}
	if p := guarddProblem(wrap(old), nil, true, now); p != "" {
		t.Errorf("last_poll_ts fallback: %q", p)
	}
	stopped := map[string]any{"running": false, "last_cycle_ts": json.Number("1799999990")}
	if p := guarddProblem(wrap(stopped), nil, true, now); p == "" {
		t.Error("a collector that is not running is a problem")
	}
	if p := guarddProblem(nil, errors.New("connection refused"), true, now); !strings.Contains(p, "does not answer") {
		t.Errorf("unreachable: %q", p)
	}
	if p := guarddProblem(nil, errors.New("connection refused"), false, now); p != "" {
		t.Errorf("idle by design: %q", p)
	}
	// The top level alone (no "engine") is not a healthy answer.
	if p := guarddProblem(fresh, nil, true, now); p == "" {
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
	own []alerts.OpenAlert // what guardd itself has reported
	off bool               // alertd does not answer
}

func (s *recordingSink) OpenAlerts(context.Context) []alerts.OpenAlert {
	if s.off {
		return nil
	}
	return s.own
}

func (s *recordingSink) Enabled() bool { return true }
func (s *recordingSink) Observe(_ context.Context, o alerts.Observation) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.off {
		return false
	}
	s.obs = append(s.obs, o)
	return true
}

// metricsd reports a guardd that is gone under a subject of its own: not for
// one failed check (a restart), and over the moment guardd answers again.
func TestWatchGuardd(t *testing.T) {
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
	stopped := map[string]any{"running": false}
	starting := map[string]any{"running": true, "last_cycle_ts": now, "consecutive_failures": 5, "startup_clear_pending": true}
	running := map[string]any{"running": true, "last_cycle_ts": now}
	for i, s := range []struct {
		health map[string]any
		want   string
	}{
		{running, "clear"}, // whatever an earlier metricsd raised is over
		{running, ""},
		// An update restarts guardd twice, each time caught by one check.
		{stopped, ""}, {starting, ""}, {stopped, ""}, {running, ""},
		// A real stop: raised by the second check, repeated, and cleared at
		// once, even while guardd reports trouble of its own.
		{stopped, ""}, {stopped, "raise"}, {stopped, "raise"}, {stopped, "raise"}, {starting, "clear"}, {starting, ""}, {running, ""},
		// A guardd that crashes over and over and answers in between.
		{stopped, ""}, {starting, ""}, {stopped, ""}, {starting, ""}, {stopped, "raise"}, {starting, "raise"}, {running, "clear"},
	} {
		got := ""
		for _, o := range step(s.health) {
			if o.Subject != "guardd-service" || o.Rule != "security.engine_failing" {
				t.Fatalf("step %d: %+v", i, o)
			}
			got += map[bool]string{true: "raise", false: "clear"}[*o.Active]
		}
		if got != s.want {
			t.Fatalf("step %d: got %q, want %q", i, got, s.want)
		}
	}

	// guardd that cannot open its database says so itself; a second alert
	// follows only once those reports stop.
	sink.own = []alerts.OpenAlert{{Rule: "security.engine_failing", Subject: "guardd", LastSeen: now - 60}}
	if got := append(step(stopped), step(stopped)...); len(got) != 0 {
		t.Fatalf("guardd has reported this itself: %+v", got)
	}
	c.guardd = guarddWatch{} // the same right after metricsd starts
	if got := append(step(stopped), step(stopped)...); len(got) != 0 {
		t.Fatalf("guardd has reported this itself, metricsd is new: %+v", got)
	}
	c.guardd, sink.off = guarddWatch{}, true // and while alertd was restarting
	step(stopped)
	step(stopped)
	sink.off = false
	if got := step(stopped); len(got) != 0 {
		t.Fatalf("an alert nobody accepted was not raised: %+v", got)
	}
	sink.own[0].LastSeen = now - 600
	if got := step(stopped); len(got) != 1 || !*got[0].Active {
		t.Fatalf("guardd has gone quiet: %+v", got)
	}

	// Switched off while the alert is open: closed without "it works again".
	_ = srv.Close()
	GuarddConfigPath = filepath.Join(dir, "guardd.json")
	savedMarker := GuarddIdleMarker
	GuarddIdleMarker = filepath.Join(dir, "guardd-idle")
	t.Cleanup(func() { GuarddIdleMarker = savedMarker })
	for path, text := range map[string]string{GuarddConfigPath: `{"mode": "off"}`, GuarddIdleMarker: "off"} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if got := step(nil); len(got) != 1 || !got[0].Retired {
		t.Fatalf("switched off: %+v", got)
	}
}

// A backend that is gone, or a threshold that was switched off, takes its
// alert with it; a minute without data closes nothing.
func TestTrafficAlertsOfRemovedBackendsAreClosed(t *testing.T) {
	db := openTestDatabase(t)
	sink := &recordingSink{own: []alerts.OpenAlert{{Rule: "http.error_ratio", Subject: "be_gone"}, {Rule: "http.error_ratio", Subject: "be_site"},
		{Rule: "response.slow", Subject: "be_site"}, {Rule: "monitoring.paused", Subject: "metrics"}}}
	c := NewCollector(Config{PollIntervalSeconds: 10, AlertMinRequests: 1, AlertErrorRatioPercent: 50}, db, sink)
	c.websitesPath = filepath.Join(t.TempDir(), "websites.yml")
	c.hasBucket, c.bucketTS = true, 1000
	if _, err := c.flush(true); err != nil || len(sink.obs) != 0 {
		t.Fatalf("%v %+v", err, sink.obs)
	}
	id := objectID(t, db, "backend", "be_site", "")
	c.objectIDs[objectKey{"backend", "be_site", ""}] = id
	b := newBucket()
	b.Samples = 1
	c.buckets[id] = b
	if _, err := c.flush(true); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, o := range sink.obs {
		got = append(got, fmt.Sprintf("%s %s %t", o.Rule, o.Subject, o.Retired))
	}
	want := []string{"http.error_ratio be_site false", "http.error_ratio be_gone true", "response.slow be_site true"}
	if !slices.Equal(got, want) {
		t.Fatalf("%q", got)
	}
}
