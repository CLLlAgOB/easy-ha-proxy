package metricsd

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/alerts"
)

// The adaptive protection engine reports its own failures, but only from
// inside its collector: a guardd that is gone, hung or never got past its
// start cannot. metricsd already talks to guardd every minute for the
// digests, so it also checks from outside that guardd still finishes its
// cycles, and raises the same rule guardd uses (security.engine_failing,
// subject "guardd") when it does not. alertd's trigger delay keeps a
// restart from alerting.

var GuarddConfigPath = envDefault("GUARDD_CONFIG", "/opt/haproxy-admin/guardd.json")

// GuarddIdleMarker is left by guardd next to its socket while it idles on
// purpose (protection off and the request log off, the latter possibly
// switched in the panel and kept in guardd's database, not in guardd.json).
var GuarddIdleMarker = envDefault("GUARDD_IDLE_MARKER", filepath.Join(filepath.Dir(GuarddSocket), "guardd-idle"))

const (
	guarddWatchEvery   = 60 * time.Second
	guarddStaleSeconds = 300
)

type guarddWatch struct {
	last   time.Time
	raised bool
}

// guarddExpected says whether guardd should be answering: with adaptive
// protection off and the request log off it idles without its API, and says
// so with its idle marker. A missing or unreadable file is guardd's default,
// monitor. With protection off and no marker guardd runs for its request log
// (switched on in the file or in the panel), or is starting, or is gone.
func guarddExpected(path, idleMarker string) bool {
	raw, err := os.ReadFile(path)
	if err != nil {
		return true
	}
	var cfg map[string]any
	if json.Unmarshal(raw, &cfg) != nil {
		return true
	}
	mode, _ := cfg["mode"].(string)
	if strings.ToLower(strings.TrimSpace(mode)) != "off" {
		return true
	}
	_, err = os.Stat(idleMarker)
	return err != nil
}

// guarddProblem is what is wrong with guardd from outside, or "".
// failures is guardd's own consecutive failure count (-1 when unknown).
// guardd answers {"ok": true, "engine": {...}, "database": {...}}.
func guarddProblem(answer map[string]any, err error, expected bool, now int64) (string, int64) {
	if err != nil {
		if !expected {
			return "", -1
		}
		return "guardd does not answer: " + err.Error(), -1
	}
	health, ok := answer["engine"].(map[string]any)
	if !ok {
		return "guardd answers without its engine state", -1
	}
	failures, ok := pyIntAny(health["consecutive_failures"])
	if !ok {
		failures = -1
	}
	if running, _ := health["running"].(bool); !running {
		return "guardd answers, but its collector is not running", failures
	}
	last, ok := pyIntAny(health["last_cycle_ts"])
	if !ok {
		last, ok = pyIntAny(health["last_poll_ts"])
	}
	if !ok {
		return "guardd has not finished a cycle since it started", failures
	}
	if age := now - last; age > guarddStaleSeconds {
		return fmt.Sprintf("guardd has not finished a cycle for %d min", age/60), failures
	}
	return "", failures
}

func (c *Collector) watchGuardd(now int64) {
	if c.storage.alerts == nil || time.Since(c.guardd.last) < guarddWatchEvery {
		return
	}
	c.guardd.last = time.Now()
	health, err := unixGetJSON(c.guarddSocket, "/api/v1/guard/health", 10*time.Second)
	problem, failures := guarddProblem(health, err, guarddExpected(GuarddConfigPath, GuarddIdleMarker), now)
	if problem != "" {
		c.guardd.raised = true
		observe(c.storage.alerts, alerts.Observation{Rule: "security.engine_failing", Subject: "guardd",
			Active: alerts.BoolPtr(true), Summary: "Adaptive protection has stopped",
			Detail: problem + ". No address is banned or released until it runs again."})
		return
	}
	// Cleared only when raised here, on guardd's own healthy answer (a
	// request that failed says nothing), never over guardd's own report of
	// failing polls, and never while guardd is still waiting out its start-up
	// blind-log holdoff (guardd itself clears the alert once that passes).
	startupPending := false
	if eng, ok := health["engine"].(map[string]any); ok {
		startupPending, _ = eng["startup_clear_pending"].(bool)
	}
	if err == nil && c.guardd.raised && failures == 0 && !startupPending {
		c.guardd.raised = false
		observe(c.storage.alerts, alerts.Observation{Rule: "security.engine_failing", Subject: "guardd",
			Active: alerts.BoolPtr(false), Summary: "Adaptive protection is running"})
	}
}
