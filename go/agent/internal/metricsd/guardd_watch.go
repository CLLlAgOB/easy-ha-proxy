package metricsd

import (
	"context"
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
// cycles, and raises the same rule guardd uses (security.engine_failing)
// when it does not. The subject is its own ("guardd-service", guardd's is
// "guardd"): this alert ends the moment guardd answers again, without
// touching what guardd says about itself, such as a log it cannot read.

var GuarddConfigPath = envDefault("GUARDD_CONFIG", "/opt/haproxy-admin/guardd.json")

// GuarddIdleMarker is left by guardd next to its socket while it idles on
// purpose (protection off and the request log off, the latter possibly
// switched in the panel and kept in guardd's database, not in guardd.json).
var GuarddIdleMarker = envDefault("GUARDD_IDLE_MARKER", filepath.Join(filepath.Dir(GuarddSocket), "guardd-idle"))

const (
	guarddWatchEvery   = 60 * time.Second
	guarddStaleSeconds = 300
	guarddWatchSubject = "guardd-service"
	// A restart (an update replaces guardd, the server boots) can be caught
	// by one check, not by two in a row. A guardd that keeps crashing can
	// answer in between: it is told by going away again and again without
	// ever running long enough to finish its start-up (startup_clear_pending).
	guarddProblemChecks = 2
	guarddUnstableStops = 3
	// guardd that reported trouble of its own this recently is alive and says
	// more than "it does not answer", such as a database it cannot open.
	guarddOwnReportSeconds = 300
)

type guarddWatch struct {
	last     time.Time
	problems int  // failed checks in a row
	stops    int  // times it went away since it last ran past its start-up
	raised   bool // alertd has accepted from this process that guardd stopped
	// cleared: alertd has accepted that guardd is running. False at start,
	// so an alert raised before metricsd restarted is closed too.
	cleared bool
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
// guardd answers {"ok": true, "engine": {...}, "database": {...}}.
func guarddProblem(answer map[string]any, err error, expected bool, now int64) string {
	if err != nil {
		if !expected {
			return ""
		}
		return "guardd does not answer: " + err.Error()
	}
	health, ok := answer["engine"].(map[string]any)
	if !ok {
		return "guardd answers without its engine state"
	}
	if running, _ := health["running"].(bool); !running {
		return "guardd answers, but its collector is not running"
	}
	last, ok := pyIntAny(health["last_cycle_ts"])
	if !ok {
		last, ok = pyIntAny(health["last_poll_ts"])
	}
	if !ok {
		return "guardd has not finished a cycle since it started"
	}
	if age := now - last; age > guarddStaleSeconds {
		return fmt.Sprintf("guardd has not finished a cycle for %d min", age/60)
	}
	return ""
}

func (c *Collector) watchGuardd(now int64) {
	if c.storage.alerts == nil || time.Since(c.guardd.last) < guarddWatchEvery {
		return
	}
	c.guardd.last = time.Now()
	health, err := unixGetJSON(c.guarddSocket, "/api/v1/guard/health", 10*time.Second)
	problem := guarddProblem(health, err, guarddExpected(GuarddConfigPath, GuarddIdleMarker), now)
	stopped := alerts.Observation{Rule: "security.engine_failing", Subject: guarddWatchSubject,
		Active: alerts.BoolPtr(true), Summary: "Adaptive protection has stopped",
		Detail: problem + ". No address is banned or released until it runs again."}
	if problem != "" {
		c.guardd.problems++
		if c.guardd.problems == 1 {
			c.guardd.stops++
		}
	} else {
		c.guardd.problems = 0
		engine, _ := health["engine"].(map[string]any)
		if starting, _ := engine["startup_clear_pending"].(bool); !starting {
			c.guardd.stops = 0
		}
		stopped.Summary = "Adaptive protection keeps restarting"
		stopped.Detail = "guardd answers now, but stopped several times without running for long. Bans may be late or missing."
	}
	if c.guardd.problems >= guarddProblemChecks || c.guardd.stops >= guarddUnstableStops {
		if !c.guardd.raised && guarddSpeaksForItself(c.storage.alerts, now) {
			return
		}
		c.guardd.cleared = false
		if observe(c.storage.alerts, stopped) {
			c.guardd.raised = true
		}
		return
	}
	if problem != "" || c.guardd.cleared {
		return
	}
	over := alerts.Observation{Rule: "security.engine_failing", Subject: guarddWatchSubject,
		Active: alerts.BoolPtr(false), Summary: "Adaptive protection is running"}
	if err != nil {
		// It does not answer because it was switched off: closed, not solved.
		over.Retired, over.Summary = true, "Adaptive protection is off"
	}
	c.guardd.raised = false
	c.guardd.cleared = observe(c.storage.alerts, over)
}

// openAlerts is what alertd currently holds, if it can be asked.
func openAlerts(sink alertSink) []alerts.OpenAlert {
	board, ok := sink.(interface {
		OpenAlerts(context.Context) []alerts.OpenAlert
	})
	if !ok {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return board.OpenAlerts(ctx)
}

func guarddSpeaksForItself(sink alertSink, now int64) bool {
	for _, open := range openAlerts(sink) {
		if open.Rule == "security.engine_failing" && open.Subject == "guardd" && now-open.LastSeen < guarddOwnReportSeconds {
			return true
		}
	}
	return false
}
