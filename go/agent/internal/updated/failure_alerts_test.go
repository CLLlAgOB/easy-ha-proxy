package updated

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/alerts"
)

// failureBoard is an alertd that shows the given update.failed alerts and
// remembers what was closed.
func failureBoard(t *testing.T, d *Daemon, open func() []string) func() []string {
	t.Helper()
	taken := failureReports(t, d, open)
	return func() []string {
		out := []string{}
		for _, o := range taken() {
			out = append(out, map[bool]string{true: "closed ", false: "raised "}[o.Retired]+o.Subject)
		}
		slices.Sort(out)
		return out
	}
}

// failureReports hands over the update.failed reports themselves.
func failureReports(t *testing.T, d *Daemon, open func() []string) func() []alerts.Observation {
	t.Helper()
	dir, err := os.MkdirTemp("", "ehp-alerts-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	listener, err := net.Listen("unix", filepath.Join(dir, "a.sock"))
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	reports := []alerts.Observation{}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			active := []map[string]string{{"rule": "backup.failed", "subject": "other"}}
			for _, s := range open() {
				active = append(active, map[string]string{"rule": "update.failed", "subject": s})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"active": active})
			return
		}
		var o alerts.Observation
		_ = json.NewDecoder(r.Body).Decode(&o)
		if o.Rule == "update.failed" {
			mu.Lock()
			reports = append(reports, o)
			mu.Unlock()
		}
	})}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	d.Alerts = alerts.NewClient(filepath.Join(dir, "a.sock"), "test")
	return func() []alerts.Observation {
		mu.Lock()
		defer mu.Unlock()
		out := reports
		reports = nil
		return out
	}
}

// A finished job closes the failures it has answered: the same kind of job,
// nothing it did not install.
func TestFinishedJobClosesItsEarlierFailures(t *testing.T) {
	d := newTestDaemon(t)
	open := []string{"auto-install", "unified-maintenance"}
	taken := failureBoard(t, d, func() []string { return open })
	job := func(operation, status string, components, done []any, deferred ...any) string {
		j, err := d.newJob(operation, map[string]any{"components": components, "status": status,
			"result": map[string]any{"components": done, "deferred_components": deferred}})
		if err != nil {
			t.Fatal(err)
		}
		return j["id"].(string)
	}
	osFailed := job("apply", "failed", []any{"os"}, nil)
	bothFailed := job("apply", "failed", []any{"os", "haproxy"}, nil)
	checkFailed := job("check", "failed", nil, nil)
	allFailed := job("apply", "failed", []any{"all"}, nil)
	open = append(open, osFailed, bothFailed, checkFailed, allFailed)

	d.settleJobFailures(job("apply", "completed", []any{"os", "haproxy"}, []any{"os"}, "haproxy"))
	if got := taken(); !slices.Equal(got, []string{"closed " + osFailed}) {
		t.Fatalf("haproxy was put off, so its failure stays: %v", got)
	}
	d.settleJobFailures(job("check", "completed", nil, nil))
	if got := taken(); !slices.Equal(got, []string{"closed " + checkFailed}) {
		t.Fatalf("a check answers a check: %v", got)
	}
	byHand := job("apply", "completed", []any{"changes"}, []any{"changes"})
	d.settleJobFailures(byHand)
	if got := taken(); !slices.Equal(got, []string{"closed " + allFailed}) {
		t.Fatalf("the same revision by a shorter way: %v", got)
	}
	// "all" that failed on its containers is answered by a job that looks at them.
	for _, code := range []string{"stale_plan", "verification_failed"} {
		if _, err := d.updateJob(allFailed, map[string]any{"error_code": code}); err != nil {
			t.Fatal(err)
		}
		d.settleJobFailures(byHand)
		if got := taken(); len(got) != 0 {
			t.Fatalf("%s: nobody checked the containers: %v", code, got)
		}
	}
	d.settleJobFailures(job("apply", "completed", []any{"all"}, []any{"all"}))
	if got := taken(); !slices.Equal(got, []string{"closed " + allFailed}) {
		t.Fatalf("a full update checks the containers: %v", got)
	}
	nightly := job("apply", "completed", []any{"daemons"}, []any{"daemons"})
	if _, err := d.updateJob(nightly, map[string]any{"scheduled": true}); err != nil {
		t.Fatal(err)
	}
	d.settleJobFailures(nightly)
	if got := taken(); !slices.Equal(got, []string{"closed auto-install"}) {
		t.Fatalf("the next automatic installation answers the last one: %v", got)
	}
	d.settleJobFailures(job("apply", "failed", []any{"os"}, nil))
	if got := taken(); len(got) != 0 {
		t.Fatalf("a failed job answers nothing: %v", got)
	}

	// A plan alone answers nothing: "not offered" may be "blocked".
	d.reportAvailability(planWith(map[string]any{"id": "all", "state": "blocked"}, map[string]any{"id": "os", "state": "current"}))
	if got := taken(); len(got) != 0 {
		t.Fatalf("%v", got)
	}
}

func TestPlanCurrent(t *testing.T) {
	item := func(id, state string) map[string]any { return map[string]any{"id": id, "state": state} }
	if !planCurrent(planWith(item("all", "current"), item("os", "current"))) || planCurrent(planWith()) ||
		planCurrent(planWith(item("all", "current"), item("haproxy", "blocked"))) ||
		planCurrent(planWith(item("all", "current"), item("os", "unknown"))) {
		t.Fatal("only a plan with every component current is current")
	}
}

// A candidate that moved between the check and the installation is not worth
// a message, whoever started the job; any other failure is.
func TestMovedCandidateRaisesNoAlert(t *testing.T) {
	d := newTestDaemon(t)
	taken := failureBoard(t, d, func() []string { return nil })
	for component, alerts := range map[string]int{"os": 0, "haproxy": 1} {
		j, err := d.newJob("apply", map[string]any{"components": []any{component}})
		if err != nil {
			t.Fatal(err)
		}
		lock, err := d.acquireOperation(false, false)
		if err != nil {
			t.Fatal(err)
		}
		// "os" is no longer offered by the plan (stale_plan); an HAProxy
		// update that is not last in the list is refused (invalid).
		plan, components := planWith(map[string]any{"id": "haproxy", "state": "available", "actionable": true},
			map[string]any{"id": "daemons", "state": "current"}), []string{component}
		if component == "haproxy" {
			plan = planWith(map[string]any{"id": "haproxy", "state": "available", "actionable": true},
				map[string]any{"id": "os", "state": "available", "actionable": true})
			components = []string{"haproxy", "os"}
		}
		if err := os.WriteFile(filepath.Join(d.Opts.ConfigDir, "metadata.yml"), []byte("configuration_pending: false\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		d.applyWorker(j["id"].(string), lock, plan, components, nil)
		failed, _ := d.loadJob(j["id"].(string), false)
		if failed["status"] != "failed" {
			t.Fatalf("%s: %v", component, failed)
		}
		if got := taken(); len(got) != alerts {
			t.Fatalf("%s (%v): alerts %v", component, failed["error"], got)
		}
	}
}

func TestSameHAProxyVersionIsOfferedAsARestart(t *testing.T) {
	offer := func(installed, available string) string {
		_, summary, _, _ := availabilityReport(planWith(map[string]any{"id": "haproxy", "state": "available", "actionable": true,
			"installed": installed, "available": available}))
		return strings.TrimPrefix(summary, "Software updates are available: ")
	}
	if got := offer("3.4.11", "3.4.11"); got != "HAProxy (restart with updated system libraries)" {
		t.Fatal(got)
	}
	if got := offer("3.4.10", "3.4.11"); got != "HAProxy 3.4.10 → 3.4.11" {
		t.Fatal(got)
	}
}

// The alert and the job say why the installer stopped, not only that it did.
func TestFailedComponentNamesTheReason(t *testing.T) {
	d := newTestDaemon(t)
	cli := filepath.Join(t.TempDir(), "cli")
	saved := agentBinary
	agentBinary = filepath.Join(filepath.Dir(cli), "agent")
	t.Cleanup(func() { agentBinary = saved })
	plan := planWith(map[string]any{"id": "os", "state": "available", "actionable": true})
	for k, v := range map[string]any{"schema_version": 1, "source_channel": "github", "image_channel": "latest", "branch": "main"} {
		plan[k] = v
	}
	fresh, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(agentBinary, []byte("#!/bin/sh\ncat <<'EOF'\n"+string(fresh)+"\nEOF\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cli, []byte("#!/bin/sh\necho working\nprintf '\\nERROR: Invalid runtime YAML websites.yml: sites[3]: bad\\n' >&2\nexit 2\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	d.Opts.CLIPath = cli
	j, err := d.newJob("apply", map[string]any{"components": []any{"os"}})
	if err != nil {
		t.Fatal(err)
	}
	lock, err := d.acquireOperation(false, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d.Opts.ConfigDir, "metadata.yml"), []byte("configuration_pending: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d.applyWorker(j["id"].(string), lock, plan, []string{"os"}, nil)
	failed, _ := d.loadJob(j["id"].(string), false)
	if want := "component update failed: os (exit code 2): Invalid runtime YAML websites.yml: sites[3]: bad"; failed["error"] != want {
		t.Fatalf("%v", failed["error"])
	}
	earlier := "\n=== Applying component: all ===\nERROR: old\n=== Applying component: os ===\nno reason\n"
	if got := installerReason(earlier); got != "" {
		t.Fatalf("another component's error: %q", got)
	}
	step := "apply playbook: haproxy/config: Decode: sites[0]: bad\nRECAP failed=1\n\nERROR: command failed with exit code 1.\n"
	if got := installerReason(step); got != ": haproxy/config: Decode: sites[0]: bad" {
		t.Fatalf("a failed step: %q", got)
	}
}
