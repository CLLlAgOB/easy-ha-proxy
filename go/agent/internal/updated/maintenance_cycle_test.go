package updated

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/pyx"
)

// cycleStand is a gateway inside its maintenance window whose project updates
// are already installed. The agent notes what it was asked for and reports the
// given HAProxy component; tail is what it does before it exits.
func cycleStand(t *testing.T, haproxy map[string]any, tail string) (d *Daemon, asked func() []string) {
	t.Helper()
	d = newTestDaemon(t)
	saved := agentBinary
	agentBinary = filepath.Join(d.Opts.ConfigDir, "test-agent")
	t.Cleanup(func() { agentBinary = saved })
	d.commandRunner = func(_ time.Duration, _ []string, argv ...string) (int, string, string, error) {
		return 0, `{"ok":true,"services":[]}`, "", nil
	}
	d.sleep = func(time.Duration) { time.Sleep(20 * time.Millisecond) }

	plan := planWith(haproxy, map[string]any{"id": "all", "state": "current"}, map[string]any{"id": "os", "state": "current"})
	for k, v := range map[string]any{"schema_version": 1, "source_channel": "github", "image_channel": "latest", "branch": "main"} {
		plan[k] = v
	}
	raw, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	calls := filepath.Join(t.TempDir(), "calls")
	script := `#!/bin/sh
echo "$1 $2" >> '` + calls + `'
exec 9>>'` + d.Opts.MaintenanceLockPath + `'
` + tail + `
case "$1:$2" in
update-plan:*) cat <<'EOF'
` + string(raw) + `
EOF
;;
haproxy-migrate:patch) echo '{"id":"2df6ba21bafee12cb8ae3d7a5d382aaa","kind":"patch","phase":"committed","target_verified":true,"updated_at":2}' > '` + d.Opts.HAProxyUpdateState + `' ;;
os-security:*|service-restarts:*)
  while [ "$1" != --request-id ]; do shift; done
  printf '{"ok":true,"applied":true,"verified":true,"request_id":"%s","restart":{"services":[],"checked_at":1,"reboot_required":false}}\n' "$2" ;;
esac
`
	now := time.Now()
	start := now.Hour()
	for path, body := range map[string]string{
		agentBinary: script, d.Opts.RebootRequiredPath: "",
		filepath.Join(d.Opts.ConfigDir, "metadata.yml"): "configuration_pending: false\n",
	} {
		if err := os.WriteFile(path, []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Dir(d.Opts.HAProxyUpdateState), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(d.Opts.OSSecurityRoot(), 0o700); err != nil {
		t.Fatal(err)
	}
	policy := strings.Repeat("a", 32)
	settings := map[string]any{"auto_install": true, "auto_install_unified": true, "auto_install_start": start,
		"auto_install_end": (start + 2) % 24, "maintenance_revision": policy, "maintenance_updated_at": 1}
	if err := d.atomicJSON(d.Opts.SettingsPath(), settings); err != nil {
		t.Fatal(err)
	}
	window := mwWindow(d.localTime(), int64(start), int64((start+2)%24))
	if err := d.atomicJSON(d.Opts.MaintenanceCyclePath(), map[string]any{"night": window["key"], "revision": policy,
		"outcome": "resume", "started_at": pyx.UTCNow()}); err != nil {
		t.Fatal(err)
	}
	return d, func() []string {
		raw, _ := os.ReadFile(calls)
		return strings.Split(strings.TrimSpace(string(raw)), "\n")
	}
}

// A backup may start at the same time: every stage waits for it.
func TestTheNightWaitsForAnotherOperation(t *testing.T) {
	// The lock stays held for a moment after each step.
	d, asked := cycleStand(t, map[string]any{"id": "haproxy", "state": "available", "actionable": true,
		"installed": "3.4.10", "available": "3.4.11", "available_version": "3.4.11"}, "flock -n 9 && sleep 0.3 &")
	hold := d.tryMaintenanceLock()
	released := false
	d.sleep = func(time.Duration) {
		if !released {
			released = true
			dropMaintenanceLock(hold)
		}
		time.Sleep(20 * time.Millisecond)
	}
	outcome, err := d.unifiedMaintenanceTick()
	record, _ := d.safeJSONFile(d.Opts.MaintenanceCyclePath())
	if err != nil || outcome != "reboot-scheduled" {
		t.Fatalf("%q %v, stage %v: %v; %v", outcome, err, record["stage"], record["error"], asked())
	}
	for _, want := range []string{"os-security install", "haproxy-migrate patch", "service-restarts restart"} {
		if !slices.Contains(asked(), want) {
			t.Fatalf("%q did not run: %v", want, asked())
		}
	}
}

func TestTheNightStopsWaitingWhenTheWindowCloses(t *testing.T) {
	d, asked := cycleStand(t, map[string]any{"id": "haproxy", "state": "current"}, "")
	hold := d.tryMaintenanceLock()
	defer dropMaintenanceLock(hold)
	now := time.Now()
	d.now = func() time.Time { return now }
	d.sleep = func(step time.Duration) { now = now.Add(step * 100) }
	if outcome, err := d.unifiedMaintenanceTick(); err != nil || outcome != "deferred" {
		t.Fatalf("%q %v; %v", outcome, err, asked())
	}
}

// HAProxy that the panel cannot update is not a reason to skip the restarts.
func TestTheNightGoesOnWhereHAProxyIsUpdatedByHand(t *testing.T) {
	blocked := func(qualified, reload bool, available string) map[string]any {
		return map[string]any{"id": "haproxy", "state": "blocked", "installed": "3.0.11-1", "available": available,
			"details": map[string]any{"qualified": qualified, "needs_reload": reload}}
	}
	for _, tc := range []struct {
		name    string
		haproxy map[string]any
		outcome string
		alerts  string
	}{
		{"a replaced library", blocked(false, true, "3.0.11-1"), "reboot-scheduled", ""},
		{"a newer package", blocked(false, false, "3.0.12-1"), "reboot-scheduled", "raised unified-maintenance"},
		{"a failed controlled update", blocked(true, true, "3.0.11-1"), "failed", "raised unified-maintenance"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, asked := cycleStand(t, tc.haproxy, "")
			taken := failureBoard(t, d, func() []string { return nil })
			outcome, err := d.unifiedMaintenanceTick()
			if err != nil || outcome != tc.outcome {
				t.Fatalf("%q %v; %v", outcome, err, asked())
			}
			if ran := slices.Contains(asked(), "service-restarts restart"); ran != (tc.outcome != "failed") {
				t.Fatalf("service restarts ran: %v", ran)
			}
			if got := strings.Join(taken(), ","); got != tc.alerts {
				t.Fatalf("alerts %q, want %q", got, tc.alerts)
			}
		})
	}
}

// The alert about HAProxy says that the rest was done only when it was.
func TestTheHAProxyAlertTellsWhetherTheRestWasDone(t *testing.T) {
	const byHand = "HAProxy has to be updated or reloaded by hand on this system; the rest of the maintenance "
	for _, tc := range []struct {
		name    string
		closes  bool
		busy    bool
		outcome string
		alert   string
	}{
		{"finished", false, false, "reboot-scheduled", byHand + "went on"},
		{"the window closed", true, false, "deferred", byHand + "was not finished"},
		{"the window closed during a backup", true, true, "deferred", byHand + "was not finished"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, asked := cycleStand(t, map[string]any{"id": "haproxy", "state": "blocked", "installed": "3.0.11-1", "available": "3.0.12-1",
				"details": map[string]any{"qualified": false, "needs_reload": true}}, "")
			taken := failureReports(t, d, func() []string { return nil })
			late := time.Duration(0)
			var backup *os.File
			t.Cleanup(func() { dropMaintenanceLock(backup) })
			d.now = func() time.Time {
				// HAProxy has been checked.
				if tc.closes && slices.Contains(asked(), "update-plan --format") {
					if !tc.busy {
						late = 3 * time.Hour
					} else if backup == nil {
						backup = d.tryMaintenanceLock()
					}
				}
				return time.Now().Add(late)
			}
			d.sleep = func(time.Duration) {
				if backup != nil {
					late = 3 * time.Hour
				}
				time.Sleep(20 * time.Millisecond)
			}
			outcome, err := d.unifiedMaintenanceTick()
			if err != nil || outcome != tc.outcome {
				t.Fatalf("%q %v; %v", outcome, err, asked())
			}
			if ran := slices.Contains(asked(), "service-restarts restart"); ran == tc.closes {
				t.Fatalf("service restarts ran: %v", ran)
			}
			if got := taken(); len(got) != 1 || got[0].Summary != tc.alert {
				t.Fatalf("alerts %+v, want %q", got, tc.alert)
			}
		})
	}
}

// The guard may be killed alone: the broker lives on and starts what the
// guard had stopped.
func TestContainersAreStartedAfterAKilledJob(t *testing.T) {
	for phase, want := range map[string]string{"upgrading": "os-upgrade-guard --recover-runtime\n", "failed": ""} {
		t.Run(phase, func(t *testing.T) {
			d := newTestDaemon(t)
			d.sleep = func(time.Duration) {}
			plan := planWith(map[string]any{"id": "os", "state": "available", "actionable": true})
			for k, v := range map[string]any{"schema_version": 1, "source_channel": "github", "image_channel": "latest", "branch": "main"} {
				plan[k] = v
			}
			raw, err := json.Marshal(plan)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(d.Opts.OSSecurityRoot(), 0o700); err != nil {
				t.Fatal(err)
			}
			journal := filepath.Join(d.Opts.OSSecurityRoot(), "runtime-maintenance.json")
			calls := filepath.Join(t.TempDir(), "calls")
			saved := agentBinary
			agentBinary = filepath.Join(d.Opts.ConfigDir, "test-agent")
			t.Cleanup(func() { agentBinary = saved })
			d.Opts.CLIPath = filepath.Join(d.Opts.ConfigDir, "test-cli")
			for path, body := range map[string]string{
				// The tool takes the maintenance lock itself.
				agentBinary: `#!/bin/sh
case "$1" in
update-plan) cat <<'EOF'
` + string(raw) + `
EOF
;;
os-upgrade-guard)
  flock -n '` + d.Opts.MaintenanceLockPath + `' true || exit 1
  echo "$1 $2" >> '` + calls + `'
  echo '{"phase":"recovered"}' > '` + journal + `' ;;
esac
`,
				d.Opts.CLIPath: "#!/bin/sh\necho '{\"phase\":\"" + phase + "\"}' > '" + journal + "'\nkill -9 $$\n",
				filepath.Join(d.Opts.ConfigDir, "metadata.yml"): "configuration_pending: false\n",
			} {
				if err := os.WriteFile(path, []byte(body), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			job, err := d.newJob("apply", map[string]any{"components": []any{"os"}})
			if err != nil {
				t.Fatal(err)
			}
			lock, err := d.acquireOperation(false, false)
			if err != nil {
				t.Fatal(err)
			}
			d.applyWorker(job["id"].(string), lock, plan, []string{"os"}, nil)
			if ended, _ := d.loadJob(job["id"].(string), false); ended["status"] != "failed" {
				t.Fatalf("%v", ended)
			}
			if got, _ := os.ReadFile(calls); string(got) != want {
				t.Fatalf("asked for %q, want %q", got, want)
			}
			if d.maintenanceLockBusy() {
				t.Fatal("the maintenance lock is still held")
			}
		})
	}
}

func TestInterruptedRuntimeUpgradeIsRecoveredAtTheStart(t *testing.T) {
	for _, tc := range []struct {
		phase    string
		failures int
		calls    int
		alert    string
	}{
		{"upgrading", 0, 1, ""},
		{"stopping", 1, 2, ""},
		{"restoring", 99, runtimeRecoveryAttempts, "raised runtime-recovery"},
		{"completed", 0, 0, ""},
		{"failed", 0, 0, ""},
		{"recovery_required", 0, 0, ""},
	} {
		t.Run(tc.phase, func(t *testing.T) {
			d := newTestDaemon(t)
			taken := failureBoard(t, d, func() []string { return nil })
			d.sleep = func(time.Duration) {}
			journal := filepath.Join(d.Opts.OSSecurityRoot(), "runtime-maintenance.json")
			if err := os.MkdirAll(d.Opts.OSSecurityRoot(), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := d.atomicJSON(journal, map[string]any{"phase": tc.phase, "containers": []any{}}); err != nil {
				t.Fatal(err)
			}
			calls := filepath.Join(t.TempDir(), "calls")
			saved := agentBinary
			agentBinary = filepath.Join(d.Opts.ConfigDir, "test-agent")
			t.Cleanup(func() { agentBinary = saved })
			script := `#!/bin/sh
echo "$*" >> '` + calls + `'
test "$(wc -l < '` + calls + `')" -gt ` + pyx.Str(tc.failures) + ` || exit 1
echo '{"phase":"recovered"}' > '` + journal + `'
`
			if err := os.WriteFile(agentBinary, []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}
			d.recoverInterruptedRuntime()
			raw, _ := os.ReadFile(calls)
			want := strings.Repeat("os-upgrade-guard --recover-runtime --state-root "+d.Opts.OSSecurityRoot()+"\n", tc.calls)
			if string(raw) != want {
				t.Fatalf("asked for:\n%swant:\n%s", raw, want)
			}
			if got := strings.Join(taken(), ","); got != tc.alert {
				t.Fatalf("alerts %q, want %q", got, tc.alert)
			}
		})
	}
}

// A backup that started first holds the lock for longer than the attempts last.
func TestRuntimeRecoveryWaitsForABackup(t *testing.T) {
	d := newTestDaemon(t)
	taken := failureBoard(t, d, func() []string { return nil })
	journal := filepath.Join(d.Opts.OSSecurityRoot(), "runtime-maintenance.json")
	if err := os.MkdirAll(d.Opts.OSSecurityRoot(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := d.atomicJSON(journal, map[string]any{"phase": "upgrading"}); err != nil {
		t.Fatal(err)
	}
	calls := filepath.Join(t.TempDir(), "calls")
	saved := agentBinary
	agentBinary = filepath.Join(d.Opts.ConfigDir, "test-agent")
	t.Cleanup(func() { agentBinary = saved })
	if err := os.WriteFile(agentBinary, []byte("#!/bin/sh\necho x >> '"+calls+"'\necho '{\"phase\":\"recovered\"}' > '"+journal+"'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	backup := d.tryMaintenanceLock()
	var waited time.Duration
	d.sleep = func(step time.Duration) {
		waited += step
		if waited >= 30*time.Minute && backup != nil {
			dropMaintenanceLock(backup)
			backup = nil
		}
	}
	d.recoverInterruptedRuntime()
	raw, _ := os.ReadFile(calls)
	if alerts := taken(); string(raw) != "x\n" || len(alerts) != 0 {
		t.Errorf("after %s: recovery ran %q, alerts %v", waited, raw, alerts)
	}
}

// A job that outlived its broker keeps the maintenance lock that broker held,
// and the binary it installed is picked up.
func TestSurvivingJobKeepsTheMaintenanceLock(t *testing.T) {
	d := newTestDaemon(t)
	d.transient = func() bool { return true }
	unit := "easy-ha-proxy-updated-job-0123456789ab.service"
	polls, restarts := 0, 0
	d.commandRunner = func(_ time.Duration, _ []string, argv ...string) (int, string, string, error) {
		switch argv[1] {
		case "list-units":
			return 0, unit + " loaded activating start\n", "", nil
		case "show":
			polls++
			if polls > 3 {
				return 0, "LoadState=not-found\n", "", nil
			}
			return 0, "LoadState=loaded\nActiveState=activating\nSubState=start\nJob=7\n", "", nil
		case "try-restart":
			restarts++
		}
		return 0, "", "", nil
	}
	d.sleep = func(time.Duration) {
		if !d.maintenanceLockBusy() {
			t.Error("the lock is free while the job runs")
		}
	}
	if err := os.WriteFile(d.Opts.RestartRequestMarker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.recoverStaleJobs(); err != nil {
		t.Fatal(err)
	}
	if d.maintenanceLockBusy() {
		t.Fatal("the lock is still held after the job")
	}
	if polls != 4 || restarts != 1 || exists(d.Opts.RestartRequestMarker) {
		t.Fatalf("polls %d, restarts %d", polls, restarts)
	}
}

func TestTransientJobEndsWithoutItsBroker(t *testing.T) {
	d := newTestDaemon(t)
	var started []string
	d.commandRunner = func(_ time.Duration, _ []string, argv ...string) (int, string, string, error) {
		if argv[0] == systemdRunPath {
			started = argv
		}
		return 0, "LoadState=loaded\nActiveState=active\nSubState=exited\nExecMainStatus=0\n", "", nil
	}
	if _, _, err := d.runTransientCommand(pyx.UUIDHex(), []string{"/bin/true"}, 100, ""); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(started, "TimeoutStartSec=160") {
		t.Fatalf("%v", started)
	}
}

// The history is display text that a slow route to GitHub leaves out.
func TestAMissingChangelogDoesNotChangeTheCandidate(t *testing.T) {
	plan := func(details map[string]any) map[string]any {
		return planWith(map[string]any{"id": "all", "state": "available", "actionable": true, "available": "b", "details": details})
	}
	with := plan(map[string]any{"scope": "full", "changelog": []any{"one"}})
	if err := validateFreshCandidates(with, plan(map[string]any{"scope": "full"}), []string{"all"}); err != nil {
		t.Fatal(err)
	}
	if err := validateFreshCandidates(with, plan(map[string]any{"scope": "part", "changelog": []any{"one"}}), []string{"all"}); err == nil {
		t.Fatal("another scope passed for the same candidate")
	}
}
