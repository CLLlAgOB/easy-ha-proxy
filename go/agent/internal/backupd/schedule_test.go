package backupd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeSystemctl records its calls with the age of the timer's stamp, and fails
// while "$dir/fails" exists.
func fakeSystemctl(t *testing.T, d *Daemon) (dir string, calls func() string) {
	t.Helper()
	dir = t.TempDir()
	d.systemctl = filepath.Join(dir, "systemctl")
	d.Opts.TimerStampPath = filepath.Join(dir, "stamp")
	script := "#!/bin/sh\ncd " + dir + "\n[ -e stamp ] && [ -z \"$(find stamp -mmin -5)\" ] && printf 'old stamp: ' >> calls\n" +
		"echo \"$*\" >> calls\n[ ! -e fails ]\n"
	if err := os.WriteFile(d.systemctl, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return dir, func() string {
		raw, _ := os.ReadFile(filepath.Join(dir, "calls"))
		_ = os.Remove(filepath.Join(dir, "calls"))
		return string(raw)
	}
}

// The timer is stopped first: a running one fires on the reload when the new
// time has passed today.
const (
	savedTimer  = "stop easy-ha-proxy-backup.timer\ndaemon-reload\nstart easy-ha-proxy-backup.timer\n"
	syncedTimer = "is-active --quiet easy-ha-proxy-backup.timer\n" + savedTimer
)

func wantTimer(t *testing.T, d *Daemon, at string) {
	t.Helper()
	raw, err := os.ReadFile(d.Opts.TimerDropinPath())
	if at == "" {
		if !os.IsNotExist(err) {
			t.Fatalf("a drop-in exists: %q %v", raw, err)
		}
		return
	}
	if err != nil || !strings.Contains(string(raw), "OnCalendar=*-*-* "+at+":00\n") {
		t.Fatalf("the timer should run at %s: %q %v", at, raw, err)
	}
}

func TestSavingTheSameTimeRepairsTheTimer(t *testing.T) {
	d := newTestDaemon(t)
	dir, calls := fakeSystemctl(t, d)
	save := func(at string) error {
		_, err := call(t, d, map[string]any{"action": "schedule_save", "time": at})
		return err
	}
	const applied = savedTimer
	if err := save("03:20"); err != nil || calls() != "" {
		t.Fatalf("the packaged time needs no drop-in: %v", err)
	}
	fails := filepath.Join(dir, "fails")
	for _, from := range []string{"", "05:00"} {
		if err := os.WriteFile(fails, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := save("06:00"); err == nil {
			t.Fatal("a timer that was not updated was reported as saved")
		}
		wantTimer(t, d, from)
		_ = os.Remove(fails)
		calls()
		if err := save("06:00"); err != nil || calls() != applied {
			t.Fatalf("the second save did not repair the timer: %v", err)
		}
		wantTimer(t, d, "06:00")
		if err := save("06:00"); err != nil || calls() != "" {
			t.Fatalf("an unchanged time touched the timer: %v", err)
		}
		if err := save("05:00"); err != nil {
			t.Fatal(err)
		}
		calls()
	}
}

// A restore brings the schedule, but not the drop-in systemd reads.
func TestARestoredTimeReachesTheTimer(t *testing.T) {
	d := newTestDaemon(t)
	_, calls := fakeSystemctl(t, d)
	restored := func(at string) {
		if err := d.atomicJSON(d.Opts.SchedulePath, map[string]any{"time": at}, 0o600); err != nil {
			t.Fatal(err)
		}
		d.syncTimerTime()
	}
	d.syncTimerTime()
	restored("03:20")
	wantTimer(t, d, "")
	restored("05:00")
	wantTimer(t, d, "05:00")
	if got := calls(); got != syncedTimer {
		t.Fatalf("calls %q", got)
	}
	d.syncTimerTime()
	if got := calls(); got != "" {
		t.Fatalf("nothing to do, but %q", got)
	}
	// Without a schedule there is nothing to go by.
	if err := os.Remove(d.Opts.SchedulePath); err != nil {
		t.Fatal(err)
	}
	d.syncTimerTime()
	wantTimer(t, d, "05:00")
	restored("03:20")
	wantTimer(t, d, "03:20")
	calls()

	byHand := "[Timer]\nOnCalendar=\nOnCalendar=Sun *-*-* 02:00:00\n"
	if err := os.WriteFile(d.Opts.TimerDropinPath(), []byte(byHand), 0o644); err != nil {
		t.Fatal(err)
	}
	d.syncTimerTime()
	mustCall(t, d, map[string]any{"action": "schedule_save", "time": "03:20"})
	if raw, _ := os.ReadFile(d.Opts.TimerDropinPath()); string(raw) != byHand || calls() != "" {
		t.Fatalf("a drop-in edited by hand was replaced: %q", raw)
	}
}

func TestAPanelRestoreSetsTheTimer(t *testing.T) {
	d := newTestDaemon(t)
	_, calls := fakeSystemctl(t, d)
	if err := d.atomicJSON(d.Opts.SchedulePath, map[string]any{"time": "05:00"}, 0o600); err != nil {
		t.Fatal(err)
	}
	backupInspectRestoreRoundTrip(t, d)
	d.opMu.Lock() // the worker holds it to its end
	defer d.opMu.Unlock()
	wantTimer(t, d, "05:00")
	if got := calls(); !strings.HasSuffix(got, syncedTimer) {
		t.Fatalf("calls %q", got)
	}
}

// The timer unit is installed after the daemon on a new server: the drop-in
// has to be there by then.
func TestTheRestoredTimeWaitsForATimerThatIsNotInstalledYet(t *testing.T) {
	d := newTestDaemon(t)
	dir, _ := fakeSystemctl(t, d)
	if err := os.WriteFile(filepath.Join(dir, "fails"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.atomicJSON(d.Opts.SchedulePath, map[string]any{"time": "05:00"}, 0o600); err != nil {
		t.Fatal(err)
	}
	d.syncTimerTime()
	wantTimer(t, d, "05:00")
}

// Systemd did not take the restored time: the next start or save has to see it.
func TestAFailedTimerUpdateIsTriedAgain(t *testing.T) {
	d := newTestDaemon(t)
	dir, calls := fakeSystemctl(t, d)
	unit, fails := strings.TrimSuffix(d.Opts.TimerDropinDir, ".d"), filepath.Join(dir, "fails")
	if err := os.WriteFile(unit, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	failedSync := func(at string) {
		t.Helper()
		if err := os.WriteFile(fails, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := d.atomicJSON(d.Opts.SchedulePath, map[string]any{"time": at}, 0o600); err != nil {
			t.Fatal(err)
		}
		d.syncTimerTime()
		_ = os.Remove(fails)
		calls()
	}
	failedSync("05:00")
	d.syncTimerTime()
	if got := calls(); got != syncedTimer {
		t.Fatalf("the next start: %q", got)
	}
	wantTimer(t, d, "05:00")
	failedSync("06:00")
	mustCall(t, d, map[string]any{"action": "schedule_save", "time": "06:00"})
	if got := calls(); got != savedTimer {
		t.Fatalf("the next save: %q", got)
	}
	wantTimer(t, d, "06:00")
}

// A persistent timer takes a new time that has passed today for a missed run.
func TestANewTimeDoesNotStartABackupTheSameDay(t *testing.T) {
	d := newTestDaemon(t)
	_, calls := fakeSystemctl(t, d)
	lastNight := time.Now().Add(-10 * time.Hour)
	if err := os.WriteFile(d.Opts.TimerStampPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(d.Opts.TimerStampPath, lastNight, lastNight); err != nil {
		t.Fatal(err)
	}
	mustCall(t, d, map[string]any{"action": "schedule_save", "time": "04:00"})
	if got := calls(); got != savedTimer {
		t.Fatalf("calls %q", got)
	}
}

func TestADestinationOfTheScheduleCannotBeDeleted(t *testing.T) {
	d := newTestDaemon(t)
	for _, name := range []string{"nas", "cloud"} {
		mustCall(t, d, map[string]any{"action": "destination_save", "name": name, "type": "s3",
			"endpoint": "https://192.0.2.10", "bucket": "backups", "access_key": "TESTKEY", "secret_key": "made-up"})
	}
	mustCall(t, d, map[string]any{"action": "schedule_save", "enabled": true, "passphrase": "a stored passphrase",
		"destinations": []any{"nas"}})
	remove := func(name string) error {
		_, err := call(t, d, map[string]any{"action": "destination_delete", "name": name})
		return err
	}
	if err := remove("nas"); err == nil || !strings.HasPrefix(err.Error(), "the backup schedule sends copies to this destination") {
		t.Fatalf("delete: %v", err)
	}
	if _, err := d.loadDestination("nas"); err != nil {
		t.Fatalf("the refused deletion removed it: %v", err)
	}
	if err := remove("cloud"); err != nil {
		t.Fatal(err)
	}
	mustCall(t, d, map[string]any{"action": "schedule_save", "enabled": false, "destinations": []any{}})
	if err := remove("nas"); err != nil {
		t.Fatal(err)
	}
}

func TestAScheduledBackupWaitsForABusyLock(t *testing.T) {
	d := newTestDaemon(t)
	mustCall(t, d, map[string]any{"action": "schedule_save", "passphrase": "a stored passphrase", "quiesce": false})
	lock, err := d.acquireOperation()
	if err != nil {
		t.Fatal(err)
	}
	if err := d.atomicJSON(d.Opts.SchedulePath, map[string]any{
		"enabled": true, "destinations": []string{"missing"}, "quiesce": false}, 0o600); err != nil {
		t.Fatal(err)
	}
	// Somebody waits for "Run it now": it says at once that the lock is taken.
	now := waitJob(t, d, mustCall(t, d, map[string]any{"action": "run_scheduled", "on_demand": true})["job_id"].(string))
	if now["status"] != "failed" || now["error"] != "another backup operation is already active" {
		t.Fatalf("on demand: %v", now)
	}
	d.scheduledMu.Lock() // the job is saved as ended just before its run is
	d.scheduledMu.Unlock()
	wait := d.sleep
	released := false
	d.sleep = func(duration time.Duration) {
		if duration == 30*time.Second && !released {
			released = true
			d.releaseOperation(lock)
		}
		wait(duration)
	}
	job := waitJob(t, d, mustCall(t, d, map[string]any{"action": "run_scheduled"})["job_id"].(string))
	if output, _ := job["output"].(map[string]any); !released || !truthy(output["backup_id"]) {
		t.Fatalf("no backup was made after the lock was free: %v", job)
	}
}

// The wait can take hours, and the schedule can be saved during it.
func TestAWaitingScheduledBackupFollowsTheSchedule(t *testing.T) {
	for name, tc := range map[string]struct {
		save map[string]any
		want string // of the job's error; empty: no backup at all
	}{
		"switched off": {map[string]any{"enabled": false, "destinations": []any{}}, ""},
		"changed":      {map[string]any{"destinations": []any{"new"}, "passphrase": "a newer passphrase"}, "new: "},
	} {
		t.Run(name, func(t *testing.T) {
			d := newTestDaemon(t)
			for _, name := range []string{"old", "new"} {
				mustCall(t, d, map[string]any{"action": "destination_save", "name": name, "type": "s3",
					"endpoint": "https://192.0.2.10", "bucket": "backups", "access_key": "TESTKEY", "secret_key": "made-up"})
			}
			mustCall(t, d, map[string]any{"action": "schedule_save", "enabled": true, "passphrase": "a stored passphrase",
				"quiesce": false, "destinations": []any{"old"}})
			lock, err := d.acquireOperation()
			if err != nil {
				t.Fatal(err)
			}
			wait, saved := d.sleep, false
			d.sleep = func(duration time.Duration) {
				if duration == 30*time.Second && !saved {
					saved = true
					tc.save["action"] = "schedule_save"
					mustCall(t, d, tc.save)
					// The upload fails at once: nobody has to answer here.
					for _, name := range []string{"old", "new"} {
						_ = os.Remove(filepath.Join(d.Opts.DestinationsDir, name+".json"))
					}
					d.releaseOperation(lock)
				}
				wait(duration)
			}
			job := waitJob(t, d, mustCall(t, d, map[string]any{"action": "run_scheduled"})["job_id"].(string))
			output, _ := job["output"].(map[string]any)
			if tc.want == "" {
				if job["status"] != "completed" || output["skipped"] != scheduleOff || truthy(output["backup_id"]) {
					t.Fatalf("job %v", job)
				}
				return
			}
			if !truthy(output["backup_id"]) || !strings.HasPrefix(pyStr(job["error"]), tc.want) {
				t.Fatalf("job %v", job)
			}
			made, _ := filepath.Glob(filepath.Join(d.Opts.BackupsDir(), "*.enc"))
			if len(made) != 1 {
				t.Fatalf("archives %v", made)
			}
			if raw, _ := os.ReadFile(made[0]); string(raw) != "cipher-a newer passphrase" {
				t.Fatalf("the archive is encrypted with the old passphrase: %q", raw)
			}
		})
	}
}
