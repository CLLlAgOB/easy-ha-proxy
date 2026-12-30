package updated

import (
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/pyx"
)

const maintenanceRestartCheckGrace = 5 * time.Minute

func (d *Daemon) maintenanceRestartCheckPending() bool {
	record, err := d.safeJSONFile(d.Opts.MaintenanceCyclePath())
	return err == nil && record["restart_verification"] == "pending"
}

const runtimeRecoveryAttempts = 5

// A backup or an update may hold the maintenance lock that many minutes first.
const runtimeRecoveryBusyMinutes = 120

func (d *Daemon) runtimeMaintenancePhase() string {
	record, err := d.safeJSONFile(filepath.Join(d.Opts.OSSecurityRoot(), "runtime-maintenance.json"))
	if err != nil {
		return ""
	}
	return pyx.StrOr(record["phase"])
}

// runtimeInterrupted tells, when no job runs, that a Docker upgrade was cut
// off and may have left its containers stopped.
func (d *Daemon) runtimeInterrupted() bool {
	switch d.runtimeMaintenancePhase() {
	case "prepared", "stopping", "upgrading", "restoring":
		return true
	}
	return false
}

// recoverInterruptedRuntime starts the containers again that a Docker upgrade
// had stopped when a power cut or a kill ended it: Docker leaves them stopped
// even after a reboot, and with them the sign-in and the panel.
func (d *Daemon) recoverInterruptedRuntime() {
	detail, waited := "", 0
	for attempt := 1; ; attempt++ {
		if !d.runtimeInterrupted() {
			if d.runtimeMaintenancePhase() == "recovered" {
				d.settleFailure("runtime-recovery")
			}
			return
		}
		if attempt > runtimeRecoveryAttempts {
			break
		}
		// APT, a backup or Docker itself may still be busy.
		if attempt+waited > 1 {
			d.pauseUnlessShutdown(time.Minute)
		}
		if d.shuttingDown() {
			return
		}
		busy := false
		if detail, busy = d.runRuntimeRecovery(); busy && waited < runtimeRecoveryBusyMinutes {
			waited++
			attempt--
		} else if detail != "" {
			log.Printf("Could not start the containers stopped for maintenance: %s", detail)
		}
	}
	d.reportAlert(updateFailedRule, "runtime-recovery", "Containers stopped for maintenance could not be started again", detail)
}

// runRuntimeRecovery says what went wrong, and whether other maintenance was the reason.
func (d *Daemon) runRuntimeRecovery() (string, bool) {
	lock, err := d.acquireOperation(true, true)
	if err != nil {
		code, _ := codeOf(err)
		return err.Error(), code == "busy"
	}
	defer d.releaseOperation(lock)
	// The tool takes the maintenance lock itself.
	pyx.FlockRelease(lock)
	code, output, err := d.runCommand(pyx.UUIDHex(), []string{agentBinary, "os-upgrade-guard", "--recover-runtime",
		"--state-root", d.Opts.OSSecurityRoot()}, d.Opts.CheckTimeoutSeconds, "")
	if err != nil {
		return err.Error(), false
	}
	if code != 0 {
		return pyx.TruncRunes(strings.TrimSpace(output), 1000), false
	}
	return "", false
}

// Resume maintenance after a verified broker upgrade or a scheduled reboot.
func (d *Daemon) maintenanceRecoveryTick() error {
	path := d.Opts.MaintenanceCyclePath()
	if !lexists(path) {
		return nil
	}
	record, err := d.safeJSONFile(path)
	if err != nil {
		return err
	}
	if record["outcome"] == "resume" {
		_, err := d.unifiedMaintenanceTick()
		return err
	}
	if record["restart_verification"] == "pending" {
		return d.finishMaintenanceRestartCheck(record)
	}
	return nil
}

func (d *Daemon) waitingForMaintenanceReboot(record map[string]any, now time.Time) (bool, error) {
	if record["reboot_boot_id"] == nil {
		return false, nil
	}
	marker, err := d.rebootMarkerState()
	automatic := pyx.Map(marker["automatic"])
	if err != nil || marker == nil || marker["boot_id"] != record["reboot_boot_id"] ||
		automatic["unified"] != true || automatic["window"] != record["night"] || automatic["policy_revision"] != record["revision"] {
		return false, err
	}
	if pyx.Timestamp(now) < pyx.Float(record["reboot_verify_by"]) {
		return true, nil
	}
	return false, uErr("verification_failed", "The server did not restart within the expected time")
}

func (d *Daemon) finishMaintenanceRestartCheck(record map[string]any) error {
	if d.shuttingDown() {
		return nil
	}
	now := time.Now()
	waiting, checkErr := d.waitingForMaintenanceReboot(record, now)
	if waiting {
		return nil
	}
	path := d.Opts.MaintenanceCyclePath()
	if record["outcome"] == "running" {
		record["outcome"] = "interrupted"
		record["completed_at"] = pyx.ISO(now)
		if err := d.atomicJSON(path, record); err != nil {
			return err
		}
		d.reportAlert("update.failed", "unified-maintenance", "Unified maintenance was interrupted; review recovery status", "")
		d.recordAutoInstall("interrupted", nil)
	}
	var restart map[string]any
	if checkErr == nil {
		var lock *os.File
		lock, checkErr = d.acquireOperation(false, true)
		if checkErr == nil {
			restart, checkErr = d.checkMaintenanceRestarts(lock)
		} else if code, _ := codeOf(checkErr); code == "busy" {
			completed, _, _ := pyx.ParseISO(pyx.StrOr(record["completed_at"]))
			if now.Before(completed.Add(maintenanceRestartCheckGrace)) {
				return nil
			}
		}
	}
	record["restart_verified_at"] = pyx.UTCNow()
	if checkErr != nil {
		record["restart_verification"] = "failed"
		detail := pyx.TruncRunes(checkErr.Error(), 1000)
		record["restart_verification_error"] = detail
		log.Printf("Could not verify restart status after maintenance: %s", detail)
		d.reportAlert("update.failed", "maintenance-restart-check", "Restart status could not be verified after maintenance", detail)
	} else {
		record["restart_verification"] = "verified"
		d.settleFailure("maintenance-restart-check")
		d.osSecurityRestartNotification(restart)
	}
	return d.atomicJSON(path, record)
}

func (d *Daemon) checkMaintenanceRestarts(lock *os.File) (map[string]any, error) {
	job, err := d.newJob("security-restart-check", map[string]any{"components": []any{"os"}, "scheduled": true})
	if err != nil {
		d.releaseOperation(lock)
		return nil, err
	}
	result, err := d.osSecurityWorker(job["id"].(string), lock, "restart-check", nil, "", false)
	if err != nil {
		return nil, err
	}
	return pyx.Map(result["restart"]), nil
}
