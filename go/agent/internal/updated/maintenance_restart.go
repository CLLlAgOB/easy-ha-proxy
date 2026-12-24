package updated

import (
	"log"
	"os"
	"time"

	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/pyx"
)

const maintenanceRestartCheckGrace = 5 * time.Minute

func (d *Daemon) maintenanceRestartCheckPending() bool {
	record, err := d.safeJSONFile(d.Opts.MaintenanceCyclePath())
	return err == nil && record["restart_verification"] == "pending"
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
