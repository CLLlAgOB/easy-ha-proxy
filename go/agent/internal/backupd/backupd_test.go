package backupd

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/alerts"
)

// fakeHelper stands in for "easy-ha-proxy-agent full-backup"; run as `sh helper ...`.
const fakeHelper = `read pass
case "$1" in
backup)
  f="$3/easy-ha-proxy-full-backup-test.tar.gz.enc"
  printf 'cipher-%s' "$pass" > "$f"
  sum=$(sha256sum "$f" | cut -d' ' -f1)
  echo "$sum  $(basename "$f")" > "$f.sha256"
  echo "progress for $pass"
  echo 'EASY_HA_PROXY_BACKUP_MANIFEST_JSON={"format":"easy-ha-proxy-full-backup","format_version":2,"created_at":"2026-11-22T10:00:00+00:00","payload_expanded_bytes":100,"ssh_included":false,"unknown":1}'
  echo "EASY_HA_PROXY_FULL_BACKUP_FILE=$f"
  ;;
inspect)
  echo 'EASY_HA_PROXY_BACKUP_MANIFEST_JSON={"format":"easy-ha-proxy-full-backup","format_version":2,"created_at":"2026-11-22T10:00:00+00:00","payload_expanded_bytes":100,"ssh_included":false}'
  ;;
restore)
  echo "restore $*"
  [ -f "$2.sha256" ] || { echo "no sidecar" >&2; exit 3; }
  [ -n "$EASY_HA_PROXY_SOURCE_DIR" ] || { echo "no source" >&2; exit 4; }
  ;;
esac
`

func newTestDaemon(t *testing.T) *Daemon {
	t.Helper()
	return newTestDaemonWith(t, nil)
}

// newTestDaemonWith lets a test adjust the options (paths under root) before
// the spool directories are created.
func newTestDaemonWith(t *testing.T, adjust func(root string, opts *Options)) *Daemon {
	t.Helper()
	root := t.TempDir()
	source := filepath.Join(root, "source")
	for _, rel := range []string{"install-local.sh", "installer/easy-ha-proxy", "installer/agent-fetch.sh",
		"ansible/easy-ha-proxy.yml"} {
		p := filepath.Join(source, rel)
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	helper := filepath.Join(root, "full-backup-helper")
	if err := os.WriteFile(helper, []byte(fakeHelper), 0o644); err != nil {
		t.Fatal(err)
	}
	opts := Options{
		SocketPath: filepath.Join(root, "run", "backupd.sock"), SpoolRoot: filepath.Join(root, "spool"),
		SourceDir: source, RestoreActiveMarker: filepath.Join(root, "run", "restore.active"),
		RestartRequestMarker: filepath.Join(root, "run", "restart.requested"),
		RebootMarker:         filepath.Join(root, "run", "reboot.json"), AssistantRebootMarker: filepath.Join(root, "run", "reboot-scheduled"),
		OperationLockPath: filepath.Join(root, "run", "op.lock"), ServiceName: "x.service",
		DestinationsDir: filepath.Join(root, "dest"), SchedulePath: filepath.Join(root, "schedule.json"),
		SchedulePassphrase: filepath.Join(root, "schedule.key"), TimerDropinDir: filepath.Join(root, "timer.d"),
		MaxRequestBytes: 65536, MaxArchiveBytes: 1 << 30, MinFreeBytes: 1, LowSpaceBytes: 1,
		MaxCaptureBytes: 65536, MaxStateBytes: 262144, JobTimeoutSeconds: 60, ListLimit: 50,
		UploadTTLSeconds: 86400, MaxConnections: 4, SFTPTimeoutSeconds: 5, S3TimeoutSeconds: 5,
		ScheduledTimeoutSeconds: 60, VerifyDownloadMaxBytes: 1 << 20,
		AppUID: os.Getuid(), AppPrimaryGID: -1, AppGroupGID: -1,
	}
	if adjust != nil {
		adjust(root, &opts)
	}
	for _, dir := range []string{opts.JobsDir(), opts.UploadsDir(), opts.BackupsDir(), filepath.Dir(opts.SocketPath)} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	d := NewDaemon(opts)
	d.Alerts = nil
	d.helper = []string{"/bin/sh", helper}
	d.rootUID = os.Geteuid()
	d.transient = func() bool { return false }
	d.sleep = func(time.Duration) { time.Sleep(10 * time.Millisecond) }
	return d
}

func call(t *testing.T, d *Daemon, req map[string]any) (map[string]any, error) {
	t.Helper()
	return d.Dispatch(context.Background(), req)
}

func mustCall(t *testing.T, d *Daemon, req map[string]any) map[string]any {
	t.Helper()
	out, err := call(t, d, req)
	if err != nil {
		t.Fatalf("%v: %v", req["action"], err)
	}
	return out
}

func waitJob(t *testing.T, d *Daemon, id string) map[string]any {
	t.Helper()
	for i := 0; i < 500; i++ {
		job, err := d.loadJob(id, true)
		if err == nil && terminalStatus(job["status"]) {
			// Give the worker's deferred release a moment.
			time.Sleep(20 * time.Millisecond)
			return job
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("job %s did not finish", id)
	return nil
}

func TestRequestValidation(t *testing.T) {
	d := newTestDaemon(t)
	if _, err := call(t, d, map[string]any{"action": "bogus"}); err == nil || err.Error() != "unknown backup daemon action" {
		t.Fatalf("unknown action: %v", err)
	}
	if _, err := call(t, d, map[string]any{"action": "schedule", "z": 1, "a": 2}); err == nil || err.Error() != "unexpected request fields: a, z" {
		t.Fatalf("fields: %v", err)
	}
	if _, err := call(t, d, map[string]any{"action": "start_backup", "passphrase": "short", "include_ssh": false, "quiesce": true}); err == nil ||
		!strings.Contains(err.Error(), "at least 12 characters") {
		t.Fatalf("passphrase: %v", err)
	}
	if _, err := call(t, d, map[string]any{"action": "start_backup", "passphrase": "long enough passphrase", "include_ssh": "no", "quiesce": true}); err == nil ||
		err.Error() != "include_ssh must be true or false" {
		t.Fatalf("bool: %v", err)
	}
	if _, err := call(t, d, map[string]any{"action": "delete", "kind": "job", "id": strings.Repeat("a", 32), "confirmation": "yes"}); err == nil ||
		err.Error() != "delete confirmation must be exactly DELETE" {
		t.Fatalf("delete: %v", err)
	}
}

func TestScheduledBackupReturnsBeforeArchiveAndTracksDelivery(t *testing.T) {
	d := newTestDaemon(t)
	if err := d.setSchedulePassphrase([]byte("a stored passphrase")); err != nil {
		t.Fatal(err)
	}
	if err := d.atomicJSON(d.Opts.SchedulePath, map[string]any{
		"enabled": true, "destinations": []string{"missing"}, "quiesce": false,
	}, 0o600); err != nil {
		t.Fatal(err)
	}

	gate := make(chan struct{})
	release := true
	t.Cleanup(func() {
		if release {
			close(gate)
		}
	})
	wait := d.sleep
	d.sleep = func(duration time.Duration) {
		if duration == 2*time.Second {
			<-gate
		}
		wait(duration)
	}
	request := map[string]any{"action": "run_scheduled"}
	answers := make(chan map[string]any, 1)
	errs := make(chan error, 1)
	go func() {
		answer, err := d.Dispatch(context.Background(), request)
		answers <- answer
		errs <- err
	}()
	var started map[string]any
	select {
	case started = <-answers:
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("run_scheduled blocked while the backup worker was held")
	}
	jobID, _ := started["job_id"].(string)
	if jobID == "" || started["status"] != "queued" {
		t.Fatalf("start response: %v", started)
	}
	if _, err := call(t, d, request); err == nil || err.Error() != "a scheduled backup is already running" {
		t.Fatalf("duplicate schedule run: %v", err)
	}
	statusRequest := map[string]any{"action": "job_status", "job_id": jobID}
	job := mustCall(t, d, statusRequest)["job"].(map[string]any)
	if job["operation"] != "scheduled_backup" || !activeStatus(job["status"]) {
		t.Fatalf("job while held: %v", job)
	}
	close(gate)
	release = false
	job = waitJob(t, d, jobID)
	output, _ := job["output"].(map[string]any)
	if job["status"] != "failed" || !strings.HasPrefix(pyStr(job["error"]), "missing:") || !truthy(output["backup_id"]) {
		t.Fatalf("delivery outcome: %v", job)
	}
	if got := d.loadSchedule()["last_result"]; got != job["error"] {
		t.Errorf("last schedule result = %q, want %q", got, job["error"])
	}
}

// The job is born running: a persistent state-write failure between newJob
// and the worker's first update would otherwise leave it queued forever with
// no worker to finish it.
func TestBackupJobIsBornRunning(t *testing.T) {
	d := newTestDaemon(t)
	gate := make(chan struct{})
	wait := d.sleep
	d.sleep = func(duration time.Duration) {
		if duration == 2*time.Second {
			<-gate
		}
		wait(duration)
	}
	started := mustCall(t, d, map[string]any{
		"action": "start_backup", "passphrase": "test-passphrase-1", "include_ssh": false, "quiesce": false,
	})
	jobID := pyStr(started["job_id"])
	job := mustCall(t, d, map[string]any{"action": "job_status", "job_id": jobID})["job"].(map[string]any)
	if job["status"] != "running" || job["started_at"] == nil {
		t.Fatalf("job before the worker's first write: %v", job)
	}
	close(gate)
	waitJob(t, d, jobID)
}

func TestBackupInspectRestoreRoundTrip(t *testing.T) {
	backupInspectRestoreRoundTrip(t, newTestDaemon(t))
}

// The spool root is configuration and may live on a data volume reached
// through a symbolic link; the restore wrote its checksum sidecar with a
// helper that refused any link in the path and failed every restore there.
func TestBackupInspectRestoreRoundTripThroughLinkedSpoolRoot(t *testing.T) {
	d := newTestDaemonWith(t, func(root string, opts *Options) {
		volume := filepath.Join(root, "volume")
		if err := os.MkdirAll(volume, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(volume, filepath.Join(root, "linked")); err != nil {
			t.Fatal(err)
		}
		opts.SpoolRoot = filepath.Join(root, "linked", "spool")
	})
	backupInspectRestoreRoundTrip(t, d)
}

func TestJobSidecarRefusesALinkedJobsDirectory(t *testing.T) {
	root := t.TempDir()
	realDir := filepath.Join(root, "real")
	if err := os.MkdirAll(realDir, 0o750); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "jobs")
	if err := os.Symlink(realDir, link); err != nil {
		t.Fatal(err)
	}
	if err := writeJobSidecar(filepath.Join(link, "x.sha256"), []byte("x")); err == nil {
		t.Fatal("wrote through a jobs directory that is a symbolic link")
	}
	if _, err := os.Lstat(filepath.Join(realDir, "x.sha256")); !os.IsNotExist(err) {
		t.Fatalf("file appeared behind the link: %v", err)
	}
}

func backupInspectRestoreRoundTrip(t *testing.T, d *Daemon) {
	t.Helper()
	pass := "correct horse battery staple"
	started := mustCall(t, d, map[string]any{"action": "start_backup", "passphrase": pass, "include_ssh": false, "quiesce": true})
	job := waitJob(t, d, started["job_id"].(string))
	if job["status"] != "completed" {
		t.Fatalf("backup: %v", job)
	}
	out := job["output"].(map[string]any)
	stdout := out["stdout"].(string)
	if strings.Contains(stdout, pass) || !strings.Contains(stdout, "[REDACTED]") ||
		!strings.Contains(stdout, manifestMarker+"<omitted>") || !strings.Contains(stdout, backupFileMarker+"<stored>") {
		t.Fatalf("output not sanitized: %q", stdout)
	}
	manifest := job["manifest"].(map[string]any)
	if _, leaked := manifest["unknown"]; leaked || manifest["format_version"] == nil {
		t.Fatalf("manifest: %v", manifest)
	}
	backupID := out["backup_id"].(string)
	status := mustCall(t, d, map[string]any{"action": "status"})
	backups := status["backups"].([]map[string]any)
	if len(backups) != 1 || backups[0]["id"] != backupID || backups[0]["created_at"] != "2026-11-22T10:00:00+00:00" {
		t.Fatalf("backups: %v", backups)
	}
	if status["local"].(map[string]any)["count"] != 1 || status["active_job"] != nil {
		t.Fatalf("local/active: %v", status)
	}
	raw, _ := os.ReadFile(d.backupChecksumPath(backupID))
	if !strings.HasSuffix(strings.TrimSpace(string(raw)), backupID+ArchiveSuffix) {
		t.Fatalf("checksum sidecar names the stored archive: %q", raw)
	}

	staged := mustCall(t, d, map[string]any{"action": "stage_backup", "backup_id": backupID})
	uploadID := staged["upload_id"].(string)
	inspected := mustCall(t, d, map[string]any{"action": "start_inspect", "upload_id": uploadID, "passphrase": pass})
	ijob := waitJob(t, d, inspected["job_id"].(string))
	if ijob["status"] != "completed" || ijob["output"].(map[string]any)["sha256"] != backups[0]["sha256"] {
		t.Fatalf("inspect: %v", ijob)
	}
	uploads := mustCall(t, d, map[string]any{"action": "status"})["uploads"].([]map[string]any)
	if len(uploads) != 1 || uploads[0]["staged_backup_id"] != backupID || uploads[0]["inspection_job_id"] != ijob["id"] {
		t.Fatalf("uploads: %v", uploads)
	}
	// The panel's container can make its own archive: its SSH keys are never
	// restored for it, and the refusal starts nothing.
	for _, scope := range []string{"full", "config"} {
		_, err := call(t, d, map[string]any{"action": "start_restore", "upload_id": uploadID, "passphrase": pass,
			"inspection_job_id": ijob["id"], "restore_ssh": true, "confirmation": "RESTORE", "scope": scope})
		if err == nil || !strings.Contains(err.Error(), "SSH keys are restored only on the server itself") {
			t.Fatalf("restore_ssh with scope %s: %v", scope, err)
		}
	}
	for _, j := range d.listJobs() {
		if j["operation"] == "restore" {
			t.Fatalf("a refused restore left a job: %v", j)
		}
	}
	if lexistsForTest(d.Opts.RestoreActiveMarker) {
		t.Fatal("a refused restore left its marker")
	}
	if _, err := call(t, d, map[string]any{"action": "start_restore", "upload_id": uploadID, "passphrase": pass,
		"inspection_job_id": ijob["id"], "restore_ssh": false, "confirmation": "RESTORE", "scope": "config"}); err != nil {
		t.Fatal(err)
	}
	var rjob map[string]any
	for _, j := range d.listJobs() {
		if j["operation"] == "restore" {
			rjob = waitJob(t, d, j["id"].(string))
		}
	}
	if rjob == nil || rjob["status"] != "completed" || rjob["scope"] != "config" {
		t.Fatalf("restore: %v", rjob)
	}
	if !strings.Contains(rjob["output"].(map[string]any)["stdout"].(string), "--scope config --skip-ssh") {
		t.Fatalf("restore argv: %v", rjob["output"])
	}
	// The worker removes the marker in its deferred cleanup, after the job
	// already reads completed: under -race and a loaded machine that takes
	// longer than waitJob's grace, so wait for it with a deadline.
	markerGone := false
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if _, err := os.Lstat(d.Opts.RestoreActiveMarker); os.IsNotExist(err) {
			markerGone = true
			break
		}
	}
	if !markerGone {
		t.Fatal("restore marker left behind")
	}
	del := mustCall(t, d, map[string]any{"action": "delete", "kind": "backup", "id": backupID, "confirmation": "DELETE"})
	if files := del["deleted"].(map[string]any)["files"].([]string); len(files) != 3 {
		t.Fatalf("delete: %v", del)
	}
}

func lexistsForTest(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

func TestBusyAndFailedJob(t *testing.T) {
	d := newTestDaemon(t)
	lock, err := d.acquireOperation()
	if err != nil {
		t.Fatal(err)
	}
	_, err = call(t, d, map[string]any{"action": "start_backup", "passphrase": "long enough passphrase", "include_ssh": false, "quiesce": true})
	if e, ok := err.(interface{ Error() string }); !ok || e.Error() != "another backup operation is already active" {
		t.Fatalf("busy: %v", err)
	}
	d.releaseOperation(lock)
	_ = os.WriteFile(d.helper[1], []byte("echo boom >&2; exit 7\n"), 0o644)
	started := mustCall(t, d, map[string]any{"action": "start_backup", "passphrase": "long enough passphrase", "include_ssh": true, "quiesce": false})
	job := waitJob(t, d, started["job_id"].(string))
	if job["status"] != "failed" || job["error"] != "full backup helper failed: boom" || job["output"].(map[string]any)["returncode"] != float64(7) && job["output"].(map[string]any)["returncode"] != nil {
		if out, ok := job["output"].(map[string]any); !ok || pyStr(out["returncode"]) != "7" {
			t.Fatalf("failed job: %v", job)
		}
	}
}

func TestScheduleAndKeepLocal(t *testing.T) {
	d := newTestDaemon(t)
	s := mustCall(t, d, map[string]any{"action": "schedule"})["schedule"].(map[string]any)
	if s["time"] != "03:20" || s["keep_local"] != int64(3) || s["quiesce"] != true || s["enabled"] != false {
		t.Fatalf("defaults: %v", s)
	}
	if _, err := call(t, d, map[string]any{"action": "schedule_save", "enabled": true}); err == nil ||
		err.Error() != "a stored passphrase is required before the schedule can run" {
		t.Fatalf("enable without passphrase: %v", err)
	}
	if _, err := call(t, d, map[string]any{"action": "schedule_save", "keep_local": 0.0}); err == nil ||
		err.Error() != "the number of backups kept on this server must be between 1 and 50" {
		t.Fatalf("keep_local: %v", err)
	}
	out := mustCall(t, d, map[string]any{"action": "schedule_save", "passphrase": "a stored passphrase", "keep_local": "5"})
	if out["schedule"].(map[string]any)["passphrase_stored"] != true || out["schedule"].(map[string]any)["keep_local"] != int64(5) {
		t.Fatalf("save: %v", out)
	}
	if _, err := call(t, d, map[string]any{"action": "schedule_save", "passphrase": "a replacement passphrase", "time": "29:00"}); err == nil {
		t.Fatal("invalid schedule was accepted")
	}
	if raw, err := os.ReadFile(d.Opts.SchedulePassphrase); err != nil || string(raw) != "a stored passphrase" {
		t.Fatal("invalid schedule changed the stored passphrase")
	}
	if r := mustCall(t, d, map[string]any{"action": "run_scheduled"}); r["skipped"] != "the schedule is off" {
		t.Fatalf("skip: %v", r)
	}
	if _, err := call(t, d, map[string]any{"action": "run_scheduled", "on_demand": true}); err == nil ||
		err.Error() != "choose at least one destination before running it" {
		t.Fatalf("on demand: %v", err)
	}
}

func TestRemoteHelpers(t *testing.T) {
	for in, want := range map[string]string{
		"": ".", "./": ".", "/": "/", "a//b/./c/": "a/b/c", "/srv//x": "/srv/x",
		"-r": "./-r", "-P/backups": "./-P/backups",
	} {
		got, err := normalizeRemoteDir(in)
		if err != nil || got != want {
			t.Fatalf("normalize %q: %q %v", in, got, err)
		}
	}
	if _, err := normalizeRemoteDir("a/../b"); err == nil {
		t.Fatal("dotdot accepted")
	}
	if line, err := batchLine("ls -1", "-l"); err != nil || line != "ls -1 \"./-l\"\n" {
		t.Fatalf("batchLine leading dash: %q %v", line, err)
	}
	if got := sftpRemoteTarget("bk", "2001:db8::1"); got != "bk@[2001:db8::1]" {
		t.Fatalf("sftpRemoteTarget IPv6 = %q", got)
	}
	if got := sftpRemoteTarget("bk", "198.51.100.10"); got != "bk@198.51.100.10" {
		t.Fatalf("sftpRemoteTarget IPv4 = %q", got)
	}
	if q, _ := remoteQuote(`a "b"\c`); q != `"a \"b\"\\c"` {
		t.Fatalf("quote: %s", q)
	}
	if shlexQuote("a b'c") != `'a b'"'"'c'` || shlexQuote("plain/path.enc") != "plain/path.enc" {
		t.Fatal("shlex")
	}
	if s3Quote("a b/ü~", true) != "a%20b/%C3%BC~" || s3Quote("a/b", false) != "a%2Fb" {
		t.Fatal("s3 quote")
	}
}

func TestS3EndpointPolicyAndErrorSanitization(t *testing.T) {
	// Cloud metadata, loopback, link-local and NAT64 are always blocked, even with allowPrivate=true.
	// 100.100.100.200 is metadata inside the shared space, whose other addresses may be allowed.
	for _, alwaysBad := range []string{
		"127.0.0.1", "169.254.169.254", "100.100.100.200", "::ffff:100.100.100.200",
		"0.0.0.0", "240.0.0.1", "::1", "fe80::1", "fd00:ec2::254", "64:ff9b::a9fe:a9fe",
	} {
		for _, allowPrivate := range []bool{false, true} {
			if err := validateS3EndpointHost(alwaysBad, allowPrivate); err == nil {
				t.Errorf("expected %s (allowPrivate=%v) to be blocked", alwaysBad, allowPrivate)
			}
		}
	}
	// RFC 1918, the shared space and non-IMDS ULA are blocked by default, and permitted only when allowPrivate=true.
	for _, priv := range []string{"10.0.0.5", "172.16.10.2", "192.168.1.20", "100.64.0.1", "100.127.255.254", "fd12:3456:789a::1"} {
		if err := validateS3EndpointHost(priv, false); err == nil {
			t.Errorf("expected private host %s to be blocked when allowPrivate=false", priv)
		}
		if err := validateS3EndpointHost(priv, true); err != nil {
			t.Errorf("expected private host %s to be allowed when allowPrivate=true, got %v", priv, err)
		}
	}
	// Public routable addresses work without allowPrivate.
	if err := validateS3EndpointHost("93.184.216.34", false); err != nil {
		t.Errorf("unexpected error on public IP: %v", err)
	}
	// Upstream S3 error detail extracts only S3 <Code> and never echoes arbitrary response bodies.
	if got := s3UpstreamFailureDetail([]byte("<Error><Code>AccessDenied</Code><Message>secret</Message></Error>")); got != "AccessDenied" {
		t.Errorf("s3UpstreamFailureDetail XML = %q, want AccessDenied", got)
	}
	if got := s3UpstreamFailureDetail([]byte("SENSITIVE_INTERNAL_METADATA_TOKEN")); got != "rejected by storage endpoint" {
		t.Errorf("s3UpstreamFailureDetail leaked body: %q", got)
	}
}

// Releases before allow_private accepted private addresses. A destination
// they saved keeps working after an update; a new one needs the setting.
func TestS3DestinationsFromBeforeAllowPrivateKeepWorking(t *testing.T) {
	for _, c := range []struct {
		record map[string]any
		want   bool
	}{
		{map[string]any{"type": "s3"}, true},
		{map[string]any{"type": "s3", "allow_private": false}, false},
		{map[string]any{"type": "s3", "allow_private": true}, true},
		{map[string]any{"type": "sftp"}, false},
		{map[string]any{}, false},
	} {
		if got := s3AllowPrivate(c.record); got != c.want {
			t.Errorf("%v: %v", c.record, got)
		}
	}

	d := newTestDaemon(t)
	save := func(name, endpoint string, extra map[string]any) (map[string]any, error) {
		req := map[string]any{"action": "destination_save", "name": name, "type": "s3", "endpoint": endpoint,
			"bucket": "backups", "access_key": "TESTKEY", "secret_key": "made-up"}
		for k, v := range extra {
			req[k] = v
		}
		return call(t, d, req)
	}
	if _, err := save("new", "https://10.0.0.5", nil); err == nil || !strings.Contains(err.Error(), "private network address") {
		t.Fatalf("a new destination on a private address: %v", err)
	}
	if _, err := save("old", "https://10.0.0.5", map[string]any{"allow_private": true}); err != nil {
		t.Fatal(err)
	}
	record, err := d.loadDestination("old")
	if err != nil {
		t.Fatal(err)
	}
	legacy := func() {
		t.Helper()
		delete(record, "allow_private")
		if err := d.atomicJSON(filepath.Join(d.Opts.DestinationsDir, "old.json"), record, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	legacy()
	stored, err := d.loadDestination("old")
	if _, set := stored["allow_private"]; err != nil || set || d.publicDestination(stored)["allow_private"] != true {
		t.Fatalf("the page must show that a private address is allowed: %v %v", stored, err)
	}
	if _, err := save("old", "https://10.0.0.6", nil); err == nil {
		t.Fatal("another private endpoint was accepted without the setting")
	}
	if _, err := save("old", "https://10.0.0.5", map[string]any{"allow_private": false}); err == nil {
		t.Fatal("the setting was switched off and the address still accepted")
	}
	if _, err := save("old", "https://10.0.0.5", nil); err != nil {
		t.Fatalf("saving the same endpoint: %v", err)
	}
	if stored, err := d.loadDestination("old"); err != nil || stored["allow_private"] != true {
		t.Fatalf("the choice was not stored: %v %v", stored, err)
	}
}

// A refused upload reports an alert, and neither it nor the test of the
// destination shows what the server answered: that could be any service.
func TestS3FailureIsReportedWithoutTheAnswer(t *testing.T) {
	// The endpoint cannot be loopback, so listen on an address of this machine.
	address := ""
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && s3AddressError(n.IP, true) == nil {
			address = n.IP.String()
			break
		}
	}
	if address == "" {
		t.Skip("this machine has only loopback addresses")
	}
	const secret = "INTERNAL-BODY-MUST-NOT-LEAK"
	listener, err := net.Listen("tcp", net.JoinHostPort(address, "0"))
	if err != nil {
		t.Skip(err)
	}
	storage := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, secret)
	})}
	go func() { _ = storage.Serve(listener) }()
	defer storage.Close()

	d := newTestDaemon(t)
	observed := make(chan alerts.Observation, 4)
	socket := filepath.Join(t.TempDir(), "a.sock")
	alertListener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	alertd := &http.Server{Handler: http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		var o alerts.Observation
		_ = json.NewDecoder(r.Body).Decode(&o)
		observed <- o
	})}
	go func() { _ = alertd.Serve(alertListener) }()
	defer alertd.Close()
	d.Alerts = alerts.NewClient(socket, "test")

	mustCall(t, d, map[string]any{"action": "destination_save", "name": "nas", "type": "s3",
		"endpoint": "http://" + listener.Addr().String(), "bucket": "backups", "access_key": "TESTKEY",
		"secret_key": "made-up", "allow_insecure": true, "allow_private": true})
	tested, err := d.testDestination(map[string]any{"name": "nas"})
	if err != nil || tested["ok"] != false || tested["error"] != "the storage service answered 403: rejected by storage endpoint" {
		t.Fatalf("test of the destination: %v %v", tested, err)
	}

	id := strings.Repeat("a", 32)
	if err := os.WriteFile(d.backupArchivePath(id), []byte("archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = d.uploadBackup(map[string]any{"backup_id": id, "destination": "nas"})
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("upload: %v", err)
	}
	select {
	case o := <-observed:
		if o.Rule != "backup.failed" || o.Subject != id+"@nas" || o.Detail != err.Error() {
			t.Fatalf("alert: %+v", o)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no alert about the failed copy")
	}
}

// testdata/python_vectors.json was produced by backupd/destinations.py
// (s3_authorization and retention_victims) so the port is held to it.
func TestPythonVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/python_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Put, Get string
		Names    []string
		Victims  []string
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	put := s3Authorization("PUT", "/bk/gw/easy-ha-proxy-20261122-031000-x.tar.gz.enc", "",
		map[string]string{"host": "s3.example.com:9000", "x-amz-content-sha256": strings.Repeat("a", 64), "x-amz-date": "20261122T031000Z"},
		strings.Repeat("a", 64), "AKIA1", "s3cr3t", "eu-1", "20261122T031000Z")
	get := s3Authorization("GET", "/bk", "list-type=2&prefix=gw%2F",
		map[string]string{"host": "s3.example.com", "x-amz-content-sha256": "e3b0", "x-amz-date": "20261122T031000Z"},
		"e3b0", "AKIA1", "s3cr3t", "us-east-1", "20261122T031000Z")
	if put != v.Put || get != v.Get {
		t.Fatalf("sigv4 differs:\n%s\n%s", put, get)
	}
	got := retentionVictims(v.Names, map[string]any{"keep_daily": 7.0, "keep_weekly": 4.0, "keep_monthly": 6.0}, "", "")
	if strings.Join(got, ",") != strings.Join(v.Victims, ",") {
		t.Fatalf("retention differs: got %d victims, python %d", len(got), len(v.Victims))
	}
}

func TestCopyRecoverySourceKeepsGitAndSkipsPycache(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "source")
	spool := filepath.Join(root, "spool")
	for _, rel := range []string{
		"install-local.sh",
		"installer/easy-ha-proxy",
		"installer/agent-fetch.sh",
		"installer/__pycache__/easy_ha_proxy.cpython-312.pyc",
		"installer/leftover.pyc",
		"ansible/easy-ha-proxy.yml",
		"ansible/requirements.yml",
		".git/HEAD",
		".git/refs/heads/alpha",
	} {
		p := filepath.Join(src, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("content-"+rel), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(spool, "jobs"), 0o750); err != nil {
		t.Fatal(err)
	}
	d := NewDaemon(Options{SpoolRoot: spool, SourceDir: src})

	dst, err := d.copyRecoverySource(strings.Repeat("a", 32))
	if err != nil {
		t.Fatalf("copyRecoverySource: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dst, ".git/HEAD")); err != nil {
		t.Fatalf("expected .git/HEAD in recovery source: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dst, ".git/refs/heads/alpha")); err != nil {
		t.Fatalf("expected .git/refs/heads/alpha in recovery source: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dst, "installer/__pycache__")); !os.IsNotExist(err) {
		t.Fatalf("expected __pycache__ to be skipped, got err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(dst, "installer/leftover.pyc")); !os.IsNotExist(err) {
		t.Fatalf("expected .pyc to be skipped, got err=%v", err)
	}
}

func TestPruningKeepsListedPendingAndRecentJobs(t *testing.T) {
	d := newTestDaemon(t)
	d.Opts.ListLimit = 1
	old := pyISO(time.Now().Add(-completedJobRetention - time.Hour))
	recent := pyISO(time.Now().Add(-time.Hour))
	saved := func(id, status, stamp string) string {
		t.Helper()
		path, err := d.statePath(strings.Repeat(id, 32))
		if err != nil {
			t.Fatal(err)
		}
		if err := d.atomicJSON(path, map[string]any{"id": strings.Repeat(id, 32), "operation": "backup",
			"status": status, "created_at": stamp, "completed_at": stamp}, 0o640); err != nil {
			t.Fatal(err)
		}
		return path
	}
	stale := saved("a", "completed", old)
	queued := saved("b", "queued", old)
	done := saved("c", "failed", recent)
	if _, err := d.newJob("backup", nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("expired backup job: %v", err)
	}
	for _, path := range []string{queued, done} {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("job removed by pruning: %v", err)
		}
	}
}
