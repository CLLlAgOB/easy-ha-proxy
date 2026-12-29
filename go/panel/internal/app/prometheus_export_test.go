package app

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"easy-ha-proxy/panel/internal/config"
)

// promScrape builds the exposition from daemons that answer like the real
// ones: guardd's health, and the job lists of backupd and updated.
func promScrape(t *testing.T, guard, backup, update string) string {
	t.Helper()
	dir := t.TempDir()
	socket := func(name string) (string, net.Listener) {
		path := filepath.Join(dir, name)
		l, err := net.Listen("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		return path, l
	}
	for name, answer := range map[string]string{"GUARDD_SOCKET_PATH": guard, "METRICSD_SOCKET_PATH": promStorageReport} {
		path, l := socket(name)
		t.Setenv(name, path)
		server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, answer)
		})}
		go func() { _ = server.Serve(l) }()
		t.Cleanup(func() { _ = server.Close() })
	}
	for name, answer := range map[string]string{"BACKUPD_SOCKET_PATH": backup, "UPDATED_SOCKET_PATH": update} {
		path, l := socket(name)
		t.Setenv(name, path)
		go func() {
			for {
				conn, err := l.Accept()
				if err != nil {
					return
				}
				_, _ = bufio.NewReader(conn).ReadString('\n')
				_, _ = fmt.Fprintln(conn, strings.ReplaceAll(answer, "\n", ""))
				_ = conn.Close()
			}
		}()
	}
	t.Setenv("HAPROXY_ADMIN_BASE_DIR", dir)
	for _, name := range []string{"SOCKET_PATH", "CERTD_SOCKET_PATH", "ALERTD_SOCKET_PATH", "AUDIT_DATABASE", "HAPROXY_CFG"} {
		t.Setenv(name, filepath.Join(dir, "missing-"+name))
	}
	return newDeps(&config.Config{}).promCollect()
}

func promWant(t *testing.T, out string, lines ...string) {
	t.Helper()
	for _, line := range lines {
		if !strings.Contains(out, "\n"+line+"\n") {
			t.Errorf("missing %q in:\n%s", line, out)
		}
	}
}

const promStorageReport = `{"ok":true,"storage":{"state":"NORMAL","total_bytes":4096,"filesystem":{"total_bytes":90000000000,"free_bytes":68719476736}}}`

const promGuardEnforcing = `{"ok":true,"engine":{"mode":"enforce","bans_active":17,"events_recorded":1234567,"memory":{"tracked_ips":900}},"database":{"events":{"rows":5}}}`

func TestMetricsReportFailedJobsAndTheProtection(t *testing.T) {
	out := promScrape(t, promGuardEnforcing,
		// The backup itself was made; its copy did not reach the destination.
		`{"ok":true,"jobs":[
			{"operation":"restore","status":"completed","completed_at":"2026-12-28T09:00:00+00:00"},
			{"operation":"backup","status":"completed","completed_at":"2026-12-28T03:21:00.250000+00:00"},
			{"operation":"scheduled_backup","status":"failed","completed_at":"2026-12-28T03:22:00.100000+00:00"}]}`,
		`{"ok":true,"jobs":[
			{"operation":"check","status":"failed","completed_at":"2026-12-28T05:00:00+00:00"},
			{"operation":"apply","status":"running","completed_at":null},
			{"operation":"apply","status":"interrupted","completed_at":"2026-12-28T04:00:00+00:00"},
			{"operation":"haproxy-transition","status":"completed","completed_at":"2026-12-20T04:00:00+00:00"}]}`)
	promWant(t, out,
		`easy_ha_proxy_job_last_failed{job="backup"} 1`, `easy_ha_proxy_job_last_failed{job="update"} 1`,
		`easy_ha_proxy_job_last_success_timestamp_seconds{job="backup"} 1798428060`,
		`easy_ha_proxy_job_last_success_timestamp_seconds{job="update"} 1797739200`,
		`easy_ha_proxy_guard_enforcing 1`, `easy_ha_proxy_guard_bans_active 17`,
		`easy_ha_proxy_guard_events_total 1234567`, `easy_ha_proxy_guard_addresses 900`,
		`easy_ha_proxy_monitoring_filesystem_free_bytes 68719476736`,
		// The HAProxy of this test does not answer.
		`easy_ha_proxy_source_up{source="haproxy"} 0`, `easy_ha_proxy_source_up{source="storage"} 1`)
}

func TestMetricsReportSuccessfulJobsAndObservation(t *testing.T) {
	out := promScrape(t, `{"ok":true,"engine":{"mode":"monitor","bans_active":0}}`,
		`{"ok":true,"jobs":[
			{"operation":"scheduled_backup","status":"completed","completed_at":"2026-12-28T03:22:00+00:00"},
			{"operation":"backup","status":"failed","completed_at":"2026-12-27T03:22:00+00:00"}]}`,
		`{"ok":true,"jobs":[{"operation":"check","status":"completed","completed_at":"2026-12-28T05:00:00+00:00"}]}`)
	promWant(t, out, `easy_ha_proxy_job_last_failed{job="backup"} 0`, `easy_ha_proxy_guard_enforcing 0`, `easy_ha_proxy_guard_bans_active 0`)
	if strings.Contains(out, `job="update"`) {
		t.Errorf("a gateway that never installed an update reports one:\n%s", out)
	}
}

func TestMetricsWaitForTheWholeJob(t *testing.T) {
	out := promScrape(t, promGuardEnforcing,
		// Last night's copy failed; tonight's archive is made and being copied.
		`{"ok":true,"jobs":[
			{"operation":"backup","status":"completed","created_at":"2026-12-28T03:20:01+00:00","completed_at":"2026-12-28T03:21:00+00:00"},
			{"operation":"scheduled_backup","status":"running","created_at":"2026-12-28T03:20:00+00:00","completed_at":null},
			{"operation":"scheduled_backup","status":"failed","created_at":"2026-12-27T03:20:00+00:00","completed_at":"2026-12-27T03:22:00+00:00"}]}`,
		// Tonight's window closed before anything was installed.
		`{"ok":true,"jobs":[
			{"operation":"apply","status":"completed","completed_at":"2026-12-28T05:00:00+00:00","result":{"components":[],"deferred_components":["all"]}},
			{"operation":"apply","status":"failed","completed_at":"2026-12-27T05:00:00+00:00"}]}`)
	promWant(t, out, `easy_ha_proxy_job_last_failed{job="backup"} 1`, `easy_ha_proxy_job_last_failed{job="update"} 1`)
	if strings.Contains(out, "last_success_timestamp_seconds{") {
		t.Errorf("nothing has succeeded yet:\n%s", out)
	}
}
