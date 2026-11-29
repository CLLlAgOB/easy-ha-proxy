package updated

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/alerts"
	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/pyx"
)

func TestMaintenanceRestartCheck(t *testing.T) {
	for _, tc := range []struct {
		name, services, want, outcome string
		checkFails, reboot, timeout   bool
	}{
		{name: "clean", services: `[]`, want: "verified", outcome: "completed"},
		{name: "pending", services: `["example.service"]`, want: "verified", outcome: "completed"},
		{name: "check failed", checkFails: true, want: "failed", outcome: "completed"},
		{name: "after reboot", reboot: true, services: `[]`, want: "verified", outcome: "reboot-scheduled"},
		{name: "reboot timed out", reboot: true, timeout: true, want: "failed", outcome: "reboot-scheduled"},
		{name: "interrupted", services: `[]`, want: "verified", outcome: "interrupted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newTestDaemon(t)
			// Keep the Unix socket path within the Linux sockaddr_un limit.
			socketDir, err := os.MkdirTemp("", "ehp-alerts-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(socketDir) })
			socket := filepath.Join(socketDir, "a.sock")
			listener, err := net.Listen("unix", socket)
			if err != nil {
				t.Fatal(err)
			}
			observations := make(chan alerts.Observation, 16)
			server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var observation alerts.Observation
				if err := json.NewDecoder(r.Body).Decode(&observation); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				observations <- observation
				w.WriteHeader(http.StatusNoContent)
			})}
			go func() { _ = server.Serve(listener) }()
			t.Cleanup(func() { _ = server.Close() })
			d.Alerts = alerts.NewClient(socket, "test")

			originalAgent := agentBinary
			agentBinary = filepath.Join(d.Opts.ConfigDir, "test-agent")
			t.Cleanup(func() { agentBinary = originalAgent })
			restartJSON := `"ok":true,"restart":{"services":` + tc.services + `,"checked_at":1,"reboot_required":false}`
			if tc.checkFails {
				restartJSON = `"ok":false,"error":"test checker failed"`
			}
			script := `#!/bin/sh
test "$1" = service-restarts && test "$2" = restart-check || exit 2
while [ "$1" != --request-id ]; do shift; done
printf '{"request_id":"%s",` + restartJSON + `}\n' "$2"
`
			if err := os.WriteFile(agentBinary, []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}

			path := d.Opts.MaintenanceCyclePath()
			record := map[string]any{"night": "test-window", "revision": "test-policy", "outcome": tc.outcome, "restart_verification": "pending", "completed_at": pyx.UTCNow()}
			if tc.outcome == "interrupted" {
				record["outcome"] = "running"
			}
			if tc.reboot {
				boot, err := d.currentBootID()
				if err != nil {
					t.Fatal(err)
				}
				record["reboot_boot_id"] = boot
				record["reboot_verify_by"] = pyx.Timestamp(time.Now().Add(time.Minute))
				marker := map[string]any{"boot_id": boot, "unit": rebootUnitPrefix + "-123456abcdef", "automatic": map[string]any{
					"unified": true, "window": record["night"], "policy_revision": record["revision"],
				}}
				if err := d.atomicJSON(d.Opts.RebootMarker, marker); err != nil {
					t.Fatal(err)
				}
			}
			if err := d.atomicJSON(path, record); err != nil {
				t.Fatal(err)
			}
			d.osSecurityNotifications(map[string]any{"status": map[string]any{"state": "ready", "package_count": 0.0,
				"restart": map[string]any{"services": []any{"example.service"}}}})
			for _, want := range []string{"os.security_check_failed", "os.security_updates"} {
				select {
				case got := <-observations:
					if got.Rule != want {
						t.Fatalf("intermediate observations: got %s, want %s", got.Rule, want)
					}
				default:
					t.Fatalf("missing independent observation %s", want)
				}
			}
			if len(observations) != 0 {
				t.Fatal("intermediate restart state was reported")
			}
			if tc.reboot {
				if err := d.maintenanceRestartCheckTick(); err != nil || !d.maintenanceRestartCheckPending() || len(observations) != 0 {
					t.Fatalf("verification ran before reboot: %v", err)
				}
				if tc.timeout {
					record["reboot_verify_by"] = pyx.Timestamp(time.Now().Add(-time.Minute))
					if err := d.atomicJSON(path, record); err != nil {
						t.Fatal(err)
					}
				} else if err := os.WriteFile(d.Opts.BootIDPath, []byte("58eacc1c-f8a0-4c2f-86f4-45f4bbbbbbbb\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if err := d.maintenanceRestartCheckTick(); err != nil {
				t.Fatal(err)
			}
			final, err := d.safeJSONFile(path)
			if err != nil || final["outcome"] != tc.outcome || final["restart_verification"] != tc.want {
				t.Fatalf("final cycle state: %v, %v", final, err)
			}
			if err := d.maintenanceRestartCheckTick(); err != nil {
				t.Fatal(err)
			}
			if tc.outcome == "interrupted" && (len(observations) == 0 || (<-observations).Subject != "unified-maintenance") {
				t.Fatal("interruption was not reported")
			}
			if len(observations) != 1 {
				t.Fatalf("got %d final observations, want one", len(observations))
			}
			got := <-observations
			if tc.want == "failed" {
				if got.Rule != "update.failed" || got.Subject != "maintenance-restart-check" || got.Detail == "" {
					t.Fatalf("verification failure was not reported: %+v", got)
				}
			} else if pending := strings.Contains(tc.services, "example.service"); got.Rule != "os.security_restart" || got.Active == nil ||
				*got.Active != pending || (pending && got.Detail != "example.service") {
				t.Fatalf("wrong final restart status: %+v", got)
			}
		})
	}
}
