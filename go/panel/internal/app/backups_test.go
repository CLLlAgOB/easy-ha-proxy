package app

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"easy-ha-proxy/panel/internal/security"
)

// SSH keys from an archive open root's account, so the page cannot ask for them.
func TestThePanelNeverAsksToRestoreSSHKeys(t *testing.T) {
	a := testApp(t)
	body := `{"upload_id":"0123456789abcdef0123456789abcdef","inspection_job_id":"0123456789abcdef0123456789abcdef",` +
		`"passphrase":"a long enough passphrase","confirmation":"RESTORE","scope":"full","restore_ssh":true}`
	r := httptest.NewRequest(http.MethodPost, "/system/backups/api/jobs/restore", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	c := &Ctx{App: a, W: httptest.NewRecorder(), R: r, ID: &security.Identity{User: "admin"}}
	stop, ok := a.handlers["system_backups.start_restore"](c).(abortSignal)
	if !ok || stop.code != http.StatusBadRequest || !strings.Contains(stop.description, "only on the server itself") {
		t.Fatalf("answer %+v", stop)
	}
}
