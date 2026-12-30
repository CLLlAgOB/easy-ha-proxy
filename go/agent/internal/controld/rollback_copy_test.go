package controld

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const selectionOff = `{"version":1,"countries":[],"access_filter_enabled":false}`

// guardedHost is a gateway whose HAProxy, reload and updater are stubs and
// whose administrative address answers.
type guardedHost struct {
	*Daemon
	t   *testing.T
	dir string
}

func (h guardedHost) path(parts ...string) string {
	return filepath.Join(append([]string{h.dir}, parts...)...)
}

func (h guardedHost) write(name, text string, mode os.FileMode) string {
	h.t.Helper()
	p := h.path(name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), mode); err != nil {
		h.t.Fatal(err)
	}
	return p
}

func (h guardedHost) sources(websites string) {
	h.t.Helper()
	for name, text := range map[string]string{"websites.yml": websites, "tcp.yml": "tcp_proxies: []\n", "vars.yml": "a: 1\n"} {
		h.write("config/"+name, text, 0o644)
	}
}

func (h guardedHost) websites() string {
	h.t.Helper()
	raw, err := os.ReadFile(h.path("config", "websites.yml"))
	if err != nil {
		h.t.Fatal(err)
	}
	return string(raw)
}

func (h guardedHost) begin(candidate, previous, selection string) map[string]any {
	h.t.Helper()
	bundle := func(websites string) map[string]string {
		return map[string]string{"websites.yml": b64([]byte(websites)), "tcp.yml": b64([]byte("tcp_proxies: []\n")), "vars.yml": b64([]byte("a: 1\n"))}
	}
	payload := map[string]any{"candidate": bundle(candidate), "previous": bundle(previous)}
	if selection != "" {
		payload["geoip_selection"] = json.RawMessage(selection)
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		h.t.Fatal(err)
	}
	state, err := h.beginConfigTransaction(b64([]byte(goodConfig+"    # new\n")),
		b64([]byte(`[{"service":"admin","domain":"admin.example.com"}]`)), b64(raw), "60")
	if err != nil {
		h.t.Fatal(err)
	}
	return state
}

func newGuardedHost(t *testing.T) guardedHost {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "admin.example.com"},
		DNSNames: []string{"admin.example.com"}, NotAfter: time.Now().Add(time.Hour)},
		&x509.Certificate{SerialNumber: big.NewInt(1)}, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("{}")) }))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	server.StartTLS()
	address := controlPlaneAddress
	controlPlaneAddress = server.Listener.Addr().String()
	t.Cleanup(func() { controlPlaneAddress = address; server.Close() })

	h := guardedHost{t: t, dir: t.TempDir()}
	ok := h.write("bin/ok", "#!/bin/sh\nexit 0\n", 0o755)
	h.write("certs/admin.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), 0o600)
	h.write("backups/keep", "", 0o600)
	h.write("geoip/keep", "", 0o600)
	h.Daemon = NewDaemon(Options{
		HAProxyBin: ok, SystemctlCmd: ok, HAProxyCfgPath: h.write("haproxy.cfg", goodConfig, 0o640), MaxConfigBytes: 1 << 20,
		CertsHAPDir: h.path("certs"), ConfigSourceDir: h.path("config"), ConfigBackupDir: h.path("backups"), GuardedConfigBackups: 3,
		ConfigTransactionDir: h.path("guard"), ConfigTransactionMaxTimeout: 300, MaxTransactionStateBytes: 1 << 20,
		MaxTransactionSourcesPayloadBytes: 1 << 20, MaxTransactionSourceFileBytes: 1 << 20,
		ConfigHistoryDir: h.path("history"), ConfigHistoryKeep: 3, ControlPlaneCheckAttempts: 1, ControlPlaneCheckTimeout: 5,
		GeoIPDirectory: h.path("geoip"), GeoIPUpdateTimeout: 20, StatsSocketGroup: "hadmin", HAProxyAdminSocket: "/run/haproxy/admin.sock",
		GeoIPUpdateCommand: h.write("bin/geoip", "#!/bin/sh\necho called >>'"+h.path("geoip-calls")+"'\necho no way out\nexit 1\n", 0o755),
	})
	return h
}

func wantState(t *testing.T, state map[string]any, want string) {
	t.Helper()
	if state["state"] != want {
		t.Fatalf("state = %v, want %s: %v", state["state"], want, state["failure"])
	}
}

func TestARollbackKeepsTheChangeItTakesBack(t *testing.T) {
	h := newGuardedHost(t)
	h.sources("sites: [new]\n")
	state := h.begin("sites: [new]\n", "sites: [old]\n", "")
	wantState(t, state, "pending_confirmation")
	// Saved while the confirmation was still open.
	h.sources("sites: [new, later]\n")
	// What a restart in the middle of the reload would find.
	h.write("bin/ok", "#!/bin/sh\ncat '"+h.path("guard")+"'/*.json >'"+h.path("seen")+"'\n", 0o755)
	back, err := h.rollbackConfigTransaction(state["transaction_id"].(string))
	if err != nil {
		t.Fatal(err)
	}
	wantState(t, back, "rolled_back")
	if got := h.websites(); got != "sites: [old]\n" {
		t.Fatalf("the previous files are not back: %q", got)
	}
	id, _ := back["set_aside_version"].(string)
	if seen, _ := os.ReadFile(h.path("seen")); id == "" || !strings.Contains(string(seen), id) {
		t.Fatalf("%q is not recorded during the rollback", id)
	}
	version, err := h.getConfigVersion(id)
	if err != nil {
		t.Fatalf("the kept version %q: %v", id, err)
	}
	if got := version["sources"].(map[string]any)["websites.yml"]; got != b64([]byte("sites: [new, later]\n")) || version["not_applied"] != true {
		t.Fatalf("kept version: %v", version)
	}
	list := h.listConfigVersions(10)
	if len(list) != 1 || list[0].(map[string]any)["id"] != id {
		t.Fatalf("the list lacks the kept version: %v", list)
	}
	if again, err := h.configTransactionStatus(""); err != nil || again["set_aside_version"] != id {
		t.Fatalf("a later question lost the version: %v %v", again, err)
	}
	if entries := h.configHistoryEntries(); len(entries) != 0 {
		t.Fatalf("a version that was never in effect counts as applied: %v", entries)
	}
}

func TestARollbackOfNothingNewKeepsNoCopy(t *testing.T) {
	h := newGuardedHost(t)
	h.sources("sites: [old]\n")
	state := h.begin("sites: [old]\n", "sites: [old]\n", "")
	back, err := h.rollbackConfigTransaction(state["transaction_id"].(string))
	if err != nil {
		t.Fatal(err)
	}
	wantState(t, back, "rolled_back")
	if back["set_aside_version"] != nil || len(h.listConfigVersions(10)) != 0 {
		t.Fatalf("a copy of the same files was kept: %v", back)
	}
}

func TestACopyThatCannotBeKeptDoesNotStopTheRollback(t *testing.T) {
	h := newGuardedHost(t)
	h.write("history", "a file where the directory belongs", 0o600)
	h.sources("sites: [new]\n")
	state := h.begin("sites: [new]\n", "sites: [old]\n", "")
	back, err := h.rollbackConfigTransaction(state["transaction_id"].(string))
	if err != nil {
		t.Fatal(err)
	}
	wantState(t, back, "rolled_back")
	if got := h.websites(); got != "sites: [old]\n" {
		t.Fatalf("the previous files are not back: %q", got)
	}
}

// A rollback cut short is repeated at the next start: with the files back
// already, or with only some of them.
func TestARepeatedRollbackStillNamesTheKeptChange(t *testing.T) {
	for _, half := range []bool{false, true} {
		h := newGuardedHost(t)
		h.sources("sites: [new]\n")
		id := h.begin("sites: [new]\n", "sites: [old]\n", "")["transaction_id"].(string)
		h.write("config/vars.yml", "a: 2\n", 0o644)
		// Cut short: the version is there, the restore of the files fails.
		if err := os.Chmod(h.path("config"), 0o500); err != nil {
			t.Fatal(err)
		}
		_, _ = h.rollbackConfigTransaction(id)
		if err := os.Chmod(h.path("config"), 0o700); err != nil {
			t.Fatal(err)
		}
		saved, err := h.loadConfigTransaction()
		if err != nil || saved["set_aside_version"] == nil {
			t.Fatalf("the version is not recorded: %v %v", saved["state"], err)
		}
		if half {
			h.write("config/vars.yml", "a: 1\n", 0o644)
		} else {
			h.sources("sites: [old]\n")
		}
		back, err := h.rollbackConfigTransaction(id)
		if err != nil {
			t.Fatal(err)
		}
		wantState(t, back, "rolled_back")
		if back["set_aside_version"] != saved["set_aside_version"] || len(h.listConfigVersions(10)) != 1 {
			t.Fatalf("half=%v: %v became %v", half, saved["set_aside_version"], back["set_aside_version"])
		}
	}
}

func TestKeptCopiesDoNotHideAppliedVersions(t *testing.T) {
	h := newGuardedHost(t)
	h.sources("sites: [applied]\n")
	applied := h.recordConfigVersion(nil)
	h.sources("sites: [refused]\n")
	h.setAsideConfigSources(map[string][]byte{"websites.yml": nil, "tcp.yml": nil, "vars.yml": nil}, nil, "test")
	list := h.listConfigVersions(1)
	if len(list) != 2 || list[1].(map[string]any)["id"] != applied {
		t.Fatalf("list: %v", list)
	}
}

func TestKeptCopiesAreFewAndNotRepeated(t *testing.T) {
	h := newGuardedHost(t)
	previous := map[string][]byte{"websites.yml": []byte("sites: [old]\n"), "tcp.yml": []byte("tcp_proxies: []\n"), "vars.yml": []byte("a: 1\n")}
	last := ""
	for i := range setAsideKeep + 2 {
		h.sources(fmt.Sprintf("sites: [s%d]\n", i))
		last = h.setAsideConfigSources(previous, nil, "test")
		if last == "" {
			t.Fatal("no copy was kept")
		}
		if again := h.setAsideConfigSources(previous, nil, "test"); again != last {
			t.Fatalf("the same files were kept twice: %s, %s", last, again)
		}
	}
	entries := historyEntriesIn(h.setAsideDir())
	if len(entries) != setAsideKeep || entries[0] != last {
		t.Fatalf("kept %v, the last is %s", entries, last)
	}
	// The versions that were in effect have their own count and parents.
	h.sources("sites: [a]\n")
	first := h.recordConfigVersion(nil)
	h.sources("sites: [b]\n")
	second, err := h.getConfigVersion(h.recordConfigVersion(nil))
	if err != nil || first == "" || second["parent"] != first || len(h.configHistoryEntries()) != 2 {
		t.Fatalf("applied versions: %v %v", second, err)
	}
	// What is in the history already is not kept again.
	if id := h.setAsideConfigSources(previous, nil, "test"); id != second["id"] {
		t.Fatalf("got %s, want the applied version %v", id, second["id"])
	}
}

func TestSitesAreAppliedWithoutAGeoIPDatabase(t *testing.T) {
	h := newGuardedHost(t)
	h.sources("sites: [new]\n")
	state := h.begin("sites: [new]\n", "sites: [old]\n", selectionOff)
	wantState(t, state, "pending_confirmation")
	if state["warnings"] != nil {
		t.Fatalf("a warning on every apply of a gateway without the database: %v", state["warnings"])
	}
	if _, err := os.Stat(h.path("geoip-calls")); !os.IsNotExist(err) {
		t.Fatal("the apply waited for a download nobody needs")
	}
	done, err := h.confirmConfigTransaction(state["transaction_id"].(string), state["candidate_sha256"].(string))
	if err != nil {
		t.Fatal(err)
	}
	wantState(t, done, "confirmed")

	h.sources("sites: [newer]\n")
	state = h.begin("sites: [newer]\n", "sites: [new]\n", selectionOff)
	back, err := h.rollbackConfigTransaction(state["transaction_id"].(string))
	if err != nil {
		t.Fatal(err)
	}
	wantState(t, back, "rolled_back")
}

func TestAFailedGeoIPUpdateStopsOnlyWhatNeedsIt(t *testing.T) {
	h := newGuardedHost(t)
	h.write("geoip/releases/2020-01-aa/state.json", "{}", 0o644)
	if err := os.Symlink("releases/2020-01-aa", h.path("geoip", "current")); err != nil {
		t.Fatal(err)
	}
	h.sources("sites: [new]\n")
	state := h.begin("sites: [new]\n", "sites: [old]\n", selectionOff)
	wantState(t, state, "pending_confirmation")
	if got := fmt.Sprint(state["warnings"]); got != "["+geoipNotPrepared+"]" {
		t.Fatalf("warnings = %s", got)
	}
	// Someone else's change of the selection still refuses the confirmation.
	h.write("geoip/selection.json", `{"version":1,"countries":["DE"],"access_filter_enabled":true}`, 0o644)
	if _, err := h.confirmConfigTransaction(state["transaction_id"].(string), state["candidate_sha256"].(string)); err == nil {
		t.Fatal("confirmed with another selection")
	}

	h.sources("sites: [new]\n")
	state = h.begin("sites: [new]\n", "sites: [old]\n", `{"version":1,"countries":["DE"],"access_filter_enabled":true}`)
	wantState(t, state, "rolled_back")
	if !strings.Contains(state["failure"].(string), "no way out") || state["set_aside_version"] == nil {
		t.Fatalf("status: %v", state)
	}
}

// After a power cut controld starts long before the panel's containers.
func TestARollbackIsSettledOnceTheServicesAnswer(t *testing.T) {
	pause := rollbackRecheckPause
	rollbackRecheckPause = 20 * time.Millisecond
	t.Cleanup(func() { rollbackRecheckPause = pause })
	for _, tc := range []struct {
		name, haproxy, want string
	}{
		{"services start late", "#!/bin/sh\nexit 0\n", "rolled_back"},
		{"HAProxy refuses the reload", "#!/bin/sh\nexit 1\n", "rollback_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newGuardedHost(t)
			h.sources("sites: [new]\n")
			state := h.begin("sites: [new]\n", "sites: [old]\n", "")
			wantState(t, state, "pending_confirmation")
			stored, err := h.loadConfigTransaction()
			if err != nil {
				t.Fatal(err)
			}
			stored["deadline_epoch"] = 1.0
			if err := h.persistConfigTransaction(stored); err != nil {
				t.Fatal(err)
			}
			h.write("bin/ok", tc.haproxy, 0o755)
			certificate, err := os.ReadFile(h.path("certs", "admin.pem"))
			if err != nil {
				t.Fatal(err)
			}
			h.write("certs/admin.pem", "", 0o600) // stands for a service that does not answer
			if err := h.recoverConfigTransaction(); err != nil {
				t.Fatal(err)
			}
			now, err := h.configTransactionStatus("")
			if err != nil {
				t.Fatal(err)
			}
			wantState(t, now, "rollback_failed")
			h.write("certs/admin.pem", string(certificate), 0o600)
			for range 100 {
				time.Sleep(20 * time.Millisecond)
				if now, err = h.configTransactionStatus(""); err == nil && now["state"] == "rolled_back" {
					break
				}
			}
			wantState(t, now, tc.want)
			if tc.want != "rolled_back" {
				return
			}
			if now["failure"] != "" || now["ok"] != true {
				t.Fatalf("%v", now)
			}
			if stored, _ = h.loadConfigTransaction(); stored["previous_config_b64"] != nil || stored["previous_sources"] != nil {
				t.Fatal("the saved files are kept")
			}
			h.guarded.Lock() // until the check that settled it has let go
			h.guarded.Unlock()
			h.sources("sites: [next]\n")
			wantState(t, h.begin("sites: [next]\n", "sites: [old]\n", ""), "pending_confirmation")
		})
	}
}
