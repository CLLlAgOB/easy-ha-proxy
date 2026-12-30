package haproxy

import (
	"bufio"
	"encoding/base64"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"easy-ha-proxy/panel/shared/pycompat"
)

const stateTestTemplate = `global
    maxconn {{ haproxy_maxconn }}
frontend fe
    http-request set-header X-Easy-HAProxy-Config-Generation {{ easy_ha_proxy_config_generation }} if host_admin
{% for site in sites %}
backend {{ site.name }}
{% endfor %}
`

// fakeControld answers every request with a settled transaction.
func fakeControld(t *testing.T, path string) {
	t.Helper()
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Skipf("no unix sockets here: %v", err)
	}
	t.Cleanup(func() { listener.Close() })
	reply := "OK " + base64.StdEncoding.EncodeToString([]byte(`{"ok": true, "state": "none"}`)) + "\n"
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			bufio.NewReader(conn).ReadString('\n')
			conn.Write([]byte(reply))
			conn.Close()
		}
	}()
}

func stateTestService(t *testing.T) *Service {
	t.Helper()
	root, err := os.MkdirTemp("", "ehp-state")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	source, backup := filepath.Join(root, "config"), filepath.Join(root, "backups")
	for _, dir := range []string{source, backup} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	socket := filepath.Join(root, "c.sock")
	fakeControld(t, socket)
	service := &Service{
		Paths: Paths{
			BaseDir: root, HAPTemplate: filepath.Join(source, "haproxy.cfg.j2"),
			HAProxyCfgPath: filepath.Join(root, "haproxy.cfg"),
			WebsitesYAML:   filepath.Join(source, "websites.yml"), TCPYAML: filepath.Join(source, "tcp.yml"),
			UDPYAML: filepath.Join(source, "udp.yml"), ConfigYAML: filepath.Join(source, "vars.yml"),
			StatePath:     filepath.Join(backup, "last_applied_state.json"),
			StateWebsites: filepath.Join(backup, "last_applied_websites.yml"),
			StateTCP:      filepath.Join(backup, "last_applied_tcp.yml"),
			StateVars:     filepath.Join(backup, "last_applied_vars.yml"),
			PendingTxPath: filepath.Join(backup, "pending_ui_transaction.json"),
		},
		ControlSocket: socket, ControlTimeout: 5,
		TemplateCache:     &TemplateCache{},
		MarkBackendSets:   func(*Op, string) {},
		FollowBackendSets: func(*Op, string, *pycompat.Map, bool) string { return "" },
	}
	write := func(path, text string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(service.HAPTemplate, stateTestTemplate)
	write(service.ConfigYAML, "haproxy_maxconn: 1000\nhaproxy_admin_image: example/panel:alpha\n")
	write(service.WebsitesYAML, "sites:\n  - name: app\n")
	write(service.TCPYAML, "tcp_proxies: []\n")
	return service
}

// applyAll renders the sources, makes that the active configuration and
// records it as applied, the way a confirmed panel apply leaves things.
func (service *Service) applyAllForTest(t *testing.T) {
	t.Helper()
	rendered, err := service.RenderHAProxyCfg(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(service.HAProxyCfgPath, []byte(rendered), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := service.SaveAppliedStateStrict(rendered); err != nil {
		t.Fatal(err)
	}
}

func configurationState(t *testing.T, service *Service, requestGeneration string) (string, int64) {
	t.Helper()
	state, err := service.GetHAProxyConfigurationState(service.NewOp(), requestGeneration)
	if err != nil {
		t.Fatal(err)
	}
	changes, _ := pycompat.AsMap(state.Value("changes"))
	total, _ := changes.Value("total").(int64)
	return pycompat.StrOrEmpty(state.Value("state")), total
}

// A synced reconcile (apply-restored) copies installer-owned keys from the
// managed vars.yml and renders haproxy.cfg from the result. Those keys never
// reach haproxy.cfg, so nothing is left to apply: the panel must say clean,
// not "unapplied", which refused OS installs and migrations.
func TestInstallerOwnedVarsAfterARestoreAreNotUnappliedChanges(t *testing.T) {
	service := stateTestService(t)
	service.applyAllForTest(t)
	if state, total := configurationState(t, service, ""); state != "clean" || total != 0 {
		t.Fatalf("after an apply: %s, %d changes", state, total)
	}

	// What apply-restored leaves: vars.yml from the managed copy, haproxy.cfg
	// rendered from it by the agent, the panel's snapshot untouched.
	os.WriteFile(service.ConfigYAML, []byte("haproxy_maxconn: 1000\nhaproxy_admin_image: 127.0.0.1:5001/panel:alpha\nnative_local_bundle_dir: /opt/probe/full\n"), 0o644)
	rendered, err := service.RenderHAProxyCfg(nil)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(service.HAProxyCfgPath, []byte(rendered), 0o644)

	if state, total := configurationState(t, service, ""); state != "clean" || total != 0 {
		t.Fatalf("installer-owned keys only: %s, %d changes; want clean", state, total)
	}
	applied, _ := os.ReadFile(service.StateVars)
	if string(applied) != "haproxy_maxconn: 1000\nhaproxy_admin_image: 127.0.0.1:5001/panel:alpha\nnative_local_bundle_dir: /opt/probe/full\n" {
		t.Fatalf("the snapshot did not follow: %q", applied)
	}
}

// A vars change that does reach haproxy.cfg, and a site change, stay
// unapplied until the panel applies them.
func TestRenderChangingEditsStayUnapplied(t *testing.T) {
	for name, edit := range map[string]func(*Service){
		"a render setting": func(s *Service) {
			os.WriteFile(s.ConfigYAML, []byte("haproxy_maxconn: 2000\nhaproxy_admin_image: example/panel:alpha\n"), 0o644)
		},
		"a site": func(s *Service) {
			os.WriteFile(s.WebsitesYAML, []byte("sites:\n  - name: app\n  - name: other\n"), 0o644)
		},
		"a site field outside the render": func(s *Service) {
			os.WriteFile(s.WebsitesYAML, []byte("sites:\n  - name: app\n    note: kept\n"), 0o644)
		},
	} {
		t.Run(name, func(t *testing.T) {
			service := stateTestService(t)
			service.applyAllForTest(t)
			edit(service)
			if state, total := configurationState(t, service, ""); state != "unapplied" || total == 0 {
				t.Fatalf("%s, %d changes; want unapplied", state, total)
			}
		})
	}
}

// Only the generation header differs between two renders of sources that
// differ in a render-neutral key; anything else must still count.
func TestTheAppliedSnapshotMustRenderTheActiveConfiguration(t *testing.T) {
	service := stateTestService(t)
	service.applyAllForTest(t)
	os.WriteFile(service.ConfigYAML, []byte("haproxy_maxconn: 1000\nhaproxy_admin_image: other/panel:alpha\n"), 0o644)
	// The active configuration is not the rendered one (no reconcile ran).
	if state, _ := configurationState(t, service, ""); state != "unapplied" {
		t.Fatalf("%s; want unapplied while haproxy.cfg is the old render", state)
	}
}

func TestExternallyAppliedSiteRequiresTheRunningConfiguration(t *testing.T) {
	service := stateTestService(t)
	service.applyAllForTest(t)
	generation := func() string {
		t.Helper()
		bundle, err := ReadConfigSourceBundle(service.CurrentConfigSourcePaths(), "current")
		if err != nil {
			t.Fatal(err)
		}
		value, err := ConfigSourceGeneration(bundle)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	oldGeneration := generation()
	const edited = "sites:\n  - name: app\n  - name: other\n"
	if err := os.WriteFile(service.WebsitesYAML, []byte(edited), 0o644); err != nil {
		t.Fatal(err)
	}
	newGeneration := generation()
	rendered, err := service.RenderHAProxyCfg(nil)
	if err != nil {
		t.Fatal(err)
	}
	if state, _ := configurationState(t, service, newGeneration); state != "unapplied" {
		t.Fatalf("an old configuration file must keep the draft: got %s", state)
	}
	if err := os.WriteFile(service.HAProxyCfgPath, []byte(rendered), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, stale := range []string{"", oldGeneration} {
		if state, total := configurationState(t, service, stale); state != "unapplied" || total != 1 {
			t.Fatalf("no matching live generation: got %s, %d changes", state, total)
		}
	}
	if state, total := configurationState(t, service, newGeneration); state != "clean" || total != 0 {
		t.Fatalf("the installer loaded the current sources: got %s, %d changes", state, total)
	}
	applied, err := os.ReadFile(service.StateWebsites)
	if err != nil || string(applied) != edited {
		t.Fatalf("snapshot must include the installed site: %q, %v", applied, err)
	}
}

// An update renders the draft and loads it while nobody has the panel open.
func TestAConfigurationAnUpdateLoadedIsNoticed(t *testing.T) {
	service := stateTestService(t)
	service.applyAllForTest(t)
	before, _ := os.ReadFile(service.StateWebsites)
	draft := "sites:\n  - name: app\n  - name: other\n"
	os.WriteFile(service.WebsitesYAML, []byte(draft), 0o644)

	socket := filepath.Join(service.BaseDir, "admin.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Skipf("no unix sockets here: %v", err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			bufio.NewReader(conn).ReadString('\n')
			conn.Write([]byte("Name: HAProxy\nUptime: 0d 0h10m00s\nUptime_sec: 600\n"))
			conn.Close()
		}
	}()
	applied := func() string {
		t.Helper()
		if err := service.NoticeLoadedConfiguration(service.NewOp(), socket); err != nil {
			t.Fatal(err)
		}
		raw, _ := os.ReadFile(service.StateWebsites)
		return string(raw)
	}
	loaded := func(age time.Duration) {
		t.Helper()
		when := time.Now().Add(-age)
		if err := os.Chtimes(service.HAProxyCfgPath, when, when); err != nil {
			t.Fatal(err)
		}
	}
	loaded(time.Hour)
	if got := applied(); got != string(before) {
		t.Fatalf("a draft nobody applied counts as applied: %q", got)
	}
	rendered, err := service.RenderHAProxyCfg(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(service.HAProxyCfgPath, []byte(rendered), 0o644); err != nil {
		t.Fatal(err)
	}
	loaded(time.Minute) // written, but the worker is older
	if got := applied(); got != string(before) {
		t.Fatalf("a configuration nothing loaded counts as applied: %q", got)
	}
	loaded(time.Hour)
	if got := applied(); !strings.Contains(got, "other") {
		t.Fatalf("the loaded configuration went unnoticed: %q", got)
	}
}

// A restore puts a change that waits for its confirmation aside. The panel
// still has that change noted, and must not refuse every edit because of it.
func TestANotedChangeThatIsGoneBlocksNothing(t *testing.T) {
	unknown := `{"failure":"HAProxy config transaction id does not match","ok":false,"pending":false,"state":"error"}`
	for _, row := range []struct {
		name, current string
		pending, kept bool
	}{
		{"no change at all", `{"ok": true, "state": "none"}`, false, false},
		{"another one that ended", `{"ok": true, "state": "confirmed", "transaction_id": "another-change-000000001"}`, false, false},
		{"another one that waits", `{"ok": true, "state": "pending_confirmation", "transaction_id": "another-change-000000001"}`, true, false},
		{"another one being rolled back", `{"ok": false, "state": "rolling_back", "transaction_id": "another-change-000000001"}`, true, false},
		{"the same one that waits", `{"ok": true, "state": "pending_confirmation", "transaction_id": "noted-change-0000000001"}`, true, true},
		{"the same one being rolled back", `{"ok": false, "state": "rolling_back", "transaction_id": "noted-change-0000000001"}`, true, true},
		{"the same one, confirmed meanwhile", `{"ok": true, "state": "confirmed", "transaction_id": "noted-change-0000000001"}`, false, false},
		{"no answer", `{"failure":"internal error","ok":false,"pending":false,"state":"error"}`, true, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			service := stateTestService(t)
			service.ControlSocket = filepath.Join(service.BaseDir, "d.sock")
			listener, err := net.Listen("unix", service.ControlSocket)
			if err != nil {
				t.Skipf("no unix sockets here: %v", err)
			}
			defer listener.Close()
			go func() {
				for {
					conn, err := listener.Accept()
					if err != nil {
						return
					}
					command, _ := bufio.NewReader(conn).ReadString('\n')
					answer := row.current
					if strings.Contains(command, "noted-change-0000000001") {
						answer = unknown
					}
					word := "OK "
					if strings.Contains(answer, `"error"`) {
						word = "ERROR "
					}
					conn.Write([]byte(word + base64.StdEncoding.EncodeToString([]byte(answer)) + "\n"))
					conn.Close()
				}
			}()
			if err := service.writePendingTransactionMarker(pycompat.NewMap("transaction_id", "noted-change-0000000001"), strings.Repeat("a", 64)); err != nil {
				t.Fatal(err)
			}
			pending, why := service.ConfigTransactionIsPending(service.NewOp())
			if pending != row.pending {
				t.Errorf("pending=%v (%s), want %v", pending, why, row.pending)
			}
			if kept := service.readPendingTransactionMarker().Len() > 0; kept != row.kept {
				t.Errorf("the note is kept: %v, want %v", kept, row.kept)
			}
		})
	}
}
