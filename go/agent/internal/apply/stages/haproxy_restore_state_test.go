package stages

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/appliedstate"
	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/apply/engine"
)

func TestRecordRestoredHAProxySnapshot(t *testing.T) {
	for _, test := range []struct {
		name, changedFile, changedContent string
	}{
		{name: "configuration loaded"},
		{name: "external active config", changedFile: "/etc/haproxy/haproxy.cfg", changedContent: "# external edit"},
		{name: "concurrent site draft", changedFile: "/opt/haproxy-admin/config/websites.yml", changedContent: "sites: []\n"},
		{name: "concurrent vars draft", changedFile: "/opt/haproxy-admin/config/vars.yml", changedContent: "test_value: changed\nhaproxy_nbthread: 2\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			host := &engine.System{Root: t.TempDir(),
				LookupUser:  func(string) (int, error) { return os.Getuid(), nil },
				LookupGroup: func(string) (int, error) { return os.Getgid(), nil }}
			restored := &appliedHAProxyState{
				config:      []byte("# restored config\n"),
				sources:     [][]byte{[]byte("test_value: restored\n"), []byte("sites: [{name: plain}]\n"), []byte("tcp: []\n")},
				runtimeVars: [][2]string{{"haproxy_nbthread", "2"}},
			}
			write := func(path, contents string) {
				t.Helper()
				path = host.Path(path)
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			write("/etc/haproxy/haproxy.cfg", string(restored.config))
			root := "/opt/haproxy-admin"
			for i, name := range runtimeSources {
				write(filepath.Join(root, "config", name), string(restored.sources[i]))
			}
			updatedVars := "test_value: restored\nhaproxy_nbthread: 2\n"
			write(filepath.Join(root, "config", "vars.yml"), updatedVars)
			if test.changedFile != "" {
				write(test.changedFile, test.changedContent)
			}
			b := &Builder{Set: mustSet(t, repoRoot(t), Part{Name: "haproxy-admin/restore", Role: "haproxy-admin"}),
				Sys: host, Shared: map[string]any{recordAppliedHAProxy: restored}}
			directory := host.Path(filepath.Join(root, "backups", "haproxy"))
			if err := os.MkdirAll(directory, 0o700); err != nil {
				t.Fatal(err)
			}
			run := engine.NewRun(engine.Apply, host, nil)
			err := run.Do("restored snapshot", handlerRecordAppliedHAProxy(b))
			statePath := filepath.Join(directory, "last_applied_state.json")
			if test.changedFile != "" {
				if err == nil {
					t.Fatal("unexpected configuration was recorded as applied")
				}
				if _, err := os.Stat(statePath); !os.IsNotExist(err) {
					t.Fatalf("state was written: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(directory)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0o700 {
				t.Fatalf("changed existing snapshot directory permissions: %o", info.Mode().Perm())
			}
			raw, err := os.ReadFile(statePath)
			if err != nil {
				t.Fatal(err)
			}
			state := struct {
				ConfigSHA string            `json:"haproxy_cfg_sha256"`
				SourceSHA map[string]string `json:"source_sha256"`
			}{}
			if err := json.Unmarshal(raw, &state); err != nil {
				t.Fatal(err)
			}
			cfgSHA := sha256.Sum256(restored.config)
			if state.ConfigSHA != hex.EncodeToString(cfgSHA[:]) {
				t.Fatalf("configuration hash: %s", state.ConfigSHA)
			}
			for i, name := range runtimeSources {
				saved, err := os.ReadFile(filepath.Join(directory, "last_applied_"+name))
				if err != nil {
					t.Fatal(err)
				}
				want := string(restored.sources[i])
				if name == "vars.yml" {
					want = updatedVars
				}
				sum := sha256.Sum256(saved)
				if string(saved) != want || state.SourceSHA[name] != hex.EncodeToString(sum[:]) {
					t.Errorf("wrong snapshot or digest for %s", name)
				}
			}
		})
	}
}

func TestUpdateAdvancesOnlyTheTrustedAppliedConfig(t *testing.T) {
	const path = "/etc/haproxy/haproxy.cfg"
	const dir = "/opt/haproxy-admin/backups/haproxy"
	const oldVars = "haproxy_maxconn: 1000\nhaproxy_admin_go_image: panel:old\n"
	const newVars = "haproxy_maxconn: 1000\nhaproxy_admin_go_image: panel:new\n"
	previous := [][]byte{[]byte(oldVars), []byte("sites: []\n"), []byte("tcp: []\n")}
	render := func(sources [][]byte) []byte {
		return []byte("frontend fe\n    http-request set-header X-Easy-HAProxy-Config-Generation " +
			generation(sources) + " if host_admin\n")
	}
	for _, test := range []struct {
		name, vars, activeSuffix, newSuffix           string
		siteDraft, corruptedSnapshot, untrusted, want bool
		interrupted                                   bool // an earlier run installed what this one renders and stopped
	}{
		{name: "interrupted update", vars: newVars, interrupted: true, want: true},
		{name: "interrupted template update", vars: oldVars, newSuffix: "    timeout client 1m\n", interrupted: true, want: true},
		{name: "interrupted update edited since", vars: newVars, interrupted: true, activeSuffix: "# external\n"},
		{name: "site draft over an interrupted update", vars: newVars, interrupted: true, siteDraft: true},
		{name: "image replacement", vars: newVars, want: true},
		{name: "unchanged configuration", vars: oldVars},
		{name: "unrelated active edit", vars: newVars, activeSuffix: "# external\n"},
		{name: "installer template update", vars: oldVars, newSuffix: "    timeout client 1m\n", want: true},
		{name: "image and template update", vars: newVars, newSuffix: "    timeout client 1m\n", want: true},
		{name: "global settings draft", vars: newVars + "note: draft\n", newSuffix: "    timeout client 1m\n"},
		{name: "site draft", vars: newVars, newSuffix: "    timeout client 1m\n", siteDraft: true},
		{name: "corrupted snapshot", vars: newVars, corruptedSnapshot: true},
		{name: "panel metadata by itself is not authoritative", vars: newVars, untrusted: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			sys := &engine.System{Root: t.TempDir()}
			write := func(path string, content []byte) {
				t.Helper()
				path = sys.Path(path)
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, content, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			state := struct {
				ConfigSHA string            `json:"haproxy_cfg_sha256"`
				SourceSHA map[string]string `json:"source_sha256"`
			}{fmt.Sprintf("%x", sha256.Sum256(render(previous))), make(map[string]string)}
			for i, name := range runtimeSources {
				state.SourceSHA[name] = fmt.Sprintf("%x", sha256.Sum256(previous[i]))
				write(filepath.Join(dir, "last_applied_"+name), previous[i])
			}
			if test.corruptedSnapshot {
				write(filepath.Join(dir, "last_applied_vars.yml"), []byte(newVars))
			}
			metadata, err := json.Marshal(state)
			if err != nil {
				t.Fatal(err)
			}
			write(filepath.Join(dir, "last_applied_state.json"), metadata)
			if !test.untrusted {
				if err := appliedstate.Store(sys.Path(appliedstate.Directory), appliedstate.State{ConfigSHA: state.ConfigSHA, SourceSHA: state.SourceSHA}); err != nil {
					t.Fatal(err)
				}
			}
			write(path, append(render(previous), test.activeSuffix...))
			sources := [][]byte{[]byte(test.vars), previous[1], previous[2]}
			if test.siteDraft {
				sources[1] = []byte("sites: [{name: draft}]\n")
			}
			cfg := &engine.File{Path: path, Content: append(render(sources), test.newSuffix...)}
			var resumed []string
			if test.interrupted {
				// A later attempt vouched for one it did not install.
				resumed = []string{fmt.Sprintf("%x", sha256.Sum256(cfg.Content)), strings.Repeat("0", 64)}
				write(path, append(append([]byte(nil), cfg.Content...), test.activeSuffix...))
			}
			if got := trustedHAProxyUpdate(sys, dir, cfg, sources, resumed); got != test.want {
				t.Fatalf("record new snapshot = %t, want %t", got, test.want)
			}
		})
	}
}
