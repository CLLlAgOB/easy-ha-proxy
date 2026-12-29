package stages

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"easy-ha-proxy/panel/shared/configsnapshot"
	"easy-ha-proxy/panel/shared/jinja"
	"easy-ha-proxy/panel/shared/pyyaml"
	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/appliedstate"
	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/apply/engine"
	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/hostfile"
)

const (
	recordAppliedHAProxy  = "record applied HAProxy state"
	haProxySourceMaxBytes = 2 * 1024 * 1024
	haProxyStateMaxBytes  = 8 * 1024 * 1024 // JSON contains all three source documents.
)

type appliedHAProxyState struct {
	config      []byte
	sources     [][]byte
	runtimeVars [][2]string
	// syncPending: the sources are the managed ones and the panel's runtime
	// copy is replaced with them later in the play.
	syncPending bool
}

// Only advance a verified snapshot for an installer-rendered update when the
// sources still match what the operator applied, allowing image bookkeeping.
// The caller publishes this snapshot after validating and reloading HAProxy.
// resumed are the configurations interrupted runs verified the same way and
// may have installed without publishing the snapshot.
func trustedHAProxyUpdate(sys *engine.System, backupDir string, cfg *engine.File, sources [][]byte, resumed []string) bool {
	state, err := appliedstate.Load(sys.Path(appliedstate.Directory))
	if err != nil {
		return false
	}
	active, err := hostfile.ReadRegular(sys.Path(cfg.Path), haProxyStateMaxBytes)
	if err != nil {
		return false
	}
	sum := fmt.Sprintf("%x", sha256.Sum256(active))
	unpublished := sum != state.ConfigSHA
	if unpublished && !slices.Contains(resumed, sum) {
		return false
	}
	var previous [][]byte
	for i, name := range runtimeSources {
		raw, err := hostfile.ReadRegular(sys.Path(filepath.Join(backupDir, "last_applied_"+name)), haProxySourceMaxBytes)
		if err != nil || fmt.Sprintf("%x", sha256.Sum256(raw)) != state.SourceSHA[name] ||
			(name != "vars.yml" && !bytes.Equal(raw, sources[i])) {
			return false
		}
		previous = append(previous, raw)
	}
	oldVars, oldErr := restoreSourceMapping(previous[0], "vars.yml")
	newVars, newErr := restoreSourceMapping(sources[0], "vars.yml")
	if oldErr != nil || newErr != nil {
		return false
	}
	for _, key := range []string{"haproxy_admin_go_image", "haproxy_admin_image", "native_local_bundle_dir"} {
		oldVars.Delete(key)
		newVars.Delete(key)
	}
	if !jinja.Equal(oldVars, newVars) {
		return false
	}
	return unpublished || !bytes.Equal(active, cfg.Content)
}

func appliedRuntimeSources(sys *engine.System, configDir string, applied *appliedHAProxyState) (map[string][]byte, configsnapshot.Spec, error) {
	var spec configsnapshot.Spec
	sources := make(map[string][]byte, len(runtimeSources))
	documents := make(map[string]*pyyaml.Map, len(runtimeSources))
	for i, name := range runtimeSources {
		raw, err := hostfile.ReadRegular(sys.Path(filepath.Join(configDir, name)), haProxySourceMaxBytes)
		if err != nil {
			return nil, spec, err
		}
		doc, err := restoreSourceMapping(raw, name)
		if err != nil {
			return nil, spec, err
		}
		if name == "vars.yml" {
			// adminConfig writes the values the panel renderer needs after
			// copying the managed file used by the installer renderer.
			expected, err := restoreSourceMapping(applied.sources[i], name)
			if err != nil {
				return nil, spec, err
			}
			for _, kv := range applied.runtimeVars {
				value, err := pyyaml.Load([]byte(kv[1]))
				if err != nil {
					return nil, spec, err
				}
				expected.Set(kv[0], value)
			}
			if !jinja.Equal(doc, expected) {
				return nil, spec, fmt.Errorf("runtime %s changed while recording the applied state", name)
			}
		} else if !bytes.Equal(raw, applied.sources[i]) {
			return nil, spec, fmt.Errorf("runtime %s changed while recording the applied state", name)
		}
		sources[name], documents[name] = raw, doc
	}
	spec = configsnapshot.FromDocuments(documents["websites.yml"], documents["tcp.yml"], documents["vars.yml"])
	return sources, spec, nil
}

func restoreSourceMapping(raw []byte, name string) (*pyyaml.Map, error) {
	value, err := pyyaml.Load(raw)
	if err != nil {
		return nil, fmt.Errorf("read restored %s: %w", name, err)
	}
	if doc, ok := value.(*pyyaml.Map); ok {
		return doc, nil
	}
	return nil, fmt.Errorf("restored %s must be a mapping", name)
}

func handlerRecordAppliedHAProxy(b *Builder) []engine.Step {
	appDir := b.S("{{ app_dir }}")
	owner, group := b.S("{{ app_user }}"), b.S("{{ app_group }}")
	backupDir := filepath.Join(appDir, "backups", "haproxy")
	applyOnly := func(r *engine.Run) bool { return r.Mode == engine.Apply }
	var sources map[string][]byte
	var metadata []byte
	steps := []engine.Step{
		fact("Verify the applied configuration and sources", applyOnly, func() error {
			applied, _ := b.Shared[recordAppliedHAProxy].(*appliedHAProxyState)
			if applied == nil || len(applied.sources) != len(runtimeSources) {
				return fmt.Errorf("missing applied HAProxy configuration")
			}
			active, err := hostfile.ReadRegular(b.Sys.Path("/etc/haproxy/haproxy.cfg"), haProxyStateMaxBytes)
			if err != nil {
				return err
			}
			if !bytes.Equal(active, applied.config) {
				return fmt.Errorf("active HAProxy configuration changed while recording the applied state")
			}
			var spec configsnapshot.Spec
			sources, spec, err = appliedRuntimeSources(b.Sys, filepath.Join(appDir, "config"), applied)
			if err != nil {
				return err
			}
			metadata, err = json.MarshalIndent(configsnapshot.Metadata(applied.config, sources, spec), "", "  ")
			if err != nil {
				return err
			}
			state := appliedstate.State{ConfigSHA: fmt.Sprintf("%x", sha256.Sum256(active)), SourceSHA: map[string]string{}}
			for name, raw := range sources {
				state.SourceSHA[name] = fmt.Sprintf("%x", sha256.Sum256(raw))
			}
			return appliedstate.Store(b.Sys.Path(appliedstate.Directory), state)
		}),
		{Name: "Create the panel's HAProxy snapshot directory if missing", When: applyOnly,
			Build: func(*engine.Run) (engine.Resource, error) {
				info, err := os.Lstat(b.Sys.Path(backupDir))
				if os.IsNotExist(err) {
					return &engine.Dir{Path: backupDir, Owner: owner, Group: group, Mode: 0o770}, nil
				}
				if err != nil {
					return nil, err
				}
				if !info.IsDir() {
					return nil, fmt.Errorf("%s is not a directory", backupDir)
				}
				return nil, nil
			}},
	}
	for _, name := range runtimeSources {
		steps = append(steps, engine.Step{Name: "Record applied " + name, When: applyOnly,
			Build: func(*engine.Run) (engine.Resource, error) {
				return &engine.File{Path: filepath.Join(backupDir, "last_applied_"+name),
					Content: sources[name], Owner: owner, Group: group, Mode: 0o600, PinnedMaxBytes: haProxySourceMaxBytes}, nil
			}})
	}
	return append(steps, engine.Step{Name: "Record the configuration as applied", When: applyOnly,
		Build: func(*engine.Run) (engine.Resource, error) {
			// Publish the hashes after writing all three source snapshots.
			return &engine.File{Path: filepath.Join(backupDir, "last_applied_state.json"),
				Content: append(metadata, '\n'), Owner: owner, Group: group, Mode: 0o600, PinnedMaxBytes: haProxyStateMaxBytes}, nil
		}})
}
