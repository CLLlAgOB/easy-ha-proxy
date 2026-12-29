package engine

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"

	"github.com/CLLlAgOB/easy-ha-proxy/go/agent/internal/hostfile"
)

const pendingMaxBytes = 64 * 1024

// Pending keeps the notified handlers on disk until each has run. A step
// replaces a file and only notifies the reload; when the run stops before
// the flush, the next one finds the file right and would never reload.
type Pending struct {
	path  string
	state pendingState
}

type pendingState struct {
	Handlers []string `json:"handlers"`
	// Configs are the SHA-256 of every haproxy.cfg an interrupted run
	// rendered from sources it had verified as applied. All are kept: the
	// newest may never have reached the host.
	Configs []string `json:"haproxy_cfg_sha256,omitempty"`
}

// OpenPending reads what an earlier run left. A missing file is no pending
// handler; an unreadable one is an error the caller decides about.
func OpenPending(path string) (*Pending, error) {
	path = notePath(path)
	p := &Pending{path: path}
	raw, err := hostfile.ReadRegular(path, pendingMaxBytes)
	if errors.Is(err, os.ErrNotExist) {
		return p, nil
	}
	if err != nil {
		return p, err
	}
	var state pendingState
	if err := json.Unmarshal(raw, &state); err != nil {
		return p, err
	}
	p.state = state
	return p, nil
}

// notePath resolves the state directory, which may be a link to another disk;
// what is below it may not.
func notePath(path string) string {
	if real, err := filepath.EvalSymlinks(filepath.Dir(filepath.Dir(path))); err == nil {
		return filepath.Join(real, filepath.Base(filepath.Dir(path)), filepath.Base(path))
	}
	return path
}

// WriteNote writes a small private file in a directory of the state directory.
func WriteNote(path string, raw []byte) error {
	path = notePath(path)
	// Private, and its parents as other services expect to find them.
	dir := filepath.Dir(path)
	parent, err := hostfile.OpenDirectory(filepath.Dir(dir), 0o755)
	if err != nil {
		return err
	}
	parent.Close()
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return hostfile.WriteAtomic(path, raw, 0o600)
}

// Handlers are the ones notified and not run yet.
func (p *Pending) Handlers() []string { return slices.Clone(p.state.Handlers) }

// Configs are the rendered configurations interrupted runs vouched for.
func (p *Pending) Configs() []string { return slices.Clone(p.state.Configs) }

// AddConfig records the configuration this run is about to install.
func (p *Pending) AddConfig(sum string) error {
	if slices.Contains(p.state.Configs, sum) {
		return nil
	}
	p.state.Configs = append(p.state.Configs, sum)
	return p.save()
}

// Assume adds handlers to run without writing them down.
func (p *Pending) Assume(names ...string) {
	p.state.Handlers = append(p.state.Handlers, names...)
}

func (p *Pending) add(names []string) error {
	changed := false
	for _, name := range names {
		if !slices.Contains(p.state.Handlers, name) {
			p.state.Handlers = append(p.state.Handlers, name)
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return p.save()
}

func (p *Pending) done(name string) error {
	i := slices.Index(p.state.Handlers, name)
	if i < 0 {
		return nil
	}
	p.state.Handlers = slices.Delete(p.state.Handlers, i, i+1)
	return p.save()
}

// Clear forgets everything: the run that calls it left nothing undone.
func (p *Pending) Clear() error {
	p.state = pendingState{}
	return p.save()
}

func (p *Pending) save() error {
	if len(p.state.Handlers) == 0 && len(p.state.Configs) == 0 {
		if err := os.Remove(p.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	raw, err := json.Marshal(p.state)
	if err != nil {
		return err
	}
	return WriteNote(p.path, append(raw, '\n'))
}
