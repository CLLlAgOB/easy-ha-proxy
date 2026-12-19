package app

// Port of backend_presets.py: named lists of backend addresses.

import (
	"easy-ha-proxy/panel/internal/backendsets"
	"easy-ha-proxy/panel/internal/haproxy"
	"easy-ha-proxy/panel/shared/pycompat"
	"easy-ha-proxy/panel/shared/validation"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"easy-ha-proxy/panel/shared/pyyaml"
)

const (
	maxPresets  = 50
	followRetry = 60
)

func dumpYAML(data any) (string, error) {
	return pyyaml.Dump(data, pyyaml.Options{AllowUnicode: true})
}

func dumpYAMLBestEffort(data any) string {
	out, err := dumpYAML(data)
	if err != nil {
		return ""
	}
	return out
}

func (deps *Deps) loadPresets() ([]*pycompat.Map, error) {
	v, err := haproxy.LoadYAML(deps.ConfigYAML)
	if err != nil {
		return nil, err
	}
	return backendsets.FromVars(v), nil
}

func dictItems(v any) []*pycompat.Map {
	list, ok := pycompat.AsList(v)
	if !ok {
		return nil
	}
	var out []*pycompat.Map
	for _, it := range list {
		if m, ok := pycompat.AsMap(it); ok {
			out = append(out, m)
		}
	}
	return out
}

func sitesOf(data *pycompat.Map) []*pycompat.Map { return dictItems(data.Value("sites")) }

func tcpOf(data *pycompat.Map) []*pycompat.Map {
	v, has := data.Get("tcp_proxies")
	if !has {
		v = data.Value("tcp")
	}
	return dictItems(v)
}

func udpOf(data *pycompat.Map) []*pycompat.Map {
	v, has := data.Get("udp_forwards")
	if !has {
		v = data.Value("udp")
	}
	return dictItems(v)
}

// PresetUsage is usage(): {set name: [{"kind", "name"}]}.
func (deps *Deps) PresetUsage(websites, tcp, udp *pycompat.Map, presets []*pycompat.Map, havePresets bool) (*pycompat.Map, error) {
	var err error
	if websites == nil {
		if websites, err = haproxy.LoadYAML(deps.WebsitesYAML); err != nil {
			return nil, err
		}
	}
	if tcp == nil {
		if tcp, err = haproxy.LoadYAML(deps.TCPYAML); err != nil {
			return nil, err
		}
	}
	if udp == nil {
		if udp, err = haproxy.LoadYAML(deps.UDPYAML); err != nil {
			return nil, err
		}
	}
	if !havePresets {
		if presets, err = deps.loadPresets(); err != nil {
			return nil, err
		}
	}
	found := pyyaml.NewMap()
	for _, group := range []struct {
		kind    string
		entries []*pycompat.Map
	}{{"site", sitesOf(websites)}, {"tcp", tcpOf(tcp)}, {"udp", udpOf(udp)}} {
		for _, e := range group.entries {
			name := pycompat.OrStr(e.Value(backendsets.PresetField))
			if name == "" {
				continue
			}
			if group.kind == "udp" {
				if p := backendsets.FindByID(presets, e.Value(backendsets.IDField)); p != nil {
					name = pyStr(p.Value("name"))
				}
			}
			cur, _ := pycompat.AsList(found.Value(name))
			found.Set(name, append(cur, pycompat.NewMap("kind", group.kind, "name", pycompat.StrOrEmpty(e.Value("name")))))
		}
	}
	return found, nil
}

func repoint(entries []*pycompat.Map, old, newName string) []*pycompat.Map {
	var touched []*pycompat.Map
	for _, e := range entries {
		name := pycompat.OrStr(e.Value(backendsets.PresetField))
		if old != "" && name == old {
			e.Set(backendsets.PresetField, newName)
			touched = append(touched, e)
		} else if name == newName {
			touched = append(touched, e)
		}
	}
	return touched
}

func repointUDP(forwards []*pycompat.Map, old string, preset *pycompat.Map) []*pycompat.Map {
	var touched []*pycompat.Map
	for _, f := range forwards {
		name := pycompat.OrStr(f.Value(backendsets.PresetField))
		if name == "" {
			continue
		}
		sameID := validation.PyEqual(f.Value(backendsets.IDField), backendsets.EffectiveID(preset))
		if sameID || name == pyStr(preset.Value("name")) || (old != "" && name == old) {
			f.Set(backendsets.PresetField, preset.Value("name"))
			touched = append(touched, f)
		}
	}
	return touched
}

func (deps *Deps) expandUDP(data *pycompat.Map, touched []*pycompat.Map, presets []*pycompat.Map) (*pycompat.Map, error) {
	isTouched := map[*pycompat.Map]bool{}
	for _, t := range touched {
		isTouched[t] = true
	}
	normalized := []any{}
	for _, f := range udpOf(data) {
		if isTouched[f] {
			ok, msg, clean := deps.forwardsService().NormalizeUDPEntry(f, presets, true)
			if !ok || clean == nil {
				return nil, validation.ValueErr("UDP forward %s: %s", pyStr(f.Value("name")), msg)
			}
			normalized = append(normalized, clean)
		} else {
			normalized = append(normalized, f)
		}
	}
	out := pycompat.CopyMap(data)
	out.Delete("udp")
	out.Set("udp_forwards", normalized)
	return out, nil
}

type fileSnapshot struct {
	path string
	raw  []byte
	mode os.FileMode
}

func snapshotFiles(paths ...string) []fileSnapshot {
	var out []fileSnapshot
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			out = append(out, fileSnapshot{p, nil, 0o640})
			continue
		}
		mode := os.FileMode(0o640)
		if info, err := os.Stat(p); err == nil {
			mode = info.Mode().Perm()
		}
		out = append(out, fileSnapshot{p, raw, mode})
	}
	return out
}

func putBack(snaps []fileSnapshot) []string {
	var failed []string
	for _, s := range snaps {
		var err error
		if s.raw == nil {
			if e := os.Remove(s.path); e != nil && !os.IsNotExist(e) {
				err = e
			}
		} else {
			err = haproxy.AtomicWriteSnapshot(s.path, s.raw, s.mode)
		}
		if err != nil {
			failed = append(failed, filepath.Base(s.path)+": "+pyOSError(err))
		}
	}
	return failed
}

// SavePreset is save_preset.
func (deps *Deps) SavePreset(op *Op, raw any, originalName, expectedRevision string) (bool, string) {
	preset, err := backendsets.Normalize(raw)
	if err != nil {
		return false, err.Error()
	}
	if pending, msg := deps.ConfigTransactionIsPending(op); pending {
		return false, msg
	}
	original := strings.TrimSpace(originalName)
	release, err := op.LockAll("websites", "tcp", "vars", "udp")
	if err != nil {
		return false, err.Error()
	}
	defer release()
	varsData, err := haproxy.LoadYAML(deps.ConfigYAML)
	if err != nil {
		return false, err.Error()
	}
	presets := backendsets.FromVars(varsData)
	if original != "" {
		index := -1
		for i, p := range presets {
			if validation.PyEqual(p.Value("name"), original) {
				index = i
				break
			}
		}
		if index < 0 {
			return false, fmt.Sprintf("Backend set %s was not found", pycompat.Repr(original))
		}
		if err := haproxy.CheckEntryRevision(presets[index], expectedRevision, "This backend set"); err != nil {
			return false, err.Error()
		}
		if pyStr(preset.Value("name")) != original && backendsets.Find(presets, preset.Value("name")) != nil {
			return false, fmt.Sprintf("Backend set %s already exists", pycompat.Repr(preset.Value("name")))
		}
		withID := pycompat.NewMap("id", backendsets.EffectiveID(presets[index]))
		preset.Each(func(k, v any) { withID.Set(k, v) })
		preset = withID
		presets[index] = preset
	} else {
		if backendsets.Find(presets, preset.Value("name")) != nil {
			return false, fmt.Sprintf("Backend set %s already exists", pycompat.Repr(preset.Value("name")))
		}
		if len(presets) >= maxPresets {
			return false, fmt.Sprintf("At most %d backend sets", maxPresets)
		}
		withID := pycompat.NewMap("id", backendsets.TokenHex(6))
		preset.Each(func(k, v any) { withID.Set(k, v) })
		preset = withID
		presets = append(presets, preset)
	}
	presetList := make([]any, len(presets))
	for i, p := range presets {
		presetList[i] = p
	}
	varsData.Set(backendsets.Key, presetList)
	websites, err := haproxy.LoadYAML(deps.WebsitesYAML)
	if err != nil {
		return false, err.Error()
	}
	tcp, err := haproxy.LoadYAML(deps.TCPYAML)
	if err != nil {
		return false, err.Error()
	}
	udp, err := haproxy.LoadYAML(deps.UDPYAML)
	if err != nil {
		return false, err.Error()
	}
	newName := pyStr(preset.Value("name"))
	sites := repoint(sitesOf(websites), original, newName)
	proxies := repoint(tcpOf(tcp), original, newName)
	forwards := repointUDP(udpOf(udp), original, preset)
	var newUDP *pycompat.Map
	checkErr := func() error {
		for _, s := range sites {
			if err := backendsets.ApplyToSite(s, presets); err != nil {
				return err
			}
		}
		for _, p := range proxies {
			if err := backendsets.ApplyToTCP(p, presets); err != nil {
				return err
			}
		}
		if len(forwards) > 0 {
			var err error
			if newUDP, err = deps.expandUDP(udp, forwards, presets); err != nil {
				return err
			}
		}
		if err := validation.ValidateConfigData("vars", varsData); err != nil {
			return err
		}
		if len(sites) > 0 {
			if err := validation.ValidateConfigData("websites", websites); err != nil {
				return err
			}
		}
		if len(proxies) > 0 {
			if err := validation.ValidateConfigData("tcp", tcp); err != nil {
				return err
			}
		}
		return nil
	}()
	if checkErr != nil {
		return false, checkErr.Error()
	}
	before := snapshotFiles(deps.ConfigYAML, deps.WebsitesYAML, deps.TCPYAML)
	type write struct {
		kind string
		data *pycompat.Map
	}
	writes := []write{{"vars", varsData}}
	if len(sites) > 0 {
		writes = append(writes, write{"websites", websites})
	}
	if len(proxies) > 0 {
		writes = append(writes, write{"tcp", tcp})
	}
	dumped := make([]string, len(writes))
	for i, w := range writes {
		var err error
		dumped[i], err = dumpYAML(w.data)
		if err != nil {
			return false, "Failed to serialize YAML: " + err.Error()
		}
	}
	for i, w := range writes {
		ok, msg := deps.haproxyService().UpdateYAMLFile(op, w.kind, dumped[i])
		if !ok {
			failed := putBack(before)
			if len(failed) > 0 {
				msg += " Restoring failed: " + strings.Join(failed, "; ")
			}
			return false, msg
		}
	}
	if newUDP != nil {
		ok, msg := deps.forwardsService().WriteAndApplyUDP(newUDP)
		if !ok {
			failed := putBack(before)
			if len(failed) > 0 {
				return false, fmt.Sprintf("The UDP forwards were not updated: %s Restoring the other sources also failed: %s", msg, strings.Join(failed, "; "))
			}
			return false, "The UDP forwards were not updated, so the set was not saved: " + msg
		}
	}
	parts := []string{fmt.Sprintf("Backend set %s saved.", pycompat.Repr(newName))}
	if len(sites) > 0 || len(proxies) > 0 {
		parts = append(parts, fmt.Sprintf("Updated %d site(s) and %d TCP proxy(ies); validate and apply the HAProxy configuration to put them in effect.", len(sites), len(proxies)))
	}
	if len(forwards) > 0 {
		parts = append(parts, fmt.Sprintf("%d UDP forward(s) updated and applied.", len(forwards)))
	}
	return true, strings.Join(parts, " ")
}

// ReconcileUDP is reconcile_udp.
func (deps *Deps) ReconcileUDP(op *Op) (bool, int, string, error) {
	release, err := op.Lock("udp")
	if err != nil {
		return false, 0, "", err
	}
	defer release()
	presets, err := deps.loadPresets()
	if err != nil {
		return false, 0, "", err
	}
	data, err := haproxy.LoadYAML(deps.UDPYAML)
	if err != nil {
		return false, 0, "", err
	}
	var touched []*pycompat.Map
	dropped := 0
	for _, f := range udpOf(data) {
		name := pycompat.OrStr(f.Value(backendsets.PresetField))
		if name == "" {
			continue
		}
		p := backendsets.FindByID(presets, f.Value(backendsets.IDField))
		if p == nil {
			p = backendsets.Find(presets, name)
		}
		if p == nil {
			f.Delete(backendsets.PresetField)
			f.Delete(backendsets.IDField)
			dropped++
			continue
		}
		keys := []string{backendsets.PresetField, backendsets.IDField, "backend_host", "backup_host"}
		before := make([]any, len(keys))
		for i, k := range keys {
			before[i] = f.Value(k)
		}
		candidate := pycompat.CopyMap(f)
		candidate.Set(backendsets.PresetField, p.Value("name"))
		if err := backendsets.ApplyToUDP(candidate, presets); err != nil {
			return false, 0, "", err
		}
		changed := false
		for i, k := range keys {
			if !validation.PyEqual(candidate.Value(k), before[i]) {
				changed = true
			}
		}
		if changed {
			f.Set(backendsets.PresetField, p.Value("name"))
			touched = append(touched, f)
		}
	}
	if len(touched) == 0 && dropped == 0 {
		return true, 0, "", nil
	}
	newUDP, err := deps.expandUDP(data, touched, presets)
	if err != nil {
		return false, 0, err.Error(), nil
	}
	ok, msg := deps.forwardsService().WriteAndApplyUDP(newUDP)
	return ok, len(touched) + dropped, msg, nil
}

func (deps *Deps) followPath() string {
	return filepath.Join(filepath.Dir(deps.UDPYAML), ".backend-sets-udp-follow.json")
}

func (deps *Deps) readFollow() *pycompat.Map {
	raw, err := os.ReadFile(deps.followPath())
	if err != nil {
		return pyyaml.NewMap()
	}
	v, err := pyyaml.JSONLoads(raw)
	if err != nil {
		return pyyaml.NewMap()
	}
	if m, ok := pycompat.AsMap(v); ok {
		return m
	}
	return pyyaml.NewMap()
}

func (deps *Deps) writeFollow(state *pycompat.Map) error {
	path := deps.followPath()
	tmp := path + ".tmp"
	text, err := pycompat.PyJSON(state, pycompat.JSONOpts{EnsureASCII: true})
	if err != nil {
		return err
	}
	if err := os.WriteFile(tmp, []byte(text), 0o666); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// markBackendSets is mark_udp_follow (via _mark_backend_sets).
func (deps *Deps) markBackendSets(op *Op, where string) {
	release, err := op.Lock("udp")
	if err != nil {
		log.Printf("Could not record a pending UDP reconciliation after %s: %v", where, err)
		return
	}
	defer release()
	state := deps.readFollow()
	since := state.Value("since")
	if !truthy(since) {
		since = time.Now().Unix()
	}
	state.Set("where", where)
	state.Set("since", since)
	state.Set("next", int64(0))
	state.Set("token", backendsets.TokenHex(8))
	if err := deps.writeFollow(state); err != nil {
		log.Printf("Could not record a pending UDP reconciliation after %s: %v", where, err)
	}
}

// followBackendSets is _follow_backend_sets.
func (deps *Deps) followBackendSets(op *Op, where string, result *pycompat.Map, mark bool) string {
	if mark {
		deps.markBackendSets(op, where)
	}
	if op.HoldsAny() {
		return ""
	}
	note := deps.followUDP(op, mark)
	if note != "" && result != nil {
		result.Set("backend_sets_note", note)
	}
	return note
}

func pyFloat(v any) float64 {
	switch x := v.(type) {
	case int64:
		return float64(x)
	case float64:
		return x
	case bool:
		if x {
			return 1
		}
	case string:
		var f float64
		_, _ = fmt.Sscan(strings.TrimSpace(x), &f)
		return f
	}
	return 0
}

func (deps *Deps) followUDP(op *Op, force bool) string {
	state := deps.readFollow()
	if state.Len() == 0 {
		return ""
	}
	if !force && float64(time.Now().UnixNano())/1e9 < pyFloat(pycompat.OrValue(state.Value("next"), int64(0))) {
		return "The UDP forwards have not followed the backend sets yet: " + pyStr(pycompat.OrValue(state.Value("error"), "waiting"))
	}
	token := state.Value("token")
	ok, count, msg, err := deps.ReconcileUDP(op)
	if err != nil {
		ok, count, msg = false, 0, pyExceptionText(err)
	}
	release, lerr := op.Lock("udp")
	if lerr != nil {
		return "The UDP forwards could not follow the backend sets: " + lerr.Error()
	}
	defer release()
	current := deps.readFollow()
	if !validation.PyEqual(current.Value("token"), token) {
		if ok && count > 0 {
			return fmt.Sprintf("%d UDP forward(s) followed the backend sets and were applied again.", count)
		}
		return ""
	}
	if ok {
		if err := os.Remove(deps.followPath()); err != nil && !os.IsNotExist(err) {
			log.Printf("Could not clear the pending UDP reconciliation: %v", err)
		}
		if count > 0 {
			return fmt.Sprintf("%d UDP forward(s) followed the backend sets and were applied again.", count)
		}
		return ""
	}
	log.Printf("UDP forwards not reconciled with the backend sets after %s: %s", pyStr(current.Value("where")), msg)
	current.Set("error", pycompat.TruncateRunes(msg, 500))
	current.Set("next", float64(time.Now().UnixNano())/1e9+followRetry)
	_ = deps.writeFollow(current)
	return "The UDP forwards could not follow the backend sets: " + msg
}

// pyExceptionText is f"{type(exc).__name__}: {exc}".
func pyExceptionText(err error) string {
	name := "Exception"
	switch err.(type) {
	case *ValueError:
		name = "ValueError"
	case *OSError:
		name = "OSError"
	case *pycompat.TypeError:
		name = "TypeError"
	}
	return name + ": " + err.Error()
}

// FollowUDPError is follow_udp_error.
func (deps *Deps) FollowUDPError() string {
	state := deps.readFollow()
	if state.Len() == 0 {
		return ""
	}
	return pyStr(pycompat.OrValue(state.Value("error"), "waiting for the next attempt"))
}

// DeletePreset is delete_preset.
func (deps *Deps) DeletePreset(op *Op, name string) (bool, string) {
	name = strings.TrimSpace(name)
	if pending, msg := deps.ConfigTransactionIsPending(op); pending {
		return false, msg
	}
	release, err := op.LockAll("websites", "tcp", "vars", "udp")
	if err != nil {
		return false, err.Error()
	}
	defer release()
	varsData, err := haproxy.LoadYAML(deps.ConfigYAML)
	if err != nil {
		return false, err.Error()
	}
	presets := backendsets.FromVars(varsData)
	if backendsets.Find(presets, name) == nil {
		return false, fmt.Sprintf("Backend set %s was not found", pycompat.Repr(name))
	}
	usage, err := deps.PresetUsage(nil, nil, nil, presets, true)
	if err != nil {
		return false, err.Error()
	}
	users, _ := pycompat.AsList(usage.Value(name))
	if len(users) > 0 {
		var listed []string
		for i, u := range users {
			if i >= 5 {
				break
			}
			listed = append(listed, pyStr(pycompat.Get(u, "name")))
		}
		return false, fmt.Sprintf("Backend set %s is used by %d entr(ies): %s. Switch them to another set or to manual addresses first.", pycompat.Repr(name), len(users), strings.Join(listed, ", "))
	}
	var kept []any
	for _, p := range presets {
		if !validation.PyEqual(p.Value("name"), name) {
			kept = append(kept, p)
		}
	}
	if len(kept) == 0 {
		varsData.Delete(backendsets.Key)
	} else {
		varsData.Set(backendsets.Key, kept)
	}
	dumped, err := dumpYAML(varsData)
	if err != nil {
		return false, "Failed to serialize YAML: " + err.Error()
	}
	return deps.haproxyService().UpdateYAMLFile(op, "vars", dumped)
}
