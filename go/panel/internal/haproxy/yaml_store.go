package haproxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"easy-ha-proxy/panel/internal/backendsets"
	"easy-ha-proxy/panel/internal/daemon"
	"easy-ha-proxy/panel/shared/configsnapshot"
	"easy-ha-proxy/panel/shared/jinja"
	"easy-ha-proxy/panel/shared/pycompat"
	"easy-ha-proxy/panel/shared/pyyaml"
	"easy-ha-proxy/panel/shared/validation"
)

func AtomicWriteSnapshot(path string, raw []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o777); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.Write(raw); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	return nil
}

type NamedPath struct{ Name, Path string }

func (service *Service) CurrentConfigSourcePaths() []NamedPath {
	return []NamedPath{{"vars.yml", service.ConfigYAML}, {"websites.yml", service.WebsitesYAML}, {"tcp.yml", service.TCPYAML}}
}

func (service *Service) AppliedConfigSourcePaths() []NamedPath {
	return []NamedPath{{"vars.yml", service.StateVars}, {"websites.yml", service.StateWebsites}, {"tcp.yml", service.StateTCP}}
}

// Bundle is a source bundle: file name -> exact bytes.
type Bundle map[string][]byte

func ReadConfigSourceBundle(paths []NamedPath, label string) (Bundle, error) {
	b := Bundle{}
	for _, np := range paths {
		raw, err := os.ReadFile(np.Path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, validation.ValueErr("The %s %s file is missing; no transaction was started", label, np.Name)
			}
			return nil, validation.ValueErr("The %s %s file cannot be read; no transaction was started", label, np.Name)
		}
		if len(raw) > 2*1024*1024 {
			return nil, validation.ValueErr("%s exceeds the transaction size limit", np.Name)
		}
		if bytes.IndexByte(raw, 0) >= 0 {
			return nil, validation.ValueErr("%s contains a NUL byte", np.Name)
		}
		if !utf8.Valid(raw) {
			return nil, validation.ValueErr("%s is not valid UTF-8", np.Name)
		}
		b[np.Name] = raw
	}
	return b, nil
}

func bundleComplete(b Bundle) bool {
	if len(b) != len(ConfigSourceOrder) {
		return false
	}
	for _, n := range ConfigSourceOrder {
		if _, ok := b[n]; !ok {
			return false
		}
	}
	return true
}

// ConfigSourceGeneration is config_source_generation.
func ConfigSourceGeneration(b Bundle) (string, error) {
	if !bundleComplete(b) {
		return "", &validation.ValueError{Msg: "The configuration source bundle is incomplete"}
	}
	fields := make([]string, 0, 3)
	for _, n := range ConfigSourceOrder {
		fields = append(fields, n+":"+base64.StdEncoding.EncodeToString(b[n]))
	}
	sum := sha256.Sum256([]byte(configGenerationPrefix + strings.Join(fields, "|")))
	return hex.EncodeToString(sum[:]), nil
}

func loadYAMLDoc(raw []byte, invalidMsg string) (any, error) {
	v, aliases, err := pyyaml.LoadAliases(raw)
	if err == nil && aliases {
		err = validation.ValueErr("YAML aliases are not allowed")
	}
	if err != nil {
		return nil, &validation.ValueError{Msg: invalidMsg}
	}
	return v, nil
}

func (service *Service) persistAppliedStateBundle(cfgText string, b Bundle) error {
	if !bundleComplete(b) {
		return &validation.ValueError{Msg: "The applied configuration source bundle is incomplete"}
	}
	rendered, err := service.renderHAProxyCfgFromSourceBundle(b, nil)
	if err != nil {
		return err
	}
	if rendered != cfgText {
		return &validation.ValueError{Msg: "The configuration sources changed while the safe snapshot was being saved"}
	}
	spec, err := specFromSourceBundle(b)
	if err != nil {
		return err
	}
	// The text first: a failure after the files below would leave them newer
	// than the state that describes them.
	text, err := pycompat.PyJSON(configsnapshot.Metadata([]byte(cfgText), b, spec), pycompat.JSONOpts{Indent: 2})
	if err != nil {
		return err
	}
	snap := map[string]string{"vars.yml": service.StateVars, "websites.yml": service.StateWebsites, "tcp.yml": service.StateTCP}
	for _, n := range []string{"vars.yml", "websites.yml", "tcp.yml"} {
		if err := AtomicWriteSnapshot(snap[n], b[n], 0o600); err != nil {
			return err
		}
	}
	return AtomicWriteSnapshot(service.StatePath, []byte(text+"\n"), 0o600)
}

func Sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func encodeBundle(b Bundle) *pycompat.Map {
	m := pyyaml.NewMap()
	for _, n := range ConfigSourceOrder {
		m.Set(n, base64.StdEncoding.EncodeToString(b[n]))
	}
	return m
}

// LoadYAML is _load_yaml: {} for a missing or empty file, a non-mapping
// root wrapped as {"_": data}.
func LoadYAML(path string) (*pycompat.Map, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return pyyaml.NewMap(), nil
		}
		return nil, err
	}
	v, aliases, err := pyyaml.LoadAliases(raw)
	if err == nil && aliases {
		err = validation.ValueErr("YAML aliases are not allowed")
	}
	if err != nil {
		return nil, err
	}
	if v == nil {
		return pyyaml.NewMap(), nil
	}
	if m, ok := pycompat.AsMap(v); ok {
		return m, nil
	}
	return pycompat.NewMap("_", v), nil
}

func loadYAMLBytes(raw []byte, filename string) (*pycompat.Map, error) {
	if !utf8.Valid(raw) {
		return nil, validation.ValueErr("The saved %s snapshot is invalid", filename)
	}
	v, aliases, err := pyyaml.LoadAliases(raw)
	if err == nil && aliases {
		err = validation.ValueErr("YAML aliases are not allowed")
	}
	if err != nil {
		return nil, validation.ValueErr("The saved %s snapshot is invalid", filename)
	}
	if v == nil {
		return pyyaml.NewMap(), nil
	}
	if m, ok := pycompat.AsMap(v); ok {
		return m, nil
	}
	return pycompat.NewMap("_", v), nil
}

func readFileText(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.ToValidUTF8(string(raw), "�")
}

func (service *Service) getCurrentSpec() (Spec, error) {
	w, err := LoadYAML(service.WebsitesYAML)
	if err != nil {
		return Spec{}, err
	}
	t, err := LoadYAML(service.TCPYAML)
	if err != nil {
		return Spec{}, err
	}
	v, err := LoadYAML(service.ConfigYAML)
	if err != nil {
		return Spec{}, err
	}
	return configsnapshot.FromDocuments(w, t, v), nil
}

// SaveAppliedStateStrict is save_applied_state_strict.
func (service *Service) SaveAppliedStateStrict(cfgText string) error {
	b, err := ReadConfigSourceBundle(service.CurrentConfigSourcePaths(), "current")
	if err != nil {
		return err
	}
	return service.persistAppliedStateBundle(cfgText, b)
}

// EnsureAppliedStateBaseline is ensure_applied_state_baseline.
func (service *Service) EnsureAppliedStateBaseline(op *Op, cfgText, requestGeneration string) (bool, error) {
	if pending, _ := service.ConfigTransactionIsPending(op); pending {
		return false, nil
	}
	if cfgText == "" || readFileText(service.HAProxyCfgPath) != cfgText {
		return false, nil
	}
	release, err := op.LockAll("websites", "tcp", "vars")
	if err != nil {
		return false, err
	}
	defer release()
	current, err := ReadConfigSourceBundle(service.CurrentConfigSourcePaths(), "current")
	if err != nil {
		return false, err
	}
	if state := service.loadAppliedState(); state != nil {
		if stateSourceHashesMatch(state, current) {
			return false, nil
		}
		if !stateSpecMatchesSourceBundle(state, current) && !service.onlyRenderNeutralVarsChanged(state, current, cfgText) {
			// The installer can load the YAML without going through the panel's
			// confirmation flow. Require proof that a live worker is using those
			// exact sources before replacing the snapshot used to discard drafts.
			generation, err := ConfigSourceGeneration(current)
			directive := configGenerationDirectiveRe.FindStringSubmatch(cfgText)
			if err != nil || len(directive) == 0 || directive[2] != generation || requestGeneration != generation ||
				!configurationTransactionSettled(transactionState(service.GetConfigTransactionStatus(op, ""))) {
				return false, nil
			}
		}
	}
	if readFileText(service.HAProxyCfgPath) != cfgText {
		return false, nil
	}
	if err := service.persistAppliedStateBundle(cfgText, current); err != nil {
		return false, err
	}
	return true, nil
}

// onlyRenderNeutralVarsChanged reports that the sites and TCP services are
// the applied ones and the applied snapshot renders the very configuration
// that is active, so what differs is only vars.yml keys that never reach
// haproxy.cfg: installer-owned keys (the panel image, the bundle directory)
// that a synced reconcile such as apply-restored copies from the managed
// vars.yml. Nothing is left to apply, and the snapshot can follow.
func (service *Service) onlyRenderNeutralVarsChanged(state *pycompat.Map, current Bundle, cfgText string) bool {
	spec, err := specFromSourceBundle(current)
	if err != nil {
		return false
	}
	sites, has := state.Get("sites")
	if !has {
		sites = []any{}
	}
	tcp, has := state.Get("tcp")
	if !has {
		tcp = []any{}
	}
	if !pycompat.Equal(sites, spec.Sites) || !pycompat.Equal(tcp, spec.TCP) {
		return false
	}
	applied, err := ReadConfigSourceBundle(service.AppliedConfigSourcePaths(), "applied")
	if err != nil || !stateSourceHashesMatch(state, applied) {
		return false
	}
	// The generation header hashes every source byte, so it differs by
	// design; everything else must be the same.
	rendered, err := service.renderHAProxyCfgFromSourceBundle(applied, nil)
	return err == nil && ConfigsOperationallyEqual(rendered, cfgText)
}

func (service *Service) loadAppliedState() *pycompat.Map {
	raw, err := os.ReadFile(service.StatePath)
	if err != nil {
		return nil
	}
	v, err := pyyaml.JSONLoads(raw)
	if err != nil {
		return nil
	}
	m, ok := pycompat.AsMap(v)
	if !ok {
		if v == nil {
			return nil
		}
		return pyyaml.NewMap()
	}
	return m
}

func (paths Paths) SourcePath(kind string) (string, bool) {
	switch kind {
	case "websites":
		return paths.WebsitesYAML, true
	case "tcp":
		return paths.TCPYAML, true
	case "vars":
		return paths.ConfigYAML, true
	}
	return "", false
}

// Op carries the source locks one operation holds (Python keeps them in a
// thread-local set; a Go request is one Op).
type Op struct {
	held  map[string]*os.File
	Paths Paths
	// Actor is g.remote_user, for what the operation records.
	Actor string
}

// NewOp starts an operation that holds no locks.
func (service *Service) NewOp() *Op { return &Op{held: map[string]*os.File{}, Paths: service.Paths} }

func (op *Op) HoldsAny() bool { return op != nil && len(op.held) > 0 }

// Lock is source_lock(kind): re-entrant within the Op; release with the returned func.
func (op *Op) Lock(kind string) (func(), error) {
	if _, ok := op.held[kind]; ok {
		return func() {}, nil
	}
	var path string
	if kind == "udp" {
		path = op.Paths.UDPYAML
	} else {
		p, ok := op.Paths.SourcePath(kind)
		if !ok {
			return nil, fmt.Errorf("KeyError: %s", pycompat.Repr(kind))
		}
		path = p
	}
	lockPath := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".lock")
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o777); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o666)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	op.held[kind] = f
	return func() {
		if op.held[kind] != f {
			return
		}
		delete(op.held, kind)
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}, nil
}

// LockAll takes several locks in order and releases them in reverse.
func (op *Op) LockAll(kinds ...string) (func(), error) {
	var releases []func()
	for _, k := range kinds {
		r, err := op.Lock(k)
		if err != nil {
			for i := len(releases) - 1; i >= 0; i-- {
				releases[i]()
			}
			return nil, err
		}
		releases = append(releases, r)
	}
	return func() {
		for i := len(releases) - 1; i >= 0; i-- {
			releases[i]()
		}
	}, nil
}

// StaleEntry is a site or TCP proxy changed after its form was loaded.
type StaleEntry struct{ Msg string }

// EntryRevision is entry_revision.
func EntryRevision(entry any) string {
	canonical := pycompat.MustJSON(entry, pycompat.JSONOpts{SortKeys: true, Compact: true, DefaultStr: true})
	return Sha256Hex(canonical)
}

// CheckEntryRevision is check_entry_revision.
func CheckEntryRevision(entry any, expected any, what string) error {
	exp := pycompat.OrStr(expected)
	if exp != "" && entry != nil && EntryRevision(entry) != exp {
		return &StaleEntry{what + " was changed in another session after this page was loaded. Reload the page to see that change, then make yours again."}
	}
	return nil
}

// UpdateYAMLFile is update_yaml_file.
func (service *Service) UpdateYAMLFile(op *Op, kind, content string) (bool, string) {
	return service.UpdateYAMLFileForClient(op, kind, content, "")
}

// UpdateYAMLFileForClient validates and replaces a YAML source file while
// preventing admin IP lockout when vars.yml is uploaded from a browser session.
func (service *Service) UpdateYAMLFileForClient(op *Op, kind, content, clientIP string) (bool, string) {
	if pending, msg := service.ConfigTransactionIsPending(op); pending {
		return false, msg
	}
	path, ok := service.SourcePath(kind)
	if !ok {
		return false, "Unknown file type: " + pycompat.Repr(kind)
	}
	release, err := op.Lock(kind)
	if err != nil {
		return false, err.Error()
	}
	defer release()
	return service.replaceYAMLSourceForClient(kind, path, content, clientIP)
}

func pyStrftimeNow() string { return time.Now().Format("20060102150405") }

func (service *Service) ReplaceYAMLSource(kind, path, content string, allow ...string) (bool, string) {
	return service.replaceYAMLSourceForClient(kind, path, content, "", allow...)
}

func (service *Service) replaceYAMLSourceForClient(kind, path, content, clientIP string, allow ...string) (bool, string) {
	if len(content) > 2*1024*1024 {
		return false, "YAML file exceeds the 2 MB size limit"
	}
	if msg, rootErr := service.validateYAMLContentForClient(kind, path, content, clientIP, allow...); rootErr {
		return false, msg
	} else if msg != "" {
		return false, "YAML validation error: " + msg
	}
	backupDir := filepath.Join(service.BaseDir, "backups")
	if err := os.MkdirAll(backupDir, 0o777); err != nil {
		return false, fmt.Sprintf("Failed to create backup directory %s: %s", backupDir, pyFileError(err, backupDir))
	}
	if info, err := os.Stat(path); err == nil {
		backup := filepath.Join(backupDir, filepath.Base(path)+".bak."+pyStrftimeNow())
		if err := copyFile2(path, backup, info); err != nil {
			return false, fmt.Sprintf("Failed to save backup %s: %s", backup, err.Error())
		}
		rotateBackups(backupDir, filepath.Base(path)+".bak.*", maxYAMLBackups)
	}
	mode := os.FileMode(0o640)
	if info, err := os.Stat(path); err == nil {
		mode = info.Mode().Perm()
	}
	if err := AtomicWriteSnapshot(path, []byte(content), mode); err != nil {
		return false, fmt.Sprintf("Failed to write %s: %s", path, daemon.FormatOSError(err))
	}
	return true, fmt.Sprintf("File %s updated successfully", filepath.Base(path))
}

func (service *Service) validateYAMLContentForClient(kind, path, content, clientIP string, allow ...string) (string, bool) {
	v, aliases, err := pyyaml.LoadAliases([]byte(content))
	if err == nil && aliases {
		err = validation.ValueErr("YAML aliases are not allowed")
	}
	if err != nil {
		return PyYAMLErrorText(err), false
	}
	if !jinja.Truthy(v) {
		v = pyyaml.NewMap()
	}
	data, ok := pycompat.AsMap(v)
	if !ok {
		return "The YAML root must be a mapping", true
	}
	if kind == "websites" {
		config, err := LoadYAML(service.ConfigYAML)
		if err != nil {
			return "vars.yml: " + PyYAMLErrorText(err), false
		}
		if err := validation.ValidateSites(config, data); err != nil {
			return err.Error() + siteOfError(err.Error(), data), false
		}
		return "", false
	}
	if err := validation.ValidateConfigData(kind, data); err != nil {
		return err.Error(), false
	}
	if kind == "vars" {
		existing := pyyaml.NewMap()
		if FileExists(path) {
			existing, err = LoadYAML(path)
			if err != nil {
				return PyYAMLErrorText(err), false
			}
		}
		if err := validation.ValidateProtectedVarsUnchanged(existing, data, allow...); err != nil {
			return err.Error(), false
		}
		if err := backendsets.CheckChanged(existing, data); err != nil {
			return err.Error(), false
		}
		if clientIP != "" &&
			(!pycompat.Equal(existing.Value("admin_ips_enabled"), data.Value("admin_ips_enabled")) ||
				!pycompat.Equal(existing.Value("admin_allowed_ips"), data.Value("admin_allowed_ips"))) {
			if err := validation.ValidateAdminAccessForClient(data, clientIP); err != nil {
				return err.Error(), false
			}
		}
	}
	return "", false
}

var siteErrorRe = regexp.MustCompile(`^sites\[([0-9]+)\]`)

// siteOfError names the site a message such as "sites[3].hsts: ..." is about.
func siteOfError(message string, websites *pycompat.Map) string {
	match := siteErrorRe.FindStringSubmatch(message)
	if match == nil {
		return ""
	}
	sites, _ := pycompat.AsList(websites.Value("sites"))
	index, err := strconv.Atoi(match[1])
	if err != nil || index >= len(sites) {
		return ""
	}
	name := pycompat.OrValue(pycompat.Get(sites[index], "name"), pycompat.Get(sites[index], "domain"))
	if !jinja.Truthy(name) {
		return ""
	}
	return " (site: " + pycompat.Repr(name) + ")"
}

// PyYAMLErrorText is str(yaml.YAMLError) as closely as the Go parser allows.
func PyYAMLErrorText(err error) string { return err.Error() }

// copyFile2 is shutil.copy2: data, permission bits and times.
func copyFile2(src, dst string, info os.FileInfo) error {
	raw, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if err := os.WriteFile(dst, raw, info.Mode().Perm()); err != nil {
		return err
	}
	_ = os.Chmod(dst, info.Mode().Perm())
	return os.Chtimes(dst, info.ModTime(), info.ModTime())
}

func rotateBackups(dir, pattern string, keep int) {
	matches, err := filepath.Glob(filepath.Join(dir, pattern))
	if err != nil {
		return
	}
	type f struct {
		path  string
		mtime time.Time
	}
	var files []f
	for _, m := range matches {
		info, err := os.Stat(m)
		if err != nil {
			return
		}
		files = append(files, f{m, info.ModTime()})
	}
	sort.SliceStable(files, func(i, j int) bool { return files[i].mtime.After(files[j].mtime) })
	for i := keep; i < len(files); i++ {
		_ = os.Remove(files[i].path)
	}
}

func listToDictByName(items any) (*pycompat.Map, []string) {
	result := pyyaml.NewMap()
	list, _ := pycompat.AsList(items)
	for _, it := range list {
		m, ok := pycompat.AsMap(it)
		if !ok {
			continue
		}
		name := m.Value("name")
		if !jinja.Truthy(name) {
			continue
		}
		result.Set(jinja.Str(name), m)
	}
	var names []string
	for _, k := range result.Keys() {
		names = append(names, k.(string))
	}
	return result, names
}

func mapKeyStrings(m *pycompat.Map) map[string]bool {
	out := map[string]bool{}
	for _, k := range m.Keys() {
		out[jinja.Str(k)] = true
	}
	return out
}

// GetConfigDiffSummary is get_config_diff_summary.
func (service *Service) GetConfigDiffSummary(rendered *string) (*pycompat.Map, error) {
	var cfg string
	if rendered == nil {
		r, err := service.RenderHAProxyCfg(nil)
		if err != nil {
			return nil, err
		}
		cfg = r
	} else {
		cfg = *rendered
	}
	serverDiffers := !ConfigsOperationallyEqual(readFileText(service.HAProxyCfgPath), cfg)
	applied := service.loadAppliedState()
	spec, err := service.getCurrentSpec()
	if err != nil {
		return nil, err
	}
	summary := pycompat.NewMap("server_differs", serverDiffers, "has_applied_state", applied != nil, "source_has_changes", false,
		"has_changes", false, "sites_added", []any{}, "sites_removed", []any{}, "sites_changed", pyyaml.NewMap(),
		"tcp_added", []any{}, "tcp_removed", []any{}, "tcp_changed", pyyaml.NewMap(), "global_changed_keys", []any{})
	if applied == nil || applied.Len() == 0 {
		return summary, nil
	}
	diffEntries := func(curr, old any, withChanges bool) ([]any, []any, *pycompat.Map) {
		cm, _ := listToDictByName(curr)
		om, _ := listToDictByName(old)
		cn, on := mapKeyStrings(cm), mapKeyStrings(om)
		var added, removed, both []string
		for n := range cn {
			if !on[n] {
				added = append(added, n)
			} else {
				both = append(both, n)
			}
		}
		for n := range on {
			if !cn[n] {
				removed = append(removed, n)
			}
		}
		sort.Strings(added)
		sort.Strings(removed)
		sort.Strings(both)
		changed := pyyaml.NewMap()
		for _, n := range both {
			before := om.Value(n).(*pycompat.Map)
			after := cm.Value(n).(*pycompat.Map)
			if pycompat.Equal(before, after) {
				continue
			}
			keys := map[string]bool{}
			for _, k := range before.Keys() {
				keys[jinja.Str(k)] = true
			}
			for _, k := range after.Keys() {
				keys[jinja.Str(k)] = true
			}
			var changedKeys []string
			for k := range keys {
				if !pycompat.Equal(before.Value(k), after.Value(k)) {
					changedKeys = append(changedKeys, k)
				}
			}
			sort.Strings(changedKeys)
			if len(changedKeys) == 0 {
				continue
			}
			entry := pycompat.NewMap("changed_keys", pycompat.StrList(changedKeys...))
			if withChanges {
				changes := pyyaml.NewMap()
				for _, k := range changedKeys {
					changes.Set(k, pycompat.NewMap("before", before.Value(k), "after", after.Value(k)))
				}
				entry.Set("changes", changes)
			}
			changed.Set(n, entry)
		}
		return pycompat.StrList(added...), pycompat.StrList(removed...), changed
	}
	oldSites, has := applied.Get("sites")
	if !has {
		oldSites = []any{}
	}
	sa, sr, sc := diffEntries(spec.Sites, oldSites, true)
	summary.Set("sites_added", sa)
	summary.Set("sites_removed", sr)
	summary.Set("sites_changed", sc)
	oldTCP, has := applied.Get("tcp")
	if !has {
		oldTCP = []any{}
	}
	ta, tr, tc := diffEntries(spec.TCP, oldTCP, false)
	summary.Set("tcp_added", ta)
	summary.Set("tcp_removed", tr)
	summary.Set("tcp_changed", tc)
	currVars := spec.ConfigVars
	oldVars, _ := pycompat.AsMap(pycompat.OrValue(applied.Value("config_vars"), pyyaml.NewMap()))
	if oldVars == nil {
		oldVars = pyyaml.NewMap()
	}
	keys := map[string]bool{}
	for k := range mapKeyStrings(currVars) {
		keys[k] = true
	}
	for k := range mapKeyStrings(oldVars) {
		keys[k] = true
	}
	var global []string
	for _, k := range SortedKeys(keys) {
		if !pycompat.Equal(currVars.Value(k), oldVars.Value(k)) {
			global = append(global, k)
		}
	}
	summary.Set("global_changed_keys", pycompat.StrList(global...))
	srcChanges := len(sa) > 0 || len(sr) > 0 || sc.Len() > 0 || len(ta) > 0 || len(tr) > 0 || tc.Len() > 0 || len(global) > 0
	summary.Set("source_has_changes", srcChanges)
	summary.Set("has_changes", serverDiffers || srcChanges)
	return summary, nil
}

func configurationTransactionSettled(state string) bool {
	switch state {
	case "none", "confirmed", "rolled_back", "expired", "failed", "cancelled":
		return true
	default:
		return false
	}
}

// GetHAProxyConfigurationState is get_haproxy_configuration_state.
func (service *Service) GetHAProxyConfigurationState(op *Op, requestGeneration string) (*pycompat.Map, error) {
	rendered, err := service.RenderHAProxyCfg(nil)
	if err != nil {
		return nil, err
	}
	summary, err := service.GetConfigDiffSummary(&rendered)
	if err != nil {
		return nil, err
	}
	tx := service.GetConfigTransactionStatus(op, "")
	ts := transactionState(tx)
	pendingStates := map[string]bool{"prepared": true, "pending": true, "pending_confirmation": true, "rolling_back": true}
	settled := configurationTransactionSettled(ts)
	if settled && !jinja.Truthy(summary.Value("server_differs")) &&
		(!jinja.Truthy(summary.Value("has_applied_state")) || jinja.Truthy(summary.Value("source_has_changes"))) {
		saved, err := service.EnsureAppliedStateBaseline(op, rendered, requestGeneration)
		if err != nil {
			return nil, err
		}
		if saved {
			if summary, err = service.GetConfigDiffSummary(&rendered); err != nil {
				return nil, err
			}
		}
	}
	lenOf := func(key string) int64 {
		switch v := summary.Value(key).(type) {
		case []any:
			return int64(len(v))
		case *pycompat.Map:
			return int64(v.Len())
		}
		return 0
	}
	siteChanges := lenOf("sites_added") + lenOf("sites_removed") + lenOf("sites_changed")
	tcpChanges := lenOf("tcp_added") + lenOf("tcp_removed") + lenOf("tcp_changed")
	globalChanges := lenOf("global_changed_keys")
	srcChanges := jinja.Truthy(summary.Value("source_has_changes"))
	renderedDiffers := jinja.Truthy(summary.Value("server_differs"))
	var publicState, state string
	switch {
	case pendingStates[ts]:
		publicState, state = "pending_confirmation", "pending_confirmation"
	case ts == "rollback_failed":
		publicState, state = "rollback_failed", "rollback_failed"
	case settled:
		publicState = "idle"
		switch {
		case srcChanges:
			state = "unapplied"
		case renderedDiffers:
			state = "runtime_drift"
		case jinja.Truthy(summary.Value("has_applied_state")):
			state = "clean"
		default:
			state = "unknown"
		}
	default:
		publicState, state = "unavailable", "unknown"
	}
	return pycompat.NewMap("ok", true, "state", state, "status_available", state != "unknown",
		"pending", srcChanges || renderedDiffers || publicState == "pending_confirmation" || publicState == "rollback_failed",
		"has_applied_state", jinja.Truthy(summary.Value("has_applied_state")), "source_has_changes", srcChanges,
		"rendered_differs", renderedDiffers, "transaction_state", publicState,
		"changes", pycompat.NewMap("sites", siteChanges, "tcp", tcpChanges, "global", globalChanges, "total", siteChanges+tcpChanges+globalChanges)), nil
}

// NoticeLoadedConfiguration moves the applied snapshot to the current sources
// when an update has loaded them, for a panel nobody has open: a page sends the
// generation of the worker that serves it. Here the proof is a worker younger
// than the active haproxy.cfg.
func (service *Service) NoticeLoadedConfiguration(op *Op, socket string) error {
	info, err := os.Stat(service.HAProxyCfgPath)
	if err != nil {
		return err
	}
	uptime, known, err := WorkerUptime(socket)
	if err != nil {
		return err
	}
	if !known || time.Now().Add(-uptime).Before(info.ModTime()) {
		return nil
	}
	current, err := ReadConfigSourceBundle(service.CurrentConfigSourcePaths(), "current")
	if err != nil {
		return err
	}
	generation, err := ConfigSourceGeneration(current)
	if err != nil {
		return err
	}
	_, err = service.GetHAProxyConfigurationState(op, generation)
	return err
}

var workerUptimeRe = regexp.MustCompile(`(?m)^Uptime_sec:\s*(\d+)`)

// WorkerUptime is how long the HAProxy worker behind the socket has run, which
// is the time since the last reload. known is false when the answer does not
// say.
func WorkerUptime(socket string) (uptime time.Duration, known bool, err error) {
	reply, err := HAProxyRuntimeCommand("show info", socket, 2*time.Second)
	if err != nil {
		return 0, false, err
	}
	found := workerUptimeRe.FindStringSubmatch(reply)
	if found == nil {
		return 0, false, nil
	}
	seconds, err := strconv.ParseInt(found[1], 10, 64)
	if err != nil {
		return 0, false, err
	}
	return time.Duration(seconds) * time.Second, true, nil
}

// RevertToLastAppliedState is revert_to_last_applied_state.
func (service *Service) RevertToLastAppliedState(op *Op) (bool, string) {
	if pending, msg := service.ConfigTransactionIsPending(op); pending {
		return false, msg
	}
	if !FileExists(service.StatePath) {
		return false, "No saved applied state; there is nothing to revert"
	}
	anyRestored := false
	var errs []string
	service.MarkBackendSets(op, "discarded changes")
	mapping := []struct{ src, dst, label string }{
		{service.StateWebsites, service.WebsitesYAML, "websites.yml"},
		{service.StateTCP, service.TCPYAML, "tcp.yml"},
		{service.StateVars, service.ConfigYAML, "vars.yml"},
	}
	if err := func() error {
		release, err := op.LockAll("websites", "tcp", "vars")
		if err != nil {
			return err
		}
		defer release()
		for _, m := range mapping {
			if !FileExists(m.src) {
				continue
			}
			raw, err := os.ReadFile(m.src)
			if err == nil {
				mode := os.FileMode(0o640)
				if info, e := os.Stat(m.dst); e == nil {
					mode = info.Mode().Perm()
				}
				_ = os.MkdirAll(filepath.Dir(m.dst), 0o777)
				err = AtomicWriteSnapshot(m.dst, raw, mode)
			}
			if err != nil {
				errs = append(errs, m.label+": "+daemon.FormatOSError(err))
				continue
			}
			anyRestored = true
		}
		return nil
	}(); err != nil {
		return false, err.Error()
	}
	note := ""
	if anyRestored {
		note = service.FollowBackendSets(op, "discarded changes", nil, true)
	}
	suffix := ""
	if note != "" {
		suffix = " " + note
	}
	if len(errs) > 0 {
		return false, "Failed to revert some files: " + strings.Join(errs, "; ") + suffix
	}
	if !anyRestored {
		return false, "YAML backup files were not found"
	}
	return true, "YAML files reverted to the last applied state" + suffix
}

// GetServerCfgText is get_server_cfg_text.
func (service *Service) GetServerCfgText() string { return readFileText(service.HAProxyCfgPath) }
