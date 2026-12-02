// Package portal stores access page instructions and attachments.
package portal

import (
	"errors"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"crypto/rand"
	"crypto/sha256"
	"easy-ha-proxy/panel/internal/haproxy"
	"easy-ha-proxy/panel/internal/pycompat"
	"easy-ha-proxy/panel/internal/trash"
	"easy-ha-proxy/panel/internal/validation"
	"easy-ha-proxy/panel/shared/pyyaml"
	"encoding/hex"
	"path/filepath"
)

// Store uses the configured root and the trash's current page references.
type Store struct {
	Directory       string
	ReferencedPages func() map[string]bool
}

const (
	MaxFileBytes        = 128 * 1024 * 1024
	portalMaxTotalBytes = 512 * 1024 * 1024
	portalMaxFiles      = 10
	// Where a deleted site's instructions and attachments wait. A site in the
	// panel's trash keeps them for as long as it stays there: the trash removes
	// them with the site. What no trash item names goes after portalTrashSeconds.
	portalTrash        = ".deleted"
	portalTrashSeconds = 30 * 86400
)

var (
	portalIDRe      = regexp.MustCompile(`^[a-f0-9]{32}$`)
	portalTrashedRe = regexp.MustCompile(`^[a-f0-9]{64}-([0-9]{1,12})-[a-f0-9]{8}$`)
	portalTextBadRe = regexp.MustCompile(`[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]`)
	portalNameBadRe = regexp.MustCompile(`[\x00-\x1f\x7f]`)
	portalLanguages = map[string]bool{"auto": true, "en": true, "ru": true}
)

// portalConflict is the FileExistsError a stale revision raises.
type Conflict struct{ Msg string }

func (e *Conflict) Error() string { return e.Msg }

// portalNotFound is FileNotFoundError.
type NotFound struct{ Msg string }

func (e *NotFound) Error() string { return e.Msg }

// isRealDir is "not path.is_symlink() and path.is_dir()".
func isRealDir(path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.Mode()&os.ModeSymlink == 0 && fi.IsDir()
}

func errInvalidPortalDir() error {
	return &validation.ValueError{Msg: "Invalid portal storage directory"}
}

// portalMkdir is path.mkdir(parents=True, exist_ok=True, mode=0o700) followed
// by the symlink/directory check every caller makes.
func portalMkdir(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o777); err != nil {
		return err
	}
	if err := os.Mkdir(path, 0o700); err != nil && !(errors.Is(err, os.ErrExist) && DirectoryExists(path)) {
		return err
	}
	if !isRealDir(path) {
		return errInvalidPortalDir()
	}
	return nil
}

func DirectoryExists(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.IsDir()
}

// portalDirectory is _directory: site names never become filesystem paths.
func (store Store) portalDirectory(site string) (string, error) {
	dir := filepath.Join(store.Directory, haproxy.Sha256Hex(site))
	if err := portalMkdir(dir); err != nil {
		return "", err
	}
	return dir, nil
}

func UUIDHex() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return hex.EncodeToString(b)
}

func UnixTime() float64 { return float64(time.Now().UnixNano()) / 1e9 }

// PortalPurge is purge: remove what has waited in the trash for its whole term.
func (store Store) PortalPurge(now float64) (int, error) {
	trash := filepath.Join(store.Directory, portalTrash)
	if !isRealDir(trash) {
		return 0, nil
	}
	entries, err := os.ReadDir(trash)
	if err != nil {
		return 0, err
	}
	removed := 0
	var kept map[string]bool
	for _, entry := range entries {
		m := portalTrashedRe.FindStringSubmatch(entry.Name())
		path := filepath.Join(trash, entry.Name())
		if m == nil || !isRealDir(path) {
			continue // nothing this module put there
		}
		at, _ := strconv.ParseInt(m[1], 10, 64)
		if now-float64(at) >= portalTrashSeconds {
			if kept == nil {
				if store.ReferencedPages != nil {
					kept = store.ReferencedPages()
				}
			}
			if kept[entry.Name()] {
				continue // its site is in the trash; it goes with the site
			}
			_ = os.RemoveAll(path)
			removed++
		}
	}
	return removed, nil
}

// portalOpen is _open: never through a link, regular files only.
func portalOpen(path string, flags int) (*os.File, error) {
	f, err := os.OpenFile(path, flags|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		f.Close()
		if err != nil {
			return nil, err
		}
		return nil, &validation.ValueError{Msg: "Portal storage must contain regular files"}
	}
	return f, nil
}

// portalSiteLock is _site_lock: a per-site lock outside the site directory, so
// discard and restore never move the lock.
func (store Store) portalSiteLock(site string) (func(), error) {
	locks := filepath.Join(store.Directory, ".locks")
	if err := portalMkdir(locks); err != nil {
		return nil, err
	}
	f, err := portalOpen(filepath.Join(locks, haproxy.Sha256Hex(site)), os.O_CREATE|os.O_RDWR)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}, nil
}

// portalLocked is _locked: the site lock, then its directory.
func (store Store) portalLocked(site string) (string, func(), error) {
	release, err := store.portalSiteLock(site)
	if err != nil {
		return "", nil, err
	}
	dir, err := store.portalDirectory(site)
	if err != nil {
		release()
		return "", nil, err
	}
	return dir, release, nil
}

// PortalDiscard is discard: take a site's instructions and attachments out of
// service, moved aside rather than removed. "" when there was nothing.
func (store Store) PortalDiscard(site string, now float64) (string, error) {
	if _, err := store.PortalPurge(now); err != nil {
		return "", err
	}
	name := haproxy.Sha256Hex(site)
	dir := filepath.Join(store.Directory, name)
	if !isRealDir(dir) {
		return "", nil
	}
	release, err := store.portalSiteLock(site)
	if err != nil {
		return "", err
	}
	defer release()
	if !isRealDir(dir) {
		return "", nil
	}
	trash := filepath.Join(store.Directory, portalTrash)
	if err := os.Mkdir(trash, 0o700); err != nil && !(errors.Is(err, os.ErrExist) && DirectoryExists(trash)) {
		return "", err
	}
	if !isRealDir(trash) {
		return "", errInvalidPortalDir()
	}
	stored := name + "-" + strconv.FormatInt(int64(now), 10) + "-" + UUIDHex()[:8]
	if err := os.Rename(dir, filepath.Join(trash, stored)); err != nil {
		return "", err
	}
	return stored, nil
}

func (store Store) portalStoredSource(site, stored string) (string, bool) {
	name := haproxy.Sha256Hex(site)
	if !portalTrashedRe.MatchString(stored) || !strings.HasPrefix(stored, name+"-") {
		return "", false
	}
	source := filepath.Join(store.Directory, portalTrash, stored)
	return source, isRealDir(source)
}

// PortalRestore is restore: give a restored site back the page it had.
func (store Store) PortalRestore(site, stored string) (bool, error) {
	source, ok := store.portalStoredSource(site, stored)
	if !ok {
		return false, nil
	}
	release, err := store.portalSiteLock(site)
	if err != nil {
		return false, err
	}
	defer release()
	if !isRealDir(source) {
		return false, nil
	}
	target := filepath.Join(store.Directory, haproxy.Sha256Hex(site))
	if trash.IsSymlink(target) {
		return false, nil
	}
	if DirectoryExists(target) {
		entries, err := os.ReadDir(target)
		if err != nil {
			return false, err
		}
		for _, e := range entries {
			if e.Name() != ".lock" {
				return false, nil
			}
		}
		if err := os.RemoveAll(target); err != nil {
			return false, err
		}
	}
	if err := os.Rename(source, target); err != nil {
		return false, err
	}
	return true, nil
}

// PortalForget is forget: remove for good the page a site took into the trash.
func (store Store) PortalForget(site, stored string) (bool, error) {
	source, ok := store.portalStoredSource(site, stored)
	if !ok {
		return false, nil
	}
	if err := os.RemoveAll(source); err != nil {
		return false, err
	}
	return true, nil
}

// portalDownloadTurn is download_turn: one transfer at a time for one
// signed-in visitor. nil when this visitor already has one running.
func (store Store) DownloadTurn(user string) (*os.File, error) {
	dir := filepath.Join(store.Directory, ".downloads")
	if err := portalMkdir(dir); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, haproxy.Sha256Hex(user)), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, nil
		}
		return nil, err
	}
	return f, nil
}

func portalDefaults() *pycompat.Map {
	return pycompat.NewMap("enabled", false, "language", "auto", "text", "", "files", []any{})
}

// portalLoad is _load.
func portalLoad(dir string) (*pycompat.Map, error) {
	f, err := portalOpen(filepath.Join(dir, "settings.json"), os.O_RDONLY)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return portalDefaults(), nil
		}
		return nil, err
	}
	raw, err := io.ReadAll(f)
	f.Close()
	if err != nil {
		return nil, err
	}
	v, err := pyyaml.JSONLoads(raw)
	if err != nil {
		return nil, &validation.ValueError{Msg: "Invalid portal settings"}
	}
	value, ok := pycompat.AsMap(v)
	if !ok {
		return nil, &validation.ValueError{Msg: "Invalid portal settings"}
	}
	if _, ok := value.Value("files").([]any); !ok {
		return nil, &validation.ValueError{Msg: "Invalid portal settings"}
	}
	if !pycompat.Has(value, "language") {
		value.Set("language", "auto")
	}
	if lang, ok := value.Value("language").(string); !ok || !portalLanguages[lang] {
		return nil, &validation.ValueError{Msg: "Unsupported access-page language"}
	}
	return value, nil
}

func portalFiles(value *pycompat.Map) []any {
	files, _ := value.Value("files").([]any)
	return files
}

// portalSave is _save: an atomic replacement, so readers carry on during an upload.
func portalSave(dir string, value *pycompat.Map) error {
	text, err := pycompat.PyJSON(value, pycompat.JSONOpts{})
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".settings-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.WriteString(text); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, filepath.Join(dir, "settings.json"))
}

// portalText is _text.
func portalText(v any, limit int, label string) (string, error) {
	s, ok := v.(string)
	if !ok || pycompat.Len(s) > limit || portalTextBadRe.MatchString(s) {
		return "", &validation.ValueError{Msg: "Invalid " + label}
	}
	return pycompat.StripSpace(s), nil
}

func portalRevision(value *pycompat.Map) string {
	return haproxy.Sha256Hex(pycompat.MustJSON(value, pycompat.JSONOpts{SortKeys: true}))
}

func portalView(value *pycompat.Map) *pycompat.Map {
	out := pycompat.CopyMap(value)
	out.Set("revision", portalRevision(value))
	out.Set("max_file_bytes", int64(MaxFileBytes))
	out.Set("max_total_bytes", int64(portalMaxTotalBytes))
	out.Set("max_files", int64(portalMaxFiles))
	return out
}

// PortalSettings is settings.
func (store Store) PortalSettings(site string) (*pycompat.Map, error) {
	dir, err := store.portalDirectory(site)
	if err != nil {
		return nil, err
	}
	value, err := portalLoad(dir)
	if err != nil {
		return nil, err
	}
	return portalView(value), nil
}

func KeySet(m *pycompat.Map) map[string]bool {
	out := map[string]bool{}
	m.Each(func(k, _ any) {
		if s, ok := k.(string); ok {
			out[s] = true
		}
	})
	return out
}

func SameKeys(got map[string]bool, want ...string) bool {
	if len(got) != len(want) {
		return false
	}
	for _, k := range want {
		if !got[k] {
			return false
		}
	}
	return true
}

// PortalConfigure is configure; beforeSave runs under the site lock just
// before the settings are written.
func (store Store) PortalConfigure(site string, payloadV any, beforeSave func(enabled bool) error) (*pycompat.Map, error) {
	payload, ok := pycompat.AsMap(payloadV)
	keys := map[string]bool{}
	if ok {
		keys = KeySet(payload)
		delete(keys, "language")
	}
	if !ok || !SameKeys(keys, "enabled", "text", "files", "revision") {
		return nil, &validation.ValueError{Msg: "Invalid portal settings fields"}
	}
	enabled, isB := payload.Value("enabled").(bool)
	items, isList := payload.Value("files").([]any)
	if !isB || !isList || len(items) > portalMaxFiles {
		return nil, &validation.ValueError{Msg: "Invalid portal settings"}
	}
	if pycompat.Has(payload, "language") {
		if lang, ok := payload.Value("language").(string); !ok || !portalLanguages[lang] {
			return nil, &validation.ValueError{Msg: "Unsupported access-page language"}
		}
	}
	text, err := portalText(payload.Value("text"), 12000, "instructions")
	if err != nil {
		return nil, err
	}
	dir, release, err := store.portalLocked(site)
	if err != nil {
		return nil, err
	}
	defer release()
	old, err := portalLoad(dir)
	if err != nil {
		return nil, err
	}
	if rev, ok := payload.Value("revision").(string); !ok || rev != portalRevision(old) {
		return nil, &Conflict{"Portal settings changed; reload before saving"}
	}
	existing := map[string]*pycompat.Map{}
	for _, f := range portalFiles(old) {
		if m, ok := pycompat.AsMap(f); ok {
			existing[pycompat.StrOrEmpty(m.Value("id"))] = m
		}
	}
	files := []any{}
	seen := map[string]bool{}
	for _, raw := range items {
		item, ok := pycompat.AsMap(raw)
		var id string
		if ok {
			id, ok = item.Value("id").(string)
		}
		if !ok || !SameKeys(KeySet(item), "id", "title", "description") || existing[id] == nil {
			return nil, &validation.ValueError{Msg: "Invalid attachment settings"}
		}
		if seen[id] {
			return nil, &validation.ValueError{Msg: "Duplicate attachment"}
		}
		title, err := portalText(item.Value("title"), 160, "attachment title")
		if err != nil {
			return nil, err
		}
		desc, err := portalText(item.Value("description"), 2000, "attachment description")
		if err != nil {
			return nil, err
		}
		entry := pycompat.CopyMap(existing[id])
		entry.Set("title", title)
		entry.Set("description", desc)
		files = append(files, entry)
		seen[id] = true
	}
	if len(seen) != len(existing) {
		return nil, &validation.ValueError{Msg: "Use the delete button to remove attachments"}
	}
	lang := old.Value("language")
	if pycompat.Has(payload, "language") {
		lang = payload.Value("language")
	}
	value := pycompat.NewMap("enabled", enabled, "language", lang, "text", text, "files", files)
	if beforeSave != nil {
		if err := beforeSave(enabled); err != nil {
			return nil, err
		}
	}
	if err := portalSave(dir, value); err != nil {
		return nil, err
	}
	return portalView(value), nil
}

// PortalUpload is upload.
func (store Store) PortalUpload(site, filename string, stream io.Reader) (*pycompat.Map, error) {
	filename, err := portalText(filename, 180, "filename")
	if err != nil {
		return nil, err
	}
	if filename == "" || strings.ContainsAny(filename, `/\`) || portalNameBadRe.MatchString(filename) || filename == "." || filename == ".." {
		return nil, &validation.ValueError{Msg: "Invalid filename"}
	}
	dir, release, err := store.portalLocked(site)
	if err != nil {
		return nil, err
	}
	defer release()
	value, err := portalLoad(dir)
	if err != nil {
		return nil, err
	}
	files := portalFiles(value)
	if len(files) >= portalMaxFiles {
		return nil, &validation.ValueError{Msg: "Too many attachments"}
	}
	if _, err := store.PortalPurge(UnixTime()); err != nil {
		return nil, err
	}
	// Recover disk space after a worker was stopped mid-upload. The lock
	// guarantees these files belong to no active writer.
	registered := map[string]bool{}
	var used int64
	for _, f := range files {
		registered[pycompat.StrOrEmpty(pycompat.Get(f, "id"))+".bin"] = true
		used += intOrZero(pycompat.Get(f, "size"))
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		n := e.Name()
		if strings.HasSuffix(n, ".bin") && portalIDRe.MatchString(strings.TrimSuffix(n, ".bin")) && !registered[n] {
			if err := os.Remove(filepath.Join(dir, n)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
		}
	}
	remaining := min(int64(MaxFileBytes), portalMaxTotalBytes-used)
	identifier := UUIDHex()
	target := filepath.Join(dir, identifier+".bin")
	out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*pycompat.Map, error) {
		out.Close()
		os.Remove(target)
		return nil, err
	}
	var size int64
	digest := sha256.New()
	buf := make([]byte, 1024*1024)
	for {
		want := min(int64(len(buf)), max(1, remaining-size+1))
		n, rerr := stream.Read(buf[:want])
		if n > 0 {
			size += int64(n)
			if size > remaining {
				return fail(&validation.ValueError{Msg: "Attachment storage limit exceeded"})
			}
			if _, err := out.Write(buf[:n]); err != nil {
				return fail(err)
			}
			digest.Write(buf[:n])
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return fail(rerr)
		}
	}
	if size == 0 {
		return fail(&validation.ValueError{Msg: "The attachment is empty"})
	}
	if err := out.Sync(); err != nil {
		return fail(err)
	}
	if err := out.Close(); err != nil {
		os.Remove(target)
		return nil, err
	}
	value.Set("files", append(files, pycompat.NewMap("id", identifier, "filename", filename, "title", filename,
		"description", "", "size", size, "sha256", hex.EncodeToString(digest.Sum(nil)))))
	if err := portalSave(dir, value); err != nil {
		os.Remove(target)
		return nil, err
	}
	return portalView(value), nil
}

// PortalDelete is delete.
func (store Store) PortalDelete(site, identifier string) (*pycompat.Map, error) {
	if !portalIDRe.MatchString(identifier) {
		return nil, &validation.ValueError{Msg: "Invalid attachment identifier"}
	}
	dir, release, err := store.portalLocked(site)
	if err != nil {
		return nil, err
	}
	defer release()
	value, err := portalLoad(dir)
	if err != nil {
		return nil, err
	}
	kept := []any{}
	for _, f := range portalFiles(value) {
		if !pycompat.Equal(pycompat.Get(f, "id"), identifier) {
			kept = append(kept, f)
		}
	}
	value.Set("files", kept)
	if err := portalSave(dir, value); err != nil {
		return nil, err
	}
	if err := os.Remove(filepath.Join(dir, identifier+".bin")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return portalView(value), nil
}

// portalOpenDownload is open_download; a *portalNotFound for what is not offered.
func (store Store) OpenDownload(site, identifier string) (*os.File, *pycompat.Map, error) {
	if !portalIDRe.MatchString(identifier) {
		return nil, nil, &NotFound{"Attachment not found"}
	}
	dir, err := store.portalDirectory(site)
	if err != nil {
		return nil, nil, err
	}
	value, err := portalLoad(dir)
	if err != nil {
		return nil, nil, err
	}
	var item *pycompat.Map
	for _, f := range portalFiles(value) {
		if m, ok := pycompat.AsMap(f); ok && pycompat.Equal(m.Value("id"), identifier) {
			item = m
			break
		}
	}
	if value.Value("enabled") != true || item == nil {
		return nil, nil, &NotFound{"Attachment not found"}
	}
	f, err := portalOpen(filepath.Join(dir, identifier+".bin"), os.O_RDONLY)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, &NotFound{err.Error()}
		}
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err != nil || fi.Size() != intOrZero(item.Value("size")) {
		f.Close()
		if err != nil {
			return nil, nil, err
		}
		return nil, nil, &validation.ValueError{Msg: "Attachment size mismatch"}
	}
	return f, item, nil
}

func intOrZero(value any) int64 { n, _ := pycompat.Int(value); return n }
