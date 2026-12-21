package trash

// Port of trash.py: deleted sites, TCP proxies and UDP forwards.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"easy-ha-proxy/panel/internal/daemon"
	"easy-ha-proxy/panel/shared/jinja"
	"easy-ha-proxy/panel/shared/pycompat"
	"easy-ha-proxy/panel/shared/pyyaml"
)

var (
	trashIDRe   = regexp.MustCompile(`^([0-9]{1,12})-[a-f0-9]{12}$`)
	trashKinds  = map[string]bool{"site": true, "tcp": true, "udp": true}
	trashClaim  = ".restoring"
	trashPend   = ".pending"
	claimSecs   = 600.0
	pendingSecs = 3600.0
)

const trashSettings = "settings.json"

// TrashError is trash.TrashError.
type TrashError struct{ Msg string }

func (e *TrashError) Error() string { return e.Msg }

const MaxKeepDays = 3650

// Store owns the trash files and the policy for forgetting expired access pages.
type Store struct {
	Directory        string
	ForgetAccessPage func(name, page string) error
}

// RestoreEntry restores a stored entry and returns the message and additional fields.
type RestoreEntry func(entry, extra *pycompat.Map) (bool, string, *pycompat.Map)

func (store Store) trashDirectory() (string, error) {
	dir := store.Directory
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	info, err := os.Lstat(dir)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return "", &TrashError{"Invalid trash directory"}
	}
	return dir, nil
}

func flockFile(path string) (func(), error) {
	fd, err := syscall.Open(path, syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(fd, syscall.LOCK_EX); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	return func() { syscall.Close(fd) }, nil
}

// TrashSettingsLock is settings_lock.
func (store Store) TrashSettingsLock() (func(), error) {
	dir, err := store.trashDirectory()
	if err != nil {
		return nil, err
	}
	return flockFile(filepath.Join(dir, ".settings.lock"))
}

func (store Store) trashLocked() (string, func(), error) {
	dir, err := store.trashDirectory()
	if err != nil {
		return "", nil, err
	}
	release, err := flockFile(filepath.Join(dir, ".lock"))
	if err != nil {
		return "", nil, err
	}
	return dir, release, nil
}

func trashPath(dir, id string) (string, error) {
	if !trashIDRe.MatchString(id) {
		return "", &TrashError{"Unknown trash item"}
	}
	return filepath.Join(dir, id+".json"), nil
}

func trashPendingPath(dir, id string) (string, error) {
	p, err := trashPath(dir, id)
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(p, ".json") + trashPend, nil
}

func trashRead(path string) *pycompat.Map {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	raw, err := readAll(f)
	if err != nil {
		return nil
	}
	v, err := pyyaml.JSONLoads(raw)
	if err != nil {
		return nil
	}
	m, ok := pycompat.AsMap(v)
	if !ok || !trashKinds[strOrEmptyKind(m.Value("kind"))] {
		return nil
	}
	if _, ok := pycompat.AsMap(m.Value("entry")); !ok {
		return nil
	}
	return m
}

func strOrEmptyKind(v any) string {
	s, _ := v.(string)
	return s
}

func readAll(f *os.File) ([]byte, error) {
	var out []byte
	buf := make([]byte, 32*1024)
	for {
		n, err := f.Read(buf)
		out = append(out, buf[:n]...)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return out, nil
			}
			return out, err
		}
	}
}

func trashWrite(path string, value *pycompat.Map) error {
	text, err := pycompat.PyJSON(value, pycompat.JSONOpts{Indent: 1})
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-")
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
	if _, err := f.WriteString(text); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	f.Close()
	if err := os.Chmod(tmp, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	return nil
}

// NormalizeKeepDays is normalize_keep_days.
func NormalizeKeepDays(value any) (int64, error) {
	days, err := pycompat.ParseInt(jinja.Str(value))
	if err != nil {
		return 0, &TrashError{"The term must be a whole number of days"}
	}
	if days < 0 || days > MaxKeepDays {
		return 0, &TrashError{"The term must be between 1 and 3650 days, or 0 to keep items until the trash is emptied"}
	}
	return days, nil
}

// TrashKeepDays is keep_days.
func (store Store) TrashKeepDays() int64 {
	path := filepath.Join(store.Directory, trashSettings)
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return 0
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	raw, err := readAll(f)
	if err != nil {
		return 0
	}
	v, err := pyyaml.JSONLoads(raw)
	if err != nil {
		return 0
	}
	m, ok := pycompat.AsMap(v)
	if !ok {
		return 0
	}
	kd, has := m.Get("keep_days")
	if !has {
		kd = int64(0)
	}
	days, err := NormalizeKeepDays(kd)
	if err != nil {
		return 0
	}
	return days
}

// SetTrashKeepDays is set_keep_days.
func (store Store) SetTrashKeepDays(value any) (int64, error) {
	days, err := NormalizeKeepDays(value)
	if err != nil {
		return 0, err
	}
	now := nowFloat()
	var gone []*pycompat.Map
	err = func() error {
		dir, release, lerr := store.trashLocked()
		if lerr != nil {
			return lerr
		}
		defer release()
		if werr := trashWrite(filepath.Join(dir, trashSettings), pycompat.NewMap("keep_days", days)); werr != nil {
			return werr
		}
		gone = store.trashPurgeLocked(dir, now, days)
		return nil
	}()
	if err != nil {
		return 0, err
	}
	store.forgetPages(gone)
	return days, nil
}

func nowFloat() float64 { return float64(time.Now().UnixNano()) / 1e9 }

func trashExpired(at int64, now float64, days int64) bool {
	return days > 0 && now-float64(at) >= float64(days*86400)
}

func trashExpiresAt(at, days int64) int64 {
	if days > 0 {
		return at + days*86400
	}
	return 0
}

func globSuffix(dir, suffix string) []string {
	m, _ := filepath.Glob(filepath.Join(dir, "*"+suffix))
	return m
}

func Stem(path string) string {
	base := filepath.Base(path)
	return strings.TrimSuffix(base, filepath.Ext(base))
}

func IsSymlink(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode()&os.ModeSymlink != 0
}

func (store Store) trashPurgeLocked(dir string, now float64, days int64) []*pycompat.Map {
	if days < 0 {
		days = store.TrashKeepDays()
	}
	revive := func(suffix string, limit float64) {
		for _, p := range globSuffix(dir, suffix) {
			info, err := os.Stat(p)
			if err != nil {
				continue
			}
			stale := now-float64(info.ModTime().UnixNano())/1e9 > limit
			if stale && trashIDRe.MatchString(Stem(p)) && !IsSymlink(p) {
				_ = os.Rename(p, strings.TrimSuffix(p, suffix)+".json")
			}
		}
	}
	revive(trashPend, pendingSecs)
	revive(trashClaim, claimSecs)
	var gone []*pycompat.Map
	if days <= 0 {
		return gone
	}
	for _, p := range globSuffix(dir, ".json") {
		m := trashIDRe.FindStringSubmatch(Stem(p))
		if m == nil || IsSymlink(p) {
			continue
		}
		at, _ := strconv.ParseInt(m[1], 10, 64)
		if trashExpired(at, now, days) {
			item := trashRead(p)
			if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
				log.Printf("Expired trash item %s could not be removed", filepath.Base(p))
				continue
			}
			if item != nil {
				gone = append(gone, item)
			}
		}
	}
	return gone
}

func pageOf(item *pycompat.Map) string {
	if item.Value("kind") != "site" {
		return ""
	}
	return pycompat.StrOrEmpty(pycompat.Get(pycompat.OrValue(item.Value("extra"), pyyaml.NewMap()), "access_page"))
}

func (store Store) forgetPages(items []*pycompat.Map) {
	for _, item := range items {
		page := pageOf(item)
		if page == "" {
			continue
		}
		if store.ForgetAccessPage == nil {
			continue
		}
		if err := store.ForgetAccessPage(pycompat.StrOrEmpty(item.Value("name")), page); err != nil {
			log.Printf("The access page of deleted site %s could not be removed", pycompat.Repr(item.Value("name")))
		}
	}
}

// TrashReferencedPages is referenced_pages.
func (store Store) TrashReferencedPages() map[string]bool {
	names := map[string]bool{}
	dir := store.Directory
	info, err := os.Lstat(dir)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return names
	}
	var found []string
	found = append(found, globSuffix(dir, ".json")...)
	found = append(found, globSuffix(dir, trashClaim)...)
	found = append(found, globSuffix(dir, trashPend)...)
	for _, p := range found {
		if !trashIDRe.MatchString(Stem(p)) {
			continue
		}
		if item := trashRead(p); item != nil && pageOf(item) != "" {
			names[pageOf(item)] = true
		}
	}
	return names
}

func uuidHex12() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return hex.EncodeToString(b)[:12]
}

// TrashKeep is keep().
func (store Store) TrashKeep(actor, kind, name string, entry any, extra *pycompat.Map) (string, error) {
	if !trashKinds[kind] {
		return "", &TrashError{"Unknown trash kind"}
	}
	if _, ok := pycompat.AsMap(entry); !ok {
		return "", &TrashError{"Unknown trash kind"}
	}
	now := nowFloat()
	id := fmt.Sprintf("%d-%s", int64(now), uuidHex12())
	if extra == nil {
		extra = pyyaml.NewMap()
	}
	var gone []*pycompat.Map
	err := func() error {
		dir, release, lerr := store.trashLocked()
		if lerr != nil {
			return lerr
		}
		defer release()
		path, _ := trashPendingPath(dir, id)
		werr := trashWrite(path, pycompat.NewMap("id", id, "kind", kind, "name", name, "deleted_at", int64(now),
			"deleted_by", actor, "entry", entry, "extra", pycompat.CopyMap(extra)))
		if werr == nil {
			gone = store.trashPurgeLocked(dir, now, -1)
		}
		return werr
	}()
	if err != nil {
		if te, ok := err.(*TrashError); ok {
			return "", te
		}
		log.Printf("The %s %s could not be kept in the trash", kind, pycompat.Repr(name))
		return "", &TrashError{daemon.FormatOSError(err)}
	}
	store.forgetPages(gone)
	return id, nil
}

// TrashAnnotate is annotate().
func (store Store) TrashAnnotate(id string, extra *pycompat.Map) error {
	dir, release, err := store.trashLocked()
	if err != nil {
		return &TrashError{err.Error()}
	}
	defer release()
	path, err := trashPendingPath(dir, id)
	if err != nil {
		return err
	}
	item := trashRead(path)
	if item == nil {
		return &TrashError{"Unknown trash item"}
	}
	merged := pycompat.CopyMap(pycompat.OrValue(item.Value("extra"), pyyaml.NewMap()).(*pycompat.Map))
	extra.Each(func(k, v any) { merged.Set(k, v) })
	item.Set("extra", merged)
	if err := trashWrite(path, item); err != nil {
		return &TrashError{daemon.FormatOSError(err)}
	}
	return nil
}

// TrashCommit is commit().
func (store Store) TrashCommit(id string) bool {
	dir, release, err := store.trashLocked()
	if err != nil {
		log.Printf("The trash item %s could not be listed yet", id)
		return false
	}
	defer release()
	pend, err1 := trashPendingPath(dir, id)
	final, err2 := trashPath(dir, id)
	if err1 != nil || err2 != nil || os.Rename(pend, final) != nil {
		log.Printf("The trash item %s could not be listed yet", id)
		return false
	}
	return true
}

// TrashDrop is drop().
func (store Store) TrashDrop(id string) {
	dir, release, err := store.trashLocked()
	if err != nil {
		return
	}
	defer release()
	if p, err := trashPendingPath(dir, id); err == nil {
		_ = os.Remove(p)
	}
}

// TrashSettle is settle(): true when the copy was kept.
func (store Store) TrashSettle(id string, stillInSource bool) bool {
	if stillInSource {
		store.TrashDrop(id)
		return false
	}
	store.TrashCommit(id)
	return true
}

func trashSummary(item *pycompat.Map, days int64) *pycompat.Map {
	entry := item.Value("entry").(*pycompat.Map)
	kind := jinja.Str(item.Value("kind"))
	var detail string
	switch kind {
	case "site":
		names := []string{pycompat.StrOrEmpty(entry.Value("domain"))}
		if alt, ok := pycompat.AsList(pycompat.OrValue(entry.Value("alt_names"), []any{})); ok {
			for _, n := range alt {
				if pycompat.Strip(n) != "" {
					names = append(names, jinja.Str(n))
				}
			}
		}
		var kept []string
		for _, n := range names {
			if n != "" {
				kept = append(kept, n)
			}
		}
		detail = strings.Join(kept, ", ")
	case "tcp":
		detail = fmt.Sprintf("%s:%s", jinja.Str(pycompat.OrValue(entry.Value("bind_ip"), "*")), jinja.Str(pycompat.OrValue(entry.Value("bind_port"), "")))
	default:
		detail = fmt.Sprintf("udp %s -> %s", jinja.Str(pycompat.OrValue(entry.Value("listen_port"), "")), jinja.Str(pycompat.OrValue(entry.Value("backend_host"), entry.Value("backend_ip"), "")))
	}
	deletedAt := intOrZero(pycompat.OrValue(item.Value("deleted_at"), int64(0)))
	return pycompat.NewMap("source", "panel", "id", item.Value("id"), "kind", kind, "name", pycompat.OrValue(item.Value("name"), ""),
		"detail", detail, "deleted_at", deletedAt, "deleted_by", pycompat.OrValue(item.Value("deleted_by"), ""),
		"expires_at", trashExpiresAt(deletedAt, days))
}

// TrashListWithTerm is list_with_term.
func (store Store) TrashListWithTerm() ([]any, int64, error) {
	now := nowFloat()
	var days int64
	var gone []*pycompat.Map
	var found []*pycompat.Map
	err := func() error {
		dir, release, err := store.trashLocked()
		if err != nil {
			return err
		}
		defer release()
		days = store.TrashKeepDays()
		gone = store.trashPurgeLocked(dir, now, days)
		for _, p := range globSuffix(dir, ".json") {
			if trashIDRe.MatchString(Stem(p)) {
				found = append(found, trashRead(p))
			}
		}
		return nil
	}()
	if err != nil {
		return nil, 0, err
	}
	store.forgetPages(gone)
	var listed []*pycompat.Map
	for _, it := range found {
		if it != nil {
			listed = append(listed, trashSummary(it, days))
		}
	}
	sort.SliceStable(listed, func(i, j int) bool {
		a, b := listed[i], listed[j]
		ad, bd := a.Value("deleted_at").(int64), b.Value("deleted_at").(int64)
		if ad != bd {
			return ad > bd
		}
		return jinja.Str(a.Value("id")) > jinja.Str(b.Value("id"))
	})
	out := make([]any, len(listed))
	for i, l := range listed {
		out[i] = l
	}
	return out, days, nil
}

// TrashPurge is purge().
func (store Store) TrashPurge() (int, error) {
	var gone []*pycompat.Map
	err := func() error {
		dir, release, err := store.trashLocked()
		if err != nil {
			return err
		}
		defer release()
		gone = store.trashPurgeLocked(dir, nowFloat(), -1)
		return nil
	}()
	if err != nil {
		return 0, err
	}
	store.forgetPages(gone)
	return len(gone), nil
}

// TrashRestore is restore().
func (store Store) TrashRestore(id string, lookup func(string) RestoreEntry) (*pycompat.Map, error) {
	now := nowFloat()
	var path, claim string
	var item *pycompat.Map
	var expiredItem *pycompat.Map
	err := func() error {
		dir, release, err := store.trashLocked()
		if err != nil {
			return err
		}
		defer release()
		p, err := trashPath(dir, id)
		if err != nil {
			return err
		}
		it := trashRead(p)
		if it == nil {
			return &TrashError{"Unknown trash item"}
		}
		cl := strings.TrimSuffix(p, ".json") + trashClaim
		if trashExpired(intOrZero(pycompat.OrValue(it.Value("deleted_at"), int64(0))), now, store.TrashKeepDays()) {
			_ = os.Remove(p)
			expiredItem = it
			return &TrashError{"Unknown trash item"}
		}
		if err := os.Rename(p, cl); err != nil {
			return err
		}
		t := time.Now()
		_ = os.Chtimes(cl, t, t)
		path, claim, item = p, cl, it
		return nil
	}()
	if expiredItem != nil {
		store.forgetPages([]*pycompat.Map{expiredItem})
	}
	if err != nil {
		return nil, err
	}
	giveBack := func() {
		_, rel, err := store.trashLocked()
		if err != nil {
			return
		}
		defer rel()
		_ = os.Rename(claim, path)
	}
	restored := false
	defer func() {
		if !restored {
			giveBack()
		}
	}()
	kind := jinja.Str(item.Value("kind"))
	restorer := lookup(kind)
	if restorer == nil {
		return nil, fmt.Errorf("no restorer for %s", kind)
	}
	extraMap, ok := pycompat.OrValue(item.Value("extra"), pyyaml.NewMap()).(*pycompat.Map)
	if !ok {
		extraMap = pyyaml.NewMap()
	}
	entryMap, ok := item.Value("entry").(*pycompat.Map)
	if !ok || entryMap == nil {
		return nil, &TrashError{"Corrupted trash item"}
	}
	extra := pycompat.CopyMap(extraMap)
	okRestore, message, info := restorer(entryMap, extra)
	if !okRestore {
		return pycompat.NewMap("ok", false, "error", message, "kind", kind, "name", item.Value("name")), nil
	}
	restored = true
	result := pycompat.NewMap("ok", true, "message", message, "kind", kind, "name", item.Value("name"))
	if info != nil {
		info.Each(func(k, v any) {
			if jinja.Truthy(v) {
				result.Set(k, v)
			}
		})
	}
	if _, rel, err := store.trashLocked(); err == nil {
		func() {
			defer rel()
			_ = os.Remove(claim)
		}()
	}
	return result, nil
}

func (store Store) TrashRemove(id string) (*pycompat.Map, error) {
	var item *pycompat.Map
	err := func() error {
		dir, release, err := store.trashLocked()
		if err != nil {
			return err
		}
		defer release()
		path, err := trashPath(dir, id)
		if err != nil {
			return err
		}
		item = trashRead(path)
		if item == nil {
			return &TrashError{"Unknown trash item"}
		}
		_ = os.Remove(path)
		return nil
	}()
	if err != nil {
		return nil, err
	}
	store.forgetPages([]*pycompat.Map{item})
	return pycompat.NewMap("ok", true, "kind", item.Value("kind"), "name", item.Value("name")), nil
}

// TrashEmptyDetailed is empty_detailed.
func (store Store) TrashEmptyDetailed() (int, []string, error) {
	now := nowFloat()
	var gone []*pycompat.Map
	var failed []string
	removed := 0
	err := func() error {
		dir, release, err := store.trashLocked()
		if err != nil {
			return err
		}
		defer release()
		for _, c := range globSuffix(dir, trashClaim) {
			info, err := os.Stat(c)
			if err != nil {
				continue
			}
			if now-float64(info.ModTime().UnixNano())/1e9 > claimSecs && trashIDRe.MatchString(Stem(c)) && !IsSymlink(c) {
				_ = os.Rename(c, strings.TrimSuffix(c, trashClaim)+".json")
			}
		}
		for _, p := range globSuffix(dir, ".json") {
			if trashIDRe.MatchString(Stem(p)) && !IsSymlink(p) {
				item := trashRead(p)
				if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
					failed = append(failed, Stem(p)+": "+daemon.FormatOSError(err))
					continue
				}
				removed++
				if item != nil {
					gone = append(gone, item)
				}
			}
		}
		return nil
	}()
	if err != nil {
		return 0, nil, err
	}
	store.forgetPages(gone)
	return removed, failed, nil
}

// StartTrashPurger is ensure_purger: a purge every hour until ctx is canceled.
func (store Store) StartTrashPurger(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	go func() {
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				func() {
					defer func() {
						if rec := recover(); rec != nil {
							log.Printf("Trash purger recovered from panic: %v", rec)
						}
					}()
					if _, err := store.TrashPurge(); err != nil {
						log.Printf("The trash could not be purged: %v", err)
					}
				}()
			}
		}
	}()
}

func intOrZero(value any) int64 { n, _ := pycompat.Int(value); return n }
