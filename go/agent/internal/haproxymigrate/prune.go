package haproxymigrate

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// A transaction directory holds copies of the packages, the HAProxy binary
// and the agent (about 50 MB). Once settled it serves two things only: the
// rollback of the installed version, and the exact package archive the next
// patch may need for its own rollback.

const (
	// removingPrefix marks a directory whose removal has begun, so one cut
	// short is finished next time and never mistaken for a transaction.
	removingPrefix = ".removing-"
	// An unused preparation expires after a day.
	stalePreparation = 2 * 86400
)

// Prune removes the settled transactions nothing can use any more and
// returns how many. The command that runs the installer normally holds the
// maintenance lock and says so in the environment. Otherwise the lock is taken
// here, and while another operation has it the removal waits for the next
// update.
func Prune() (int, error) { return NewEngine(nil, nil).pruneLocked() }

func (e *Engine) pruneLocked() (removed int, err error) {
	if os.Getenv("EASY_HA_PROXY_MAINTENANCE_LOCK_HELD") != "" {
		return e.prune()
	}
	err = e.withLock(func() (err error) {
		removed, err = e.prune()
		return err
	})
	if errors.Is(err, errMaintenanceBusy) {
		return 0, nil
	}
	return removed, err
}

func (e *Engine) prune() (int, error) {
	entries, err := os.ReadDir(e.Paths.Root)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	type settled struct {
		path    string
		updated float64
		state   map[string]any
	}
	var found []settled
	var packages map[string]string
	var errs []error
	for _, entry := range entries {
		path := filepath.Join(e.Paths.Root, entry.Name())
		if id, ok := strings.CutPrefix(entry.Name(), removingPrefix); ok && hex32Re.MatchString(id) && entry.IsDir() {
			errs = append(errs, os.RemoveAll(path))
			continue
		}
		state := e.settledJournal(path, entry.Name())
		if state == nil {
			continue
		}
		if packages == nil {
			if packages, err = e.Host.Packages(); err != nil {
				return 0, err
			}
		}
		found = append(found, settled{path: path, updated: floatVal(state["updated_at"]), state: state})
	}
	// Kept: the latest transaction whatever its outcome (its journal explains
	// it), the latest committed one, the latest that can still go back to
	// another version, and for each installed package the latest one that holds
	// its archive.
	keep := map[string]int{}
	newest := func(role string, i int) {
		if j, ok := keep[role]; !ok || found[i].updated > found[j].updated {
			keep[role] = i
		}
	}
	for i, s := range found {
		newest("any", i)
		if strVal(s.state["phase"]) == "committed" {
			newest("committed", i)
			if returnsElsewhere(s.state, packages) {
				newest("previous version", i)
			}
		}
		for _, name := range []string{"haproxy", "haproxy-awslc", "libssl-awslc"} {
			if packages[name] != "" && savedArchive(s.path, s.state, name, packages[name]) != "" {
				newest("package "+name, i)
			}
		}
	}
	kept := map[int]bool{}
	for _, i := range keep {
		kept[i] = true
	}
	removed := 0
	for i, s := range found {
		if kept[i] {
			continue
		}
		trash := filepath.Join(e.Paths.Root, removingPrefix+filepath.Base(s.path))
		if err := os.Rename(s.path, trash); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := os.RemoveAll(trash); err != nil {
			errs = append(errs, err)
			continue
		}
		removed++
	}
	return removed, errors.Join(errs...)
}

// returnsElsewhere says whether rolling back a committed transaction changes
// the installed version: its targets are still installed and it came from other
// ones. A reinstall of the same version does not.
func returnsElsewhere(state map[string]any, installed map[string]string) bool {
	targets := pkgRecords(state["target_packages"])
	version := map[string]string{}
	for _, pkg := range targets {
		if installed[pkg.Package] != pkg.Version {
			return false
		}
		version[pkg.Package] = pkg.Version
	}
	old := strVal(state["old_package"])
	if old == "" {
		old = "haproxy"
	}
	if len(targets) == 0 || version[old] != strVal(state["old_version"]) {
		return len(targets) > 0
	}
	oldTLS, ok := pkgRecordOne(state["old_tls"])
	return ok && version[oldTLS.Package] != "" && version[oldTLS.Package] != oldTLS.Version
}

// savedArchive is the path of the exact package archive a transaction holds,
// among the packages it installed or the ones it replaced; "" without one
// whose digest matches the journal.
func savedArchive(folder string, state map[string]any, name, version string) string {
	type candidate struct {
		file string
		rec  PackageRecord
	}
	var candidates []candidate
	for _, rec := range pkgRecords(state["target_packages"]) {
		candidates = append(candidates, candidate{rec.Package + ".deb", rec})
	}
	old := strVal(state["old_package"])
	if old == "" {
		old = "haproxy"
	}
	candidates = append(candidates, candidate{"haproxy-old.deb",
		PackageRecord{Package: old, Version: strVal(state["old_version"]), SHA256: strVal(state["old_digest"])}})
	if rec, ok := pkgRecordOne(state["old_tls"]); ok {
		candidates = append(candidates, candidate{"tls-old.deb", rec})
	}
	for _, c := range candidates {
		path := filepath.Join(folder, c.file)
		if c.rec.Package != name || c.rec.Version != version || c.rec.SHA256 == "" || !isRegularFile(path) {
			continue
		}
		if d, err := fileDigest(path); err == nil && d == c.rec.SHA256 {
			return path
		}
	}
	return ""
}

// settledJournal is the journal of a transaction that is over; nil for one
// that is not, or for anything that is not a transaction of ours.
func (e *Engine) settledJournal(path, id string) map[string]any {
	state := e.ownedJournal(path, id)
	switch strVal(state["phase"]) {
	case "committed", "rolled_back", "aborted":
		return state
	case "preparing", "prepared":
		if unixNowFloat()-floatVal(state["updated_at"]) > stalePreparation {
			return state
		}
	}
	return nil
}

// ownedJournal is the journal of a transaction of ours, nil for anything else.
func (e *Engine) ownedJournal(path, id string) map[string]any {
	owned := func(info os.FileInfo) bool {
		st, ok := info.Sys().(*syscall.Stat_t)
		return ok && (!requireRootOwner || st.Uid == 0) && info.Mode().Perm()&0o077 == 0
	}
	if !hex32Re.MatchString(id) {
		return nil
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || !owned(info) {
		return nil
	}
	journal := filepath.Join(path, "transaction.json")
	info, err = os.Lstat(journal)
	if err != nil || !info.Mode().IsRegular() || !owned(info) {
		return nil
	}
	raw, err := os.ReadFile(journal)
	if err != nil {
		return nil
	}
	var state map[string]any
	if json.Unmarshal(raw, &state) != nil || strVal(state["id"]) != id {
		return nil
	}
	return state
}
