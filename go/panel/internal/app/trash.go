package app

import (
	"context"
	"log"
	"os"

	"easy-ha-proxy/panel/internal/trash"
)

type TrashError = trash.TrashError

// Hooks the access-portal and entry ports fill in.
var (
	accessPortalForget  = func(name, page string) error { return nil }
	accessPortalRestore = func(name, stored string) (bool, error) { return false, nil }
	trashRestorers      = map[string]func(op *Op, entry, extra *Map) (bool, string, *Map){}
)

func trashStore() trash.Store {
	root := os.Getenv("HAPROXY_ADMIN_TRASH_DIR")
	if root == "" {
		root = "/var/lib/haproxy-admin/trash"
	}
	return trash.Store{Directory: root, ForgetAccessPage: accessPortalForget}
}

func TrashRestore(op *Op, id string) (*Map, error) {
	return trashStore().TrashRestore(id, func(kind string) trash.RestoreEntry {
		restore := trashRestorers[kind]
		if restore == nil {
			return nil
		}
		return func(entry, extra *Map) (bool, string, *Map) { return restore(op, entry, extra) }
	})
}

func TrashKeep(op *Op, kind, name string, entry any, extra *Map) (string, error) {
	var actor string
	if op != nil {
		actor = op.Actor
	}
	return trashStore().TrashKeep(actor, kind, name, entry, extra)
}

func NormalizeKeepDays(value any) (int64, error) { return trash.NormalizeKeepDays(value) }
func TrashSettingsLock() (func(), error)         { return trashStore().TrashSettingsLock() }
func TrashKeepDays() int64                       { return trashStore().TrashKeepDays() }
func SetTrashKeepDays(value any) (int64, error)  { return trashStore().SetTrashKeepDays(value) }
func TrashReferencedPages() map[string]bool      { return trashStore().TrashReferencedPages() }
func TrashAnnotate(id string, extra *Map) error  { return trashStore().TrashAnnotate(id, extra) }
func TrashCommit(id string) bool                 { return trashStore().TrashCommit(id) }
func TrashDrop(id string)                        { trashStore().TrashDrop(id) }
func TrashSettle(id string, stillInSource bool) bool {
	return trashStore().TrashSettle(id, stillInSource)
}
func TrashListWithTerm() ([]any, int64, error)   { return trashStore().TrashListWithTerm() }
func TrashPurge() (int, error)                   { return trashStore().TrashPurge() }
func TrashRemove(id string) (*Map, error)        { return trashStore().TrashRemove(id) }
func TrashEmptyDetailed() (int, []string, error) { return trashStore().TrashEmptyDetailed() }
func StartTrashPurger(ctx context.Context)       { trashStore().StartTrashPurger(ctx) }
func stem(path string) string                    { return trash.Stem(path) }
func isSymlink(path string) bool                 { return trash.IsSymlink(path) }

// TrashRestoreAccessPage is restore_access_page.
func TrashRestoreAccessPage(name, stored string) string {
	ok, err := accessPortalRestore(name, stored)
	if err != nil {
		log.Printf("The access page of restored site %s could not be put back", pyRepr(name))
		return "failed"
	}
	if ok {
		return "restored"
	}
	return "gone"
}

// TrashRemove is remove().
