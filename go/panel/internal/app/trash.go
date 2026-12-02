package app

import (
	"context"
	"easy-ha-proxy/panel/internal/pycompat"
	"easy-ha-proxy/panel/internal/trash"
	"log"
)

type TrashError = trash.TrashError

func (deps *Deps) trashStore() trash.Store {
	return trash.Store{Directory: deps.trashDirectory, ForgetAccessPage: deps.accessPortalForget}
}

func (deps *Deps) TrashRestore(op *Op, id string) (*pycompat.Map, error) {
	return deps.trashStore().TrashRestore(id, func(kind string) trash.RestoreEntry {
		restore := deps.trashRestorers[kind]
		if restore == nil {
			return nil
		}
		return func(entry, extra *pycompat.Map) (bool, string, *pycompat.Map) { return restore(op, entry, extra) }
	})
}

func (deps *Deps) TrashKeep(op *Op, kind, name string, entry any, extra *pycompat.Map) (string, error) {
	var actor string
	if op != nil {
		actor = op.Actor
	}
	return deps.trashStore().TrashKeep(actor, kind, name, entry, extra)
}

func (deps *Deps) TrashReferencedPages() map[string]bool {
	return deps.trashStore().TrashReferencedPages()
}
func (deps *Deps) StartTrashPurger(ctx context.Context) { deps.trashStore().StartTrashPurger(ctx) }

// TrashRestoreAccessPage is restore_access_page.
func (deps *Deps) TrashRestoreAccessPage(name, stored string) string {
	ok, err := deps.accessPortalRestore(name, stored)
	if err != nil {
		log.Printf("The access page of restored site %s could not be put back", pycompat.Repr(name))
		return "failed"
	}
	if ok {
		return "restored"
	}
	return "gone"
}

// TrashRemove is remove().
