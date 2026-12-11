package syncer

import (
	"fmt"
	"slices"

	"pigcloud/internal/mount/cache"
	"pigcloud/internal/mount/vfs"
)

func ReleaseHeldDeletes(db *cache.DB, v *vfs.VFS, choice string) (int, error) {
	if choice != "delete" && choice != "restore" {
		return 0, fmt.Errorf("unknown choice %q (want delete or restore)", choice)
	}
	if choice == "delete" && db.WritebackDisabled() {
		return 0, cache.ErrReadOnlyMount
	}
	queued, err := db.HeldDeleteInodes()
	if err != nil {
		return 0, err
	}
	held := slices.Compact(slices.Sorted(slices.Values(append(db.MassDeleteHeldIDs(), queued...))))
	if choice == "delete" {
		n, err := releaseDeletes(db, held)
		if err == nil {
			db.ForgetMassDeleteHeld(held)
		}
		return n, err
	}
	var restore []int64
	acted := 0
	for _, id := range held {
		in, err := db.GetInode(id)
		if err != nil {
			return 0, err
		}
		if in == nil {
			continue
		}
		restore = append(restore, id)
		if in.IsDir {
			under, err := db.InodesUnder(in.RemotePath)
			if err != nil {
				return 0, err
			}
			for _, node := range under {
				restore = append(restore, node.ID)
			}
		}
		acted++
	}
	if err := db.RestoreDeletes(restore); err != nil {
		return 0, err
	}
	db.ForgetMassDeleteHeld(held)
	for _, id := range restore {
		uncacheNode(v, id)
	}
	return acted, nil
}

func releaseDeletes(db *cache.DB, held []int64) (int, error) {
	rows, missing, err := db.ReleaseDeleteRows(held)
	if err != nil {
		return 0, err
	}
	for _, id := range missing {
		in, err := db.GetInode(id)
		if err != nil {
			return 0, err
		}
		if in == nil {
			continue
		}
		if err := db.EnqueueWriteback(id, "delete", in.RemotePath, ""); err != nil {
			return 0, err
		}
	}
	if len(missing) > 0 {
		added, _, err := db.ReleaseDeleteRows(missing)
		if err != nil {
			return 0, err
		}
		rows = append(rows, added...)
	}
	markRowsReleased(db, rows)
	resetSentDeletes(db)
	return len(rows), nil
}

func forgetLocalCopy(db *cache.DB, v *vfs.VFS, id int64) {
	db.RestoreDeletes([]int64{id})
	uncacheNode(v, id)
}

func uncacheNode(v *vfs.VFS, id int64) {
	if v == nil {
		return
	}
	if node := v.NodeByID(id); node != nil {
		node.Mu.Lock()
		node.Cached = false
		node.Mu.Unlock()
	}
}
