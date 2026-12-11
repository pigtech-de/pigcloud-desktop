package cache

import (
	"encoding/json"
	"time"
)

const StatusHeld = "held"

func idList(ids []int64) string {
	if len(ids) == 0 {
		return "[]"
	}
	data, _ := json.Marshal(ids)
	return string(data)
}

func (d *DB) WritebackClaimed(id int64) bool {
	var status string
	err := d.db.QueryRow("SELECT status FROM writeback_queue WHERE id = ?", id).Scan(&status)
	return err == nil && status == "in_progress"
}

func (d *DB) ParkWriteback(id int64, lastError string, notBefore int64) bool {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	res, err := d.db.Exec("UPDATE writeback_queue SET status = 'pending', last_error = ?, enqueued_at = ? WHERE id = ? AND status = 'in_progress'",
		lastError, notBefore, id)
	if err != nil {
		return false
	}
	n, _ := res.RowsAffected()
	return n > 0
}

func (d *DB) ReleaseClaim(id int64) error {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	_, err := d.db.Exec("UPDATE writeback_queue SET status = 'pending' WHERE id = ? AND status = 'in_progress'", id)
	return err
}

func (d *DB) HoldDeletes(released []int64) error {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	_, err := d.db.Exec(`UPDATE writeback_queue SET status = 'held' WHERE action = 'delete' AND status IN ('pending', 'in_progress')
		AND id NOT IN (SELECT value FROM json_each(?))`, idList(released))
	return err
}

func (d *DB) HeldDeleteInodes() ([]int64, error) {
	rows, err := d.db.Query("SELECT inode_id FROM writeback_queue WHERE action = 'delete' AND status = 'held' ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (d *DB) ReleaseDeleteRows(inodeIDs []int64) (rowIDs, missing []int64, err error) {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	tx, err := d.db.Begin()
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback()
	now := time.Now().Unix()
	for _, inodeID := range inodeIDs {
		rows, err := tx.Query("SELECT id FROM writeback_queue WHERE inode_id = ? AND action = 'delete' AND status IN ('pending', 'in_progress', 'held')", inodeID)
		if err != nil {
			return nil, nil, err
		}
		var found []int64
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return nil, nil, err
			}
			found = append(found, id)
		}
		rows.Close()
		if len(found) == 0 {
			missing = append(missing, inodeID)
			continue
		}
		if _, err := tx.Exec("UPDATE writeback_queue SET status = 'pending', enqueued_at = ? WHERE inode_id = ? AND action = 'delete' AND status = 'held'", now, inodeID); err != nil {
			return nil, nil, err
		}
		rowIDs = append(rowIDs, found...)
	}
	return rowIDs, missing, tx.Commit()
}

func (d *DB) RestoreDeletes(inodeIDs []int64) error {
	if len(inodeIDs) == 0 {
		return nil
	}
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	ids := idList(inodeIDs)
	if _, err := tx.Exec(`DELETE FROM writeback_queue WHERE action = 'delete' AND status IN ('pending', 'in_progress', 'held')
		AND inode_id IN (SELECT value FROM json_each(?))`, ids); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE inodes SET local_hash = '', local_mtime = 0, download_baseline_hash = '', local_remote_etag = '',
		local_file_id = '', cached = 0, content_hash = '' WHERE id IN (SELECT value FROM json_each(?))`, ids); err != nil {
		return err
	}
	return tx.Commit()
}
