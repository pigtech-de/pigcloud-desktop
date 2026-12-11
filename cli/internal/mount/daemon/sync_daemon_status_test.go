package daemon

import (
	"bytes"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"pigcloud/internal/mount"
	"pigcloud/internal/mount/cache"
	"pigcloud/internal/mount/syncer"
	"pigcloud/internal/mount/vfs"
)

func statusFixture(t *testing.T) (*SyncDaemon, *cache.DB) {
	t.Helper()
	db, err := cache.Open(t.TempDir())
	if err != nil {
		t.Fatalf("open cache: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	syncDir := t.TempDir()
	v := vfs.New("", db, nil, nil, nil, nil, nil, nil, nil, nil)
	sd := &SyncDaemon{
		cacheDB:    db,
		vfs:        v,
		poller:     syncer.NewPoller(v, nil, db, time.Minute),
		writeback:  syncer.NewWritebackProcessor(v, nil, db, nil, syncDir),
		downloader: syncer.NewDownloader(syncDir, "", v, nil, db, &sync.Map{}),
		root:       syncer.OpenSyncRoot(syncDir, db),
		startedAt:  time.Now(),
	}
	return sd, db
}

func readStatus(t *testing.T, sd *SyncDaemon) mount.DaemonResponse {
	t.Helper()
	var buf bytes.Buffer
	sd.handleStatus(json.NewEncoder(&buf))
	var resp mount.DaemonResponse
	if err := json.Unmarshal(buf.Bytes(), &resp); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	return resp
}

func addFile(t *testing.T, db *cache.DB, name string, status cache.SyncStatus, queued bool) int64 {
	t.Helper()
	id, err := db.UpsertInode(&cache.Inode{
		RemotePath: name, DisplayName: name, Size: 40, Mtime: time.Now().Unix(), Dirty: true, SyncStatus: status,
	})
	if err != nil {
		t.Fatalf("upsert %s: %v", name, err)
	}
	if queued {
		if err := db.EnqueueWriteback(id, "upload", name, ""); err != nil {
			t.Fatalf("enqueue %s: %v", name, err)
		}
	}
	return id
}

func TestStatusDoesNotReportAStrandedClaimAsInFlight(t *testing.T) {
	sd, db := statusFixture(t)
	addFile(t, db, "clip.mov", cache.StatusPending, true)
	if claimed, err := db.DequeueWriteback(10, 0); err != nil || len(claimed) != 1 {
		t.Fatalf("claim = %d rows (err %v), want 1", len(claimed), err)
	}

	resp := readStatus(t, sd)
	if resp.StatusVersion != statusVersion {
		t.Fatalf("status_version = %d, want %d", resp.StatusVersion, statusVersion)
	}
	if resp.UploadsInFlight != 0 || resp.BatchTotal != 0 || resp.BatchBytesLeft != 0 {
		t.Fatalf("in_flight=%d batch=%d bytes=%d for a claim nothing runs, want 0/0/0", resp.UploadsInFlight, resp.BatchTotal, resp.BatchBytesLeft)
	}
}

func TestStatusDoesNotCountAConflictWithoutUploadAsQueued(t *testing.T) {
	sd, db := statusFixture(t)
	addFile(t, db, "plain.txt", cache.StatusConflict, false)
	addFile(t, db, "held.txt", cache.StatusConflict, true)

	resp := readStatus(t, sd)
	if resp.Conflicts != 2 || resp.ConflictsQueued != 1 {
		t.Fatalf("conflicts=%d queued=%d, want 2/1", resp.Conflicts, resp.ConflictsQueued)
	}
	if resp.PendingCount != 1 || resp.UploadsWaiting != 0 || resp.UploadsInFlight != 0 || resp.BatchTotal != 0 {
		t.Fatalf("pending=%d waiting=%d in_flight=%d batch=%d, want 1/0/0/0", resp.PendingCount, resp.UploadsWaiting, resp.UploadsInFlight, resp.BatchTotal)
	}
}
