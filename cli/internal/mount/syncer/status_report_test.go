package syncer

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"pigcloud/internal/api"
	"pigcloud/internal/config"
	"pigcloud/internal/mount/cache"
	"pigcloud/internal/mount/vfs"
)

func pollerAgainst(t *testing.T, status int, body string) (*Poller, *cache.DB, *vfs.VFS) {
	t.Helper()
	db, err := cache.Open(t.TempDir())
	if err != nil {
		t.Fatalf("open cache: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	config.Get().Endpoint = srv.URL
	config.Get().APIKey = "test"
	client := api.NewClient()
	v := vfs.New("", db, nil, nil, client, nil, nil, nil, nil, nil)
	v.Root.Loaded = true
	return NewPoller(v, client, db, time.Minute), db, v
}

func TestPollReportsASignInRefusalAsSuch(t *testing.T) {
	p, _, _ := pollerAgainst(t, http.StatusUnauthorized, `{"success":false,"message":"unauthorized"}`)

	p.poll(context.Background())

	if p.IsOnline() {
		t.Fatal("poller online after a refused poll")
	}
	if got := p.OfflineReason(); got != OfflineAuthRefused {
		t.Fatalf("offline reason = %q, want %q", got, OfflineAuthRefused)
	}
}

func TestLastSyncedHoldsWhileDeletesAreHeldOrTheFolderIsLost(t *testing.T) {
	p, db, v := pollerAgainst(t, http.StatusOK, `{"success":true,"entries":[]}`)
	syncDir := t.TempDir()
	d := NewDownloader(syncDir, "", v, nil, db, &sync.Map{})
	lost := ""
	p.SetLocalDelete(func(string) {})
	p.SetSyncChecks(SyncChecks{RootLost: func() string { return lost }, LocalBusy: func() bool { return false }, Awaiting: d.Awaiting})

	db.SetMassDeleteHeld("watcher", []int64{7, 8, 9})
	p.poll(context.Background())
	if !p.IsOnline() {
		t.Fatal("poll failed against an empty listing")
	}
	if got := p.LastSynced(); !got.IsZero() {
		t.Fatalf("last_synced_at advanced to %v with three deletes held and an empty queue", got)
	}

	db.SetMassDeleteHeld("watcher", nil)
	lost = "folder unmounted"
	p.poll(context.Background())
	if got := p.LastSynced(); !got.IsZero() {
		t.Fatalf("last_synced_at advanced to %v while the local folder is lost", got)
	}

	lost = ""
	p.poll(context.Background())
	if p.LastSynced().IsZero() {
		t.Fatal("last_synced_at never advanced once nothing was held")
	}
}

func TestUploadRunningWhileMarkedConflictedStaysInFlight(t *testing.T) {
	w, db, id, entry := newUploadFixture(t)
	started, release := make(chan struct{}), make(chan struct{})
	w.upload = func(context.Context, *cache.WritebackEntry) (uploadedContent, error) {
		close(started)
		<-release
		return uploadedContent{}, context.Canceled
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.runEntry(context.Background(), entry)
	}()
	<-started
	if err := db.SetSyncStatus(id, cache.StatusConflict, "remote changed while local edits pending"); err != nil {
		t.Fatalf("mark conflict: %v", err)
	}
	if entries, uploads := w.InFlight(); entries != 1 || uploads != 1 {
		t.Fatalf("in flight = %d entries, %d uploads while the upload runs; want 1/1", entries, uploads)
	}
	close(release)
	<-done
	if entries, uploads := w.InFlight(); entries != 0 || uploads != 0 {
		t.Fatalf("in flight = %d/%d after the upload returned; want 0/0", entries, uploads)
	}
}
