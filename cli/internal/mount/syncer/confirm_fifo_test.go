//go:build !windows

package syncer

import (
	"context"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestAFifoInTheSyncFolderDoesNotKeepTheConfirmPassOpen(t *testing.T) {
	p := newGatedPair(t)
	fifo := filepath.Join(p.syncDir, "pipe")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Skip("mkfifo:", err)
	}
	w, err := NewWatcher(p.syncDir, "", p.db, nil, nil, nil, &sync.Map{})
	if err != nil {
		t.Fatal(err)
	}
	w.SetSyncRoot(p.w.root)
	if err := w.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(w.Stop)
	if err := p.w.root.Confirm(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*watchDebounce+3*time.Second)
	defer cancel()
	if _, err := w.ConfirmPass(ctx); err != nil {
		t.Fatalf("the confirm pass did not end with a FIFO in the folder: %v", err)
	}
}
