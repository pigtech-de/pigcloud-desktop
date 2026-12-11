package syncer

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"pigcloud/internal/api"
	"pigcloud/internal/crypto"
	"pigcloud/internal/e2ee"
	"pigcloud/internal/mount/cache"
	"pigcloud/internal/mount/mlog"
	"pigcloud/internal/mount/vfs"
)

const (
	debounceDelay = 2 * time.Second

	maxRetries = 3

	processBatchSize = 10

	parentWaitDelay = 10 * time.Second

	writebackParallel = 3
)

var errDeleteSuperseded = errors.New("local file exists again; its upload replaces the queued delete")

var errNotClaimed = errors.New("writeback row was cancelled or held while claimed")

var errFlushBusy = errors.New("flush timeout: a writeback batch was still in flight")

var errRenameCollision = errors.New("a remote item already uses the new name")

var errAuthRefused = errors.New("the server refused this device's sign-in; sign in again")

const authProbeInterval = 5 * time.Minute

func isAuthFailure(err error) bool {
	return errors.Is(err, errAuthRefused) || api.IsAuthFailure(err)
}

func (w *WritebackProcessor) execute(ctx context.Context, command string, opts map[string]string) (*api.Response, error) {
	resp, err := w.client.Execute(ctx, command, opts)
	if err == nil && resp != nil && resp.StatusCode == http.StatusUnauthorized {
		return resp, errAuthRefused
	}
	return resp, err
}

type AuthPause struct {
	mu    sync.Mutex
	until time.Time
}

func (a *AuthPause) Held() bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return !a.until.IsZero()
}

func (a *AuthPause) admit(now time.Time) bool {
	if a == nil {
		return true
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.until.IsZero() {
		return true
	}
	if now.Before(a.until) {
		return false
	}
	a.until = now.Add(authProbeInterval)
	return true
}

func (a *AuthPause) trip() time.Time {
	if a == nil {
		return time.Time{}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.until = time.Now().Add(authProbeInterval)
	return a.until
}

func (a *AuthPause) Accepted() { a.clear() }

func (a *AuthPause) clear() {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.until = time.Time{}
}

const (
	deleteQuietWindow   = 10 * time.Second
	deleteWaitCap       = time.Minute
	deleteRateWindow    = 24 * time.Hour
	releasedDeletesMeta = "released_deletes"
	sentDeletesMeta     = "sent_deletes"
)

type deleteGate struct {
	open     bool
	hold     bool
	released map[int64]bool
}

func (g deleteGate) holds(entry *cache.WritebackEntry) bool {
	return entry.Action == "delete" && !g.open && !g.released[entry.ID]
}

func isDelete(e *cache.WritebackEntry) bool { return e.Action == "delete" }

func (w *WritebackProcessor) deleteGate(entries []*cache.WritebackEntry) deleteGate {
	w.gateMu.Lock()
	primed := w.primed
	w.primed = true
	w.gateMu.Unlock()
	if primed && !slices.ContainsFunc(entries, isDelete) && !w.HoldError() {
		return deleteGate{open: true}
	}
	released := releasedRows(w.cacheDB)
	rows, err := w.cacheDB.PendingDeletes()
	if err != nil {
		w.setHoldErr(err)
		return deleteGate{released: released}
	}
	live := map[int64]bool{}
	var held, fresh []*cache.WritebackEntry
	var newest int64
	waiting := false
	for _, row := range rows {
		live[row.ID] = true
		switch {
		case row.Status == cache.StatusHeld:
			held = append(held, row)
		case !released[row.ID]:
			fresh = append(fresh, row)
			newest = max(newest, row.ID)
			waiting = waiting || row.Attempts == 0
		}
	}
	pruneReleased(w.cacheDB, live)
	now := w.now()
	w.gateMu.Lock()
	if newest > w.newestDelete {
		w.newestDelete, w.lastDeleteQueued = newest, now
	}
	if !waiting {
		w.firstWaiting = time.Time{}
	} else if w.firstWaiting.IsZero() {
		w.firstWaiting = now
	}
	quiet := now.Sub(w.lastDeleteQueued) >= deleteQuietWindow || now.Sub(w.firstWaiting) >= deleteWaitCap
	w.gateMu.Unlock()
	if len(held) > 0 || (len(fresh) > 0 && w.root.ConfirmPassPending()) {
		return w.holdDeletes(released, 0)
	}
	if len(fresh) == 0 {
		return w.openGate(released)
	}
	if !quiet {
		w.setHoldErr(nil)
		return deleteGate{released: released}
	}
	files := w.deleteFiles(fresh)
	sent := sentDeletes(w.cacheDB, now)
	if total, err := w.cacheDB.CountLocalFiles(); err == nil && !massDeleteOf(files+sent, total+sent) {
		return w.openGate(released)
	}
	return w.holdDeletes(released, files+sent)
}

func (w *WritebackProcessor) openGate(released map[int64]bool) deleteGate {
	w.gateMu.Lock()
	w.firstWaiting = time.Time{}
	w.gateMu.Unlock()
	return w.publishHeld(deleteGate{open: true, released: released})
}

func (w *WritebackProcessor) holdDeletes(released map[int64]bool, files int) deleteGate {
	if err := w.cacheDB.HoldDeletes(slices.Collect(maps.Keys(released))); err != nil {
		w.setHoldErr(err)
		return deleteGate{released: released}
	}
	gate := w.publishHeld(deleteGate{hold: true, released: released})
	if files > 0 {
		mlog.Warnf("writeback: holding %d queued deletes (%d files within %s) until they are released", w.cacheDB.MassDeleteHeld(), files, deleteRateWindow)
	}
	return gate
}

func (w *WritebackProcessor) publishHeld(gate deleteGate) deleteGate {
	ids, err := w.cacheDB.HeldDeleteInodes()
	if err != nil {
		w.setHoldErr(err)
		return deleteGate{hold: gate.hold, released: gate.released}
	}
	w.cacheDB.SetMassDeleteHeld("writeback", ids)
	w.setHoldErr(nil)
	return gate
}

func (w *WritebackProcessor) setHoldErr(err error) {
	w.gateMu.Lock()
	defer w.gateMu.Unlock()
	if err != nil && w.holdErr == nil {
		mlog.Errorf("writeback: the delete hold could not be read or stored, deletes stay paused: %s", mlog.Cause(err))
	}
	w.holdErr = err
}

func (w *WritebackProcessor) HoldError() bool {
	w.gateMu.Lock()
	defer w.gateMu.Unlock()
	return w.holdErr != nil
}

func (w *WritebackProcessor) FinishConfirmPass(token string) error {
	w.batchMu.Lock()
	defer w.batchMu.Unlock()
	if err := w.cacheDB.HoldDeletes(slices.Collect(maps.Keys(releasedRows(w.cacheDB)))); err != nil {
		w.setHoldErr(err)
		return err
	}
	w.publishHeld(deleteGate{})
	if w.root.Lost() != "" {
		return errRootLost
	}
	return w.root.EndConfirmPass(token)
}

func (w *WritebackProcessor) deleteFiles(rows []*cache.WritebackEntry) int {
	files := map[int64]bool{}
	for _, row := range rows {
		in, _ := w.cacheDB.GetInode(row.InodeID)
		if in == nil || !in.IsDir {
			files[row.InodeID] = true
			continue
		}
		under, _ := w.cacheDB.InodesUnder(row.RemotePath)
		for _, child := range under {
			if !child.IsDir {
				files[child.ID] = true
			}
		}
	}
	return len(files)
}

func (w *WritebackProcessor) primeGate() {
	w.gateMu.Lock()
	primed := w.primed
	w.gateMu.Unlock()
	if !primed {
		w.deleteGate(nil)
	}
}

func (w *WritebackProcessor) parkDelete(entry *cache.WritebackEntry) {
	w.cacheDB.ParkWriteback(entry.ID, "waiting until deletes settle", time.Now().Add(deleteQuietWindow).Unix())
}

var gateMetaMu sync.Mutex

func readIDs(db *cache.DB, key string) map[int64]bool {
	var ids []int64
	json.Unmarshal([]byte(db.GetMeta(key)), &ids)
	set := make(map[int64]bool, len(ids))
	for _, id := range ids {
		set[id] = true
	}
	return set
}

func storeIDs(db *cache.DB, key string, set map[int64]bool) {
	ids := slices.Sorted(maps.Keys(set))
	data, _ := json.Marshal(ids)
	db.SetMeta(key, string(data))
}

func releasedRows(db *cache.DB) map[int64]bool {
	gateMetaMu.Lock()
	defer gateMetaMu.Unlock()
	return readIDs(db, releasedDeletesMeta)
}

func pruneReleased(db *cache.DB, live map[int64]bool) {
	gateMetaMu.Lock()
	defer gateMetaMu.Unlock()
	released := readIDs(db, releasedDeletesMeta)
	n := len(released)
	maps.DeleteFunc(released, func(id int64, _ bool) bool { return !live[id] })
	if len(released) != n {
		storeIDs(db, releasedDeletesMeta, released)
	}
}

func markRowsReleased(db *cache.DB, rowIDs []int64) {
	gateMetaMu.Lock()
	defer gateMetaMu.Unlock()
	released := readIDs(db, releasedDeletesMeta)
	for _, id := range rowIDs {
		released[id] = true
	}
	storeIDs(db, releasedDeletesMeta, released)
}

func forgetReleased(db *cache.DB, rowID int64) bool {
	gateMetaMu.Lock()
	defer gateMetaMu.Unlock()
	released := readIDs(db, releasedDeletesMeta)
	if !released[rowID] {
		return false
	}
	delete(released, rowID)
	storeIDs(db, releasedDeletesMeta, released)
	return true
}

type sentDelete struct {
	At    int64 `json:"t"`
	Files int   `json:"n"`
}

func sentWithin(db *cache.DB, now time.Time) []sentDelete {
	var sent []sentDelete
	json.Unmarshal([]byte(db.GetMeta(sentDeletesMeta)), &sent)
	cutoff := now.Add(-deleteRateWindow).Unix()
	return slices.DeleteFunc(sent, func(s sentDelete) bool { return s.At <= cutoff })
}

func sentDeletes(db *cache.DB, now time.Time) int {
	gateMetaMu.Lock()
	defer gateMetaMu.Unlock()
	total := 0
	for _, s := range sentWithin(db, now) {
		total += s.Files
	}
	return total
}

func recordSentDeletes(db *cache.DB, now time.Time, files int) {
	gateMetaMu.Lock()
	defer gateMetaMu.Unlock()
	data, _ := json.Marshal(append(sentWithin(db, now), sentDelete{At: now.Unix(), Files: files}))
	db.SetMeta(sentDeletesMeta, string(data))
}

func resetSentDeletes(db *cache.DB) {
	gateMetaMu.Lock()
	defer gateMetaMu.Unlock()
	db.SetMeta(sentDeletesMeta, "[]")
}

type authBatch struct {
	pause   *AuthPause
	probing bool
	mu      sync.Mutex
	spent   bool
}

func newAuthBatch(pause *AuthPause) *authBatch {
	return &authBatch{pause: pause, probing: pause.Held()}
}

func (b *authBatch) skip() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.pause.Held() || (b.probing && !b.spent) {
		b.spent = true
		return false
	}
	return true
}

type WritebackProcessor struct {
	vfs      *vfs.VFS
	client   *api.Client
	cacheDB  *cache.DB
	store    *cache.Store
	syncDir  string
	activity ActivityFunc
	upload   func(context.Context, *cache.WritebackEntry) (uploadedContent, error)
	remove   func(context.Context, *cache.WritebackEntry) error
	now      func() time.Time
	auth     AuthPause
	root     *SyncRoot

	gateMu           sync.Mutex
	newestDelete     int64
	lastDeleteQueued time.Time
	firstWaiting     time.Time
	primed           bool
	holdErr          error
	batchMu          sync.Mutex

	inFlight  atomic.Int64
	uploading atomic.Int64

	cancel context.CancelFunc
	done   chan struct{}
}

func (w *WritebackProcessor) SetActivityCallback(fn ActivityFunc) {
	w.activity = fn
}

func (w *WritebackProcessor) AuthPause() *AuthPause { return &w.auth }

func NewWritebackProcessor(v *vfs.VFS, client *api.Client, cacheDB *cache.DB, store *cache.Store, syncDir string) *WritebackProcessor {
	return &WritebackProcessor{
		vfs:     v,
		client:  client,
		cacheDB: cacheDB,
		store:   store,
		syncDir: syncDir,
		now:     time.Now,
		root:    newSyncRoot(syncDir),
	}
}

func (w *WritebackProcessor) SetSyncRoot(r *SyncRoot) { w.root = r }

func (w *WritebackProcessor) localPath(remotePath string) (string, bool) {
	if w.syncDir == "" || remotePath == "" {
		return "", false
	}
	rel := remotePath
	if base := w.vfs.RemoteBase; base != "" {
		rel = strings.TrimPrefix(remotePath, base+"/")
	}
	p := filepath.Join(w.syncDir, filepath.FromSlash(rel))
	if !safeSyncPath(w.syncDir, p) {
		return "", false
	}
	return p, true
}

func (w *WritebackProcessor) Start() {
	if w.readOnly() {
		mlog.Infof("writeback: read-only mount, processor not started")
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	w.cancel = cancel
	w.done = make(chan struct{})
	go func() {
		defer close(w.done)
		w.loop(ctx)
	}()
}

func (w *WritebackProcessor) Stop() {
	if w.cancel != nil {
		w.cancel()
	}
	awaitLoopExit(w.done, "writeback")
}

func (w *WritebackProcessor) readOnly() bool {
	return w.cacheDB != nil && w.cacheDB.WritebackDisabled()
}

type FlushResult struct {
	Flushed  int
	Deferred int
	NextDue  time.Duration
}

func (w *WritebackProcessor) FlushAll(timeout time.Duration) (FlushResult, error) {
	if w.readOnly() {
		return FlushResult{}, cache.ErrReadOnlyMount
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	for !w.batchMu.TryLock() {
		select {
		case <-ctx.Done():
			return w.withDeferred(FlushResult{}), errFlushBusy
		case <-time.After(10 * time.Millisecond):
		}
	}
	defer w.batchMu.Unlock()

	var res FlushResult
	for {
		if !w.auth.admit(time.Now()) {
			break
		}
		w.primeGate()
		entries, err := w.cacheDB.DequeueWriteback(processBatchSize, 0)
		if err != nil {
			return w.withDeferred(res), err
		}
		if len(entries) == 0 {
			break
		}

		var held []*cache.WritebackEntry
		gate := w.deleteGate(entries)
		batch := newAuthBatch(&w.auth)
		for i, entry := range entries {
			if ctx.Err() != nil {
				w.requeue(entries[i:])
				w.requeue(held)
				return w.withDeferred(res), fmt.Errorf("flush timeout with entries remaining")
			}
			if gate.holds(entry) {
				if !gate.hold {
					w.parkDelete(entry)
				}
				continue
			}
			if w.heldByConflict(entry) || batch.skip() {
				held = append(held, entry)
				continue
			}
			if w.runEntry(ctx, entry) {
				res.Flushed++
			}
		}
		w.requeue(held)
		if len(held) == len(entries) {
			break
		}
	}
	res = w.withDeferred(res)
	if res.Deferred > 0 {
		mlog.Infof("writeback: flushed %d, %d deferred, next due in %s", res.Flushed, res.Deferred, res.NextDue.Round(time.Second))
	}
	return res, nil
}

func (w *WritebackProcessor) withDeferred(res FlushResult) FlushResult {
	if w.cacheDB == nil {
		return res
	}
	horizon := time.Now().Unix() + 1
	count, next, err := w.cacheDB.DeferredWritebackCount(horizon)
	if err != nil {
		return res
	}
	res.Deferred = count
	if next > horizon {
		res.NextDue = time.Duration(next-horizon) * time.Second
	}
	return res
}

func (w *WritebackProcessor) heldByConflict(entry *cache.WritebackEntry) bool {
	if entry.Action != "upload" {
		return false
	}
	inode, err := w.cacheDB.GetInode(entry.InodeID)
	return err == nil && inode != nil && inode.SyncStatus == cache.StatusConflict
}

func (w *WritebackProcessor) requeue(entries []*cache.WritebackEntry) {
	for _, e := range entries {
		w.cacheDB.ReleaseClaim(e.ID)
	}
}

func (w *WritebackProcessor) loop(ctx context.Context) {
	defer mlog.RecoverPanic("writeback")

	ticker := time.NewTicker(debounceDelay)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			w.processBatch(ctx)
		}
	}
}

func (w *WritebackProcessor) processBatch(ctx context.Context) {
	if !w.auth.admit(time.Now()) {
		return
	}
	if !w.batchMu.TryLock() {
		return
	}
	defer w.batchMu.Unlock()
	w.primeGate()
	claimBefore := time.Now().Add(-debounceDelay).Unix()
	entries, err := w.cacheDB.DequeueWriteback(processBatchSize, claimBefore)
	if err != nil || len(entries) == 0 {
		return
	}

	var mu sync.Mutex
	var held []*cache.WritebackEntry
	var wg sync.WaitGroup
	gate := w.deleteGate(entries)
	batch := newAuthBatch(&w.auth)
	sem := make(chan struct{}, writebackParallel)
	for _, group := range groupWriteback(entries) {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			w.requeue(group)
			continue
		}
		wg.Go(func() {
			defer func() { <-sem }()
			for i, entry := range group {
				if ctx.Err() != nil {
					w.requeue(group[i:])
					return
				}
				if gate.holds(entry) {
					if !gate.hold {
						w.parkDelete(entry)
					}
					continue
				}
				if w.heldByConflict(entry) || batch.skip() {
					mu.Lock()
					held = append(held, entry)
					mu.Unlock()
					continue
				}
				w.runEntry(ctx, entry)
			}
		})
	}
	wg.Wait()
	w.requeue(held)
}

func (w *WritebackProcessor) runEntry(ctx context.Context, entry *cache.WritebackEntry) bool {
	w.inFlight.Add(1)
	defer w.inFlight.Add(-1)
	if entry.Action == "upload" {
		w.uploading.Add(1)
		defer w.uploading.Add(-1)
	}
	return w.processEntry(ctx, entry)
}

func (w *WritebackProcessor) InFlight() (entries, uploads int) {
	return int(w.inFlight.Load()), int(w.uploading.Load())
}

func (w *WritebackProcessor) processEntry(ctx context.Context, entry *cache.WritebackEntry) bool {
	var preNode *vfs.Node
	var preGen uint64
	if entry.Action == "upload" {
		if n := w.vfs.NodeByID(entry.InodeID); n != nil {
			n.Mu.RLock()
			preNode = n
			preGen = n.WriteGen
			n.Mu.RUnlock()
		}
	}

	var uploadBytes int64
	if entry.Action == "upload" {
		if inode, gerr := w.cacheDB.GetInode(entry.InodeID); gerr == nil && inode != nil {
			uploadBytes = inode.Size
		}
	}

	if reason := w.root.Lost(); reason != "" {
		w.cacheDB.ParkWriteback(entry.ID, reason, time.Now().Add(parentWaitDelay).Unix())
		return false
	}

	var err error
	var uploaded uploadedContent
	switch entry.Action {
	case "upload":
		upload := w.upload
		if upload == nil {
			upload = w.processUpload
		}
		uploaded, err = upload(ctx, entry)
	case "mkdir":
		err = w.processMkdir(ctx, entry)
	case "delete":
		if released := releasedRows(w.cacheDB); !released[entry.ID] && w.root.ConfirmPassPending() {
			if !w.holdDeletes(released, 0).hold {
				w.parkDelete(entry)
			}
			return false
		}
		files := w.deleteFiles([]*cache.WritebackEntry{entry})
		if err = w.deleteSuperseded(entry); err == nil {
			remove := w.remove
			if remove == nil {
				remove = w.processDelete
			}
			err = remove(ctx, entry)
		}
		if errors.Is(err, errNotClaimed) {
			return false
		}
		if err == nil || errors.Is(err, errDeleteSuperseded) {
			if !forgetReleased(w.cacheDB, entry.ID) && err == nil {
				recordSentDeletes(w.cacheDB, w.now(), files)
			}
		}
	case "rename":
		err = w.processRename(ctx, entry)
	default:
		err = fmt.Errorf("unknown action: %s", entry.Action)
	}

	if errors.Is(err, errDeleteSuperseded) {
		w.cacheDB.DeleteWriteback(entry.ID)
		return true
	}
	if err != nil && ctx.Err() != nil {
		w.cacheDB.ReleaseClaim(entry.ID)
		return false
	}
	if errors.Is(err, vfs.ErrParentPending) {
		w.cacheDB.DeferWriteback(entry.ID, err.Error(), entry.Attempts, time.Now().Add(parentWaitDelay).Unix())
		return false
	}
	if isAuthFailure(err) {
		w.auth.trip()
		mlog.Errorf("writeback: %v; transfers paused, %s stays queued", errAuthRefused, entry.RemotePath)
		w.cacheDB.SetSyncStatus(entry.InodeID, cache.StatusPending, errAuthRefused.Error())
		w.cacheDB.DeferWriteback(entry.ID, errAuthRefused.Error(), entry.Attempts, time.Now().Unix())
		return false
	}
	if err == nil {
		w.auth.clear()
	}
	if err != nil {
		attempts := entry.Attempts + 1
		if entry.Action == "upload" {
			if prev, _ := w.cacheDB.GetSyncFailure(entry.InodeID, cache.FailureUpload); prev != nil && prev.Attempts >= attempts {
				attempts = prev.Attempts + 1
			}
		}
		if (attempts >= maxRetries || isPermanent(err)) && entry.Action == "rename" {
			w.abandonRename(entry, err)
			return false
		}
		if attempts >= maxRetries || isPermanent(err) {
			w.cacheDB.UpdateWriteback(entry.ID, "failed", err.Error(), attempts)
			w.cacheDB.SetSyncStatus(entry.InodeID, cache.StatusFailed, err.Error())
			if entry.Action == "upload" {
				f := &cache.SyncFailure{
					InodeID:   entry.InodeID,
					Kind:      cache.FailureUpload,
					Permanent: isPermanent(err),
					Attempts:  attempts,
					LastError: err.Error(),
				}
				if !f.Permanent {
					f.NextRetryAt = time.Now().Add(writebackRetryDelay(err, attempts)).Unix()
				}
				w.cacheDB.RecordSyncFailure(f)
			}
			if node := w.vfs.NodeByID(entry.InodeID); node != nil {
				node.Mu.Lock()
				node.SyncStatus = cache.StatusFailed
				node.StatusReason = err.Error()
				node.Mu.Unlock()
			}
			w.emitUpload(entry, uploadBytes, err)
		} else {
			delay := writebackRetryDelay(err, attempts)
			if api.IsRateLimited(err) {
				mlog.Warnf("writeback: rate limited on inode %d, next attempt in %v (attempt %d)", entry.InodeID, delay, attempts)
			}
			w.cacheDB.SetSyncStatus(entry.InodeID, cache.StatusPending, err.Error())
			w.cacheDB.DeferWriteback(entry.ID, err.Error(), attempts, time.Now().Add(delay).Unix())
		}
		return false
	}

	w.cacheDB.DeleteWriteback(entry.ID)
	if entry.Action == "upload" {
		w.cacheDB.ClearSyncFailure(entry.InodeID, cache.FailureUpload)
		if uploaded.nodeID != "" {
			w.cacheDB.SetInodeNodeID(entry.InodeID, uploaded.nodeID)
			if preNode != nil {
				preNode.Mu.Lock()
				preNode.NodeID = uploaded.nodeID
				preNode.Mu.Unlock()
			}
		}
		w.recordUploaded(entry, uploaded.digest, uploaded.etag)
	}
	if entry.Action == "delete" {
		w.finishDelete(entry)
		return true
	}
	if entry.Action == "rename" {
		w.cacheDB.SetSyncStatus(entry.InodeID, cache.StatusSynced, "")
		return true
	}
	w.emitUpload(entry, uploadBytes, nil)
	localChanged, localMissing := false, false
	if entry.Action == "upload" && w.syncDir != "" {
		localPath, safe := w.localPath(entry.RemotePath)
		if !safe {
			localChanged = true
		} else {
			digest, readErr := hashLocalFile(localPath)
			localChanged = readErr != nil || digest != uploaded.digest
			localMissing = os.IsNotExist(readErr)
		}
	}

	if preNode != nil {
		preNode.Mu.Lock()
		preNode.Etag = uploaded.etag
		if preNode.WriteGen != preGen || localChanged {
			rp := preNode.RemotePath
			preNode.Dirty = true
			preNode.SyncStatus = cache.StatusPending
			preNode.StatusReason = ""
			preNode.Mu.Unlock()
			w.cacheDB.MarkDirty(entry.InodeID)
			nextAction := "upload"
			if localMissing {
				nextAction = "delete"
			}
			if err := w.cacheDB.EnqueueWriteback(entry.InodeID, nextAction, rp, ""); err != nil {
				mlog.Errorf("writeback re-enqueue failed (inode %d): %s", entry.InodeID, mlog.Cause(err))
				w.cacheDB.SetSyncStatus(entry.InodeID, cache.StatusPending, "re-enqueue failed")
				preNode.Mu.Lock()
				preNode.Dirty = true
				preNode.SyncStatus = cache.StatusPending
				preNode.StatusReason = "re-enqueue failed"
				preNode.Mu.Unlock()
			}
			return true
		}
		preNode.Dirty = false
		preNode.SyncStatus = cache.StatusSynced
		preNode.StatusReason = ""
		preNode.Data = nil
		preNode.Mu.Unlock()
	}

	if localChanged {
		w.cacheDB.MarkDirty(entry.InodeID)
		nextAction := "upload"
		if localMissing {
			nextAction = "delete"
		}
		if err := w.cacheDB.EnqueueWriteback(entry.InodeID, nextAction, entry.RemotePath, ""); err != nil {
			w.cacheDB.SetSyncStatus(entry.InodeID, cache.StatusPending, "re-enqueue failed")
		}
		return true
	}
	w.cacheDB.MarkSynced(entry.InodeID, uploaded.etag)
	return true
}

func (w *WritebackProcessor) recordUploaded(entry *cache.WritebackEntry, digest string, confirmedEtag ...string) {
	if digest == "" {
		return
	}
	var mtime int64
	if lp, ok := w.localPath(entry.RemotePath); ok {
		if fi, err := os.Stat(lp); err == nil {
			mtime = fi.ModTime().Unix()
			w.cacheDB.SetLocalFileID(entry.InodeID, recordedSignature(fi, time.Now()))
		}
	}
	if len(confirmedEtag) > 0 {
		w.cacheDB.SetRemoteVersion(entry.InodeID, confirmedEtag[0])
		w.cacheDB.SetLocalContentForVersion(entry.InodeID, digest, mtime, confirmedEtag[0])
	} else {
		w.cacheDB.SetLocalContent(entry.InodeID, digest, mtime)
	}
}

func (w *WritebackProcessor) emitUpload(entry *cache.WritebackEntry, bytes int64, err error) {
	if w.activity == nil || entry.Action != "upload" {
		return
	}
	w.activity(entry.RemotePath, "upload", bytes, err)
}

func writeTempPlaintext(data []byte) (string, func(), error) {
	tmp, err := os.CreateTemp("", "pigcloud-mount-ul-*")
	if err != nil {
		return "", nil, fmt.Errorf("create temp file: %w", err)
	}
	name := tmp.Name()
	cleanup := func() { os.Remove(name) }
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		cleanup()
		return "", nil, fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("close temp file: %w", err)
	}
	return name, cleanup, nil
}

func (w *WritebackProcessor) streamStoreToTemp(hash string) (string, func(), error) {
	tmp, err := os.CreateTemp("", "pigcloud-mount-ul-*")
	if err != nil {
		return "", nil, fmt.Errorf("create temp file: %w", err)
	}
	name := tmp.Name()
	cleanup := func() { os.Remove(name) }
	if _, err := w.store.WriteTo(hash, tmp); err != nil {
		tmp.Close()
		cleanup()
		return "", nil, err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("close temp file: %w", err)
	}
	return name, cleanup, nil
}

func (w *WritebackProcessor) processUpload(ctx context.Context, entry *cache.WritebackEntry) (uploadedContent, error) {
	if w.syncDir != "" {
		if _, safe := w.localPath(entry.RemotePath); !safe {
			return uploadedContent{}, permanent(fmt.Errorf("upload path leaves the selected sync folder through a link"))
		}
	}
	var name, remotePath, contentHash string
	var virtualBuf []byte

	node := w.vfs.NodeByID(entry.InodeID)
	if node != nil {
		node.Mu.RLock()
		name = node.Name
		remotePath = node.RemotePath
		if w.syncDir == "" {
			if node.Data != nil {
				virtualBuf = node.Data
			} else if node.Cached && node.ContentHash != "" {
				contentHash = node.ContentHash
			}
		}
		node.Mu.RUnlock()
	}

	if virtualBuf == nil && contentHash == "" {
		inode, err := w.cacheDB.GetInode(entry.InodeID)
		if err != nil || inode == nil {
			return uploadedContent{}, fmt.Errorf("inode %d not found", entry.InodeID)
		}
		if name == "" {
			name = inode.DisplayName
		}
		if remotePath == "" {
			remotePath = inode.RemotePath
		}
		contentHash = inode.ContentHash
	}

	var plainPath string
	livePlaintext := false
	var cleanup func()
	defer func() {
		if cleanup != nil {
			cleanup()
		}
	}()

	if virtualBuf != nil {
		p, cl, err := writeTempPlaintext(virtualBuf)
		if err != nil {
			return uploadedContent{}, err
		}
		plainPath, cleanup = p, cl
	}

	if plainPath == "" && contentHash != "" {
		p, cl, err := w.streamStoreToTemp(contentHash)
		if err != nil {
			if w.syncDir == "" {
				return uploadedContent{}, fmt.Errorf("read cache: %w", err)
			}
		} else {
			plainPath, cleanup = p, cl
		}
	}

	if plainPath == "" {
		if lp, ok := w.localPath(remotePath); ok {
			if _, err := os.Stat(lp); err == nil {
				plainPath = lp
				livePlaintext = true
			}
		}
	}

	if plainPath == "" {
		return uploadedContent{}, fmt.Errorf("no content to upload")
	}

	ident, err := w.resolveIdentity(ctx, entry, remotePath, false)
	if err != nil {
		return uploadedContent{}, err
	}

	dataKey, err := crypto.GenerateDataKey()
	if err != nil {
		return uploadedContent{}, fmt.Errorf("generate data key: %w", err)
	}

	tmpEncFile, err := os.CreateTemp("", "pigcloud-mount-enc-*")
	if err != nil {
		return uploadedContent{}, fmt.Errorf("create encrypted temp file: %w", err)
	}
	tmpEncPath := tmpEncFile.Name()
	tmpEncFile.Close()
	defer os.Remove(tmpEncPath)

	if livePlaintext && !safeSyncPath(w.syncDir, plainPath) {
		return uploadedContent{}, permanent(fmt.Errorf("upload path changed before encryption"))
	}
	encMeta, err := crypto.EncryptFile(plainPath, tmpEncPath, dataKey)
	if err != nil {
		return uploadedContent{}, fmt.Errorf("encrypt: %w", err)
	}

	sealedKey, err := crypto.SealDataKey(dataKey, w.vfs.PublicKey)
	if err != nil {
		return uploadedContent{}, fmt.Errorf("seal data key: %w", err)
	}

	metaJSON, err := encMeta.WireJSON()
	if err != nil {
		return uploadedContent{}, fmt.Errorf("marshal encryption meta: %w", err)
	}

	signPub := w.vfs.SigningPublicKey
	signPriv := w.vfs.SigningPrivateKey
	if signPub == nil || signPriv == nil {
		return uploadedContent{}, fmt.Errorf("signing keys unavailable; unlock with 'pc uk' and restart the mount")
	}
	encFile, err := os.Open(tmpEncPath)
	if err != nil {
		return uploadedContent{}, fmt.Errorf("open encrypted file for signing: %w", err)
	}
	sigEd, sigMldsa, signErr := crypto.SignFileBytes(encFile, signPriv)
	encFile.Close()
	if signErr != nil {
		return uploadedContent{}, fmt.Errorf("sign upload: %w", signErr)
	}

	if ident, err = w.sealIdentity(ident); err != nil {
		return uploadedContent{}, err
	}

	e2eeOpts := map[string]string{
		"sealed_key":         base64.StdEncoding.EncodeToString(sealedKey),
		"encryption_meta":    base64.StdEncoding.EncodeToString(metaJSON),
		"_original_name":     name,
		"signature_ed25519":  base64.StdEncoding.EncodeToString(sigEd),
		"signature_mldsa":    base64.StdEncoding.EncodeToString(sigMldsa),
		"signing_pk_ed25519": base64.StdEncoding.EncodeToString(signPub.Ed25519[:]),
		"signing_pk_mldsa":   base64.StdEncoding.EncodeToString(signPub.Mldsa),
	}

	if w.vfs.NameKey != nil {
		if h, err := crypto.ComputePlaintextHmac(encMeta.PlaintextSHA256, w.vfs.NameKey); err == nil {
			e2eeOpts["plaintext_hmac"] = h
		}
	}

	sealedName, err := crypto.SealDisplayName(name, w.vfs.PublicKey)
	if err == nil {
		e2eeOpts["e2ee_display_name"] = base64.StdEncoding.EncodeToString(sealedName)
	}
	pathToken, err := crypto.ComputePathToken(w.vfs.NameKey, remotePath)
	if err == nil {
		e2eeOpts["e2ee_path_token"] = fmt.Sprintf("%x", pathToken)
	}

	addPathTokens(e2eeOpts, remotePath, w.vfs.NameKey)
	e2eeOpts["e2ee_node_id"] = ident.nodeID
	e2eeOpts["e2ee_sealed_parent"] = ident.sealed

	identity, err := uploadIdentityKey(w.vfs.NameKey, cache.UploadKeyFromExtra(entry.ExtraJSON), remotePath, encMeta.PlaintextSHA256)
	if err != nil {
		return uploadedContent{}, permanent(err)
	}
	e2eeOpts["upload_idempotency_key"] = identity

	uploadDir := "/"
	if idx := strings.LastIndex(remotePath, "/"); idx >= 0 {
		uploadDir = "/" + remotePath[:idx]
	}
	resp, err := w.sendCreate(ctx, entry, remotePath, e2eeOpts, func(opts map[string]string) (*api.Response, error) {
		return w.client.Upload(ctx, tmpEncPath, uploadDir, nil, maps.Clone(opts))
	})
	if err != nil {
		if isPermanent(err) {
			return uploadedContent{}, err
		}
		return uploadedContent{}, classifyUploadError(err)
	}
	if resp == nil || !resp.Success {
		msg := "unknown error"
		if resp != nil && resp.Message != "" {
			msg = resp.Message
		}
		return uploadedContent{}, fmt.Errorf("upload rejected: %s", msg)
	}

	return confirmedUploadContent(resp, encMeta.PlaintextSHA256), nil
}

func classifyUploadError(err error) error {
	if api.IsPermanent(err) {
		return permanent(fmt.Errorf("upload: %w", err))
	}
	return fmt.Errorf("upload: %w", err)
}

func (w *WritebackProcessor) processMkdir(ctx context.Context, entry *cache.WritebackEntry) error {
	if active, err := w.cacheDB.HasActiveWriteback(entry.InodeID, "delete"); err != nil || active {
		return vfs.ErrParentPending
	}
	options := map[string]string{
		"source": "/" + entry.RemotePath,
	}
	addPathTokens(options, entry.RemotePath, w.vfs.NameKey)

	name := entry.RemotePath
	if idx := strings.LastIndex(entry.RemotePath, "/"); idx >= 0 {
		name = entry.RemotePath[idx+1:]
	}
	if sealedName, err := crypto.SealDisplayName(name, w.vfs.PublicKey); err == nil {
		options["e2ee_display_name"] = base64.StdEncoding.EncodeToString(sealedName)
	}
	if token, err := crypto.ComputePathToken(w.vfs.NameKey, entry.RemotePath); err == nil {
		options["e2ee_path_token"] = fmt.Sprintf("%x", token)
	}
	ident, err := w.createIdentity(ctx, entry, entry.RemotePath, false)
	if err != nil {
		return fmt.Errorf("mkdir: %w", err)
	}
	options["e2ee_node_id"] = ident.nodeID
	options["e2ee_sealed_parent"] = ident.sealed

	resp, err := w.sendCreate(ctx, entry, entry.RemotePath, options, func(opts map[string]string) (*api.Response, error) {
		return w.execute(ctx, "mk", opts)
	})
	if err != nil {
		return fmt.Errorf("mkdir: %w", err)
	}
	if !resp.Success && resp.ErrorCode == "path_exists" {
		if _, err := w.vfs.LookupNodeID(ctx, entry.RemotePath); err != nil {
			return fmt.Errorf("mkdir: folder exists but its id did not resolve: %w", err)
		}
		return nil
	}
	if !resp.Success {
		return fmt.Errorf("mkdir: %s", resp.Message)
	}
	w.cacheDB.SetInodeNodeID(entry.InodeID, options["e2ee_node_id"])
	return nil
}

type nodeIdentity struct {
	nodeID, parentID, sealed string
}

func (w *WritebackProcessor) resolveIdentity(ctx context.Context, entry *cache.WritebackEntry, remotePath string, remint bool) (nodeIdentity, error) {
	x := cache.ParseWritebackExtra(entry.ExtraJSON)
	nodeID := x.NodeID
	if remint {
		nodeID, x = "", cache.WritebackExtra{}
	} else if nodeID == "" {
		if inode, err := w.cacheDB.GetInode(entry.InodeID); err == nil && inode != nil {
			nodeID = inode.NodeID
			if nodeID == "" {
				nodeID = inode.PendingNodeID
			}
		}
	}
	if nodeID == "" {
		var err error
		if nodeID, err = cache.MintNodeID(); err != nil {
			return nodeIdentity{}, err
		}
		w.cacheDB.SetPendingNodeID(entry.InodeID, nodeID)
	}
	parentID, err := w.vfs.ResolveNodeID(ctx, cache.RemoteParentPath(remotePath))
	if errors.Is(err, vfs.ErrParentPending) || isPermanent(err) {
		return nodeIdentity{}, err
	}
	if err != nil {
		return nodeIdentity{}, fmt.Errorf("parent folder id unresolved, will retry: %w", err)
	}
	ident := nodeIdentity{nodeID: nodeID, parentID: parentID}
	if x.SealedParent != "" && x.NodeID == nodeID && x.ParentID == parentID {
		ident.sealed = x.SealedParent
	}
	return ident, nil
}

func (w *WritebackProcessor) sealIdentity(ident nodeIdentity) (nodeIdentity, error) {
	if ident.sealed != "" {
		return ident, nil
	}
	sealed, err := w.vfs.SealParentRef(ident.nodeID, ident.parentID)
	if err != nil {
		return nodeIdentity{}, err
	}
	ident.sealed = sealed
	return ident, nil
}

func (w *WritebackProcessor) createIdentity(ctx context.Context, entry *cache.WritebackEntry, remotePath string, remint bool) (nodeIdentity, error) {
	ident, err := w.resolveIdentity(ctx, entry, remotePath, remint)
	if err != nil {
		return nodeIdentity{}, err
	}
	return w.sealIdentity(ident)
}

func (w *WritebackProcessor) sendCreate(ctx context.Context, entry *cache.WritebackEntry, remotePath string, options map[string]string, send func(map[string]string) (*api.Response, error)) (*api.Response, error) {
	resp, err := e2ee.SendCreate(func() (*api.Response, error) { return send(options) }, func() error {
		ident, err := w.createIdentity(ctx, entry, remotePath, true)
		if err != nil {
			return err
		}
		options["e2ee_node_id"], options["e2ee_sealed_parent"] = ident.nodeID, ident.sealed
		x := cache.ParseWritebackExtra(entry.ExtraJSON)
		x.NodeID, x.ParentID, x.SealedParent = ident.nodeID, ident.parentID, ident.sealed
		entry.ExtraJSON = x.Marshal()
		return w.cacheDB.SetWritebackExtra(entry.ID, entry.ExtraJSON)
	})
	if api.HasErrorCode(resp, err, e2ee.CodeNodeIDTaken) {
		msg := "the server refused the item's id twice"
		if resp != nil && resp.Message != "" {
			msg = resp.Message
		} else if err != nil {
			msg = err.Error()
		}
		return resp, permanent(errors.New(msg))
	}
	return resp, err
}

func (w *WritebackProcessor) deleteSuperseded(entry *cache.WritebackEntry) error {
	if !w.cacheDB.WritebackClaimed(entry.ID) {
		return errNotClaimed
	}
	if inode, changed := w.localFileBack(entry); inode != nil {
		if !changed {
			return errDeleteSuperseded
		}
		if inode.SyncStatus != cache.StatusConflict {
			w.cacheDB.MarkDirty(inode.ID)
		}
		if err := w.cacheDB.EnqueueWriteback(inode.ID, "upload", entry.RemotePath, ""); err != nil {
			return err
		}
		return errDeleteSuperseded
	}
	if lp, ok := w.localPath(entry.RemotePath); ok && presentExactly(lp) {
		return errDeleteSuperseded
	}
	return nil
}

func presentExactly(lp string) bool {
	if _, err := os.Lstat(lp); err != nil {
		return false
	}
	names, err := os.ReadDir(filepath.Dir(lp))
	return err == nil && slices.ContainsFunc(names, func(e os.DirEntry) bool { return e.Name() == filepath.Base(lp) })
}

func (w *WritebackProcessor) remoteReplaced(ctx context.Context, entry *cache.WritebackEntry, options map[string]string) (bool, error) {
	inode, _ := w.cacheDB.GetInode(entry.InodeID)
	if inode == nil || inode.NodeID == "" {
		return false, nil
	}
	resp, err := w.execute(ctx, "in", options)
	if err != nil {
		return false, err
	}
	if resp.StatusCode == http.StatusNotFound {
		return false, nil
	}
	if !resp.Success {
		return false, errors.New(resp.Message)
	}
	var info api.InfoPayload
	if err := json.Unmarshal(resp.Raw, &info); err != nil {
		return false, err
	}
	return info.Details.NodeID != "" && !strings.EqualFold(info.Details.NodeID, inode.NodeID), nil
}

func (w *WritebackProcessor) processDelete(ctx context.Context, entry *cache.WritebackEntry) error {
	options := map[string]string{
		"source": "/" + entry.RemotePath,
	}
	addPathTokens(options, entry.RemotePath, w.vfs.NameKey)

	replaced, err := w.remoteReplaced(ctx, entry, options)
	if err != nil {
		return fmt.Errorf("delete: check remote: %w", err)
	}
	if replaced {
		if err := w.deleteSuperseded(entry); err != nil {
			return err
		}
		mlog.Warnf("writeback: inode %d was replaced remotely since its delete was queued; keeping the newer file", entry.InodeID)
		forgetLocalCopy(w.cacheDB, w.vfs, entry.InodeID)
		return errDeleteSuperseded
	}
	if err := w.deleteSuperseded(entry); err != nil {
		return err
	}

	resp, err := w.execute(ctx, "rm", options)
	if err != nil {
		return fmt.Errorf("delete: %w", err)
	}
	if !resp.Success {
		return fmt.Errorf("delete: %s", resp.Message)
	}
	w.cacheDB.ClearNodeIDs(entry.InodeID, true)
	return nil
}

func (w *WritebackProcessor) finishDelete(entry *cache.WritebackEntry) {
	if active, _ := w.cacheDB.HasActiveWriteback(entry.InodeID, "upload"); active {
		w.cacheDB.MarkDirty(entry.InodeID)
		return
	}
	if active, _ := w.cacheDB.HasActiveWriteback(entry.InodeID, "mkdir"); active {
		w.cacheDB.SetSyncStatus(entry.InodeID, cache.StatusPending, "")
		return
	}
	w.cacheDB.MarkSynced(entry.InodeID, "")
	hashes, err := w.cacheDB.PruneInodeTree(entry.RemotePath)
	if err != nil {
		mlog.Warnf("writeback: drop rows after deleting inode %d: %s", entry.InodeID, mlog.Cause(err))
	}
	for _, h := range hashes {
		cache.ReleaseBlob(w.cacheDB, w.store, h, 0)
	}
	if w.vfs == nil {
		return
	}
	if node := w.vfs.NodeByID(entry.InodeID); node != nil && node.Parent != nil {
		w.vfs.DetachChild(node.Parent, node.Name)
	}
}

func (w *WritebackProcessor) localFileBack(entry *cache.WritebackEntry) (*cache.Inode, bool) {
	lp, ok := w.localPath(entry.RemotePath)
	if !ok {
		return nil, false
	}
	inode, err := w.cacheDB.GetInode(entry.InodeID)
	if err != nil || inode == nil || inode.IsDir {
		return nil, false
	}
	if fi, err := os.Lstat(lp); err != nil || !fi.Mode().IsRegular() {
		return nil, false
	}
	dir, err := os.Open(filepath.Dir(lp))
	if err != nil {
		return nil, false
	}
	defer dir.Close()
	names, err := dir.Readdirnames(-1)
	if err != nil {
		return nil, false
	}
	if !slices.Contains(names, filepath.Base(lp)) {
		return nil, false
	}
	if inode.Dirty {
		return inode, true
	}
	_, baseline, _, err := w.cacheDB.LocalContentState(inode.ID)
	if err != nil || baseline == "" {
		return inode, true
	}
	sum, err := hashLocalFile(lp)
	return inode, err != nil || sum != baseline
}

func (w *WritebackProcessor) processRename(ctx context.Context, entry *cache.WritebackEntry) error {
	var extra struct {
		Target string `json:"target"`
	}
	if entry.ExtraJSON != "" {
		json.Unmarshal([]byte(entry.ExtraJSON), &extra)
	}
	if extra.Target == "" {
		return fmt.Errorf("rename: missing target")
	}

	options := map[string]string{
		"source": "/" + entry.RemotePath,
		"target": "/" + extra.Target,
	}
	addPathTokens(options, entry.RemotePath, w.vfs.NameKey)
	addPathTokens(options, extra.Target, w.vfs.NameKey)

	var movedID string
	if inode, err := w.cacheDB.GetInode(entry.InodeID); err == nil && inode != nil {
		movedID = inode.NodeID
	}
	if movedID == "" {
		var err error
		if movedID, err = w.vfs.LookupNodeID(ctx, entry.RemotePath); err != nil {
			return fmt.Errorf("rename: moved item id unresolved, will retry: %w", err)
		}
	}
	destID, err := w.vfs.ResolveNodeID(ctx, cache.RemoteParentPath(extra.Target))
	if err != nil {
		return fmt.Errorf("rename: destination folder id unresolved, will retry: %w", err)
	}
	sealed, err := w.vfs.SealParentRef(movedID, destID)
	if err != nil {
		return fmt.Errorf("rename: %w", err)
	}
	options["e2ee_sealed_parent"] = sealed

	resp, err := w.execute(ctx, "mv", options)
	if api.HasErrorCode(resp, err, "path_exists") {
		return permanent(errRenameCollision)
	}
	if err != nil {
		return fmt.Errorf("rename: %w", err)
	}
	if !resp.Success {
		return fmt.Errorf("rename: %s", resp.Message)
	}
	return nil
}

func (w *WritebackProcessor) abandonRename(entry *cache.WritebackEntry, err error) {
	w.cacheDB.DeleteWriteback(entry.ID)
	inode, gerr := w.cacheDB.GetInode(entry.InodeID)
	if gerr != nil || inode == nil {
		return
	}
	requeueTree(w.cacheDB, inode.RemotePath, w.localPath)
	if errors.Is(err, errRenameCollision) && !inode.IsDir {
		w.cacheDB.MarkLocalConflict(inode.ID, errRenameCollision.Error())
	}
	mlog.Warnf("writeback: move of inode %d failed (%s); re-creating it under the new name", inode.ID, mlog.Cause(err))
}
