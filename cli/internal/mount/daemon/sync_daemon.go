package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"pigcloud/internal/mount"
	"pigcloud/internal/mount/cache"
	"pigcloud/internal/mount/drivemap"
	"pigcloud/internal/mount/mlog"
	"pigcloud/internal/mount/syncer"
	"pigcloud/internal/mount/vfs"
)

type SyncDaemon struct {
	vfs        *vfs.VFS
	cacheDB    *cache.DB
	store      *cache.Store
	evictor    *cache.Evictor
	poller     *syncer.Poller
	writeback  *syncer.WritebackProcessor
	watcher    *syncer.Watcher
	downloader *syncer.Downloader
	reconciler *syncer.Reconciler
	root       *syncer.SyncRoot
	mapper     drivemap.Mapper
	confirmed  chan struct{}

	syncDir    string
	mountPoint string
	remotePath string
	cacheMax   int64
	startedAt  time.Time
	token      string
	activity   *activityRing
	batch      transferBatch
	mountInfo  *mount.MountInfo

	shutdownOnce sync.Once
	shutdownCh   chan struct{}

	initialSyncCancel context.CancelFunc
	initialSyncDone   chan struct{}

	gate mutationGate
}

func (sd *SyncDaemon) beginMutation() bool { return sd.gate.begin() }

const initialSyncStopWait = 15 * time.Second

func ServeSync(cfg *Config) error {
	logFile = mount.MountLogPath(cfg.ownerID(), cfg.RemotePath)
	if lf, err := mlog.NewRotatingLog(logFile); err == nil {
		mlog.SetOutput(lf)
		defer lf.Close()
	}
	mlog.Infof("sync daemon starting: level=%s", mlog.CurrentLevel())

	defer mlog.RecoverPanic("sync daemon")

	remotePath := mount.NormalizeRemotePath(cfg.RemotePath)
	ownerID := cfg.ownerID()
	syncPaths := mount.LoadSyncPaths()
	syncDir := syncPaths.GetSyncDir(ownerID, remotePath)
	metaDir := filepath.Join(syncDir, ".pigcloud")

	if err := os.MkdirAll(metaDir, 0700); err != nil {
		return fmt.Errorf("create sync dir: %w", err)
	}

	if err := mount.ClaimSyncDir(syncDir, ownerID); err != nil {
		return err
	}

	mount.HideDir(metaDir)

	rt, err := openMountRuntime(cfg, metaDir, syncDir, "sync daemon")
	if err != nil {
		return err
	}
	root := syncer.OpenSyncRoot(syncDir, rt.cacheDB)

	suppress := &sync.Map{}

	watcher, err := syncer.NewWatcher(syncDir, remotePath, rt.cacheDB, rt.store, rt.evictor, rt.vfs, suppress)
	if err != nil {
		rt.store.Close()
		rt.cacheDB.Close()
		return fmt.Errorf("create watcher: %w", err)
	}

	downloader := syncer.NewDownloader(syncDir, remotePath, rt.vfs, rt.client, rt.cacheDB, suppress)

	downloader.SetStore(rt.store)
	downloader.SetAuthPause(rt.writeback.AuthPause())
	rt.client.OnAccepted(rt.writeback.AuthPause().Accepted)
	rt.writeback.SetSyncRoot(root)
	watcher.SetSyncRoot(root)
	downloader.SetSyncRoot(root)

	rt.poller.SetLocalDelete(downloader.RemoveLocal)
	rt.poller.SetSyncChecks(syncer.SyncChecks{RootLost: root.Lost, LocalBusy: watcher.Busy, Awaiting: downloader.Awaiting})

	reconciler := syncer.NewReconciler(syncDir, remotePath, rt.cacheDB, 0)
	reconciler.SetStore(rt.store)
	reconciler.SetSyncRoot(root)

	mapper := drivemap.ForDirectory(syncDir, cfg.MountPoint)

	sd := &SyncDaemon{
		vfs:             rt.vfs,
		cacheDB:         rt.cacheDB,
		store:           rt.store,
		evictor:         rt.evictor,
		poller:          rt.poller,
		writeback:       rt.writeback,
		watcher:         watcher,
		downloader:      downloader,
		reconciler:      reconciler,
		root:            root,
		mapper:          mapper,
		syncDir:         syncDir,
		mountPoint:      cfg.MountPoint,
		remotePath:      remotePath,
		cacheMax:        cfg.CacheSize,
		startedAt:       time.Now(),
		activity:        &activityRing{},
		shutdownCh:      make(chan struct{}),
		initialSyncDone: make(chan struct{}),
		confirmed:       make(chan struct{}, 1),
	}
	sd.wireActivity()

	listener, token, port, err := listenIPC()
	if err != nil {
		sd.cleanup()
		return err
	}
	sd.token = token

	if err := mapper.Map(syncDir, cfg.MountPoint); err != nil {
		listener.Close()
		sd.cleanup()
		return fmt.Errorf("map drive: %w", err)
	}

	info := &mount.MountInfo{
		Port:       port,
		Token:      sd.token,
		PID:        os.Getpid(),
		MountPoint: cfg.MountPoint,
		RemotePath: cfg.RemotePath,
		CacheDir:   metaDir,
		SyncDir:    syncDir,
		Mode:       mount.ModeSync,
		Owner:      ownerID,
		Endpoint:   rt.client.Endpoint(),
		StartedAt:  sd.startedAt,
	}
	if err := mount.WriteMountEntry(info); err != nil {
		mapper.Unmap(cfg.MountPoint)
		listener.Close()
		sd.cleanup()
		return fmt.Errorf("write mount entry: %w", err)
	}
	sd.mountInfo = info

	sigCtx, sigStop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer sigStop()
	syncCtx, syncCancel := context.WithCancel(sigCtx)
	defer syncCancel()
	sd.initialSyncCancel = syncCancel

	go sd.acceptIPC(listener)

	go func() {
		<-sigCtx.Done()
		mlog.Infof("sync daemon: shutdown signal received")
		sd.shutdown()
	}()

	if err := downloader.InitialSync(syncCtx); err != nil {
		mlog.Warnf("sync daemon: initial sync error (continuing): %s", mlog.Cause(err))
	}
	syncCancel()
	close(sd.initialSyncDone)

	started := sd.gate.run(func() {
		rt.poller.Start()
		downloader.Start()
		if cfg.ReadOnly {
			mlog.Infof("sync daemon: read-only mount, write-back disabled")
			return
		}
		rt.writeback.Start()
		if err := watcher.Start(); err != nil {
			mlog.Errorf("sync daemon: watcher start error (%s)", mlog.Cause(err))
		}
		reconciler.Start()
		go sd.confirmPasses()
	})

	if !started {
		<-sd.shutdownCh
		listener.Close()
		mlog.Infof("sync daemon exiting (shutdown during initial sync)")
		return nil
	}

	mlog.Infof("sync daemon ready: pid=%d port=%d", os.Getpid(), port)

	<-sd.shutdownCh

	listener.Close()
	mlog.Infof("sync daemon exiting")
	return nil
}

func (sd *SyncDaemon) acceptIPC(listener net.Listener) { acceptIPC(sd, listener) }

func (sd *SyncDaemon) confirmPasses() {
	defer mlog.RecoverPanic("confirm pass")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-sd.shutdownCh
		cancel()
	}()
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		if sd.root.ConfirmPassPending() && sd.root.Lost() == "" {
			token, err := sd.watcher.ConfirmPass(ctx)
			switch {
			case ctx.Err() != nil || errors.Is(err, syncer.ErrWatcherStopped):
				return
			case err != nil:
				mlog.Warnf("sync daemon: the confirm pass stopped early, deletes stay held until it completes (%s)", mlog.Cause(err))
			default:
				if err := sd.writeback.FinishConfirmPass(token); err != nil {
					mlog.Errorf("sync daemon: ending the confirm pass failed, deletes stay held (%s)", mlog.Cause(err))
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-sd.confirmed:
		case <-tick.C:
		}
	}
}

func (sd *SyncDaemon) handleConn(conn net.Conn) { handleIPCConn(sd, conn) }

func (sd *SyncDaemon) ipcName() string                { return "sync daemon" }
func (sd *SyncDaemon) ipcToken() string               { return sd.token }
func (sd *SyncDaemon) ipcShutdownCh() <-chan struct{} { return sd.shutdownCh }
func (sd *SyncDaemon) endMutation()                   { sd.gate.end() }
func (sd *SyncDaemon) setPinned(remotePath string, pinned bool) {
	sd.cacheDB.SetPinned(remotePath, pinned)
}
func (sd *SyncDaemon) flushWriteback(budget time.Duration) (syncer.FlushResult, error) {
	return sd.writeback.FlushAll(budget)
}
func (sd *SyncDaemon) cleanRejected() (int, error) { return sd.vfs.CleanRejected() }

func (sd *SyncDaemon) handleExtra(req mount.DaemonRequest, enc *json.Encoder) bool {
	switch req.Action {
	case "resolve":
		if err := sd.resolveConflict(req.Path, req.Choice); err != nil {
			enc.Encode(mount.DaemonResponse{OK: false, Error: err.Error()})
		} else {
			enc.Encode(mount.DaemonResponse{OK: true})
		}
	case "release":
		if n, err := syncer.ReleaseHeldDeletes(sd.cacheDB, sd.vfs, req.Choice); err != nil {
			enc.Encode(mount.DaemonResponse{OK: false, Error: err.Error()})
		} else {
			enc.Encode(mount.DaemonResponse{OK: true, Retried: n})
		}
	case "confirm":
		if err := sd.root.Confirm(); err != nil {
			enc.Encode(mount.DaemonResponse{OK: false, Error: err.Error()})
		} else {
			select {
			case sd.confirmed <- struct{}{}:
			default:
			}
			enc.Encode(mount.DaemonResponse{OK: true})
		}
	case "files":
		sd.handleFiles(enc)
	case "conflicts":
		sd.handleConflicts(enc)
	case "activity":
		enc.Encode(mount.DaemonResponse{OK: true, Activity: sd.activity.snapshot()})
	default:
		return false
	}
	return true
}

func (sd *SyncDaemon) retryFailed(remotePath string) (int, error) {
	cleared, err := cache.ClearFailedTransfers(sd.cacheDB, strings.TrimPrefix(remotePath, "/"))
	if err != nil {
		return 0, err
	}
	for _, in := range cleared {
		node := sd.vfs.NodeByID(in.ID)
		if in.Dirty {
			sd.cacheDB.SetSyncStatus(in.ID, cache.StatusPending, "")
			if err := sd.cacheDB.EnqueueWriteback(in.ID, "upload", in.RemotePath, ""); err != nil &&
				!errors.Is(err, cache.ErrReadOnlyMount) {
				mlog.Warnf("retry: re-enqueue inode %d failed (%s)", in.ID, mlog.Cause(err))
			}
			if node != nil {
				node.Mu.Lock()
				node.SyncStatus, node.StatusReason, node.Dirty = cache.StatusPending, "", true
				node.Mu.Unlock()
			}
			continue
		}
		sd.cacheDB.SetSyncStatus(in.ID, cache.StatusSynced, "")
		if node != nil {
			node.Mu.Lock()
			node.SyncStatus, node.StatusReason, node.Cached = cache.StatusSynced, "", false
			node.Mu.Unlock()
		}
	}
	return len(cleared), nil
}

func (sd *SyncDaemon) resolveConflict(remotePath, choice string) error {
	inode, err := sd.cacheDB.GetInodeByPath(remotePath)
	if err != nil || inode == nil {
		return fmt.Errorf("no such path: %s", remotePath)
	}
	if inode.SyncStatus != cache.StatusConflict {
		return fmt.Errorf("%s is not in conflict (status: %s)", remotePath, inode.SyncStatus)
	}

	node := sd.vfs.NodeByID(inode.ID)
	setNode := func(status cache.SyncStatus, dirty bool) {
		if node == nil {
			return
		}
		node.Mu.Lock()
		node.SyncStatus = status
		node.StatusReason = ""
		node.Dirty = dirty
		if !dirty {
			node.Cached = false
			node.ContentHash = ""
			node.Data = nil
		}
		node.Mu.Unlock()
	}
	discardLocal := func() error {
		localPath, ok := sd.downloader.LocalPath(remotePath)
		if !ok {
			return fmt.Errorf("unsafe path: %s", remotePath)
		}
		sd.downloader.SuppressPath(localPath, 5*time.Second)
		if err := sd.downloader.TrashLocal(remotePath); err != nil {
			return err
		}
		sd.cacheDB.DeleteWritebackByInode(inode.ID)
		sd.cacheDB.MarkSynced(inode.ID, "")
		sd.cacheDB.InvalidateCache(inode.ID)
		cache.ReleaseBlob(sd.cacheDB, sd.store, inode.ContentHash, inode.ID)
		setNode(cache.StatusSynced, false)
		return nil
	}

	switch choice {
	case "local":
		if sd.cacheDB.WritebackDisabled() {
			return cache.ErrReadOnlyMount
		}
		sd.cacheDB.DeleteWritebackByInode(inode.ID)
		sd.cacheDB.MarkDirty(inode.ID)
		if err := sd.cacheDB.EnqueueWriteback(inode.ID, "upload", remotePath, ""); err != nil {
			return err
		}
		setNode(cache.StatusPending, true)
		return nil

	case "remote":
		return discardLocal()

	case "both":
		localPath, ok := sd.downloader.LocalPath(remotePath)
		if !ok {
			return fmt.Errorf("unsafe path: %s", remotePath)
		}
		sd.downloader.SuppressPath(localPath, 5*time.Second)
		if err := os.Rename(localPath, conflictCopyPath(localPath)); err != nil {
			return err
		}
		sd.cacheDB.DeleteWritebackByInode(inode.ID)
		sd.cacheDB.MarkSynced(inode.ID, "")
		sd.cacheDB.InvalidateCache(inode.ID)
		cache.ReleaseBlob(sd.cacheDB, sd.store, inode.ContentHash, inode.ID)
		setNode(cache.StatusSynced, false)
		return nil

	default:
		return fmt.Errorf("unknown choice %q (want local, remote, or both)", choice)
	}
}

func conflictCopyPath(path string) string {
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	stamp := time.Now().Format("2006-01-02 150405")
	return filepath.Join(dir, fmt.Sprintf("%s (conflict %s)%s", stem, stamp, ext))
}

func (sd *SyncDaemon) handleStatus(enc *json.Encoder) {
	resp := statusBase(sd.cacheDB, sd.store, sd.poller, sd.startedAt)
	resp.MountPoint = sd.mountPoint
	resp.RemotePath = "/" + sd.remotePath
	resp.Mode = mount.ModeSync
	resp.SyncDir = sd.syncDir
	resp.CacheMax = sd.cacheMax
	resp.FailedDownloadCount, _ = sd.cacheDB.FailedDownloadCount()
	resp.MassDeleteHeld = sd.cacheDB.MassDeleteHeld()
	if sd.watcher != nil {
		if started, ok, category := sd.watcher.Health(); started && !ok {
			resp.WatcherDegraded, resp.WatcherError = true, category
		}
	}
	resp.RootLost = sd.root.Lost() != ""
	resp.AuthRefused = sd.writeback.AuthPause().Held()
	resp.HoldError = sd.writeback.HoldError()
	sd.addStatusDetail(&resp, time.Now())
	enc.Encode(resp)
}

const statusVersion = 1

func (sd *SyncDaemon) addStatusDetail(resp *mount.DaemonResponse, now time.Time) {
	entries, uploads := sd.writeback.InFlight()
	q, err := readQueue(sd.cacheDB, now.Unix()+1, uploads > 0)
	if err != nil {
		return
	}
	downloads, downloadBytes := sd.poller.PendingDownloads()
	resp.StatusVersion = statusVersion
	resp.UploadsInFlight = entries
	resp.UploadsWaiting = max(0, resp.PendingCount-resp.DeferredCount-q.conflictHeld)
	resp.DownloadsPending = downloads
	resp.DownloadsInFlight = sd.downloader.InFlight()
	resp.Conflicts = q.conflicts
	resp.ConflictsQueued = q.conflictsQueued
	resp.Refused = q.rejected
	resp.RemoteSkipped = sd.poller.Skipped()
	resp.InitialSync = sd.initialSyncRunning()
	resp.OfflineReason = sd.poller.OfflineReason()
	if t := sd.poller.LastSynced(); !t.IsZero() {
		resp.LastSyncedAt = t.Unix()
	}
	outstanding := uploads + q.waitingUploads + downloads
	done := sd.batch.observe(outstanding, now)
	if outstanding > 0 {
		resp.BatchDone, resp.BatchTotal = done, done+outstanding
		resp.BatchBytesLeft = q.claimedBytes + q.waitingBytes + downloadBytes
	}
}

type queueState struct {
	waitingUploads                           int
	conflicts, conflictsQueued, conflictHeld int
	rejected                                 int
	claimedBytes, waitingBytes               int64
}

func readQueue(db *cache.DB, horizon int64, uploading bool) (queueState, error) {
	var q queueState
	var err error
	if uploading {
		if q.claimedBytes, err = db.ClaimedUploadBytes(); err != nil {
			return q, err
		}
	}
	if q.waitingUploads, q.waitingBytes, err = db.WaitingUploads(horizon); err != nil {
		return q, err
	}
	if q.conflicts, q.rejected, err = db.IssueCounts(); err != nil {
		return q, err
	}
	if q.conflicts > 0 {
		if q.conflictHeld, q.conflictsQueued, err = db.ConflictHeldWriteback(horizon); err != nil {
			return q, err
		}
	}
	return q, nil
}

func (sd *SyncDaemon) initialSyncRunning() bool {
	if sd.initialSyncDone == nil {
		return false
	}
	select {
	case <-sd.initialSyncDone:
		return false
	default:
		return true
	}
}

const batchObserveGap = time.Minute

type transferBatch struct {
	mu   sync.Mutex
	done int
	seen time.Time
}

func (b *transferBatch) completed() {
	b.mu.Lock()
	b.done++
	b.mu.Unlock()
}

func (b *transferBatch) observe(outstanding int, now time.Time) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	if outstanding == 0 || now.Sub(b.seen) > batchObserveGap {
		b.done = 0
	}
	b.seen = now
	return b.done
}

func (sd *SyncDaemon) wireActivity() {
	record := func(path, direction string, bytes int64, err error) {
		msg := ""
		if err != nil {
			msg = err.Error()
		}
		sd.activity.add(mount.ActivityEvent{
			Path:      path,
			Direction: direction,
			Bytes:     bytes,
			Timestamp: time.Now().Unix(),
			Error:     msg,
		})
		if err == nil && (direction == "upload" || direction == "download") {
			if direction == "download" {
				sd.poller.NoteDownloaded(path)
			}
			sd.batch.completed()
		}
	}
	sd.writeback.SetActivityCallback(record)
	sd.downloader.SetActivityCallback(record)
}

func (sd *SyncDaemon) handleFiles(enc *json.Encoder) {
	entries, err := buildFileEntries(sd.cacheDB)
	if err != nil {
		enc.Encode(mount.DaemonResponse{OK: false, Error: err.Error()})
		return
	}
	enc.Encode(mount.DaemonResponse{OK: true, Files: entries})
}

func (sd *SyncDaemon) handleConflicts(enc *json.Encoder) {
	entries, err := buildConflictEntries(sd.cacheDB)
	if err != nil {
		enc.Encode(mount.DaemonResponse{OK: false, Error: err.Error()})
		return
	}
	enc.Encode(mount.DaemonResponse{OK: true, Files: entries})
}

func fileEntryFromInode(in *cache.Inode) mount.FileEntry {
	return mount.FileEntry{
		Path:   in.RemotePath,
		Status: string(in.SyncStatus),
		Dirty:  in.Dirty,
		Size:   in.Size,
		Pinned: in.Pinned,
		Reason: in.StatusReason,
	}
}

const filesFeedLimit = 1000

func buildFileEntries(db *cache.DB) ([]mount.FileEntry, error) {
	inodes, err := db.ListUnsynced(filesFeedLimit)
	if err != nil {
		return nil, err
	}
	entries := make([]mount.FileEntry, 0, len(inodes))
	for _, in := range inodes {
		entries = append(entries, fileEntryFromInode(in))
	}
	return entries, nil
}

func buildConflictEntries(db *cache.DB) ([]mount.FileEntry, error) {
	issues, err := db.ListIssues()
	if err != nil {
		return nil, err
	}
	entries := make([]mount.FileEntry, 0)
	for _, in := range issues {
		if in.SyncStatus == cache.StatusConflict {
			entries = append(entries, fileEntryFromInode(in))
		}
	}
	return entries, nil
}

func (sd *SyncDaemon) shutdown() {
	sd.shutdownOnce.Do(func() {
		mlog.Infof("sync daemon shutting down")

		sd.gate.close()
		sd.vfs.Shutdown()
		sd.gate.drain("sync daemon")

		if sd.initialSyncCancel != nil {
			sd.initialSyncCancel()
		}
		select {
		case <-sd.initialSyncDone:
		case <-time.After(initialSyncStopWait):
			mlog.Warnf("sync daemon: initial sync still running %v after cancel; proceeding with shutdown", initialSyncStopWait)
		}

		sd.writeback.FlushAll(mount.FlushBudget)
		sd.writeback.Stop()
		sd.watcher.Stop()
		sd.reconciler.Stop()
		sd.downloader.Stop()
		sd.poller.Stop()

		if err := sd.mapper.Unmap(sd.mountPoint); err != nil {
			mlog.Warnf("sync daemon: unmap warning (%s)", mlog.Cause(err))
		}

		sd.cleanup()
		close(sd.shutdownCh)
	})
}

func (sd *SyncDaemon) cleanup() {
	sd.store.Close()
	sd.cacheDB.Close()
	mount.EvictMountEntry(sd.mountInfo)
}
