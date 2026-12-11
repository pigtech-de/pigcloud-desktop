package syncer

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"pigcloud/internal/mount/cache"
	"pigcloud/internal/mount/mlog"
	"pigcloud/internal/mount/transfer"
	"pigcloud/internal/mount/vfs"
)

var errDownloadLocalChanged = errors.New("local content needs conflict resolution before downloading")
var errDownloadRemoteChanged = errors.New("remote version changed while downloading; retry with the current version")

const sharedNameDiffers = "local and remote files share a name but hold different content"

type localDownloadState struct {
	info os.FileInfo
	hash string
}

func readLocalDownloadState(path string) (localDownloadState, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return localDownloadState{}, nil
	}
	if err != nil {
		return localDownloadState{}, err
	}
	if !info.Mode().IsRegular() {
		return localDownloadState{}, fmt.Errorf("local target is not a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return localDownloadState{}, err
	}
	defer file.Close()
	info, err = file.Stat()
	if err != nil {
		return localDownloadState{}, err
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return localDownloadState{}, err
	}
	return localDownloadState{info: info, hash: fmt.Sprintf("%x", hash.Sum(nil))}, nil
}

func sameLocalDownloadState(before, after localDownloadState) bool {
	if before.info == nil || after.info == nil {
		return before.info == nil && after.info == nil
	}
	return os.SameFile(before.info, after.info) && before.hash == after.hash &&
		before.info.ModTime().Equal(after.info.ModTime()) && before.info.Size() == after.info.Size()
}

func (d *Downloader) markLocalConflict(node *vfs.Node, reason string) error {
	if err := d.cacheDB.MarkLocalConflict(node.ID, reason); err != nil {
		return err
	}
	node.Mu.Lock()
	node.Dirty = true
	node.Cached = false
	node.SyncStatus = cache.StatusConflict
	node.StatusReason = reason
	node.Mu.Unlock()
	d.cacheDB.ClearSyncFailure(node.ID, cache.FailureDownload)
	return errDownloadLocalChanged
}

func localDeleteEvidence(db *cache.DB, inode *cache.Inode, remoteEtag string) bool {
	if db == nil || inode == nil || inode.IsDir || remoteEtag == "" {
		return false
	}
	_, baseline, version, err := db.LocalContentState(inode.ID)
	return err == nil && deletedAtVersion(baseline, version, remoteEtag)
}

func deletedAtVersion(baseline, version, remoteEtag string) bool {
	return remoteEtag != "" && baseline != "" && version == remoteEtag
}

func missingAsDelete(db *cache.DB, localPath string, deleted func() bool) bool {
	if _, err := os.Lstat(localPath); !os.IsNotExist(err) {
		return false
	}
	return deleted() && !db.WritebackDisabled()
}

func (d *Downloader) queueMissingAsDelete(node *vfs.Node, localPath string) bool {
	var inode *cache.Inode
	if !missingAsDelete(d.cacheDB, localPath, func() bool {
		var err error
		inode, err = d.cacheDB.GetInode(node.ID)
		if err != nil || inode == nil {
			return false
		}
		node.Mu.RLock()
		remoteEtag := node.Etag
		node.Mu.RUnlock()
		return localDeleteEvidence(d.cacheDB, inode, remoteEtag)
	}) {
		return false
	}
	if onOtherDevice(inode, localPath) || d.root.Lost() != "" {
		return true
	}
	if d.root.ConfirmPassPending() {
		if !d.deleteQueued(inode.ID) {
			d.queueWriteback(inode.ID, "delete", inode.RemotePath)
		}
		return true
	}
	d.missingMu.Lock()
	d.missing = append(d.missing, inode)
	d.missingMu.Unlock()
	return true
}

func (d *Downloader) flushMissing() {
	d.missingMu.Lock()
	missing := d.missing
	d.missing = nil
	d.missingMu.Unlock()
	if d.root.Lost() != "" {
		return
	}
	if massDelete(d.cacheDB, len(missing)) {
		ids := make([]int64, 0, len(missing))
		for _, in := range missing {
			ids = append(ids, in.ID)
		}
		d.cacheDB.SetMassDeleteHeld("downloader", ids)
		mlog.Warnf("downloader: holding %d missing files instead of deleting them remotely", len(missing))
		return
	}
	d.cacheDB.SetMassDeleteHeld("downloader", nil)
	for _, in := range missing {
		if !d.deleteQueued(in.ID) {
			d.queueWriteback(in.ID, "delete", in.RemotePath)
		}
	}
}

func (d *Downloader) adoptMatchingLocal(node *vfs.Node, localPath string, before localDownloadState, staged *transfer.Staged, remoteEtag string) error {
	after, err := readLocalDownloadState(localPath)
	if err != nil || !sameLocalDownloadState(before, after) {
		return d.markLocalConflict(node, "local file changed while it was compared with the remote copy")
	}
	if staged.Hash != before.hash {
		return d.markLocalConflict(node, sharedNameDiffers)
	}
	node.Mu.Lock()
	remoteChanged := node.Etag != remoteEtag
	node.Cached = !remoteChanged
	if staged.Result != nil {
		node.SealedKey = staged.Result.SealedKey
		node.EncMeta = staged.Result.EncryptionMeta
	}
	node.Mu.Unlock()
	d.cacheDB.SetLocalFileID(node.ID, recordedSignature(after.info, time.Now()))
	d.commitDownload(node.ID, staged.Size, staged.Hash, after.info.ModTime().Unix(), remoteEtag)
	if remoteChanged {
		d.cacheDB.InvalidateCache(node.ID)
		return errDownloadRemoteChanged
	}
	return nil
}

func (d *Downloader) localBaseline(nodeID int64) string {
	if d.cacheDB == nil {
		return ""
	}
	_, baseline, _, err := d.cacheDB.LocalContentState(nodeID)
	if err != nil {
		return ""
	}
	return baseline
}

func (d *Downloader) protectLocalCollision(node *vfs.Node, localPath string, info os.FileInfo) bool {
	if d.inodeDirty(node.ID) {
		return true
	}
	baseline := d.localBaseline(node.ID)
	if baseline == "" {
		node.Mu.RLock()
		remoteSize := node.Size
		node.Mu.RUnlock()
		if info.Size() != remoteSize {
			d.markLocalConflict(node, sharedNameDiffers)
			return true
		}
		if f := d.cacheDB.TransferWithheld(node.ID, cache.FailureDownload); f != nil && f.Permanent {
			d.markLocalConflict(node, "local and remote files share a name and the remote copy cannot be fetched to compare")
			return true
		}
		return false
	}
	hash, err := hashLocalFile(localPath)
	if err != nil {
		d.markLocalConflict(node, "local file could not be verified before downloading")
		return true
	}
	if hash != baseline {
		node.Mu.RLock()
		remoteEtag := node.Etag
		node.Mu.RUnlock()
		_, _, synchronizedEtag, stateErr := d.cacheDB.LocalContentState(node.ID)
		if stateErr == nil && remoteEtag != "" && synchronizedEtag == remoteEtag {
			d.enqueueLocalUpload(node, localPath, info)
		} else {
			d.markLocalConflict(node, "local and remote content both differ from the synchronized baseline")
		}
		return true
	}
	return false
}

func (d *Downloader) validateDownloadPublication(node *vfs.Node, localPath string, before localDownloadState, remoteEtag string) error {
	node.Mu.RLock()
	changed := node.Etag != remoteEtag
	node.Mu.RUnlock()
	if changed {
		return errDownloadRemoteChanged
	}
	if checked, safe := d.localPathWithin(node.RemotePath); !safe || checked != localPath {
		return d.markLocalConflict(node, "local folder changed while remote content was downloading")
	}
	after, err := readLocalDownloadState(localPath)
	if err != nil || !sameLocalDownloadState(before, after) || d.inodeDirty(node.ID) {
		return d.markLocalConflict(node, "local file changed while remote content was downloading")
	}
	return nil
}
