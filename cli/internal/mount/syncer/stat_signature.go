package syncer

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"pigcloud/internal/mount/cache"
	"pigcloud/internal/mount/mlog"
)

const racyWindow = 2 * time.Second

const (
	massDeleteFiles    = 500
	massDeleteMinShare = 5
)

func recordedSignature(fi os.FileInfo, at time.Time) string {
	sig := localFileID(fi)
	if sig == "" {
		return ""
	}
	return sig + "@" + strconv.FormatInt(at.UnixNano(), 10)
}

func splitSignature(stored string) (string, int64) {
	sig, at, found := strings.Cut(stored, "@")
	if !found {
		return stored, 0
	}
	n, _ := strconv.ParseInt(at, 10, 64)
	return sig, n
}

func signatureFields(stored string) []string {
	sig, _ := splitSignature(stored)
	parts := strings.Split(sig, ":")
	if len(parts) != 3 {
		return nil
	}
	return parts
}

func fileIdentity(stored string) string {
	if parts := signatureFields(stored); parts != nil {
		return parts[0] + ":" + parts[1]
	}
	return ""
}

func signatureDevice(stored string) string {
	if parts := signatureFields(stored); parts != nil {
		return parts[0]
	}
	return ""
}

func statUnchanged(inode *cache.Inode, info os.FileInfo) bool {
	if inode.LocalMtime == 0 || info.Size() != inode.Size || info.ModTime().Unix() != inode.LocalMtime {
		return false
	}
	current := localFileID(info)
	if current == "" {
		return true
	}
	sig, at := splitSignature(inode.LocalFileID)
	if sig != current {
		return false
	}
	ctime, err := strconv.ParseInt(signatureFields(sig)[2], 10, 64)
	return err == nil && at-ctime > int64(racyWindow)
}

func onOtherDevice(inode *cache.Inode, localPath string) bool {
	recorded := signatureDevice(inode.LocalFileID)
	if recorded == "" {
		return false
	}
	for dir := filepath.Dir(localPath); ; dir = filepath.Dir(dir) {
		if fi, err := os.Stat(dir); err == nil {
			current := signatureDevice(localFileID(fi) + "@0")
			return current != "" && current != recorded
		}
		if filepath.Dir(dir) == dir {
			return false
		}
	}
}

func massDelete(db *cache.DB, n int) bool {
	total, err := db.CountLocalFiles()
	return err == nil && massDeleteOf(n, total)
}

func massDeleteOf(n, total int) bool {
	if n > massDeleteFiles {
		return true
	}
	return n >= massDeleteMinShare && n*2 > total
}

const (
	rootMarkerName  = "root-id"
	rootMarkerMeta  = "root_marker"
	confirmPassMeta = "confirm_pass"
	rootCheckTTL    = 500 * time.Millisecond
	rootPausePoll   = 2 * time.Second

	initialSyncLimit = 30 * time.Minute
)

type SyncRoot struct {
	dir    string
	db     *cache.DB
	marker string

	mu       sync.Mutex
	checked  time.Time
	reported string
}

func OpenSyncRoot(dir string, db *cache.DB) *SyncRoot {
	r := &SyncRoot{dir: dir, db: db}
	if r.marker = db.GetMeta(rootMarkerMeta); r.marker == "" {
		r.stamp()
	}
	return r
}

func (r *SyncRoot) Confirm() error {
	token, err := randomToken()
	if err != nil {
		return err
	}
	if err := r.db.SetMeta(confirmPassMeta, token); err != nil {
		return err
	}
	return r.stamp()
}

func (r *SyncRoot) ConfirmPassPending() bool {
	if r == nil || r.db == nil {
		return false
	}
	v, err := r.db.MetaValue(confirmPassMeta)
	return err != nil || v != ""
}

func (r *SyncRoot) confirmToken() (string, error) {
	if r == nil || r.db == nil {
		return "", nil
	}
	return r.db.MetaValue(confirmPassMeta)
}

func (r *SyncRoot) EndConfirmPass(token string) error {
	if r == nil || r.db == nil {
		return nil
	}
	return r.db.DeleteMetaIf(confirmPassMeta, token)
}

func randomToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func (r *SyncRoot) stamp() error {
	marker, err := randomToken()
	if err != nil {
		return err
	}
	os.Mkdir(filepath.Join(r.dir, ".pigcloud"), 0700)
	if err := os.WriteFile(filepath.Join(r.dir, ".pigcloud", rootMarkerName), []byte(marker), 0600); err != nil {
		return err
	}
	if err := r.db.SetMeta(rootMarkerMeta, marker); err != nil {
		return err
	}
	r.mu.Lock()
	r.marker, r.checked = marker, time.Time{}
	r.mu.Unlock()
	return nil
}

func newSyncRoot(dir string) *SyncRoot {
	if data, err := os.ReadFile(filepath.Join(dir, ".pigcloud", rootMarkerName)); dir != "" && err == nil && len(data) > 0 {
		return &SyncRoot{dir: dir, marker: string(data)}
	}
	return &SyncRoot{}
}

func (r *SyncRoot) Lost() string {
	if r == nil || r.dir == "" {
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.checked.IsZero() && time.Since(r.checked) < rootCheckTTL {
		return r.reported
	}
	reason := ""
	if _, err := os.Stat(r.dir); err != nil {
		reason = "the sync folder is missing"
	} else if _, err := os.Stat(filepath.Join(r.dir, ".pigcloud")); err != nil {
		reason = "the sync folder lost its .pigcloud folder"
	} else if data, err := os.ReadFile(filepath.Join(r.dir, ".pigcloud", rootMarkerName)); err != nil || string(data) != r.marker {
		reason = "the sync folder was emptied or replaced"
	}
	r.checked = time.Now()
	if reason != r.reported {
		if reason != "" {
			mlog.Errorf("sync: %s; the pair is paused and nothing is synced until it matches again or the folder is confirmed", reason)
		} else {
			mlog.Infof("sync: the sync folder matches again; the pair resumes")
		}
		r.reported = reason
	}
	return reason
}

func requeueTree(db *cache.DB, root string, localOf func(string) (string, bool)) {
	rows, err := db.InodesUnder(root)
	if err != nil {
		return
	}
	for _, in := range rows {
		lp, ok := localOf(in.RemotePath)
		if !ok {
			continue
		}
		if _, err := os.Lstat(lp); err != nil {
			continue
		}
		db.ClearNodeIDs(in.ID, false)
		if in.IsDir {
			db.SetSyncStatus(in.ID, cache.StatusPending, "")
			db.EnqueueWriteback(in.ID, "mkdir", in.RemotePath, "")
			continue
		}
		if in.SyncStatus == cache.StatusRejected {
			continue
		}
		db.InvalidateCache(in.ID)
		db.MarkDirty(in.ID)
		db.SetSyncStatus(in.ID, cache.StatusPending, "")
		db.EnqueueWriteback(in.ID, "upload", in.RemotePath, "")
	}
}
