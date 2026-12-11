package serve

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"pigcloud/internal/mount/transfer"
)

const (
	resticV1 = "application/vnd.x.restic.rest.v1"
	resticV2 = "application/vnd.x.restic.rest.v2"
)

var (
	resticTypes = []string{"data", "keys", "locks", "snapshots", "index"}
	resticName  = regexp.MustCompile(`\A[0-9a-f]{64}\z`)
)

type ResticOptions struct {
	AppendOnly bool
	ReadOnly   bool
	Trash      bool
	Transfers  int
	SpoolDir   string
	Logf       func(format string, args ...any)
}

type Restic struct {
	remote  Remote
	cache   *ReadCache
	opts    ResticOptions
	uploads chan struct{}
	deletes *deleteBatcher

	objMu   sync.Mutex
	objects map[string]*objectLock
}

type objectLock struct {
	held chan struct{}
	refs int
}

func NewRestic(remote Remote, cache *ReadCache, opts ResticOptions) *Restic {
	if opts.Logf == nil {
		opts.Logf = func(string, ...any) {}
	}
	return &Restic{
		remote:  remote,
		cache:   cache,
		opts:    opts,
		uploads: make(chan struct{}, max(opts.Transfers, 1)),
		deletes: newDeleteBatcher(remote),
		objects: map[string]*objectLock{},
	}
}

func (h *Restic) lockObject(ctx context.Context, rel string) (func(), error) {
	h.objMu.Lock()
	l := h.objects[rel]
	if l == nil {
		l = &objectLock{held: make(chan struct{}, 1)}
		h.objects[rel] = l
	}
	l.refs++
	h.objMu.Unlock()
	drop := func() {
		h.objMu.Lock()
		if l.refs--; l.refs == 0 {
			delete(h.objects, rel)
		}
		h.objMu.Unlock()
	}
	select {
	case l.held <- struct{}{}:
		return func() { <-l.held; drop() }, nil
	case <-ctx.Done():
		drop()
		return nil, ctx.Err()
	}
}

func isResticType(name string) bool {
	return slices.Contains(resticTypes, name)
}

func resticPath(typ, name string) string {
	if typ == "data" {
		return "data/" + name[:2] + "/" + name
	}
	return typ + "/" + name
}

func (h *Restic) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	trimmed := strings.Trim(r.URL.Path, "/")
	var parts []string
	if trimmed != "" {
		parts = strings.Split(trimmed, "/")
	}
	switch {
	case len(parts) == 0:
		h.serveRoot(w, r)
	case len(parts) == 1 && parts[0] == "config":
		h.serveObject(w, r, "config", "", "config")
	case len(parts) == 1 && isResticType(parts[0]):
		if r.Method != http.MethodGet {
			h.status(w, http.StatusMethodNotAllowed)
			return
		}
		h.list(w, r, parts[0])
	case len(parts) == 2 && isResticType(parts[0]) && resticName.MatchString(parts[1]):
		h.serveObject(w, r, parts[0], parts[1], resticPath(parts[0], parts[1]))
	default:
		h.status(w, http.StatusNotFound)
	}
}

func (h *Restic) status(w http.ResponseWriter, code int) {
	http.Error(w, http.StatusText(code), code)
}

func (h *Restic) fail(w http.ResponseWriter, r *http.Request, err error) {
	var retry *RetryLaterError
	code := http.StatusInternalServerError
	switch {
	case errors.Is(err, ErrNotExist):
		code = http.StatusNotFound
	case errors.Is(err, ErrExist), errors.Is(err, ErrRefused):
		code = http.StatusForbidden
	case errors.As(err, &retry):
		code = http.StatusServiceUnavailable
		w.Header().Set("Retry-After", strconv.Itoa(int(max(1, math.Ceil(retry.After.Seconds())))))
	}
	if code != http.StatusNotFound {
		h.opts.Logf("%s %s: %v", r.Method, r.URL.Path, err)
	}
	h.status(w, code)
}

func (h *Restic) serveRoot(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		if r.URL.Query().Get("create") != "true" {
			h.status(w, http.StatusBadRequest)
			return
		}
		if h.opts.ReadOnly {
			h.status(w, http.StatusForbidden)
			return
		}
		if err := h.remote.Mkdir(r.Context(), ""); err != nil {
			h.fail(w, r, err)
			return
		}
		for _, typ := range resticTypes {
			if err := h.remote.Mkdir(r.Context(), typ); err != nil {
				h.fail(w, r, err)
				return
			}
		}
		w.WriteHeader(http.StatusOK)
	case http.MethodDelete:
		h.status(w, http.StatusNotImplemented)
	default:
		h.status(w, http.StatusMethodNotAllowed)
	}
}

func (h *Restic) serveObject(w http.ResponseWriter, r *http.Request, typ, name, rel string) {
	switch r.Method {
	case http.MethodHead:
		entry, err := h.remote.Stat(r.Context(), rel)
		if err == nil && entry.IsDir {
			err = ErrNotExist
		}
		if err != nil {
			h.fail(w, r, err)
			return
		}
		if entry.Size >= 0 {
			w.Header().Set("Content-Length", strconv.FormatInt(entry.Size, 10))
		}
		w.WriteHeader(http.StatusOK)
	case http.MethodGet:
		h.get(w, r, rel)
	case http.MethodPost:
		h.save(w, r, typ, name, rel)
	case http.MethodDelete:
		h.remove(w, r, typ, rel)
	default:
		h.status(w, http.StatusMethodNotAllowed)
	}
}

func (h *Restic) get(w http.ResponseWriter, r *http.Request, rel string) {
	entry, err := h.remote.Stat(r.Context(), rel)
	if err == nil && entry.IsDir {
		err = ErrNotExist
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	reader, err := h.cache.Open(r.Context(), rel, entry)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	defer reader.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeContent(w, r, "", time.Unix(0, 0), reader)
}

func (h *Restic) save(w http.ResponseWriter, r *http.Request, typ, name, rel string) {
	if h.opts.ReadOnly {
		h.status(w, http.StatusForbidden)
		return
	}
	unlock, err := h.lockObject(r.Context(), rel)
	if err != nil {
		return
	}
	defer unlock()
	if _, err := h.remote.Stat(r.Context(), rel); err == nil {
		h.status(w, http.StatusForbidden)
		return
	} else if !errors.Is(err, ErrNotExist) {
		h.fail(w, r, err)
		return
	}

	select {
	case h.uploads <- struct{}{}:
	case <-r.Context().Done():
		return
	}
	defer func() { <-h.uploads }()
	spoolPath, err := h.spool(w, r, typ, name)
	if spoolPath != "" {
		defer os.Remove(spoolPath)
	}
	if err != nil {
		h.opts.Logf("%s %s: %v", r.Method, r.URL.Path, err)
		h.status(w, http.StatusBadRequest)
		return
	}
	if err := h.remote.Put(r.Context(), rel, spoolPath); err != nil {
		h.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (h *Restic) spool(w http.ResponseWriter, r *http.Request, typ, name string) (string, error) {
	file, err := os.CreateTemp(h.opts.SpoolDir, "post-*")
	if err != nil {
		return "", err
	}
	hasher := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(file, hasher), http.MaxBytesReader(w, r.Body, transfer.MaxDownloadSize))
	closeErr := file.Close()
	switch {
	case copyErr != nil:
		return file.Name(), fmt.Errorf("body incomplete after %d bytes: %w", n, copyErr)
	case closeErr != nil:
		return file.Name(), closeErr
	case r.ContentLength >= 0 && n != r.ContentLength:
		return file.Name(), fmt.Errorf("body has %d bytes, Content-Length announced %d", n, r.ContentLength)
	case typ != "config" && hex.EncodeToString(hasher.Sum(nil)) != name:
		return file.Name(), errors.New("body does not match the SHA-256 its name promises")
	}
	return file.Name(), nil
}

func (h *Restic) remove(w http.ResponseWriter, r *http.Request, typ, rel string) {
	if h.opts.ReadOnly || (h.opts.AppendOnly && typ != "locks") {
		h.status(w, http.StatusForbidden)
		return
	}
	unlock, err := h.lockObject(r.Context(), rel)
	if err != nil {
		return
	}
	defer unlock()
	permanent := typ == "locks" || !h.opts.Trash
	if err := h.deletes.remove(r.Context(), rel, permanent); err != nil && !errors.Is(err, ErrNotExist) {
		h.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusOK)
}

type resticBlob struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
}

func (h *Restic) list(w http.ResponseWriter, r *http.Request, typ string) {
	entries, err := h.listEntries(r.Context(), typ)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	v2 := r.Header.Get("Accept") == resticV2
	blobs := []resticBlob{}
	names := []string{}
	for _, entry := range entries {
		if entry.IsDir || !resticName.MatchString(entry.Name) {
			continue
		}
		if v2 && entry.Size < 0 {
			h.fail(w, r, fmt.Errorf("%s: the server reported no size", entry.Path))
			return
		}
		blobs = append(blobs, resticBlob{Name: entry.Name, Size: entry.Size})
		names = append(names, entry.Name)
	}
	var body []byte
	if v2 {
		w.Header().Set("Content-Type", resticV2)
		body, err = json.Marshal(blobs)
	} else {
		w.Header().Set("Content-Type", resticV1)
		body, err = json.Marshal(names)
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Write(body)
}

func (h *Restic) listEntries(ctx context.Context, typ string) ([]Entry, error) {
	if typ == "data" {
		return h.remote.Walk(ctx, typ)
	}
	return h.remote.List(ctx, typ)
}
