package serve

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"pigcloud/internal/mount/cache"
)

type ReadCache struct {
	remote  Remote
	store   *cache.Store
	limit   int64
	staging string
	fetches chan struct{}

	mu      sync.Mutex
	items   map[string]*cacheItem
	hashes  map[string]int
	filling map[string]*fillCall
}

type cacheItem struct {
	hash string
	size int64
	refs int
	used time.Time
}

type fillCall struct {
	done chan struct{}
	err  error
}

func NewReadCache(remote Remote, dir string, limit int64, transfers int) (*ReadCache, error) {
	store, err := cache.NewStore(dir)
	if err != nil {
		return nil, err
	}
	staging := filepath.Join(dir, "staging")
	if err := os.MkdirAll(staging, 0700); err != nil {
		store.Close()
		return nil, err
	}
	return &ReadCache{
		remote:  remote,
		store:   store,
		limit:   limit,
		staging: staging,
		fetches: make(chan struct{}, max(transfers, 1)),
		items:   map[string]*cacheItem{},
		hashes:  map[string]int{},
		filling: map[string]*fillCall{},
	}, nil
}

func (c *ReadCache) Close() { c.store.Close() }

func cacheKey(rel string, entry Entry) string {
	return rel + "\x00" + entry.ID + "\x00" + entry.ETag
}

func (c *ReadCache) Open(ctx context.Context, rel string, entry Entry) (*CachedReader, error) {
	key := cacheKey(rel, entry)
	for {
		c.mu.Lock()
		if item := c.items[key]; item != nil {
			item.refs++
			item.used = time.Now()
			c.mu.Unlock()
			return &CachedReader{cache: c, key: key, hash: item.hash, size: item.size}, nil
		}
		if call := c.filling[key]; call != nil {
			c.mu.Unlock()
			select {
			case <-call.done:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			if call.err != nil && !isCanceled(call.err) {
				return nil, call.err
			}
			continue
		}
		call := &fillCall{done: make(chan struct{})}
		c.filling[key] = call
		c.mu.Unlock()

		err := c.fill(ctx, rel, entry, key)

		c.mu.Lock()
		delete(c.filling, key)
		call.err = err
		close(call.done)
		c.mu.Unlock()
		if err != nil {
			return nil, err
		}
	}
}

func (c *ReadCache) fill(ctx context.Context, rel string, entry Entry, key string) error {
	select {
	case c.fetches <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-c.fetches }()

	staged, err := c.remote.Fetch(ctx, rel, entry, c.staging)
	if err != nil {
		return err
	}
	defer os.Remove(staged)
	info, err := os.Stat(staged)
	if err != nil {
		return err
	}
	hash, err := c.store.PutFile(staged)
	if err != nil {
		return err
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	c.items[key] = &cacheItem{hash: hash, size: info.Size(), used: time.Now()}
	c.hashes[hash]++
	c.evictLocked(key)
	return nil
}

func (c *ReadCache) evictLocked(keep string) {
	for c.store.Bytes() > c.limit {
		var oldestKey string
		var oldest *cacheItem
		for key, item := range c.items {
			if item.refs > 0 || key == keep {
				continue
			}
			if oldest == nil || item.used.Before(oldest.used) {
				oldestKey, oldest = key, item
			}
		}
		if oldest == nil {
			return
		}
		delete(c.items, oldestKey)
		c.hashes[oldest.hash]--
		if c.hashes[oldest.hash] <= 0 {
			delete(c.hashes, oldest.hash)
			_ = c.store.Remove(oldest.hash)
		}
	}
}

func (c *ReadCache) release(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if item := c.items[key]; item != nil && item.refs > 0 {
		item.refs--
	}
	c.evictLocked("")
}

type CachedReader struct {
	cache  *ReadCache
	key    string
	hash   string
	size   int64
	off    int64
	closed bool
}

func (r *CachedReader) Size() int64 { return r.size }

func (r *CachedReader) Read(p []byte) (int, error) {
	if r.off >= r.size {
		return 0, io.EOF
	}
	want := int(min(int64(len(p)), r.size-r.off))
	if want == 0 {
		return 0, nil
	}
	data, err := r.cache.store.ReadAt(r.hash, r.off, want)
	if err != nil {
		return 0, err
	}
	if len(data) == 0 {
		return 0, io.ErrUnexpectedEOF
	}
	n := copy(p, data)
	r.off += int64(n)
	return n, nil
}

var errNegativeOffset = errors.New("seek before the start of the object")

func (r *CachedReader) Seek(offset int64, whence int) (int64, error) {
	var next int64
	switch whence {
	case io.SeekStart:
		next = offset
	case io.SeekCurrent:
		next = r.off + offset
	case io.SeekEnd:
		next = r.size + offset
	default:
		return 0, errors.New("invalid whence")
	}
	if next < 0 {
		return 0, errNegativeOffset
	}
	r.off = next
	return next, nil
}

func (r *CachedReader) Close() error {
	if !r.closed {
		r.closed = true
		r.cache.release(r.key)
	}
	return nil
}
