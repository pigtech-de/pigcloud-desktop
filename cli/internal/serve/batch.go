package serve

import (
	"context"
	"sync"
	"time"
)

const (
	deleteWindow   = 150 * time.Millisecond
	deleteMaxBatch = 200
	deleteTimeout  = 5 * time.Minute
)

type deleteBatcher struct {
	remote Remote
	window time.Duration
	max    int

	mu     sync.Mutex
	queues map[bool]*deleteQueue
}

type deleteQueue struct {
	reqs  []*deleteRequest
	timer *time.Timer
}

type deleteRequest struct {
	rel  string
	done chan error
}

func newDeleteBatcher(remote Remote) *deleteBatcher {
	return &deleteBatcher{remote: remote, window: deleteWindow, max: deleteMaxBatch, queues: map[bool]*deleteQueue{}}
}

func (b *deleteBatcher) remove(ctx context.Context, rel string, permanent bool) error {
	req := &deleteRequest{rel: rel, done: make(chan error, 1)}
	b.mu.Lock()
	q := b.queues[permanent]
	if q == nil {
		q = &deleteQueue{}
		b.queues[permanent] = q
	}
	q.reqs = append(q.reqs, req)
	if len(q.reqs) >= b.max {
		batch := b.takeLocked(permanent)
		b.mu.Unlock()
		go b.run(batch, permanent)
	} else {
		if q.timer == nil {
			q.timer = time.AfterFunc(b.window, func() {
				b.mu.Lock()
				batch := b.takeLocked(permanent)
				b.mu.Unlock()
				b.run(batch, permanent)
			})
		}
		b.mu.Unlock()
	}
	select {
	case err := <-req.done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (b *deleteBatcher) takeLocked(permanent bool) []*deleteRequest {
	q := b.queues[permanent]
	if q == nil {
		return nil
	}
	batch := q.reqs
	q.reqs = nil
	if q.timer != nil {
		q.timer.Stop()
		q.timer = nil
	}
	return batch
}

func (b *deleteBatcher) run(batch []*deleteRequest, permanent bool) {
	if len(batch) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), deleteTimeout)
	defer cancel()
	rels := make([]string, len(batch))
	for i, req := range batch {
		rels[i] = req.rel
	}
	errs := b.remote.Remove(ctx, rels, permanent)
	for i, req := range batch {
		var err error
		if i < len(errs) {
			err = errs[i]
		}
		req.done <- err
	}
}
