package serve

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"pigcloud/internal/api"
)

type Entry struct {
	Name  string
	Path  string
	IsDir bool
	Size  int64
	ID    string
	ETag  string
}

type Remote interface {
	Stat(ctx context.Context, rel string) (Entry, error)
	List(ctx context.Context, dir string) ([]Entry, error)
	Walk(ctx context.Context, dir string) ([]Entry, error)
	Fetch(ctx context.Context, rel string, entry Entry, stagingDir string) (string, error)
	Put(ctx context.Context, rel, plainPath string) error
	Mkdir(ctx context.Context, dir string) error
	Remove(ctx context.Context, rels []string, permanent bool) []error
}

var (
	ErrNotExist = errors.New("not found")
	ErrExist    = errors.New("already exists")
	ErrRefused  = errors.New("refused by the server")
)

type RetryLaterError struct {
	After time.Duration
	Err   error
}

func (e *RetryLaterError) Error() string { return e.Err.Error() }

func (e *RetryLaterError) Unwrap() error { return e.Err }

const defaultRetryAfter = time.Minute

func classify(err error) error {
	if err == nil {
		return nil
	}
	if api.IsRateLimited(err) {
		after := api.RetryAfterHint(err)
		if after <= 0 {
			after = defaultRetryAfter
		}
		return &RetryLaterError{After: after, Err: err}
	}
	var reqErr *api.RequestError
	if errors.As(err, &reqErr) {
		switch {
		case reqErr.StatusCode == http.StatusNotFound:
			return fmt.Errorf("%w: %w", ErrNotExist, err)
		case reqErr.StatusCode == http.StatusServiceUnavailable:
			return &RetryLaterError{After: max(reqErr.RetryAfter, time.Second), Err: err}
		case reqErr.StatusCode >= 400 && reqErr.StatusCode < 500:
			return fmt.Errorf("%w: %w", ErrRefused, err)
		}
	}
	return err
}

func responseError(command string, resp *api.Response) error {
	if resp == nil {
		return fmt.Errorf("%s: empty response", command)
	}
	err := fmt.Errorf("%s: %s", command, resp.Message)
	switch {
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable:
		var hint struct {
			RetryAfter float64 `json:"retryAfter"`
		}
		after := defaultRetryAfter
		if json.Unmarshal(resp.Raw, &hint) == nil && hint.RetryAfter > 0 {
			after = time.Duration(hint.RetryAfter * float64(time.Second))
		}
		return &RetryLaterError{After: after, Err: err}
	case resp.StatusCode == http.StatusNotFound:
		return fmt.Errorf("%w: %w", ErrNotExist, err)
	case resp.StatusCode >= 400 && resp.StatusCode < 500:
		return fmt.Errorf("%w: %w", ErrRefused, err)
	}
	return err
}
