package serve

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

const staleWorkDirAge = 24 * time.Hour

func Listen(addr string) (net.Listener, error) {
	port, err := LoopbackPort(addr)
	if err != nil {
		return nil, err
	}
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		return nil, fmt.Errorf("cannot listen on %s (%w); another program may hold the port, pick a free one with --addr", addr, err)
	}
	return ln, nil
}

func Serve(ctx context.Context, ln net.Listener, handler http.Handler) error {
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		srv.Close()
	}
	if err := <-errc; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func NewWorkDir(base string) (string, func(), error) {
	if err := os.MkdirAll(base, 0700); err != nil {
		return "", nil, err
	}
	if entries, err := os.ReadDir(base); err == nil {
		for _, entry := range entries {
			info, err := entry.Info()
			if err == nil && entry.IsDir() && time.Since(info.ModTime()) > staleWorkDirAge {
				os.RemoveAll(filepath.Join(base, entry.Name()))
			}
		}
	}
	dir, err := os.MkdirTemp(base, "run-")
	if err != nil {
		return "", nil, err
	}
	stop := make(chan struct{})
	go func() {
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case now := <-ticker.C:
				_ = os.Chtimes(dir, now, now)
			}
		}
	}()
	return dir, func() {
		close(stop)
		os.RemoveAll(dir)
	}, nil
}
