package serve

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type memRemote struct {
	mu       sync.Mutex
	files    map[string][]byte
	puts     int
	putDelay time.Duration
}

func newMemRemote() *memRemote { return &memRemote{files: map[string][]byte{}} }

func (m *memRemote) Stat(_ context.Context, rel string) (Entry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	data, ok := m.files[rel]
	if !ok {
		return Entry{}, ErrNotExist
	}
	return Entry{Name: rel[strings.LastIndex(rel, "/")+1:], Path: rel, Size: int64(len(data)), ID: rel}, nil
}

func (m *memRemote) List(_ context.Context, dir string) ([]Entry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Entry
	for rel, data := range m.files {
		if strings.HasPrefix(rel, dir+"/") && !strings.Contains(strings.TrimPrefix(rel, dir+"/"), "/") {
			out = append(out, Entry{Name: strings.TrimPrefix(rel, dir+"/"), Path: rel, Size: int64(len(data))})
		}
	}
	return out, nil
}

func (m *memRemote) Walk(ctx context.Context, dir string) ([]Entry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Entry
	for rel, data := range m.files {
		if strings.HasPrefix(rel, dir+"/") {
			out = append(out, Entry{Name: rel[strings.LastIndex(rel, "/")+1:], Path: rel, Size: int64(len(data))})
		}
	}
	return out, nil
}

func (m *memRemote) Fetch(_ context.Context, rel string, _ Entry, stagingDir string) (string, error) {
	m.mu.Lock()
	data, ok := m.files[rel]
	m.mu.Unlock()
	if !ok {
		return "", ErrNotExist
	}
	f, err := os.CreateTemp(stagingDir, "fetch-*")
	if err != nil {
		return "", err
	}
	defer f.Close()
	_, err = f.Write(data)
	return f.Name(), err
}

func (m *memRemote) Put(_ context.Context, rel, plainPath string) error {
	data, err := os.ReadFile(plainPath)
	if err != nil {
		return err
	}
	time.Sleep(m.putDelay)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.puts++
	m.files[rel] = data
	return nil
}

func (m *memRemote) Mkdir(context.Context, string) error { return nil }

func (m *memRemote) Remove(_ context.Context, rels []string, _ bool) []error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, rel := range rels {
		delete(m.files, rel)
	}
	return make([]error, len(rels))
}

func (m *memRemote) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.files)
}

func newTestHandler(t *testing.T, remote Remote, opts ResticOptions) *Restic {
	t.Helper()
	dir := t.TempDir()
	readCache, err := NewReadCache(remote, dir+"/cache", 1<<20, 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(readCache.Close)
	opts.SpoolDir = t.TempDir()
	return NewRestic(remote, readCache, opts)
}

func objectName(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

type failingBody struct {
	data []byte
	sent bool
}

func (b *failingBody) Read(p []byte) (int, error) {
	if !b.sent {
		b.sent = true
		return copy(p, b.data), nil
	}
	return 0, io.ErrUnexpectedEOF
}

func serveOnce(h http.Handler, method, target string, body io.Reader, contentLength int64) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, body)
	req.ContentLength = contentLength
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestTruncatedPostStoresNothing(t *testing.T) {
	remote := newMemRemote()
	h := newTestHandler(t, remote, ResticOptions{})
	full := bytes.Repeat([]byte("pack"), 4096)
	name := objectName(full)

	rec := serveOnce(h, http.MethodPost, "/data/"+name, &failingBody{data: full[:100]}, int64(len(full)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("body cut short: status %d, want 400", rec.Code)
	}
	rec = serveOnce(h, http.MethodPost, "/data/"+name, bytes.NewReader(full[:100]), int64(len(full)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("short body under a longer Content-Length: status %d, want 400", rec.Code)
	}
	config := []byte("restic config blob")
	rec = serveOnce(h, http.MethodPost, "/config", &failingBody{data: config[:5]}, int64(len(config)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("config body cut short: status %d, want 400", rec.Code)
	}
	rec = serveOnce(h, http.MethodPost, "/config", bytes.NewReader(config[:5]), int64(len(config)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("short config under a longer Content-Length: status %d, want 400", rec.Code)
	}
	if remote.count() != 0 {
		t.Fatalf("a truncated POST stored %d object(s)", remote.count())
	}
}

func TestHashMismatchedPostStoresNothing(t *testing.T) {
	remote := newMemRemote()
	h := newTestHandler(t, remote, ResticOptions{})
	body := []byte("snapshot contents")
	wrong := objectName([]byte("something else"))

	for _, typ := range resticTypes {
		rec := serveOnce(h, http.MethodPost, "/"+typ+"/"+wrong, bytes.NewReader(body), int64(len(body)))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s with a mismatched name: status %d, want 400", typ, rec.Code)
		}
	}
	if remote.count() != 0 {
		t.Fatalf("a hash-mismatched POST stored %d object(s)", remote.count())
	}
}

func TestPostOverExistingObjectIsRefused(t *testing.T) {
	remote := newMemRemote()
	h := newTestHandler(t, remote, ResticOptions{})
	body := []byte("index body")
	name := objectName(body)
	remote.files["index/"+name] = []byte("original")

	rec := serveOnce(h, http.MethodPost, "/index/"+name, bytes.NewReader(body), int64(len(body)))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST over an existing object: status %d, want 403", rec.Code)
	}
	if got := string(remote.files["index/"+name]); got != "original" {
		t.Fatalf("existing object was replaced with %q", got)
	}

	remote.files["config"] = []byte("original config")
	rec = serveOnce(h, http.MethodPost, "/config", strings.NewReader("new config"), int64(len("new config")))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST over an existing config: status %d, want 403", rec.Code)
	}
}

func TestConcurrentConfigPostsStoreOnce(t *testing.T) {
	remote := newMemRemote()
	remote.putDelay = 100 * time.Millisecond
	h := newTestHandler(t, remote, ResticOptions{Transfers: 4})
	bodies := []string{"first config", "second config"}
	codes := make([]int, len(bodies))
	var wg sync.WaitGroup
	for i, body := range bodies {
		wg.Go(func() {
			codes[i] = serveOnce(h, http.MethodPost, "/config", strings.NewReader(body), int64(len(body))).Code
		})
	}
	wg.Wait()
	if remote.puts != 1 {
		t.Fatalf("two concurrent config POSTs stored %d times, want 1 (statuses %v)", remote.puts, codes)
	}
	if !slices.Contains(codes, http.StatusOK) || !slices.Contains(codes, http.StatusForbidden) {
		t.Fatalf("statuses %v, want one 200 and one 403", codes)
	}
}

func TestAppendOnlyRefusesDeletesExceptLocks(t *testing.T) {
	remote := newMemRemote()
	h := newTestHandler(t, remote, ResticOptions{AppendOnly: true})
	name := objectName([]byte("x"))
	targets := map[string]string{"/config": "config"}
	for _, typ := range resticTypes {
		targets["/"+typ+"/"+name] = resticPath(typ, name)
	}
	for _, rel := range targets {
		remote.files[rel] = []byte("x")
	}

	for target, rel := range targets {
		rec := serveOnce(h, http.MethodDelete, target, nil, 0)
		_, stillThere := remote.files[rel]
		if strings.HasPrefix(target, "/locks/") {
			if rec.Code != http.StatusOK || stillThere {
				t.Fatalf("append-only must still delete locks: status %d, kept %v", rec.Code, stillThere)
			}
			continue
		}
		if rec.Code != http.StatusForbidden || !stillThere {
			t.Fatalf("append-only DELETE %s: status %d, kept %v; want 403 and kept", target, rec.Code, stillThere)
		}
	}
}

func TestProtectRefusesWrongPasswordAndForeignHost(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	cases := []struct {
		name   string
		auth   Auth
		host   string
		user   string
		pass   string
		header map[string]string
		want   int
	}{
		{"right password", Auth{User: "pig", Password: "secret"}, "127.0.0.1:8484", "pig", "secret", nil, http.StatusOK},
		{"wrong password", Auth{User: "pig", Password: "secret"}, "127.0.0.1:8484", "pig", "guess", nil, http.StatusUnauthorized},
		{"wrong user", Auth{User: "pig", Password: "secret"}, "127.0.0.1:8484", "cow", "secret", nil, http.StatusUnauthorized},
		{"no credentials", Auth{User: "pig", Password: "secret"}, "127.0.0.1:8484", "", "", nil, http.StatusUnauthorized},
		{"rebound host", Auth{User: "pig", Password: "secret"}, "attacker.example:8484", "pig", "secret", nil, http.StatusForbidden},
		{"rebound host without auth", Auth{NoAuth: true}, "attacker.example", "", "", nil, http.StatusForbidden},
		{"lan address host", Auth{NoAuth: true}, "192.168.1.5:8484", "", "", nil, http.StatusForbidden},
		{"browser origin", Auth{User: "pig", Password: "secret"}, "127.0.0.1:8484", "pig", "secret", map[string]string{"Origin": "https://attacker.example"}, http.StatusForbidden},
		{"browser origin without auth", Auth{NoAuth: true}, "127.0.0.1:8484", "", "", map[string]string{"Origin": "null"}, http.StatusForbidden},
		{"cross-site fetch", Auth{NoAuth: true}, "127.0.0.1:8484", "", "", map[string]string{"Sec-Fetch-Site": "cross-site"}, http.StatusForbidden},
		{"same-site fetch", Auth{User: "pig", Password: "secret"}, "127.0.0.1:8484", "pig", "secret", map[string]string{"Sec-Fetch-Site": "same-site"}, http.StatusForbidden},
		{"typed address", Auth{User: "pig", Password: "secret"}, "127.0.0.1:8484", "pig", "secret", map[string]string{"Sec-Fetch-Site": "none"}, http.StatusOK},
		{"same-origin fetch", Auth{NoAuth: true}, "127.0.0.1:8484", "", "", map[string]string{"Sec-Fetch-Site": "same-origin"}, http.StatusOK},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, "/config", nil)
		req.Host = tc.host
		if tc.user != "" || tc.pass != "" {
			req.SetBasicAuth(tc.user, tc.pass)
		}
		for k, v := range tc.header {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		Protect(ok, tc.auth).ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Errorf("%s: status %d, want %d", tc.name, rec.Code, tc.want)
		}
	}
}

func TestListenRefusesNonLoopback(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:8484", ":8484", "192.168.1.5:8484"} {
		ln, err := Listen(addr)
		if err == nil {
			ln.Close()
			t.Fatalf("Listen(%q) bound a non-loopback address", addr)
		}
		if !strings.Contains(err.Error(), "not a loopback address") && !strings.Contains(err.Error(), "not host:port") {
			t.Fatalf("Listen(%q) failed for the wrong reason: %v", addr, err)
		}
	}
}
