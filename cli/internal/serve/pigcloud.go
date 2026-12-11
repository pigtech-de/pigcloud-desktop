package serve

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"pigcloud/internal/api"
	"pigcloud/internal/crypto"
	"pigcloud/internal/e2ee"
	"pigcloud/internal/mount/transfer"
	"pigcloud/internal/tree"
)

type PigCloudConfig struct {
	Client     *api.Client
	Root       string
	PrivateKey *crypto.PrivateKeySet
	NameKey    []byte
	ParentKey  []byte
	SigningKey *crypto.SigningPrivateKeySet
	StagingDir string
}

type PigCloud struct {
	cfg  PigCloudConfig
	root string

	mkMu    sync.Mutex
	mu      sync.Mutex
	rootID  string
	seq     uint64
	dirs    map[string]*listing
	loading map[string]*listCall
	active  map[uint64]int
	journal map[string][]mutation
}

type listing struct {
	at      time.Time
	seq     uint64
	entries map[string]Entry
}

type listCall struct {
	done chan struct{}
	seq  uint64
	l    *listing
	err  error
}

type mutation struct {
	seq   uint64
	name  string
	entry *Entry
}

const (
	listingTTL = 5 * time.Minute
	scopeChunk = 1000
)

var errScopeUnavailable = errors.New("client tree cannot scope this listing")

func NewPigCloud(cfg PigCloudConfig) (*PigCloud, error) {
	root := strings.Trim(cfg.Root, "/")
	if root == "" {
		return nil, errors.New("serve needs a folder below the account root")
	}
	return &PigCloud{
		cfg:     cfg,
		root:    root,
		dirs:    map[string]*listing{},
		loading: map[string]*listCall{},
		active:  map[uint64]int{},
		journal: map[string][]mutation{},
	}, nil
}

func (p *PigCloud) full(rel string) string {
	if rel == "" {
		return p.root
	}
	return p.root + "/" + rel
}

func (p *PigCloud) addTokens(options map[string]string, rel string) {
	crypto.AddPathTokenOptions(options, p.cfg.NameKey, crypto.PathTokenPaths(p.full(rel), crypto.PathTokenSelfAndAncestors))
}

func splitRel(rel string) (dir, name string) {
	if i := strings.LastIndex(rel, "/"); i >= 0 {
		return rel[:i], rel[i+1:]
	}
	return "", rel
}

func joinRel(dir, name string) string {
	if dir == "" {
		return name
	}
	return dir + "/" + name
}

func (p *PigCloud) Stat(ctx context.Context, rel string) (Entry, error) {
	if rel == "" {
		id, err := p.rootDirID(ctx)
		if err != nil {
			return Entry{}, err
		}
		return Entry{IsDir: true, ID: id}, nil
	}
	return p.lookup(ctx, rel, 0)
}

func (p *PigCloud) lookup(ctx context.Context, rel string, after uint64) (Entry, error) {
	dir, name := splitRel(rel)
	l, err := p.listing(ctx, dir, after)
	if err != nil {
		return Entry{}, err
	}
	p.mu.Lock()
	entry, ok := l.entries[name]
	p.mu.Unlock()
	if !ok {
		return Entry{}, fmt.Errorf("%s: %w", rel, ErrNotExist)
	}
	return entry, nil
}

func (p *PigCloud) List(ctx context.Context, dir string) ([]Entry, error) {
	l, err := p.listing(ctx, dir, p.mark())
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return sortedEntries(l.entries), nil
}

func sortedEntries(m map[string]Entry) []Entry {
	out := slices.Collect(maps.Values(m))
	slices.SortFunc(out, func(a, b Entry) int { return strings.Compare(a.Name, b.Name) })
	return out
}

func (p *PigCloud) mark() uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.seq++
	return p.seq
}

func isCanceled(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func (p *PigCloud) listing(ctx context.Context, dir string, after uint64) (*listing, error) {
	for {
		p.mu.Lock()
		if l := p.dirs[dir]; l != nil && l.seq > after && (after > 0 || time.Since(l.at) < listingTTL) {
			p.mu.Unlock()
			return l, nil
		}
		if c := p.loading[dir]; c != nil && c.seq > after {
			p.mu.Unlock()
			select {
			case <-c.done:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			if c.err != nil && isCanceled(c.err) && ctx.Err() == nil {
				continue
			}
			return c.l, c.err
		}
		c := &listCall{done: make(chan struct{}), seq: p.beginLocked()}
		p.loading[dir] = c
		p.mu.Unlock()

		l, err := p.fetchListing(ctx, dir)

		p.mu.Lock()
		if p.loading[dir] == c {
			delete(p.loading, dir)
		}
		switch {
		case err == nil:
			l.seq = c.seq
			p.installLocked(dir, l)
		case errors.Is(err, ErrNotExist):
			if cur := p.dirs[dir]; cur != nil && cur.seq < c.seq {
				delete(p.dirs, dir)
			}
		}
		p.endLocked(c.seq)
		c.l, c.err = l, err
		close(c.done)
		p.mu.Unlock()
		return l, err
	}
}

func (p *PigCloud) beginLocked() uint64 {
	p.seq++
	p.active[p.seq]++
	return p.seq
}

func (p *PigCloud) endLocked(seq uint64) {
	if p.active[seq]--; p.active[seq] <= 0 {
		delete(p.active, seq)
	}
	if len(p.active) == 0 {
		clear(p.journal)
		return
	}
	oldest := slices.Min(slices.Collect(maps.Keys(p.active)))
	for dir, ms := range p.journal {
		ms = slices.DeleteFunc(ms, func(m mutation) bool { return m.seq <= oldest })
		if len(ms) == 0 {
			delete(p.journal, dir)
		} else {
			p.journal[dir] = ms
		}
	}
}

func (p *PigCloud) installLocked(dir string, l *listing) {
	for _, m := range p.journal[dir] {
		if m.seq <= l.seq {
			continue
		}
		if m.entry == nil {
			delete(l.entries, m.name)
		} else {
			l.entries[m.name] = *m.entry
		}
	}
	if cur := p.dirs[dir]; cur == nil || cur.seq < l.seq {
		p.dirs[dir] = l
	}
}

func (p *PigCloud) recordLocked(dir, name string, entry *Entry) {
	p.seq++
	if len(p.active) > 0 {
		p.journal[dir] = append(p.journal[dir], mutation{seq: p.seq, name: name, entry: entry})
	}
	if l := p.dirs[dir]; l != nil {
		if entry == nil {
			delete(l.entries, name)
		} else {
			l.entries[name] = *entry
		}
	}
}

func (p *PigCloud) fetchListing(ctx context.Context, dir string) (*listing, error) {
	options := map[string]string{"source": "/" + p.full(dir), "all": "true"}
	p.addTokens(options, dir)
	payload, err := p.ls(ctx, options)
	if err != nil {
		return nil, err
	}
	l := &listing{at: time.Now(), entries: map[string]Entry{}}
	for _, raw := range payload.Entries {
		name := e2ee.OpenDisplayName(raw.E2EEDisplayName, p.cfg.PrivateKey)
		if e2ee.IsNameUnavailable(name) {
			continue
		}
		l.entries[name] = entryFrom(raw, name, joinRel(dir, name))
	}
	return l, nil
}

func (p *PigCloud) ls(ctx context.Context, options map[string]string) (*api.ListPayload, error) {
	resp, err := p.cfg.Client.Execute(ctx, "ls", options)
	if err != nil {
		return nil, classify(err)
	}
	if !resp.Success {
		return nil, responseError("ls", resp)
	}
	var payload api.ListPayload
	if err := json.Unmarshal(resp.Raw, &payload); err != nil {
		return nil, fmt.Errorf("parse ls response: %w", err)
	}
	return &payload, nil
}

func entryFrom(raw api.ListEntry, name, rel string) Entry {
	entry := Entry{
		Name:  name,
		Path:  rel,
		IsDir: raw.Type == "directory",
		ID:    strings.ToLower(raw.ID),
		ETag:  raw.ETag,
		Size:  -1,
	}
	if entry.IsDir {
		entry.Size = 0
	} else if raw.PlaintextSize != nil {
		entry.Size = *raw.PlaintextSize
	}
	return entry
}

func (p *PigCloud) Walk(ctx context.Context, dir string) ([]Entry, error) {
	entries, err := p.walkScoped(ctx, dir)
	if err == nil {
		return entries, nil
	}
	var retry *RetryLaterError
	if errors.As(err, &retry) || errors.Is(err, ErrNotExist) || ctx.Err() != nil {
		return nil, err
	}
	return p.walkListing(ctx, dir)
}

func (p *PigCloud) walkListing(ctx context.Context, dir string) ([]Entry, error) {
	var files []Entry
	pending := []string{dir}
	for len(pending) > 0 {
		current := pending[0]
		pending = pending[1:]
		entries, err := p.List(ctx, current)
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			if entry.IsDir {
				pending = append(pending, entry.Path)
			} else {
				files = append(files, entry)
			}
		}
	}
	return files, nil
}

func (p *PigCloud) walkScoped(ctx context.Context, dir string) ([]Entry, error) {
	if p.cfg.PrivateKey == nil {
		return nil, errScopeUnavailable
	}
	built, err := tree.Load(ctx, p.cfg.Client, tree.Keys{Priv: p.cfg.PrivateKey, ParentKey: p.cfg.ParentKey})
	if err != nil {
		return nil, errScopeUnavailable
	}
	top, err := built.Resolve(p.full(dir))
	if err != nil || top == nil || !top.IsDir {
		return nil, errScopeUnavailable
	}
	p.mu.Lock()
	begin := p.beginLocked()
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		p.endLocked(begin)
		p.mu.Unlock()
	}()
	prefix := built.PathOf(top.ID) + "/"
	listings := map[string]*listing{dir: {entries: map[string]Entry{}}}
	fileRel := map[string]string{}
	var fileIDs []string
	for _, id := range built.Subtree(top.ID, true) {
		node, ok := built.Get(id)
		full := built.PathOf(id)
		if !ok || !strings.HasPrefix(full, prefix) {
			return nil, errScopeUnavailable
		}
		rel := joinRel(dir, strings.TrimPrefix(full, prefix))
		if node.IsDir {
			listings[rel] = &listing{entries: map[string]Entry{}}
			parent, _ := splitRel(rel)
			if l := listings[parent]; l != nil {
				l.entries[node.Name] = Entry{Name: node.Name, Path: rel, IsDir: true, ID: node.ID}
			}
			continue
		}
		fileRel[node.ID] = rel
		fileIDs = append(fileIDs, node.ID)
	}

	var files []Entry
	for chunk := range slices.Chunk(fileIDs, scopeChunk) {
		encoded, err := json.Marshal(chunk)
		if err != nil {
			return nil, err
		}
		options := map[string]string{"source": "/" + p.full(dir), "all": "true", "scope_node_ids": string(encoded)}
		p.addTokens(options, dir)
		payload, err := p.ls(ctx, options)
		if err != nil {
			return nil, err
		}
		for _, raw := range payload.Entries {
			rel, ok := fileRel[strings.ToLower(raw.ID)]
			if !ok || raw.Type == "directory" {
				continue
			}
			parent, name := splitRel(rel)
			entry := entryFrom(raw, name, rel)
			files = append(files, entry)
			if l := listings[parent]; l != nil {
				l.entries[name] = entry
			}
		}
	}

	now := time.Now()
	p.mu.Lock()
	for rel, l := range listings {
		l.at, l.seq = now, begin
		p.installLocked(rel, l)
	}
	p.mu.Unlock()
	return files, nil
}

func (p *PigCloud) rootDirID(ctx context.Context) (string, error) {
	p.mu.Lock()
	id := p.rootID
	p.mu.Unlock()
	if id != "" {
		return id, nil
	}
	id, err := e2ee.ResolveDirID(ctx, p.cfg.Client, "/"+p.root)
	if errors.Is(err, e2ee.ErrRemoteMissing) {
		return "", fmt.Errorf("%s: %w", p.root, ErrNotExist)
	}
	if err != nil {
		return "", classify(err)
	}
	p.mu.Lock()
	p.rootID = id
	p.mu.Unlock()
	return id, nil
}

func (p *PigCloud) Mkdir(ctx context.Context, dir string) error {
	_, err := p.ensureDir(ctx, dir)
	return err
}

func (p *PigCloud) ensureDir(ctx context.Context, dir string) (string, error) {
	if dir == "" {
		id, err := p.rootDirID(ctx)
		if !errors.Is(err, ErrNotExist) {
			return id, err
		}
		return p.createRoot(ctx)
	}
	if entry, err := p.Stat(ctx, dir); err == nil {
		if !entry.IsDir || entry.ID == "" {
			return "", fmt.Errorf("%s: %w", dir, ErrExist)
		}
		return entry.ID, nil
	} else if !errors.Is(err, ErrNotExist) {
		return "", err
	}
	parent, name := splitRel(dir)
	parentID, err := p.ensureDir(ctx, parent)
	if err != nil {
		return "", err
	}

	p.mkMu.Lock()
	defer p.mkMu.Unlock()
	if entry, err := p.Stat(ctx, dir); err == nil && entry.IsDir && entry.ID != "" {
		return entry.ID, nil
	}
	id, err := p.mkdirChild(ctx, dir, name, parentID)
	if err == nil {
		return id, nil
	}
	if _, listErr := p.listing(ctx, parent, p.mark()); listErr == nil {
		if entry, statErr := p.Stat(ctx, dir); statErr == nil && entry.IsDir && entry.ID != "" {
			return entry.ID, nil
		}
	}
	return "", err
}

func (p *PigCloud) createRoot(ctx context.Context) (string, error) {
	p.mkMu.Lock()
	defer p.mkMu.Unlock()
	chain, err := e2ee.EnsureFolderChain(ctx, p.cfg.Client, "/"+p.root, p.cfg.ParentKey)
	if err != nil {
		return "", classify(err)
	}
	if chain.Resp != nil && !chain.Resp.Success {
		return "", responseError("mk", chain.Resp)
	}
	if chain.LeafID == "" {
		p.mu.Lock()
		p.rootID = ""
		p.mu.Unlock()
		return p.rootDirID(ctx)
	}
	p.mu.Lock()
	p.rootID = chain.LeafID
	p.mu.Unlock()
	return chain.LeafID, nil
}

func (p *PigCloud) mkdirChild(ctx context.Context, rel, name, parentID string) (string, error) {
	full := p.full(rel)
	options := map[string]string{"source": "/" + full}
	if err := e2ee.AddE2eeNameFields(options, name, full); err != nil {
		return "", err
	}
	p.addTokens(options, rel)
	ref, err := e2ee.MintSealedNode(parentID, p.cfg.ParentKey)
	if err != nil {
		return "", err
	}
	e2ee.AddNodeRef(options, ref)
	resp, err := e2ee.SendCreate(func() (*api.Response, error) {
		return p.cfg.Client.Execute(ctx, "mk", options)
	}, func() error {
		next, err := e2ee.MintSealedNode(parentID, p.cfg.ParentKey)
		if err == nil {
			ref = next
			e2ee.AddNodeRef(options, ref)
		}
		return err
	})
	if err != nil {
		return "", classify(err)
	}
	if !resp.Success {
		return "", responseError("mk", resp)
	}
	p.remember(Entry{Name: name, Path: rel, IsDir: true, ID: ref.ID})
	p.mu.Lock()
	p.seq++
	p.installLocked(rel, &listing{at: time.Now(), seq: p.seq, entries: map[string]Entry{}})
	p.mu.Unlock()
	return ref.ID, nil
}

func (p *PigCloud) remember(entry Entry) {
	dir, _ := splitRel(entry.Path)
	p.mu.Lock()
	p.recordLocked(dir, entry.Name, &entry)
	p.mu.Unlock()
}

func (p *PigCloud) forget(rel string) {
	dir, name := splitRel(rel)
	p.mu.Lock()
	p.recordLocked(dir, name, nil)
	p.mu.Unlock()
}

func (p *PigCloud) invalidate(dir string) {
	p.mu.Lock()
	delete(p.dirs, dir)
	p.mu.Unlock()
}

func (p *PigCloud) Fetch(ctx context.Context, rel string, entry Entry, stagingDir string) (string, error) {
	fetcher := transfer.Fetcher{
		Client: p.cfg.Client,
		Keys:   transfer.Keys{NameKey: p.cfg.NameKey, PrivateKey: p.cfg.PrivateKey, SigningKey: p.cfg.SigningKey},
		Tag:    "serve",
	}
	staged, err := fetcher.FetchToFile(ctx, p.full(rel), stagingDir, max(entry.Size, 0))
	if err != nil {
		return "", classify(err)
	}
	return staged.Path, nil
}

func (p *PigCloud) Put(ctx context.Context, rel, plainPath string) error {
	dir, name := splitRel(rel)
	after := p.mark()
	parentID, err := p.ensureDir(ctx, dir)
	if err != nil {
		return err
	}
	if _, err := p.lookup(ctx, rel, after); err == nil {
		return fmt.Errorf("%s: %w", rel, ErrExist)
	} else if !errors.Is(err, ErrNotExist) {
		return err
	}
	ref, err := e2ee.MintSealedNode(parentID, p.cfg.ParentKey)
	if err != nil {
		return err
	}
	sealed, err := e2ee.SealUpload(plainPath, p.full(rel), ref, p.cfg.StagingDir)
	if err != nil {
		return err
	}
	defer os.Remove(sealed.EncryptedPath)

	resp, err := e2ee.SendCreate(func() (*api.Response, error) {
		return p.cfg.Client.Upload(ctx, sealed.EncryptedPath, "/"+p.full(dir), nil, maps.Clone(sealed.Options))
	}, func() error {
		next, err := e2ee.MintSealedNode(parentID, p.cfg.ParentKey)
		if err == nil {
			ref = next
			e2ee.AddNodeRef(sealed.Options, ref)
		}
		return err
	})
	if err != nil {
		return classify(err)
	}
	if resp == nil || !resp.Success {
		return responseError("ul", resp)
	}

	entry := Entry{Name: name, Path: rel, ID: ref.ID, Size: -1}
	var payload api.UploadPayload
	if json.Unmarshal(resp.Raw, &payload) == nil {
		if payload.NodeID != "" {
			entry.ID = strings.ToLower(payload.NodeID)
		}
		entry.ETag = payload.ETag
	}
	if info, err := os.Stat(plainPath); err == nil {
		entry.Size = info.Size()
	}
	p.remember(entry)
	e2ee.PropagateNameToShares(ctx, entry.ID, name)
	return nil
}

func (p *PigCloud) Remove(ctx context.Context, rels []string, permanent bool) []error {
	errs := make([]error, len(rels))
	after := p.mark()
	var ids []string
	var pending []int
	for i, rel := range rels {
		entry, err := p.Stat(ctx, rel)
		if errors.Is(err, ErrNotExist) {
			entry, err = p.lookup(ctx, rel, after)
		}
		switch {
		case errors.Is(err, ErrNotExist):
		case err != nil:
			errs[i] = err
		case entry.IsDir || entry.ID == "":
			errs[i] = fmt.Errorf("%s: %w", rel, ErrRefused)
		default:
			ids = append(ids, entry.ID)
			pending = append(pending, i)
		}
	}
	if len(ids) == 0 {
		return errs
	}
	encoded, err := json.Marshal(ids)
	if err != nil {
		return fill(errs, pending, err)
	}
	options := map[string]string{"source": "/" + p.root + "/*", "glob-matches": string(encoded)}
	if permanent {
		options["permanent"] = "true"
	}
	resp, err := p.cfg.Client.Execute(ctx, "rm", options)
	if err != nil {
		return fill(errs, pending, classify(err))
	}
	if !resp.Success {
		return fill(errs, pending, responseError("rm", resp))
	}
	var payload api.RemovePayload
	complete := json.Unmarshal(resp.Raw, &payload) == nil && payload.Count == len(ids)
	for _, i := range pending {
		p.forget(rels[i])
	}
	if complete {
		return errs
	}
	for _, i := range pending {
		dir, _ := splitRel(rels[i])
		p.invalidate(dir)
	}
	for _, i := range pending {
		if _, err := p.Stat(ctx, rels[i]); err == nil {
			errs[i] = fmt.Errorf("%s: the server kept it", rels[i])
		} else if !errors.Is(err, ErrNotExist) {
			errs[i] = err
		}
	}
	return errs
}

func fill(errs []error, idx []int, err error) []error {
	for _, i := range idx {
		errs[i] = err
	}
	return errs
}

var _ Remote = (*PigCloud)(nil)
