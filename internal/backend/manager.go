package backend

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/rclone/rclone/fs"
	"github.com/rclone/rclone/fs/config"
	"github.com/rclone/rclone/fs/config/configmap"
	"github.com/rclone/rclone/fs/hash"
	"github.com/rclone/rclone/fs/object"
	"github.com/rclone/rclone/fs/operations"
	"github.com/rclone/rclone/fs/walk"

	"kumafs/internal/store"
)

var (
	ErrNotFound     = errors.New("object or directory not found")
	ErrIsDir        = errors.New("path is a directory")
	ErrInvalidRange = errors.New("requested range not satisfiable")
)

// EntryMeta is the normalized metadata returned for any rclone object or directory.
type EntryMeta struct {
	Key          string    `json:"key"`  // relative path within the mounted fs
	Name         string    `json:"name"` // base file or directory name
	IsDir        bool      `json:"is_dir"`
	Size         int64     `json:"size"`
	ETag         string    `json:"etag"`
	ContentType  string    `json:"content_type"`
	LastModified time.Time `json:"last_modified"`
}

// Manager wraps embedded rclone backend lifecycle, caching, config sync, and unified file operations.
type Manager struct {
	store   *store.Store
	quota   *store.DiskQuota
	tempDir string
	logger  *slog.Logger

	configMu sync.Mutex // serializes global rclone config.Data() mutations and Saves
	initMu   sync.Map   // cacheKey -> *sync.Mutex (singleflight GetFs)

	mu      sync.RWMutex
	fsCache map[string]fs.Fs
	mappers map[string]*sqlMapper // channelID -> shared mapper so OAuth rotations propagate across mounts
	gen     map[string]uint64     // channelID -> invalidation generation

	driveMu               sync.Mutex
	driveSvcs             map[string]*drivePagedClient
	folderIDCache         map[string]driveFolderCacheEntry
	driveEndpointOverride string // test hook for httptest mock Drive v3 API
}

func NewManager(rcloneConfPath, tempDir string, st *store.Store, quota *store.DiskQuota, logger *slog.Logger) (*Manager, error) {
	_ = rcloneConfPath
	if err := os.MkdirAll(tempDir, 0o755); err != nil {
		return nil, err
	}
	config.SetData(newMemConfigStorage())

	// Silence noisy internal defaults; our gateway owns structured logging.
	ci := fs.GetConfig(context.Background())
	ci.UseServerModTime = true
	ci.LowLevelRetries = 5

	m := &Manager{
		store:   st,
		quota:   quota,
		tempDir: tempDir,
		logger:  logger,
		fsCache:       make(map[string]fs.Fs),
		mappers:       make(map[string]*sqlMapper),
		gen:           make(map[string]uint64),
		driveSvcs:     make(map[string]*drivePagedClient),
		folderIDCache: make(map[string]driveFolderCacheEntry),
	}
	if err := m.SyncRcloneConfig(context.Background()); err != nil {
		logger.Warn("initial rclone config sync warning", "err", err)
	}
	return m, nil
}

// Close shuts down all cached rclone backend instances cleanly.
func (m *Manager) Close() {
	m.InvalidateAll()
}

func oauthTokenExpiry(raw string) (time.Time, bool) {
	if strings.TrimSpace(raw) == "" {
		return time.Time{}, false
	}
	var tok struct {
		Expiry time.Time `json:"expiry"`
	}
	if err := json.Unmarshal([]byte(raw), &tok); err != nil || tok.Expiry.IsZero() {
		return time.Time{}, false
	}
	return tok.Expiry, true
}

// SyncRcloneConfig writes all SQLite/MySQL channels into rclone's config data so meta-backends
// (union, crypt, alias) can reference other channels as `<channelName>:<path>`.
// If rclone.conf already contains a newer refreshed OAuth token than DB (e.g. updated by a
// meta-backend directly), the newer token is preserved and persisted back to DB.
func (m *Manager) SyncRcloneConfig(ctx context.Context) error {
	channels, err := m.store.ListChannels(ctx)
	if err != nil {
		return err
	}
	m.configMu.Lock()
	defer m.configMu.Unlock()

	data := config.Data()
	existing := make(map[string]bool)
	for _, name := range data.GetSectionList() {
		existing[name] = true
	}

	active := make(map[string]bool, len(channels))
	for _, ch := range channels {
		active[ch.Name] = true
		pwOpts := PasswordOptionNames(ch.Provider)
		data.SetValue(ch.Name, "type", ch.Provider)
		for k, v := range ch.Config {
			if k == "type" {
				continue
			}
			val := v
			if k == "token" && existing[ch.Name] {
				if confTok, ok := data.GetValue(ch.Name, "token"); ok && confTok != "" && confTok != v {
					confExp, confOK := oauthTokenExpiry(confTok)
					dbExp, dbOK := oauthTokenExpiry(v)
					if confOK && (!dbOK || confExp.After(dbExp)) {
						val = confTok
						_ = m.store.UpdateChannelConfigKey(ctx, ch.ID, "token", confTok)
						ch.Config["token"] = confTok
					}
				}
			}
			if pwOpts[k] && val != "" {
				val = ObscureValue(val)
			}
			data.SetValue(ch.Name, k, val)
		}
		// Remove stale keys that are no longer in ch.Config
		for _, k := range data.GetKeyList(ch.Name) {
			if k == "type" {
				continue
			}
			if _, ok := ch.Config[k]; !ok {
				data.DeleteKey(ch.Name, k)
			}
		}
	}
	for name := range existing {
		if !active[name] {
			data.DeleteSection(name)
		}
	}
	if err := data.Save(); err != nil {
		return err
	}
	return nil
}

// InvalidateChannel clears cached fs.Fs instances & shared mapper for a channel and re-syncs rclone.conf.
func (m *Manager) InvalidateChannel(channelID string) {
	var evicted []fs.Fs
	m.mu.Lock()
	m.gen[channelID]++
	delete(m.mappers, channelID)
	prefix := channelID + "|"
	for k, f := range m.fsCache {
		if strings.HasPrefix(k, prefix) {
			evicted = append(evicted, f)
			delete(m.fsCache, k)
		}
	}
	m.mu.Unlock()
	m.driveMu.Lock()
	delete(m.driveSvcs, channelID)
	m.driveMu.Unlock()
	m.InvalidateDriveFolderCache(channelID)
	shutdownEvicted(evicted)
	_ = m.SyncRcloneConfig(context.Background())
}

// InvalidateAll clears the entire fs.Fs cache and shared mappers.
func (m *Manager) InvalidateAll() {
	m.mu.Lock()
	evicted := make([]fs.Fs, 0, len(m.fsCache))
	for k, f := range m.fsCache {
		evicted = append(evicted, f)
		if idx := strings.IndexByte(k, '|'); idx > 0 {
			m.gen[k[:idx]]++
		}
	}
	for cid := range m.mappers {
		m.gen[cid]++
	}
	m.fsCache = make(map[string]fs.Fs)
	m.mappers = make(map[string]*sqlMapper)
	m.mu.Unlock()
	m.driveMu.Lock()
	m.driveSvcs = make(map[string]*drivePagedClient)
	m.folderIDCache = make(map[string]driveFolderCacheEntry)
	m.driveMu.Unlock()
	shutdownEvicted(evicted)
}

func (m *Manager) getOrCreateMapper(ch *store.Channel) *sqlMapper {
	m.mu.Lock()
	defer m.mu.Unlock()
	if existing, ok := m.mappers[ch.ID]; ok {
		return existing
	}
	pwOpts := PasswordOptionNames(ch.Provider)
	chName := ch.Name
	mapper := newSQLMapper(ch, m.store, m.logger, func(_, key, val string) {
		// Keep rclone.conf synchronized safely for all updated keys (including refreshed OAuth tokens).
		m.configMu.Lock()
		defer m.configMu.Unlock()
		confVal := val
		if pwOpts[key] && confVal != "" {
			confVal = ObscureValue(confVal)
		}
		data := config.Data()
		data.SetValue(chName, key, confVal)
		_ = data.Save()
	})
	m.mappers[ch.ID] = mapper
	return mapper
}

func shutdownEvicted(evicted []fs.Fs) {
	for _, f := range evicted {
		if sh, ok := f.(fs.Shutdowner); ok {
			go func(s fs.Shutdowner) {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				_ = s.Shutdown(ctx)
			}(sh)
		}
	}
}

// GetFs returns a cached or freshly instantiated rclone fs.Fs for a Channel + subPath.
// Calling ri.NewFs directly bypasses Windows drive-letter colon ambiguity in fs.NewFs("name:P:\\path").
// A non-canceled context is passed to instantiateFs because OAuth2 backends (e.g. Google Drive,
// OneDrive, GCS) retain the NewFs context inside oauthutil.TokenSource for the lifetime of the
// cached fs.Fs; tying it to a single HTTP request would cause later token refreshes to fail with
// "context canceled".
func (m *Manager) GetFs(ctx context.Context, ch *store.Channel, subPath string, autoCreate bool) (fs.Fs, error) {
	normSub := NormalizeRelPath(subPath)
	cacheKey := ch.ID + "|" + normSub

	m.mu.RLock()
	cached, ok := m.fsCache[cacheKey]
	m.mu.RUnlock()
	if ok {
		return cached, nil
	}

	// Singleflight per cacheKey prevents duplicate fs.Fs creation and goroutine leaks.
	lockVal, _ := m.initMu.LoadOrStore(cacheKey, &sync.Mutex{})
	keyMu := lockVal.(*sync.Mutex)
	keyMu.Lock()
	defer keyMu.Unlock()

	m.mu.RLock()
	cached, ok = m.fsCache[cacheKey]
	startGen := m.gen[ch.ID]
	m.mu.RUnlock()
	if ok {
		return cached, nil
	}

	f, err := m.instantiateFs(context.WithoutCancel(ctx), ch, normSub, autoCreate, true)
	if err != nil {
		return nil, err
	}

	m.mu.Lock()
	if m.gen[ch.ID] == startGen {
		m.fsCache[cacheKey] = f
	}
	m.mu.Unlock()
	return f, nil
}

func (m *Manager) instantiateFs(ctx context.Context, ch *store.Channel, subPath string, autoCreate, persistUpdates bool) (fs.Fs, error) {
	ri, err := fs.Find(ch.Provider)
	if err != nil {
		return nil, fmt.Errorf("unknown provider %q: %w", ch.Provider, err)
	}

	fullRoot := joinProviderRoot(ch.Provider, ch.RootPath, subPath)
	if ch.Provider == "local" && fullRoot != "" && autoCreate {
		if err := os.MkdirAll(fullRoot, 0o755); err != nil {
			return nil, fmt.Errorf("create local mount directory %q: %w", fullRoot, err)
		}
	}

	var mapper configmap.Mapper
	if persistUpdates && ch.ID != "" {
		mapper = m.getOrCreateMapper(ch)
	} else {
		mapper = newSQLMapper(ch, nil, m.logger, nil)
	}

	// Build configmap.Simple overlay wrapped with default options from ri.Options.
	cfgMap := buildConfigMap(ri, mapper)
	f, err := ri.NewFs(ctx, ch.Name, fullRoot, cfgMap)
	if err != nil {
		if errors.Is(err, fs.ErrorDirNotFound) && autoCreate && ch.Provider != "http" {
			// Try opening parent and making dir, or just return if backend doesn't support it.
			baseFs, berr := ri.NewFs(ctx, ch.Name, joinProviderRoot(ch.Provider, ch.RootPath, ""), cfgMap)
			if berr == nil {
				defer shutdownEvicted([]fs.Fs{baseFs})
				if subPath != "" {
					if mkErr := baseFs.Mkdir(ctx, subPath); mkErr == nil {
						f, err = ri.NewFs(ctx, ch.Name, fullRoot, cfgMap)
					}
				}
			}
		}
		if err != nil {
			return nil, fmt.Errorf("init backend %s (%s): %w", ch.Name, ch.Provider, err)
		}
	}
	return f, nil
}

func buildConfigMap(ri *fs.RegInfo, primary configmap.Mapper) *configmap.Map {
	defaults := configmap.Simple{}
	for _, opt := range ri.Options {
		if opt.Default != nil {
			// Only populate non-empty defaults to avoid overriding backend dynamic behavior.
			s := fmt.Sprint(opt.Default)
			if s != "" && s != "[]" && s != "<nil>" {
				defaults[opt.Name] = s
			}
		}
	}
	var m configmap.Map
	m.AddGetter(primary, configmap.PriorityNormal)
	m.AddGetter(defaults, configmap.PriorityDefault)
	m.AddSetter(primary)
	return &m
}

func joinProviderRoot(provider, rootPath, subPath string) string {
	subPath = NormalizeRelPath(subPath)
	if provider == "local" {
		base := strings.TrimSpace(rootPath)
		if base == "" {
			base = "."
		}
		if subPath == "" {
			return filepath.Clean(base)
		}
		return filepath.Join(base, filepath.FromSlash(subPath))
	}
	base := strings.Trim(strings.ReplaceAll(strings.TrimSpace(rootPath), "\\", "/"), "/")
	if base == "" {
		return subPath
	}
	if subPath == "" {
		return base
	}
	return path.Join(base, subPath)
}

// NormalizeRelPath cleans a virtual key or sub-path into a forward-slash relative path without leading slash.
func NormalizeRelPath(p string) string {
	p = strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")
	if p == "" || p == "/" || p == "." {
		return ""
	}
	cleaned := path.Clean("/" + p)
	cleaned = strings.TrimPrefix(cleaned, "/")
	if cleaned == "." {
		return ""
	}
	return cleaned
}

// TestChannel verifies connectivity to a Channel by listing its root directory.
func (m *Manager) TestChannel(ctx context.Context, ch *store.Channel) (latency time.Duration, entryCount int, err error) {
	testCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	// Ensure saved channels persist rotated OAuth2 refresh tokens (e.g. OneDrive/GDrive/GCS).
	persist := ch.ID != ""
	start := time.Now()
	f, err := m.instantiateFs(testCtx, ch, "", ch.Provider == "local", persist)
	if err != nil {
		return time.Since(start), 0, err
	}
	defer shutdownEvicted([]fs.Fs{f})
	entries, err := f.List(testCtx, "")
	latency = time.Since(start)
	if err != nil {
		if errors.Is(err, fs.ErrorDirNotFound) {
			return latency, 0, nil
		}
		return latency, 0, err
	}
	return latency, len(entries), nil
}

// Stat returns metadata for a file or directory relative to f.
func (m *Manager) Stat(ctx context.Context, f fs.Fs, relPath string) (*EntryMeta, error) {
	relPath = NormalizeRelPath(relPath)
	if relPath == "" {
		return &EntryMeta{
			Key:          "",
			Name:         "",
			IsDir:        true,
			LastModified: time.Now().UTC(),
		}, nil
	}

	obj, err := f.NewObject(ctx, relPath)
	if err == nil {
		return objectToMeta(ctx, obj), nil
	}
	if !errors.Is(err, fs.ErrorObjectNotFound) && !errors.Is(err, fs.ErrorIsDir) {
		return nil, err
	}

	// Check if relPath is a directory by listing its parent directory.
	parentDir := path.Dir(relPath)
	if parentDir == "." {
		parentDir = ""
	}
	baseName := path.Base(relPath)
	entries, lerr := f.List(ctx, parentDir)
	if lerr != nil {
		if errors.Is(lerr, fs.ErrorDirNotFound) {
			return nil, ErrNotFound
		}
		return nil, lerr
	}
	for _, entry := range entries {
		if dir, ok := entry.(fs.Directory); ok {
			if path.Base(dir.Remote()) == baseName {
				return dirToMeta(dir), nil
			}
		}
	}
	return nil, ErrNotFound
}

// List lists immediate entries in a directory relative to f.
func (m *Manager) List(ctx context.Context, f fs.Fs, dirPath string) ([]*EntryMeta, error) {
	dirPath = NormalizeRelPath(dirPath)
	entries, err := f.List(ctx, dirPath)
	if err != nil {
		if errors.Is(err, fs.ErrorDirNotFound) {
			return []*EntryMeta{}, nil
		}
		return nil, err
	}
	out := make([]*EntryMeta, 0, len(entries))
	for _, e := range entries {
		switch v := e.(type) {
		case fs.Object:
			out = append(out, objectToMeta(ctx, v))
		case fs.Directory:
			out = append(out, dirToMeta(v))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsDir != out[j].IsDir {
			return out[i].IsDir
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// ListRecursive powers S3 ListObjects / ListObjectsV2.
// When delimiter == "/", it performs a single directory listing call at the prefix directory boundary.
func (m *Manager) ListRecursive(ctx context.Context, f fs.Fs, prefix, delimiter string) (objects []*EntryMeta, commonPrefixes []string, err error) {
	prefix = strings.TrimPrefix(strings.ReplaceAll(prefix, "\\", "/"), "/")

	if delimiter == "/" {
		baseDir := ""
		if idx := strings.LastIndexByte(prefix, '/'); idx >= 0 {
			baseDir = prefix[:idx]
		}
		entries, lerr := f.List(ctx, baseDir)
		if lerr != nil {
			if errors.Is(lerr, fs.ErrorDirNotFound) {
				return nil, nil, nil
			}
			return nil, nil, lerr
		}
		cpSet := make(map[string]struct{})
		for _, e := range entries {
			switch v := e.(type) {
			case fs.Object:
				k := strings.TrimPrefix(v.Remote(), "/")
				if prefix == "" || strings.HasPrefix(k, prefix) {
					objects = append(objects, objectToMeta(ctx, v))
				}
			case fs.Directory:
				cp := strings.TrimSuffix(strings.TrimPrefix(v.Remote(), "/"), "/") + "/"
				if prefix == "" || strings.HasPrefix(cp, prefix) {
					if _, exists := cpSet[cp]; !exists {
						cpSet[cp] = struct{}{}
						commonPrefixes = append(commonPrefixes, cp)
					}
				}
			}
		}
		sort.Slice(objects, func(i, j int) bool { return objects[i].Key < objects[j].Key })
		sort.Strings(commonPrefixes)
		return objects, commonPrefixes, nil
	}

	// Recursive listing (delimiter == "" or custom delimiter)
	baseDir := ""
	if idx := strings.LastIndexByte(prefix, '/'); idx >= 0 {
		baseDir = prefix[:idx]
	}

	cpSet := make(map[string]struct{})
	var mu sync.Mutex
	werr := walk.ListR(ctx, f, baseDir, false, -1, walk.ListAll, func(entries fs.DirEntries) error {
		mu.Lock()
		defer mu.Unlock()
		for _, e := range entries {
			obj, ok := e.(fs.Object)
			if !ok {
				continue
			}
			k := strings.TrimPrefix(obj.Remote(), "/")
			if prefix != "" && !strings.HasPrefix(k, prefix) {
				continue
			}
			if delimiter != "" {
				rest := strings.TrimPrefix(k, prefix)
				if idx := strings.Index(rest, delimiter); idx >= 0 {
					cp := prefix + rest[:idx+len(delimiter)]
					if _, exists := cpSet[cp]; !exists {
						cpSet[cp] = struct{}{}
						commonPrefixes = append(commonPrefixes, cp)
					}
					continue
				}
			}
			objects = append(objects, objectToMeta(ctx, obj))
		}
		return nil
	})
	if werr != nil && !errors.Is(werr, fs.ErrorDirNotFound) {
		return nil, nil, werr
	}
	sort.Slice(objects, func(i, j int) bool { return objects[i].Key < objects[j].Key })
	sort.Strings(commonPrefixes)
	return objects, commonPrefixes, nil
}

// OpenStream opens an object for reading, optionally restricted to a byte range [rangeStart, rangeEnd].
// Pass rangeStart = -1 and rangeEnd = -1 for a full download.
func (m *Manager) OpenStream(ctx context.Context, f fs.Fs, relPath string, rangeStart, rangeEnd int64) (rc io.ReadCloser, meta *EntryMeta, isPartial bool, contentRange string, length int64, err error) {
	relPath = NormalizeRelPath(relPath)
	obj, err := f.NewObject(ctx, relPath)
	if err != nil {
		if errors.Is(err, fs.ErrorObjectNotFound) {
			return nil, nil, false, "", 0, ErrNotFound
		}
		if errors.Is(err, fs.ErrorIsDir) {
			return nil, nil, false, "", 0, ErrIsDir
		}
		return nil, nil, false, "", 0, err
	}

	meta = objectToMeta(ctx, obj)
	total := meta.Size

	if rangeStart >= 0 || rangeEnd >= 0 {
		start := rangeStart
		end := rangeEnd
		if start < 0 && end >= 0 {
			// Suffix range (last N bytes)
			if end == 0 || total == 0 {
				return nil, meta, false, "", 0, ErrInvalidRange
			}
			start = total - end
			if start < 0 {
				start = 0
			}
			end = total - 1
		} else {
			if start >= total {
				return nil, meta, false, "", 0, ErrInvalidRange
			}
			if end < 0 || end >= total {
				end = total - 1
			}
			if end < start {
				return nil, meta, false, "", 0, ErrInvalidRange
			}
		}

		opt := fs.RangeOption{Start: start, End: end}
		rc, err = obj.Open(ctx, &opt)
		if err != nil {
			return nil, nil, false, "", 0, err
		}
		cr := fmt.Sprintf("bytes %d-%d/%d", start, end, total)
		return rc, meta, true, cr, end - start + 1, nil
	}

	rc, err = obj.Open(ctx)
	if err != nil {
		return nil, nil, false, "", 0, err
	}
	return rc, meta, false, "", total, nil
}

// CanStreamUnknownSize reports whether f supports streaming uploads with unknown Content-Length (size == -1).
func (m *Manager) CanStreamUnknownSize(f fs.Fs) bool {
	return f.Features().PutStream != nil
}

// PutStream writes an object stream to f, computing MD5 ETag on the fly.
// If size < 0 and the backend lacks PutStream, it spools cleanly to TempDir under DiskQuota.
func (m *Manager) PutStream(ctx context.Context, f fs.Fs, relPath string, r io.Reader, size int64, contentType string, modTime time.Time) (*EntryMeta, string, error) {
	relPath = NormalizeRelPath(relPath)
	if relPath == "" {
		return nil, "", ErrIsDir
	}
	if modTime.IsZero() {
		modTime = time.Now().UTC()
	}
	resolvedCT := ResolveContentType(contentType, relPath)

	hasher := md5.New()
	tr := io.TeeReader(r, hasher)

	if size >= 0 {
		srcInfo := object.NewStaticObjectInfo(relPath, modTime, size, true, nil, f).WithMimeType(resolvedCT)
		obj, err := f.Put(ctx, tr, srcInfo)
		if err != nil {
			return nil, "", err
		}
		etag := hex.EncodeToString(hasher.Sum(nil))
		meta := objectToMeta(ctx, obj)
		if meta.ETag == "" {
			meta.ETag = etag
		}
		return meta, etag, nil
	}

	// Unknown length: prefer native PutStream
	if putStream := f.Features().PutStream; putStream != nil {
		srcInfo := object.NewStaticObjectInfo(relPath, modTime, -1, true, nil, f).WithMimeType(resolvedCT)
		obj, err := putStream(ctx, tr, srcInfo)
		if err != nil {
			return nil, "", err
		}
		etag := hex.EncodeToString(hasher.Sum(nil))
		meta := objectToMeta(ctx, obj)
		if meta.ETag == "" {
			meta.ETag = etag
		}
		return meta, etag, nil
	}

	// Fallback: bounded temp spool file so we can supply exact size to f.Put
	tmpPath := filepath.Join(m.tempDir, "put-"+uuid.NewString()+".tmp")
	tf, err := os.Create(tmpPath)
	if err != nil {
		return nil, "", err
	}
	qw := store.NewQuotaWriter(ctx, m.quota, tf, 0, 30*time.Second)
	_, copyErr := io.Copy(qw, tr)
	if copyErr != nil {
		_ = tf.Close()
		_ = os.Remove(tmpPath)
		qw.Rollback()
		return nil, "", copyErr
	}
	written := qw.Finalize()
	defer func() {
		_ = tf.Close()
		_ = os.Remove(tmpPath)
		m.quota.Release(written)
	}()

	if _, err := tf.Seek(0, io.SeekStart); err != nil {
		return nil, "", err
	}
	srcInfo := object.NewStaticObjectInfo(relPath, modTime, written, true, nil, f).WithMimeType(resolvedCT)
	obj, err := f.Put(ctx, tf, srcInfo)
	if err != nil {
		return nil, "", err
	}
	etag := hex.EncodeToString(hasher.Sum(nil))
	meta := objectToMeta(ctx, obj)
	if meta.ETag == "" {
		meta.ETag = etag
	}
	return meta, etag, nil
}

// Mkdir creates a directory at dirPath relative to f.
func (m *Manager) Mkdir(ctx context.Context, f fs.Fs, dirPath string) error {
	dirPath = NormalizeRelPath(dirPath)
	return f.Mkdir(ctx, dirPath)
}

// Rmdir removes a single empty directory at dirPath relative to f.
// Mount root ("") and missing directories are treated as no-ops.
func (m *Manager) Rmdir(ctx context.Context, f fs.Fs, dirPath string) error {
	dirPath = NormalizeRelPath(dirPath)
	if dirPath == "" {
		return nil
	}
	if !f.Features().CanHaveEmptyDirectories {
		return nil
	}
	if err := f.Rmdir(ctx, dirPath); err != nil {
		if errors.Is(err, fs.ErrorDirNotFound) {
			return nil
		}
		return err
	}
	return nil
}

func parentRelDir(p string) string {
	d := path.Dir(p)
	if d == "." || d == "/" {
		return ""
	}
	return d
}

// PruneEmptyParents removes empty ancestor directories for rawKeys on backends that support empty dirs.
// It stops at the mount root and respects allowDir when provided.
// Candidate directories are processed deepest-first and non-empty branches short-circuit ancestor checks.
func (m *Manager) PruneEmptyParents(ctx context.Context, f fs.Fs, rawKeys []string, allowDir func(dir string) bool) int {
	if len(rawKeys) == 0 || !f.Features().CanHaveEmptyDirectories {
		return 0
	}
	candidates := make(map[string]struct{})
	for _, raw := range rawKeys {
		trimmed := strings.TrimSpace(strings.ReplaceAll(raw, "\\", "/"))
		hasTrailingSlash := strings.HasSuffix(trimmed, "/")
		norm := NormalizeRelPath(raw)
		if norm == "" {
			continue
		}
		dir := parentRelDir(norm)
		if hasTrailingSlash {
			dir = norm
		}
		for dir != "" {
			if allowDir != nil && !allowDir(dir) {
				break
			}
			candidates[dir] = struct{}{}
			dir = parentRelDir(dir)
		}
	}
	if len(candidates) == 0 {
		return 0
	}

	dirs := make([]string, 0, len(candidates))
	for d := range candidates {
		dirs = append(dirs, d)
	}
	sort.Slice(dirs, func(i, j int) bool {
		ci := strings.Count(dirs[i], "/")
		cj := strings.Count(dirs[j], "/")
		if ci != cj {
			return ci > cj
		}
		if len(dirs[i]) != len(dirs[j]) {
			return len(dirs[i]) > len(dirs[j])
		}
		return dirs[i] < dirs[j]
	})

	nonEmpty := make(map[string]bool)
	removed := 0
	for _, dir := range dirs {
		if nonEmpty[dir] {
			continue
		}
		err := f.Rmdir(ctx, dir)
		if err == nil {
			removed++
			continue
		}
		if errors.Is(err, fs.ErrorDirNotFound) {
			continue
		}
		// Directory is non-empty or cannot be removed: skip its ancestors to avoid redundant backend calls.
		for cur := dir; cur != ""; cur = parentRelDir(cur) {
			nonEmpty[cur] = true
		}
	}
	return removed
}

// DeleteObject deletes a single file. If idempotent is true, missing objects return nil.
func (m *Manager) DeleteObject(ctx context.Context, f fs.Fs, relPath string, idempotent bool) error {
	relPath = NormalizeRelPath(relPath)
	obj, err := f.NewObject(ctx, relPath)
	if err != nil {
		if errors.Is(err, fs.ErrorObjectNotFound) {
			if idempotent {
				return nil
			}
			return ErrNotFound
		}
		if errors.Is(err, fs.ErrorIsDir) {
			return ErrIsDir
		}
		return err
	}
	return obj.Remove(ctx)
}

// RemoveAll deletes a file or recursively removes a directory.
func (m *Manager) RemoveAll(ctx context.Context, f fs.Fs, relPath string) error {
	relPath = NormalizeRelPath(relPath)
	if relPath == "" {
		return errors.New("cannot delete mount root")
	}
	obj, err := f.NewObject(ctx, relPath)
	if err == nil {
		return obj.Remove(ctx)
	}
	if !errors.Is(err, fs.ErrorObjectNotFound) && !errors.Is(err, fs.ErrorIsDir) {
		return err
	}
	if err := operations.Purge(ctx, f, relPath); err != nil {
		if errors.Is(err, fs.ErrorDirNotFound) {
			return ErrNotFound
		}
		return err
	}
	return nil
}

// CopyObject copies an object between two fs.Fs instances (server-side copy when supported).
func (m *Manager) CopyObject(ctx context.Context, srcFs fs.Fs, srcRel string, dstFs fs.Fs, dstRel string) (*EntryMeta, error) {
	srcRel = NormalizeRelPath(srcRel)
	dstRel = NormalizeRelPath(dstRel)
	srcObj, err := srcFs.NewObject(ctx, srcRel)
	if err != nil {
		if errors.Is(err, fs.ErrorObjectNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	dstObj, err := operations.Copy(ctx, dstFs, nil, dstRel, srcObj)
	if err != nil {
		return nil, err
	}
	return objectToMeta(ctx, dstObj), nil
}

// Move moves a file or directory from src to dst.
func (m *Manager) Move(ctx context.Context, srcFs fs.Fs, srcRel string, dstFs fs.Fs, dstRel string) error {
	srcRel = NormalizeRelPath(srcRel)
	dstRel = NormalizeRelPath(dstRel)
	meta, err := m.Stat(ctx, srcFs, srcRel)
	if err != nil {
		return err
	}
	if !meta.IsDir {
		srcObj, err := srcFs.NewObject(ctx, srcRel)
		if err != nil {
			return err
		}
		_, err = operations.Move(ctx, dstFs, nil, dstRel, srcObj)
		return err
	}
	return m.MoveDir(ctx, srcFs, srcRel, dstFs, dstRel)
}

// MoveDir moves a directory path cleanly between srcFs/srcRel and dstFs/dstRel.
func (m *Manager) MoveDir(ctx context.Context, srcFs fs.Fs, srcRel string, dstFs fs.Fs, dstRel string) error {
	srcRel = NormalizeRelPath(srcRel)
	dstRel = NormalizeRelPath(dstRel)
	if srcFs.Name() == dstFs.Name() && srcFs.Root() == dstFs.Root() {
		if srcRel == dstRel {
			return nil
		}
		if srcRel == "" || strings.HasPrefix(dstRel, srcRel+"/") {
			return errors.New("cannot move directory into itself")
		}
	}
	entries, err := m.List(ctx, srcFs, srcRel)
	if err != nil {
		return err
	}
	if err := dstFs.Mkdir(ctx, dstRel); err != nil {
		return err
	}
	for _, e := range entries {
		childDst := path.Join(dstRel, e.Name)
		if e.IsDir {
			if err := m.MoveDir(ctx, srcFs, e.Key, dstFs, childDst); err != nil {
				return err
			}
		} else {
			srcObj, oerr := srcFs.NewObject(ctx, e.Key)
			if oerr != nil {
				return oerr
			}
			if _, merr := operations.Move(ctx, dstFs, nil, childDst, srcObj); merr != nil {
				return merr
			}
		}
	}
	return srcFs.Rmdir(ctx, srcRel)
}

func objectToMeta(ctx context.Context, obj fs.Object) *EntryMeta {
	key := strings.TrimPrefix(strings.ReplaceAll(obj.Remote(), "\\", "/"), "/")
	mod := obj.ModTime(ctx).UTC()
	size := obj.Size()

	etag := ""
	if h, err := obj.Hash(ctx, hash.MD5); err == nil && h != "" {
		etag = strings.ToLower(h)
	}
	if etag == "" {
		etag = fmt.Sprintf("%x-%x", mod.UnixNano(), size)
	}

	ct := ResolveContentType(fs.MimeType(ctx, obj), key)
	return &EntryMeta{
		Key:          key,
		Name:         path.Base(key),
		IsDir:        false,
		Size:         size,
		ETag:         etag,
		ContentType:  ct,
		LastModified: mod,
	}
}

func dirToMeta(dir fs.Directory) *EntryMeta {
	key := strings.TrimSuffix(strings.TrimPrefix(strings.ReplaceAll(dir.Remote(), "\\", "/"), "/"), "/")
	return &EntryMeta{
		Key:          key,
		Name:         path.Base(key),
		IsDir:        true,
		LastModified: dir.ModTime(context.Background()).UTC(),
	}
}
