package uploader

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"kumafs/internal/backend"
	"kumafs/internal/config"
	"kumafs/internal/sigv4"
	"kumafs/internal/store"
	"kumafs/internal/vfs"
)

var (
	ErrUploadNotFound     = errors.New("multipart upload not found")
	ErrInvalidPart        = errors.New("invalid multipart part")
	ErrPartETagMismatch   = errors.New("part etag mismatch")
	ErrAlreadyFlushedDiff = errors.New("part already flushed with different content")
)

// CompletePartInput represents one part requested in CompleteMultipartUpload.
type CompletePartInput struct {
	PartNumber int
	ETag       string
}

type pipeResult struct {
	meta *backend.EntryMeta
	etag string
	err  error
}

type uploadCoord struct {
	mu      sync.Mutex
	pipeMu  sync.Mutex
	ctx     context.Context
	cancel  context.CancelFunc
	flushCh chan struct{}

	pipeStarted bool
	pipeWriter  *io.PipeWriter
	doneCh      chan pipeResult
}

func (c *uploadCoord) setPipeWriter(pw *io.PipeWriter) {
	c.pipeMu.Lock()
	c.pipeWriter = pw
	c.pipeMu.Unlock()
}

func (c *uploadCoord) closePipeWithError(err error) {
	c.pipeMu.Lock()
	pw := c.pipeWriter
	c.pipeWriter = nil
	c.pipeMu.Unlock()
	if pw != nil {
		_ = pw.CloseWithError(err)
	}
}

func (c *uploadCoord) closePipe() {
	c.pipeMu.Lock()
	pw := c.pipeWriter
	c.pipeWriter = nil
	c.pipeMu.Unlock()
	if pw != nil {
		_ = pw.Close()
	}
}

func (c *uploadCoord) getPipeWriter() *io.PipeWriter {
	c.pipeMu.Lock()
	pw := c.pipeWriter
	c.pipeMu.Unlock()
	return pw
}

// Manager orchestrates S3 Multipart Uploads over ANY embedded rclone backend
// using a bounded sliding-window disk spool backed by pluggable metadata storage (SQLite / MySQL / Redis).
type Manager struct {
	cfg     *config.Config
	mpStore store.MultipartStore
	quota   *store.DiskQuota
	router  *vfs.Router
	logger  *slog.Logger

	flushSem chan struct{}

	mu     sync.Mutex
	coords map[string]*uploadCoord

	bgCtx    context.Context
	bgCancel context.CancelFunc
	bgWG     sync.WaitGroup
}

func NewManager(cfg *config.Config, mpStore store.MultipartStore, quota *store.DiskQuota, router *vfs.Router, logger *slog.Logger) (*Manager, error) {
	if err := os.MkdirAll(cfg.TempDir, 0o755); err != nil {
		return nil, fmt.Errorf("create temp dir: %w", err)
	}

	bgCtx, bgCancel := context.WithCancel(context.Background())
	m := &Manager{
		cfg:      cfg,
		mpStore:  mpStore,
		quota:    quota,
		router:   router,
		logger:   logger,
		flushSem: make(chan struct{}, cfg.FlushConcurrency),
		coords:   make(map[string]*uploadCoord),
		bgCtx:    bgCtx,
		bgCancel: bgCancel,
	}

	// Recover interrupted uploads & sweep orphaned temp files/dirs BEFORE calculating live quota.
	m.recoverUploadsOnBoot()
	m.cleanupOrphanSpool(bgCtx, true)
	used, _ := quota.InitFromDir(cfg.TempDir)
	logger.Info("initialized temp spool quota",
		"temp_dir", cfg.TempDir,
		"metadata_store", mpStore.BackendName(),
		"used_bytes", used,
		"soft_limit_bytes", quota.SoftLimit(),
		"hard_limit_bytes", quota.HardLimit(),
	)

	m.bgWG.Add(1)
	go m.gcLoop()
	return m, nil
}

func (m *Manager) StoreBackendName() string {
	return m.mpStore.BackendName()
}

func (m *Manager) Close() {
	m.bgCancel()
	m.mu.Lock()
	coords := make([]*uploadCoord, 0, len(m.coords))
	for _, c := range m.coords {
		coords = append(coords, c)
	}
	m.mu.Unlock()
	for _, c := range coords {
		c.cancel()
		c.closePipeWithError(errors.New("server shutting down"))
	}
	m.bgWG.Wait()
}

func (m *Manager) getOrCreateCoord(uploadID string, enablePipe bool) *uploadCoord {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.coords[uploadID]
	if !ok {
		ctx, cancel := context.WithCancel(m.bgCtx)
		c = &uploadCoord{
			ctx:     ctx,
			cancel:  cancel,
			flushCh: make(chan struct{}, 1),
		}
		m.coords[uploadID] = c
		if enablePipe {
			m.bgWG.Add(1)
			go m.flushWorker(uploadID, c)
		}
	}
	return c
}

func (m *Manager) removeCoord(uploadID string) {
	m.mu.Lock()
	c, ok := m.coords[uploadID]
	if ok {
		delete(m.coords, uploadID)
	}
	m.mu.Unlock()
	if ok {
		c.cancel()
		c.closePipeWithError(errors.New("upload cancelled"))
	}
}

func (m *Manager) signalFlush(uploadID string) {
	c := m.getOrCreateCoord(uploadID, true)
	select {
	case c.flushCh <- struct{}{}:
	default:
	}
}

func (m *Manager) uploadDir(uploadID string) string {
	return filepath.Join(m.cfg.TempDir, uploadID)
}

func (m *Manager) partPath(uploadID string, partNumber int) string {
	return filepath.Join(m.uploadDir(uploadID), fmt.Sprintf("part-%05d.part", partNumber))
}

func (m *Manager) CreateMultipartUpload(ctx context.Context, principal *vfs.Principal, bucket, key, contentType string) (string, error) {
	rm, err := m.router.Resolve(ctx, principal, bucket, key, true)
	if err != nil {
		return "", err
	}
	if contentType == "" {
		contentType = "application/octet-stream"
	}

	uploadID := uuid.NewString()
	if err := os.MkdirAll(m.uploadDir(uploadID), 0o755); err != nil {
		return "", fmt.Errorf("create upload dir: %w", err)
	}

	rec := &store.UploadRecord{
		UploadID:        uploadID,
		Bucket:          rm.Mount.Bucket,
		ObjectKey:       rm.Key,
		ContentType:     contentType,
		NextPartToFlush: 1,
		Status:          "active",
	}
	if err := m.mpStore.CreateUpload(ctx, rec); err != nil {
		_ = os.RemoveAll(m.uploadDir(uploadID))
		return "", err
	}
	return uploadID, nil
}

func (m *Manager) UploadPart(ctx context.Context, principal *vfs.Principal, uploadID string, partNumber int, body io.Reader, contentLength int64) (string, error) {
	if partNumber < 1 || partNumber > 10000 {
		return "", ErrInvalidPart
	}
	u, err := m.mpStore.GetUpload(ctx, uploadID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "", ErrUploadNotFound
		}
		return "", err
	}
	if u.Status != "active" {
		return "", ErrUploadNotFound
	}
	rm, err := m.router.Resolve(ctx, principal, u.Bucket, u.ObjectKey, true)
	if err != nil {
		return "", err
	}

	if err := os.MkdirAll(m.uploadDir(uploadID), 0o755); err != nil {
		return "", err
	}

	tmpFile := filepath.Join(m.uploadDir(uploadID), fmt.Sprintf("part-%05d.%s.tmp", partNumber, uuid.NewString()[:8]))
	f, err := os.Create(tmpFile)
	if err != nil {
		return "", err
	}

	// Reserve quota incrementally (prevents unknown-size streams / spoofed decoded length from bypassing limits).
	initialReserve := int64(0)
	if contentLength > 0 && contentLength <= 8*config.MiB {
		initialReserve = contentLength
		if err := m.quota.Reserve(ctx, initialReserve, 30*time.Second); err != nil {
			_ = f.Close()
			_ = os.Remove(tmpFile)
			return "", err
		}
	}
	qw := store.NewQuotaWriter(ctx, m.quota, f, initialReserve, 30*time.Second)

	hasher := md5.New()
	_, copyErr := io.Copy(io.MultiWriter(qw, hasher), body)
	if copyErr == nil {
		if pv, ok := body.(sigv4.PayloadVerifier); ok {
			copyErr = pv.Verify()
		}
	}
	closeErr := f.Close()
	if copyErr != nil || closeErr != nil {
		_ = os.Remove(tmpFile)
		qw.Rollback()
		if copyErr != nil {
			return "", copyErr
		}
		return "", closeErr
	}

	written := qw.Finalize()
	etag := hex.EncodeToString(hasher.Sum(nil))

	// Serialize commit phase under coord.mu against concurrent UploadPart, flushWorker, Complete, and Abort.
	coord := m.getOrCreateCoord(uploadID, false)
	coord.mu.Lock()
	defer coord.mu.Unlock()

	curUpload, gerr := m.mpStore.GetUpload(ctx, uploadID)
	if gerr != nil || curUpload.Status != "active" {
		_ = os.Remove(tmpFile)
		m.quota.Release(written)
		if errors.Is(gerr, store.ErrNotFound) || (gerr == nil && curUpload.Status != "active") {
			return "", ErrUploadNotFound
		}
		return "", gerr
	}

	existingPart, getPartErr := m.mpStore.GetPart(ctx, uploadID, partNumber)
	if getPartErr == nil && existingPart.State == "flushed" {
		_ = os.Remove(tmpFile)
		m.quota.Release(written)
		if existingPart.ETag == etag && existingPart.Size == written {
			return etag, nil
		}
		return "", ErrAlreadyFlushedDiff
	}

	var oldSize int64
	if getPartErr == nil && existingPart.State == "received" {
		oldSize = existingPart.Size
	}

	finalPath := m.partPath(uploadID, partNumber)
	if err := os.Rename(tmpFile, finalPath); err != nil {
		_ = os.Remove(tmpFile)
		m.quota.Release(written)
		return "", err
	}

	if err := m.mpStore.UpsertPart(ctx, &store.PartRecord{
		UploadID:   uploadID,
		PartNumber: partNumber,
		Size:       written,
		ETag:       etag,
		State:      "received",
		TempPath:   finalPath,
	}); err != nil {
		_ = os.Remove(finalPath)
		m.quota.Release(written)
		if oldSize > 0 {
			m.quota.Release(oldSize)
		}
		return "", err
	}
	if oldSize > 0 {
		m.quota.Release(oldSize)
	}

	if m.router.Backend().CanStreamUnknownSize(rm.Fs) {
		m.signalFlush(uploadID)
	}
	return etag, nil
}

func (m *Manager) ListParts(ctx context.Context, principal *vfs.Principal, uploadID string) (*store.UploadRecord, []*store.PartRecord, error) {
	u, err := m.mpStore.GetUpload(ctx, uploadID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil, ErrUploadNotFound
		}
		return nil, nil, err
	}
	if _, err := m.router.Resolve(ctx, principal, u.Bucket, u.ObjectKey, false); err != nil {
		return nil, nil, err
	}
	parts, err := m.mpStore.ListParts(ctx, uploadID)
	if err != nil {
		return nil, nil, err
	}
	return u, parts, nil
}

func (m *Manager) ListUploads(ctx context.Context, principal *vfs.Principal, bucket, prefix string) ([]*store.UploadRecord, error) {
	if _, err := m.router.Resolve(ctx, principal, bucket, prefix, false); err != nil {
		return nil, err
	}
	uploads, err := m.mpStore.ListActiveUploads(ctx, bucket, prefix)
	if err != nil || principal == nil {
		return uploads, err
	}
	filtered := make([]*store.UploadRecord, 0, len(uploads))
	for _, u := range uploads {
		if principal.CanAccess(bucket, u.ObjectKey, false) {
			filtered = append(filtered, u)
		}
	}
	return filtered, nil
}

func (m *Manager) AbortMultipartUpload(ctx context.Context, principal *vfs.Principal, uploadID string) error {
	u, err := m.mpStore.GetUpload(ctx, uploadID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ErrUploadNotFound
		}
		return err
	}
	if principal != nil {
		// Allow aborting even if the mount/channel was disabled or removed, as long as RBAC permits write.
		if !principal.CanAccess(u.Bucket, u.ObjectKey, true) {
			return vfs.ErrForbidden
		}
		if mount, merr := m.router.Store().GetMountByBucket(ctx, u.Bucket); merr == nil && !principal.CanAccessMount(mount) {
			return vfs.ErrForbidden
		}
	}

	m.mu.Lock()
	coord, exists := m.coords[uploadID]
	if exists {
		delete(m.coords, uploadID)
	}
	m.mu.Unlock()

	if exists {
		// Interrupt blocked flush/PutStream BEFORE waiting on coord.mu to avoid lock-order inversion.
		coord.cancel()
		coord.closePipeWithError(errors.New("upload aborted"))
		coord.mu.Lock()
		defer coord.mu.Unlock()
	}
	m.cleanupUploadFiles(uploadID)
	return m.mpStore.DeleteUpload(ctx, uploadID)
}

func (m *Manager) CompleteMultipartUpload(ctx context.Context, principal *vfs.Principal, uploadID string, reqParts []CompletePartInput) (string, *backend.EntryMeta, error) {
	if len(reqParts) == 0 {
		return "", nil, ErrInvalidPart
	}

	// Verify upload exists BEFORE creating coord to prevent unbounded m.coords leaks.
	preU, err := m.mpStore.GetUpload(ctx, uploadID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "", nil, ErrUploadNotFound
		}
		return "", nil, err
	}
	if preU.Status != "active" && preU.Status != "completing" {
		return "", nil, ErrUploadNotFound
	}

	coord := m.getOrCreateCoord(uploadID, false)
	coord.mu.Lock()
	defer coord.mu.Unlock()

	u, err := m.mpStore.GetUpload(ctx, uploadID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "", nil, ErrUploadNotFound
		}
		return "", nil, err
	}
	if u.Status != "active" && u.Status != "completing" {
		return "", nil, ErrUploadNotFound
	}
	rm, err := m.router.Resolve(ctx, principal, u.Bucket, u.ObjectKey, true)
	if err != nil {
		return "", nil, err
	}

	dbParts, err := m.mpStore.ListParts(ctx, uploadID)
	if err != nil {
		return "", nil, err
	}
	partMap := make(map[int]*store.PartRecord, len(dbParts))
	for _, p := range dbParts {
		partMap[p.PartNumber] = p
	}

	var orderedParts []*store.PartRecord
	selected := make(map[int]bool, len(reqParts))
	var totalSize int64
	prevNum := 0
	for _, rp := range reqParts {
		if rp.PartNumber <= prevNum {
			return "", nil, fmt.Errorf("%w: parts must be in ascending order", ErrInvalidPart)
		}
		prevNum = rp.PartNumber
		p, ok := partMap[rp.PartNumber]
		if !ok {
			return "", nil, fmt.Errorf("%w: missing part %d", ErrInvalidPart, rp.PartNumber)
		}
		wantETag := strings.Trim(strings.TrimSpace(rp.ETag), `"`)
		if wantETag != "" && !strings.EqualFold(wantETag, p.ETag) {
			return "", nil, fmt.Errorf("%w: part %d expected %s got %s", ErrPartETagMismatch, rp.PartNumber, p.ETag, wantETag)
		}
		selected[rp.PartNumber] = true
		orderedParts = append(orderedParts, p)
		totalSize += p.Size
	}

	// Ensure no already-flushed part was omitted (which would commit extra bytes silently)
	// and never attempt on-demand completion when flushed parts no longer exist on disk (e.g. post-crash).
	for _, p := range dbParts {
		if p.State == "flushed" {
			if !coord.pipeStarted {
				m.finalizeCleanupLocked(ctx, uploadID, coord)
				return "", nil, ErrUploadNotFound
			}
			if !selected[p.PartNumber] {
				coord.closePipeWithError(ErrInvalidPart)
				<-coord.doneCh
				m.finalizeCleanupLocked(ctx, uploadID, coord)
				return "", nil, fmt.Errorf("%w: already-flushed part %d cannot be omitted", ErrInvalidPart, p.PartNumber)
			}
		}
	}
	for _, p := range orderedParts {
		if !coord.pipeStarted && (p.State == "flushed" || (p.Size > 0 && p.TempPath == "")) {
			m.finalizeCleanupLocked(ctx, uploadID, coord)
			return "", nil, ErrUploadNotFound
		}
	}

	if err := m.mpStore.UpdateUploadStatus(ctx, uploadID, "completing"); err != nil {
		return "", nil, err
	}

	if coord.pipeStarted {
		for _, p := range orderedParts {
			if p.State == "flushed" {
				continue
			}
			if err := m.streamPartIntoPipeLocked(ctx, u, coord, p); err != nil {
				coord.closePipeWithError(err)
				<-coord.doneCh
				m.finalizeCleanupLocked(ctx, uploadID, coord)
				return "", nil, err
			}
		}
		coord.closePipe()
		res := <-coord.doneCh
		m.finalizeCleanupLocked(ctx, uploadID, coord)
		if res.err != nil {
			return "", nil, res.err
		}
		return computeMultipartETag(orderedParts), res.meta, nil
	}

	seqReader := &onDemandPartSequenceReader{
		parts: orderedParts,
		quota: m.quota,
	}
	defer seqReader.Close()

	meta, _, err := m.router.Backend().PutStream(ctx, rm.Fs, rm.Key, seqReader, totalSize, u.ContentType, time.Now().UTC())
	m.finalizeCleanupLocked(ctx, uploadID, coord)
	if err != nil {
		return "", nil, err
	}
	return computeMultipartETag(orderedParts), meta, nil
}

func (m *Manager) flushWorker(uploadID string, coord *uploadCoord) {
	defer m.bgWG.Done()
	for {
		select {
		case <-coord.ctx.Done():
			return
		case <-coord.flushCh:
			m.flushAvailableContiguous(coord.ctx, uploadID, coord)
		}
	}
}

func (m *Manager) flushAvailableContiguous(ctx context.Context, uploadID string, coord *uploadCoord) {
	select {
	case m.flushSem <- struct{}{}:
		defer func() { <-m.flushSem }()
	case <-ctx.Done():
		return
	}

	coord.mu.Lock()
	defer coord.mu.Unlock()

	u, err := m.mpStore.GetUpload(ctx, uploadID)
	if err != nil || u.Status != "active" {
		return
	}

	for {
		if ctx.Err() != nil {
			return
		}
		part, err := m.mpStore.GetPart(ctx, uploadID, u.NextPartToFlush)
		if err != nil || part.State != "received" {
			return
		}

		if !coord.pipeStarted {
			rm, err := m.router.Resolve(ctx, nil, u.Bucket, u.ObjectKey, true)
			if err != nil || !m.router.Backend().CanStreamUnknownSize(rm.Fs) {
				return
			}
			pr, pw := io.Pipe()
			coord.pipeStarted = true
			coord.setPipeWriter(pw)
			coord.doneCh = make(chan pipeResult, 1)
			go func() {
				meta, etag, perr := m.router.Backend().PutStream(coord.ctx, rm.Fs, rm.Key, pr, -1, u.ContentType, time.Now().UTC())
				_ = pr.CloseWithError(perr)
				coord.doneCh <- pipeResult{meta: meta, etag: etag, err: perr}
			}()
		}

		if err := m.streamPartIntoPipeLocked(ctx, u, coord, part); err != nil {
			m.logger.Warn("background multipart flush failed", "upload_id", uploadID, "part", part.PartNumber, "err", err)
			return
		}
	}
}

func (m *Manager) streamPartIntoPipeLocked(ctx context.Context, u *store.UploadRecord, coord *uploadCoord, part *store.PartRecord) error {
	pw := coord.getPipeWriter()
	if pw == nil {
		return errors.New("upload pipe closed")
	}
	f, err := os.Open(part.TempPath)
	if err != nil {
		return fmt.Errorf("open part %d temp file: %w", part.PartNumber, err)
	}
	n, copyErr := io.Copy(pw, f)
	_ = f.Close()
	if copyErr != nil {
		return fmt.Errorf("stream part %d into pipe: %w", part.PartNumber, copyErr)
	}

	u.FlushedBytes += n
	if part.PartNumber >= u.NextPartToFlush {
		u.NextPartToFlush = part.PartNumber + 1
	}
	if err := m.mpStore.MarkPartFlushed(ctx, u.UploadID, part.PartNumber); err != nil {
		return fmt.Errorf("mark part %d flushed: %w", part.PartNumber, err)
	}
	if err := m.mpStore.UpdateUploadProgress(ctx, u.UploadID, u.NextPartToFlush, u.FlushedBytes); err != nil {
		return fmt.Errorf("update upload progress after part %d: %w", part.PartNumber, err)
	}

	if err := os.Remove(part.TempPath); err == nil || os.IsNotExist(err) {
		m.quota.Release(part.Size)
	}
	return nil
}

type onDemandPartSequenceReader struct {
	parts []*store.PartRecord
	idx   int
	cur   *os.File
	quota *store.DiskQuota
}

func (r *onDemandPartSequenceReader) Read(p []byte) (int, error) {
	for {
		if r.cur == nil {
			if r.idx >= len(r.parts) {
				return 0, io.EOF
			}
			part := r.parts[r.idx]
			if part.State == "flushed" || (part.Size > 0 && part.TempPath == "") {
				return 0, ErrUploadNotFound
			}
			if part.Size == 0 {
				r.idx++
				continue
			}
			f, err := os.Open(part.TempPath)
			if err != nil {
				return 0, err
			}
			r.cur = f
		}

		n, err := r.cur.Read(p)
		if err == io.EOF {
			part := r.parts[r.idx]
			_ = r.cur.Close()
			r.cur = nil
			if part.TempPath != "" {
				if rmErr := os.Remove(part.TempPath); rmErr == nil || os.IsNotExist(rmErr) {
					r.quota.Release(part.Size)
				}
			}
			r.idx++
			if n > 0 {
				return n, nil
			}
			continue
		}
		return n, err
	}
}

func (r *onDemandPartSequenceReader) Close() error {
	if r.cur != nil {
		err := r.cur.Close()
		r.cur = nil
		return err
	}
	return nil
}

func (m *Manager) finalizeCleanupLocked(ctx context.Context, uploadID string, coord *uploadCoord) {
	m.mu.Lock()
	if c, ok := m.coords[uploadID]; ok && c == coord {
		delete(m.coords, uploadID)
	}
	m.mu.Unlock()
	coord.setPipeWriter(nil)
	coord.cancel()
	m.cleanupUploadFiles(uploadID)
	_ = m.mpStore.DeleteUpload(ctx, uploadID)
}

func (m *Manager) cleanupUploadFiles(uploadID string) {
	dir := m.uploadDir(uploadID)
	var freed int64
	_ = filepath.Walk(dir, func(_ string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			freed += info.Size()
		}
		return nil
	})
	_ = os.RemoveAll(dir)
	m.quota.Release(freed)
}

func (m *Manager) recoverUploadsOnBoot() {
	ctx := context.Background()
	// Fetch ALL uploads regardless of status ("active", "completing", etc.)
	uploads, err := m.mpStore.ListExpiredUploads(ctx, time.Now().Add(100*365*24*time.Hour))
	if err != nil {
		return
	}
	for _, u := range uploads {
		broken := u.Status == "completing" || u.Status == "aborted" || u.FlushedBytes > 0 || u.NextPartToFlush > 1
		if !broken {
			if parts, perr := m.mpStore.ListParts(ctx, u.UploadID); perr == nil {
				for _, p := range parts {
					if p.State == "flushed" || (p.Size > 0 && p.TempPath == "") {
						broken = true
						break
					}
					if p.TempPath != "" {
						if _, serr := os.Stat(p.TempPath); serr != nil {
							broken = true
							break
						}
					}
				}
			}
		}
		if broken {
			m.logger.Warn("aborting interrupted multipart upload on boot", "upload_id", u.UploadID, "status", u.Status, "bucket", u.Bucket, "key", u.ObjectKey)
			m.cleanupUploadFiles(u.UploadID)
			_ = m.mpStore.DeleteUpload(ctx, u.UploadID)
			continue
		}
		// Clean any leftover *.tmp files inside surviving active upload dirs.
		if files, rerr := os.ReadDir(m.uploadDir(u.UploadID)); rerr == nil {
			for _, fe := range files {
				if !fe.IsDir() && strings.HasSuffix(fe.Name(), ".tmp") {
					_ = os.Remove(filepath.Join(m.uploadDir(u.UploadID), fe.Name()))
				}
			}
		}
	}
}

// CleanupOrphanSpoolDirs deletes local temp spool directories whose metadata no longer exists
// (for example, after Redis TTL expires an abandoned zombie upload) as well as aged orphaned *.tmp files.
func (m *Manager) CleanupOrphanSpoolDirs(ctx context.Context) int {
	return m.cleanupOrphanSpool(ctx, false)
}

func (m *Manager) cleanupOrphanSpool(ctx context.Context, cleanAllTmp bool) int {
	entries, err := os.ReadDir(m.cfg.TempDir)
	if err != nil {
		return 0
	}
	removed := 0
	cutoff := time.Now().Add(-m.cfg.UploadPartTTL)
	for _, e := range entries {
		name := e.Name()
		if !e.IsDir() {
			if strings.HasSuffix(name, ".tmp") {
				full := filepath.Join(m.cfg.TempDir, name)
				if info, ierr := e.Info(); ierr == nil {
					if cleanAllTmp || info.ModTime().Before(cutoff) {
						if rmErr := os.Remove(full); rmErr == nil {
							m.quota.Release(info.Size())
							removed++
						}
					}
				}
			}
			continue
		}
		uploadID := name
		if _, err := m.mpStore.GetUpload(ctx, uploadID); errors.Is(err, store.ErrNotFound) {
			m.logger.Info("cleaning up orphaned multipart spool dir", "upload_id", uploadID)
			m.removeCoord(uploadID)
			m.cleanupUploadFiles(uploadID)
			removed++
		}
	}
	return removed
}

func (m *Manager) gcLoop() {
	defer m.bgWG.Done()
	ticker := time.NewTicker(15 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-m.bgCtx.Done():
			return
		case <-ticker.C:
			cutoff := time.Now().Add(-m.cfg.UploadPartTTL)
			if expired, err := m.mpStore.ListExpiredUploads(m.bgCtx, cutoff); err == nil {
				for _, u := range expired {
					m.logger.Info("cleaning up expired multipart upload", "upload_id", u.UploadID, "key", u.ObjectKey)
					_ = m.AbortMultipartUpload(m.bgCtx, nil, u.UploadID)
				}
			}
			m.CleanupOrphanSpoolDirs(m.bgCtx)
		}
	}
}

func computeMultipartETag(parts []*store.PartRecord) string {
	h := md5.New()
	for _, p := range parts {
		raw, err := hex.DecodeString(strings.Trim(p.ETag, `"`))
		if err == nil && len(raw) == md5.Size {
			h.Write(raw)
		} else {
			h.Write([]byte(p.ETag))
		}
	}
	return fmt.Sprintf("%s-%d", hex.EncodeToString(h.Sum(nil)), len(parts))
}
