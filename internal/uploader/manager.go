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
	ctx     context.Context
	cancel  context.CancelFunc
	flushCh chan struct{}

	pipeStarted bool
	pipeWriter  *io.PipeWriter
	doneCh      chan pipeResult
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
}

func NewManager(cfg *config.Config, mpStore store.MultipartStore, quota *store.DiskQuota, router *vfs.Router, logger *slog.Logger) (*Manager, error) {
	if err := os.MkdirAll(cfg.TempDir, 0o755); err != nil {
		return nil, fmt.Errorf("create temp dir: %w", err)
	}
	used, _ := quota.InitFromDir(cfg.TempDir)
	logger.Info("initialized temp spool quota",
		"temp_dir", cfg.TempDir,
		"metadata_store", mpStore.BackendName(),
		"used_bytes", used,
		"soft_limit_bytes", quota.SoftLimit(),
		"hard_limit_bytes", quota.HardLimit(),
	)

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

	m.recoverUploadsOnBoot()
	go m.gcLoop()
	return m, nil
}

func (m *Manager) StoreBackendName() string {
	return m.mpStore.BackendName()
}

func (m *Manager) Close() {
	m.bgCancel()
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
		if c.pipeWriter != nil {
			_ = c.pipeWriter.CloseWithError(errors.New("upload cancelled"))
		}
		c.cancel()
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

	reserveBytes := contentLength
	if reserveBytes < 0 {
		reserveBytes = 8 * config.MiB
	}
	if err := m.quota.Reserve(ctx, reserveBytes, 30*time.Second); err != nil {
		return "", err
	}
	if err := os.MkdirAll(m.uploadDir(uploadID), 0o755); err != nil {
		m.quota.Release(reserveBytes)
		return "", err
	}

	tmpFile := filepath.Join(m.uploadDir(uploadID), fmt.Sprintf("part-%05d.%s.tmp", partNumber, uuid.NewString()[:8]))
	f, err := os.Create(tmpFile)
	if err != nil {
		m.quota.Release(reserveBytes)
		return "", err
	}

	hasher := md5.New()
	written, copyErr := io.Copy(io.MultiWriter(f, hasher), body)
	closeErr := f.Close()
	if copyErr != nil || closeErr != nil {
		_ = os.Remove(tmpFile)
		m.quota.Release(reserveBytes)
		if copyErr != nil {
			return "", copyErr
		}
		return "", closeErr
	}

	m.quota.Adjust(written - reserveBytes)
	etag := hex.EncodeToString(hasher.Sum(nil))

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
	if oldSize > 0 {
		m.quota.Release(oldSize)
	}

	if err := m.mpStore.UpsertPart(ctx, &store.PartRecord{
		UploadID:   uploadID,
		PartNumber: partNumber,
		Size:       written,
		ETag:       etag,
		State:      "received",
		TempPath:   finalPath,
	}); err != nil {
		return "", err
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
	return m.mpStore.ListActiveUploads(ctx, bucket, prefix)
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
		if _, err := m.router.Resolve(ctx, principal, u.Bucket, u.ObjectKey, true); err != nil {
			return err
		}
	}
	m.removeCoord(uploadID)
	m.cleanupUploadFiles(uploadID)
	return m.mpStore.DeleteUpload(ctx, uploadID)
}

func (m *Manager) CompleteMultipartUpload(ctx context.Context, principal *vfs.Principal, uploadID string, reqParts []CompletePartInput) (string, *backend.EntryMeta, error) {
	if len(reqParts) == 0 {
		return "", nil, ErrInvalidPart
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

	_ = m.mpStore.UpdateUploadStatus(ctx, uploadID, "completing")

	dbParts, err := m.mpStore.ListParts(ctx, uploadID)
	if err != nil {
		return "", nil, err
	}
	partMap := make(map[int]*store.PartRecord, len(dbParts))
	for _, p := range dbParts {
		partMap[p.PartNumber] = p
	}

	var orderedParts []*store.PartRecord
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
		orderedParts = append(orderedParts, p)
		totalSize += p.Size
	}

	if coord.pipeStarted {
		for _, p := range orderedParts {
			if p.State == "flushed" {
				continue
			}
			if err := m.streamPartIntoPipeLocked(ctx, u, coord, p); err != nil {
				_ = coord.pipeWriter.CloseWithError(err)
				<-coord.doneCh
				m.finalizeCleanup(ctx, uploadID)
				return "", nil, err
			}
		}
		_ = coord.pipeWriter.Close()
		res := <-coord.doneCh
		m.finalizeCleanup(ctx, uploadID)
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
	m.finalizeCleanup(ctx, uploadID)
	if err != nil {
		return "", nil, err
	}
	return computeMultipartETag(orderedParts), meta, nil
}

func (m *Manager) flushWorker(uploadID string, coord *uploadCoord) {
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
			coord.pipeWriter = pw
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
	f, err := os.Open(part.TempPath)
	if err != nil {
		return fmt.Errorf("open part %d temp file: %w", part.PartNumber, err)
	}
	n, copyErr := io.Copy(coord.pipeWriter, f)
	_ = f.Close()
	if copyErr != nil {
		return fmt.Errorf("stream part %d into pipe: %w", part.PartNumber, copyErr)
	}

	u.FlushedBytes += n
	if part.PartNumber >= u.NextPartToFlush {
		u.NextPartToFlush = part.PartNumber + 1
	}
	_ = m.mpStore.MarkPartFlushed(ctx, u.UploadID, part.PartNumber)
	_ = m.mpStore.UpdateUploadProgress(ctx, u.UploadID, u.NextPartToFlush, u.FlushedBytes)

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
			if part.Size == 0 || part.TempPath == "" {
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

func (m *Manager) finalizeCleanup(ctx context.Context, uploadID string) {
	m.removeCoord(uploadID)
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
	uploads, err := m.mpStore.ListActiveUploads(context.Background(), "", "")
	if err != nil {
		return
	}
	for _, u := range uploads {
		if u.FlushedBytes > 0 {
			m.logger.Warn("aborting interrupted partial-flushed multipart upload", "upload_id", u.UploadID, "bucket", u.Bucket, "key", u.ObjectKey)
			m.cleanupUploadFiles(u.UploadID)
			_ = m.mpStore.DeleteUpload(context.Background(), u.UploadID)
		}
	}
}

// CleanupOrphanSpoolDirs deletes local temp spool directories whose metadata no longer exists
// (for example, after Redis TTL expires an abandoned zombie upload).
func (m *Manager) CleanupOrphanSpoolDirs(ctx context.Context) int {
	entries, err := os.ReadDir(m.cfg.TempDir)
	if err != nil {
		return 0
	}
	removed := 0
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		uploadID := e.Name()
		if _, err := m.mpStore.GetUpload(ctx, uploadID); errors.Is(err, store.ErrNotFound) {
			m.logger.Info("cleaning up orphaned multipart spool dir", "upload_id", uploadID)
			m.cleanupUploadFiles(uploadID)
			removed++
		}
	}
	return removed
}

func (m *Manager) gcLoop() {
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
