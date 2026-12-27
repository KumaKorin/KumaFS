package webdavapi

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"golang.org/x/net/webdav"

	"kumafs/internal/backend"
	"kumafs/internal/ratelimit"
	"kumafs/internal/store"
	"kumafs/internal/vfs"
)

// Server exposes mounted virtual buckets via WebDAV with BasicAuth RBAC.
type Server struct {
	router          *vfs.Router
	quota           *store.DiskQuota
	tempDir         string
	logger          *slog.Logger
	lockSys         webdav.LockSystem
	trustedProxies  []*net.IPNet
	authFailLimiter *ratelimit.FailureLimiter
}

func NewServer(router *vfs.Router, quota *store.DiskQuota, tempDir string, trustedProxies []string, logger *slog.Logger) *Server {
	_ = os.MkdirAll(tempDir, 0o755)
	return &Server{
		router:          router,
		quota:           quota,
		tempDir:         tempDir,
		logger:          logger,
		lockSys:         webdav.NewMemLS(),
		trustedProxies:  ratelimit.MustParseTrustedProxies(trustedProxies),
		authFailLimiter: ratelimit.NewFailureLimiter(30, time.Minute),
	}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	w.Header().Set("Server", "KumaFS")

	clientIP := ratelimit.ClientIP(r, s.trustedProxies)
	if blocked, retry := s.authFailLimiter.IsBlocked(clientIP); blocked {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(retry.Seconds()))))
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}

	user, pass, ok := r.BasicAuth()
	if !ok {
		w.Header().Set("WWW-Authenticate", `Basic realm="KumaFS WebDAV"`)
		w.Header().Set("DAV", "1, 2")
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	principal, err := s.router.RBAC().AuthenticatePassword(r.Context(), "webdav", user, pass)
	if err != nil {
		s.authFailLimiter.RecordFailure(clientIP)
		w.Header().Set("WWW-Authenticate", `Basic realm="KumaFS WebDAV"`)
		w.WriteHeader(http.StatusUnauthorized)
		loggedUser := user
		if len(loggedUser) > 64 {
			loggedUser = loggedUser[:64]
		}
		s.router.Metrics().Record(&store.AuditLog{
			Protocol:   "webdav",
			Action:     r.Method,
			Principal:  loggedUser,
			ObjectKey:  r.URL.Path,
			StatusCode: http.StatusUnauthorized,
			DurationMs: time.Since(start).Milliseconds(),
			RemoteAddr: clientIP,
			ErrorMsg:   "Unauthorized",
		})
		return
	}

	sw := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
	bucket, key := splitVirtualPath(r.URL.Path)

	// Return explicit 403 Forbidden when RBAC or mount ReadOnly denies the requested operation.
	switch r.Method {
	case http.MethodPut, http.MethodDelete, "MKCOL", "MOVE", "PROPPATCH", "LOCK", "UNLOCK":
		if bucket != "" {
			if _, rerr := s.router.Resolve(r.Context(), principal, bucket, key, true); errors.Is(rerr, vfs.ErrForbidden) || errors.Is(rerr, vfs.ErrReadOnlyMount) {
				w.WriteHeader(http.StatusForbidden)
				s.router.Metrics().Record(&store.AuditLog{
					Protocol:   "webdav",
					Action:     r.Method,
					Principal:  principal.AccessKey,
					Bucket:     bucket,
					ObjectKey:  key,
					StatusCode: http.StatusForbidden,
					DurationMs: time.Since(start).Milliseconds(),
					RemoteAddr: clientIP,
					ErrorMsg:   "Forbidden",
				})
				return
			}
		}
	case "COPY":
		if bucket != "" {
			if _, rerr := s.router.Resolve(r.Context(), principal, bucket, key, false); errors.Is(rerr, vfs.ErrForbidden) {
				w.WriteHeader(http.StatusForbidden)
				s.router.Metrics().Record(&store.AuditLog{
					Protocol:   "webdav",
					Action:     r.Method,
					Principal:  principal.AccessKey,
					Bucket:     bucket,
					ObjectKey:  key,
					StatusCode: http.StatusForbidden,
					DurationMs: time.Since(start).Milliseconds(),
					RemoteAddr: clientIP,
					ErrorMsg:   "Forbidden",
				})
				return
			}
		}
		if destRaw := r.Header.Get("Destination"); destRaw != "" {
			destPath := destRaw
			if u, uerr := url.Parse(destRaw); uerr == nil && u.Path != "" {
				destPath = u.Path
			}
			db, dk := splitVirtualPath(destPath)
			if db != "" {
				if _, rerr := s.router.Resolve(r.Context(), principal, db, dk, true); errors.Is(rerr, vfs.ErrForbidden) || errors.Is(rerr, vfs.ErrReadOnlyMount) {
					w.WriteHeader(http.StatusForbidden)
					s.router.Metrics().Record(&store.AuditLog{
						Protocol:   "webdav",
						Action:     r.Method,
						Principal:  principal.AccessKey,
						Bucket:     db,
						ObjectKey:  dk,
						StatusCode: http.StatusForbidden,
						DurationMs: time.Since(start).Milliseconds(),
						RemoteAddr: clientIP,
						ErrorMsg:   "Forbidden",
					})
					return
				}
			}
		}
	}

	var reqCounter *countingReadCloser
	var transfer *vfs.ActiveTransfer
	if bucket != "" && key != "" {
		switch r.Method {
		case http.MethodPut:
			transfer = s.router.Metrics().BeginTransfer("webdav", "upload", bucket, key, principal.AccessKey)
			defer s.router.Metrics().EndTransfer(transfer)
			if r.Body != nil {
				reqCounter = &countingReadCloser{ReadCloser: r.Body, transfer: transfer}
				r.Body = reqCounter
			}
		case http.MethodGet:
			transfer = s.router.Metrics().BeginTransfer("webdav", "download", bucket, key, principal.AccessKey)
			defer s.router.Metrics().EndTransfer(transfer)
			sw.transfer = transfer
		}
	}

	h := &webdav.Handler{
		FileSystem: &vfsFS{
			router:    s.router,
			quota:     s.quota,
			tempDir:   s.tempDir,
			principal: principal,
		},
		LockSystem: s.lockSys,
	}
	h.ServeHTTP(sw, r)

	auditBytes := sw.bytes
	if r.Method == http.MethodPut && reqCounter != nil {
		auditBytes = reqCounter.bytes
	}
	s.router.Metrics().Record(&store.AuditLog{
		Protocol:   "webdav",
		Action:     r.Method,
		Principal:  principal.AccessKey,
		Bucket:     bucket,
		ObjectKey:  key,
		Bytes:      auditBytes,
		StatusCode: sw.status,
		DurationMs: time.Since(start).Milliseconds(),
		RemoteAddr: clientIP,
	})
}

type countingReadCloser struct {
	io.ReadCloser
	bytes    int64
	transfer *vfs.ActiveTransfer
}

func (c *countingReadCloser) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	if n > 0 {
		c.bytes += int64(n)
		c.transfer.AddBytes(int64(n))
	}
	return n, err
}

type statusRecorder struct {
	http.ResponseWriter
	status   int
	bytes    int64
	transfer *vfs.ActiveTransfer
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(p []byte) (int, error) {
	n, err := s.ResponseWriter.Write(p)
	s.bytes += int64(n)
	if n > 0 {
		s.transfer.AddBytes(int64(n))
	}
	return n, err
}

func splitVirtualPath(raw string) (bucket, rel string) {
	cleaned := path.Clean("/" + strings.ReplaceAll(raw, "\\", "/"))
	trimmed := strings.TrimPrefix(cleaned, "/")
	if trimmed == "" || trimmed == "." {
		return "", ""
	}
	idx := strings.IndexByte(trimmed, '/')
	if idx < 0 {
		return trimmed, ""
	}
	return trimmed[:idx], trimmed[idx+1:]
}

type vfsFS struct {
	router    *vfs.Router
	quota     *store.DiskQuota
	tempDir   string
	principal *vfs.Principal
}

func (v *vfsFS) Mkdir(ctx context.Context, name string, _ os.FileMode) error {
	bucket, rel := splitVirtualPath(name)
	if bucket == "" || rel == "" {
		return os.ErrPermission
	}
	return mapErr(v.router.Mkdir(ctx, v.principal, bucket, rel))
}

func (v *vfsFS) RemoveAll(ctx context.Context, name string) error {
	bucket, rel := splitVirtualPath(name)
	if bucket == "" || rel == "" {
		return os.ErrPermission
	}
	return mapErr(v.router.RemoveAll(ctx, v.principal, bucket, rel))
}

func (v *vfsFS) Rename(ctx context.Context, oldName, newName string) error {
	sb, sr := splitVirtualPath(oldName)
	db, dr := splitVirtualPath(newName)
	if sb == "" || sr == "" || db == "" || dr == "" {
		return os.ErrPermission
	}
	return mapErr(v.router.Move(ctx, v.principal, sb, sr, db, dr))
}

func (v *vfsFS) Stat(ctx context.Context, name string) (os.FileInfo, error) {
	bucket, rel := splitVirtualPath(name)
	if bucket == "" {
		return &virtFileInfo{name: "/", isDir: true, modTime: time.Now().UTC()}, nil
	}
	meta, err := v.router.Stat(ctx, v.principal, bucket, rel)
	if err != nil {
		return nil, mapErr(err)
	}
	display := meta.Name
	if rel == "" {
		display = bucket
	}
	return &virtFileInfo{
		name:    display,
		size:    meta.Size,
		isDir:   meta.IsDir,
		modTime: meta.LastModified,
		ct:      meta.ContentType,
		etag:    meta.ETag,
	}, nil
}

func (v *vfsFS) OpenFile(ctx context.Context, name string, flag int, _ os.FileMode) (webdav.File, error) {
	bucket, rel := splitVirtualPath(name)
	isWrite := flag&(os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_TRUNC) != 0

	// Root directory: list permitted buckets
	if bucket == "" {
		if isWrite {
			return nil, os.ErrPermission
		}
		mounts, err := v.router.ListBuckets(ctx, v.principal)
		if err != nil {
			return nil, mapErr(err)
		}
		infos := make([]os.FileInfo, 0, len(mounts))
		for _, m := range mounts {
			infos = append(infos, &virtFileInfo{name: m.Bucket, isDir: true, modTime: m.UpdatedAt})
		}
		return &dirFile{info: &virtFileInfo{name: "/", isDir: true, modTime: time.Now().UTC()}, entries: infos}, nil
	}

	if isWrite {
		if rel == "" {
			return nil, os.ErrPermission
		}
		if _, err := v.router.Resolve(ctx, v.principal, bucket, rel, true); err != nil {
			return nil, mapErr(err)
		}
		tmpPath := filepath.Join(v.tempDir, "dav-"+uuid.NewString()+".tmp")
		tf, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
		if err != nil {
			return nil, err
		}
		var tracked int64
		// Preload existing content if not truncating
		if flag&os.O_TRUNC == 0 {
			rc, meta, _, _, _, gerr := v.router.OpenStream(ctx, v.principal, bucket, rel, -1, -1)
			if gerr != nil && !errors.Is(gerr, backend.ErrNotFound) {
				_ = tf.Close()
				_ = os.Remove(tmpPath)
				return nil, mapErr(gerr)
			}
			if gerr == nil {
				initialRes := int64(0)
				if meta != nil && meta.Size > 0 {
					if rerr := v.quota.Reserve(ctx, meta.Size, 15*time.Second); rerr != nil {
						_ = rc.Close()
						_ = tf.Close()
						_ = os.Remove(tmpPath)
						return nil, rerr
					}
					initialRes = meta.Size
				}
				qw := store.NewQuotaWriter(ctx, v.quota, tf, initialRes, 15*time.Second)
				_, cerr := io.Copy(qw, rc)
				_ = rc.Close()
				if cerr != nil {
					_ = tf.Close()
					_ = os.Remove(tmpPath)
					qw.Rollback()
					return nil, cerr
				}
				tracked = qw.Finalize()
				if flag&os.O_APPEND == 0 {
					_, _ = tf.Seek(0, io.SeekStart)
				}
			}
		}
		return &spoolWriteFile{
			ctx:       ctx,
			router:    v.router,
			quota:     v.quota,
			principal: v.principal,
			bucket:    bucket,
			key:       rel,
			tmpPath:   tmpPath,
			file:      tf,
			tracked:   tracked,
		}, nil
	}

	meta, err := v.router.Stat(ctx, v.principal, bucket, rel)
	if err != nil {
		return nil, mapErr(err)
	}
	if meta.IsDir {
		items, err := v.router.List(ctx, v.principal, bucket, rel)
		if err != nil {
			return nil, mapErr(err)
		}
		infos := make([]os.FileInfo, 0, len(items))
		for _, it := range items {
			infos = append(infos, &virtFileInfo{
				name:    it.Name,
				size:    it.Size,
				isDir:   it.IsDir,
				modTime: it.LastModified,
				ct:      it.ContentType,
				etag:    it.ETag,
			})
		}
		display := meta.Name
		if rel == "" {
			display = bucket
		}
		return &dirFile{
			info:    &virtFileInfo{name: display, isDir: true, modTime: meta.LastModified},
			entries: infos,
		}, nil
	}

	return &seekableReadFile{
		ctx:       ctx,
		router:    v.router,
		principal: v.principal,
		bucket:    bucket,
		key:       rel,
		info: &virtFileInfo{
			name:    meta.Name,
			size:    meta.Size,
			isDir:   false,
			modTime: meta.LastModified,
			ct:      meta.ContentType,
			etag:    meta.ETag,
		},
	}, nil
}

func mapErr(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, backend.ErrNotFound), errors.Is(err, vfs.ErrNoSuchBucket):
		return os.ErrNotExist
	case errors.Is(err, vfs.ErrForbidden), errors.Is(err, vfs.ErrReadOnlyMount):
		return os.ErrPermission
	default:
		return err
	}
}

type virtFileInfo struct {
	name    string
	size    int64
	isDir   bool
	modTime time.Time
	ct      string
	etag    string
}

func (i *virtFileInfo) Name() string { return i.name }
func (i *virtFileInfo) Size() int64  { return i.size }
func (i *virtFileInfo) Mode() os.FileMode {
	if i.isDir {
		return os.ModeDir | 0o755
	}
	return 0o644
}
func (i *virtFileInfo) ModTime() time.Time { return i.modTime }
func (i *virtFileInfo) IsDir() bool        { return i.isDir }
func (i *virtFileInfo) Sys() any           { return nil }

func (i *virtFileInfo) ContentType(_ context.Context) (string, error) {
	if i.ct != "" {
		return i.ct, nil
	}
	return "application/octet-stream", nil
}

func (i *virtFileInfo) ETag(_ context.Context) (string, error) {
	if i.etag == "" {
		return "", webdav.ErrNotImplemented
	}
	return `"` + strings.Trim(i.etag, `"`) + `"`, nil
}

type dirFile struct {
	info    os.FileInfo
	entries []os.FileInfo
	offset  int
}

func (d *dirFile) Close() error                       { return nil }
func (d *dirFile) Read(_ []byte) (int, error)         { return 0, io.EOF }
func (d *dirFile) Seek(_ int64, _ int) (int64, error) { return 0, nil }
func (d *dirFile) Write(_ []byte) (int, error)        { return 0, os.ErrPermission }
func (d *dirFile) Stat() (os.FileInfo, error)         { return d.info, nil }
func (d *dirFile) Readdir(count int) ([]fs.FileInfo, error) {
	if d.offset >= len(d.entries) {
		if count <= 0 {
			return []fs.FileInfo{}, nil
		}
		return nil, io.EOF
	}
	if count <= 0 || d.offset+count > len(d.entries) {
		out := d.entries[d.offset:]
		d.offset = len(d.entries)
		return out, nil
	}
	out := d.entries[d.offset : d.offset+count]
	d.offset += count
	return out, nil
}

type seekableReadFile struct {
	mu        sync.Mutex
	ctx       context.Context
	router    *vfs.Router
	principal *vfs.Principal
	bucket    string
	key       string
	info      *virtFileInfo
	offset    int64
	streamPos int64
	rc        io.ReadCloser
}

func (f *seekableReadFile) Write(_ []byte) (int, error)           { return 0, os.ErrPermission }
func (f *seekableReadFile) Readdir(_ int) ([]fs.FileInfo, error)  { return nil, os.ErrInvalid }
func (f *seekableReadFile) Stat() (os.FileInfo, error)            { return f.info, nil }

func (f *seekableReadFile) Seek(offset int64, whence int) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var next int64
	switch whence {
	case io.SeekStart:
		next = offset
	case io.SeekCurrent:
		next = f.offset + offset
	case io.SeekEnd:
		next = f.info.size + offset
	default:
		return 0, os.ErrInvalid
	}
	if next < 0 {
		return 0, os.ErrInvalid
	}
	f.offset = next
	return next, nil
}

func (f *seekableReadFile) Read(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.offset >= f.info.size {
		return 0, io.EOF
	}
	if f.rc == nil || f.streamPos != f.offset {
		if f.rc != nil {
			_ = f.rc.Close()
			f.rc = nil
		}
		rc, _, _, _, _, err := f.router.OpenStream(f.ctx, f.principal, f.bucket, f.key, f.offset, -1)
		if err != nil {
			return 0, mapErr(err)
		}
		f.rc = rc
		f.streamPos = f.offset
	}
	n, err := f.rc.Read(p)
	f.offset += int64(n)
	f.streamPos += int64(n)
	return n, err
}

func (f *seekableReadFile) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.rc != nil {
		err := f.rc.Close()
		f.rc = nil
		return err
	}
	return nil
}

type spoolWriteFile struct {
	mu        sync.Mutex
	ctx       context.Context
	router    *vfs.Router
	quota     *store.DiskQuota
	principal *vfs.Principal
	bucket    string
	key       string
	tmpPath   string
	file      *os.File
	tracked   int64
	writeErr  error
	closed    bool
}

func (f *spoolWriteFile) Read(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.file.Read(p)
}

func (f *spoolWriteFile) Seek(off int64, whence int) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.file.Seek(off, whence)
}

func (f *spoolWriteFile) Readdir(_ int) ([]fs.FileInfo, error) { return nil, os.ErrInvalid }

func (f *spoolWriteFile) Stat() (os.FileInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.file.Stat()
}

func (f *spoolWriteFile) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return 0, os.ErrClosed
	}
	pos, _ := f.file.Seek(0, io.SeekCurrent)
	projected := pos + int64(len(p))
	var reserved int64
	if projected > f.tracked {
		need := projected - f.tracked
		if err := f.quota.Reserve(f.ctx, need, 15*time.Second); err != nil {
			f.writeErr = err
			return 0, err
		}
		reserved = need
	}
	n, err := f.file.Write(p)
	if err != nil {
		f.writeErr = err
	}
	actualEnd := f.tracked
	if info, serr := f.file.Stat(); serr == nil {
		if info.Size() > actualEnd {
			actualEnd = info.Size()
		}
	} else if n > 0 && pos+int64(n) > actualEnd {
		actualEnd = pos + int64(n)
	}
	if reserved > 0 {
		usedDelta := actualEnd - f.tracked
		if usedDelta != reserved {
			f.quota.Adjust(usedDelta - reserved)
		}
		f.tracked = actualEnd
	}
	return n, err
}

func (f *spoolWriteFile) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil
	}
	f.closed = true

	defer func() {
		_ = f.file.Close()
		_ = os.Remove(f.tmpPath)
		f.quota.Release(f.tracked)
	}()

	// Never commit truncated/partial data when write failed or client disconnected.
	if f.writeErr != nil {
		return f.writeErr
	}
	if err := f.ctx.Err(); err != nil {
		return err
	}
	info, err := f.file.Stat()
	if err != nil {
		return err
	}
	if _, err := f.file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	_, _, err = f.router.PutStream(f.ctx, f.principal, f.bucket, f.key, f.file, info.Size(), "application/octet-stream", time.Now().UTC())
	return mapErr(err)
}
