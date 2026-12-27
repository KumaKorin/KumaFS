package sftpapi

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"kumafs/internal/backend"
	"kumafs/internal/ratelimit"
	"kumafs/internal/store"
	"kumafs/internal/vfs"
)

// Server exposes mounted virtual buckets over SSH/SFTP with Password & PublicKey RBAC.
type Server struct {
	addr            string
	hostKey         ssh.Signer
	router          *vfs.Router
	quota           *store.DiskQuota
	tempDir         string
	logger          *slog.Logger
	authFailLimiter *ratelimit.FailureLimiter
	handshakeSem    chan struct{}
	lnMu            sync.Mutex
	listener        net.Listener
	activeConns     map[net.Conn]struct{}
	wg              sync.WaitGroup
}

func NewServer(addr, hostKeyPath, tempDir string, router *vfs.Router, quota *store.DiskQuota, logger *slog.Logger) (*Server, error) {
	if err := os.MkdirAll(tempDir, 0o755); err != nil {
		return nil, err
	}
	signer, err := loadOrCreateHostKey(hostKeyPath)
	if err != nil {
		return nil, err
	}
	return &Server{
		addr:            addr,
		hostKey:         signer,
		router:          router,
		quota:           quota,
		tempDir:         tempDir,
		logger:          logger,
		authFailLimiter: ratelimit.NewFailureLimiter(30, time.Minute),
		handshakeSem:    make(chan struct{}, 64),
		activeConns:     make(map[net.Conn]struct{}),
	}, nil
}

func loadOrCreateHostKey(keyPath string) (ssh.Signer, error) {
	if data, err := os.ReadFile(keyPath); err == nil {
		signer, perr := ssh.ParsePrivateKey(data)
		if perr == nil {
			return signer, nil
		}
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o755); err != nil {
		return nil, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 host key: %w", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "kumafs-host-key")
	if err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(block)
	if err := os.WriteFile(keyPath, pemBytes, 0o600); err != nil {
		return nil, err
	}
	return ssh.NewSignerFromKey(priv)
}

func (s *Server) ListenAndServe(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return err
	}
	s.lnMu.Lock()
	s.listener = ln
	s.lnMu.Unlock()
	s.logger.Info("sftp server listening", "addr", ln.Addr().String())

	go func() {
		<-ctx.Done()
		_ = s.Close()
	}()

	sshCfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			ip := ratelimit.PeerIP(c.RemoteAddr().String())
			if blocked, _ := s.authFailLimiter.IsBlocked(ip); blocked {
				return nil, errors.New("too many authentication failures")
			}
			p, err := s.router.RBAC().AuthenticatePassword(context.Background(), "sftp", c.User(), string(pass))
			if err != nil {
				s.authFailLimiter.RecordFailure(ip)
				return nil, err
			}
			return &ssh.Permissions{Extensions: map[string]string{"credential_id": p.ID}}, nil
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			ip := ratelimit.PeerIP(c.RemoteAddr().String())
			if blocked, _ := s.authFailLimiter.IsBlocked(ip); blocked {
				return nil, errors.New("too many authentication failures")
			}
			p, err := s.router.RBAC().AuthenticateSSHPublicKey(context.Background(), c.User(), key)
			if err != nil {
				s.authFailLimiter.RecordFailure(ip)
				return nil, err
			}
			return &ssh.Permissions{Extensions: map[string]string{"credential_id": p.ID}}, nil
		},
	}
	sshCfg.AddHostKey(s.hostKey)

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				s.wg.Wait()
				return nil
			}
			continue
		}
		if blocked, _ := s.authFailLimiter.IsBlocked(ratelimit.PeerIP(conn.RemoteAddr().String())); blocked {
			_ = conn.Close()
			continue
		}
		select {
		case s.handshakeSem <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handleConn(conn, sshCfg)
		}()
	}
}

func (s *Server) Addr() string {
	s.lnMu.Lock()
	ln := s.listener
	s.lnMu.Unlock()
	if ln != nil {
		return ln.Addr().String()
	}
	return s.addr
}

func (s *Server) Close() error {
	s.lnMu.Lock()
	ln := s.listener
	s.listener = nil
	conns := make([]net.Conn, 0, len(s.activeConns))
	for c := range s.activeConns {
		conns = append(conns, c)
	}
	s.lnMu.Unlock()

	var err error
	if ln != nil {
		err = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
	return err
}

func (s *Server) handleConn(rawConn net.Conn, cfg *ssh.ServerConfig) {
	s.lnMu.Lock()
	s.activeConns[rawConn] = struct{}{}
	s.lnMu.Unlock()
	defer func() {
		s.lnMu.Lock()
		delete(s.activeConns, rawConn)
		s.lnMu.Unlock()
		_ = rawConn.Close()
	}()

	_ = rawConn.SetDeadline(time.Now().Add(15 * time.Second))
	sshConn, chans, reqs, err := func() (*ssh.ServerConn, <-chan ssh.NewChannel, <-chan *ssh.Request, error) {
		defer func() { <-s.handshakeSem }()
		return ssh.NewServerConn(rawConn, cfg)
	}()
	if err != nil {
		s.logger.Debug("sftp handshake failed", "remote", rawConn.RemoteAddr().String(), "err", err)
		return
	}
	_ = rawConn.SetDeadline(time.Time{})
	defer sshConn.Close()

	// Periodically send OpenSSH keepalives with a write deadline so dead NAT connections do not leak forever.
	keepaliveDone := make(chan struct{})
	defer close(keepaliveDone)
	go func() {
		ticker := time.NewTicker(2 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-keepaliveDone:
				return
			case <-ticker.C:
				_ = rawConn.SetDeadline(time.Now().Add(30 * time.Second))
				_, _, err := sshConn.SendRequest("keepalive@openssh.com", true, nil)
				if err != nil {
					_ = sshConn.Close()
					return
				}
				_ = rawConn.SetDeadline(time.Now().Add(15 * time.Minute))
			}
		}
	}()
	_ = rawConn.SetDeadline(time.Now().Add(15 * time.Minute))

	credID := sshConn.Permissions.Extensions["credential_id"]
	principal, err := s.router.RBAC().GetPrincipalByID(context.Background(), credID)
	if err != nil {
		return
	}

	go ssh.DiscardRequests(reqs)

	var sessWG sync.WaitGroup
	defer sessWG.Wait()

	for newChan := range chans {
		if newChan.ChannelType() != "session" {
			_ = newChan.Reject(ssh.UnknownChannelType, "only session supported")
			continue
		}
		ch, requests, err := newChan.Accept()
		if err != nil {
			continue
		}
		sessWG.Add(1)
		go func() {
			defer sessWG.Done()
			defer ch.Close()
			for req := range requests {
				if req.Type == "subsystem" && len(req.Payload) >= 4 && string(req.Payload[4:]) == "sftp" {
					_ = req.Reply(true, nil)
					h := &sftpHandler{
						router:     s.router,
						quota:      s.quota,
						tempDir:    s.tempDir,
						principal:  principal,
						remoteAddr: ratelimit.PeerIP(rawConn.RemoteAddr().String()),
					}
					srv := sftp.NewRequestServer(ch, sftp.Handlers{
						FileGet:  h,
						FilePut:  h,
						FileCmd:  h,
						FileList: h,
					})
					if serr := srv.Serve(); serr != nil && !errors.Is(serr, io.EOF) {
						s.logger.Debug("sftp session ended", "user", principal.AccessKey, "err", serr)
					}
					_ = srv.Close()
					return
				}
				_ = req.Reply(false, nil)
			}
		}()
	}
}

type sftpHandler struct {
	router     *vfs.Router
	quota      *store.DiskQuota
	tempDir    string
	principal  *vfs.Principal
	remoteAddr string
}

func splitSFTPPath(raw string) (bucket, rel string) {
	cleaned := path.Clean("/" + strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/"))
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

func (h *sftpHandler) audit(action, bucket, key string, bytes int64, status int, start time.Time, err error) {
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	h.router.Metrics().Record(&store.AuditLog{
		Protocol:   "sftp",
		Action:     action,
		Principal:  h.principal.AccessKey,
		Bucket:     bucket,
		ObjectKey:  key,
		Bytes:      bytes,
		StatusCode: status,
		DurationMs: time.Since(start).Milliseconds(),
		RemoteAddr: h.remoteAddr,
		ErrorMsg:   msg,
	})
}

func (h *sftpHandler) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	start := time.Now()
	bucket, rel := splitSFTPPath(r.Filepath)
	switch r.Method {
	case "List":
		if bucket == "" {
			mounts, err := h.router.ListBuckets(r.Context(), h.principal)
			if err != nil {
				h.audit("LIST", "", "", 0, 500, start, err)
				return nil, err
			}
			infos := make([]os.FileInfo, 0, len(mounts))
			for _, m := range mounts {
				infos = append(infos, &sftpInfo{name: m.Bucket, isDir: true, modTime: m.UpdatedAt})
			}
			h.audit("LIST", "", "/", 0, 200, start, nil)
			return listerAt(infos), nil
		}
		entries, err := h.router.List(r.Context(), h.principal, bucket, rel)
		if err != nil {
			h.audit("LIST", bucket, rel, 0, 404, start, err)
			return nil, mapSFTPErr(err)
		}
		infos := make([]os.FileInfo, 0, len(entries))
		for _, e := range entries {
			infos = append(infos, &sftpInfo{name: e.Name, size: e.Size, isDir: e.IsDir, modTime: e.LastModified})
		}
		h.audit("LIST", bucket, rel, 0, 200, start, nil)
		return listerAt(infos), nil

	case "Stat", "Lstat":
		if bucket == "" {
			return listerAt([]os.FileInfo{&sftpInfo{name: "/", isDir: true, modTime: time.Now().UTC()}}), nil
		}
		meta, err := h.router.Stat(r.Context(), h.principal, bucket, rel)
		if err != nil {
			return nil, mapSFTPErr(err)
		}
		name := meta.Name
		if rel == "" {
			name = bucket
		}
		return listerAt([]os.FileInfo{&sftpInfo{name: name, size: meta.Size, isDir: meta.IsDir, modTime: meta.LastModified}}), nil
	default:
		return nil, sftp.ErrSSHFxOpUnsupported
	}
}

func (h *sftpHandler) Fileread(r *sftp.Request) (io.ReaderAt, error) {
	bucket, rel := splitSFTPPath(r.Filepath)
	if bucket == "" || rel == "" {
		return nil, sftp.ErrSSHFxPermissionDenied
	}
	meta, err := h.router.Stat(r.Context(), h.principal, bucket, rel)
	if err != nil {
		return nil, mapSFTPErr(err)
	}
	if meta.IsDir {
		return nil, sftp.ErrSSHFxFailure
	}
	return &sftpReaderAt{
		ctx:       r.Context(),
		router:    h.router,
		principal: h.principal,
		bucket:    bucket,
		key:       rel,
		size:      meta.Size,
		start:     time.Now(),
		handler:   h,
	}, nil
}

func (h *sftpHandler) Filewrite(r *sftp.Request) (io.WriterAt, error) {
	bucket, rel := splitSFTPPath(r.Filepath)
	if bucket == "" || rel == "" {
		return nil, sftp.ErrSSHFxPermissionDenied
	}
	if _, err := h.router.Resolve(r.Context(), h.principal, bucket, rel, true); err != nil {
		return nil, mapSFTPErr(err)
	}
	tmpPath := filepath.Join(h.tempDir, "sftp-"+uuid.NewString()+".tmp")
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	var tracked int64
	flags := r.Pflags()
	if !flags.Trunc && flags.Write {
		rc, meta, _, _, _, gerr := h.router.OpenStream(r.Context(), h.principal, bucket, rel, -1, -1)
		if gerr != nil && !errors.Is(gerr, backend.ErrNotFound) {
			_ = f.Close()
			_ = os.Remove(tmpPath)
			return nil, mapSFTPErr(gerr)
		}
		if gerr == nil {
			initRes := int64(0)
			if meta != nil && meta.Size > 0 {
				if rerr := h.quota.Reserve(r.Context(), meta.Size, 15*time.Second); rerr != nil {
					_ = rc.Close()
					_ = f.Close()
					_ = os.Remove(tmpPath)
					return nil, rerr
				}
				initRes = meta.Size
			}
			qw := store.NewQuotaWriter(r.Context(), h.quota, f, initRes, 15*time.Second)
			_, cerr := io.Copy(qw, rc)
			_ = rc.Close()
			if cerr != nil {
				_ = f.Close()
				_ = os.Remove(tmpPath)
				qw.Rollback()
				return nil, cerr
			}
			tracked = qw.Finalize()
			_, _ = f.Seek(0, io.SeekStart)
		}
	}
	return &sftpWriterAt{
		ctx:       r.Context(),
		router:    h.router,
		quota:     h.quota,
		principal: h.principal,
		bucket:    bucket,
		key:       rel,
		tmpPath:   tmpPath,
		file:      f,
		tracked:   tracked,
		start:     time.Now(),
		handler:   h,
	}, nil
}

func (h *sftpHandler) Filecmd(r *sftp.Request) error {
	start := time.Now()
	bucket, rel := splitSFTPPath(r.Filepath)
	switch r.Method {
	case "Setstat":
		if bucket != "" && rel != "" {
			if _, err := h.router.Resolve(r.Context(), h.principal, bucket, rel, true); err != nil {
				return mapSFTPErr(err)
			}
		}
		return nil
	case "Mkdir":
		if bucket == "" || rel == "" {
			return sftp.ErrSSHFxPermissionDenied
		}
		err := h.router.Mkdir(r.Context(), h.principal, bucket, rel)
		h.audit("MKDIR", bucket, rel, 0, errStatus(err), start, err)
		return mapSFTPErr(err)
	case "Remove", "Rmdir":
		if bucket == "" || rel == "" {
			return sftp.ErrSSHFxPermissionDenied
		}
		err := h.router.RemoveAll(r.Context(), h.principal, bucket, rel)
		h.audit("DELETE", bucket, rel, 0, errStatus(err), start, err)
		return mapSFTPErr(err)
	case "Rename":
		db, dr := splitSFTPPath(r.Target)
		if bucket == "" || rel == "" || db == "" || dr == "" {
			return sftp.ErrSSHFxPermissionDenied
		}
		err := h.router.Move(r.Context(), h.principal, bucket, rel, db, dr)
		h.audit("RENAME", bucket, rel+" -> "+db+"/"+dr, 0, errStatus(err), start, err)
		return mapSFTPErr(err)
	default:
		return sftp.ErrSSHFxOpUnsupported
	}
}

func errStatus(err error) int {
	if err == nil {
		return 200
	}
	if errors.Is(err, vfs.ErrForbidden) || errors.Is(err, vfs.ErrReadOnlyMount) {
		return 403
	}
	if errors.Is(err, backend.ErrNotFound) || errors.Is(err, vfs.ErrNoSuchBucket) {
		return 404
	}
	return 500
}

func mapSFTPErr(err error) error {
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

type listerAt []os.FileInfo

func (l listerAt) ListAt(ls []os.FileInfo, offset int64) (int, error) {
	if offset >= int64(len(l)) {
		return 0, io.EOF
	}
	n := copy(ls, l[offset:])
	if n < len(ls) {
		return n, io.EOF
	}
	return n, nil
}

type sftpInfo struct {
	name    string
	size    int64
	isDir   bool
	modTime time.Time
}

func (i *sftpInfo) Name() string { return i.name }
func (i *sftpInfo) Size() int64  { return i.size }
func (i *sftpInfo) Mode() os.FileMode {
	if i.isDir {
		return os.ModeDir | 0o755
	}
	return 0o644
}
func (i *sftpInfo) ModTime() time.Time { return i.modTime }
func (i *sftpInfo) IsDir() bool        { return i.isDir }
func (i *sftpInfo) Sys() any           { return nil }

type sftpReaderAt struct {
	mu        sync.Mutex
	ctx       context.Context
	router    *vfs.Router
	principal *vfs.Principal
	bucket    string
	key       string
	size      int64
	streamPos int64
	rc        io.ReadCloser
	totalRead int64
	start     time.Time
	handler   *sftpHandler
}

func (r *sftpReaderAt) ReadAt(p []byte, off int64) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if off < 0 {
		return 0, os.ErrInvalid
	}
	if off >= r.size {
		return 0, io.EOF
	}
	if r.rc == nil || r.streamPos != off {
		if r.rc != nil {
			_ = r.rc.Close()
			r.rc = nil
		}
		rc, _, _, _, _, err := r.router.OpenStream(r.ctx, r.principal, r.bucket, r.key, off, -1)
		if err != nil {
			return 0, mapSFTPErr(err)
		}
		r.rc = rc
		r.streamPos = off
	}
	n, err := r.rc.Read(p)
	r.streamPos += int64(n)
	r.totalRead += int64(n)
	return n, err
}

func (r *sftpReaderAt) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	var err error
	if r.rc != nil {
		err = r.rc.Close()
		r.rc = nil
	}
	r.handler.audit("READ", r.bucket, r.key, r.totalRead, errStatus(err), r.start, err)
	return err
}

type sftpWriterAt struct {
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
	start     time.Time
	handler   *sftpHandler
	aborted   bool
	abortErr  error
	closed    bool
}

// TransferError implements pkg/sftp's TransferError interface so disconnected/failed uploads
// are aborted instead of committing truncated bytes in Close().
func (w *sftpWriterAt) TransferError(err error) {
	if err == nil {
		return
	}
	w.mu.Lock()
	w.aborted = true
	w.abortErr = err
	w.mu.Unlock()
}

func (w *sftpWriterAt) WriteAt(p []byte, off int64) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return 0, os.ErrClosed
	}
	if off < 0 || off > math.MaxInt64-int64(len(p)) {
		w.aborted = true
		w.abortErr = os.ErrInvalid
		return 0, os.ErrInvalid
	}
	projected := off + int64(len(p))
	var reserved int64
	if projected > w.tracked {
		need := projected - w.tracked
		if err := w.quota.Reserve(w.ctx, need, 15*time.Second); err != nil {
			w.aborted = true
			w.abortErr = err
			return 0, err
		}
		reserved = need
	}
	n, err := w.file.WriteAt(p, off)
	if err != nil {
		w.aborted = true
		w.abortErr = err
	}
	actualEnd := w.tracked
	if n > 0 && off+int64(n) > actualEnd {
		actualEnd = off + int64(n)
	}
	if reserved > 0 {
		usedDelta := actualEnd - w.tracked
		if usedDelta != reserved {
			w.quota.Adjust(usedDelta - reserved)
		}
		w.tracked = actualEnd
	}
	return n, err
}

func (w *sftpWriterAt) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true
	defer func() {
		_ = w.file.Close()
		_ = os.Remove(w.tmpPath)
		w.quota.Release(w.tracked)
	}()

	if w.aborted {
		w.handler.audit("WRITE", w.bucket, w.key, 0, errStatus(w.abortErr), w.start, w.abortErr)
		return w.abortErr
	}
	if err := w.ctx.Err(); err != nil {
		w.handler.audit("WRITE", w.bucket, w.key, 0, 499, w.start, err)
		return err
	}

	info, err := w.file.Stat()
	if err != nil {
		w.handler.audit("WRITE", w.bucket, w.key, 0, 500, w.start, err)
		return err
	}
	if _, err := w.file.Seek(0, io.SeekStart); err != nil {
		w.handler.audit("WRITE", w.bucket, w.key, 0, 500, w.start, err)
		return err
	}
	_, _, err = w.router.PutStream(w.ctx, w.principal, w.bucket, w.key, w.file, info.Size(), "application/octet-stream", time.Now().UTC())
	w.handler.audit("WRITE", w.bucket, w.key, info.Size(), errStatus(err), w.start, err)
	return mapSFTPErr(err)
}
