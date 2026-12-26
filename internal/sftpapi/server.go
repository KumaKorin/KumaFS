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
	"kumafs/internal/store"
	"kumafs/internal/vfs"
)

// Server exposes mounted virtual buckets over SSH/SFTP with Password & PublicKey RBAC.
type Server struct {
	addr     string
	hostKey  ssh.Signer
	router   *vfs.Router
	quota    *store.DiskQuota
	tempDir  string
	logger   *slog.Logger
	listener net.Listener
	wg       sync.WaitGroup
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
		addr:    addr,
		hostKey: signer,
		router:  router,
		quota:   quota,
		tempDir: tempDir,
		logger:  logger,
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
	s.listener = ln
	s.logger.Info("sftp server listening", "addr", ln.Addr().String())

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	sshCfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			p, err := s.router.RBAC().AuthenticatePassword(context.Background(), "sftp", c.User(), string(pass))
			if err != nil {
				return nil, err
			}
			return &ssh.Permissions{Extensions: map[string]string{"credential_id": p.ID}}, nil
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			p, err := s.router.RBAC().AuthenticateSSHPublicKey(context.Background(), c.User(), key)
			if err != nil {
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
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handleConn(conn, sshCfg)
		}()
	}
}

func (s *Server) Addr() string {
	if s.listener != nil {
		return s.listener.Addr().String()
	}
	return s.addr
}

func (s *Server) Close() error {
	if s.listener != nil {
		return s.listener.Close()
	}
	return nil
}

func (s *Server) handleConn(rawConn net.Conn, cfg *ssh.ServerConfig) {
	defer rawConn.Close()
	sshConn, chans, reqs, err := ssh.NewServerConn(rawConn, cfg)
	if err != nil {
		s.logger.Debug("sftp handshake failed", "remote", rawConn.RemoteAddr().String(), "err", err)
		return
	}
	defer sshConn.Close()

	credID := sshConn.Permissions.Extensions["credential_id"]
	principal, err := s.router.RBAC().GetPrincipalByID(context.Background(), credID)
	if err != nil {
		return
	}

	go ssh.DiscardRequests(reqs)

	for newChan := range chans {
		if newChan.ChannelType() != "session" {
			_ = newChan.Reject(ssh.UnknownChannelType, "only session supported")
			continue
		}
		ch, requests, err := newChan.Accept()
		if err != nil {
			continue
		}
		go func() {
			defer ch.Close()
			for req := range requests {
				if req.Type == "subsystem" && len(req.Payload) >= 4 && string(req.Payload[4:]) == "sftp" {
					_ = req.Reply(true, nil)
					h := &sftpHandler{
						router:     s.router,
						quota:      s.quota,
						tempDir:    s.tempDir,
						principal:  principal,
						remoteAddr: rawConn.RemoteAddr().String(),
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
	return &sftpWriterAt{
		ctx:       r.Context(),
		router:    h.router,
		quota:     h.quota,
		principal: h.principal,
		bucket:    bucket,
		key:       rel,
		tmpPath:   tmpPath,
		file:      f,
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
	r.handler.audit("READ", r.bucket, r.key, r.totalRead, 200, r.start, err)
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
	closed    bool
}

func (w *sftpWriterAt) WriteAt(p []byte, off int64) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n, err := w.file.WriteAt(p, off)
	if n > 0 {
		end := off + int64(n)
		if end > w.tracked {
			w.quota.Adjust(end - w.tracked)
			w.tracked = end
		}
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
