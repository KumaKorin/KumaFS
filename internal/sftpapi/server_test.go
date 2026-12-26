package sftpapi

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"kumafs/internal/backend"
	"kumafs/internal/store"
	"kumafs/internal/vfs"
)

func TestSplitSFTPPath(t *testing.T) {
	cases := []struct {
		raw        string
		wantBucket string
		wantRel    string
	}{
		{"/", "", ""},
		{"/bucket", "bucket", ""},
		{"/bucket/a/b.bin", "bucket", "a/b.bin"},
		{"/bucket/../other/secret", "other", "secret"},
		{`/bucket\dir\..\file.txt`, "bucket", "file.txt"},
	}
	for _, tc := range cases {
		b, r := splitSFTPPath(tc.raw)
		if b != tc.wantBucket || r != tc.wantRel {
			t.Errorf("splitSFTPPath(%q) = (%q, %q), want (%q, %q)", tc.raw, b, r, tc.wantBucket, tc.wantRel)
		}
	}
}

func TestSFTPAuthFailureRateLimit(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st, err := store.Open(filepath.Join(dir, "sftp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	u := &store.AdminUser{ID: "u-1", Username: "owner", PasswordHash: "x", Role: "user", Enabled: true}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(dir, "root")
	_ = os.MkdirAll(root, 0o755)
	if err := st.CreateChannel(ctx, &store.Channel{
		ID: "ch-1", OwnerID: u.ID, Name: "local1", Provider: "local", RootPath: root, Enabled: true, Status: "healthy",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateMount(ctx, &store.Mount{
		ID: "m-1", OwnerID: u.ID, Bucket: "bkt", ChannelID: "ch-1", AutoCreate: true, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateCredential(ctx, &store.Credential{
		ID: "c-1", OwnerID: u.ID, Name: "sftp", AccessKey: "SFTPUSER", SecretKey: "SFTPSECRET",
		Protocols: []string{"sftp"}, Permissions: []store.BucketRule{{Bucket: "bkt", Access: "readwrite"}}, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}

	quota := store.NewDiskQuota(10<<20, 20<<20)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	bm, err := backend.NewManager(filepath.Join(dir, "rclone.conf"), filepath.Join(dir, "tmp"), st, quota, logger)
	if err != nil {
		t.Fatal(err)
	}
	metrics := vfs.NewMetrics(st)
	defer metrics.Close()
	router := vfs.NewRouter(st, bm, vfs.NewRBAC(st), metrics)

	srv, err := NewServer("127.0.0.1:0", filepath.Join(dir, "host_key"), filepath.Join(dir, "tmp"), router, quota, logger)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ListenAndServe(ctx) }()
	defer srv.Close()

	for i := 0; i < 50 && srv.Addr() == "127.0.0.1:0"; i++ {
		time.Sleep(10 * time.Millisecond)
	}

	// Pre-populate 30 failures for 127.0.0.1 to verify immediate rejection even with valid credentials.
	for i := 0; i < 30; i++ {
		srv.authFailLimiter.RecordFailure("127.0.0.1")
	}
	_, err = ssh.Dial("tcp", srv.Addr(), &ssh.ClientConfig{
		User:            "SFTPUSER",
		Auth:            []ssh.AuthMethod{ssh.Password("SFTPSECRET")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         2 * time.Second,
	})
	if err == nil {
		t.Fatal("expected blocked IP to be rejected immediately even with valid password")
	}

	// Reset allows valid login again
	srv.authFailLimiter.Reset("127.0.0.1")
	conn, err := ssh.Dial("tcp", srv.Addr(), &ssh.ClientConfig{
		User:            "SFTPUSER",
		Auth:            []ssh.AuthMethod{ssh.Password("SFTPSECRET")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	})
	if err != nil {
		t.Fatalf("expected valid SSH dial after reset, got %v", err)
	}
	_ = conn.Close()

	// Verify TransferError prevents partial upload from committing & releases quota.
	tmpFile, err := os.Create(filepath.Join(dir, "tmp", "sftp-abort.tmp"))
	if err != nil {
		t.Fatal(err)
	}
	h := &sftpHandler{
		router:     router,
		quota:      quota,
		tempDir:    filepath.Join(dir, "tmp"),
		principal:  &vfs.Principal{ID: "c-1", OwnerID: u.ID, Permissions: []store.BucketRule{{Bucket: "bkt", Access: "readwrite"}}},
		remoteAddr: "127.0.0.1",
	}
	w := &sftpWriterAt{
		ctx:       ctx,
		router:    router,
		quota:     quota,
		principal: h.principal,
		bucket:    "bkt",
		key:       "should-not-exist.bin",
		tmpPath:   tmpFile.Name(),
		file:      tmpFile,
		start:     time.Now(),
		handler:   h,
	}
	if _, err := w.WriteAt([]byte("partial-data"), 0); err != nil {
		t.Fatal(err)
	}
	w.TransferError(io.ErrUnexpectedEOF)
	if err := w.Close(); err == nil {
		t.Fatal("expected aborted sftpWriterAt.Close() to return error")
	}
	if quota.Used() != 0 {
		t.Fatalf("expected quota released to 0 after aborted SFTP write, got %d", quota.Used())
	}
	if _, err := os.Stat(filepath.Join(root, "should-not-exist.bin")); !os.IsNotExist(err) {
		t.Fatalf("aborted SFTP upload must not commit object, stat err=%v", err)
	}
}
