package uploader

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"kumafs/internal/backend"
	"kumafs/internal/config"
	"kumafs/internal/store"
	"kumafs/internal/vfs"
)

func setupUploaderEnv(t *testing.T) (*config.Config, *store.Store, *store.DiskQuota, *vfs.Router, *vfs.Principal, string) {
	t.Helper()
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.DataDir = filepath.Join(dir, "data")
	cfg.TempDir = filepath.Join(dir, "tmp")
	cfg.TempSoftLimitBytes = 4 * config.MiB
	cfg.TempHardLimitBytes = 8 * config.MiB
	_ = cfg.Normalize()

	st, err := store.Open(cfg.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	ctx := context.Background()
	u := &store.AdminUser{ID: "u-1", Username: "owner", PasswordHash: "x", Role: "admin", Enabled: true}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(dir, "storage")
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
	quota := store.NewDiskQuota(cfg.TempSoftLimitBytes, cfg.TempHardLimitBytes)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	bm, err := backend.NewManager(cfg.RcloneConfPath(), cfg.TempDir, st, quota, logger)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(bm.Close)
	metrics := vfs.NewMetrics(st)
	t.Cleanup(metrics.Close)
	router := vfs.NewRouter(st, bm, vfs.NewRBAC(st), metrics)
	p := &vfs.Principal{
		ID: "p-1", OwnerID: u.ID, OwnerIsAdmin: true, AccessKey: "AK1",
		Protocols: []string{"s3"}, Permissions: []store.BucketRule{{Bucket: "*", Access: "readwrite"}},
	}
	return cfg, st, quota, router, p, dir
}

func TestBootRecoveryOrphanCleanupAndQuota(t *testing.T) {
	cfg, st, quota, router, p, _ := setupUploaderEnv(t)
	ctx := context.Background()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	mpStore := store.NewSQLMultipartStore(st)

	// Seed an interrupted "completing" upload with a flushed part (simulates SIGKILL mid-complete).
	if err := os.MkdirAll(filepath.Join(cfg.TempDir, "up-crash-completing"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.TempDir, "up-crash-completing", "part-00002.part"), bytes.Repeat([]byte("X"), 1024), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := mpStore.CreateUpload(ctx, &store.UploadRecord{
		UploadID: "up-crash-completing", Bucket: "bkt", ObjectKey: "big.bin",
		ContentType: "application/octet-stream", NextPartToFlush: 2, FlushedBytes: 1024, Status: "completing",
	}); err != nil {
		t.Fatal(err)
	}
	if err := mpStore.UpsertPart(ctx, &store.PartRecord{
		UploadID: "up-crash-completing", PartNumber: 1, Size: 1024, ETag: "aaa", State: "flushed", TempPath: "",
	}); err != nil {
		t.Fatal(err)
	}

	// Seed orphaned *.tmp files (put-*.tmp, dav-*.tmp, sftp-*.tmp) and orphan spool dir (like Redis TTL expiry).
	for _, name := range []string{"put-abc.tmp", "dav-def.tmp", "sftp-ghi.tmp"} {
		if err := os.WriteFile(filepath.Join(cfg.TempDir, name), bytes.Repeat([]byte("Z"), 512), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(cfg.TempDir, "up-orphan-ttl"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.TempDir, "up-orphan-ttl", "part-00001.part"), bytes.Repeat([]byte("O"), 2048), 0o600); err != nil {
		t.Fatal(err)
	}

	// Booting Manager must abort interrupted completing upload, sweep orphan tmp/dirs, and set quota to 0.
	mgr, err := NewManager(cfg, mpStore, quota, router, logger)
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	if _, err := mpStore.GetUpload(ctx, "up-crash-completing"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected interrupted completing upload to be removed on boot, got err=%v", err)
	}
	if quota.Used() != 0 {
		t.Fatalf("expected quota reconciled to 0 after boot cleanup, got %d", quota.Used())
	}
	entries, err := os.ReadDir(cfg.TempDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected temp dir empty after boot cleanup, got %d entries", len(entries))
	}

	// Nonexistent uploadId must not leak m.coords entries.
	if _, _, err := mgr.CompleteMultipartUpload(ctx, p, "nonexistent-id", []CompletePartInput{{PartNumber: 1, ETag: "x"}}); !errors.Is(err, ErrUploadNotFound) {
		t.Fatalf("expected ErrUploadNotFound, got %v", err)
	}
	mgr.mu.Lock()
	coordCount := len(mgr.coords)
	mgr.mu.Unlock()
	if coordCount != 0 {
		t.Fatalf("expected 0 coords leaked on nonexistent uploadId, got %d", coordCount)
	}
}

func TestCompleteValidationDoesNotWedgeAndConcurrentUploadPart(t *testing.T) {
	cfg, st, quota, router, p, _ := setupUploaderEnv(t)
	ctx := context.Background()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	mpStore := store.NewSQLMultipartStore(st)

	mgr, err := NewManager(cfg, mpStore, quota, router, logger)
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	uploadID, err := mgr.CreateMultipartUpload(ctx, p, "bkt", "obj.bin", "application/octet-stream")
	if err != nil {
		t.Fatal(err)
	}

	// Concurrent UploadPart on same part number must leave quota accurate (no leak/double release).
	var wg sync.WaitGroup
	var etags sync.Map
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			payload := bytes.Repeat([]byte{byte('A' + idx)}, 64*1024)
			et, uerr := mgr.UploadPart(ctx, p, uploadID, 1, bytes.NewReader(payload), int64(len(payload)))
			if uerr != nil {
				t.Errorf("concurrent UploadPart %d failed: %v", idx, uerr)
				return
			}
			etags.Store(idx, et)
		}(i)
	}
	wg.Wait()

	if quota.Used() != 64*1024 {
		t.Fatalf("expected quota.Used() == %d after concurrent overwrites, got %d", 64*1024, quota.Used())
	}

	// Bad ETag on CompleteMultipartUpload must NOT wedge upload into "completing".
	if _, _, err := mgr.CompleteMultipartUpload(ctx, p, uploadID, []CompletePartInput{{PartNumber: 1, ETag: "badetag"}}); !errors.Is(err, ErrPartETagMismatch) {
		t.Fatalf("expected ErrPartETagMismatch, got %v", err)
	}
	u, err := mpStore.GetUpload(ctx, uploadID)
	if err != nil || u.Status != "active" {
		t.Fatalf("failed CompleteMultipartUpload must leave status active, got u=%+v err=%v", u, err)
	}

	// Complete cleanly with actual stored ETag.
	part, err := mpStore.GetPart(ctx, uploadID, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := mgr.CompleteMultipartUpload(ctx, p, uploadID, []CompletePartInput{{PartNumber: 1, ETag: part.ETag}}); err != nil {
		t.Fatalf("valid CompleteMultipartUpload failed: %v", err)
	}
	if quota.Used() != 0 {
		t.Fatalf("expected quota 0 after complete, got %d", quota.Used())
	}
}

func TestAbortMultipartUploadWhilePipeBlocked(t *testing.T) {
	cfg, st, quota, router, p, _ := setupUploaderEnv(t)
	ctx := context.Background()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	mpStore := store.NewSQLMultipartStore(st)

	mgr, err := NewManager(cfg, mpStore, quota, router, logger)
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	uploadID, err := mgr.CreateMultipartUpload(ctx, p, "bkt", "blocked.bin", "application/octet-stream")
	if err != nil {
		t.Fatal(err)
	}

	// Simulate flushWorker holding coord.mu while blocked writing to a pipe with no reader.
	pr, pw := io.Pipe()
	defer pr.Close()
	coord := mgr.getOrCreateCoord(uploadID, false)
	coord.setPipeWriter(pw)
	blockedStarted := make(chan struct{})
	blockedDone := make(chan error, 1)
	coord.mu.Lock()
	go func() {
		close(blockedStarted)
		_, werr := pw.Write(bytes.Repeat([]byte("A"), 1024))
		coord.mu.Unlock()
		blockedDone <- werr
	}()
	<-blockedStarted
	time.Sleep(30 * time.Millisecond)

	abortDone := make(chan error, 1)
	go func() {
		abortDone <- mgr.AbortMultipartUpload(ctx, p, uploadID)
	}()

	select {
	case aerr := <-abortDone:
		if aerr != nil {
			t.Fatalf("AbortMultipartUpload returned error: %v", aerr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("AbortMultipartUpload deadlocked waiting on coord.mu while pipe write was blocked")
	}

	if werr := <-blockedDone; werr == nil {
		t.Fatal("expected blocked pipe write to fail after abort closed pipe")
	}
}
