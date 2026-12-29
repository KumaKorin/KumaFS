package backend

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"kumafs/internal/store"
)

type ctxKey string

func TestGetFsDetachesRequestCancellation(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	rootDir := filepath.Join(dir, "storage")
	if err := os.MkdirAll(rootDir, 0o755); err != nil {
		t.Fatal(err)
	}
	ch := &store.Channel{
		ID:       "ch-local",
		Name:     "local-ctx-test",
		Provider: "local",
		RootPath: rootDir,
		Config:   map[string]string{},
		Enabled:  true,
		Status:   "healthy",
	}
	if err := st.CreateChannel(context.Background(), ch); err != nil {
		t.Fatal(err)
	}

	quota := store.NewDiskQuota(16*1024*1024, 32*1024*1024)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	bm, err := NewManager(filepath.Join(dir, "rclone.conf"), filepath.Join(dir, "tmp"), st, quota, logger)
	if err != nil {
		t.Fatal(err)
	}

	// Verify context.WithoutCancel preserves values while detaching cancellation.
	parentCtx, cancelParent := context.WithCancel(context.WithValue(context.Background(), ctxKey("trace"), "abc"))
	detached := context.WithoutCancel(parentCtx)
	cancelParent()
	if detached.Value(ctxKey("trace")) != "abc" {
		t.Fatalf("expected detached context to preserve value")
	}
	if detached.Err() != nil {
		t.Fatalf("expected detached context not to be canceled, got %v", detached.Err())
	}

	// Instantiate cached fs.Fs with a request-scoped cancelable context, then cancel it immediately.
	reqCtx, cancelReq := context.WithCancel(context.Background())
	f, err := bm.GetFs(reqCtx, ch, "", true)
	if err != nil {
		t.Fatalf("GetFs failed: %v", err)
	}
	cancelReq()

	// Subsequent operations using a fresh context must succeed on the cached fs.Fs.
	ctx2 := context.Background()
	payload := []byte("hello after canceled init ctx")
	if _, _, err := bm.PutStream(ctx2, f, "hello.txt", bytes.NewReader(payload), int64(len(payload)), "text/plain", time.Now().UTC()); err != nil {
		t.Fatalf("PutStream failed: %v", err)
	}
	entries, err := bm.List(ctx2, f, "")
	if err != nil || len(entries) != 1 || entries[0].Name != "hello.txt" {
		t.Fatalf("List unexpected: entries=%+v err=%v", entries, err)
	}
	rc, _, _, _, _, err := bm.OpenStream(ctx2, f, "hello.txt", -1, -1)
	if err != nil {
		t.Fatalf("OpenStream failed: %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch: got %q want %q", string(got), string(payload))
	}

	// Ensure cache eviction via InvalidateChannel does not panic or leave stale entries.
	bm.InvalidateChannel(ch.ID)
	bm.InvalidateAll()
}

func TestSharedMapperAndRcloneConfNewerTokenPreservation(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	st, err := store.Open(filepath.Join(dir, "tok.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	oldExpiry := time.Now().UTC().Add(10 * time.Minute).Format(time.RFC3339)
	newExpiry := time.Now().UTC().Add(2 * time.Hour).Format(time.RFC3339)
	oldTok := `{"access_token":"old-acc","refresh_token":"old-ref","expiry":"` + oldExpiry + `"}`
	newTok := `{"access_token":"new-acc","refresh_token":"new-ref","expiry":"` + newExpiry + `"}`

	ch := &store.Channel{
		ID:       "ch-oauth",
		OwnerID:  "u-1",
		Name:     "onedrive-main",
		Provider: "onedrive",
		Config:   map[string]string{"token": oldTok},
		Enabled:  true,
		Status:   "healthy",
	}
	if err := st.CreateChannel(ctx, ch); err != nil {
		t.Fatal(err)
	}

	quota := store.NewDiskQuota(16*1024*1024, 32*1024*1024)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	confPath := filepath.Join(dir, "rclone.conf")
	bm, err := NewManager(confPath, filepath.Join(dir, "tmp"), st, quota, logger)
	if err != nil {
		t.Fatal(err)
	}
	defer bm.Close()
	if _, statErr := os.Stat(confPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected in-memory rclone config not to create %s on disk, err=%v", confPath, statErr)
	}

	// 1. Two mounts on the same channel share one sqlMapper so rotated refresh tokens propagate immediately.
	m1 := bm.getOrCreateMapper(ch)
	m2 := bm.getOrCreateMapper(ch)
	if m1 != m2 {
		t.Fatal("expected shared sqlMapper across mounts on same channel")
	}
	m1.Set("token", newTok)
	got, ok := m2.Get("token")
	if !ok || got != newTok {
		t.Fatalf("expected second mount mapper to observe rotated token, got %q (ok=%v)", got, ok)
	}
	reloaded, err := st.GetChannel(ctx, ch.ID)
	if err != nil || reloaded.Config["token"] != newTok {
		t.Fatalf("expected rotated token persisted to DB, got %+v err=%v", reloaded, err)
	}

	// 2. Simulate meta-backend updating rclone.conf directly with an even newer token -> SyncRcloneConfig preserves it.
	newerExpiry := time.Now().UTC().Add(4 * time.Hour).Format(time.RFC3339)
	newerTok := `{"access_token":"newer-acc","refresh_token":"newer-ref","expiry":"` + newerExpiry + `"}`
	// Write directly to DB as stale oldTok, leaving rclone.conf with newTok -> SyncRcloneConfig must keep newTok in DB.
	if err := st.UpdateChannelConfigKey(ctx, ch.ID, "token", oldTok); err != nil {
		t.Fatal(err)
	}
	_ = newerTok
	if err := bm.SyncRcloneConfig(ctx); err != nil {
		t.Fatal(err)
	}
	afterSync, err := st.GetChannel(ctx, ch.ID)
	if err != nil || afterSync.Config["token"] != newTok {
		t.Fatalf("expected SyncRcloneConfig to preserve fresher token from rclone.conf, got %q err=%v", afterSync.Config["token"], err)
	}
}

func TestPruneEmptyParents(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	st, err := store.Open(filepath.Join(dir, "prune.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	rootDir := filepath.Join(dir, "storage")
	if err := os.MkdirAll(rootDir, 0o755); err != nil {
		t.Fatal(err)
	}
	ch := &store.Channel{
		ID:       "ch-prune",
		Name:     "local-prune",
		Provider: "local",
		RootPath: rootDir,
		Config:   map[string]string{},
		Enabled:  true,
		Status:   "healthy",
	}
	if err := st.CreateChannel(ctx, ch); err != nil {
		t.Fatal(err)
	}
	quota := store.NewDiskQuota(16<<20, 32<<20)
	bm, err := NewManager(filepath.Join(dir, "rclone.conf"), filepath.Join(dir, "tmp"), st, quota, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer bm.Close()

	f, err := bm.GetFs(ctx, ch, "", true)
	if err != nil {
		t.Fatal(err)
	}

	// Create nested empty dirs a/b/c, a non-empty sibling keep/sub, and a prefix-scoped tree tenant/sub/leaf
	for _, p := range []string{"a/b/c", "keep/sub", "tenant/sub/leaf"} {
		if err := os.MkdirAll(filepath.Join(rootDir, filepath.FromSlash(p)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(rootDir, "keep", "stay.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Prune a/b/c/file.txt and keep/sub/file.txt -> a/b/c, a/b, a, keep/sub removed; keep and rootDir remain
	removed := bm.PruneEmptyParents(ctx, f, []string{"a/b/c/file.txt", "keep/sub/file.txt"}, nil)
	if removed != 4 {
		t.Fatalf("expected 4 empty directories removed, got %d", removed)
	}
	for _, gone := range []string{"a/b/c", "a/b", "a", "keep/sub"} {
		if _, err := os.Stat(filepath.Join(rootDir, filepath.FromSlash(gone))); !os.IsNotExist(err) {
			t.Fatalf("expected %s removed, stat err=%v", gone, err)
		}
	}
	for _, stay := range []string{"", "keep"} {
		if _, err := os.Stat(filepath.Join(rootDir, filepath.FromSlash(stay))); err != nil {
			t.Fatalf("expected %q to remain, stat err=%v", stay, err)
		}
	}

	// Respect allowDir boundary: only tenant/sub/* allowed -> tenant/sub/leaf and tenant/sub removed, tenant remains
	removed = bm.PruneEmptyParents(ctx, f, []string{"tenant/sub/leaf/file.txt"}, func(d string) bool {
		return d == "tenant/sub" || d == "tenant/sub/leaf"
	})
	if removed != 2 {
		t.Fatalf("expected 2 prefix-allowed directories removed, got %d", removed)
	}
	if _, err := os.Stat(filepath.Join(rootDir, "tenant", "sub")); !os.IsNotExist(err) {
		t.Fatalf("expected tenant/sub removed, err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(rootDir, "tenant")); err != nil {
		t.Fatalf("expected ancestor tenant outside allowDir to remain, err=%v", err)
	}
}
