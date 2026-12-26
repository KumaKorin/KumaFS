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
