package webdavapi

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"kumafs/internal/backend"
	"kumafs/internal/store"
	"kumafs/internal/vfs"
)

func TestSplitVirtualPath(t *testing.T) {
	cases := []struct {
		raw        string
		wantBucket string
		wantRel    string
	}{
		{"/", "", ""},
		{"/media", "media", ""},
		{"/media/dir/file.txt", "media", "dir/file.txt"},
		{"/media/../other/x.txt", "other", "x.txt"},
		{`/media\sub\..\ok.txt`, "media", "ok.txt"},
	}
	for _, tc := range cases {
		b, r := splitVirtualPath(tc.raw)
		if b != tc.wantBucket || r != tc.wantRel {
			t.Errorf("splitVirtualPath(%q) = (%q, %q), want (%q, %q)", tc.raw, b, r, tc.wantBucket, tc.wantRel)
		}
	}
}

func TestWebDAVRateLimitAndRealIP(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	st, err := store.Open(filepath.Join(dir, "dav.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	u := &store.AdminUser{ID: "u-1", Username: "alice", PasswordHash: "x", Role: "user", Enabled: true}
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
		ID: "m-1", OwnerID: u.ID, Bucket: "docs", ChannelID: "ch-1", AutoCreate: true, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateCredential(ctx, &store.Credential{
		ID: "c-1", OwnerID: u.ID, Name: "dav", AccessKey: "DAVUSER", SecretKey: "DAVSECRET",
		Protocols: []string{"webdav"}, Permissions: []store.BucketRule{{Bucket: "docs", Access: "readwrite"}}, Enabled: true,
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
	srv := NewServer(router, quota, filepath.Join(dir, "tmp"), []string{"127.0.0.1/8"}, logger)

	// Missing BasicAuth returns 401 without counting as auth failure
	for i := 0; i < 35; i++ {
		req := httptest.NewRequest(http.MethodOptions, "/", nil)
		req.RemoteAddr = "127.0.0.1:9999"
		req.Header.Set("X-Forwarded-For", "203.0.113.10")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("missing auth probe %d returned %d, want 401", i, rec.Code)
		}
	}

	// 30 failed password attempts block that client IP (429 + Retry-After)
	for i := 0; i < 30; i++ {
		req := httptest.NewRequest("PROPFIND", "/", nil)
		req.RemoteAddr = "127.0.0.1:9999"
		req.Header.Set("X-Forwarded-For", "203.0.113.10")
		req.SetBasicAuth("DAVUSER", "wrongpass")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("failed auth %d returned %d, want 401", i, rec.Code)
		}
	}
	blockedReq := httptest.NewRequest("PROPFIND", "/", nil)
	blockedReq.RemoteAddr = "127.0.0.1:9999"
	blockedReq.Header.Set("X-Forwarded-For", "203.0.113.10")
	blockedReq.Header.Set("CF-Connecting-IP", "8.8.8.8")
	blockedReq.SetBasicAuth("DAVUSER", "DAVSECRET")
	blockedRec := httptest.NewRecorder()
	srv.ServeHTTP(blockedRec, blockedReq)
	if blockedRec.Code != http.StatusTooManyRequests || blockedRec.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After for blocked IP, got status=%d retry=%q", blockedRec.Code, blockedRec.Header().Get("Retry-After"))
	}

	// Another client IP behind the same trusted proxy still succeeds and logs real IP
	okReq := httptest.NewRequest("PROPFIND", "/docs", nil)
	okReq.RemoteAddr = "127.0.0.1:9999"
	okReq.Header.Set("X-Forwarded-For", "203.0.113.99")
	okReq.Header.Set("CF-Connecting-IP", "8.8.8.8")
	okReq.Header.Set("Depth", "1")
	okReq.SetBasicAuth("DAVUSER", "DAVSECRET")
	okRec := httptest.NewRecorder()
	srv.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusMultiStatus {
		t.Fatalf("expected 207 for unaffected IP, got %d", okRec.Code)
	}

	time.Sleep(100 * time.Millisecond)
	logs, err := st.ListAuditLogs(ctx, "webdav", "docs", 10)
	if err != nil || len(logs) == 0 {
		t.Fatalf("expected webdav audit log, got len=%d err=%v", len(logs), err)
	}
	if logs[0].RemoteAddr != "203.0.113.99" {
		t.Fatalf("expected real client IP 203.0.113.99 in audit log, got %q", logs[0].RemoteAddr)
	}
}
