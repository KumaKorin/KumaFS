package adminapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"kumafs/internal/backend"
	"kumafs/internal/config"
	"kumafs/internal/store"
	"kumafs/internal/vfs"
)

func setupAdminSecurityTest(t *testing.T) (*Server, *store.Store, *store.AdminUser, *store.AdminUser) {
	t.Helper()
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.DataDir = filepath.Join(dir, "data")
	cfg.TempDir = filepath.Join(dir, "tmp")
	_ = cfg.Normalize()

	st, err := store.Open(cfg.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	ctx := context.Background()
	hash, _ := bcrypt.GenerateFromPassword([]byte("pass12345"), bcrypt.MinCost)
	admin := &store.AdminUser{ID: "u-admin", Username: "admin", PasswordHash: string(hash), Role: "admin", Enabled: true}
	alice := &store.AdminUser{ID: "u-alice", Username: "alice", PasswordHash: string(hash), Role: "user", Enabled: true}
	if err := st.CreateUser(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateUser(ctx, alice); err != nil {
		t.Fatal(err)
	}

	// Admin owns a local channel
	if err := st.CreateChannel(ctx, &store.Channel{
		ID: "ch-admin-local", OwnerID: admin.ID, Name: "admin-local", Provider: "local",
		RootPath: filepath.Join(dir, "admin-root"), Config: map[string]string{}, Enabled: true, Status: "healthy",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateMount(ctx, &store.Mount{
		ID: "m-admin", OwnerID: admin.ID, Bucket: "admin-bkt", ChannelID: "ch-admin-local", AutoCreate: true, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}

	quota := store.NewDiskQuota(16<<20, 32<<20)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	bm, err := backend.NewManager(cfg.RcloneConfPath(), cfg.TempDir, st, quota, logger)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(bm.Close)
	metrics := vfs.NewMetrics(st)
	t.Cleanup(metrics.Close)
	router := vfs.NewRouter(st, bm, vfs.NewRBAC(st), metrics)

	srv, err := NewServer("test", cfg, st, router, nil, quota, "sqlite", logger)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	return srv, st, admin, alice
}

func TestMultiTenantChannelIsolationAndPolicy(t *testing.T) {
	srv, _, _, alice := setupAdminSecurityTest(t)
	aliceTok := srv.signToken(alice)

	doJSON := func(path, tok string, body any) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Requested-With", "KumaFS")
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	// Non-admin blocked from local channel create & test-draft
	for _, path := range []string{"/api/v1/channels", "/api/v1/channels/test-draft"} {
		rec := doJSON(path, aliceTok, map[string]any{
			"name": "evil-local", "provider": "local", "root_path": "/data", "enabled": true,
		})
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for non-admin local channel on %s, got %d body=%s", path, rec.Code, rec.Body.String())
		}
	}

	// Non-admin blocked from hijacking admin channel via alias / crypt / union
	for _, tc := range []map[string]any{
		{"name": "evil-alias", "provider": "alias", "config": map[string]string{"remote": "admin-local:"}, "enabled": true},
		{"name": "evil-crypt", "provider": "crypt", "config": map[string]string{"remote": "admin-local:sub"}, "enabled": true},
		{"name": "evil-union", "provider": "union", "config": map[string]string{"upstreams": "admin-local:/"}, "enabled": true},
		{"name": "evil-union-local", "provider": "union", "config": map[string]string{"upstreams": "/etc"}, "enabled": true},
	} {
		rec := doJSON("/api/v1/channels", aliceTok, tc)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for %s, got %d body=%s", tc["name"], rec.Code, rec.Body.String())
		}
	}

	// Non-admin import-rclone skips local and cross-tenant alias
	impRec := doJSON("/api/v1/channels/import-rclone", aliceTok, map[string]any{
		"content": "[badlocal]\ntype = local\n\n[badalias]\ntype = alias\nremote = admin-local:\n",
	})
	if impRec.Code != http.StatusOK {
		t.Fatalf("expected 200 import response, got %d", impRec.Code)
	}
	var impRes struct {
		Created []string `json:"created"`
		Skipped []string `json:"skipped"`
	}
	_ = json.Unmarshal(impRec.Body.Bytes(), &impRes)
	if len(impRes.Created) != 0 || len(impRes.Skipped) != 2 {
		t.Fatalf("expected 0 created & 2 skipped, got %+v", impRes)
	}
}

func TestCSRFGuardCORSXMLOAuthStateAndLogoutRevocation(t *testing.T) {
	srv, st, admin, _ := setupAdminSecurityTest(t)
	adminTok := srv.signToken(admin)

	// Cross-origin POST blocked
	req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/users", strings.NewReader(`{"username":"x"}`))
	req.Host = "kumafs.example.com"
	req.Header.Set("Origin", "https://evil.s3.example.com")
	req.Header.Set("Content-Type", "text/plain")
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: adminTok})
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin CSRF POST, got %d", rec.Code)
	}

	// Same-site Sec-Fetch-Site blocked
	reqSFS := httptest.NewRequest(http.MethodPost, "/api/v1/admin/users", strings.NewReader(`{}`))
	reqSFS.Header.Set("Sec-Fetch-Site", "same-site")
	reqSFS.Header.Set("Content-Type", "application/json")
	reqSFS.AddCookie(&http.Cookie{Name: sessionCookieName, Value: adminTok})
	recSFS := httptest.NewRecorder()
	srv.ServeHTTP(recSFS, reqSFS)
	if recSFS.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for same-site CSRF POST, got %d", recSFS.Code)
	}

	// Form multipart without X-Requested-With blocked
	reqForm := httptest.NewRequest(http.MethodPost, "/api/v1/explorer/admin-bkt/upload", strings.NewReader("x"))
	reqForm.Header.Set("Content-Type", "multipart/form-data; boundary=abc")
	reqForm.AddCookie(&http.Cookie{Name: sessionCookieName, Value: adminTok})
	recForm := httptest.NewRecorder()
	srv.ServeHTTP(recForm, reqForm)
	if recForm.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for form POST missing X-Requested-With, got %d", recForm.Code)
	}

	// PutMountCORS rejects invalid XML
	reqCORS := httptest.NewRequest(http.MethodPut, "/api/v1/mounts/m-admin/cors", strings.NewReader(`{"cors_xml":"<not-closed"}`))
	reqCORS.Header.Set("Content-Type", "application/json")
	reqCORS.Header.Set("X-Requested-With", "KumaFS")
	reqCORS.Header.Set("Authorization", "Bearer "+adminTok)
	recCORS := httptest.NewRecorder()
	srv.ServeHTTP(recCORS, reqCORS)
	if recCORS.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid CORS XML, got %d body=%s", recCORS.Code, recCORS.Body.String())
	}

	// OAuth state mismatch rejected
	_, err := exchangeOAuth(context.Background(), OAuthExchangeRequest{
		Provider:     "drive",
		ClientID:     "cid",
		ClientSecret: "csec",
		State:        "expected-state",
		CodeOrURL:    "http://127.0.0.1:8787/callback?code=abc&state=wrong-state",
	})
	if err == nil || !strings.Contains(err.Error(), "state mismatch") {
		t.Fatalf("expected oauth state mismatch error, got %v", err)
	}

	// Local logout bumps token_version so leaked token is immediately revoked
	logoutReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	logoutReq.Header.Set("X-Requested-With", "KumaFS")
	logoutReq.AddCookie(&http.Cookie{Name: sessionCookieName, Value: adminTok})
	logoutRec := httptest.NewRecorder()
	srv.ServeHTTP(logoutRec, logoutReq)
	if logoutRec.Code != http.StatusOK {
		t.Fatalf("logout failed: %d", logoutRec.Code)
	}

	meReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	meReq.Header.Set("Authorization", "Bearer "+adminTok)
	meRec := httptest.NewRecorder()
	srv.ServeHTTP(meRec, meReq)
	if meRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected old token revoked (401) after logout, got %d", meRec.Code)
	}
	uReloaded, err := st.GetUserByID(context.Background(), admin.ID)
	if err != nil || uReloaded.TokenVersion < 2 {
		t.Fatalf("expected token_version >= 2 after logout, got %+v err=%v", uReloaded, err)
	}
}

func TestExplorerInlinePreviewRangeAndXSSSafety(t *testing.T) {
	srv, st, admin, _ := setupAdminSecurityTest(t)
	adminTok := srv.signToken(admin)
	ch, err := st.GetChannel(context.Background(), "ch-admin-local")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(ch.RootPath, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ch.RootPath, "vid.mp4"), []byte("0123456789abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ch.RootPath, "evil.html"), []byte("<script>alert(1)</script>"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ch.RootPath, "evil.svg"), []byte("<svg onload=alert(1)></svg>"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Inline MP4 preview returns video/mp4 + inline disposition + nosniff + Accept-Ranges
	req := httptest.NewRequest(http.MethodGet, "/api/v1/explorer/admin-bkt/download?path=vid.mp4&inline=1", nil)
	req.Header.Set("Authorization", "Bearer "+adminTok)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for inline mp4, got %d body=%s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "video/mp4" {
		t.Fatalf("expected Content-Type video/mp4, got %q", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.HasPrefix(cd, "inline;") {
		t.Fatalf("expected inline Content-Disposition, got %q", cd)
	}
	if xcto := rec.Header().Get("X-Content-Type-Options"); xcto != "nosniff" {
		t.Fatalf("expected X-Content-Type-Options nosniff, got %q", xcto)
	}
	if ar := rec.Header().Get("Accept-Ranges"); ar != "bytes" {
		t.Fatalf("expected Accept-Ranges bytes, got %q", ar)
	}

	// Range request returns 206 Partial Content with exact slice
	rReq := httptest.NewRequest(http.MethodGet, "/api/v1/explorer/admin-bkt/download?path=vid.mp4&inline=1", nil)
	rReq.Header.Set("Authorization", "Bearer "+adminTok)
	rReq.Header.Set("Range", "bytes=0-3")
	rRec := httptest.NewRecorder()
	srv.ServeHTTP(rRec, rReq)
	if rRec.Code != http.StatusPartialContent || rRec.Body.String() != "0123" || rRec.Header().Get("Content-Range") != "bytes 0-3/16" {
		t.Fatalf("unexpected Range response: code=%d body=%q range=%q", rRec.Code, rRec.Body.String(), rRec.Header().Get("Content-Range"))
	}

	// Dangerous active content types ALWAYS force attachment even with inline=1
	for _, name := range []string{"evil.html", "evil.svg"} {
		xReq := httptest.NewRequest(http.MethodGet, "/api/v1/explorer/admin-bkt/download?path="+name+"&inline=1", nil)
		xReq.Header.Set("Authorization", "Bearer "+adminTok)
		xRec := httptest.NewRecorder()
		srv.ServeHTTP(xRec, xReq)
		if xRec.Code != http.StatusOK {
			t.Fatalf("expected 200 for %s, got %d", name, xRec.Code)
		}
		if cd := xRec.Header().Get("Content-Disposition"); !strings.HasPrefix(cd, "attachment;") {
			t.Fatalf("expected attachment Content-Disposition for %s even with inline=1, got %q", name, cd)
		}
	}
}
