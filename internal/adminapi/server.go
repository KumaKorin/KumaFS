package adminapi

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"

	"kumafs/internal/backend"
	"kumafs/internal/config"
	"kumafs/internal/s3api"
	"kumafs/internal/store"
	"kumafs/internal/vfs"
)

const (
	sessionCookieName = "kumafs_session"
	sessionTTL        = 7 * 24 * time.Hour

	settingS3BaseDomains     = "s3_base_domains"
	settingS3Region          = "s3_region"
	settingCORSOrigins       = "cors_allowed_origins"
	settingJWTSecret         = "jwt_secret"
	settingAllowRegistration = "allow_registration"
)

var (
	channelNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$`)
	bucketNameRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
)

// Server exposes the WebAdmin REST API (`/api/v1/...`) and embedded MUI MD3 SPA.
type Server struct {
	version        string
	cfg            *config.Config
	store          *store.Store
	router         *vfs.Router
	s3Srv          *s3api.Server
	quota          *store.DiskQuota
	multipartStore string
	logger            *slog.Logger
	jwtSecret         []byte
	passportVerifyTTL time.Duration
	rotateLocks       sync.Map
	mux               *http.ServeMux
}

func NewServer(version string, cfg *config.Config, st *store.Store, router *vfs.Router, s3Srv *s3api.Server, quota *store.DiskQuota, multipartStore string, logger *slog.Logger) (*Server, error) {
	secretStr, err := st.GetSetting(context.Background(), settingJWTSecret)
	if err != nil || len(secretStr) < 32 {
		b := make([]byte, 32)
		_, _ = rand.Read(b)
		secretStr = hex.EncodeToString(b)
		_ = st.SetSetting(context.Background(), settingJWTSecret, secretStr)
	}
	if multipartStore == "" {
		multipartStore = st.Driver()
	}

	s := &Server{
		version:        version,
		cfg:            cfg,
		store:          st,
		router:         router,
		s3Srv:          s3Srv,
		quota:          quota,
		multipartStore: multipartStore,
		logger:            logger,
		jwtSecret:         []byte(secretStr),
		passportVerifyTTL: 180 * time.Second,
		mux:               http.NewServeMux(),
	}
	s.applySavedSettings(context.Background())
	s.routes()
	return s, nil
}

func (s *Server) recordAudit(r *http.Request, principal, action, bucket, key string, status int, bytes int64, errMsg string) {
	remote := ""
	if r != nil {
		remote = r.RemoteAddr
	}
	s.router.Metrics().Record(&store.AuditLog{
		Protocol:   "admin",
		Action:     action,
		Principal:  principal,
		Bucket:     bucket,
		ObjectKey:  key,
		Bytes:      bytes,
		StatusCode: status,
		RemoteAddr: remote,
		ErrorMsg:   errMsg,
	})
}

func (s *Server) applySavedSettings(ctx context.Context) {
	region := s.cfg.S3Region
	domains := s.cfg.S3BaseDomains
	corsOrigins := s.cfg.CORSOrigins

	if raw, err := s.store.GetSetting(ctx, settingS3Region); err == nil && strings.TrimSpace(raw) != "" {
		region = strings.TrimSpace(raw)
	}
	if raw, err := s.store.GetSetting(ctx, settingS3BaseDomains); err == nil && strings.TrimSpace(raw) != "" {
		var list []string
		if json.Unmarshal([]byte(raw), &list) == nil && len(list) > 0 {
			domains = config.CleanList(list)
		}
	}
	if raw, err := s.store.GetSetting(ctx, settingCORSOrigins); err == nil && strings.TrimSpace(raw) != "" {
		var list []string
		if json.Unmarshal([]byte(raw), &list) == nil {
			corsOrigins = config.CleanList(list)
		}
	}
	if s.s3Srv != nil {
		s.s3Srv.UpdateRuntimeSettings(region, domains, corsOrigins)
	}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Server", "KumaFS")
	s.mux.ServeHTTP(w, r)
}

func (s *Server) routes() {
	// Public auth & health routes
	s.mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "version": s.version})
	})
	s.mux.HandleFunc("GET /api/v1/auth/config", s.handleAuthConfig)
	s.mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	s.mux.HandleFunc("POST /api/v1/auth/register", s.handleRegister)
	s.mux.HandleFunc("POST /api/v1/auth/logout", s.handleLogout)
	s.mux.HandleFunc("GET /api/v1/auth/passport/login", s.handlePassportLogin)
	s.mux.HandleFunc("GET /api/v1/auth/passport/callback", s.handlePassportCallback)
	s.mux.HandleFunc("POST /api/v1/auth/passport/bind", s.auth(s.handlePassportBindStart))
	s.mux.HandleFunc("DELETE /api/v1/auth/passport/bind", s.auth(s.handlePassportUnbind))

	// Protected User Panel routes (strictly scoped to authenticated user)
	s.mux.HandleFunc("GET /api/v1/auth/me", s.auth(s.handleMe))
	s.mux.HandleFunc("PUT /api/v1/auth/password", s.auth(s.handleChangePassword))
	s.mux.HandleFunc("PUT /api/v1/auth/profile", s.auth(s.handleUpdateProfile))

	s.mux.HandleFunc("GET /api/v1/overview", s.auth(s.handleOverview))
	s.mux.HandleFunc("GET /api/v1/providers", s.auth(s.handleListProviders))

	s.mux.HandleFunc("GET /api/v1/channels", s.auth(s.handleListChannels))
	s.mux.HandleFunc("POST /api/v1/channels", s.auth(s.handleCreateChannel))
	s.mux.HandleFunc("PUT /api/v1/channels/{id}", s.auth(s.handleUpdateChannel))
	s.mux.HandleFunc("DELETE /api/v1/channels/{id}", s.auth(s.handleDeleteChannel))
	s.mux.HandleFunc("POST /api/v1/channels/{id}/test", s.auth(s.handleTestChannel))
	s.mux.HandleFunc("POST /api/v1/channels/test-draft", s.auth(s.handleTestDraftChannel))
	s.mux.HandleFunc("POST /api/v1/channels/import-rclone", s.auth(s.handleImportRclone))

	s.mux.HandleFunc("POST /api/v1/oauth/start", s.auth(s.handleOAuthStart))
	s.mux.HandleFunc("POST /api/v1/oauth/exchange", s.auth(s.handleOAuthExchange))

	s.mux.HandleFunc("GET /api/v1/mounts", s.auth(s.handleListMounts))
	s.mux.HandleFunc("POST /api/v1/mounts", s.auth(s.handleCreateMount))
	s.mux.HandleFunc("PUT /api/v1/mounts/{id}", s.auth(s.handleUpdateMount))
	s.mux.HandleFunc("DELETE /api/v1/mounts/{id}", s.auth(s.handleDeleteMount))
	s.mux.HandleFunc("GET /api/v1/mounts/{id}/cors", s.auth(s.handleGetMountCORS))
	s.mux.HandleFunc("PUT /api/v1/mounts/{id}/cors", s.auth(s.handlePutMountCORS))
	s.mux.HandleFunc("DELETE /api/v1/mounts/{id}/cors", s.auth(s.handleDeleteMountCORS))

	s.mux.HandleFunc("GET /api/v1/credentials", s.auth(s.handleListCredentials))
	s.mux.HandleFunc("POST /api/v1/credentials", s.auth(s.handleCreateCredential))
	s.mux.HandleFunc("PUT /api/v1/credentials/{id}", s.auth(s.handleUpdateCredential))
	s.mux.HandleFunc("DELETE /api/v1/credentials/{id}", s.auth(s.handleDeleteCredential))
	s.mux.HandleFunc("POST /api/v1/credentials/generate-keys", s.auth(s.handleGenerateKeys))

	s.mux.HandleFunc("GET /api/v1/explorer/{bucket}", s.auth(s.handleExplorerList))
	s.mux.HandleFunc("POST /api/v1/explorer/{bucket}/mkdir", s.auth(s.handleExplorerMkdir))
	s.mux.HandleFunc("POST /api/v1/explorer/{bucket}/upload", s.auth(s.handleExplorerUpload))
	s.mux.HandleFunc("GET /api/v1/explorer/{bucket}/download", s.auth(s.handleExplorerDownload))
	s.mux.HandleFunc("DELETE /api/v1/explorer/{bucket}", s.auth(s.handleExplorerDelete))

	s.mux.HandleFunc("GET /api/v1/settings", s.auth(s.handleGetSettings))
	s.mux.HandleFunc("PUT /api/v1/settings", s.requireAdmin(s.handleUpdateSettings))

	s.mux.HandleFunc("GET /api/v1/audit", s.auth(s.handleListAudit))
	s.mux.HandleFunc("DELETE /api/v1/audit", s.requireAdmin(s.handleClearAudit))

	// Dedicated Admin Panel routes
	s.mux.HandleFunc("GET /api/v1/admin/overview", s.requireAdmin(s.handleAdminOverview))
	s.mux.HandleFunc("GET /api/v1/admin/users", s.requireAdmin(s.handleAdminListUsers))
	s.mux.HandleFunc("POST /api/v1/admin/users", s.requireAdmin(s.handleAdminCreateUser))
	s.mux.HandleFunc("PUT /api/v1/admin/users/{id}", s.requireAdmin(s.handleAdminUpdateUser))
	s.mux.HandleFunc("DELETE /api/v1/admin/users/{id}", s.requireAdmin(s.handleAdminDeleteUser))
	s.mux.HandleFunc("GET /api/v1/admin/resources", s.requireAdmin(s.handleAdminListResources))
	s.mux.HandleFunc("DELETE /api/v1/admin/channels/{id}", s.requireAdmin(s.handleAdminDeleteChannel))
	s.mux.HandleFunc("DELETE /api/v1/admin/mounts/{id}", s.requireAdmin(s.handleAdminDeleteMount))
	s.mux.HandleFunc("DELETE /api/v1/admin/credentials/{id}", s.requireAdmin(s.handleAdminDeleteCredential))
	s.mux.HandleFunc("GET /api/v1/admin/audit", s.requireAdmin(s.handleAdminAudit))

	// SPA fallback
	s.mux.Handle("/", spaHandler())
}

// --- Session Auth ---

type sessionPayload struct {
	UID     string `json:"id,omitempty"`
	User    string `json:"u"`
	Role    string `json:"r,omitempty"`
	SID     string `json:"sid,omitempty"`
	AuthVia string `json:"via,omitempty"`
	Exp     int64  `json:"e"`
}

func canManageResource(u *store.AdminUser, ownerID string) bool {
	if u == nil {
		return false
	}
	return ownerID == u.ID || (u.Role == "admin" && ownerID == "")
}

func (s *Server) listChannelsForUser(ctx context.Context, u *store.AdminUser) ([]*store.Channel, error) {
	if u.Role == "admin" {
		all, err := s.store.ListChannels(ctx)
		if err != nil {
			return nil, err
		}
		var out []*store.Channel
		for _, ch := range all {
			if canManageResource(u, ch.OwnerID) {
				out = append(out, ch)
			}
		}
		return out, nil
	}
	return s.store.ListChannelsByOwner(ctx, u.ID)
}

func (s *Server) listMountsForUser(ctx context.Context, u *store.AdminUser) ([]*store.Mount, error) {
	if u.Role == "admin" {
		all, err := s.store.ListMounts(ctx)
		if err != nil {
			return nil, err
		}
		var out []*store.Mount
		for _, m := range all {
			if canManageResource(u, m.OwnerID) {
				out = append(out, m)
			}
		}
		return out, nil
	}
	return s.store.ListMountsByOwner(ctx, u.ID)
}

func (s *Server) listCredentialsForUser(ctx context.Context, u *store.AdminUser) ([]*store.Credential, error) {
	if u.Role == "admin" {
		all, err := s.store.ListCredentials(ctx)
		if err != nil {
			return nil, err
		}
		var out []*store.Credential
		for _, c := range all {
			if canManageResource(u, c.OwnerID) {
				out = append(out, c)
			}
		}
		return out, nil
	}
	return s.store.ListCredentialsByOwner(ctx, u.ID)
}

func (s *Server) ensureBucketAccess(w http.ResponseWriter, r *http.Request, u *store.AdminUser, bucket string) (*store.Mount, bool) {
	m, err := s.store.GetMountByBucket(r.Context(), bucket)
	if err != nil {
		writeErr(w, http.StatusNotFound, "挂载不存在")
		return nil, false
	}
	if !canManageResource(u, m.OwnerID) {
		writeErr(w, http.StatusForbidden, "无权访问其他账号的挂载空间")
		return nil, false
	}
	return m, true
}

func (s *Server) signToken(u *store.AdminUser) string {
	return s.signSessionToken(u, "", "password")
}

func (s *Server) signSessionToken(u *store.AdminUser, sid, authVia string) string {
	p := sessionPayload{
		UID:     u.ID,
		User:    u.Username,
		Role:    u.Role,
		SID:     sid,
		AuthVia: authVia,
		Exp:     time.Now().Add(sessionTTL).Unix(),
	}
	raw, _ := json.Marshal(p)
	b64 := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, s.jwtSecret)
	mac.Write([]byte(b64))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return b64 + "." + sig
}

func (s *Server) verifyToken(tok string) (*sessionPayload, bool) {
	parts := strings.Split(tok, ".")
	if len(parts) != 2 {
		return nil, false
	}
	mac := hmac.New(sha256.New, s.jwtSecret)
	mac.Write([]byte(parts[0]))
	expected := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(parts[1]), []byte(expected)) {
		return nil, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, false
	}
	var p sessionPayload
	if json.Unmarshal(raw, &p) != nil || p.User == "" || time.Now().Unix() > p.Exp {
		return nil, false
	}
	return &p, true
}

func (s *Server) auth(next func(http.ResponseWriter, *http.Request, *store.AdminUser)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := ""
		if c, err := r.Cookie(sessionCookieName); err == nil {
			tok = c.Value
		}
		if tok == "" {
			authHdr := r.Header.Get("Authorization")
			if strings.HasPrefix(authHdr, "Bearer ") {
				tok = strings.TrimSpace(strings.TrimPrefix(authHdr, "Bearer "))
			}
		}
		p, ok := s.verifyToken(tok)
		if !ok {
			writeErr(w, http.StatusUnauthorized, "未登录或会话已过期")
			return
		}
		var u *store.AdminUser
		var err error
		if p.UID != "" {
			u, err = s.store.GetUserByID(r.Context(), p.UID)
		} else {
			u, err = s.store.GetAdminUser(r.Context(), p.User)
		}
		if err != nil || !u.Enabled {
			writeErr(w, http.StatusUnauthorized, "账号不存在、已禁用或会话已失效")
			return
		}
		if p.AuthVia == "passport" {
			if !s.verifyPassportSession(r, p, u) {
				clearCookie(w, sessionCookieName)
				writeErr(w, http.StatusUnauthorized, "MIAOMC Passport 授权已失效，请重新登录")
				return
			}
		}
		next(w, r, u)
	}
}

func (s *Server) requireAdmin(next func(http.ResponseWriter, *http.Request, *store.AdminUser)) http.HandlerFunc {
	return s.auth(func(w http.ResponseWriter, r *http.Request, u *store.AdminUser) {
		if u.Role != "admin" {
			writeErr(w, http.StatusForbidden, "需要管理员权限")
			return
		}
		next(w, r, u)
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	username := strings.TrimSpace(req.Username)
	u, err := s.store.GetAdminUser(r.Context(), username)
	if err != nil {
		s.recordAudit(r, username, "AdminLogin", "", "", http.StatusUnauthorized, 0, "InvalidCredentials")
		writeErr(w, http.StatusUnauthorized, "用户名或密码错误")
		return
	}
	if u.PasswordHash == "" {
		s.recordAudit(r, username, "AdminLogin", "", "", http.StatusUnauthorized, 0, "NoLocalPassword")
		writeErr(w, http.StatusUnauthorized, "该账号未设置本地密码，请使用 MIAOMC Passport 登录")
		return
	}
	if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(req.Password)) != nil {
		s.recordAudit(r, username, "AdminLogin", "", "", http.StatusUnauthorized, 0, "InvalidCredentials")
		writeErr(w, http.StatusUnauthorized, "用户名或密码错误")
		return
	}
	if !u.Enabled {
		s.recordAudit(r, username, "AdminLogin", "", "", http.StatusForbidden, 0, "AccountDisabled")
		writeErr(w, http.StatusForbidden, "账号已被禁用")
		return
	}
	tok := s.signToken(u)
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    tok,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(sessionTTL.Seconds()),
	})
	s.recordAudit(r, u.Username, "AdminLogin", "", "", http.StatusOK, 0, "")
	writeJSON(w, http.StatusOK, map[string]any{
		"id":                    u.ID,
		"username":              u.Username,
		"display_name":          u.DisplayName,
		"role":                  u.Role,
		"has_password":          u.HasPassword,
		"passport_subject_id":   u.PassportSubjectID,
		"passport_subject_type": u.PassportSubjectType,
		"passport_subject_name": u.PassportSubjectName,
		"token":                 tok,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	user := "unknown"
	if c, err := r.Cookie(sessionCookieName); err == nil {
		if p, ok := s.verifyToken(c.Value); ok {
			user = p.User
			if p.SID != "" {
				_ = s.store.DeletePassportSession(r.Context(), p.SID)
			}
		}
	}
	clearCookie(w, sessionCookieName)
	s.recordAudit(r, user, "AdminLogout", "", "", http.StatusOK, 0, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleMe(w http.ResponseWriter, _ *http.Request, u *store.AdminUser) {
	writeJSON(w, http.StatusOK, map[string]any{
		"id":                    u.ID,
		"username":              u.Username,
		"display_name":          u.DisplayName,
		"role":                  u.Role,
		"has_password":          u.HasPassword,
		"passport_subject_id":   u.PassportSubjectID,
		"passport_subject_type": u.PassportSubjectType,
		"passport_subject_name": u.PassportSubjectName,
		"version":               s.version,
	})
}

func (s *Server) handleUpdateProfile(w http.ResponseWriter, r *http.Request, u *store.AdminUser) {
	var req struct {
		CurrentPassword string  `json:"current_password"`
		NewUsername     string  `json:"new_username"`
		DisplayName     *string `json:"display_name"`
		NewPassword     string  `json:"new_password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	oldUsername := u.Username
	if u.PasswordHash != "" {
		if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(req.CurrentPassword)) != nil {
			s.recordAudit(r, u.Username, "AdminUpdateProfile", "", "", http.StatusForbidden, 0, "WrongCurrentPassword")
			writeErr(w, http.StatusForbidden, "当前密码不正确")
			return
		}
	}

	newUsername := strings.TrimSpace(req.NewUsername)
	if newUsername == "" {
		newUsername = u.Username
	}
	if !usernameRe.MatchString(newUsername) {
		writeErr(w, http.StatusBadRequest, "用户名须以字母或数字开头，长度 2-32 位，仅支持字母、数字、_、.、-")
		return
	}

	newHash := u.PasswordHash
	if req.NewPassword != "" {
		if len(req.NewPassword) < 6 {
			writeErr(w, http.StatusBadRequest, "新密码长度至少 6 位")
			return
		}
		h, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		newHash = string(h)
	}

	u.Username = newUsername
	if req.DisplayName != nil {
		u.DisplayName = strings.TrimSpace(*req.DisplayName)
	}
	u.PasswordHash = newHash

	if err := s.store.UpdateUser(r.Context(), u); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, store.ErrConflict) {
			status = http.StatusConflict
		}
		s.recordAudit(r, oldUsername, "AdminUpdateProfile", "", newUsername, status, 0, err.Error())
		writeErr(w, status, err.Error())
		return
	}

	authVia := "password"
	sid := ""
	if c, err := r.Cookie(sessionCookieName); err == nil {
		if p, ok := s.verifyToken(c.Value); ok && p.AuthVia == "passport" {
			authVia = "passport"
			sid = p.SID
		}
	}
	tok := s.signSessionToken(u, sid, authVia)
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    tok,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(sessionTTL.Seconds()),
	})
	detail := u.Username
	if oldUsername != u.Username {
		detail = oldUsername + " -> " + u.Username
	}
	if req.NewPassword != "" {
		detail += " (password updated)"
	}
	s.recordAudit(r, u.Username, "AdminUpdateProfile", "", detail, http.StatusOK, 0, "")
	writeJSON(w, http.StatusOK, map[string]any{
		"id":                    u.ID,
		"username":              u.Username,
		"display_name":          u.DisplayName,
		"role":                  u.Role,
		"has_password":          u.HasPassword,
		"passport_subject_id":   u.PassportSubjectID,
		"passport_subject_type": u.PassportSubjectType,
		"passport_subject_name": u.PassportSubjectName,
		"token":                 tok,
	})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request, u *store.AdminUser) {
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if len(req.NewPassword) < 6 {
		writeErr(w, http.StatusBadRequest, "新密码长度至少 6 位")
		return
	}
	if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(req.CurrentPassword)) != nil {
		s.recordAudit(r, u.Username, "AdminChangePassword", "", "", http.StatusForbidden, 0, "WrongCurrentPassword")
		writeErr(w, http.StatusForbidden, "当前密码不正确")
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	u.PasswordHash = string(hash)
	if err := s.store.UpdateUser(r.Context(), u); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.recordAudit(r, u.Username, "AdminChangePassword", "", u.Username, http.StatusOK, 0, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// --- Overview & Providers ---

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request, u *store.AdminUser) {
	ctx := r.Context()
	channels, _ := s.listChannelsForUser(ctx, u)
	mounts, _ := s.listMountsForUser(ctx, u)
	creds, _ := s.listCredentialsForUser(ctx, u)
	region, domains, cors := s.s3Srv.RuntimeSettings()

	healthy := 0
	for _, ch := range channels {
		if ch.Enabled && ch.Status == "healthy" {
			healthy++
		}
	}

	metricsSnap := s.router.Metrics().Snapshot()
	if u.Role != "admin" {
		ownedBuckets := map[string]bool{}
		for _, m := range mounts {
			ownedBuckets[strings.ToLower(m.Bucket)] = true
		}
		filtered := make([]vfs.ActiveTransferSnapshot, 0)
		for _, tr := range metricsSnap.ActiveTransfers {
			if ownedBuckets[strings.ToLower(tr.Bucket)] {
				filtered = append(filtered, tr)
			}
		}
		metricsSnap.ActiveTransfers = filtered
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"version":              s.version,
		"db_driver":            s.store.Driver(),
		"multipart_store":      s.multipartStore,
		"allow_registration":   s.allowRegistration(r),
		"admin_listen":         s.cfg.AdminListen,
		"s3_listen":            s.cfg.S3Listen,
		"webdav_listen":        s.cfg.WebDAVListen,
		"sftp_listen":          s.cfg.SFTPListen,
		"s3_region":            region,
		"s3_base_domains":      domains,
		"cors_allowed_origins": cors,
		"quota":                s.quota.Snapshot(),
		"metrics":              metricsSnap,
		"counts": map[string]int{
			"channels":         len(channels),
			"healthy_channels": healthy,
			"mounts":           len(mounts),
			"credentials":      len(creds),
		},
	})
}

func (s *Server) handleListProviders(w http.ResponseWriter, _ *http.Request, _ *store.AdminUser) {
	writeJSON(w, http.StatusOK, backend.ListProviders())
}

// --- Channels ---

func (s *Server) handleListChannels(w http.ResponseWriter, r *http.Request, u *store.AdminUser) {
	list, err := s.listChannelsForUser(r.Context(), u)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if list == nil {
		list = []*store.Channel{}
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleCreateChannel(w http.ResponseWriter, r *http.Request, u *store.AdminUser) {
	var ch store.Channel
	if err := json.NewDecoder(r.Body).Decode(&ch); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误: "+err.Error())
		return
	}
	ch.Name = strings.TrimSpace(ch.Name)
	ch.Provider = strings.ToLower(strings.TrimSpace(ch.Provider))
	if !channelNameRe.MatchString(ch.Name) {
		writeErr(w, http.StatusBadRequest, "通道名称须以字母或数字开头，仅允许字母、数字、- 和 _（1-63字符）")
		return
	}
	if ch.Provider == "" {
		writeErr(w, http.StatusBadRequest, "必须选择存储驱动类型")
		return
	}
	ch.ID = uuid.NewString()
	ch.OwnerID = u.ID
	ch.Status = "unknown"
	if err := s.store.CreateChannel(r.Context(), &ch); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, store.ErrConflict) {
			status = http.StatusConflict
		}
		s.recordAudit(r, u.Username, "CreateChannel", "", ch.Name, status, 0, err.Error())
		writeErr(w, status, err.Error())
		return
	}
	s.router.Backend().InvalidateChannel(ch.ID)
	s.recordAudit(r, u.Username, "CreateChannel", ch.Provider, ch.Name, http.StatusCreated, 0, "")
	writeJSON(w, http.StatusCreated, ch)
}

func (s *Server) handleUpdateChannel(w http.ResponseWriter, r *http.Request, u *store.AdminUser) {
	id := r.PathValue("id")
	existing, err := s.store.GetChannel(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "通道不存在")
		return
	}
	if !canManageResource(u, existing.OwnerID) {
		writeErr(w, http.StatusForbidden, "无权操作其他账号的存储通道")
		return
	}
	var req store.Channel
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误: "+err.Error())
		return
	}
	req.ID = id
	req.OwnerID = existing.OwnerID
	req.Name = strings.TrimSpace(req.Name)
	req.Provider = strings.ToLower(strings.TrimSpace(req.Provider))
	if !channelNameRe.MatchString(req.Name) {
		writeErr(w, http.StatusBadRequest, "通道名称格式无效")
		return
	}
	req.Status = existing.Status
	req.StatusMsg = existing.StatusMsg
	if err := s.store.UpdateChannel(r.Context(), &req); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, store.ErrConflict) {
			status = http.StatusConflict
		}
		s.recordAudit(r, u.Username, "UpdateChannel", req.Provider, req.Name, status, 0, err.Error())
		writeErr(w, status, err.Error())
		return
	}
	s.router.Backend().InvalidateChannel(id)
	s.recordAudit(r, u.Username, "UpdateChannel", req.Provider, req.Name, http.StatusOK, 0, "")
	writeJSON(w, http.StatusOK, req)
}

func (s *Server) handleDeleteChannel(w http.ResponseWriter, r *http.Request, u *store.AdminUser) {
	id := r.PathValue("id")
	existing, err := s.store.GetChannel(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "通道不存在")
		return
	}
	if !canManageResource(u, existing.OwnerID) {
		writeErr(w, http.StatusForbidden, "无权操作其他账号的存储通道")
		return
	}
	name := existing.Name
	if err := s.store.DeleteChannel(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "通道不存在")
			return
		}
		if errors.Is(err, store.ErrConflict) {
			s.recordAudit(r, u.Username, "DeleteChannel", "", name, http.StatusConflict, 0, "Mounted")
			writeErr(w, http.StatusConflict, "该通道仍被虚拟挂载引用，请先解除挂载")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.router.Backend().InvalidateChannel(id)
	s.recordAudit(r, u.Username, "DeleteChannel", "", name, http.StatusOK, 0, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleTestChannel(w http.ResponseWriter, r *http.Request, u *store.AdminUser) {
	id := r.PathValue("id")
	ch, err := s.store.GetChannel(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "通道不存在")
		return
	}
	if !canManageResource(u, ch.OwnerID) {
		writeErr(w, http.StatusForbidden, "无权操作其他账号的存储通道")
		return
	}
	latency, count, terr := s.router.Backend().TestChannel(r.Context(), ch)
	if terr != nil {
		_ = s.store.UpdateChannelStatus(r.Context(), id, "error", terr.Error())
		s.recordAudit(r, u.Username, "TestChannel", ch.Provider, ch.Name, http.StatusBadGateway, 0, terr.Error())
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":         false,
			"latency_ms": latency.Milliseconds(),
			"error":      terr.Error(),
		})
		return
	}
	_ = s.store.UpdateChannelStatus(r.Context(), id, "healthy", fmt.Sprintf("OK (%d entries, %dms)", count, latency.Milliseconds()))
	s.recordAudit(r, u.Username, "TestChannel", ch.Provider, ch.Name, http.StatusOK, 0, "")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"latency_ms": latency.Milliseconds(),
		"entries":    count,
	})
}

func (s *Server) handleTestDraftChannel(w http.ResponseWriter, r *http.Request, _ *store.AdminUser) {
	var ch store.Channel
	if err := json.NewDecoder(r.Body).Decode(&ch); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if ch.Name == "" {
		ch.Name = "draft-test"
	}
	ch.Provider = strings.ToLower(strings.TrimSpace(ch.Provider))
	latency, count, terr := s.router.Backend().TestChannel(r.Context(), &ch)
	if terr != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "latency_ms": latency.Milliseconds(), "error": terr.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "latency_ms": latency.Milliseconds(), "entries": count})
}

func (s *Server) handleImportRclone(w http.ResponseWriter, r *http.Request, u *store.AdminUser) {
	var req struct {
		Content string `json:"content"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	sections := parseRcloneConf(req.Content)
	if len(sections) == 0 {
		writeErr(w, http.StatusBadRequest, "未解析到有效的 rclone.conf 配置段")
		return
	}
	var created []string
	var skipped []string
	for _, sec := range sections {
		ch := &store.Channel{
			ID:       uuid.NewString(),
			OwnerID:  u.ID,
			Name:     sec.Name,
			Provider: sec.Provider,
			RootPath: sec.RootPath,
			Config:   sec.Config,
			Enabled:  true,
			Status:   "unknown",
		}
		if err := s.store.CreateChannel(r.Context(), ch); err != nil {
			skipped = append(skipped, sec.Name+": "+err.Error())
			continue
		}
		created = append(created, sec.Name)
	}
	s.router.Backend().InvalidateAll()
	_ = s.router.Backend().SyncRcloneConfig(r.Context())
	s.recordAudit(r, u.Username, "ImportRclone", "", strings.Join(created, ","), http.StatusOK, 0, "")
	writeJSON(w, http.StatusOK, map[string]any{"created": created, "skipped": skipped})
}

// --- OAuth Helper ---

func (s *Server) handleOAuthStart(w http.ResponseWriter, r *http.Request, _ *store.AdminUser) {
	var req OAuthStartRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	res, err := startOAuth(req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleOAuthExchange(w http.ResponseWriter, r *http.Request, _ *store.AdminUser) {
	var req OAuthExchangeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	res, err := exchangeOAuth(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// --- Mounts ---

func (s *Server) handleListMounts(w http.ResponseWriter, r *http.Request, u *store.AdminUser) {
	list, err := s.listMountsForUser(r.Context(), u)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if list == nil {
		list = []*store.Mount{}
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleCreateMount(w http.ResponseWriter, r *http.Request, u *store.AdminUser) {
	var m store.Mount
	if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	m.Bucket = strings.ToLower(strings.TrimSpace(m.Bucket))
	if !bucketNameRe.MatchString(m.Bucket) {
		writeErr(w, http.StatusBadRequest, "Bucket 名称须为 3-63 位小写字母、数字、连字符或点（兼容 S3 虚拟域名风格）")
		return
	}
	ch, err := s.store.GetChannel(r.Context(), m.ChannelID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "关联的存储通道不存在")
		return
	}
	if !canManageResource(u, ch.OwnerID) {
		writeErr(w, http.StatusForbidden, "无权使用其他账号的存储通道")
		return
	}
	m.ID = uuid.NewString()
	m.OwnerID = u.ID
	m.SubPath = backend.NormalizeRelPath(m.SubPath)
	if err := s.store.CreateMount(r.Context(), &m); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, store.ErrConflict) {
			status = http.StatusConflict
		}
		s.recordAudit(r, u.Username, "CreateMount", m.Bucket, m.SubPath, status, 0, err.Error())
		writeErr(w, status, err.Error())
		return
	}
	s.recordAudit(r, u.Username, "CreateMount", m.Bucket, m.SubPath, http.StatusCreated, 0, "")
	writeJSON(w, http.StatusCreated, m)
}

func (s *Server) handleUpdateMount(w http.ResponseWriter, r *http.Request, u *store.AdminUser) {
	id := r.PathValue("id")
	existing, err := s.store.GetMount(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "挂载不存在")
		return
	}
	if !canManageResource(u, existing.OwnerID) {
		writeErr(w, http.StatusForbidden, "无权操作其他账号的挂载空间")
		return
	}
	var m store.Mount
	if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	ch, err := s.store.GetChannel(r.Context(), m.ChannelID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "关联的存储通道不存在")
		return
	}
	if !canManageResource(u, ch.OwnerID) {
		writeErr(w, http.StatusForbidden, "无权使用其他账号的存储通道")
		return
	}
	m.ID = id
	m.OwnerID = existing.OwnerID
	m.Bucket = strings.ToLower(strings.TrimSpace(m.Bucket))
	if !bucketNameRe.MatchString(m.Bucket) {
		writeErr(w, http.StatusBadRequest, "Bucket 名称格式无效")
		return
	}
	m.SubPath = backend.NormalizeRelPath(m.SubPath)
	if err := s.store.UpdateMount(r.Context(), &m); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, store.ErrNotFound) {
			status = http.StatusNotFound
		} else if errors.Is(err, store.ErrConflict) {
			status = http.StatusConflict
		}
		s.recordAudit(r, u.Username, "UpdateMount", m.Bucket, m.SubPath, status, 0, err.Error())
		writeErr(w, status, err.Error())
		return
	}
	s.recordAudit(r, u.Username, "UpdateMount", m.Bucket, m.SubPath, http.StatusOK, 0, "")
	writeJSON(w, http.StatusOK, m)
}

func (s *Server) handleDeleteMount(w http.ResponseWriter, r *http.Request, u *store.AdminUser) {
	id := r.PathValue("id")
	m, err := s.store.GetMount(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "挂载不存在")
		return
	}
	if !canManageResource(u, m.OwnerID) {
		writeErr(w, http.StatusForbidden, "无权操作其他账号的挂载空间")
		return
	}
	bucket := m.Bucket
	_ = s.store.DeleteBucketCORS(r.Context(), m.Bucket)
	if err := s.store.DeleteMount(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "挂载不存在")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.recordAudit(r, u.Username, "DeleteMount", bucket, "", http.StatusOK, 0, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleGetMountCORS(w http.ResponseWriter, r *http.Request, u *store.AdminUser) {
	m, err := s.store.GetMount(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "挂载不存在")
		return
	}
	if !canManageResource(u, m.OwnerID) {
		writeErr(w, http.StatusForbidden, "无权访问其他账号的挂载空间")
		return
	}
	xmlStr, _ := s.store.GetBucketCORS(r.Context(), m.Bucket)
	writeJSON(w, http.StatusOK, map[string]any{"bucket": m.Bucket, "cors_xml": xmlStr})
}

func (s *Server) handlePutMountCORS(w http.ResponseWriter, r *http.Request, u *store.AdminUser) {
	m, err := s.store.GetMount(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "挂载不存在")
		return
	}
	if !canManageResource(u, m.OwnerID) {
		writeErr(w, http.StatusForbidden, "无权操作其他账号的挂载空间")
		return
	}
	var req struct {
		CORSXML string `json:"cors_xml"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if err := s.store.PutBucketCORS(r.Context(), m.Bucket, strings.TrimSpace(req.CORSXML)); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.recordAudit(r, u.Username, "PutMountCORS", m.Bucket, "", http.StatusOK, 0, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleDeleteMountCORS(w http.ResponseWriter, r *http.Request, u *store.AdminUser) {
	m, err := s.store.GetMount(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "挂载不存在")
		return
	}
	if !canManageResource(u, m.OwnerID) {
		writeErr(w, http.StatusForbidden, "无权操作其他账号的挂载空间")
		return
	}
	_ = s.store.DeleteBucketCORS(r.Context(), m.Bucket)
	s.recordAudit(r, u.Username, "DeleteMountCORS", m.Bucket, "", http.StatusOK, 0, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// --- Credentials ---

func (s *Server) handleListCredentials(w http.ResponseWriter, r *http.Request, u *store.AdminUser) {
	list, err := s.listCredentialsForUser(r.Context(), u)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if list == nil {
		list = []*store.Credential{}
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) validateCredentialPermissions(r *http.Request, u *store.AdminUser, perms []store.BucketRule) (string, bool) {
	if u.Role == "admin" {
		return "", true
	}
	for _, rule := range perms {
		rb := strings.ToLower(strings.TrimSpace(rule.Bucket))
		if rb == "" || rb == "*" {
			continue
		}
		m, err := s.store.GetMountByBucket(r.Context(), rb)
		if err != nil || !canManageResource(u, m.OwnerID) {
			return fmt.Sprintf("无权为 Bucket %q 签发凭证权限", rule.Bucket), false
		}
	}
	return "", true
}

func (s *Server) handleCreateCredential(w http.ResponseWriter, r *http.Request, u *store.AdminUser) {
	var c store.Credential
	if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	c.Name = strings.TrimSpace(c.Name)
	c.AccessKey = strings.TrimSpace(c.AccessKey)
	if c.AccessKey == "" || c.SecretKey == "" {
		ak, sk := GenerateAKSK()
		if c.AccessKey == "" {
			c.AccessKey = ak
		}
		if c.SecretKey == "" {
			c.SecretKey = sk
		}
	}
	if c.Name == "" {
		c.Name = c.AccessKey
	}
	if len(c.Protocols) == 0 {
		c.Protocols = []string{"s3"}
	}
	if len(c.Permissions) == 0 {
		c.Permissions = []store.BucketRule{{Bucket: "*", Access: "readwrite"}}
	}
	if msg, ok := s.validateCredentialPermissions(r, u, c.Permissions); !ok {
		writeErr(w, http.StatusForbidden, msg)
		return
	}
	c.ID = uuid.NewString()
	c.OwnerID = u.ID
	if err := s.store.CreateCredential(r.Context(), &c); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, store.ErrConflict) {
			status = http.StatusConflict
		}
		s.recordAudit(r, u.Username, "CreateCredential", "", c.AccessKey, status, 0, err.Error())
		writeErr(w, status, err.Error())
		return
	}
	s.recordAudit(r, u.Username, "CreateCredential", strings.Join(c.Protocols, ","), c.Name+" ("+c.AccessKey+")", http.StatusCreated, 0, "")
	writeJSON(w, http.StatusCreated, c)
}

func (s *Server) handleUpdateCredential(w http.ResponseWriter, r *http.Request, u *store.AdminUser) {
	id := r.PathValue("id")
	existing, err := s.store.GetCredential(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "凭证不存在")
		return
	}
	if !canManageResource(u, existing.OwnerID) {
		writeErr(w, http.StatusForbidden, "无权操作其他账号的访问凭证")
		return
	}
	var c store.Credential
	if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	c.ID = id
	c.OwnerID = existing.OwnerID
	c.Name = strings.TrimSpace(c.Name)
	c.AccessKey = strings.TrimSpace(c.AccessKey)
	if c.AccessKey == "" || c.SecretKey == "" {
		writeErr(w, http.StatusBadRequest, "AccessKey 与 SecretKey 不能为空")
		return
	}
	if msg, ok := s.validateCredentialPermissions(r, u, c.Permissions); !ok {
		writeErr(w, http.StatusForbidden, msg)
		return
	}
	if err := s.store.UpdateCredential(r.Context(), &c); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, store.ErrNotFound) {
			status = http.StatusNotFound
		} else if errors.Is(err, store.ErrConflict) {
			status = http.StatusConflict
		}
		s.recordAudit(r, u.Username, "UpdateCredential", "", c.AccessKey, status, 0, err.Error())
		writeErr(w, status, err.Error())
		return
	}
	s.recordAudit(r, u.Username, "UpdateCredential", strings.Join(c.Protocols, ","), c.Name+" ("+c.AccessKey+")", http.StatusOK, 0, "")
	writeJSON(w, http.StatusOK, c)
}

func (s *Server) handleDeleteCredential(w http.ResponseWriter, r *http.Request, u *store.AdminUser) {
	id := r.PathValue("id")
	existing, err := s.store.GetCredential(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "凭证不存在")
		return
	}
	if !canManageResource(u, existing.OwnerID) {
		writeErr(w, http.StatusForbidden, "无权操作其他账号的访问凭证")
		return
	}
	label := existing.Name + " (" + existing.AccessKey + ")"
	if err := s.store.DeleteCredential(r.Context(), id); err != nil {
		writeErr(w, http.StatusNotFound, "凭证不存在")
		return
	}
	s.recordAudit(r, u.Username, "DeleteCredential", "", label, http.StatusOK, 0, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleGenerateKeys(w http.ResponseWriter, _ *http.Request, _ *store.AdminUser) {
	ak, sk := GenerateAKSK()
	writeJSON(w, http.StatusOK, map[string]string{"access_key": ak, "secret_key": sk})
}

func GenerateAKSK() (accessKey, secretKey string) {
	const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	const sChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	akBytes := make([]byte, 16)
	skBytes := make([]byte, 40)
	_, _ = rand.Read(akBytes)
	_, _ = rand.Read(skBytes)
	for i := range akBytes {
		akBytes[i] = chars[int(akBytes[i])%len(chars)]
	}
	for i := range skBytes {
		skBytes[i] = sChars[int(skBytes[i])%len(sChars)]
	}
	return "KUMA" + string(akBytes), string(skBytes)
}

// --- Online Explorer ---

func (s *Server) handleExplorerList(w http.ResponseWriter, r *http.Request, u *store.AdminUser) {
	bucket := r.PathValue("bucket")
	if _, ok := s.ensureBucketAccess(w, r, u, bucket); !ok {
		return
	}
	rel := r.URL.Query().Get("path")
	entries, err := s.router.List(r.Context(), nil, bucket, rel)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"bucket":  bucket,
		"path":    backend.NormalizeRelPath(rel),
		"entries": entries,
	})
}

func (s *Server) handleExplorerMkdir(w http.ResponseWriter, r *http.Request, u *store.AdminUser) {
	bucket := r.PathValue("bucket")
	if _, ok := s.ensureBucketAccess(w, r, u, bucket); !ok {
		return
	}
	var req struct {
		Path string `json:"path"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if err := s.router.Mkdir(r.Context(), nil, bucket, req.Path); err != nil {
		s.recordAudit(r, u.Username, "ExplorerMkdir", bucket, req.Path, http.StatusBadRequest, 0, err.Error())
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.recordAudit(r, u.Username, "ExplorerMkdir", bucket, req.Path, http.StatusOK, 0, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleExplorerUpload(w http.ResponseWriter, r *http.Request, u *store.AdminUser) {
	bucket := r.PathValue("bucket")
	if _, ok := s.ensureBucketAccess(w, r, u, bucket); !ok {
		return
	}
	if err := r.ParseMultipartForm(32 * 1024 * 1024); err != nil {
		writeErr(w, http.StatusBadRequest, "解析上传表单失败: "+err.Error())
		return
	}
	dirPath := backend.NormalizeRelPath(r.FormValue("path"))
	file, hdr, err := r.FormFile("file")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "缺少 file 字段")
		return
	}
	defer file.Close()

	key := path.Join(dirPath, path.Base(hdr.Filename))
	ct := hdr.Header.Get("Content-Type")
	if ct == "" {
		ct = "application/octet-stream"
	}
	meta, etag, err := s.router.PutStream(r.Context(), nil, bucket, key, file, hdr.Size, ct, time.Now().UTC())
	if err != nil {
		s.recordAudit(r, u.Username, "ExplorerUpload", bucket, key, http.StatusInternalServerError, hdr.Size, err.Error())
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.recordAudit(r, u.Username, "ExplorerUpload", bucket, key, http.StatusOK, hdr.Size, "")
	writeJSON(w, http.StatusOK, map[string]any{"meta": meta, "etag": etag})
}

func (s *Server) handleExplorerDownload(w http.ResponseWriter, r *http.Request, u *store.AdminUser) {
	bucket := r.PathValue("bucket")
	if _, ok := s.ensureBucketAccess(w, r, u, bucket); !ok {
		return
	}
	rel := r.URL.Query().Get("path")
	rc, meta, _, _, length, err := s.router.OpenStream(r.Context(), nil, bucket, rel, -1, -1)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	defer rc.Close()

	filename := url.PathEscape(meta.Name)
	w.Header().Set("Content-Type", meta.ContentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`, meta.Name, filename))
	if length >= 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(length, 10))
	}
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, rc)
}

func (s *Server) handleExplorerDelete(w http.ResponseWriter, r *http.Request, u *store.AdminUser) {
	bucket := r.PathValue("bucket")
	if _, ok := s.ensureBucketAccess(w, r, u, bucket); !ok {
		return
	}
	rel := r.URL.Query().Get("path")
	if err := s.router.RemoveAll(r.Context(), nil, bucket, rel); err != nil {
		s.recordAudit(r, u.Username, "ExplorerDelete", bucket, rel, http.StatusBadRequest, 0, err.Error())
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.recordAudit(r, u.Username, "ExplorerDelete", bucket, rel, http.StatusOK, 0, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// --- Settings ---

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request, u *store.AdminUser) {
	region, domains, corsOrigins := s.s3Srv.RuntimeSettings()
	pcfg := s.passportConfig(r.Context())
	resp := map[string]any{
		"s3_region":            region,
		"s3_base_domains":      domains,
		"cors_allowed_origins": corsOrigins,
		"allow_registration":   s.allowRegistration(r),
		"passport_enabled":     pcfg.IsReady(),
		"s3_listen":            s.cfg.S3Listen,
		"webdav_listen":        s.cfg.WebDAVListen,
		"sftp_listen":          s.cfg.SFTPListen,
		"admin_listen":         s.cfg.AdminListen,
		"db_driver":            s.store.Driver(),
		"multipart_store":      s.multipartStore,
	}
	if u.Role == "admin" {
		resp["passport_enabled"] = pcfg.Enabled
		resp["passport_base_url"] = pcfg.NormalizedBaseURL()
		resp["passport_app_id"] = pcfg.AppID
		resp["passport_callback_url"] = pcfg.CallbackURL
		resp["passport_secret_configured"] = pcfg.AppSecret != ""
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request, u *store.AdminUser) {
	var req struct {
		S3Region            string   `json:"s3_region"`
		S3BaseDomains       []string `json:"s3_base_domains"`
		CORSAllowedOrigins  []string `json:"cors_allowed_origins"`
		AllowRegistration   *bool    `json:"allow_registration"`
		PassportEnabled     *bool    `json:"passport_enabled"`
		PassportBaseURL     *string  `json:"passport_base_url"`
		PassportAppID       *string  `json:"passport_app_id"`
		PassportAppSecret   *string  `json:"passport_app_secret"`
		PassportCallbackURL *string  `json:"passport_callback_url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	region := strings.TrimSpace(req.S3Region)
	if region == "" {
		region = "us-east-1"
	}
	domains := config.CleanList(req.S3BaseDomains)
	corsOrigins := config.CleanList(req.CORSAllowedOrigins)

	dBytes, _ := json.Marshal(domains)
	cBytes, _ := json.Marshal(corsOrigins)
	_ = s.store.SetSetting(r.Context(), settingS3Region, region)
	_ = s.store.SetSetting(r.Context(), settingS3BaseDomains, string(dBytes))
	_ = s.store.SetSetting(r.Context(), settingCORSOrigins, string(cBytes))
	if req.AllowRegistration != nil {
		val := "false"
		if *req.AllowRegistration {
			val = "true"
		}
		_ = s.store.SetSetting(r.Context(), settingAllowRegistration, val)
	}
	if req.PassportEnabled != nil {
		val := "false"
		if *req.PassportEnabled {
			val = "true"
		}
		_ = s.store.SetSetting(r.Context(), settingPassportEnabled, val)
	}
	if req.PassportBaseURL != nil {
		_ = s.store.SetSetting(r.Context(), settingPassportBaseURL, strings.TrimRight(strings.TrimSpace(*req.PassportBaseURL), "/"))
	}
	if req.PassportAppID != nil {
		_ = s.store.SetSetting(r.Context(), settingPassportAppID, strings.TrimSpace(*req.PassportAppID))
	}
	if req.PassportAppSecret != nil && strings.TrimSpace(*req.PassportAppSecret) != "" {
		_ = s.store.SetSetting(r.Context(), settingPassportAppSecret, strings.TrimSpace(*req.PassportAppSecret))
	}
	if req.PassportCallbackURL != nil {
		_ = s.store.SetSetting(r.Context(), settingPassportCallbackURL, strings.TrimRight(strings.TrimSpace(*req.PassportCallbackURL), "/"))
	}

	s.s3Srv.UpdateRuntimeSettings(region, domains, corsOrigins)
	s.recordAudit(r, u.Username, "UpdateSettings", region, strings.Join(domains, ","), http.StatusOK, 0, "")
	pcfg := s.passportConfig(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"s3_region":                  region,
		"s3_base_domains":            domains,
		"cors_allowed_origins":       corsOrigins,
		"allow_registration":         s.allowRegistration(r),
		"passport_enabled":           pcfg.Enabled,
		"passport_base_url":          pcfg.NormalizedBaseURL(),
		"passport_app_id":            pcfg.AppID,
		"passport_callback_url":      pcfg.CallbackURL,
		"passport_secret_configured": pcfg.AppSecret != "",
	})
}

// --- Audit Logs ---

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request, u *store.AdminUser) {
	q := r.URL.Query()
	page := 1
	if p, err := strconv.Atoi(q.Get("page")); err == nil && p >= 1 {
		page = p
	}
	pageSize := 20
	if ps, err := strconv.Atoi(q.Get("page_size")); err == nil && ps > 0 {
		pageSize = ps
	} else if l, err := strconv.Atoi(q.Get("limit")); err == nil && l > 0 {
		pageSize = l
	}
	if pageSize > 200 {
		pageSize = 200
	}

	var logs []*store.AuditLog
	var total int64
	var err error
	if u.Role != "admin" || strings.EqualFold(q.Get("scope"), "mine") {
		creds, _ := s.store.ListCredentialsByOwner(r.Context(), u.ID)
		mounts, _ := s.store.ListMountsByOwner(r.Context(), u.ID)
		accessKeys := make([]string, 0, len(creds))
		for _, c := range creds {
			accessKeys = append(accessKeys, c.AccessKey)
		}
		buckets := make([]string, 0, len(mounts))
		for _, m := range mounts {
			buckets = append(buckets, m.Bucket)
		}
		logs, total, err = s.store.ListAuditLogsPageForUser(r.Context(), u.Username, accessKeys, buckets, q.Get("protocol"), q.Get("bucket"), page, pageSize)
	} else {
		logs, total, err = s.store.ListAuditLogsPageFiltered(r.Context(), q.Get("protocol"), q.Get("bucket"), q.Get("principal"), page, pageSize)
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if logs == nil {
		logs = []*store.AuditLog{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items":     logs,
		"total":     total,
		"page":      page,
		"page_size": pageSize,
	})
}

func (s *Server) handleClearAudit(w http.ResponseWriter, r *http.Request, u *store.AdminUser) {
	if err := s.store.ClearAuditLogs(r.Context()); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.recordAudit(r, u.Username, "ClearAuditLogs", "", "", http.StatusOK, 0, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
