package adminapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/crypto/bcrypt"

	"kumafs/internal/store"
)

var usernameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{1,31}$`)

func (s *Server) allowRegistration(r *http.Request) bool {
	val, err := s.store.GetSetting(r.Context(), settingAllowRegistration)
	if err != nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(val), "true") || strings.TrimSpace(val) == "1"
}

func (s *Server) handleAuthConfig(w http.ResponseWriter, r *http.Request) {
	count, _ := s.store.CountAdminUsers(r.Context())
	needsSetup := count == 0
	allowReg := s.allowRegistration(r)
	pcfg := s.passportConfig(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"has_users":          count > 0,
		"needs_setup":        needsSetup,
		"allow_registration": allowReg,
		"registration_open":  needsSetup || allowReg,
		"passport_enabled":   pcfg.IsReady(),
	})
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	if !s.allowAuthRequest(w, r) {
		return
	}
	var req struct {
		Username    string `json:"username"`
		DisplayName string `json:"display_name"`
		Password    string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	username := strings.TrimSpace(req.Username)
	if !usernameRe.MatchString(username) {
		writeErr(w, http.StatusBadRequest, "用户名须以字母或数字开头，长度 2-32 位，仅支持字母、数字、_、.、-")
		return
	}
	if len(req.Password) < 6 {
		writeErr(w, http.StatusBadRequest, "密码长度至少 6 位")
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	u := &store.AdminUser{
		Username:     username,
		DisplayName:  strings.TrimSpace(req.DisplayName),
		PasswordHash: string(hash),
		Role:         "user",
		Enabled:      true,
	}
	isFirst, err := s.store.CreateUserAutoRole(r.Context(), u, s.allowRegistration(r))
	if err != nil {
		status := http.StatusInternalServerError
		msg := err.Error()
		if errors.Is(err, store.ErrRegistrationClosed) {
			status = http.StatusForbidden
			msg = "当前系统已关闭自助注册，请联系管理员创建账号"
		} else if errors.Is(err, store.ErrConflict) {
			status = http.StatusConflict
		}
		s.recordAudit(r, username, "UserRegister", "", username, status, 0, msg)
		writeErr(w, status, msg)
		return
	}
	tok := s.signToken(u)
	s.setSessionCookie(w, r, tok)
	action := "UserRegister"
	if isFirst {
		action = "InitAdminRegister"
	}
	s.recordAudit(r, u.Username, action, u.Role, u.Username, http.StatusCreated, 0, "")
	writeJSON(w, http.StatusCreated, map[string]any{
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

// --- Admin Panel Endpoints (requireAdmin) ---

func (s *Server) handleAdminOverview(w http.ResponseWriter, r *http.Request, _ *store.AdminUser) {
	ctx := r.Context()
	users, _ := s.store.ListUsers(ctx)
	channels, _ := s.store.ListChannels(ctx)
	mounts, _ := s.store.ListMounts(ctx)
	creds, _ := s.store.ListCredentials(ctx)
	region, domains, cors := s.s3Srv.RuntimeSettings()

	enabledUsers := 0
	admins := 0
	for _, u := range users {
		if u.Enabled {
			enabledUsers++
		}
		if u.Role == "admin" {
			admins++
		}
	}
	healthy := 0
	for _, ch := range channels {
		if ch.Enabled && ch.Status == "healthy" {
			healthy++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version":              s.version,
		"db_driver":            s.store.Driver(),
		"multipart_store":      s.multipartStore,
		"allow_registration":   s.allowRegistration(r),
		"passport_enabled":     s.passportConfig(r.Context()).IsReady(),
		"admin_listen":         s.cfg.AdminListen,
		"s3_listen":            s.cfg.S3Listen,
		"webdav_listen":        s.cfg.WebDAVListen,
		"sftp_listen":          s.cfg.SFTPListen,
		"s3_region":            region,
		"s3_base_domains":      domains,
		"cors_allowed_origins": cors,
		"quota":                s.quota.Snapshot(),
		"metrics":              s.router.Metrics().Snapshot(),
		"counts": map[string]int{
			"users":            len(users),
			"enabled_users":    enabledUsers,
			"admins":           admins,
			"channels":         len(channels),
			"healthy_channels": healthy,
			"mounts":           len(mounts),
			"credentials":      len(creds),
		},
	})
}

type userWithCounts struct {
	*store.AdminUser
	Counts store.ResourceCount `json:"counts"`
}

func (s *Server) handleAdminListUsers(w http.ResponseWriter, r *http.Request, _ *store.AdminUser) {
	ctx := r.Context()
	users, err := s.store.ListUsers(ctx)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	counts, _ := s.store.UserResourceCounts(ctx)
	out := make([]userWithCounts, 0, len(users))
	for _, u := range users {
		out = append(out, userWithCounts{
			AdminUser: u,
			Counts:    counts[u.ID],
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleAdminCreateUser(w http.ResponseWriter, r *http.Request, actor *store.AdminUser) {
	var req struct {
		Username    string `json:"username"`
		DisplayName string `json:"display_name"`
		Password    string `json:"password"`
		Role        string `json:"role"`
		Enabled     *bool  `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	username := strings.TrimSpace(req.Username)
	if !usernameRe.MatchString(username) {
		writeErr(w, http.StatusBadRequest, "用户名须以字母或数字开头，长度 2-32 位，仅支持字母、数字、_、.、-")
		return
	}
	if len(req.Password) < 6 {
		writeErr(w, http.StatusBadRequest, "密码长度至少 6 位")
		return
	}
	role := strings.ToLower(strings.TrimSpace(req.Role))
	if role != "admin" {
		role = "user"
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	u := &store.AdminUser{
		Username:     username,
		DisplayName:  strings.TrimSpace(req.DisplayName),
		PasswordHash: string(hash),
		Role:         role,
		Enabled:      enabled,
	}
	if err := s.store.CreateUser(r.Context(), u); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, store.ErrConflict) {
			status = http.StatusConflict
		}
		s.recordAudit(r, actor.Username, "AdminCreateUser", role, username, status, 0, err.Error())
		writeErr(w, status, err.Error())
		return
	}
	s.recordAudit(r, actor.Username, "AdminCreateUser", role, username, http.StatusCreated, 0, "")
	writeJSON(w, http.StatusCreated, u)
}

func (s *Server) handleAdminUpdateUser(w http.ResponseWriter, r *http.Request, actor *store.AdminUser) {
	id := r.PathValue("id")
	target, err := s.store.GetUserByID(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "账号不存在")
		return
	}
	var req struct {
		Username    string `json:"username"`
		DisplayName string `json:"display_name"`
		Password    string `json:"password"`
		Role        string `json:"role"`
		Enabled     *bool  `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}

	nextUsername := strings.TrimSpace(req.Username)
	if nextUsername == "" {
		nextUsername = target.Username
	}
	if !usernameRe.MatchString(nextUsername) {
		writeErr(w, http.StatusBadRequest, "用户名须以字母或数字开头，长度 2-32 位，仅支持字母、数字、_、.、-")
		return
	}
	nextRole := target.Role
	if strings.TrimSpace(req.Role) != "" {
		if strings.EqualFold(strings.TrimSpace(req.Role), "admin") {
			nextRole = "admin"
		} else {
			nextRole = "user"
		}
	}
	nextEnabled := target.Enabled
	if req.Enabled != nil {
		nextEnabled = *req.Enabled
	}

	// Prevent disabling or demoting the last enabled admin
	wasEnabledAdmin := target.Role == "admin" && target.Enabled
	staysEnabledAdmin := nextRole == "admin" && nextEnabled
	if wasEnabledAdmin && !staysEnabledAdmin {
		cnt, err := s.store.CountEnabledAdmins(r.Context())
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if cnt <= 1 {
			writeErr(w, http.StatusBadRequest, "不能禁用或降级系统最后一个活跃管理员账号")
			return
		}
	}

	nextHash := target.PasswordHash
	if req.Password != "" {
		if len(req.Password) < 6 {
			writeErr(w, http.StatusBadRequest, "新密码长度至少 6 位")
			return
		}
		h, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		nextHash = string(h)
	}

	target.Username = nextUsername
	target.DisplayName = strings.TrimSpace(req.DisplayName)
	target.PasswordHash = nextHash
	target.Role = nextRole
	target.Enabled = nextEnabled

	if err := s.store.UpdateUser(r.Context(), target); err != nil {
		status := http.StatusInternalServerError
		msg := err.Error()
		if errors.Is(err, store.ErrConflict) {
			status = http.StatusConflict
		} else if errors.Is(err, store.ErrLastAdmin) {
			status = http.StatusBadRequest
			msg = "不能禁用或降级系统最后一个活跃管理员账号"
		}
		s.recordAudit(r, actor.Username, "AdminUpdateUser", nextRole, nextUsername, status, 0, msg)
		writeErr(w, status, msg)
		return
	}
	s.recordAudit(r, actor.Username, "AdminUpdateUser", nextRole, nextUsername, http.StatusOK, 0, "")
	writeJSON(w, http.StatusOK, target)
}

func (s *Server) handleAdminDeleteUser(w http.ResponseWriter, r *http.Request, actor *store.AdminUser) {
	id := r.PathValue("id")
	if id == actor.ID {
		writeErr(w, http.StatusBadRequest, "不能删除当前登录的管理员账号")
		return
	}
	target, err := s.store.GetUserByID(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "账号不存在")
		return
	}
	if target.Role == "admin" && target.Enabled {
		cnt, err := s.store.CountEnabledAdmins(r.Context())
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if cnt <= 1 {
			writeErr(w, http.StatusBadRequest, "不能删除系统最后一个活跃管理员账号")
			return
		}
	}

	counts, err := s.store.UserResourceCounts(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	rc := counts[target.ID]
	cascade := strings.EqualFold(r.URL.Query().Get("cascade"), "true") || r.URL.Query().Get("cascade") == "1"
	totalOwned := rc.Channels + rc.Mounts + rc.Credentials
	if totalOwned > 0 && !cascade {
		msg := fmt.Sprintf("该账号名下仍有 %d 个通道、%d 个挂载和 %d 个凭证，请确认级联删除或先清理资源", rc.Channels, rc.Mounts, rc.Credentials)
		writeJSON(w, http.StatusConflict, map[string]any{"error": msg, "counts": rc})
		return
	}

	if cascade {
		ownedMounts, _ := s.store.ListMountsByOwner(r.Context(), target.ID)
		chIDs, err := s.store.DeleteUserCascade(r.Context(), target.ID)
		if err != nil {
			if errors.Is(err, store.ErrLastAdmin) {
				writeErr(w, http.StatusBadRequest, "不能删除系统最后一个活跃管理员账号")
				return
			}
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		for _, cid := range chIDs {
			s.router.Backend().InvalidateChannel(cid)
		}
		for _, m := range ownedMounts {
			s.invalidateExplorerCache(m.Bucket)
		}
	} else {
		if err := s.store.DeleteUser(r.Context(), target.ID); err != nil {
			if errors.Is(err, store.ErrLastAdmin) {
				writeErr(w, http.StatusBadRequest, "不能删除系统最后一个活跃管理员账号")
				return
			}
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	detail := target.Username
	if cascade {
		detail += " (cascade)"
	}
	s.recordAudit(r, actor.Username, "AdminDeleteUser", target.Role, detail, http.StatusOK, 0, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAdminListResources(w http.ResponseWriter, r *http.Request, _ *store.AdminUser) {
	ctx := r.Context()
	users, _ := s.store.ListUsers(ctx)
	userMap := map[string]*store.AdminUser{}
	for _, u := range users {
		userMap[u.ID] = u
	}
	ownerInfo := func(ownerID string) (string, string) {
		if u, ok := userMap[ownerID]; ok {
			return u.Username, u.DisplayName
		}
		return "unknown", ""
	}

	channels, _ := s.store.ListChannels(ctx)
	mounts, _ := s.store.ListMounts(ctx)
	creds, _ := s.store.ListCredentials(ctx)
	chName := map[string]string{}
	for _, ch := range channels {
		chName[ch.ID] = ch.Name
	}

	type adminChannel struct {
		*store.Channel
		OwnerUsername    string `json:"owner_username"`
		OwnerDisplayName string `json:"owner_display_name"`
	}
	type adminMount struct {
		*store.Mount
		ChannelName      string `json:"channel_name"`
		OwnerUsername    string `json:"owner_username"`
		OwnerDisplayName string `json:"owner_display_name"`
	}
	type adminCredential struct {
		ID               string             `json:"id"`
		OwnerID          string             `json:"owner_id"`
		OwnerUsername    string             `json:"owner_username"`
		OwnerDisplayName string             `json:"owner_display_name"`
		Name             string             `json:"name"`
		AccessKey        string             `json:"access_key"`
		Protocols        []string           `json:"protocols"`
		Permissions      []store.BucketRule `json:"permissions"`
		Enabled          bool               `json:"enabled"`
		LastUsedAt       string             `json:"last_used_at,omitempty"`
		CreatedAt        string             `json:"created_at"`
	}

	outCh := make([]adminChannel, 0, len(channels))
	for _, ch := range channels {
		un, dn := ownerInfo(ch.OwnerID)
		outCh = append(outCh, adminChannel{Channel: ch, OwnerUsername: un, OwnerDisplayName: dn})
	}
	outM := make([]adminMount, 0, len(mounts))
	for _, m := range mounts {
		un, dn := ownerInfo(m.OwnerID)
		outM = append(outM, adminMount{Mount: m, ChannelName: chName[m.ChannelID], OwnerUsername: un, OwnerDisplayName: dn})
	}
	outC := make([]adminCredential, 0, len(creds))
	for _, c := range creds {
		un, dn := ownerInfo(c.OwnerID)
		lastUsed := ""
		if !c.LastUsedAt.IsZero() {
			lastUsed = c.LastUsedAt.Format("2006-01-02T15:04:05Z")
		}
		outC = append(outC, adminCredential{
			ID:               c.ID,
			OwnerID:          c.OwnerID,
			OwnerUsername:    un,
			OwnerDisplayName: dn,
			Name:             c.Name,
			AccessKey:        c.AccessKey,
			Protocols:        c.Protocols,
			Permissions:      c.Permissions,
			Enabled:          c.Enabled,
			LastUsedAt:       lastUsed,
			CreatedAt:        c.CreatedAt.Format("2006-01-02T15:04:05Z"),
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"channels":    outCh,
		"mounts":      outM,
		"credentials": outC,
	})
}

func (s *Server) handleAdminDeleteChannel(w http.ResponseWriter, r *http.Request, actor *store.AdminUser) {
	id := r.PathValue("id")
	name := id
	if existing, err := s.store.GetChannel(r.Context(), id); err == nil {
		name = existing.Name
	}
	if err := s.store.DeleteChannel(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "通道不存在")
			return
		}
		if errors.Is(err, store.ErrConflict) {
			s.recordAudit(r, actor.Username, "AdminDeleteChannel", "", name, http.StatusConflict, 0, "Mounted")
			writeErr(w, http.StatusConflict, "该通道仍被虚拟挂载引用，请先解除挂载")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.router.Backend().InvalidateChannel(id)
	s.recordAudit(r, actor.Username, "AdminDeleteChannel", "", name, http.StatusOK, 0, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAdminDeleteMount(w http.ResponseWriter, r *http.Request, actor *store.AdminUser) {
	id := r.PathValue("id")
	bucket := id
	if m, err := s.store.GetMount(r.Context(), id); err == nil {
		bucket = m.Bucket
		_ = s.store.DeleteBucketCORS(r.Context(), m.Bucket)
	}
	if err := s.store.DeleteMount(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "挂载不存在")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.invalidateExplorerCache(bucket)
	s.recordAudit(r, actor.Username, "AdminDeleteMount", bucket, "", http.StatusOK, 0, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAdminDeleteCredential(w http.ResponseWriter, r *http.Request, actor *store.AdminUser) {
	id := r.PathValue("id")
	label := id
	if existing, err := s.store.GetCredential(r.Context(), id); err == nil {
		label = existing.Name + " (" + existing.AccessKey + ")"
	}
	if err := s.store.DeleteCredential(r.Context(), id); err != nil {
		writeErr(w, http.StatusNotFound, "凭证不存在")
		return
	}
	s.recordAudit(r, actor.Username, "AdminDeleteCredential", "", label, http.StatusOK, 0, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAdminAudit(w http.ResponseWriter, r *http.Request, _ *store.AdminUser) {
	q := r.URL.Query()
	page := 1
	if p, err := strconv.Atoi(q.Get("page")); err == nil && p >= 1 {
		page = p
	}
	pageSize := 20
	if ps, err := strconv.Atoi(q.Get("page_size")); err == nil && ps > 0 {
		pageSize = ps
	}
	if pageSize > 200 {
		pageSize = 200
	}
	logs, total, err := s.store.ListAuditLogsPageFiltered(r.Context(), q.Get("protocol"), q.Get("bucket"), q.Get("principal"), page, pageSize)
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
