package adminapi

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"kumafs/internal/passport"
	"kumafs/internal/ratelimit"
	"kumafs/internal/store"
)

const (
	passportIntentCookieName = "kumafs_passport_intent"
	passportIntentTTL        = 15 * time.Minute
	passportGraceWindow      = 10 * time.Minute

	settingPassportEnabled     = "passport_enabled"
	settingPassportBaseURL     = "passport_base_url"
	settingPassportAppID       = "passport_app_id"
	settingPassportAppSecret   = "passport_app_secret"
	settingPassportCallbackURL = "passport_callback_url"
)

// SetPassportVerifyTTL overrides the short introspect re-verification cache TTL (intended for tests).
func (s *Server) SetPassportVerifyTTL(d time.Duration) {
	s.passportVerifyTTL = d
}

func (s *Server) passportConfig(ctx context.Context) passport.Config {
	cfg := passport.Config{
		Enabled:     s.cfg.PassportEnabled,
		BaseURL:     s.cfg.PassportBaseURL,
		AppID:       s.cfg.PassportAppID,
		AppSecret:   s.cfg.PassportAppSecret,
		CallbackURL: s.cfg.PassportCallbackURL,
	}
	if v, err := s.store.GetSetting(ctx, settingPassportEnabled); err == nil {
		cfg.Enabled = strings.EqualFold(strings.TrimSpace(v), "true") || strings.TrimSpace(v) == "1"
	}
	if v, err := s.store.GetSetting(ctx, settingPassportBaseURL); err == nil && strings.TrimSpace(v) != "" {
		cfg.BaseURL = strings.TrimSpace(v)
	}
	if v, err := s.store.GetSetting(ctx, settingPassportAppID); err == nil {
		cfg.AppID = strings.TrimSpace(v)
	}
	if v, err := s.store.GetSetting(ctx, settingPassportAppSecret); err == nil && strings.TrimSpace(v) != "" {
		cfg.AppSecret = strings.TrimSpace(v)
	}
	if v, err := s.store.GetSetting(ctx, settingPassportCallbackURL); err == nil {
		cfg.CallbackURL = strings.TrimSpace(v)
	}
	if cfg.BaseURL == "" {
		cfg.BaseURL = passport.DefaultBaseURL
	}
	return cfg
}

func (s *Server) resolvePassportCallbackURL(r *http.Request, pcfg passport.Config) string {
	if cb := strings.TrimRight(strings.TrimSpace(pcfg.CallbackURL), "/"); cb != "" {
		return cb
	}
	scheme := "http"
	if ratelimit.IsHTTPS(r, s.trustedProxies) {
		scheme = "https"
	}
	return fmt.Sprintf("%s://%s/api/v1/auth/passport/callback", scheme, r.Host)
}

type passportIntentPayload struct {
	Intent string `json:"i"` // "login" or "bind:<userID>"
	Ticket string `json:"t"` // bound to GenerateTicket result to defeat Login CSRF
	Exp    int64  `json:"e"`
}

func (s *Server) signPassportIntent(intent, ticket string) string {
	p := passportIntentPayload{Intent: intent, Ticket: ticket, Exp: time.Now().Add(passportIntentTTL).Unix()}
	raw, _ := json.Marshal(p)
	b64 := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, s.jwtSecret)
	mac.Write([]byte("passport:" + b64))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return b64 + "." + sig
}

func (s *Server) verifyPassportIntent(tok string) (*passportIntentPayload, bool) {
	parts := strings.Split(tok, ".")
	if len(parts) != 2 {
		return nil, false
	}
	mac := hmac.New(sha256.New, s.jwtSecret)
	mac.Write([]byte("passport:" + parts[0]))
	expected := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(parts[1]), []byte(expected)) {
		return nil, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, false
	}
	var p passportIntentPayload
	if json.Unmarshal(raw, &p) != nil || p.Intent == "" || p.Ticket == "" || time.Now().Unix() > p.Exp {
		return nil, false
	}
	return &p, true
}

func (s *Server) clearCookie(w http.ResponseWriter, r *http.Request, name string) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   ratelimit.IsHTTPS(r, s.trustedProxies),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

func (s *Server) setPassportIntentCookie(w http.ResponseWriter, r *http.Request, tok string) {
	http.SetCookie(w, &http.Cookie{
		Name:     passportIntentCookieName,
		Value:    tok,
		Path:     "/",
		HttpOnly: true,
		Secure:   ratelimit.IsHTTPS(r, s.trustedProxies),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(passportIntentTTL.Seconds()),
	})
}

func redirectPassportError(w http.ResponseWriter, r *http.Request, msg string) {
	http.Redirect(w, r, "/?passport_error="+url.QueryEscape(msg), http.StatusFound)
}

func (s *Server) handlePassportLogin(w http.ResponseWriter, r *http.Request) {
	if !s.allowAuthRequest(w, r) {
		return
	}
	pcfg := s.passportConfig(r.Context())
	if !pcfg.IsReady() {
		if r.URL.Query().Get("mode") == "json" {
			writeErr(w, http.StatusBadRequest, "MIAOMC Passport 未启用或配置不完整")
			return
		}
		redirectPassportError(w, r, "MIAOMC Passport 未启用或配置不完整")
		return
	}
	cb := s.resolvePassportCallbackURL(r, pcfg)
	client := passport.NewClient(pcfg)
	res, err := client.GenerateTicket(r.Context(), cb)
	if err != nil {
		s.logger.Warn("passport generate ticket failed", "err", err)
		if r.URL.Query().Get("mode") == "json" {
			writeErr(w, http.StatusBadGateway, "发起 Passport 登录失败："+err.Error())
			return
		}
		redirectPassportError(w, r, "发起 Passport 登录失败："+err.Error())
		return
	}
	s.setPassportIntentCookie(w, r, s.signPassportIntent("login", res.Ticket))
	if r.URL.Query().Get("mode") == "json" {
		writeJSON(w, http.StatusOK, map[string]any{"redirect_to": res.RedirectTo})
		return
	}
	http.Redirect(w, r, res.RedirectTo, http.StatusFound)
}

func (s *Server) handlePassportBindStart(w http.ResponseWriter, r *http.Request, u *store.AdminUser) {
	if !s.allowAuthRequest(w, r) {
		return
	}
	pcfg := s.passportConfig(r.Context())
	if !pcfg.IsReady() {
		writeErr(w, http.StatusBadRequest, "MIAOMC Passport 未启用或配置不完整")
		return
	}
	cb := s.resolvePassportCallbackURL(r, pcfg)
	client := passport.NewClient(pcfg)
	res, err := client.GenerateTicket(r.Context(), cb)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "发起 Passport 绑定失败："+err.Error())
		return
	}
	s.setPassportIntentCookie(w, r, s.signPassportIntent("bind:"+u.ID, res.Ticket))
	writeJSON(w, http.StatusOK, map[string]any{"redirect_to": res.RedirectTo})
}

func (s *Server) handlePassportUnbind(w http.ResponseWriter, r *http.Request, u *store.AdminUser) {
	if u.PasswordHash == "" {
		writeErr(w, http.StatusBadRequest, "请先设置本地登录密码，再解除 MIAOMC Passport 绑定")
		return
	}
	if err := s.store.UnbindUserPassport(r.Context(), u.ID); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.store.DeletePassportSessionsByUser(r.Context(), u.ID)
	s.recordAudit(r, u.Username, "PassportUnbind", "", u.PassportSubjectName, http.StatusOK, 0, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handlePassportCallback(w http.ResponseWriter, r *http.Request) {
	if !s.allowAuthRequest(w, r) {
		return
	}
	c, err := r.Cookie(passportIntentCookieName)
	s.clearCookie(w, r, passportIntentCookieName)
	if err != nil {
		redirectPassportError(w, r, "Passport 登录会话已失效，请重新发起登录")
		return
	}
	intentPayload, ok := s.verifyPassportIntent(c.Value)
	if !ok {
		redirectPassportError(w, r, "Passport 登录校验失败，请重新发起登录")
		return
	}
	intent := intentPayload.Intent

	ticket := strings.TrimSpace(r.URL.Query().Get("passport-ticket"))
	if ticket == "" || !hmac.Equal([]byte(ticket), []byte(intentPayload.Ticket)) {
		redirectPassportError(w, r, "Passport 票据校验失败或与当前会话不匹配")
		return
	}

	// Bind flow requires caller to still hold an active authenticated session for targetUID.
	if strings.HasPrefix(intent, "bind:") {
		targetUID := strings.TrimPrefix(intent, "bind:")
		_, curUser, authed := s.authenticateRequest(r)
		if !authed || curUser.ID != targetUID {
			redirectPassportError(w, r, "绑定身份与当前登录账号不匹配，请重新登录后再试")
			return
		}
	}

	pcfg := s.passportConfig(r.Context())
	if !pcfg.IsReady() {
		redirectPassportError(w, r, "MIAOMC Passport 未启用或配置不完整")
		return
	}
	client := passport.NewClient(pcfg)

	redeem, err := client.RedeemTicket(r.Context(), ticket)
	if err != nil {
		s.logger.Warn("passport redeem ticket failed", "err", err)
		redirectPassportError(w, r, "Passport 票据兑换失败："+err.Error())
		return
	}
	intro, err := client.RedeemIntrospect(r.Context(), redeem.IntrospectToken)
	if err != nil {
		s.logger.Warn("passport introspect failed", "err", err)
		redirectPassportError(w, r, "Passport 身份校验失败："+err.Error())
		return
	}

	info := intro.IntrospectData
	if strings.TrimSpace(info.SubjectID) == "" {
		redirectPassportError(w, r, "Passport 未返回有效的 subject_id")
		return
	}

	// Bind flow for already logged-in user
	if strings.HasPrefix(intent, "bind:") {
		targetUID := strings.TrimPrefix(intent, "bind:")
		targetUser, err := s.store.GetUserByID(r.Context(), targetUID)
		if err != nil || !targetUser.Enabled {
			redirectPassportError(w, r, "绑定目标账号不存在或已禁用")
			return
		}
		if err := s.store.BindUserPassport(r.Context(), targetUser.ID, info.SubjectID, info.SubjectType, info.SubjectName); err != nil {
			s.recordAudit(r, targetUser.Username, "PassportBind", info.SubjectType, info.SubjectName, http.StatusConflict, 0, err.Error())
			redirectPassportError(w, r, err.Error())
			return
		}
		s.recordAudit(r, targetUser.Username, "PassportBind", info.SubjectType, info.SubjectName, http.StatusOK, 0, "")
		http.Redirect(w, r, "/?passport_notice=bound", http.StatusFound)
		return
	}

	// Login / first-admin setup flow
	u, err := s.store.GetUserByPassportSubjectID(r.Context(), info.SubjectID)
	action := "PassportLogin"
	if errors.Is(err, store.ErrNotFound) {
		username := s.uniquePassportUsername(r.Context(), intro)
		displayName := strings.TrimSpace(info.SubjectName)
		if displayName == "" {
			displayName = username
		}
		newUser := &store.AdminUser{
			Username:            username,
			DisplayName:         displayName,
			PasswordHash:        "",
			Role:                "user",
			Enabled:             true,
			PassportSubjectID:   info.SubjectID,
			PassportSubjectType: info.SubjectType,
			PassportSubjectName: info.SubjectName,
		}
		isFirst, cerr := s.store.CreateUserAutoRole(r.Context(), newUser, s.allowRegistration(r))
		if cerr != nil {
			status := http.StatusInternalServerError
			msg := cerr.Error()
			if errors.Is(cerr, store.ErrRegistrationClosed) {
				status = http.StatusForbidden
				msg = "该 Passport 账号尚未注册，且当前系统已关闭自助注册"
			} else if errors.Is(cerr, store.ErrConflict) {
				status = http.StatusConflict
			}
			s.recordAudit(r, username, "PassportRegister", info.SubjectType, info.SubjectName, status, 0, msg)
			redirectPassportError(w, r, msg)
			return
		}
		u = newUser
		if isFirst {
			action = "InitAdminPassportRegister"
		} else {
			action = "PassportRegister"
		}
	} else if err != nil {
		redirectPassportError(w, r, "查询账号失败："+err.Error())
		return
	} else {
		if !u.Enabled {
			s.recordAudit(r, u.Username, "PassportLogin", info.SubjectType, info.SubjectName, http.StatusForbidden, 0, "AccountDisabled")
			redirectPassportError(w, r, "该账号已被禁用")
			return
		}
		if info.SubjectName != "" && info.SubjectName != u.PassportSubjectName {
			_ = s.store.UpdateUserPassportName(r.Context(), u.ID, info.SubjectName)
			u.PassportSubjectName = info.SubjectName
		}
	}

	now := time.Now().UTC()
	exp := now.Add(sessionTTL)
	if info.MetaData.ExpiredAt > 0 {
		exp = time.Unix(info.MetaData.ExpiredAt, 0).UTC()
	}
	sid := uuid.NewString()
	ps := &store.PassportSession{
		SessionID:       sid,
		UserID:          u.ID,
		SubjectID:       info.SubjectID,
		IntrospectToken: redeem.IntrospectToken,
		VerifiedAt:      now,
		ExpiresAt:       exp,
	}
	if err := s.store.SavePassportSession(r.Context(), ps); err != nil {
		redirectPassportError(w, r, "保存会话失败："+err.Error())
		return
	}

	tok := s.signSessionToken(u, sid, "passport")
	s.setSessionCookie(w, r, tok)
	s.recordAudit(r, u.Username, action, info.SubjectType, info.SubjectName, http.StatusOK, 0, "")
	http.Redirect(w, r, "/", http.StatusFound)
}

func (s *Server) verifyPassportSession(r *http.Request, p *sessionPayload, u *store.AdminUser) bool {
	if p.SID == "" || u.PassportSubjectID == "" {
		return false
	}
	sess, err := s.store.GetPassportSession(r.Context(), p.SID)
	if err != nil {
		// Fail-closed: missing session mapping invalidates local login immediately.
		return false
	}
	now := time.Now().UTC()
	if sess.UserID != u.ID || sess.SubjectID != u.PassportSubjectID || now.After(sess.ExpiresAt) {
		_ = s.store.DeletePassportSession(r.Context(), p.SID)
		s.rotateLocks.Delete(p.SID)
		return false
	}
	if s.passportVerifyTTL > 0 && now.Sub(sess.VerifiedAt) < s.passportVerifyTTL {
		return true
	}

	pcfg := s.passportConfig(r.Context())
	if !pcfg.IsReady() {
		// If admin disabled Passport after login, fail-closed for Passport-backed sessions.
		return false
	}
	client := passport.NewClient(pcfg)
	intro, err := client.RedeemIntrospect(r.Context(), sess.IntrospectToken)
	if err != nil {
		var apiErr *passport.APIError
		if errors.As(err, &apiErr) && apiErr.IsRevoked() {
			s.logger.Info("passport session revoked", "user", u.Username, "req_id", apiErr.RequestID, "err", apiErr.Message)
			_ = s.store.DeletePassportSession(r.Context(), p.SID)
			s.rotateLocks.Delete(p.SID)
			return false
		}
		// Transient network / 429 / 5xx error: allow brief grace window to avoid kicking online users.
		reqID := ""
		if errors.As(err, &apiErr) {
			reqID = apiErr.RequestID
		}
		s.logger.Warn("passport introspect transient error", "user", u.Username, "req_id", reqID, "err", err)
		return now.Sub(sess.VerifiedAt) < passportGraceWindow
	}

	info := intro.IntrospectData
	if info.SubjectID != u.PassportSubjectID {
		s.logger.Warn("passport subject mismatch", "user", u.Username)
		_ = s.store.DeletePassportSession(r.Context(), p.SID)
		s.rotateLocks.Delete(p.SID)
		return false
	}
	if info.SubjectName != "" && info.SubjectName != u.PassportSubjectName {
		_ = s.store.UpdateUserPassportName(r.Context(), u.ID, info.SubjectName)
		u.PassportSubjectName = info.SubjectName
	}

	exp := sess.ExpiresAt
	if info.MetaData.ExpiredAt > 0 {
		exp = time.Unix(info.MetaData.ExpiredAt, 0).UTC()
	}
	_ = s.store.TouchPassportSessionVerified(r.Context(), p.SID, now, exp)

	if info.NeedRotate {
		s.rotatePassportSessionLocked(r.Context(), client, p.SID, sess.IntrospectToken)
	}
	return true
}

func (s *Server) passportSessionSweeper() {
	defer s.bgWG.Done()
	ticker := time.NewTicker(30 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-s.bgCtx.Done():
			return
		case now := <-ticker.C:
			if ids, err := s.store.DeleteExpiredPassportSessions(s.bgCtx, now.UTC()); err == nil {
				for _, sid := range ids {
					s.rotateLocks.Delete(sid)
				}
			}
		}
	}
}

func (s *Server) rotatePassportSessionLocked(ctx context.Context, client *passport.Client, sid, observedToken string) {
	lockVal, _ := s.rotateLocks.LoadOrStore(sid, &sync.Mutex{})
	mu := lockVal.(*sync.Mutex)
	mu.Lock()
	defer mu.Unlock()

	// Detach from request cancellation so a client disconnect right after upstream rotation
	// never drops the newly issued introspect_token before persisting it to DB.
	rotCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()

	latest, err := s.store.GetPassportSession(rotCtx, sid)
	if err != nil || latest.IntrospectToken != observedToken {
		// Already rotated concurrently or deleted.
		return
	}
	rot, err := client.RotateIntrospect(rotCtx, observedToken)
	if err != nil {
		s.logger.Warn("passport token rotation failed", "sid", sid, "err", err)
		return
	}
	now := time.Now().UTC()
	exp := latest.ExpiresAt
	if exp.Before(now) {
		exp = now.Add(sessionTTL)
	}
	_ = s.store.UpdatePassportSessionToken(rotCtx, sid, rot.IntrospectToken, now, exp)
}

func (s *Server) uniquePassportUsername(ctx context.Context, intro *passport.IntrospectRedeemData) string {
	base := suggestPassportUsername(intro)
	if _, err := s.store.GetAdminUser(ctx, base); errors.Is(err, store.ErrNotFound) {
		return base
	}
	for i := 2; i <= 99; i++ {
		suffix := fmt.Sprintf("_%d", i)
		candidate := base
		if len(candidate)+len(suffix) > 32 {
			candidate = candidate[:32-len(suffix)]
		}
		candidate += suffix
		if _, err := s.store.GetAdminUser(ctx, candidate); errors.Is(err, store.ErrNotFound) {
			return candidate
		}
	}
	sum := sha256.Sum256([]byte(uuid.NewString()))
	return "mc_" + hex.EncodeToString(sum[:4])
}

func suggestPassportUsername(intro *passport.IntrospectRedeemData) string {
	candidates := []string{}
	if len(intro.RequiredData) > 0 {
		var rd struct {
			Username string `json:"username"`
			Player   struct {
				Name string `json:"name"`
			} `json:"player"`
		}
		if json.Unmarshal(intro.RequiredData, &rd) == nil {
			if rd.Username != "" {
				candidates = append(candidates, rd.Username)
			}
			if rd.Player.Name != "" {
				candidates = append(candidates, rd.Player.Name)
			}
		}
	}
	if intro.IntrospectData.SubjectName != "" {
		candidates = append(candidates, intro.IntrospectData.SubjectName)
	}
	for _, raw := range candidates {
		san := sanitizeUsername(raw)
		if usernameRe.MatchString(san) {
			return san
		}
	}
	sub := strings.ReplaceAll(intro.IntrospectData.SubjectID, "-", "")
	if len(sub) > 8 {
		sub = sub[:8]
	}
	if len(sub) < 2 {
		sub = "user"
	}
	return "mc_" + strings.ToLower(sub)
}

func sanitizeUsername(raw string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '.', r == '-':
			b.WriteRune(r)
		case r == ' ':
			b.WriteByte('_')
		}
		if b.Len() >= 30 {
			break
		}
	}
	out := strings.Trim(b.String(), "._-")
	if out == "" {
		return ""
	}
	if !((out[0] >= 'a' && out[0] <= 'z') || (out[0] >= 'A' && out[0] <= 'Z') || (out[0] >= '0' && out[0] <= '9')) {
		out = "u_" + out
	}
	if len(out) < 2 {
		return ""
	}
	if len(out) > 32 {
		out = out[:32]
	}
	return out
}
