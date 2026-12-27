package s3api

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"kumafs/internal/config"
	"kumafs/internal/ratelimit"
	"kumafs/internal/sigv4"
	"kumafs/internal/store"
	"kumafs/internal/uploader"
	"kumafs/internal/vfs"
)

const s3TimeFormat = "2006-01-02T15:04:05.000Z"

// Server implements a dual-mode S3-compatible HTTP gateway supporting both
// Virtual-Hosted Style (<bucket>.<baseDomain>) and Path-Style (/<bucket>/<key>) simultaneously.
type Server struct {
	cfg             *config.Config
	store           *store.Store
	router          *vfs.Router
	uploader        *uploader.Manager
	verifier        *sigv4.Verifier
	logger          *slog.Logger
	trustedProxies  []*net.IPNet
	authFailLimiter *ratelimit.FailureLimiter
	cursorHMACKey   []byte

	mu          sync.RWMutex
	region      string
	baseDomains []string
	corsOrigins []string
}

func NewServer(cfg *config.Config, st *store.Store, router *vfs.Router, up *uploader.Manager, logger *slog.Logger) *Server {
	cursorKey := make([]byte, 32)
	_, _ = rand.Read(cursorKey)
	s := &Server{
		cfg:             cfg,
		store:           st,
		router:          router,
		uploader:        up,
		logger:          logger,
		trustedProxies:  ratelimit.MustParseTrustedProxies(cfg.TrustedProxies),
		authFailLimiter: ratelimit.NewFailureLimiter(30, time.Minute),
		cursorHMACKey:   cursorKey,
		region:          cfg.S3Region,
		baseDomains:     sortDomainsLongestFirst(cfg.S3BaseDomains),
		corsOrigins:     append([]string{}, cfg.CORSOrigins...),
	}
	s.verifier = &sigv4.Verifier{
		LookupKey: func(ctx context.Context, accessKey string) (*vfs.Principal, error) {
			return router.RBAC().AuthenticateKey(ctx, "s3", accessKey)
		},
	}
	return s
}

// UpdateRuntimeSettings hot-reloads S3 region, Virtual-Hosted base domains, and global CORS origins.
func (s *Server) UpdateRuntimeSettings(region string, baseDomains, corsOrigins []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if region != "" {
		s.region = region
	}
	s.baseDomains = sortDomainsLongestFirst(baseDomains)
	s.corsOrigins = append([]string{}, corsOrigins...)
}

func (s *Server) RuntimeSettings() (region string, baseDomains, corsOrigins []string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.region, append([]string{}, s.baseDomains...), append([]string{}, s.corsOrigins...)
}

func sortDomainsLongestFirst(domains []string) []string {
	out := make([]string, 0, len(domains))
	seen := make(map[string]struct{}, len(domains))
	for _, d := range domains {
		norm := normalizeHost(d)
		if norm == "" {
			continue
		}
		if _, ok := seen[norm]; ok {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i]) == len(out[j]) {
			return out[i] < out[j]
		}
		return len(out[i]) > len(out[j])
	})
	return out
}

func normalizeHost(h string) string {
	h = strings.TrimSpace(h)
	if h == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return strings.TrimSuffix(strings.ToLower(h), ".")
}

// ExtractBucketAndKey resolves Virtual-Hosted Style (<bucket>.<domain>[:port]) first,
// and cleanly falls back to Path-Style (/<bucket>/<key>).
func ExtractBucketAndKey(hostHeader, rawPath string, baseDomains []string) (bucket, key string, virtualHosted bool) {
	host := normalizeHost(hostHeader)
	for _, base := range baseDomains {
		if base == "" {
			continue
		}
		if host == base {
			// Exact match on base domain -> Path-Style
			break
		}
		suffix := "." + base
		if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
			sub := strings.TrimSuffix(host, suffix)
			return sub, strings.TrimPrefix(rawPath, "/"), true
		}
	}
	b, k := parseBucketAndKey(rawPath)
	return b, k, false
}

func parseBucketAndKey(rawPath string) (bucket, key string) {
	trimmed := strings.TrimPrefix(rawPath, "/")
	if trimmed == "" {
		return "", ""
	}
	idx := strings.IndexByte(trimmed, '/')
	if idx < 0 {
		return trimmed, ""
	}
	return trimmed[:idx], trimmed[idx+1:]
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	reqID := uuid.NewString()
	w.Header().Set("x-amz-request-id", reqID)
	w.Header().Set("Server", "KumaFS")

	if r.Method == http.MethodGet && r.URL.Path == "/healthz" && r.Header.Get("Authorization") == "" && r.URL.Query().Get("X-Amz-Algorithm") == "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok","service":"kumafs-s3"}`))
		return
	}

	_, baseDomains, _ := s.RuntimeSettings()
	bucket, key, virtualHosted := ExtractBucketAndKey(r.Host, r.URL.Path, baseDomains)

	// Check per-IP auth failure limiter BEFORE CORS DB lookup or SigV4 verification to prevent spam/DB amplification.
	clientIP := ratelimit.ClientIP(r, s.trustedProxies)
	if blocked, retry := s.authFailLimiter.IsBlocked(clientIP); blocked {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(retry.Seconds()))))
		s.writeError(w, http.StatusTooManyRequests, "SlowDown", "Too many authentication failures; please retry later.", r.URL.Path, reqID)
		return
	}

	// Apply CORS headers and handle browser preflight without SigV4.
	s.applyCORSHeaders(w, r, bucket)
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusOK)
		return
	}

	// Authenticate using untouched r.Host and r.URL so both Virtual-Hosted & Path-Style signatures match natively!
	var principal *vfs.Principal
	var err error
	principal, r, err = s.verifier.VerifyRequest(r)
	if err != nil {
		s.authFailLimiter.RecordFailure(clientIP)
		s.logger.Debug("s3 sigv4 auth failed", "host", r.Host, "path", r.URL.Path, "vhost", virtualHosted, "ip", clientIP, "err", err)
		code := "SignatureDoesNotMatch"
		if errors.Is(err, sigv4.ErrMissingAuth) {
			code = "AccessDenied"
		} else if errors.Is(err, sigv4.ErrInvalidAccessKey) {
			code = "InvalidAccessKeyId"
		} else if errors.Is(err, sigv4.ErrRequestExpired) {
			code = "RequestTimeTooSkewed"
		}
		s.writeError(w, http.StatusForbidden, code, err.Error(), r.URL.Path, reqID)
		s.router.Metrics().Record(&store.AuditLog{
			Protocol:    "s3",
			Action:      r.Method,
			Principal:   "anonymous",
			Bucket:      bucket,
			ObjectKey:   key,
			StatusCode:  http.StatusForbidden,
			DurationMs:  time.Since(start).Milliseconds(),
			RemoteAddr:  clientIP,
			VirtualHost: virtualHosted,
			ErrorMsg:    code,
		})
		return
	}

	action, statusCode, nBytes, errMsg := s.dispatch(w, r, principal, bucket, key, virtualHosted, reqID)
	s.router.Metrics().Record(&store.AuditLog{
		Protocol:    "s3",
		Action:      action,
		Principal:   principal.AccessKey,
		Bucket:      bucket,
		ObjectKey:   key,
		Bytes:       nBytes,
		StatusCode:  statusCode,
		DurationMs:  time.Since(start).Milliseconds(),
		RemoteAddr:  clientIP,
		VirtualHost: virtualHosted,
		ErrorMsg:    errMsg,
	})
}

func (s *Server) dispatch(w http.ResponseWriter, r *http.Request, p *vfs.Principal, bucket, key string, virtualHosted bool, reqID string) (action string, status int, bytes int64, errMsg string) {
	q := r.URL.Query()

	if bucket == "" {
		if r.Method == http.MethodGet {
			status, errMsg = s.handleListBuckets(w, r, p, reqID)
			return "ListBuckets", status, 0, errMsg
		}
		s.writeError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "method not allowed on service root", r.URL.Path, reqID)
		return r.Method, http.StatusMethodNotAllowed, 0, "MethodNotAllowed"
	}

	if key == "" {
		switch {
		case q.Has("cors"):
			switch r.Method {
			case http.MethodGet:
				status, errMsg = s.handleGetBucketCORS(w, r, p, bucket, reqID)
				return "GetBucketCors", status, 0, errMsg
			case http.MethodPut:
				status, errMsg = s.handlePutBucketCORS(w, r, p, bucket, reqID)
				return "PutBucketCors", status, 0, errMsg
			case http.MethodDelete:
				status, errMsg = s.handleDeleteBucketCORS(w, r, p, bucket, reqID)
				return "DeleteBucketCors", status, 0, errMsg
			default:
				s.writeError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "unsupported CORS method", r.URL.Path, reqID)
				return "BucketCors", http.StatusMethodNotAllowed, 0, "MethodNotAllowed"
			}
		case q.Has("location") && r.Method == http.MethodGet:
			status, errMsg = s.handleGetBucketLocation(w, r, p, bucket, reqID)
			return "GetBucketLocation", status, 0, errMsg
		case q.Has("uploads") && r.Method == http.MethodGet:
			status, errMsg = s.handleListMultipartUploads(w, r, p, bucket, reqID)
			return "ListMultipartUploads", status, 0, errMsg
		case q.Has("delete") && r.Method == http.MethodPost:
			status, errMsg = s.handleDeleteObjects(w, r, p, bucket, reqID)
			return "DeleteObjects", status, 0, errMsg
		}

		switch r.Method {
		case http.MethodHead:
			status, errMsg = s.handleHeadBucket(w, r, p, bucket, reqID)
			return "HeadBucket", status, 0, errMsg
		case http.MethodPut:
			status, errMsg = s.handleCreateBucket(w, r, p, bucket, virtualHosted, reqID)
			return "CreateBucket", status, 0, errMsg
		case http.MethodDelete:
			status, errMsg = s.handleDeleteBucket(w, r, p, bucket, reqID)
			return "DeleteBucket", status, 0, errMsg
		case http.MethodGet:
			status, errMsg = s.handleListObjects(w, r, p, bucket, reqID)
			return "ListObjects", status, 0, errMsg
		default:
			s.writeError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "method not allowed on bucket", r.URL.Path, reqID)
			return r.Method, http.StatusMethodNotAllowed, 0, "MethodNotAllowed"
		}
	}

	switch {
	case q.Has("uploads") && r.Method == http.MethodPost:
		status, errMsg = s.handleCreateMultipartUpload(w, r, p, bucket, key, reqID)
		return "CreateMultipartUpload", status, 0, errMsg
	case q.Has("uploadId"):
		uploadID := q.Get("uploadId")
		switch r.Method {
		case http.MethodPut:
			status, bytes, errMsg = s.handleUploadPart(w, r, p, bucket, key, uploadID, reqID)
			return "UploadPart", status, bytes, errMsg
		case http.MethodPost:
			status, errMsg = s.handleCompleteMultipartUpload(w, r, p, bucket, key, virtualHosted, uploadID, reqID)
			return "CompleteMultipartUpload", status, 0, errMsg
		case http.MethodDelete:
			status, errMsg = s.handleAbortMultipartUpload(w, r, p, bucket, key, uploadID, reqID)
			return "AbortMultipartUpload", status, 0, errMsg
		case http.MethodGet:
			status, errMsg = s.handleListParts(w, r, p, bucket, key, uploadID, reqID)
			return "ListParts", status, 0, errMsg
		default:
			s.writeError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "unsupported multipart method", r.URL.Path, reqID)
			return "Multipart", http.StatusMethodNotAllowed, 0, "MethodNotAllowed"
		}
	case r.Method == http.MethodHead:
		status, errMsg = s.handleHeadObject(w, r, p, bucket, key, reqID)
		return "HeadObject", status, 0, errMsg
	case r.Method == http.MethodGet:
		status, bytes, errMsg = s.handleGetObject(w, r, p, bucket, key, reqID)
		return "GetObject", status, bytes, errMsg
	case r.Method == http.MethodPut:
		if r.Header.Get("X-Amz-Copy-Source") != "" {
			status, errMsg = s.handleCopyObject(w, r, p, bucket, key, reqID)
			return "CopyObject", status, 0, errMsg
		}
		status, bytes, errMsg = s.handlePutObject(w, r, p, bucket, key, reqID)
		return "PutObject", status, bytes, errMsg
	case r.Method == http.MethodDelete:
		status, errMsg = s.handleDeleteObject(w, r, p, bucket, key, reqID)
		return "DeleteObject", status, 0, errMsg
	default:
		s.writeError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "method not allowed on object", r.URL.Path, reqID)
		return r.Method, http.StatusMethodNotAllowed, 0, "MethodNotAllowed"
	}
}

func (s *Server) applyCORSHeaders(w http.ResponseWriter, r *http.Request, bucket string) {
	origin := r.Header.Get("Origin")
	if origin == "" && r.Method != http.MethodOptions {
		return
	}

	_, _, globalOrigins := s.RuntimeSettings()
	allowedOrigin := "*"
	allowedMethods := "GET, PUT, POST, DELETE, HEAD, OPTIONS"
	allowedHeaders := "*"
	exposeHeaders := "ETag, Content-Length, Content-Range, Accept-Ranges, Content-Type, x-amz-request-id"
	maxAge := "3600"

	matched := false
	if bucket != "" {
		if corsXML, err := s.store.GetBucketCORS(r.Context(), bucket); err == nil && corsXML != "" {
			var cfg CORSConfiguration
			if xml.Unmarshal([]byte(corsXML), &cfg) == nil && len(cfg.CORSRules) > 0 {
				for _, rule := range cfg.CORSRules {
					if originAllowed(origin, rule.AllowedOrigins) {
						matched = true
						if origin != "" {
							allowedOrigin = origin
						}
						if len(rule.AllowedMethods) > 0 {
							allowedMethods = strings.Join(rule.AllowedMethods, ", ")
						}
						if len(rule.AllowedHeaders) > 0 {
							hasWildcard := false
							for _, h := range rule.AllowedHeaders {
								if strings.TrimSpace(h) == "*" {
									hasWildcard = true
									break
								}
							}
							if hasWildcard {
								allowedHeaders = "*"
							} else {
								ah := mergeHeaders(rule.AllowedHeaders, []string{"Range", "If-Range"})
								allowedHeaders = strings.Join(ah, ", ")
							}
						}
						exp := mergeHeaders(rule.ExposeHeaders, []string{"ETag", "Content-Length", "Content-Range", "Accept-Ranges"})
						exposeHeaders = strings.Join(exp, ", ")
						if rule.MaxAgeSeconds > 0 {
							maxAge = fmt.Sprintf("%d", rule.MaxAgeSeconds)
						}
						break
					}
				}
			}
		}
	}

	if !matched {
		if len(globalOrigins) == 0 || !originAllowed(origin, globalOrigins) {
			if origin != "" {
				w.Header().Add("Vary", "Origin")
			}
			return
		}
		if origin != "" && exactOriginAllowed(origin, globalOrigins) {
			allowedOrigin = origin
		} else {
			allowedOrigin = "*"
		}
	}

	if reqHeaders := r.Header.Get("Access-Control-Request-Headers"); reqHeaders != "" && allowedHeaders == "*" {
		allowedHeaders = reqHeaders
	}

	w.Header().Set("Access-Control-Allow-Origin", allowedOrigin)
	w.Header().Set("Access-Control-Allow-Methods", allowedMethods)
	w.Header().Set("Access-Control-Allow-Headers", allowedHeaders)
	w.Header().Set("Access-Control-Expose-Headers", exposeHeaders)
	w.Header().Set("Access-Control-Max-Age", maxAge)
	w.Header().Add("Vary", "Origin")
}

func originAllowed(origin string, allowed []string) bool {
	if origin == "" {
		return true
	}
	for _, a := range allowed {
		if a == "*" || strings.EqualFold(a, origin) {
			return true
		}
	}
	return false
}

func exactOriginAllowed(origin string, allowed []string) bool {
	for _, a := range allowed {
		if strings.EqualFold(a, origin) {
			return true
		}
	}
	return false
}

func mergeHeaders(base, required []string) []string {
	seen := make(map[string]struct{}, len(base)+len(required))
	var out []string
	for _, h := range append(append([]string{}, base...), required...) {
		lh := strings.ToLower(strings.TrimSpace(h))
		if lh == "" {
			continue
		}
		if _, ok := seen[lh]; !ok {
			seen[lh] = struct{}{}
			out = append(out, strings.TrimSpace(h))
		}
	}
	return out
}

func (s *Server) writeXML(w http.ResponseWriter, status int, v any) {
	data, err := xml.Marshal(v)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(xml.Header))
	_, _ = w.Write(data)
}

func (s *Server) writeError(w http.ResponseWriter, status int, code, msg, resource, reqID string) {
	s.writeXML(w, status, ErrorResponse{
		Code:      code,
		Message:   msg,
		Resource:  resource,
		RequestID: reqID,
	})
}

func (s *Server) writeRouterErr(w http.ResponseWriter, r *http.Request, err error, reqID string) (int, string) {
	switch {
	case errors.Is(err, vfs.ErrForbidden):
		s.writeError(w, http.StatusForbidden, "AccessDenied", err.Error(), r.URL.Path, reqID)
		return http.StatusForbidden, "AccessDenied"
	case errors.Is(err, vfs.ErrReadOnlyMount):
		s.writeError(w, http.StatusForbidden, "AccessDenied", "mount is read-only", r.URL.Path, reqID)
		return http.StatusForbidden, "ReadOnlyMount"
	case errors.Is(err, vfs.ErrNoSuchBucket):
		s.writeError(w, http.StatusNotFound, "NoSuchBucket", "The specified bucket does not exist.", r.URL.Path, reqID)
		return http.StatusNotFound, "NoSuchBucket"
	case errors.Is(err, vfs.ErrChannelOffline):
		s.writeError(w, http.StatusServiceUnavailable, "ServiceUnavailable", "storage channel is disabled", r.URL.Path, reqID)
		return http.StatusServiceUnavailable, "ChannelOffline"
	case errors.Is(err, sigv4.ErrSignatureMismatch):
		s.writeError(w, http.StatusForbidden, "SignatureDoesNotMatch", err.Error(), r.URL.Path, reqID)
		return http.StatusForbidden, "SignatureDoesNotMatch"
	case errors.Is(err, io.ErrUnexpectedEOF):
		s.writeError(w, http.StatusBadRequest, "IncompleteBody", "request body ended unexpectedly", r.URL.Path, reqID)
		return http.StatusBadRequest, "IncompleteBody"
	default:
		s.writeError(w, http.StatusInternalServerError, "InternalError", err.Error(), r.URL.Path, reqID)
		return http.StatusInternalServerError, "InternalError"
	}
}

func (s *Server) signDriveCursor(accessKey, bucket, prefix, cursor string) string {
	mac := hmac.New(sha256.New, s.cursorHMACKey)
	mac.Write([]byte(accessKey + "\x00" + bucket + "\x00" + prefix + "\x00" + cursor))
	return hex.EncodeToString(mac.Sum(nil)[:8])
}

func (s *Server) encodeDriveContinuationToken(accessKey, bucket, prefix, cursor string) string {
	sig := s.signDriveCursor(accessKey, bucket, prefix, cursor)
	return base64.StdEncoding.EncodeToString([]byte("gd1:" + sig + ":" + cursor))
}

func (s *Server) decodeDriveContinuationToken(token, accessKey, bucket, prefix string) (cursor string, isDrive bool, err error) {
	decoded, derr := base64.StdEncoding.DecodeString(token)
	if derr != nil {
		return "", false, nil
	}
	raw := string(decoded)
	if strings.HasPrefix(raw, "gd:") {
		return "", true, errors.New("unsigned drive continuation token is not allowed")
	}
	if !strings.HasPrefix(raw, "gd1:") {
		return "", false, nil
	}
	rest := strings.TrimPrefix(raw, "gd1:")
	idx := strings.IndexByte(rest, ':')
	if idx != 16 {
		return "", true, errors.New("malformed drive continuation token")
	}
	gotSig, c := rest[:idx], rest[idx+1:]
	wantSig := s.signDriveCursor(accessKey, bucket, prefix, c)
	if !hmac.Equal([]byte(gotSig), []byte(wantSig)) || c == "" {
		return "", true, errors.New("continuation token does not match request scope")
	}
	return c, true, nil
}

func quoteETag(etag string) string {
	etag = strings.Trim(etag, `"`)
	if etag == "" {
		return `""`
	}
	return `"` + etag + `"`
}

var errBodyTooLarge = errors.New("request body exceeds maximum allowed size")

func readAndVerifyBody(r *http.Request, maxBytes int64) ([]byte, error) {
	wrapped := sigv4.WrapBody(r)
	data, err := io.ReadAll(io.LimitReader(wrapped, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, errBodyTooLarge
	}
	if pv, ok := wrapped.(sigv4.PayloadVerifier); ok {
		if verr := pv.Verify(); verr != nil {
			return nil, verr
		}
	}
	return data, nil
}
