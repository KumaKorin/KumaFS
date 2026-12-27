package vfs

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"path"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"kumafs/internal/store"
)

var (
	ErrUnauthorized = errors.New("invalid credentials")
	ErrForbidden    = errors.New("access denied")
)

// Principal represents an authenticated multi-protocol credential.
type Principal struct {
	ID           string
	OwnerID      string
	OwnerIsAdmin bool
	Name         string
	AccessKey    string
	SecretKey    string
	Protocols    []string
	Permissions  []store.BucketRule
}

// CanAccessMount enforces tenant ownership isolation across S3, WebDAV, and SFTP.
func (p *Principal) CanAccessMount(m *store.Mount) bool {
	if p == nil || m == nil {
		return false
	}
	if p.OwnerIsAdmin {
		return true
	}
	return p.OwnerID != "" && m.OwnerID != "" && m.OwnerID == p.OwnerID
}

// AllowsProtocol reports whether this credential is permitted to use the given protocol.
func (p *Principal) AllowsProtocol(proto string) bool {
	if p == nil {
		return false
	}
	for _, allowed := range p.Protocols {
		if strings.EqualFold(allowed, proto) || allowed == "*" {
			return true
		}
	}
	return false
}

func normalizeRBACPath(raw string) string {
	s := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	if s == "" {
		return ""
	}
	cleaned := path.Clean("/" + s)
	trimmed := strings.Trim(cleaned, "/")
	if trimmed == "." {
		return ""
	}
	return trimmed
}

// CanAccess evaluates whether the principal has read or readwrite access to (bucket, key).
func (p *Principal) CanAccess(bucket, key string, write bool) bool {
	if p == nil {
		return false
	}
	bucket = strings.ToLower(strings.TrimSpace(bucket))
	key = normalizeRBACPath(key)

	for _, rule := range p.Permissions {
		rb := strings.ToLower(strings.TrimSpace(rule.Bucket))
		if rb != "*" && rb != bucket {
			continue
		}
		if rule.Prefix != "" {
			rp := normalizeRBACPath(rule.Prefix)
			if rp != "" && key != rp && !strings.HasPrefix(key, rp+"/") {
				// Allow read-only listing/statting of strict ancestor directories leading to the prefix.
				if write || (key != "" && !strings.HasPrefix(rp, key+"/")) {
					continue
				}
			}
		}
		acc := strings.ToLower(strings.TrimSpace(rule.Access))
		if acc == "readwrite" || acc == "rw" || acc == "*" {
			return true
		}
		if !write && (acc == "read" || acc == "r") {
			return true
		}
	}
	return false
}

// HasPrefixRestriction reports whether read access to bucket is restricted to specific non-empty prefixes.
// Returns false if any read/readwrite rule grants whole-bucket access (Prefix == "").
func (p *Principal) HasPrefixRestriction(bucket string) bool {
	if p == nil {
		return true
	}
	bucket = strings.ToLower(strings.TrimSpace(bucket))
	matchedAny := false
	for _, rule := range p.Permissions {
		rb := strings.ToLower(strings.TrimSpace(rule.Bucket))
		if rb != "*" && rb != bucket {
			continue
		}
		acc := strings.ToLower(strings.TrimSpace(rule.Access))
		if acc != "readwrite" && acc != "rw" && acc != "*" && acc != "read" && acc != "r" {
			continue
		}
		matchedAny = true
		if normalizeRBACPath(rule.Prefix) == "" {
			return false
		}
	}
	return matchedAny
}

// CanListBucket reports whether the principal has any read access inside the bucket.
func (p *Principal) CanListBucket(bucket string) bool {
	if p == nil {
		return false
	}
	bucket = strings.ToLower(strings.TrimSpace(bucket))
	for _, rule := range p.Permissions {
		rb := strings.ToLower(strings.TrimSpace(rule.Bucket))
		if rb != "*" && rb != bucket {
			continue
		}
		acc := strings.ToLower(strings.TrimSpace(rule.Access))
		if acc == "readwrite" || acc == "rw" || acc == "*" || acc == "read" || acc == "r" {
			return true
		}
	}
	return false
}

// FilterBuckets returns enabled mounts visible to this principal.
func (p *Principal) FilterBuckets(mounts []*store.Mount) []*store.Mount {
	var out []*store.Mount
	for _, m := range mounts {
		if m.Enabled && p.CanAccessMount(m) && p.CanListBucket(m.Bucket) {
			out = append(out, m)
		}
	}
	return out
}

// RBAC authenticates requests across S3, WebDAV, and SFTP using the configured store.
type RBAC struct {
	store         *store.Store
	lastTouch     sync.Map
	touchInterval time.Duration
}

func NewRBAC(st *store.Store) *RBAC {
	return &RBAC{
		store:         st,
		touchInterval: time.Minute,
	}
}

func (r *RBAC) touchCredential(id string) {
	interval := r.touchInterval
	if interval <= 0 {
		interval = time.Minute
	}
	now := time.Now()
	if prevVal, ok := r.lastTouch.Load(id); ok {
		prev := prevVal.(time.Time)
		if now.Sub(prev) < interval {
			return
		}
		if !r.lastTouch.CompareAndSwap(id, prev, now) {
			return
		}
	} else {
		if _, loaded := r.lastTouch.LoadOrStore(id, now); loaded {
			return
		}
	}
	go r.store.TouchCredentialUsed(context.Background(), id)
}

func (r *RBAC) resolveOwner(ctx context.Context, ownerID string) (bool, error) {
	if ownerID == "" {
		return false, ErrForbidden
	}
	u, err := r.store.GetUserByID(ctx, ownerID)
	if err != nil || !u.Enabled {
		return false, ErrForbidden
	}
	return u.Role == "admin", nil
}

func toPrincipal(c *store.Credential, ownerIsAdmin bool) *Principal {
	return &Principal{
		ID:           c.ID,
		OwnerID:      c.OwnerID,
		OwnerIsAdmin: ownerIsAdmin,
		Name:         c.Name,
		AccessKey:    c.AccessKey,
		SecretKey:    c.SecretKey,
		Protocols:    c.Protocols,
		Permissions:  c.Permissions,
	}
}

// AuthenticateKey looks up an active credential for SigV4 verification.
func (r *RBAC) AuthenticateKey(ctx context.Context, protocol, accessKey string) (*Principal, error) {
	c, err := r.store.GetCredentialByAccessKey(ctx, accessKey)
	if err != nil {
		return nil, ErrUnauthorized
	}
	if !c.Enabled {
		return nil, ErrForbidden
	}
	ownerIsAdmin, err := r.resolveOwner(ctx, c.OwnerID)
	if err != nil {
		return nil, err
	}
	p := toPrincipal(c, ownerIsAdmin)
	if !p.AllowsProtocol(protocol) {
		return nil, ErrForbidden
	}
	r.touchCredential(c.ID)
	return p, nil
}

// AuthenticatePassword verifies username (AccessKey) + password (SecretKey) for WebDAV / SFTP.
func (r *RBAC) AuthenticatePassword(ctx context.Context, protocol, username, password string) (*Principal, error) {
	c, err := r.store.GetCredentialByAccessKey(ctx, username)
	if err != nil {
		return nil, ErrUnauthorized
	}
	if !c.Enabled {
		return nil, ErrForbidden
	}
	if subtle.ConstantTimeCompare([]byte(c.SecretKey), []byte(password)) != 1 {
		return nil, ErrUnauthorized
	}
	ownerIsAdmin, err := r.resolveOwner(ctx, c.OwnerID)
	if err != nil {
		return nil, err
	}
	p := toPrincipal(c, ownerIsAdmin)
	if !p.AllowsProtocol(protocol) {
		return nil, ErrForbidden
	}
	r.touchCredential(c.ID)
	return p, nil
}

// AuthenticateSSHPublicKey verifies an OpenSSH public key for SFTP access.
func (r *RBAC) AuthenticateSSHPublicKey(ctx context.Context, username string, pubKey ssh.PublicKey) (*Principal, error) {
	c, err := r.store.GetCredentialByAccessKey(ctx, username)
	if err != nil {
		return nil, ErrUnauthorized
	}
	if !c.Enabled || strings.TrimSpace(c.SSHPublicKeys) == "" {
		return nil, ErrUnauthorized
	}
	ownerIsAdmin, err := r.resolveOwner(ctx, c.OwnerID)
	if err != nil {
		return nil, err
	}
	p := toPrincipal(c, ownerIsAdmin)
	if !p.AllowsProtocol("sftp") {
		return nil, ErrForbidden
	}
	target := pubKey.Marshal()
	rest := []byte(c.SSHPublicKeys)
	for len(rest) > 0 {
		parsed, _, _, remaining, err := ssh.ParseAuthorizedKey(rest)
		if err != nil {
			// Skip invalid line
			if idx := bytes.IndexByte(rest, '\n'); idx >= 0 {
				rest = rest[idx+1:]
				continue
			}
			break
		}
		if bytes.Equal(parsed.Marshal(), target) {
			r.touchCredential(c.ID)
			return p, nil
		}
		rest = remaining
	}
	return nil, ErrUnauthorized
}

// GetPrincipalByID fetches a credential by ID (used after SSH auth handshake).
func (r *RBAC) GetPrincipalByID(ctx context.Context, id string) (*Principal, error) {
	c, err := r.store.GetCredential(ctx, id)
	if err != nil || !c.Enabled {
		return nil, ErrUnauthorized
	}
	ownerIsAdmin, err := r.resolveOwner(ctx, c.OwnerID)
	if err != nil {
		return nil, ErrUnauthorized
	}
	return toPrincipal(c, ownerIsAdmin), nil
}
