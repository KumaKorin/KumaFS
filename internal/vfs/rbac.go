package vfs

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"strings"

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
	if p.OwnerIsAdmin || p.OwnerID == "" {
		return true
	}
	return m.OwnerID == p.OwnerID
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

// CanAccess evaluates whether the principal has read or readwrite access to (bucket, key).
func (p *Principal) CanAccess(bucket, key string, write bool) bool {
	if p == nil {
		return false
	}
	bucket = strings.ToLower(strings.TrimSpace(bucket))
	key = strings.TrimPrefix(strings.ReplaceAll(key, "\\", "/"), "/")

	for _, rule := range p.Permissions {
		rb := strings.ToLower(strings.TrimSpace(rule.Bucket))
		if rb != "*" && rb != bucket {
			continue
		}
		if rule.Prefix != "" {
			rp := strings.TrimPrefix(strings.ReplaceAll(rule.Prefix, "\\", "/"), "/")
			if rp != "" && !strings.HasPrefix(key, rp) {
				// Allow listing/statting parent dirs leading to the prefix on read.
				if write || !strings.HasPrefix(rp, key) {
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

// CanListBucket reports whether the principal has any read access inside the bucket.
func (p *Principal) CanListBucket(bucket string) bool {
	if p == nil {
		return false
	}
	bucket = strings.ToLower(strings.TrimSpace(bucket))
	for _, rule := range p.Permissions {
		rb := strings.ToLower(strings.TrimSpace(rule.Bucket))
		if rb == "*" || rb == bucket {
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
	store *store.Store
}

func NewRBAC(st *store.Store) *RBAC {
	return &RBAC{store: st}
}

func (r *RBAC) resolveOwner(ctx context.Context, ownerID string) (bool, error) {
	if ownerID == "" {
		return true, nil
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
	go r.store.TouchCredentialUsed(context.Background(), c.ID)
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
	go r.store.TouchCredentialUsed(context.Background(), c.ID)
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
			go r.store.TouchCredentialUsed(context.Background(), c.ID)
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
