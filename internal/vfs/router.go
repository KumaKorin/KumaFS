package vfs

import (
	"context"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/rclone/rclone/fs"

	"kumafs/internal/backend"
	"kumafs/internal/store"
)

var (
	ErrNoSuchBucket   = errors.New("bucket not found")
	ErrReadOnlyMount  = errors.New("mount is read-only")
	ErrChannelOffline = errors.New("storage channel is disabled")
)

// ResolvedMount holds the resolved mount, channel, rclone fs.Fs, and normalized key.
type ResolvedMount struct {
	Mount   *store.Mount
	Channel *store.Channel
	Fs      fs.Fs
	Key     string
}

// Router maps virtual (bucket, key) paths to embedded rclone backend fs.Fs instances with RBAC enforcement.
type Router struct {
	store   *store.Store
	backend *backend.Manager
	rbac    *RBAC
	metrics *Metrics
}

func NewRouter(st *store.Store, bm *backend.Manager, rbac *RBAC, metrics *Metrics) *Router {
	return &Router{
		store:   st,
		backend: bm,
		rbac:    rbac,
		metrics: metrics,
	}
}

func (r *Router) RBAC() *RBAC             { return r.rbac }
func (r *Router) Backend() *backend.Manager { return r.backend }
func (r *Router) Metrics() *Metrics       { return r.metrics }
func (r *Router) Store() *store.Store     { return r.store }

// ListBuckets returns enabled mounts visible to principal (or all enabled mounts when principal == nil for Admin Explorer).
func (r *Router) ListBuckets(ctx context.Context, principal *Principal) ([]*store.Mount, error) {
	mounts, err := r.store.ListMounts(ctx)
	if err != nil {
		return nil, err
	}
	if principal == nil {
		var enabled []*store.Mount
		for _, m := range mounts {
			if m.Enabled {
				enabled = append(enabled, m)
			}
		}
		return enabled, nil
	}
	return principal.FilterBuckets(mounts), nil
}

// Resolve enforces RBAC + mount read-only status and returns the live rclone fs.Fs.
// Pass principal == nil to bypass RBAC (for trusted Admin Explorer operations).
func (r *Router) Resolve(ctx context.Context, principal *Principal, bucket, key string, write bool) (*ResolvedMount, error) {
	bucket = strings.ToLower(strings.TrimSpace(bucket))
	cleanKey := backend.NormalizeRelPath(key)
	if bucket == "" {
		return nil, ErrNoSuchBucket
	}

	if principal != nil {
		if !principal.CanAccess(bucket, cleanKey, write) {
			return nil, ErrForbidden
		}
	}

	m, err := r.store.GetMountByBucket(ctx, bucket)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrNoSuchBucket
		}
		return nil, err
	}
	if !m.Enabled {
		return nil, ErrNoSuchBucket
	}
	if principal != nil && !principal.CanAccessMount(m) {
		return nil, ErrForbidden
	}
	if write && m.ReadOnly {
		return nil, ErrReadOnlyMount
	}

	ch, err := r.store.GetChannel(ctx, m.ChannelID)
	if err != nil {
		return nil, err
	}
	if !ch.Enabled {
		return nil, ErrChannelOffline
	}

	targetFs, err := r.backend.GetFs(ctx, ch, m.SubPath, m.AutoCreate)
	if err != nil {
		return nil, err
	}

	return &ResolvedMount{
		Mount:   m,
		Channel: ch,
		Fs:      targetFs,
		Key:     cleanKey,
	}, nil
}

func (r *Router) Stat(ctx context.Context, p *Principal, bucket, key string) (*backend.EntryMeta, error) {
	rm, err := r.Resolve(ctx, p, bucket, key, false)
	if err != nil {
		return nil, err
	}
	return r.backend.Stat(ctx, rm.Fs, rm.Key)
}

func (r *Router) List(ctx context.Context, p *Principal, bucket, dirPath string) ([]*backend.EntryMeta, error) {
	rm, err := r.Resolve(ctx, p, bucket, dirPath, false)
	if err != nil {
		return nil, err
	}
	entries, err := r.backend.List(ctx, rm.Fs, rm.Key)
	if err != nil || p == nil {
		return entries, err
	}
	filtered := make([]*backend.EntryMeta, 0, len(entries))
	for _, e := range entries {
		if p.CanAccess(bucket, e.Key, false) {
			filtered = append(filtered, e)
		}
	}
	return filtered, nil
}

// ListPage uses native backend single-page cursor pagination when supported (e.g. Google Drive OAuth2).
// Returns backend.ErrNativePaginationUnsupported when callers should fall back to List.
func (r *Router) ListPage(ctx context.Context, p *Principal, bucket, dirPath string, page, pageSize int, cursor, search string) (*backend.PageResult, error) {
	if p != nil && p.HasPrefixRestriction(bucket) {
		return nil, backend.ErrNativePaginationUnsupported
	}
	rm, err := r.Resolve(ctx, p, bucket, dirPath, false)
	if err != nil {
		return nil, err
	}
	res, err := r.backend.ListPage(ctx, rm.Channel, rm.Mount.SubPath, rm.Fs, rm.Key, page, pageSize, cursor, search)
	if err != nil || res == nil || p == nil {
		return res, err
	}
	filtered := make([]*backend.EntryMeta, 0, len(res.Entries))
	for _, e := range res.Entries {
		if p.CanAccess(bucket, e.Key, false) {
			filtered = append(filtered, e)
		}
	}
	res.Entries = filtered
	return res, nil
}

func (r *Router) ListRecursive(ctx context.Context, p *Principal, bucket, prefix, delimiter string) ([]*backend.EntryMeta, []string, error) {
	rm, err := r.Resolve(ctx, p, bucket, prefix, false)
	if err != nil {
		return nil, nil, err
	}
	normPrefix := rm.Key
	trimmed := strings.TrimSpace(strings.ReplaceAll(prefix, "\\", "/"))
	if normPrefix != "" && strings.HasSuffix(trimmed, "/") {
		normPrefix += "/"
	}
	objects, commonPrefixes, err := r.backend.ListRecursive(ctx, rm.Fs, normPrefix, delimiter)
	if err != nil || p == nil {
		return objects, commonPrefixes, err
	}
	filteredObjs := make([]*backend.EntryMeta, 0, len(objects))
	for _, o := range objects {
		if p.CanAccess(bucket, o.Key, false) {
			filteredObjs = append(filteredObjs, o)
		}
	}
	filteredCP := make([]string, 0, len(commonPrefixes))
	for _, cp := range commonPrefixes {
		if p.CanAccess(bucket, cp, false) {
			filteredCP = append(filteredCP, cp)
		}
	}
	return filteredObjs, filteredCP, nil
}

func (r *Router) OpenStream(ctx context.Context, p *Principal, bucket, key string, rangeStart, rangeEnd int64) (io.ReadCloser, *backend.EntryMeta, bool, string, int64, error) {
	rm, err := r.Resolve(ctx, p, bucket, key, false)
	if err != nil {
		return nil, nil, false, "", 0, err
	}
	return r.backend.OpenStream(ctx, rm.Fs, rm.Key, rangeStart, rangeEnd)
}

func (r *Router) PutStream(ctx context.Context, p *Principal, bucket, key string, body io.Reader, size int64, contentType string, modTime time.Time) (*backend.EntryMeta, string, error) {
	rm, err := r.Resolve(ctx, p, bucket, key, true)
	if err != nil {
		return nil, "", err
	}
	return r.backend.PutStream(ctx, rm.Fs, rm.Key, body, size, contentType, modTime)
}

func (r *Router) Mkdir(ctx context.Context, p *Principal, bucket, dirPath string) error {
	rm, err := r.Resolve(ctx, p, bucket, dirPath, true)
	if err != nil {
		return err
	}
	err = r.backend.Mkdir(ctx, rm.Fs, rm.Key)
	if err == nil && rm.Channel.Provider == "drive" {
		r.backend.InvalidateDriveFolderCache(rm.Channel.ID)
	}
	return err
}

func (r *Router) DeleteObject(ctx context.Context, p *Principal, bucket, key string, idempotent bool) error {
	rm, err := r.Resolve(ctx, p, bucket, key, true)
	if err != nil {
		return err
	}
	err = r.backend.DeleteObject(ctx, rm.Fs, rm.Key, idempotent)
	if err == nil && rm.Channel.Provider == "drive" {
		r.backend.InvalidateDriveFolderCache(rm.Channel.ID)
	}
	return err
}

// DeleteS3Object deletes an S3 object (or trailing-slash directory marker) idempotently,
// and optionally prunes empty ancestor directories on directory-based backends (FTP, SFTP, Local, Drive, etc.).
func (r *Router) DeleteS3Object(ctx context.Context, p *Principal, bucket, rawKey string, pruneParents bool) error {
	rm, err := r.Resolve(ctx, p, bucket, rawKey, true)
	if err != nil {
		return err
	}
	isDirMarker := strings.HasSuffix(strings.TrimSpace(strings.ReplaceAll(rawKey, "\\", "/")), "/")
	triedRmdir := false
	err = r.backend.DeleteObject(ctx, rm.Fs, rm.Key, true)
	if errors.Is(err, backend.ErrIsDir) {
		if isDirMarker && rm.Key != "" {
			triedRmdir = true
			if rerr := r.backend.Rmdir(ctx, rm.Fs, rm.Key); rerr != nil && !errors.Is(rerr, fs.ErrorDirectoryNotEmpty) && !errors.Is(rerr, fs.ErrorDirNotFound) {
				return rerr
			}
		}
		err = nil
	}
	if err != nil {
		return err
	}
	if isDirMarker && !triedRmdir && rm.Key != "" {
		if rerr := r.backend.Rmdir(ctx, rm.Fs, rm.Key); rerr != nil && !errors.Is(rerr, fs.ErrorDirectoryNotEmpty) && !errors.Is(rerr, fs.ErrorDirNotFound) {
			return rerr
		}
	}
	if pruneParents {
		allowFn := func(dir string) bool { return p == nil || p.CanAccess(bucket, dir, true) }
		_ = r.backend.PruneEmptyParents(ctx, rm.Fs, []string{rawKey}, allowFn)
	}
	if rm.Channel.Provider == "drive" {
		r.backend.InvalidateDriveFolderCache(rm.Channel.ID)
	}
	return nil
}

// PruneEmptyParents batches empty-directory cleanup after S3 DeleteObjects.
func (r *Router) PruneEmptyParents(ctx context.Context, p *Principal, bucket string, rawKeys []string) {
	if len(rawKeys) == 0 {
		return
	}
	rm, err := r.Resolve(ctx, p, bucket, rawKeys[0], true)
	if err != nil {
		return
	}
	allowFn := func(dir string) bool { return p == nil || p.CanAccess(bucket, dir, true) }
	removed := r.backend.PruneEmptyParents(ctx, rm.Fs, rawKeys, allowFn)
	if removed > 0 && rm.Channel.Provider == "drive" {
		r.backend.InvalidateDriveFolderCache(rm.Channel.ID)
	}
}

func (r *Router) RemoveAll(ctx context.Context, p *Principal, bucket, key string) error {
	rm, err := r.Resolve(ctx, p, bucket, key, true)
	if err != nil {
		return err
	}
	err = r.backend.RemoveAll(ctx, rm.Fs, rm.Key)
	if err == nil && rm.Channel.Provider == "drive" {
		r.backend.InvalidateDriveFolderCache(rm.Channel.ID)
	}
	return err
}

func (r *Router) CopyObject(ctx context.Context, p *Principal, srcBucket, srcKey, dstBucket, dstKey string) (*backend.EntryMeta, error) {
	srcRM, err := r.Resolve(ctx, p, srcBucket, srcKey, false)
	if err != nil {
		return nil, err
	}
	dstRM, err := r.Resolve(ctx, p, dstBucket, dstKey, true)
	if err != nil {
		return nil, err
	}
	return r.backend.CopyObject(ctx, srcRM.Fs, srcRM.Key, dstRM.Fs, dstRM.Key)
}

func (r *Router) Move(ctx context.Context, p *Principal, srcBucket, srcKey, dstBucket, dstKey string) error {
	srcRM, err := r.Resolve(ctx, p, srcBucket, srcKey, true)
	if err != nil {
		return err
	}
	dstRM, err := r.Resolve(ctx, p, dstBucket, dstKey, true)
	if err != nil {
		return err
	}
	meta, err := r.backend.Stat(ctx, srcRM.Fs, srcRM.Key)
	if err != nil {
		return err
	}
	if meta.IsDir {
		if srcRM.Channel.ID == dstRM.Channel.ID {
			srcFull := backend.NormalizeRelPath(srcRM.Mount.SubPath + "/" + srcRM.Key)
			dstFull := backend.NormalizeRelPath(dstRM.Mount.SubPath + "/" + dstRM.Key)
			if srcFull == dstFull {
				return nil
			}
			if srcFull == "" || strings.HasPrefix(dstFull, srcFull+"/") {
				return errors.New("cannot move directory into itself")
			}
		}
		err = r.backend.MoveDir(ctx, srcRM.Fs, srcRM.Key, dstRM.Fs, dstRM.Key)
		if err == nil {
			if srcRM.Channel.Provider == "drive" {
				r.backend.InvalidateDriveFolderCache(srcRM.Channel.ID)
			}
			if dstRM.Channel.Provider == "drive" && dstRM.Channel.ID != srcRM.Channel.ID {
				r.backend.InvalidateDriveFolderCache(dstRM.Channel.ID)
			}
		}
		return err
	}
	err = r.backend.Move(ctx, srcRM.Fs, srcRM.Key, dstRM.Fs, dstRM.Key)
	if err == nil {
		if srcRM.Channel.Provider == "drive" {
			r.backend.InvalidateDriveFolderCache(srcRM.Channel.ID)
		}
		if dstRM.Channel.Provider == "drive" && dstRM.Channel.ID != srcRM.Channel.ID {
			r.backend.InvalidateDriveFolderCache(dstRM.Channel.ID)
		}
	}
	return err
}
