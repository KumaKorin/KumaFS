package store

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"sync"
	"time"
)

var ErrTempDiskFull = errors.New("temporary spool disk quota exceeded")

// QuotaStats is a snapshot of DiskQuota usage.
type QuotaStats struct {
	UsedBytes      int64 `json:"used_bytes"`
	SoftLimitBytes int64 `json:"soft_limit_bytes"`
	HardLimitBytes int64 `json:"hard_limit_bytes"`
}

// DiskQuota enforces bounded temporary disk usage with soft backpressure and a hard cap.
type DiskQuota struct {
	mu        sync.Mutex
	used      int64
	softLimit int64
	hardLimit int64
	notifyCh  chan struct{}
}

func NewDiskQuota(softLimit, hardLimit int64) *DiskQuota {
	if softLimit > hardLimit {
		softLimit = hardLimit
	}
	return &DiskQuota{
		softLimit: softLimit,
		hardLimit: hardLimit,
		notifyCh:  make(chan struct{}),
	}
}

// InitFromDir scans the temp directory at startup to compute initial disk usage.
func (q *DiskQuota) InitFromDir(dir string) (int64, error) {
	var total int64
	err := filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if info, err := d.Info(); err == nil {
			total += info.Size()
		}
		return nil
	})
	q.mu.Lock()
	q.used = total
	q.mu.Unlock()
	return total, err
}

func (q *DiskQuota) Used() int64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.used
}

func (q *DiskQuota) SoftLimit() int64 { return q.softLimit }
func (q *DiskQuota) HardLimit() int64 { return q.hardLimit }

func (q *DiskQuota) Snapshot() QuotaStats {
	q.mu.Lock()
	defer q.mu.Unlock()
	return QuotaStats{
		UsedBytes:      q.used,
		SoftLimitBytes: q.softLimit,
		HardLimitBytes: q.hardLimit,
	}
}

// Reserve reserves `bytes` from the temp disk quota.
func (q *DiskQuota) Reserve(ctx context.Context, bytes int64, backpressureWait time.Duration) error {
	if bytes < 0 {
		bytes = 0
	}
	if bytes > q.hardLimit {
		return ErrTempDiskFull
	}

	deadline := time.NewTimer(backpressureWait)
	defer deadline.Stop()

	for {
		q.mu.Lock()
		if q.used+bytes <= q.softLimit {
			q.used += bytes
			q.mu.Unlock()
			return nil
		}
		ch := q.notifyCh
		q.mu.Unlock()

		select {
		case <-ch:
			continue
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			q.mu.Lock()
			if q.used+bytes <= q.hardLimit {
				q.used += bytes
				q.mu.Unlock()
				return nil
			}
			q.mu.Unlock()
			return ErrTempDiskFull
		}
	}
}

// Adjust updates tracked bytes by delta.
func (q *DiskQuota) Adjust(delta int64) {
	if delta == 0 {
		return
	}
	q.mu.Lock()
	q.used += delta
	if q.used < 0 {
		q.used = 0
	}
	if delta < 0 {
		close(q.notifyCh)
		q.notifyCh = make(chan struct{})
	}
	q.mu.Unlock()
}

// Release frees `bytes` back to the quota and wakes waiting uploaders.
func (q *DiskQuota) Release(bytes int64) {
	if bytes <= 0 {
		return
	}
	q.Adjust(-bytes)
}
