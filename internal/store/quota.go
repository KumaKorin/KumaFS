package store

import (
	"context"
	"errors"
	"io"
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
	if bytes <= 0 {
		return nil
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

// QuotaWriter wraps an io.Writer and reserves DiskQuota incrementally as bytes are written,
// preventing unknown-size streams from bypassing soft/hard disk limits.
type QuotaWriter struct {
	ctx      context.Context
	quota    *DiskQuota
	w        io.Writer
	wait     time.Duration
	chunk    int64
	reserved int64
	written  int64
}

func NewQuotaWriter(ctx context.Context, q *DiskQuota, w io.Writer, initialReserved int64, wait time.Duration) *QuotaWriter {
	if wait <= 0 {
		wait = 30 * time.Second
	}
	return &QuotaWriter{
		ctx:      ctx,
		quota:    q,
		w:        w,
		wait:     wait,
		chunk:    1024 * 1024,
		reserved: initialReserved,
	}
}

func (qw *QuotaWriter) Write(p []byte) (int, error) {
	needTotal := qw.written + int64(len(p))
	if needTotal > qw.reserved {
		extra := needTotal - qw.reserved
		if extra < qw.chunk && qw.quota.HardLimit() >= qw.chunk {
			// Reserve in 1 MiB steps when feasible so we don't lock quota on every 32 KiB buffer.
			if qw.reserved+qw.chunk <= qw.quota.HardLimit() {
				extra = qw.chunk
			}
		}
		if err := qw.quota.Reserve(qw.ctx, extra, qw.wait); err != nil {
			// Fallback to exact need if chunk step exceeded remaining room.
			exact := needTotal - qw.reserved
			if extra != exact {
				if err2 := qw.quota.Reserve(qw.ctx, exact, qw.wait); err2 != nil {
					return 0, err2
				}
				extra = exact
			} else {
				return 0, err
			}
		}
		qw.reserved += extra
	}
	n, err := qw.w.Write(p)
	qw.written += int64(n)
	return n, err
}

// Finalize reconciles reserved quota down to actual bytes written.
func (qw *QuotaWriter) Finalize() int64 {
	if qw.reserved != qw.written {
		qw.quota.Adjust(qw.written - qw.reserved)
		qw.reserved = qw.written
	}
	return qw.written
}

// Rollback releases all reserved quota (call on failed write after removing the temp file).
func (qw *QuotaWriter) Rollback() {
	if qw.reserved > 0 {
		qw.quota.Release(qw.reserved)
		qw.reserved = 0
	}
}
