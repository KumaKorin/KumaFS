package vfs

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"kumafs/internal/store"
)

// ActiveTransfer represents an ongoing upload or download visible on the Dashboard.
type ActiveTransfer struct {
	ID          string    `json:"id"`
	Protocol    string    `json:"protocol"`
	Direction   string    `json:"direction"` // "upload" | "download"
	Bucket      string    `json:"bucket"`
	ObjectKey   string    `json:"object_key"`
	Principal   string    `json:"principal"`
	Bytes       int64     `json:"bytes"`
	StartedAt   time.Time `json:"started_at"`
	bytesAtomic atomic.Int64
}

// ActiveTransferSnapshot is a JSON-serializable view of ActiveTransfer.
type ActiveTransferSnapshot struct {
	ID        string    `json:"id"`
	Protocol  string    `json:"protocol"`
	Direction string    `json:"direction"`
	Bucket    string    `json:"bucket"`
	ObjectKey string    `json:"object_key"`
	Principal string    `json:"principal"`
	Bytes     int64     `json:"bytes"`
	StartedAt time.Time `json:"started_at"`
}

// MetricsSnapshot summarizes gateway observability counters.
type MetricsSnapshot struct {
	TotalRequests   int64                    `json:"total_requests"`
	TotalBytesIn    int64                    `json:"total_bytes_in"`
	TotalBytesOut   int64                    `json:"total_bytes_out"`
	S3Requests      int64                    `json:"s3_requests"`
	WebDAVRequests  int64                    `json:"webdav_requests"`
	SFTPRequests    int64                    `json:"sftp_requests"`
	ActiveTransfers []ActiveTransferSnapshot `json:"active_transfers"`
}

// Metrics collects live counters, active transfers, and writes bounded audit logs asynchronously.
type Metrics struct {
	store *store.Store

	totalRequests  atomic.Int64
	totalBytesIn   atomic.Int64
	totalBytesOut  atomic.Int64
	s3Requests     atomic.Int64
	webdavRequests atomic.Int64
	sftpRequests   atomic.Int64
	auditCounter   atomic.Int64

	transfers sync.Map // id -> *ActiveTransfer
	auditCh   chan *store.AuditLog
	stopCh    chan struct{}
	wg        sync.WaitGroup
	once      sync.Once
}

func NewMetrics(st *store.Store) *Metrics {
	m := &Metrics{
		store:   st,
		auditCh: make(chan *store.AuditLog, 1024),
		stopCh:  make(chan struct{}),
	}
	m.wg.Add(1)
	go m.auditLoop()
	return m
}

func (m *Metrics) Close() {
	m.once.Do(func() {
		close(m.stopCh)
	})
	m.wg.Wait()
}

func (m *Metrics) BeginTransfer(protocol, direction, bucket, objectKey, principal string) *ActiveTransfer {
	t := &ActiveTransfer{
		ID:        uuid.NewString(),
		Protocol:  protocol,
		Direction: direction,
		Bucket:    bucket,
		ObjectKey: objectKey,
		Principal: principal,
		StartedAt: time.Now().UTC(),
	}
	m.transfers.Store(t.ID, t)
	return t
}

func (t *ActiveTransfer) AddBytes(n int64) {
	if t != nil && n > 0 {
		t.bytesAtomic.Add(n)
	}
}

func (m *Metrics) EndTransfer(t *ActiveTransfer) {
	if t == nil {
		return
	}
	m.transfers.Delete(t.ID)
}

func (m *Metrics) Record(l *store.AuditLog) {
	m.totalRequests.Add(1)
	switch l.Protocol {
	case "s3":
		m.s3Requests.Add(1)
	case "webdav":
		m.webdavRequests.Add(1)
	case "sftp":
		m.sftpRequests.Add(1)
	}
	if l.Bytes > 0 {
		switch l.Action {
		case "PutObject", "UploadPart", "CompleteMultipartUpload", "PUT", "WRITE":
			m.totalBytesIn.Add(l.Bytes)
		case "GetObject", "GET", "READ":
			m.totalBytesOut.Add(l.Bytes)
		}
	}
	if l.Timestamp.IsZero() {
		l.Timestamp = time.Now().UTC()
	}
	select {
	case m.auditCh <- l:
	default:
		// Drop audit log under extreme burst rather than blocking data plane.
	}
}

func (m *Metrics) Snapshot() MetricsSnapshot {
	snap := MetricsSnapshot{
		TotalRequests:   m.totalRequests.Load(),
		TotalBytesIn:    m.totalBytesIn.Load(),
		TotalBytesOut:   m.totalBytesOut.Load(),
		S3Requests:      m.s3Requests.Load(),
		WebDAVRequests:  m.webdavRequests.Load(),
		SFTPRequests:    m.sftpRequests.Load(),
		ActiveTransfers: []ActiveTransferSnapshot{},
	}
	m.transfers.Range(func(_, value any) bool {
		t := value.(*ActiveTransfer)
		snap.ActiveTransfers = append(snap.ActiveTransfers, ActiveTransferSnapshot{
			ID:        t.ID,
			Protocol:  t.Protocol,
			Direction: t.Direction,
			Bucket:    t.Bucket,
			ObjectKey: t.ObjectKey,
			Principal: t.Principal,
			Bytes:     t.bytesAtomic.Load(),
			StartedAt: t.StartedAt,
		})
		return true
	})
	return snap
}

func (m *Metrics) auditLoop() {
	defer m.wg.Done()
	writeEntry := func(entry *store.AuditLog) {
		if m.store != nil {
			_ = m.store.InsertAuditLog(context.Background(), entry)
			if m.auditCounter.Add(1)%500 == 0 {
				_ = m.store.PruneAuditLogs(context.Background(), 10000)
			}
		}
	}
	for {
		select {
		case <-m.stopCh:
			// Drain buffered entries before exiting so shutdown doesn't drop recent audit logs.
			for {
				select {
				case entry := <-m.auditCh:
					writeEntry(entry)
				default:
					return
				}
			}
		case entry := <-m.auditCh:
			writeEntry(entry)
		}
	}
}
