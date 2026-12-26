package store

import (
	"context"
	"time"
)

// MultipartStore persists S3 multipart upload metadata ONLY (never file payload bytes).
// Default implementation uses the primary SQL store (SQLite/MySQL); optionally backed by Redis with TTL.
type MultipartStore interface {
	BackendName() string
	CreateUpload(ctx context.Context, u *UploadRecord) error
	GetUpload(ctx context.Context, uploadID string) (*UploadRecord, error)
	UpdateUploadProgress(ctx context.Context, uploadID string, nextPart int, flushedBytes int64) error
	UpdateUploadStatus(ctx context.Context, uploadID, status string) error
	DeleteUpload(ctx context.Context, uploadID string) error
	ListActiveUploads(ctx context.Context, bucket, prefix string) ([]*UploadRecord, error)
	ListExpiredUploads(ctx context.Context, cutoff time.Time) ([]*UploadRecord, error)

	UpsertPart(ctx context.Context, p *PartRecord) error
	MarkPartFlushed(ctx context.Context, uploadID string, partNumber int) error
	GetPart(ctx context.Context, uploadID string, partNumber int) (*PartRecord, error)
	ListParts(ctx context.Context, uploadID string) ([]*PartRecord, error)
}

// SQLMultipartStore adapts *Store (SQLite or MySQL) to MultipartStore.
type SQLMultipartStore struct {
	*Store
}

func NewSQLMultipartStore(s *Store) *SQLMultipartStore {
	return &SQLMultipartStore{Store: s}
}

func (s *SQLMultipartStore) BackendName() string {
	return s.Driver()
}
