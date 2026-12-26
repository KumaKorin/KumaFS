package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

// RedisMultipartStore stores S3 multipart upload METADATA ONLY in Redis with TTL auto-expiry.
// File payload bytes are ALWAYS streamed or spooled on local temp disk — never written to Redis memory.
type RedisMultipartStore struct {
	client *redis.Client
	prefix string
	ttl    time.Duration
}

func NewRedisMultipartStore(addr, password string, db int, prefix string, ttl time.Duration) (*RedisMultipartStore, error) {
	if prefix == "" {
		prefix = "kumafs:"
	}
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	rdb := redis.NewClient(&redis.Options{
		Addr:     addr,
		Password: password,
		DB:       db,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := rdb.Ping(ctx).Err(); err != nil {
		_ = rdb.Close()
		return nil, fmt.Errorf("ping redis %s: %w", addr, err)
	}
	return &RedisMultipartStore{
		client: rdb,
		prefix: prefix,
		ttl:    ttl,
	}, nil
}

func (r *RedisMultipartStore) Close() error {
	if r == nil || r.client == nil {
		return nil
	}
	return r.client.Close()
}

func (r *RedisMultipartStore) BackendName() string { return "redis" }

func (r *RedisMultipartStore) uploadKey(uploadID string) string { return r.prefix + "mp:u:" + uploadID }
func (r *RedisMultipartStore) partsKey(uploadID string) string  { return r.prefix + "mp:p:" + uploadID }
func (r *RedisMultipartStore) activeSetKey() string             { return r.prefix + "mp:active" }

func (r *RedisMultipartStore) CreateUpload(ctx context.Context, u *UploadRecord) error {
	now := time.Now().UTC()
	if u.NextPartToFlush == 0 {
		u.NextPartToFlush = 1
	}
	if u.Status == "" {
		u.Status = "active"
	}
	u.CreatedAt = now
	u.UpdatedAt = now
	data, err := json.Marshal(u)
	if err != nil {
		return err
	}
	pipe := r.client.TxPipeline()
	pipe.Set(ctx, r.uploadKey(u.UploadID), data, r.ttl)
	pipe.SAdd(ctx, r.activeSetKey(), u.UploadID)
	_, err = pipe.Exec(ctx)
	return err
}

func (r *RedisMultipartStore) GetUpload(ctx context.Context, uploadID string) (*UploadRecord, error) {
	raw, err := r.client.Get(ctx, r.uploadKey(uploadID)).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var u UploadRecord
	if err := json.Unmarshal(raw, &u); err != nil {
		return nil, err
	}
	return &u, nil
}

func (r *RedisMultipartStore) updateUploadAtomic(ctx context.Context, uploadID string, mutate func(*UploadRecord)) error {
	uKey := r.uploadKey(uploadID)
	pKey := r.partsKey(uploadID)
	for attempt := 0; attempt < 8; attempt++ {
		err := r.client.Watch(ctx, func(tx *redis.Tx) error {
			raw, gerr := tx.Get(ctx, uKey).Bytes()
			if errors.Is(gerr, redis.Nil) {
				return ErrNotFound
			}
			if gerr != nil {
				return gerr
			}
			var u UploadRecord
			if err := json.Unmarshal(raw, &u); err != nil {
				return err
			}
			mutate(&u)
			u.UpdatedAt = time.Now().UTC()
			data, err := json.Marshal(&u)
			if err != nil {
				return err
			}
			_, err = tx.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
				pipe.Set(ctx, uKey, data, r.ttl)
				pipe.Expire(ctx, pKey, r.ttl)
				return nil
			})
			return err
		}, uKey)
		if !errors.Is(err, redis.TxFailedErr) {
			return err
		}
	}
	return errors.New("redis upload update conflict: exceeded retries")
}

func (r *RedisMultipartStore) UpdateUploadProgress(ctx context.Context, uploadID string, nextPart int, flushedBytes int64) error {
	return r.updateUploadAtomic(ctx, uploadID, func(u *UploadRecord) {
		u.NextPartToFlush = nextPart
		u.FlushedBytes = flushedBytes
	})
}

func (r *RedisMultipartStore) UpdateUploadStatus(ctx context.Context, uploadID, status string) error {
	return r.updateUploadAtomic(ctx, uploadID, func(u *UploadRecord) {
		u.Status = status
	})
}

func (r *RedisMultipartStore) DeleteUpload(ctx context.Context, uploadID string) error {
	pipe := r.client.TxPipeline()
	pipe.Del(ctx, r.uploadKey(uploadID), r.partsKey(uploadID))
	pipe.SRem(ctx, r.activeSetKey(), uploadID)
	_, err := pipe.Exec(ctx)
	return err
}

func (r *RedisMultipartStore) ListActiveUploads(ctx context.Context, bucket, prefix string) ([]*UploadRecord, error) {
	ids, err := r.client.SMembers(ctx, r.activeSetKey()).Result()
	if err != nil {
		return nil, err
	}
	var out []*UploadRecord
	for _, id := range ids {
		u, err := r.GetUpload(ctx, id)
		if errors.Is(err, ErrNotFound) {
			// Lazily prune IDs that expired via Redis TTL.
			_ = r.client.SRem(ctx, r.activeSetKey(), id).Err()
			continue
		}
		if err != nil {
			return nil, err
		}
		if u.Status != "active" {
			continue
		}
		if bucket != "" && !strings.EqualFold(u.Bucket, bucket) {
			continue
		}
		if prefix != "" && !strings.HasPrefix(u.ObjectKey, prefix) {
			continue
		}
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (r *RedisMultipartStore) ListExpiredUploads(ctx context.Context, cutoff time.Time) ([]*UploadRecord, error) {
	ids, err := r.client.SMembers(ctx, r.activeSetKey()).Result()
	if err != nil {
		return nil, err
	}
	var out []*UploadRecord
	for _, id := range ids {
		u, err := r.GetUpload(ctx, id)
		if errors.Is(err, ErrNotFound) {
			_ = r.client.SRem(ctx, r.activeSetKey(), id).Err()
			continue
		}
		if err != nil {
			return nil, err
		}
		if u.UpdatedAt.Before(cutoff) {
			out = append(out, u)
		}
	}
	return out, nil
}

func (r *RedisMultipartStore) UpsertPart(ctx context.Context, p *PartRecord) error {
	uKey := r.uploadKey(p.UploadID)
	pKey := r.partsKey(p.UploadID)
	field := strconv.Itoa(p.PartNumber)
	for attempt := 0; attempt < 8; attempt++ {
		err := r.client.Watch(ctx, func(tx *redis.Tx) error {
			raw, gerr := tx.Get(ctx, uKey).Bytes()
			if errors.Is(gerr, redis.Nil) {
				// Prevent resurrecting mp:p:<uploadID> after upload deletion/TTL expiry.
				return ErrNotFound
			}
			if gerr != nil {
				return gerr
			}
			var u UploadRecord
			if err := json.Unmarshal(raw, &u); err != nil {
				return err
			}
			p.UpdatedAt = time.Now().UTC()
			pData, err := json.Marshal(p)
			if err != nil {
				return err
			}
			u.UpdatedAt = p.UpdatedAt
			uData, err := json.Marshal(&u)
			if err != nil {
				return err
			}
			_, err = tx.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
				pipe.HSet(ctx, pKey, field, pData)
				pipe.Expire(ctx, pKey, r.ttl)
				pipe.Set(ctx, uKey, uData, r.ttl)
				return nil
			})
			return err
		}, uKey)
		if !errors.Is(err, redis.TxFailedErr) {
			return err
		}
	}
	return errors.New("redis part upsert conflict: exceeded retries")
}

func (r *RedisMultipartStore) MarkPartFlushed(ctx context.Context, uploadID string, partNumber int) error {
	uKey := r.uploadKey(uploadID)
	pKey := r.partsKey(uploadID)
	field := strconv.Itoa(partNumber)
	for attempt := 0; attempt < 8; attempt++ {
		err := r.client.Watch(ctx, func(tx *redis.Tx) error {
			pRaw, gerr := tx.HGet(ctx, pKey, field).Bytes()
			if errors.Is(gerr, redis.Nil) {
				return ErrNotFound
			}
			if gerr != nil {
				return gerr
			}
			var p PartRecord
			if err := json.Unmarshal(pRaw, &p); err != nil {
				return err
			}
			p.State = "flushed"
			p.TempPath = ""
			p.UpdatedAt = time.Now().UTC()
			pData, err := json.Marshal(&p)
			if err != nil {
				return err
			}
			_, err = tx.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
				pipe.HSet(ctx, pKey, field, pData)
				pipe.Expire(ctx, pKey, r.ttl)
				pipe.Expire(ctx, uKey, r.ttl)
				return nil
			})
			return err
		}, pKey)
		if !errors.Is(err, redis.TxFailedErr) {
			return err
		}
	}
	return errors.New("redis mark flushed conflict: exceeded retries")
}

func (r *RedisMultipartStore) GetPart(ctx context.Context, uploadID string, partNumber int) (*PartRecord, error) {
	raw, err := r.client.HGet(ctx, r.partsKey(uploadID), strconv.Itoa(partNumber)).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var p PartRecord
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

func (r *RedisMultipartStore) ListParts(ctx context.Context, uploadID string) ([]*PartRecord, error) {
	vals, err := r.client.HGetAll(ctx, r.partsKey(uploadID)).Result()
	if err != nil {
		return nil, err
	}
	out := make([]*PartRecord, 0, len(vals))
	for _, raw := range vals {
		var p PartRecord
		if err := json.Unmarshal([]byte(raw), &p); err != nil {
			return nil, err
		}
		out = append(out, &p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PartNumber < out[j].PartNumber })
	return out, nil
}
