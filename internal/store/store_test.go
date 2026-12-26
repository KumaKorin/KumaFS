package store

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
)

func TestSQLiteRenameAdminAndPruneAudit(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if st.Driver() != "sqlite" {
		t.Fatalf("expected driver sqlite, got %s", st.Driver())
	}

	ctx := context.Background()
	if err := st.UpsertAdminUser(ctx, "admin", "hash1"); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertAdminUser(ctx, "other", "hash2"); err != nil {
		t.Fatal(err)
	}

	// Conflict when renaming to existing username
	if err := st.RenameAdminUser(ctx, "admin", "other", "hash1"); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict, got %v", err)
	}
	// Successful rename
	if err := st.RenameAdminUser(ctx, "admin", "kumaadmin", "hash3"); err != nil {
		t.Fatalf("RenameAdminUser failed: %v", err)
	}
	if _, err := st.GetAdminUser(ctx, "admin"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("old username should not exist, got %v", err)
	}
	u, err := st.GetAdminUser(ctx, "kumaadmin")
	if err != nil || u.PasswordHash != "hash3" {
		t.Fatalf("unexpected renamed user: %+v err=%v", u, err)
	}

	// PruneAuditLogs keeps latest N rows
	for i := 0; i < 15; i++ {
		if err := st.InsertAuditLog(ctx, &AuditLog{
			Protocol:   "admin",
			Action:     fmt.Sprintf("Action%02d", i),
			Principal:  "kumaadmin",
			StatusCode: 200,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.PruneAuditLogs(ctx, 5); err != nil {
		t.Fatalf("PruneAuditLogs failed: %v", err)
	}
	logs, err := st.ListAuditLogs(ctx, "admin", "", 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 5 {
		t.Fatalf("expected 5 audit logs after prune, got %d", len(logs))
	}
	if logs[0].Action != "Action14" || logs[4].Action != "Action10" {
		t.Fatalf("unexpected retained actions: newest=%s oldest=%s", logs[0].Action, logs[4].Action)
	}
}

func TestSQLiteAuditLogPagination(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "audit-page.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	for i := 0; i < 12; i++ {
		proto := "s3"
		if i%3 == 0 {
			proto = "admin"
		}
		if err := st.InsertAuditLog(ctx, &AuditLog{
			Protocol:   proto,
			Action:     fmt.Sprintf("Op%02d", i),
			Principal:  "tester",
			Bucket:     "media",
			StatusCode: 200,
		}); err != nil {
			t.Fatal(err)
		}
	}

	p1, total, err := st.ListAuditLogsPage(ctx, "", "", 1, 5)
	if err != nil {
		t.Fatal(err)
	}
	if total != 12 || len(p1) != 5 {
		t.Fatalf("page 1 expected total=12 len=5, got total=%d len=%d", total, len(p1))
	}
	if p1[0].Action != "Op11" || p1[4].Action != "Op07" {
		t.Fatalf("unexpected page 1 range: %s..%s", p1[0].Action, p1[4].Action)
	}

	p2, total2, err := st.ListAuditLogsPage(ctx, "", "", 2, 5)
	if err != nil {
		t.Fatal(err)
	}
	if total2 != 12 || len(p2) != 5 || p2[0].Action != "Op06" || p2[4].Action != "Op02" {
		t.Fatalf("unexpected page 2: total=%d len=%d first=%v last=%v", total2, len(p2), p2[0].Action, p2[len(p2)-1].Action)
	}

	pOut, totalOut, err := st.ListAuditLogsPage(ctx, "", "", 10, 5)
	if err != nil {
		t.Fatal(err)
	}
	if totalOut != 12 || len(pOut) != 0 {
		t.Fatalf("out-of-range page expected total=12 len=0, got total=%d len=%d", totalOut, len(pOut))
	}

	adminPage, adminTotal, err := st.ListAuditLogsPage(ctx, "admin", "", 1, 10)
	if err != nil {
		t.Fatal(err)
	}
	if adminTotal != 4 || len(adminPage) != 4 {
		t.Fatalf("admin filter expected total=4 len=4, got total=%d len=%d", adminTotal, len(adminPage))
	}
}

func TestRedisMultipartStoreMetadataAndTTL(t *testing.T) {
	mr := miniredis.RunT(t)
	rs, err := NewRedisMultipartStore(mr.Addr(), "", 0, "kumafs-test:", 30*time.Second)
	if err != nil {
		t.Fatalf("NewRedisMultipartStore failed: %v", err)
	}
	defer rs.Close()
	if rs.BackendName() != "redis" {
		t.Fatalf("expected backend redis, got %s", rs.BackendName())
	}

	ctx := context.Background()
	u := &UploadRecord{
		UploadID:    "up-1",
		Bucket:      "media",
		ObjectKey:   "video/movie.mkv",
		ContentType: "video/x-matroska",
	}
	if err := rs.CreateUpload(ctx, u); err != nil {
		t.Fatalf("CreateUpload failed: %v", err)
	}
	if err := rs.UpsertPart(ctx, &PartRecord{
		UploadID:   "up-1",
		PartNumber: 2,
		Size:       1024,
		ETag:       "etag-2",
		State:      "received",
		TempPath:   "/tmp/part-2",
	}); err != nil {
		t.Fatalf("UpsertPart 2 failed: %v", err)
	}
	if err := rs.UpsertPart(ctx, &PartRecord{
		UploadID:   "up-1",
		PartNumber: 1,
		Size:       2048,
		ETag:       "etag-1",
		State:      "received",
		TempPath:   "/tmp/part-1",
	}); err != nil {
		t.Fatalf("UpsertPart 1 failed: %v", err)
	}

	parts, err := rs.ListParts(ctx, "up-1")
	if err != nil || len(parts) != 2 || parts[0].PartNumber != 1 || parts[1].PartNumber != 2 {
		t.Fatalf("ListParts unexpected order/result: %+v err=%v", parts, err)
	}
	if err := rs.MarkPartFlushed(ctx, "up-1", 1); err != nil {
		t.Fatal(err)
	}
	p1, err := rs.GetPart(ctx, "up-1", 1)
	if err != nil || p1.State != "flushed" || p1.TempPath != "" {
		t.Fatalf("unexpected flushed part: %+v err=%v", p1, err)
	}

	active, err := rs.ListActiveUploads(ctx, "media", "video/")
	if err != nil || len(active) != 1 || active[0].UploadID != "up-1" {
		t.Fatalf("ListActiveUploads unexpected: %+v err=%v", active, err)
	}

	// Fast-forward past TTL: metadata auto-expires and active set lazily prunes
	mr.FastForward(31 * time.Second)
	if _, err := rs.GetUpload(ctx, "up-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after TTL, got %v", err)
	}
	activeAfter, err := rs.ListActiveUploads(ctx, "", "")
	if err != nil || len(activeAfter) != 0 {
		t.Fatalf("expected 0 active uploads after TTL prune, got %d err=%v", len(activeAfter), err)
	}
}
