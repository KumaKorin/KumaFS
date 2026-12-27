package backend

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/oauth2"

	"kumafs/internal/store"
)

func TestDriveNativeSinglePagePaginationAndFolderCache(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()

	var folderLookups atomic.Int32
	var listCalls atomic.Int32
	var lastQ string
	var lastPageSize string

	mockDrive := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		q := r.URL.Query().Get("q")
		ps := r.URL.Query().Get("pageSize")
		pt := r.URL.Query().Get("pageToken")
		lastQ = q
		lastPageSize = ps

		if strings.Contains(q, "name = 'sub'") {
			folderLookups.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"files": []map[string]any{{"id": "folder-sub-1", "name": "sub", "mimeType": driveFolderMimeType}},
			})
			return
		}

		listCalls.Add(1)
		if strings.Contains(q, "name contains 'cat'") {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"files": []map[string]any{
					{"id": "f-cat", "name": "cat.png", "size": "42", "md5Checksum": "ABCDEF", "modifiedTime": "2026-12-26T00:00:00Z", "mimeType": "image/png"},
				},
			})
			return
		}

		if pt == "" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"nextPageToken": "tok-page-2",
				"files": []map[string]any{
					{"id": "d-1", "name": "photos", "mimeType": driveShortcutMimeType, "shortcutDetails": map[string]any{"targetMimeType": driveFolderMimeType}, "modifiedTime": "2026-12-26T00:00:00Z"},
					{"id": "f-1", "name": "a.txt", "size": "10", "md5Checksum": "1111", "modifiedTime": "2026-12-26T00:00:00Z", "mimeType": "text/plain"},
				},
			})
			return
		}
		if pt == "tok-page-2" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"files": []map[string]any{
					{"id": "f-2", "name": "b.txt", "size": "20", "md5Checksum": "2222", "modifiedTime": "2026-12-26T00:00:00Z", "mimeType": "text/plain"},
				},
			})
			return
		}
		t.Errorf("unexpected pageToken: %q", pt)
	}))
	defer mockDrive.Close()

	st, err := store.Open(filepath.Join(dir, "gd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	expiry := time.Now().UTC().Add(2 * time.Hour).Format(time.RFC3339)
	ch := &store.Channel{
		ID:       "ch-gd",
		OwnerID:  "u-1",
		Name:     "gdrive-test",
		Provider: "drive",
		RootPath: "",
		Config: map[string]string{
			"client_id":      "cid",
			"client_secret":  "csec",
			"root_folder_id": "folder-root",
			"token":          `{"access_token":"mock-access","refresh_token":"mock-refresh","expiry":"` + expiry + `"}`,
		},
		Enabled: true,
	}
	if err := st.CreateChannel(ctx, ch); err != nil {
		t.Fatal(err)
	}

	quota := store.NewDiskQuota(10<<20, 20<<20)
	bm, err := NewManager(filepath.Join(dir, "rclone.conf"), filepath.Join(dir, "tmp"), st, quota, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer bm.Close()
	bm.driveEndpointOverride = mockDrive.URL

	// Page 1: must issue ONLY 1 folder lookup + 1 page list call with pageSize=2.
	p1, err := bm.ListPage(ctx, ch, "sub", nil, "", 1, 2, "", "")
	if err != nil {
		t.Fatalf("page 1 failed: %v", err)
	}
	if !p1.HasMore || p1.NextCursor != "tok-page-2" || p1.Total != -1 || len(p1.Entries) != 2 {
		t.Fatalf("unexpected page 1: %+v", p1)
	}
	if !p1.Entries[0].IsDir || p1.Entries[0].Name != "photos" {
		t.Fatalf("expected folder shortcut marked IsDir, got %+v", p1.Entries[0])
	}
	if lastPageSize != "2" || folderLookups.Load() != 1 || listCalls.Load() != 1 {
		t.Fatalf("expected 1 folder lookup & 1 list call with pageSize=2, got ps=%s folder=%d list=%d", lastPageSize, folderLookups.Load(), listCalls.Load())
	}

	// Page 2: folder ID must be served from cache (still 1 lookup total), only 1 additional list call!
	p2, err := bm.ListPage(ctx, ch, "sub", nil, "", 2, 2, p1.NextCursor, "")
	if err != nil {
		t.Fatalf("page 2 failed: %v", err)
	}
	if p2.HasMore || len(p2.Entries) != 1 || p2.Entries[0].Name != "b.txt" {
		t.Fatalf("unexpected page 2: %+v", p2)
	}
	if folderLookups.Load() != 1 || listCalls.Load() != 2 {
		t.Fatalf("expected cached folder ID (1 lookup, 2 list calls), got folder=%d list=%d", folderLookups.Load(), listCalls.Load())
	}

	// Server-side search forwards name contains '...' and invalidation clears folder cache.
	pSearch, err := bm.ListPage(ctx, ch, "sub", nil, "", 1, 50, "", "cat's")
	if err != nil {
		// Escaped query won't match mock substring; test plain "cat" right after verifying escaping!
		t.Fatalf("escaped search failed: %v", err)
	}
	_ = pSearch
	if !strings.Contains(lastQ, `name contains 'cat\'s'`) {
		t.Fatalf("expected escaped drive search query, got %q", lastQ)
	}

	bm.InvalidateDriveFolderCache(ch.ID)
	pCat, err := bm.ListPage(ctx, ch, "sub", nil, "", 1, 50, "", "cat")
	if err != nil || len(pCat.Entries) != 1 || pCat.Entries[0].ETag != "abcdef" {
		t.Fatalf("search page failed: %+v err=%v", pCat, err)
	}
	if folderLookups.Load() != 2 {
		t.Fatalf("expected folder cache invalidation to trigger re-lookup, got %d", folderLookups.Load())
	}

	// Graceful fallback for unsupported configurations.
	for _, tc := range []*store.Channel{
		{Provider: "local"},
		{Provider: "drive", Config: map[string]string{"token": "x"}},
		{Provider: "drive", Config: map[string]string{"client_id": "a", "client_secret": "b", "token": "c", "shared_with_me": "true"}},
		{Provider: "drive", Config: map[string]string{"client_id": "a", "client_secret": "b", "token": "c", "trashed_only": "true"}},
		{Provider: "drive", Config: map[string]string{"client_id": "a", "client_secret": "b", "token": "c", "impersonate": "u@example.com"}},
	} {
		if _, err := bm.ListPage(ctx, tc, "", nil, "", 1, 50, "", ""); !errors.Is(err, ErrNativePaginationUnsupported) {
			t.Fatalf("expected ErrNativePaginationUnsupported for %+v, got %v", tc, err)
		}
	}
}

func TestDriveFolderShortcutMissingFolderAndDocsExt(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()

	mockDrive := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		q := r.URL.Query().Get("q")
		if strings.Contains(q, "name = 'missing'") {
			_ = json.NewEncoder(w).Encode(map[string]any{"files": []map[string]any{}})
			return
		}
		if strings.Contains(q, "name = 'linkdir'") {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"files": []map[string]any{
					{
						"id":       "shortcut-1",
						"name":     "linkdir",
						"mimeType": driveShortcutMimeType,
						"shortcutDetails": map[string]any{
							"targetId":       "target-dir-99",
							"targetMimeType": driveFolderMimeType,
						},
					},
				},
			})
			return
		}
		if strings.Contains(q, "'target-dir-99' in parents") {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"files": []map[string]any{
					{"id": "doc-1", "name": "Notes", "mimeType": "application/vnd.google-apps.document", "modifiedTime": "2026-12-26T00:00:00Z"},
				},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"files": []map[string]any{}})
	}))
	defer mockDrive.Close()

	st, err := store.Open(filepath.Join(dir, "gd2.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	expiry := time.Now().UTC().Add(2 * time.Hour).Format(time.RFC3339)
	ch := &store.Channel{
		ID:       "ch-gd2",
		OwnerID:  "u-1",
		Name:     "gdrive-shortcut",
		Provider: "drive",
		Config: map[string]string{
			"client_id":      "cid",
			"client_secret":  "csec",
			"root_folder_id": "folder-root",
			"token":          `{"access_token":"old-tok","refresh_token":"ref-1","expiry":"` + expiry + `"}`,
		},
		Enabled: true,
	}
	if err := st.CreateChannel(ctx, ch); err != nil {
		t.Fatal(err)
	}

	quota := store.NewDiskQuota(10<<20, 20<<20)
	bm, err := NewManager(filepath.Join(dir, "rclone.conf"), filepath.Join(dir, "tmp"), st, quota, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer bm.Close()
	bm.driveEndpointOverride = mockDrive.URL

	// Nonexistent folder returns ErrNotFound
	if _, err := bm.ListPage(ctx, ch, "", nil, "missing", 1, 50, "", ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing folder, got %v", err)
	}

	// Folder shortcut resolves to targetId and appends .docx to native Google Docs
	pg, err := bm.ListPage(ctx, ch, "", nil, "linkdir", 1, 50, "", "")
	if err != nil {
		t.Fatalf("folder shortcut list failed: %v", err)
	}
	if len(pg.Entries) != 1 || pg.Entries[0].Name != "Notes.docx" {
		t.Fatalf("expected Notes.docx from shortcut folder, got %+v", pg.Entries)
	}

	// persistingTokenSource reloads fresher token written by another TokenSource via sqlMapper
	mapper := bm.getOrCreateMapper(ch)
	rawOld, _ := mapper.GetPlain("token")
	oauthCfg := &oauth2.Config{ClientID: "cid", ClientSecret: "csec"}
	var oldTok oauth2.Token
	_ = json.Unmarshal([]byte(rawOld), &oldTok)
	pts := &persistingTokenSource{
		oauthCfg: oauthCfg,
		src:      oauth2.StaticTokenSource(&oldTok),
		mapper:   mapper,
		last:     rawOld,
	}
	newExpiry := time.Now().UTC().Add(4 * time.Hour).Format(time.RFC3339)
	newRaw := `{"access_token":"rotated-by-rclone","refresh_token":"ref-2","expiry":"` + newExpiry + `"}`
	mapper.Set("token", newRaw)
	gotTok, err := pts.Token()
	if err != nil || gotTok.AccessToken != "rotated-by-rclone" {
		t.Fatalf("expected persistingTokenSource to sync rotated token, got %+v err=%v", gotTok, err)
	}
}
