package backend

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/rclone/rclone/fs"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	"google.golang.org/api/drive/v3"
	"google.golang.org/api/option"

	"kumafs/internal/store"
)

const (
	driveFolderMimeType   = "application/vnd.google-apps.folder"
	driveShortcutMimeType = "application/vnd.google-apps.shortcut"
	driveFolderCacheTTL   = 5 * time.Minute
)

// ErrNativePaginationUnsupported signals that the backend should fall back to standard full-dir List.
var ErrNativePaginationUnsupported = errors.New("native cursor pagination not supported for this backend")

// PageResult holds one page returned by native cursor-based backend listing.
type PageResult struct {
	Entries    []*EntryMeta
	NextCursor string
	HasMore    bool
	Total      int // >= 0 if exact total known, -1 for streaming cursor pagination
}

type driveFolderCacheEntry struct {
	id        string
	expiresAt time.Time
}

type drivePagedClient struct {
	svc    *drive.Service
	mapper *sqlMapper
}

type persistingTokenSource struct {
	mu       sync.Mutex
	oauthCfg *oauth2.Config
	src      oauth2.TokenSource
	mapper   *sqlMapper
	last     string
}

func (p *persistingTokenSource) Token() (*oauth2.Token, error) {
	p.mu.Lock()
	if p.mapper != nil && p.oauthCfg != nil {
		if raw, ok := p.mapper.GetPlain("token"); ok && strings.TrimSpace(raw) != "" && raw != p.last {
			var fresh oauth2.Token
			if json.Unmarshal([]byte(raw), &fresh) == nil {
				p.src = oauth2.ReuseTokenSource(&fresh, p.oauthCfg.TokenSource(context.Background(), &fresh))
				p.last = raw
			}
		}
	}
	src := p.src
	p.mu.Unlock()

	tok, err := src.Token()
	if err != nil {
		return nil, err
	}
	if p.mapper != nil {
		if raw, merr := json.Marshal(tok); merr == nil {
			s := string(raw)
			p.mu.Lock()
			changed := s != p.last
			if changed {
				p.last = s
			}
			p.mu.Unlock()
			if changed {
				p.mapper.Set("token", s)
			}
		}
	}
	return tok, nil
}

func supportsNativeDrivePaged(ch *store.Channel) bool {
	if ch == nil || ch.Provider != "drive" {
		return false
	}
	if strings.TrimSpace(ch.Config["token"]) == "" ||
		strings.TrimSpace(ch.Config["client_id"]) == "" ||
		strings.TrimSpace(ch.Config["client_secret"]) == "" {
		return false
	}
	if strings.TrimSpace(ch.Config["service_account_file"]) != "" ||
		strings.TrimSpace(ch.Config["service_account_credentials"]) != "" ||
		strings.TrimSpace(ch.Config["impersonate"]) != "" {
		return false
	}
	for _, flag := range []string{"shared_with_me", "trashed_only", "starred_only", "skip_gdocs", "skip_shortcuts"} {
		if strings.EqualFold(strings.TrimSpace(ch.Config[flag]), "true") {
			return false
		}
	}
	return true
}

func escapeDriveQuery(s string) string {
	return strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s)
}

// ListPage performs true single-page cursor pagination when supported by the backend (currently Google Drive OAuth2).
// Returns ErrNativePaginationUnsupported when callers should fall back to standard full-directory List.
func (m *Manager) ListPage(ctx context.Context, ch *store.Channel, subPath string, _ fs.Fs, dirPath string, page, pageSize int, cursor, search string) (*PageResult, error) {
	_ = page
	if !supportsNativeDrivePaged(ch) {
		return nil, ErrNativePaginationUnsupported
	}
	return m.listDrivePage(ctx, ch, subPath, dirPath, pageSize, cursor, search)
}

// InvalidateDriveFolderCache clears cached Google Drive folder ID mappings for channelID.
func (m *Manager) InvalidateDriveFolderCache(channelID string) {
	prefix := channelID + "|"
	m.driveMu.Lock()
	for k := range m.folderIDCache {
		if strings.HasPrefix(k, prefix) {
			delete(m.folderIDCache, k)
		}
	}
	m.driveMu.Unlock()
}

func (m *Manager) getDrivePagedClient(ch *store.Channel) (*drivePagedClient, error) {
	m.driveMu.Lock()
	if existing, ok := m.driveSvcs[ch.ID]; ok {
		m.driveMu.Unlock()
		return existing, nil
	}
	m.driveMu.Unlock()

	mapper := m.getOrCreateMapper(ch)
	clientID, _ := mapper.GetPlain("client_id")
	clientSecret, _ := mapper.GetPlain("client_secret")
	rawTok, _ := mapper.GetPlain("token")
	if strings.TrimSpace(clientID) == "" || strings.TrimSpace(clientSecret) == "" || strings.TrimSpace(rawTok) == "" {
		return nil, ErrNativePaginationUnsupported
	}

	var tok oauth2.Token
	if err := json.Unmarshal([]byte(rawTok), &tok); err != nil {
		return nil, fmt.Errorf("parse drive oauth token: %w", err)
	}

	oauthCfg := &oauth2.Config{
		ClientID:     strings.TrimSpace(clientID),
		ClientSecret: strings.TrimSpace(clientSecret),
		Endpoint:     google.Endpoint,
	}
	// Use context.Background() so refreshed tokens never inherit a canceled HTTP request context.
	baseTS := oauth2.ReuseTokenSource(&tok, oauthCfg.TokenSource(context.Background(), &tok))
	pts := &persistingTokenSource{
		oauthCfg: oauthCfg,
		src:      baseTS,
		mapper:   mapper,
		last:     rawTok,
	}

	opts := []option.ClientOption{option.WithTokenSource(pts)}
	if m.driveEndpointOverride != "" {
		opts = append(opts, option.WithEndpoint(m.driveEndpointOverride))
	}
	svc, err := drive.NewService(context.Background(), opts...)
	if err != nil {
		return nil, fmt.Errorf("init google drive paged client: %w", err)
	}

	pc := &drivePagedClient{svc: svc, mapper: mapper}
	m.driveMu.Lock()
	if existing, ok := m.driveSvcs[ch.ID]; ok {
		m.driveMu.Unlock()
		return existing, nil
	}
	m.driveSvcs[ch.ID] = pc
	m.driveMu.Unlock()
	return pc, nil
}

func (m *Manager) getCachedDriveFolderID(cacheKey string) (string, bool) {
	now := time.Now()
	m.driveMu.Lock()
	defer m.driveMu.Unlock()
	ent, ok := m.folderIDCache[cacheKey]
	if !ok {
		return "", false
	}
	if now.After(ent.expiresAt) {
		delete(m.folderIDCache, cacheKey)
		return "", false
	}
	return ent.id, true
}

func (m *Manager) setCachedDriveFolderID(cacheKey, id string) {
	now := time.Now()
	m.driveMu.Lock()
	defer m.driveMu.Unlock()
	if len(m.folderIDCache) > 2048 {
		for k, v := range m.folderIDCache {
			if now.After(v.expiresAt) {
				delete(m.folderIDCache, k)
			}
		}
	}
	m.folderIDCache[cacheKey] = driveFolderCacheEntry{
		id:        id,
		expiresAt: now.Add(driveFolderCacheTTL),
	}
}

func (m *Manager) resolveDriveFolderID(ctx context.Context, svc *drive.Service, ch *store.Channel, fullDir string) (string, error) {
	rootFolderID := strings.TrimSpace(ch.Config["root_folder_id"])
	teamDrive := strings.TrimSpace(ch.Config["team_drive"])
	curID := "root"
	if rootFolderID != "" {
		curID = rootFolderID
	} else if teamDrive != "" {
		curID = teamDrive
	}

	normFull := NormalizeRelPath(fullDir)
	if normFull == "" {
		return curID, nil
	}
	cacheKey := ch.ID + "|" + normFull
	if id, ok := m.getCachedDriveFolderID(cacheKey); ok {
		return id, nil
	}

	segments := strings.Split(normFull, "/")
	walked := ""
	for _, seg := range segments {
		if seg == "" {
			continue
		}
		if walked == "" {
			walked = seg
		} else {
			walked += "/" + seg
		}
		segKey := ch.ID + "|" + walked
		if id, ok := m.getCachedDriveFolderID(segKey); ok {
			curID = id
			continue
		}

		q := fmt.Sprintf("'%s' in parents and name = '%s' and (mimeType = '%s' or mimeType = '%s') and trashed = false",
			escapeDriveQuery(curID), escapeDriveQuery(seg), driveFolderMimeType, driveShortcutMimeType)
		call := svc.Files.List().
			Q(q).
			PageSize(50).
			Fields("files(id,name,mimeType,shortcutDetails)").
			SupportsAllDrives(true).
			IncludeItemsFromAllDrives(true)
		if teamDrive != "" {
			call.DriveId(teamDrive).Corpora("drive")
		}
		if rootFolderID == "appDataFolder" {
			call.Spaces("appDataFolder")
		}

		res, err := call.Context(ctx).Do()
		if err != nil {
			return "", fmt.Errorf("resolve drive folder %q: %w", walked, err)
		}
		nextID := ""
		for _, f := range res.Files {
			if f == nil {
				continue
			}
			if f.MimeType == driveFolderMimeType && f.Id != "" {
				nextID = f.Id
				break
			}
			if f.MimeType == driveShortcutMimeType && f.ShortcutDetails != nil &&
				f.ShortcutDetails.TargetMimeType == driveFolderMimeType && f.ShortcutDetails.TargetId != "" {
				nextID = f.ShortcutDetails.TargetId
				break
			}
		}
		if nextID == "" {
			return "", ErrNotFound
		}
		curID = nextID
		m.setCachedDriveFolderID(segKey, curID)
	}
	return curID, nil
}

func (m *Manager) listDrivePage(ctx context.Context, ch *store.Channel, subPath, dirPath string, pageSize int, cursor, search string) (*PageResult, error) {
	if pageSize < 1 {
		pageSize = 50
	}
	if pageSize > 1000 {
		pageSize = 1000
	}

	pc, err := m.getDrivePagedClient(ch)
	if err != nil {
		return nil, err
	}

	normDir := NormalizeRelPath(dirPath)
	combinedSub := NormalizeRelPath(path.Join(NormalizeRelPath(subPath), normDir))
	fullDir := joinProviderRoot("drive", ch.RootPath, combinedSub)

	folderID, err := m.resolveDriveFolderID(ctx, pc.svc, ch, fullDir)
	if err != nil {
		return nil, err
	}

	q := fmt.Sprintf("'%s' in parents and trashed = false", escapeDriveQuery(folderID))
	if trimmedSearch := strings.TrimSpace(search); trimmedSearch != "" {
		q += fmt.Sprintf(" and name contains '%s'", escapeDriveQuery(trimmedSearch))
	}

	call := pc.svc.Files.List().
		Q(q).
		OrderBy("folder,name").
		PageSize(int64(pageSize)).
		Fields("nextPageToken,files(id,name,size,md5Checksum,modifiedTime,mimeType,shortcutDetails)").
		SupportsAllDrives(true).
		IncludeItemsFromAllDrives(true)
	if strings.TrimSpace(cursor) != "" {
		call.PageToken(strings.TrimSpace(cursor))
	}
	teamDrive := strings.TrimSpace(ch.Config["team_drive"])
	if teamDrive != "" {
		call.DriveId(teamDrive).Corpora("drive")
	}
	if strings.TrimSpace(ch.Config["root_folder_id"]) == "appDataFolder" {
		call.Spaces("appDataFolder")
	}

	res, err := call.Context(ctx).Do()
	if err != nil {
		return nil, fmt.Errorf("list drive page: %w", err)
	}

	entries := make([]*EntryMeta, 0, len(res.Files))
	for _, f := range res.Files {
		if f == nil || f.Name == "" {
			continue
		}
		isDir := f.MimeType == driveFolderMimeType
		size := f.Size
		name := f.Name
		if f.MimeType == driveShortcutMimeType && f.ShortcutDetails != nil && f.ShortcutDetails.TargetMimeType == driveFolderMimeType {
			isDir = true
			size = 0
		} else if !isDir {
			if ext := driveDocExportExt(f.MimeType); ext != "" && !strings.HasSuffix(strings.ToLower(name), ext) {
				name += ext
			}
		}
		var modTime time.Time
		if f.ModifiedTime != "" {
			if t, perr := time.Parse(time.RFC3339, f.ModifiedTime); perr == nil {
				modTime = t.UTC()
			}
		}
		key := name
		if normDir != "" {
			key = path.Join(normDir, name)
		}
		ct := f.MimeType
		if !isDir {
			ct = ResolveContentType(ct, name)
		}
		entries = append(entries, &EntryMeta{
			Key:          key,
			Name:         name,
			IsDir:        isDir,
			Size:         size,
			ETag:         strings.ToLower(f.Md5Checksum),
			ContentType:  ct,
			LastModified: modTime,
		})
	}

	return &PageResult{
		Entries:    entries,
		NextCursor: res.NextPageToken,
		HasMore:    res.NextPageToken != "",
		Total:      -1,
	}, nil
}

func driveDocExportExt(mimeType string) string {
	switch mimeType {
	case "application/vnd.google-apps.document":
		return ".docx"
	case "application/vnd.google-apps.spreadsheet":
		return ".xlsx"
	case "application/vnd.google-apps.presentation":
		return ".pptx"
	case "application/vnd.google-apps.drawing":
		return ".svg"
	default:
		return ""
	}
}
