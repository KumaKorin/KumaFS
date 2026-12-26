package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

// ResourceCount tracks how many resources an account owns.
type ResourceCount struct {
	Channels    int `json:"channels"`
	Mounts      int `json:"mounts"`
	Credentials int `json:"credentials"`
}

func (s *Store) hasColumn(table, column string) (bool, error) {
	if s.driver == "mysql" {
		var n int
		err := s.db.QueryRow(`
			SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS
			WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?`,
			table, column).Scan(&n)
		return n > 0, err
	}

	rows, err := s.db.Query(fmt.Sprintf(`PRAGMA table_info(%s)`, table))
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, ctype string
		var notNull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notNull, &dflt, &pk); err != nil {
			return false, err
		}
		if strings.EqualFold(name, column) {
			return true, nil
		}
	}
	return false, rows.Err()
}

func (s *Store) ensureColumn(table, column, sqliteDef, mysqlDef string) error {
	ok, err := s.hasColumn(table, column)
	if err != nil {
		return fmt.Errorf("check column %s.%s: %w", table, column, err)
	}
	if ok {
		return nil
	}
	def := sqliteDef
	if s.driver == "mysql" {
		def = mysqlDef
	}
	if _, err := s.db.Exec(fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", table, column, def)); err != nil {
		return fmt.Errorf("add column %s.%s: %w", table, column, err)
	}
	return nil
}

func (s *Store) ensureIndex(indexName, table, column string, unique bool) error {
	if s.driver == "mysql" {
		kind := "INDEX"
		if unique {
			kind = "UNIQUE INDEX"
		}
		_, err := s.db.Exec(fmt.Sprintf("CREATE %s %s ON %s (%s)", kind, indexName, table, column))
		if err != nil && !strings.Contains(err.Error(), "1061") && !strings.Contains(strings.ToLower(err.Error()), "duplicate key name") {
			return fmt.Errorf("create mysql index %s: %w", indexName, err)
		}
		return nil
	}
	kind := "INDEX"
	if unique {
		kind = "UNIQUE INDEX"
	}
	_, err := s.db.Exec(fmt.Sprintf("CREATE %s IF NOT EXISTS %s ON %s(%s)", kind, indexName, table, column))
	if err != nil {
		return fmt.Errorf("create sqlite index %s: %w", indexName, err)
	}
	return nil
}

// migrateMultiAccount upgrades existing single-admin databases idempotently without losing any data.
func (s *Store) migrateMultiAccount() error {
	if err := s.ensureColumn("admin_users", "id", "TEXT NOT NULL DEFAULT ''", "VARCHAR(64) NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := s.ensureColumn("admin_users", "display_name", "TEXT NOT NULL DEFAULT ''", "VARCHAR(191) NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := s.ensureColumn("admin_users", "role", "TEXT NOT NULL DEFAULT 'user'", "VARCHAR(32) NOT NULL DEFAULT 'user'"); err != nil {
		return err
	}
	if err := s.ensureColumn("admin_users", "enabled", "INTEGER NOT NULL DEFAULT 1", "TINYINT(1) NOT NULL DEFAULT 1"); err != nil {
		return err
	}
	if err := s.ensureColumn("admin_users", "created_at", "INTEGER NOT NULL DEFAULT 0", "BIGINT NOT NULL DEFAULT 0"); err != nil {
		return err
	}

	// Backfill legacy admin_users rows so existing admin accounts become enabled super-admins with stable UUIDs.
	rows, err := s.db.Query(`SELECT username, updated_at, created_at FROM admin_users WHERE id = ''`)
	if err != nil {
		return fmt.Errorf("query legacy admin_users: %w", err)
	}
	type legacyUser struct {
		username  string
		updatedAt int64
		createdAt int64
	}
	var legacy []legacyUser
	for rows.Next() {
		var lu legacyUser
		if err := rows.Scan(&lu.username, &lu.updatedAt, &lu.createdAt); err != nil {
			_ = rows.Close()
			return err
		}
		legacy = append(legacy, lu)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()

	now := time.Now().Unix()
	for _, lu := range legacy {
		created := lu.createdAt
		if created <= 0 {
			created = lu.updatedAt
		}
		if created <= 0 {
			created = now
		}
		if _, err := s.db.Exec(
			`UPDATE admin_users SET id = ?, role = 'admin', enabled = 1, created_at = ? WHERE username = ? AND id = ''`,
			uuid.NewString(), created, lu.username,
		); err != nil {
			return fmt.Errorf("backfill admin_users %q: %w", lu.username, err)
		}
	}

	if err := s.ensureIndex("idx_admin_users_id", "admin_users", "id", true); err != nil {
		return err
	}

	for _, tbl := range []string{"channels", "mounts", "credentials"} {
		if err := s.ensureColumn(tbl, "owner_id", "TEXT NOT NULL DEFAULT ''", "VARCHAR(64) NOT NULL DEFAULT ''"); err != nil {
			return err
		}
		if err := s.ensureIndex("idx_"+tbl+"_owner", tbl, "owner_id", false); err != nil {
			return err
		}
	}

	primaryAdminID, err := s.GetPrimaryAdminID(context.Background())
	if err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	if primaryAdminID != "" {
		for _, tbl := range []string{"channels", "mounts", "credentials"} {
			if _, err := s.db.Exec(fmt.Sprintf(`UPDATE %s SET owner_id = ? WHERE owner_id = ''`, tbl), primaryAdminID); err != nil {
				return fmt.Errorf("backfill %s.owner_id: %w", tbl, err)
			}
		}
	}
	return nil
}

func scanAdminUser(row rowScanner) (*AdminUser, error) {
	var u AdminUser
	var enabled int
	var created, updated int64
	if err := row.Scan(&u.ID, &u.Username, &u.DisplayName, &u.PasswordHash, &u.Role, &enabled, &created, &updated); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if u.Role == "" {
		u.Role = "user"
	}
	u.Enabled = enabled != 0
	if created <= 0 {
		created = updated
	}
	u.CreatedAt = time.Unix(created, 0).UTC()
	u.UpdatedAt = time.Unix(updated, 0).UTC()
	return &u, nil
}

func (s *Store) GetPrimaryAdminID(ctx context.Context) (string, error) {
	var id string
	err := s.db.QueryRowContext(ctx, `
		SELECT id FROM admin_users
		WHERE role = 'admin' AND enabled = 1 AND id <> ''
		ORDER BY created_at ASC, updated_at ASC
		LIMIT 1`).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return id, err
}

func (s *Store) GetUserByID(ctx context.Context, id string) (*AdminUser, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, username, display_name, password_hash, role, enabled, created_at, updated_at
		FROM admin_users WHERE id = ?`, id)
	return scanAdminUser(row)
}

func (s *Store) ListUsers(ctx context.Context) ([]*AdminUser, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, username, display_name, password_hash, role, enabled, created_at, updated_at
		FROM admin_users ORDER BY created_at ASC, username ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*AdminUser
	for rows.Next() {
		u, err := scanAdminUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) CreateUser(ctx context.Context, u *AdminUser) error {
	now := time.Now().Unix()
	if u.ID == "" {
		u.ID = uuid.NewString()
	}
	u.Username = strings.TrimSpace(u.Username)
	u.DisplayName = strings.TrimSpace(u.DisplayName)
	if u.Role != "admin" {
		u.Role = "user"
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO admin_users (id, username, display_name, password_hash, role, enabled, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		u.ID, u.Username, u.DisplayName, u.PasswordHash, u.Role, boolToInt(u.Enabled), now, now)
	if isUniqueErr(err) {
		return fmt.Errorf("%w: username %q already exists", ErrConflict, u.Username)
	}
	if err == nil {
		u.CreatedAt = time.Unix(now, 0).UTC()
		u.UpdatedAt = u.CreatedAt
	}
	return err
}

func (s *Store) UpdateUser(ctx context.Context, u *AdminUser) error {
	now := time.Now().Unix()
	u.Username = strings.TrimSpace(u.Username)
	u.DisplayName = strings.TrimSpace(u.DisplayName)
	if u.Role != "admin" {
		u.Role = "user"
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE admin_users
		SET username = ?, display_name = ?, password_hash = ?, role = ?, enabled = ?, updated_at = ?
		WHERE id = ?`,
		u.Username, u.DisplayName, u.PasswordHash, u.Role, boolToInt(u.Enabled), now, u.ID)
	if isUniqueErr(err) {
		return fmt.Errorf("%w: username %q already exists", ErrConflict, u.Username)
	}
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	u.UpdatedAt = time.Unix(now, 0).UTC()
	return nil
}

func (s *Store) DeleteUser(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM admin_users WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteUserCascade removes a user and all channels, mounts, bucket CORS rules, and credentials they own.
// It returns the deleted channel IDs so callers can invalidate backend caches.
func (s *Store) DeleteUserCascade(ctx context.Context, id string) ([]string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	// Collect owned channel IDs for cache invalidation
	chRows, err := tx.QueryContext(ctx, `SELECT id FROM channels WHERE owner_id = ?`, id)
	if err != nil {
		return nil, err
	}
	var channelIDs []string
	for chRows.Next() {
		var cid string
		if err := chRows.Scan(&cid); err != nil {
			_ = chRows.Close()
			return nil, err
		}
		channelIDs = append(channelIDs, cid)
	}
	_ = chRows.Close()

	// Collect owned mount bucket names to remove bucket_cors entries
	mRows, err := tx.QueryContext(ctx, `SELECT bucket FROM mounts WHERE owner_id = ?`, id)
	if err != nil {
		return nil, err
	}
	var buckets []string
	for mRows.Next() {
		var b string
		if err := mRows.Scan(&b); err != nil {
			_ = mRows.Close()
			return nil, err
		}
		buckets = append(buckets, b)
	}
	_ = mRows.Close()

	if _, err := tx.ExecContext(ctx, `DELETE FROM credentials WHERE owner_id = ?`, id); err != nil {
		return nil, err
	}
	for _, b := range buckets {
		if _, err := tx.ExecContext(ctx, `DELETE FROM bucket_cors WHERE LOWER(bucket) = LOWER(?)`, b); err != nil {
			return nil, err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM mounts WHERE owner_id = ?`, id); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM channels WHERE owner_id = ?`, id); err != nil {
		return nil, err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM admin_users WHERE id = ?`, id)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return channelIDs, nil
}

func (s *Store) CountEnabledAdmins(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_users WHERE role = 'admin' AND enabled = 1`).Scan(&n)
	return n, err
}

func (s *Store) UserResourceCounts(ctx context.Context) (map[string]ResourceCount, error) {
	counts := map[string]ResourceCount{}

	scanTable := func(table string, apply func(*ResourceCount, int)) error {
		rows, err := s.db.QueryContext(ctx, fmt.Sprintf(`SELECT owner_id, COUNT(*) FROM %s GROUP BY owner_id`, table))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var ownerID string
			var n int
			if err := rows.Scan(&ownerID, &n); err != nil {
				return err
			}
			rc := counts[ownerID]
			apply(&rc, n)
			counts[ownerID] = rc
		}
		return rows.Err()
	}

	if err := scanTable("channels", func(rc *ResourceCount, n int) { rc.Channels = n }); err != nil {
		return nil, err
	}
	if err := scanTable("mounts", func(rc *ResourceCount, n int) { rc.Mounts = n }); err != nil {
		return nil, err
	}
	if err := scanTable("credentials", func(rc *ResourceCount, n int) { rc.Credentials = n }); err != nil {
		return nil, err
	}
	return counts, nil
}
