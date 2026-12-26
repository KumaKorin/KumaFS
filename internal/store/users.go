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

// migrateMultiAccount upgrades existing databases idempotently without losing any data.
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
	if err := s.ensureColumn("admin_users", "passport_subject_id", "TEXT NOT NULL DEFAULT ''", "VARCHAR(191) NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := s.ensureColumn("admin_users", "passport_subject_type", "TEXT NOT NULL DEFAULT ''", "VARCHAR(32) NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := s.ensureColumn("admin_users", "passport_subject_name", "TEXT NOT NULL DEFAULT ''", "VARCHAR(191) NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := s.ensureColumn("admin_users", "token_version", "INTEGER NOT NULL DEFAULT 1", "INT NOT NULL DEFAULT 1"); err != nil {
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
	if err := s.ensureIndex("idx_admin_users_passport_subject", "admin_users", "passport_subject_id", false); err != nil {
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
	if err := row.Scan(
		&u.ID, &u.Username, &u.DisplayName, &u.PasswordHash, &u.Role, &enabled,
		&u.PassportSubjectID, &u.PassportSubjectType, &u.PassportSubjectName, &u.TokenVersion,
		&created, &updated,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if u.Role == "" {
		u.Role = "user"
	}
	if u.TokenVersion < 1 {
		u.TokenVersion = 1
	}
	u.HasPassword = u.PasswordHash != ""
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
		SELECT id, username, display_name, password_hash, role, enabled,
		       passport_subject_id, passport_subject_type, passport_subject_name, token_version,
		       created_at, updated_at
		FROM admin_users WHERE id = ?`, id)
	return scanAdminUser(row)
}

func (s *Store) GetUserByPassportSubjectID(ctx context.Context, subjectID string) (*AdminUser, error) {
	subjectID = strings.TrimSpace(subjectID)
	if subjectID == "" {
		return nil, ErrNotFound
	}
	row := s.db.QueryRowContext(ctx, `
		SELECT id, username, display_name, password_hash, role, enabled,
		       passport_subject_id, passport_subject_type, passport_subject_name, token_version,
		       created_at, updated_at
		FROM admin_users WHERE passport_subject_id = ?`, subjectID)
	return scanAdminUser(row)
}

func (s *Store) ListUsers(ctx context.Context) ([]*AdminUser, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, username, display_name, password_hash, role, enabled,
		       passport_subject_id, passport_subject_type, passport_subject_name, token_version,
		       created_at, updated_at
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
	u.PassportSubjectID = strings.TrimSpace(u.PassportSubjectID)
	u.PassportSubjectType = strings.TrimSpace(u.PassportSubjectType)
	u.PassportSubjectName = strings.TrimSpace(u.PassportSubjectName)
	if u.Role != "admin" {
		u.Role = "user"
	}
	if u.TokenVersion < 1 {
		u.TokenVersion = 1
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO admin_users (
			id, username, display_name, password_hash, role, enabled,
			passport_subject_id, passport_subject_type, passport_subject_name, token_version,
			created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		u.ID, u.Username, u.DisplayName, u.PasswordHash, u.Role, boolToInt(u.Enabled),
		u.PassportSubjectID, u.PassportSubjectType, u.PassportSubjectName, u.TokenVersion,
		now, now)
	if isUniqueErr(err) {
		return fmt.Errorf("%w: username %q already exists", ErrConflict, u.Username)
	}
	if err == nil {
		u.HasPassword = u.PasswordHash != ""
		u.CreatedAt = time.Unix(now, 0).UTC()
		u.UpdatedAt = u.CreatedAt
	}
	return err
}

func (s *Store) withMySQLNamedLock(ctx context.Context, lockName string, fn func() error) error {
	if s.driver != "mysql" {
		return fn()
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()

	var got sql.NullInt64
	if err := conn.QueryRowContext(ctx, "SELECT GET_LOCK(?, 10)", lockName).Scan(&got); err != nil {
		return err
	}
	if !got.Valid || got.Int64 != 1 {
		return errors.New("timed out acquiring database lock")
	}
	defer func() {
		relCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = conn.ExecContext(relCtx, "SELECT RELEASE_LOCK(?)", lockName)
	}()
	return fn()
}

// CreateUserAutoRole atomically creates a user under first-user-is-admin semantics:
// - When 0 accounts exist, allowRegistration is ignored and the first account becomes an enabled admin,
//   automatically claiming any unowned bootstrapped resources.
// - Once >= 1 account exists, registration must be enabled; new accounts receive role="user".
func (s *Store) CreateUserAutoRole(ctx context.Context, u *AdminUser, allowRegistration bool) (isFirst bool, err error) {
	err = s.withMySQLNamedLock(ctx, "kumafs_user_mutex", func() error {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()

		var count int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_users`).Scan(&count); err != nil {
			return err
		}
		if count == 0 {
			isFirst = true
			u.Role = "admin"
			u.Enabled = true
		} else {
			if !allowRegistration {
				return ErrRegistrationClosed
			}
			u.Role = "user"
			u.Enabled = true
		}

		u.PassportSubjectID = strings.TrimSpace(u.PassportSubjectID)
		if u.PassportSubjectID != "" {
			var exists int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_users WHERE passport_subject_id = ?`, u.PassportSubjectID).Scan(&exists); err != nil {
				return err
			}
			if exists > 0 {
				return fmt.Errorf("%w: passport account is already bound", ErrConflict)
			}
		}

		now := time.Now().Unix()
		if u.ID == "" {
			u.ID = uuid.NewString()
		}
		u.Username = strings.TrimSpace(u.Username)
		u.DisplayName = strings.TrimSpace(u.DisplayName)
		u.PassportSubjectType = strings.TrimSpace(u.PassportSubjectType)
		u.PassportSubjectName = strings.TrimSpace(u.PassportSubjectName)

		u.TokenVersion = 1
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO admin_users (
				id, username, display_name, password_hash, role, enabled,
				passport_subject_id, passport_subject_type, passport_subject_name, token_version,
				created_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			u.ID, u.Username, u.DisplayName, u.PasswordHash, u.Role, boolToInt(u.Enabled),
			u.PassportSubjectID, u.PassportSubjectType, u.PassportSubjectName, u.TokenVersion,
			now, now); err != nil {
			if isUniqueErr(err) {
				return fmt.Errorf("%w: username %q already exists", ErrConflict, u.Username)
			}
			return err
		}

		if isFirst {
			for _, tbl := range []string{"channels", "mounts", "credentials"} {
				if _, err := tx.ExecContext(ctx, fmt.Sprintf(`UPDATE %s SET owner_id = ? WHERE owner_id = ''`, tbl), u.ID); err != nil {
					return fmt.Errorf("claim bootstrapped %s: %w", tbl, err)
				}
			}
		}

		if err := tx.Commit(); err != nil {
			return err
		}
		u.HasPassword = u.PasswordHash != ""
		u.CreatedAt = time.Unix(now, 0).UTC()
		u.UpdatedAt = u.CreatedAt
		return nil
	})
	return isFirst, err
}

func (s *Store) UpdateUser(ctx context.Context, u *AdminUser) error {
	return s.withMySQLNamedLock(ctx, "kumafs_user_mutex", func() error {
		now := time.Now().Unix()
		u.Username = strings.TrimSpace(u.Username)
		u.DisplayName = strings.TrimSpace(u.DisplayName)
		if u.Role != "admin" {
			u.Role = "user"
		}

		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()

		var curUsername, curHash, curRole string
		var curEnabled, curTV int
		err = tx.QueryRowContext(ctx, `SELECT username, password_hash, role, enabled, token_version FROM admin_users WHERE id = ?`, u.ID).
			Scan(&curUsername, &curHash, &curRole, &curEnabled, &curTV)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		wasEnabledAdmin := curRole == "admin" && curEnabled != 0
		staysEnabledAdmin := u.Role == "admin" && u.Enabled
		if wasEnabledAdmin && !staysEnabledAdmin {
			var cnt int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_users WHERE role = 'admin' AND enabled = 1`).Scan(&cnt); err != nil {
				return err
			}
			if cnt <= 1 {
				return ErrLastAdmin
			}
		}
		if curTV < 1 {
			curTV = 1
		}
		nextTV := curTV
		// Revoke existing sessions whenever credentials, privilege, status, or username change.
		if curHash != u.PasswordHash || curRole != u.Role || (curEnabled != 0) != u.Enabled || curUsername != u.Username {
			nextTV = curTV + 1
		}

		res, err := tx.ExecContext(ctx, `
			UPDATE admin_users
			SET username = ?, display_name = ?, password_hash = ?, role = ?, enabled = ?, token_version = ?, updated_at = ?
			WHERE id = ?`,
			u.Username, u.DisplayName, u.PasswordHash, u.Role, boolToInt(u.Enabled), nextTV, now, u.ID)
		if isUniqueErr(err) {
			return fmt.Errorf("%w: username %q already exists", ErrConflict, u.Username)
		}
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		if err := tx.Commit(); err != nil {
			return err
		}
		u.TokenVersion = nextTV
		u.HasPassword = u.PasswordHash != ""
		u.UpdatedAt = time.Unix(now, 0).UTC()
		return nil
	})
}

// BumpUserTokenVersion increments token_version to revoke all previously issued session tokens for userID.
func (s *Store) BumpUserTokenVersion(ctx context.Context, userID string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE admin_users SET token_version = token_version + 1, updated_at = ? WHERE id = ?`,
		time.Now().Unix(), userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) BindUserPassport(ctx context.Context, userID, subjectID, subjectType, subjectName string) error {
	subjectID = strings.TrimSpace(subjectID)
	if subjectID == "" {
		return errors.New("passport subject_id is required")
	}
	return s.withMySQLNamedLock(ctx, "kumafs_user_mutex", func() error {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()

		var ownerID string
		err = tx.QueryRowContext(ctx, `SELECT id FROM admin_users WHERE passport_subject_id = ?`, subjectID).Scan(&ownerID)
		if err == nil && ownerID != userID {
			return fmt.Errorf("%w: 该 MIAOMC Passport 账号已绑定其他本地账号", ErrConflict)
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		res, err := tx.ExecContext(ctx, `
			UPDATE admin_users
			SET passport_subject_id = ?, passport_subject_type = ?, passport_subject_name = ?, updated_at = ?
			WHERE id = ?`,
			subjectID, strings.TrimSpace(subjectType), strings.TrimSpace(subjectName), time.Now().Unix(), userID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return tx.Commit()
	})
}

func (s *Store) UnbindUserPassport(ctx context.Context, userID string) error {
	res, err := s.db.ExecContext(ctx, `
		UPDATE admin_users
		SET passport_subject_id = '', passport_subject_type = '', passport_subject_name = '', updated_at = ?
		WHERE id = ?`, time.Now().Unix(), userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) UpdateUserPassportName(ctx context.Context, userID, subjectName string) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE admin_users SET passport_subject_name = ?, updated_at = ? WHERE id = ?`,
		strings.TrimSpace(subjectName), time.Now().Unix(), userID)
	return err
}

func (s *Store) DeleteUser(ctx context.Context, id string) error {
	return s.withMySQLNamedLock(ctx, "kumafs_user_mutex", func() error {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()
		var role string
		var enabled int
		if err := tx.QueryRowContext(ctx, `SELECT role, enabled FROM admin_users WHERE id = ?`, id).Scan(&role, &enabled); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if role == "admin" && enabled != 0 {
			var cnt int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_users WHERE role = 'admin' AND enabled = 1`).Scan(&cnt); err != nil {
				return err
			}
			if cnt <= 1 {
				return ErrLastAdmin
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM passport_sessions WHERE user_id = ?`, id); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM admin_users WHERE id = ?`, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return tx.Commit()
	})
}

// DeleteUserCascade removes a user and all channels, mounts, bucket CORS rules, passport sessions, and credentials they own.
// It returns the deleted channel IDs so callers can invalidate backend caches.
func (s *Store) DeleteUserCascade(ctx context.Context, id string) ([]string, error) {
	var channelIDs []string
	err := s.withMySQLNamedLock(ctx, "kumafs_user_mutex", func() error {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()

		var role string
		var enabled int
		if err := tx.QueryRowContext(ctx, `SELECT role, enabled FROM admin_users WHERE id = ?`, id).Scan(&role, &enabled); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if role == "admin" && enabled != 0 {
			var cnt int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_users WHERE role = 'admin' AND enabled = 1`).Scan(&cnt); err != nil {
				return err
			}
			if cnt <= 1 {
				return ErrLastAdmin
			}
		}

		chRows, err := tx.QueryContext(ctx, `SELECT id FROM channels WHERE owner_id = ?`, id)
		if err != nil {
			return err
		}
		for chRows.Next() {
			var cid string
			if err := chRows.Scan(&cid); err != nil {
				_ = chRows.Close()
				return err
			}
			channelIDs = append(channelIDs, cid)
		}
		if err := chRows.Err(); err != nil {
			_ = chRows.Close()
			return err
		}
		_ = chRows.Close()

		mRows, err := tx.QueryContext(ctx, `SELECT bucket FROM mounts WHERE owner_id = ?`, id)
		if err != nil {
			return err
		}
		var buckets []string
		for mRows.Next() {
			var b string
			if err := mRows.Scan(&b); err != nil {
				_ = mRows.Close()
				return err
			}
			buckets = append(buckets, b)
		}
		if err := mRows.Err(); err != nil {
			_ = mRows.Close()
			return err
		}
		_ = mRows.Close()

		if _, err := tx.ExecContext(ctx, `DELETE FROM passport_sessions WHERE user_id = ?`, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM credentials WHERE owner_id = ?`, id); err != nil {
			return err
		}
		for _, b := range buckets {
			if _, err := tx.ExecContext(ctx, `DELETE FROM bucket_cors WHERE LOWER(bucket) = LOWER(?)`, b); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM mounts WHERE owner_id = ?`, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM channels WHERE owner_id = ?`, id); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM admin_users WHERE id = ?`, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return tx.Commit()
	})
	if err != nil {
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

// --- Passport Sessions ---

func (s *Store) SavePassportSession(ctx context.Context, ps *PassportSession) error {
	now := time.Now().Unix()
	verifiedAt := ps.VerifiedAt.Unix()
	if verifiedAt <= 0 {
		verifiedAt = now
	}
	expiresAt := ps.ExpiresAt.Unix()
	if expiresAt <= 0 {
		expiresAt = now + 7*24*3600
	}
	storedToken, err := s.encryptString(ps.IntrospectToken)
	if err != nil {
		return err
	}
	if s.driver == "mysql" {
		_, err := s.db.ExecContext(ctx, `
			INSERT INTO passport_sessions (session_id, user_id, subject_id, introspect_token, verified_at, expires_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?)
			ON DUPLICATE KEY UPDATE
				user_id = VALUES(user_id), subject_id = VALUES(subject_id), introspect_token = VALUES(introspect_token),
				verified_at = VALUES(verified_at), expires_at = VALUES(expires_at), updated_at = VALUES(updated_at)`,
			ps.SessionID, ps.UserID, ps.SubjectID, storedToken, verifiedAt, expiresAt, now)
		return err
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO passport_sessions (session_id, user_id, subject_id, introspect_token, verified_at, expires_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(session_id) DO UPDATE SET
			user_id = excluded.user_id, subject_id = excluded.subject_id, introspect_token = excluded.introspect_token,
			verified_at = excluded.verified_at, expires_at = excluded.expires_at, updated_at = excluded.updated_at`,
		ps.SessionID, ps.UserID, ps.SubjectID, storedToken, verifiedAt, expiresAt, now)
	return err
}

func (s *Store) GetPassportSession(ctx context.Context, sessionID string) (*PassportSession, error) {
	var ps PassportSession
	var verified, expires, updated int64
	err := s.db.QueryRowContext(ctx, `
		SELECT session_id, user_id, subject_id, introspect_token, verified_at, expires_at, updated_at
		FROM passport_sessions WHERE session_id = ?`, sessionID).
		Scan(&ps.SessionID, &ps.UserID, &ps.SubjectID, &ps.IntrospectToken, &verified, &expires, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if ps.IntrospectToken != "" {
		plain, err := s.decryptString(ps.IntrospectToken)
		if err != nil {
			return nil, err
		}
		ps.IntrospectToken = plain
	}
	ps.VerifiedAt = time.Unix(verified, 0).UTC()
	ps.ExpiresAt = time.Unix(expires, 0).UTC()
	ps.UpdatedAt = time.Unix(updated, 0).UTC()
	return &ps, nil
}

func (s *Store) UpdatePassportSessionToken(ctx context.Context, sessionID, token string, verifiedAt, expiresAt time.Time) error {
	now := time.Now().Unix()
	v := verifiedAt.Unix()
	if v <= 0 {
		v = now
	}
	e := expiresAt.Unix()
	if e <= 0 {
		e = now + 7*24*3600
	}
	storedToken, err := s.encryptString(token)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `
		UPDATE passport_sessions
		SET introspect_token = ?, verified_at = ?, expires_at = ?, updated_at = ?
		WHERE session_id = ?`, storedToken, v, e, now, sessionID)
	return err
}

func (s *Store) TouchPassportSessionVerified(ctx context.Context, sessionID string, verifiedAt, expiresAt time.Time) error {
	now := time.Now().Unix()
	v := verifiedAt.Unix()
	if v <= 0 {
		v = now
	}
	e := expiresAt.Unix()
	if e > 0 {
		_, err := s.db.ExecContext(ctx, `
			UPDATE passport_sessions SET verified_at = ?, expires_at = ?, updated_at = ? WHERE session_id = ?`,
			v, e, now, sessionID)
		return err
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE passport_sessions SET verified_at = ?, updated_at = ? WHERE session_id = ?`,
		v, now, sessionID)
	return err
}

func (s *Store) DeletePassportSession(ctx context.Context, sessionID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM passport_sessions WHERE session_id = ?`, sessionID)
	return err
}

func (s *Store) DeletePassportSessionsByUser(ctx context.Context, userID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM passport_sessions WHERE user_id = ?`, userID)
	return err
}

// DeleteExpiredPassportSessions removes expired session rows and returns their IDs for lock-map cleanup.
func (s *Store) DeleteExpiredPassportSessions(ctx context.Context, now time.Time) ([]string, error) {
	cutoff := now.Unix()
	rows, err := s.db.QueryContext(ctx, `SELECT session_id FROM passport_sessions WHERE expires_at <= ?`, cutoff)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var sid string
		if err := rows.Scan(&sid); err != nil {
			_ = rows.Close()
			return nil, err
		}
		ids = append(ids, sid)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()

	if len(ids) == 0 {
		return nil, nil
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM passport_sessions WHERE expires_at <= ?`, cutoff); err != nil {
		return nil, err
	}
	return ids, nil
}
