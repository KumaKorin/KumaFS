package store

import (
	"context"
	"crypto/cipher"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "github.com/go-sql-driver/mysql"
	"github.com/google/uuid"
	_ "modernc.org/sqlite"
)

var (
	ErrNotFound           = errors.New("not found")
	ErrConflict           = errors.New("conflict")
	ErrRegistrationClosed = errors.New("registration closed")
	ErrLastAdmin          = errors.New("cannot remove or demote last enabled admin")
)

// Channel represents a configured backend storage provider (backed by rclone).
type Channel struct {
	ID        string            `json:"id"`
	OwnerID   string            `json:"owner_id"`
	Name      string            `json:"name"`
	Provider  string            `json:"provider"`
	RootPath  string            `json:"root_path"`
	Config    map[string]string `json:"config"`
	Enabled   bool              `json:"enabled"`
	Status    string            `json:"status"`
	StatusMsg string            `json:"status_msg"`
	CreatedAt time.Time         `json:"created_at"`
	UpdatedAt time.Time         `json:"updated_at"`
}

// Mount binds a virtual bucket name (S3 / WebDAV / SFTP) to a Channel + sub-path.
type Mount struct {
	ID          string    `json:"id"`
	OwnerID     string    `json:"owner_id"`
	Bucket      string    `json:"bucket"`
	ChannelID   string    `json:"channel_id"`
	SubPath     string    `json:"sub_path"`
	ReadOnly    bool      `json:"read_only"`
	AutoCreate  bool      `json:"auto_create"`
	Enabled     bool      `json:"enabled"`
	Description string    `json:"description"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// BucketRule defines RBAC access control on a bucket/prefix.
type BucketRule struct {
	Bucket string `json:"bucket"`           // "*" matches all mounted buckets
	Prefix string `json:"prefix,omitempty"` // optional key prefix restriction
	Access string `json:"access"`           // "read" or "readwrite"
}

// Credential represents a multi-protocol API/user credential.
type Credential struct {
	ID            string       `json:"id"`
	OwnerID       string       `json:"owner_id"`
	Name          string       `json:"name"`
	AccessKey     string       `json:"access_key"`
	SecretKey     string       `json:"secret_key"`
	Protocols     []string     `json:"protocols"` // "s3", "webdav", "sftp"
	Permissions   []BucketRule `json:"permissions"`
	SSHPublicKeys string       `json:"ssh_public_keys"`
	Enabled       bool         `json:"enabled"`
	LastUsedAt    time.Time    `json:"last_used_at"`
	CreatedAt     time.Time    `json:"created_at"`
	UpdatedAt     time.Time    `json:"updated_at"`
}

// UploadRecord represents an active S3 multipart upload session.
type UploadRecord struct {
	UploadID        string    `json:"upload_id"`
	Bucket          string    `json:"bucket"`
	ObjectKey       string    `json:"object_key"`
	ContentType     string    `json:"content_type"`
	NextPartToFlush int       `json:"next_part_to_flush"`
	FlushedBytes    int64     `json:"flushed_bytes"`
	Status          string    `json:"status"` // active, completing, aborted
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// PartRecord represents one uploaded S3 multipart part.
type PartRecord struct {
	UploadID   string    `json:"upload_id"`
	PartNumber int       `json:"part_number"`
	Size       int64     `json:"size"`
	ETag       string    `json:"etag"`
	State      string    `json:"state"` // received, flushed
	TempPath   string    `json:"temp_path"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// AuditLog records one protocol or control-plane event for observability.
type AuditLog struct {
	ID          int64     `json:"id"`
	Timestamp   time.Time `json:"ts"`
	Protocol    string    `json:"protocol"` // "s3", "webdav", "sftp", "admin"
	Action      string    `json:"action"`
	Principal   string    `json:"principal"`
	Bucket      string    `json:"bucket"`
	ObjectKey   string    `json:"object_key"`
	Bytes       int64     `json:"bytes"`
	StatusCode  int       `json:"status_code"`
	DurationMs  int64     `json:"duration_ms"`
	RemoteAddr  string    `json:"remote_addr"`
	VirtualHost bool      `json:"virtual_host"`
	ErrorMsg    string    `json:"error_msg,omitempty"`
}

// AdminUser stores a console account (role: "admin" | "user"), supporting local password and/or MIAOMC Passport SSO.
type AdminUser struct {
	ID                  string    `json:"id"`
	Username            string    `json:"username"`
	DisplayName         string    `json:"display_name"`
	PasswordHash        string    `json:"-"`
	HasPassword         bool      `json:"has_password"`
	Role                string    `json:"role"` // "admin" | "user"
	Enabled             bool      `json:"enabled"`
	PassportSubjectID   string    `json:"passport_subject_id,omitempty"`
	PassportSubjectType string    `json:"passport_subject_type,omitempty"`
	PassportSubjectName string    `json:"passport_subject_name,omitempty"`
	TokenVersion        int       `json:"-"`
	CreatedAt           time.Time `json:"created_at"`
	UpdatedAt           time.Time `json:"updated_at"`
}

// PassportSession stores the server-side mapping between a KumaFS session ID and MIAOMC Passport introspect_token.
type PassportSession struct {
	SessionID       string    `json:"session_id"`
	UserID          string    `json:"user_id"`
	SubjectID       string    `json:"subject_id"`
	IntrospectToken string    `json:"-"`
	VerifiedAt      time.Time `json:"verified_at"`
	ExpiresAt       time.Time `json:"expires_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// Store wraps SQLite (default) or MySQL persistence for all KumaFS metadata and audit logs.
type Store struct {
	db       *sql.DB
	driver   string // "sqlite" | "mysql"
	cipherMu sync.RWMutex
	cipher   cipher.AEAD
}

// Open opens a SQLite database at dbPath (convenience wrapper).
func Open(dbPath string) (*Store, error) {
	return OpenWithConfig("sqlite", "", dbPath, 1, 1)
}

// OpenWithConfig opens either SQLite or MySQL using pure-Go drivers.
func OpenWithConfig(driver, dsn, sqlitePath string, maxOpen, maxIdle int) (*Store, error) {
	driver = strings.ToLower(strings.TrimSpace(driver))
	if driver == "" {
		driver = "sqlite"
	}

	var db *sql.DB
	var err error

	switch driver {
	case "sqlite":
		if err = os.MkdirAll(filepath.Dir(sqlitePath), 0o755); err != nil {
			return nil, fmt.Errorf("create db dir: %w", err)
		}
		sqliteDSN := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(ON)", filepath.ToSlash(sqlitePath))
		db, err = sql.Open("sqlite", sqliteDSN)
		if err != nil {
			return nil, fmt.Errorf("open sqlite: %w", err)
		}
		db.SetMaxOpenConns(1)
		db.SetMaxIdleConns(1)

	case "mysql":
		if strings.TrimSpace(dsn) == "" {
			return nil, errors.New("mysql dsn is required")
		}
		db, err = sql.Open("mysql", dsn)
		if err != nil {
			return nil, fmt.Errorf("open mysql: %w", err)
		}
		if maxOpen < 1 {
			maxOpen = 25
		}
		if maxIdle < 0 {
			maxIdle = 10
		}
		db.SetMaxOpenConns(maxOpen)
		db.SetMaxIdleConns(maxIdle)
		db.SetConnMaxLifetime(5 * time.Minute)
		pingCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err = db.PingContext(pingCtx); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("ping mysql: %w", err)
		}

	default:
		return nil, fmt.Errorf("unsupported database driver %q (expected sqlite or mysql)", driver)
	}

	s := &Store{db: db, driver: driver}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Driver() string { return s.driver }

func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Store) migrate() error {
	var err error
	if s.driver == "mysql" {
		err = s.migrateMySQL()
	} else {
		err = s.migrateSQLite()
	}
	if err != nil {
		return err
	}
	return s.migrateMultiAccount()
}

func (s *Store) migrateSQLite() error {
	schema := `
CREATE TABLE IF NOT EXISTS settings (
	key        TEXT PRIMARY KEY,
	value      TEXT NOT NULL,
	updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_users (
	username      TEXT PRIMARY KEY,
	password_hash TEXT NOT NULL,
	updated_at    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS passport_sessions (
	session_id       TEXT PRIMARY KEY,
	user_id          TEXT NOT NULL,
	subject_id       TEXT NOT NULL,
	introspect_token TEXT NOT NULL,
	verified_at      INTEGER NOT NULL,
	expires_at       INTEGER NOT NULL,
	updated_at       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_passport_sessions_user ON passport_sessions(user_id);

CREATE TABLE IF NOT EXISTS channels (
	id          TEXT PRIMARY KEY,
	name        TEXT UNIQUE NOT NULL,
	provider    TEXT NOT NULL,
	root_path   TEXT NOT NULL DEFAULT '',
	config_json TEXT NOT NULL DEFAULT '{}',
	enabled     INTEGER NOT NULL DEFAULT 1,
	status      TEXT NOT NULL DEFAULT 'unknown',
	status_msg  TEXT NOT NULL DEFAULT '',
	created_at  INTEGER NOT NULL,
	updated_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS mounts (
	id          TEXT PRIMARY KEY,
	bucket      TEXT UNIQUE NOT NULL,
	channel_id  TEXT NOT NULL,
	sub_path    TEXT NOT NULL DEFAULT '',
	read_only   INTEGER NOT NULL DEFAULT 0,
	auto_create INTEGER NOT NULL DEFAULT 1,
	enabled     INTEGER NOT NULL DEFAULT 1,
	description TEXT NOT NULL DEFAULT '',
	created_at  INTEGER NOT NULL,
	updated_at  INTEGER NOT NULL,
	FOREIGN KEY(channel_id) REFERENCES channels(id)
);

CREATE TABLE IF NOT EXISTS credentials (
	id               TEXT PRIMARY KEY,
	name             TEXT NOT NULL,
	access_key       TEXT UNIQUE NOT NULL,
	secret_key       TEXT NOT NULL,
	protocols_json   TEXT NOT NULL DEFAULT '["s3"]',
	permissions_json TEXT NOT NULL DEFAULT '[]',
	ssh_public_keys  TEXT NOT NULL DEFAULT '',
	enabled          INTEGER NOT NULL DEFAULT 1,
	last_used_at     INTEGER NOT NULL DEFAULT 0,
	created_at       INTEGER NOT NULL,
	updated_at       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS uploads (
	upload_id          TEXT PRIMARY KEY,
	bucket             TEXT NOT NULL,
	object_key         TEXT NOT NULL,
	content_type       TEXT NOT NULL,
	next_part_to_flush INTEGER NOT NULL DEFAULT 1,
	flushed_bytes      INTEGER NOT NULL DEFAULT 0,
	status             TEXT NOT NULL DEFAULT 'active',
	created_at         INTEGER NOT NULL,
	updated_at         INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_uploads_bucket_key ON uploads(bucket, object_key);
CREATE INDEX IF NOT EXISTS idx_uploads_status ON uploads(status);

CREATE TABLE IF NOT EXISTS upload_parts (
	upload_id   TEXT NOT NULL,
	part_number INTEGER NOT NULL,
	size        INTEGER NOT NULL,
	etag        TEXT NOT NULL,
	state       TEXT NOT NULL,
	temp_path   TEXT NOT NULL,
	updated_at  INTEGER NOT NULL,
	PRIMARY KEY (upload_id, part_number),
	FOREIGN KEY (upload_id) REFERENCES uploads(upload_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS bucket_cors (
	bucket     TEXT PRIMARY KEY,
	cors_xml   TEXT NOT NULL,
	updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
	id           INTEGER PRIMARY KEY AUTOINCREMENT,
	ts           INTEGER NOT NULL,
	protocol     TEXT NOT NULL,
	action       TEXT NOT NULL,
	principal    TEXT NOT NULL,
	bucket       TEXT NOT NULL,
	object_key   TEXT NOT NULL,
	bytes        INTEGER NOT NULL DEFAULT 0,
	status_code  INTEGER NOT NULL DEFAULT 200,
	duration_ms  INTEGER NOT NULL DEFAULT 0,
	remote_addr  TEXT NOT NULL DEFAULT '',
	virtual_host INTEGER NOT NULL DEFAULT 0,
	error_msg    TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_ts ON audit_logs(ts DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_proto ON audit_logs(protocol);
`
	if _, err := s.db.Exec(schema); err != nil {
		return fmt.Errorf("migrate sqlite schema: %w", err)
	}
	return nil
}

func (s *Store) migrateMySQL() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS settings (
			` + "`key`" + ` VARCHAR(191) NOT NULL PRIMARY KEY,
			value LONGTEXT NOT NULL,
			updated_at BIGINT NOT NULL
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

		`CREATE TABLE IF NOT EXISTS admin_users (
			username VARCHAR(191) NOT NULL PRIMARY KEY,
			password_hash VARCHAR(255) NOT NULL,
			updated_at BIGINT NOT NULL
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

		`CREATE TABLE IF NOT EXISTS passport_sessions (
			session_id VARCHAR(128) NOT NULL PRIMARY KEY,
			user_id VARCHAR(64) NOT NULL,
			subject_id VARCHAR(191) NOT NULL,
			introspect_token TEXT NOT NULL,
			verified_at BIGINT NOT NULL,
			expires_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL,
			INDEX idx_passport_sessions_user (user_id)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

		`CREATE TABLE IF NOT EXISTS channels (
			id VARCHAR(64) NOT NULL PRIMARY KEY,
			name VARCHAR(128) NOT NULL UNIQUE,
			provider VARCHAR(64) NOT NULL,
			root_path TEXT NOT NULL,
			config_json LONGTEXT NOT NULL,
			enabled TINYINT(1) NOT NULL DEFAULT 1,
			status VARCHAR(32) NOT NULL DEFAULT 'unknown',
			status_msg TEXT NOT NULL,
			created_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

		`CREATE TABLE IF NOT EXISTS mounts (
			id VARCHAR(64) NOT NULL PRIMARY KEY,
			bucket VARCHAR(191) NOT NULL UNIQUE,
			channel_id VARCHAR(64) NOT NULL,
			sub_path TEXT NOT NULL,
			read_only TINYINT(1) NOT NULL DEFAULT 0,
			auto_create TINYINT(1) NOT NULL DEFAULT 1,
			enabled TINYINT(1) NOT NULL DEFAULT 1,
			description TEXT NOT NULL,
			created_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL,
			INDEX idx_mounts_channel (channel_id),
			FOREIGN KEY (channel_id) REFERENCES channels(id)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

		`CREATE TABLE IF NOT EXISTS credentials (
			id VARCHAR(64) NOT NULL PRIMARY KEY,
			name VARCHAR(191) NOT NULL,
			access_key VARCHAR(191) NOT NULL UNIQUE,
			secret_key TEXT NOT NULL,
			protocols_json TEXT NOT NULL,
			permissions_json LONGTEXT NOT NULL,
			ssh_public_keys LONGTEXT NOT NULL,
			enabled TINYINT(1) NOT NULL DEFAULT 1,
			last_used_at BIGINT NOT NULL DEFAULT 0,
			created_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

		`CREATE TABLE IF NOT EXISTS uploads (
			upload_id VARCHAR(64) NOT NULL PRIMARY KEY,
			bucket VARCHAR(191) NOT NULL,
			object_key VARCHAR(512) NOT NULL,
			content_type VARCHAR(255) NOT NULL,
			next_part_to_flush INT NOT NULL DEFAULT 1,
			flushed_bytes BIGINT NOT NULL DEFAULT 0,
			status VARCHAR(32) NOT NULL DEFAULT 'active',
			created_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL,
			INDEX idx_uploads_bucket (bucket),
			INDEX idx_uploads_status (status)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

		`CREATE TABLE IF NOT EXISTS upload_parts (
			upload_id VARCHAR(64) NOT NULL,
			part_number INT NOT NULL,
			size BIGINT NOT NULL,
			etag VARCHAR(128) NOT NULL,
			state VARCHAR(32) NOT NULL,
			temp_path TEXT NOT NULL,
			updated_at BIGINT NOT NULL,
			PRIMARY KEY (upload_id, part_number),
			FOREIGN KEY (upload_id) REFERENCES uploads(upload_id) ON DELETE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

		`CREATE TABLE IF NOT EXISTS bucket_cors (
			bucket VARCHAR(191) NOT NULL PRIMARY KEY,
			cors_xml LONGTEXT NOT NULL,
			updated_at BIGINT NOT NULL
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

		`CREATE TABLE IF NOT EXISTS audit_logs (
			id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
			ts BIGINT NOT NULL,
			protocol VARCHAR(32) NOT NULL,
			action VARCHAR(64) NOT NULL,
			principal VARCHAR(191) NOT NULL,
			bucket VARCHAR(191) NOT NULL,
			object_key TEXT NOT NULL,
			bytes BIGINT NOT NULL DEFAULT 0,
			status_code INT NOT NULL DEFAULT 200,
			duration_ms BIGINT NOT NULL DEFAULT 0,
			remote_addr VARCHAR(128) NOT NULL DEFAULT '',
			virtual_host TINYINT(1) NOT NULL DEFAULT 0,
			error_msg TEXT NOT NULL,
			INDEX idx_audit_logs_ts (ts),
			INDEX idx_audit_logs_proto (protocol)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
	}
	for _, stmt := range stmts {
		if _, err := s.db.Exec(stmt); err != nil {
			return fmt.Errorf("migrate mysql schema: %w", err)
		}
	}
	return nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func isUniqueErr(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "UNIQUE constraint failed") ||
		strings.Contains(msg, "PRIMARY KEY") ||
		strings.Contains(msg, "Error 1062") ||
		strings.Contains(msg, "Duplicate entry")
}

// --- Settings ---

func (s *Store) GetSetting(ctx context.Context, key string) (string, error) {
	var val string
	err := s.db.QueryRowContext(ctx, "SELECT value FROM settings WHERE `key` = ?", key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if encryptedSettingKeys[key] || isEncrypted(val) {
		return s.decryptString(val)
	}
	return val, nil
}

func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	now := time.Now().Unix()
	stored := value
	if encryptedSettingKeys[key] && value != "" {
		var err error
		stored, err = s.encryptString(value)
		if err != nil {
			return err
		}
	}
	if s.driver == "mysql" {
		_, err := s.db.ExecContext(ctx,
			"INSERT INTO settings (`key`, value, updated_at) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value), updated_at = VALUES(updated_at)",
			key, stored, now)
		return err
	}
	_, err := s.db.ExecContext(ctx,
		"INSERT INTO settings (`key`, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(`key`) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
		key, stored, now)
	return err
}

// --- Admin Users ---

func (s *Store) CountAdminUsers(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_users`).Scan(&n)
	return n, err
}

func (s *Store) GetAdminUser(ctx context.Context, username string) (*AdminUser, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, username, display_name, password_hash, role, enabled,
		       passport_subject_id, passport_subject_type, passport_subject_name, token_version,
		       created_at, updated_at
		FROM admin_users WHERE username = ?`, username)
	return scanAdminUser(row)
}

func (s *Store) UpsertAdminUser(ctx context.Context, username, passwordHash string) error {
	now := time.Now().Unix()
	newID := uuid.NewString()
	if s.driver == "mysql" {
		_, err := s.db.ExecContext(ctx, `
			INSERT INTO admin_users (id, username, display_name, password_hash, role, enabled, token_version, created_at, updated_at)
			VALUES (?, ?, '', ?, 'admin', 1, 1, ?, ?)
			ON DUPLICATE KEY UPDATE password_hash = VALUES(password_hash), role = 'admin', enabled = 1, token_version = token_version + 1, updated_at = VALUES(updated_at)`,
			newID, username, passwordHash, now, now)
		return err
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO admin_users (id, username, display_name, password_hash, role, enabled, token_version, created_at, updated_at)
		VALUES (?, ?, '', ?, 'admin', 1, 1, ?, ?)
		ON CONFLICT(username) DO UPDATE SET password_hash = excluded.password_hash, role = 'admin', enabled = 1, token_version = token_version + 1, updated_at = excluded.updated_at`,
		newID, username, passwordHash, now, now)
	return err
}

// RenameAdminUser atomically updates an admin's username and/or password hash and revokes existing sessions.
func (s *Store) RenameAdminUser(ctx context.Context, oldUsername, newUsername, passwordHash string) error {
	oldUsername = strings.TrimSpace(oldUsername)
	newUsername = strings.TrimSpace(newUsername)
	if newUsername == "" {
		return errors.New("new username cannot be empty")
	}
	now := time.Now().Unix()
	if oldUsername == newUsername {
		res, err := s.db.ExecContext(ctx, `UPDATE admin_users SET password_hash = ?, token_version = token_version + 1, updated_at = ? WHERE username = ?`,
			passwordHash, now, oldUsername)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_users WHERE username = ?`, newUsername).Scan(&exists); err != nil {
		return err
	}
	if exists > 0 {
		return fmt.Errorf("%w: username %q already exists", ErrConflict, newUsername)
	}
	res, err := tx.ExecContext(ctx, `UPDATE admin_users SET username = ?, password_hash = ?, token_version = token_version + 1, updated_at = ? WHERE username = ?`,
		newUsername, passwordHash, now, oldUsername)
	if err != nil {
		if isUniqueErr(err) {
			return fmt.Errorf("%w: username %q already exists", ErrConflict, newUsername)
		}
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return tx.Commit()
}

// --- Channels ---

func (s *Store) CreateChannel(ctx context.Context, ch *Channel) error {
	now := time.Now().Unix()
	if ch.Config == nil {
		ch.Config = map[string]string{}
	}
	cfgJSON, err := json.Marshal(ch.Config)
	if err != nil {
		return err
	}
	storedCfg, err := s.encryptString(string(cfgJSON))
	if err != nil {
		return err
	}
	if ch.Status == "" {
		ch.Status = "unknown"
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO channels (id, owner_id, name, provider, root_path, config_json, enabled, status, status_msg, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ch.ID, ch.OwnerID, ch.Name, ch.Provider, ch.RootPath, storedCfg, boolToInt(ch.Enabled), ch.Status, ch.StatusMsg, now, now)
	if isUniqueErr(err) {
		return fmt.Errorf("%w: channel name %q already exists", ErrConflict, ch.Name)
	}
	if err == nil {
		ch.CreatedAt = time.Unix(now, 0).UTC()
		ch.UpdatedAt = ch.CreatedAt
	}
	return err
}

func (s *Store) UpdateChannel(ctx context.Context, ch *Channel) error {
	now := time.Now().Unix()
	if ch.Config == nil {
		ch.Config = map[string]string{}
	}
	cfgJSON, err := json.Marshal(ch.Config)
	if err != nil {
		return err
	}
	storedCfg, err := s.encryptString(string(cfgJSON))
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE channels SET owner_id = ?, name = ?, provider = ?, root_path = ?, config_json = ?, enabled = ?, status = ?, status_msg = ?, updated_at = ?
		WHERE id = ?`,
		ch.OwnerID, ch.Name, ch.Provider, ch.RootPath, storedCfg, boolToInt(ch.Enabled), ch.Status, ch.StatusMsg, now, ch.ID)
	if isUniqueErr(err) {
		return fmt.Errorf("%w: channel name %q already exists", ErrConflict, ch.Name)
	}
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	ch.UpdatedAt = time.Unix(now, 0).UTC()
	return nil
}

func (s *Store) UpdateChannelStatus(ctx context.Context, id, status, statusMsg string) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE channels SET status = ?, status_msg = ?, updated_at = ? WHERE id = ?`,
		status, statusMsg, time.Now().Unix(), id)
	return err
}

func (s *Store) UpdateChannelConfigKey(ctx context.Context, id, key, value string) error {
	return s.withMySQLNamedLock(ctx, "kumafs_channel_cfg_"+id, func() error {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()

		var rawCfg string
		if err := tx.QueryRowContext(ctx, `SELECT config_json FROM channels WHERE id = ?`, id).Scan(&rawCfg); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		cfgMap := map[string]string{}
		if rawCfg != "" {
			plain, err := s.decryptString(rawCfg)
			if err != nil {
				return err
			}
			_ = json.Unmarshal([]byte(plain), &cfgMap)
		}
		cfgMap[key] = value
		cfgJSON, err := json.Marshal(cfgMap)
		if err != nil {
			return err
		}
		storedCfg, err := s.encryptString(string(cfgJSON))
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE channels SET config_json = ?, updated_at = ? WHERE id = ?`,
			storedCfg, time.Now().Unix(), id); err != nil {
			return err
		}
		return tx.Commit()
	})
}

func (s *Store) DeleteChannel(ctx context.Context, id string) error {
	var mountCount int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM mounts WHERE channel_id = ?`, id).Scan(&mountCount); err != nil {
		return err
	}
	if mountCount > 0 {
		return fmt.Errorf("%w: channel still referenced by %d mount(s)", ErrConflict, mountCount)
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM channels WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) GetChannel(ctx context.Context, id string) (*Channel, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, owner_id, name, provider, root_path, config_json, enabled, status, status_msg, created_at, updated_at
		FROM channels WHERE id = ?`, id)
	return s.scanChannel(row)
}

func (s *Store) GetChannelByName(ctx context.Context, name string) (*Channel, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, owner_id, name, provider, root_path, config_json, enabled, status, status_msg, created_at, updated_at
		FROM channels WHERE name = ?`, name)
	return s.scanChannel(row)
}

func (s *Store) ListChannels(ctx context.Context) ([]*Channel, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, owner_id, name, provider, root_path, config_json, enabled, status, status_msg, created_at, updated_at
		FROM channels ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Channel
	for rows.Next() {
		ch, err := s.scanChannel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, ch)
	}
	return out, rows.Err()
}

func (s *Store) ListChannelsByOwner(ctx context.Context, ownerID string) ([]*Channel, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, owner_id, name, provider, root_path, config_json, enabled, status, status_msg, created_at, updated_at
		FROM channels WHERE owner_id = ? ORDER BY created_at ASC`, ownerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Channel
	for rows.Next() {
		ch, err := s.scanChannel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, ch)
	}
	return out, rows.Err()
}

func (s *Store) CountChannels(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM channels`).Scan(&n)
	return n, err
}

func (s *Store) scanChannel(row rowScanner) (*Channel, error) {
	var ch Channel
	var cfgJSON string
	var enabled int
	var created, updated int64
	if err := row.Scan(&ch.ID, &ch.OwnerID, &ch.Name, &ch.Provider, &ch.RootPath, &cfgJSON, &enabled, &ch.Status, &ch.StatusMsg, &created, &updated); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	ch.Enabled = enabled != 0
	ch.Config = map[string]string{}
	if cfgJSON != "" {
		plain, err := s.decryptString(cfgJSON)
		if err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(plain), &ch.Config)
	}
	ch.CreatedAt = time.Unix(created, 0).UTC()
	ch.UpdatedAt = time.Unix(updated, 0).UTC()
	return &ch, nil
}

// --- Mounts ---

func (s *Store) CreateMount(ctx context.Context, m *Mount) error {
	now := time.Now().Unix()
	m.Bucket = strings.ToLower(strings.TrimSpace(m.Bucket))
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO mounts (id, owner_id, bucket, channel_id, sub_path, read_only, auto_create, enabled, description, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		m.ID, m.OwnerID, m.Bucket, m.ChannelID, m.SubPath, boolToInt(m.ReadOnly), boolToInt(m.AutoCreate), boolToInt(m.Enabled), m.Description, now, now)
	if isUniqueErr(err) {
		return fmt.Errorf("%w: bucket %q already exists", ErrConflict, m.Bucket)
	}
	if err == nil {
		m.CreatedAt = time.Unix(now, 0).UTC()
		m.UpdatedAt = m.CreatedAt
	}
	return err
}

func (s *Store) UpdateMount(ctx context.Context, m *Mount) error {
	now := time.Now().Unix()
	m.Bucket = strings.ToLower(strings.TrimSpace(m.Bucket))
	res, err := s.db.ExecContext(ctx, `
		UPDATE mounts SET owner_id = ?, bucket = ?, channel_id = ?, sub_path = ?, read_only = ?, auto_create = ?, enabled = ?, description = ?, updated_at = ?
		WHERE id = ?`,
		m.OwnerID, m.Bucket, m.ChannelID, m.SubPath, boolToInt(m.ReadOnly), boolToInt(m.AutoCreate), boolToInt(m.Enabled), m.Description, now, m.ID)
	if isUniqueErr(err) {
		return fmt.Errorf("%w: bucket %q already exists", ErrConflict, m.Bucket)
	}
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	m.UpdatedAt = time.Unix(now, 0).UTC()
	return nil
}

func (s *Store) DeleteMount(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM mounts WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) GetMount(ctx context.Context, id string) (*Mount, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, owner_id, bucket, channel_id, sub_path, read_only, auto_create, enabled, description, created_at, updated_at
		FROM mounts WHERE id = ?`, id)
	return scanMount(row)
}

func (s *Store) GetMountByBucket(ctx context.Context, bucket string) (*Mount, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, owner_id, bucket, channel_id, sub_path, read_only, auto_create, enabled, description, created_at, updated_at
		FROM mounts WHERE LOWER(bucket) = LOWER(?)`, bucket)
	return scanMount(row)
}

func (s *Store) ListMounts(ctx context.Context) ([]*Mount, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, owner_id, bucket, channel_id, sub_path, read_only, auto_create, enabled, description, created_at, updated_at
		FROM mounts ORDER BY bucket ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Mount
	for rows.Next() {
		m, err := scanMount(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *Store) ListMountsByOwner(ctx context.Context, ownerID string) ([]*Mount, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, owner_id, bucket, channel_id, sub_path, read_only, auto_create, enabled, description, created_at, updated_at
		FROM mounts WHERE owner_id = ? ORDER BY bucket ASC`, ownerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Mount
	for rows.Next() {
		m, err := scanMount(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func scanMount(row rowScanner) (*Mount, error) {
	var m Mount
	var ro, ac, en int
	var created, updated int64
	if err := row.Scan(&m.ID, &m.OwnerID, &m.Bucket, &m.ChannelID, &m.SubPath, &ro, &ac, &en, &m.Description, &created, &updated); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	m.ReadOnly = ro != 0
	m.AutoCreate = ac != 0
	m.Enabled = en != 0
	m.CreatedAt = time.Unix(created, 0).UTC()
	m.UpdatedAt = time.Unix(updated, 0).UTC()
	return &m, nil
}

// --- Credentials ---

func (s *Store) CreateCredential(ctx context.Context, c *Credential) error {
	now := time.Now().Unix()
	if c.Protocols == nil {
		c.Protocols = []string{"s3"}
	}
	if c.Permissions == nil {
		c.Permissions = []BucketRule{}
	}
	protoJSON, err := json.Marshal(c.Protocols)
	if err != nil {
		return err
	}
	permJSON, err := json.Marshal(c.Permissions)
	if err != nil {
		return err
	}
	storedSecret, err := s.encryptString(c.SecretKey)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO credentials (id, owner_id, name, access_key, secret_key, protocols_json, permissions_json, ssh_public_keys, enabled, last_used_at, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`,
		c.ID, c.OwnerID, c.Name, c.AccessKey, storedSecret, string(protoJSON), string(permJSON), c.SSHPublicKeys, boolToInt(c.Enabled), now, now)
	if isUniqueErr(err) {
		return fmt.Errorf("%w: access_key %q already exists", ErrConflict, c.AccessKey)
	}
	if err == nil {
		c.CreatedAt = time.Unix(now, 0).UTC()
		c.UpdatedAt = c.CreatedAt
	}
	return err
}

func (s *Store) UpdateCredential(ctx context.Context, c *Credential) error {
	now := time.Now().Unix()
	if c.Protocols == nil {
		c.Protocols = []string{"s3"}
	}
	if c.Permissions == nil {
		c.Permissions = []BucketRule{}
	}
	protoJSON, err := json.Marshal(c.Protocols)
	if err != nil {
		return err
	}
	permJSON, err := json.Marshal(c.Permissions)
	if err != nil {
		return err
	}
	storedSecret, err := s.encryptString(c.SecretKey)
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE credentials SET owner_id = ?, name = ?, access_key = ?, secret_key = ?, protocols_json = ?, permissions_json = ?, ssh_public_keys = ?, enabled = ?, updated_at = ?
		WHERE id = ?`,
		c.OwnerID, c.Name, c.AccessKey, storedSecret, string(protoJSON), string(permJSON), c.SSHPublicKeys, boolToInt(c.Enabled), now, c.ID)
	if isUniqueErr(err) {
		return fmt.Errorf("%w: access_key %q already exists", ErrConflict, c.AccessKey)
	}
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	c.UpdatedAt = time.Unix(now, 0).UTC()
	return nil
}

func (s *Store) TouchCredentialUsed(ctx context.Context, id string) {
	_, _ = s.db.ExecContext(ctx, `UPDATE credentials SET last_used_at = ? WHERE id = ?`, time.Now().Unix(), id)
}

func (s *Store) DeleteCredential(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM credentials WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) GetCredential(ctx context.Context, id string) (*Credential, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, owner_id, name, access_key, secret_key, protocols_json, permissions_json, ssh_public_keys, enabled, last_used_at, created_at, updated_at
		FROM credentials WHERE id = ?`, id)
	return s.scanCredential(row)
}

func (s *Store) GetCredentialByAccessKey(ctx context.Context, accessKey string) (*Credential, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, owner_id, name, access_key, secret_key, protocols_json, permissions_json, ssh_public_keys, enabled, last_used_at, created_at, updated_at
		FROM credentials WHERE access_key = ?`, accessKey)
	return s.scanCredential(row)
}

func (s *Store) ListCredentials(ctx context.Context) ([]*Credential, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, owner_id, name, access_key, secret_key, protocols_json, permissions_json, ssh_public_keys, enabled, last_used_at, created_at, updated_at
		FROM credentials ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Credential
	for rows.Next() {
		c, err := s.scanCredential(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) ListCredentialsByOwner(ctx context.Context, ownerID string) ([]*Credential, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, owner_id, name, access_key, secret_key, protocols_json, permissions_json, ssh_public_keys, enabled, last_used_at, created_at, updated_at
		FROM credentials WHERE owner_id = ? ORDER BY created_at ASC`, ownerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Credential
	for rows.Next() {
		c, err := s.scanCredential(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) scanCredential(row rowScanner) (*Credential, error) {
	var c Credential
	var protoJSON, permJSON string
	var enabled int
	var lastUsed, created, updated int64
	if err := row.Scan(&c.ID, &c.OwnerID, &c.Name, &c.AccessKey, &c.SecretKey, &protoJSON, &permJSON, &c.SSHPublicKeys, &enabled, &lastUsed, &created, &updated); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if c.SecretKey != "" {
		plain, err := s.decryptString(c.SecretKey)
		if err != nil {
			return nil, err
		}
		c.SecretKey = plain
	}
	c.Enabled = enabled != 0
	c.Protocols = []string{}
	_ = json.Unmarshal([]byte(protoJSON), &c.Protocols)
	c.Permissions = []BucketRule{}
	_ = json.Unmarshal([]byte(permJSON), &c.Permissions)
	if lastUsed > 0 {
		c.LastUsedAt = time.Unix(lastUsed, 0).UTC()
	}
	c.CreatedAt = time.Unix(created, 0).UTC()
	c.UpdatedAt = time.Unix(updated, 0).UTC()
	return &c, nil
}

// --- Multipart Uploads (SQL implementation backing SQLMultipartStore) ---

func (s *Store) CreateUpload(ctx context.Context, u *UploadRecord) error {
	now := time.Now().Unix()
	if u.NextPartToFlush == 0 {
		u.NextPartToFlush = 1
	}
	if u.Status == "" {
		u.Status = "active"
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO uploads (upload_id, bucket, object_key, content_type, next_part_to_flush, flushed_bytes, status, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		u.UploadID, u.Bucket, u.ObjectKey, u.ContentType, u.NextPartToFlush, u.FlushedBytes, u.Status, now, now)
	return err
}

func (s *Store) GetUpload(ctx context.Context, uploadID string) (*UploadRecord, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT upload_id, bucket, object_key, content_type, next_part_to_flush, flushed_bytes, status, created_at, updated_at
		FROM uploads WHERE upload_id = ?`, uploadID)
	return scanUpload(row)
}

func (s *Store) UpdateUploadProgress(ctx context.Context, uploadID string, nextPart int, flushedBytes int64) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE uploads SET next_part_to_flush = ?, flushed_bytes = ?, updated_at = ? WHERE upload_id = ?`,
		nextPart, flushedBytes, time.Now().Unix(), uploadID)
	return err
}

func (s *Store) UpdateUploadStatus(ctx context.Context, uploadID, status string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE uploads SET status = ?, updated_at = ? WHERE upload_id = ?`,
		status, time.Now().Unix(), uploadID)
	return err
}

func (s *Store) DeleteUpload(ctx context.Context, uploadID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM uploads WHERE upload_id = ?`, uploadID)
	return err
}

func (s *Store) ListActiveUploads(ctx context.Context, bucket, prefix string) ([]*UploadRecord, error) {
	query := `
		SELECT upload_id, bucket, object_key, content_type, next_part_to_flush, flushed_bytes, status, created_at, updated_at
		FROM uploads WHERE status = 'active'`
	var args []any
	if bucket != "" {
		query += ` AND LOWER(bucket) = LOWER(?)`
		args = append(args, bucket)
	}
	if prefix != "" {
		esc := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(prefix)
		query += ` AND object_key LIKE ? ESCAPE '\'`
		args = append(args, esc+"%")
	}
	query += ` ORDER BY created_at ASC`

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*UploadRecord
	for rows.Next() {
		u, err := scanUpload(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) ListExpiredUploads(ctx context.Context, cutoff time.Time) ([]*UploadRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT upload_id, bucket, object_key, content_type, next_part_to_flush, flushed_bytes, status, created_at, updated_at
		FROM uploads WHERE updated_at < ?`, cutoff.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*UploadRecord
	for rows.Next() {
		u, err := scanUpload(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func scanUpload(row rowScanner) (*UploadRecord, error) {
	var u UploadRecord
	var created, updated int64
	if err := row.Scan(&u.UploadID, &u.Bucket, &u.ObjectKey, &u.ContentType, &u.NextPartToFlush, &u.FlushedBytes, &u.Status, &created, &updated); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	u.CreatedAt = time.Unix(created, 0).UTC()
	u.UpdatedAt = time.Unix(updated, 0).UTC()
	return &u, nil
}

// --- Upload Parts ---

func (s *Store) UpsertPart(ctx context.Context, p *PartRecord) error {
	now := time.Now().Unix()
	var err error
	if s.driver == "mysql" {
		_, err = s.db.ExecContext(ctx, `
			INSERT INTO upload_parts (upload_id, part_number, size, etag, state, temp_path, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?)
			ON DUPLICATE KEY UPDATE
				size = VALUES(size), etag = VALUES(etag), state = VALUES(state), temp_path = VALUES(temp_path), updated_at = VALUES(updated_at)`,
			p.UploadID, p.PartNumber, p.Size, p.ETag, p.State, p.TempPath, now)
	} else {
		_, err = s.db.ExecContext(ctx, `
			INSERT INTO upload_parts (upload_id, part_number, size, etag, state, temp_path, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(upload_id, part_number) DO UPDATE SET
				size = excluded.size, etag = excluded.etag, state = excluded.state, temp_path = excluded.temp_path, updated_at = excluded.updated_at`,
			p.UploadID, p.PartNumber, p.Size, p.ETag, p.State, p.TempPath, now)
	}
	if err != nil {
		return err
	}
	_, _ = s.db.ExecContext(ctx, `UPDATE uploads SET updated_at = ? WHERE upload_id = ?`, now, p.UploadID)
	return nil
}

func (s *Store) MarkPartFlushed(ctx context.Context, uploadID string, partNumber int) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE upload_parts SET state = 'flushed', temp_path = '', updated_at = ?
		WHERE upload_id = ? AND part_number = ?`, time.Now().Unix(), uploadID, partNumber)
	return err
}

func (s *Store) GetPart(ctx context.Context, uploadID string, partNumber int) (*PartRecord, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT upload_id, part_number, size, etag, state, temp_path, updated_at
		FROM upload_parts WHERE upload_id = ? AND part_number = ?`, uploadID, partNumber)
	var p PartRecord
	var updated int64
	if err := row.Scan(&p.UploadID, &p.PartNumber, &p.Size, &p.ETag, &p.State, &p.TempPath, &updated); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	p.UpdatedAt = time.Unix(updated, 0).UTC()
	return &p, nil
}

func (s *Store) ListParts(ctx context.Context, uploadID string) ([]*PartRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT upload_id, part_number, size, etag, state, temp_path, updated_at
		FROM upload_parts WHERE upload_id = ? ORDER BY part_number ASC`, uploadID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*PartRecord
	for rows.Next() {
		var p PartRecord
		var updated int64
		if err := rows.Scan(&p.UploadID, &p.PartNumber, &p.Size, &p.ETag, &p.State, &p.TempPath, &updated); err != nil {
			return nil, err
		}
		p.UpdatedAt = time.Unix(updated, 0).UTC()
		out = append(out, &p)
	}
	return out, rows.Err()
}

// --- Bucket CORS ---

func (s *Store) GetBucketCORS(ctx context.Context, bucket string) (string, error) {
	var xmlStr string
	err := s.db.QueryRowContext(ctx, `SELECT cors_xml FROM bucket_cors WHERE LOWER(bucket) = LOWER(?)`, bucket).Scan(&xmlStr)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return xmlStr, err
}

func (s *Store) PutBucketCORS(ctx context.Context, bucket, corsXML string) error {
	now := time.Now().Unix()
	b := strings.ToLower(bucket)
	if s.driver == "mysql" {
		_, err := s.db.ExecContext(ctx, `
			INSERT INTO bucket_cors (bucket, cors_xml, updated_at) VALUES (?, ?, ?)
			ON DUPLICATE KEY UPDATE cors_xml = VALUES(cors_xml), updated_at = VALUES(updated_at)`,
			b, corsXML, now)
		return err
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO bucket_cors (bucket, cors_xml, updated_at) VALUES (?, ?, ?)
		ON CONFLICT(bucket) DO UPDATE SET cors_xml = excluded.cors_xml, updated_at = excluded.updated_at`,
		b, corsXML, now)
	return err
}

func (s *Store) DeleteBucketCORS(ctx context.Context, bucket string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM bucket_cors WHERE LOWER(bucket) = LOWER(?)`, bucket)
	return err
}

// --- Audit Logs ---

func (s *Store) InsertAuditLog(ctx context.Context, l *AuditLog) error {
	ts := l.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO audit_logs (ts, protocol, action, principal, bucket, object_key, bytes, status_code, duration_ms, remote_addr, virtual_host, error_msg)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ts.UnixMilli(), l.Protocol, l.Action, l.Principal, l.Bucket, l.ObjectKey, l.Bytes, l.StatusCode, l.DurationMs, l.RemoteAddr, boolToInt(l.VirtualHost), l.ErrorMsg)
	return err
}

// PruneAuditLogs keeps the latest keepLatest audit rows using a dialect-safe two-step query (SQLite + MySQL).
func (s *Store) PruneAuditLogs(ctx context.Context, keepLatest int) error {
	if keepLatest <= 0 {
		keepLatest = 10000
	}
	var cutoffID int64
	err := s.db.QueryRowContext(ctx, `SELECT id FROM audit_logs ORDER BY id DESC LIMIT 1 OFFSET ?`, keepLatest).Scan(&cutoffID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `DELETE FROM audit_logs WHERE id <= ?`, cutoffID)
	return err
}

func (s *Store) ClearAuditLogs(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM audit_logs`)
	return err
}

func (s *Store) ListAuditLogs(ctx context.Context, protocol, bucket string, limit int) ([]*AuditLog, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	query := `
		SELECT id, ts, protocol, action, principal, bucket, object_key, bytes, status_code, duration_ms, remote_addr, virtual_host, error_msg
		FROM audit_logs WHERE 1=1`
	var args []any
	if protocol != "" {
		query += ` AND LOWER(protocol) = LOWER(?)`
		args = append(args, protocol)
	}
	if bucket != "" {
		query += ` AND LOWER(bucket) = LOWER(?)`
		args = append(args, bucket)
	}
	query += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanAuditRows(rows)
}

func (s *Store) ListAuditLogsPage(ctx context.Context, protocol, bucket string, page, pageSize int) ([]*AuditLog, int64, error) {
	return s.ListAuditLogsPageFiltered(ctx, protocol, bucket, "", page, pageSize)
}

func (s *Store) ListAuditLogsPageFiltered(ctx context.Context, protocol, bucket, principal string, page, pageSize int) ([]*AuditLog, int64, error) {
	if page < 1 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 20
	}
	if pageSize > 200 {
		pageSize = 200
	}

	where := ` WHERE 1=1`
	var filterArgs []any
	if protocol != "" {
		where += ` AND LOWER(protocol) = LOWER(?)`
		filterArgs = append(filterArgs, protocol)
	}
	if bucket != "" {
		where += ` AND LOWER(bucket) = LOWER(?)`
		filterArgs = append(filterArgs, bucket)
	}
	if p := strings.TrimSpace(principal); p != "" {
		where += ` AND LOWER(principal) LIKE LOWER(?)`
		filterArgs = append(filterArgs, "%"+p+"%")
	}

	var total int64
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_logs`+where, filterArgs...).Scan(&total); err != nil {
		return nil, 0, err
	}

	offset := (page - 1) * pageSize
	query := `
		SELECT id, ts, protocol, action, principal, bucket, object_key, bytes, status_code, duration_ms, remote_addr, virtual_host, error_msg
		FROM audit_logs` + where + ` ORDER BY id DESC LIMIT ? OFFSET ?`
	args := append(append([]any{}, filterArgs...), pageSize, offset)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out, err := scanAuditRows(rows)
	if err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

// ListAuditLogsPageForUser restricts audit logs to events initiated by the user, their credentials, or their mounted buckets.
func (s *Store) ListAuditLogsPageForUser(ctx context.Context, username string, accessKeys, buckets []string, protocol, bucket string, page, pageSize int) ([]*AuditLog, int64, error) {
	if page < 1 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 20
	}
	if pageSize > 200 {
		pageSize = 200
	}

	principals := make([]string, 0, 1+len(accessKeys))
	if u := strings.TrimSpace(username); u != "" {
		principals = append(principals, u)
	}
	for _, ak := range accessKeys {
		if t := strings.TrimSpace(ak); t != "" {
			principals = append(principals, t)
		}
	}
	cleanBuckets := make([]string, 0, len(buckets))
	for _, b := range buckets {
		if t := strings.TrimSpace(b); t != "" {
			cleanBuckets = append(cleanBuckets, t)
		}
	}
	if len(principals) == 0 && len(cleanBuckets) == 0 {
		return []*AuditLog{}, 0, nil
	}

	where := ` WHERE 1=1`
	var filterArgs []any
	if protocol != "" {
		where += ` AND LOWER(protocol) = LOWER(?)`
		filterArgs = append(filterArgs, protocol)
	}
	if bucket != "" {
		where += ` AND LOWER(bucket) = LOWER(?)`
		filterArgs = append(filterArgs, bucket)
	}

	var scopeClauses []string
	if len(principals) > 0 {
		ph := make([]string, len(principals))
		for i, p := range principals {
			ph[i] = `LOWER(?)`
			filterArgs = append(filterArgs, p)
		}
		scopeClauses = append(scopeClauses, `LOWER(principal) IN (`+strings.Join(ph, ",")+`)`)
	}
	if len(cleanBuckets) > 0 {
		ph := make([]string, len(cleanBuckets))
		for i, b := range cleanBuckets {
			ph[i] = `LOWER(?)`
			filterArgs = append(filterArgs, b)
		}
		scopeClauses = append(scopeClauses, `LOWER(bucket) IN (`+strings.Join(ph, ",")+`)`)
	}
	where += ` AND (` + strings.Join(scopeClauses, " OR ") + `)`

	var total int64
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_logs`+where, filterArgs...).Scan(&total); err != nil {
		return nil, 0, err
	}

	offset := (page - 1) * pageSize
	query := `
		SELECT id, ts, protocol, action, principal, bucket, object_key, bytes, status_code, duration_ms, remote_addr, virtual_host, error_msg
		FROM audit_logs` + where + ` ORDER BY id DESC LIMIT ? OFFSET ?`
	args := append(append([]any{}, filterArgs...), pageSize, offset)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out, err := scanAuditRows(rows)
	if err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

func scanAuditRows(rows *sql.Rows) ([]*AuditLog, error) {
	var out []*AuditLog
	for rows.Next() {
		var l AuditLog
		var tsMs int64
		var vhost int
		if err := rows.Scan(&l.ID, &tsMs, &l.Protocol, &l.Action, &l.Principal, &l.Bucket, &l.ObjectKey, &l.Bytes, &l.StatusCode, &l.DurationMs, &l.RemoteAddr, &vhost, &l.ErrorMsg); err != nil {
			return nil, err
		}
		l.Timestamp = time.UnixMilli(tsMs).UTC()
		l.VirtualHost = vhost != 0
		out = append(out, &l)
	}
	return out, rows.Err()
}

type rowScanner interface {
	Scan(dest ...any) error
}
