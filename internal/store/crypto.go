package store

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
)

const encPrefix = "enc:v1:"

var (
	// ErrMasterKeyRequired is returned when encrypted values exist in the database but KUMAFS_MASTER_KEY is unset.
	ErrMasterKeyRequired = errors.New("database contains encrypted secrets; configure security.master_key / KUMAFS_MASTER_KEY")
	// ErrMasterKeyInvalid is returned when the configured master key cannot decrypt stored secrets.
	ErrMasterKeyInvalid = errors.New("failed to decrypt database secret: invalid master key or corrupted ciphertext")
)

var encryptedSettingKeys = map[string]bool{
	"jwt_secret":          true,
	"passport_app_secret": true,
}

func isEncrypted(v string) bool {
	return strings.HasPrefix(v, encPrefix)
}

// DeriveMasterKey turns a configured master key string into a 32-byte AES-256 key.
// Supported formats:
//   - "base64:<std-base64 of 32 bytes>"
//   - 64-character hex string (32 bytes)
//   - any other non-empty passphrase (derived with PBKDF2-HMAC-SHA256, 200,000 iterations)
func DeriveMasterKey(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	if strings.HasPrefix(s, "base64:") {
		b64 := strings.TrimSpace(strings.TrimPrefix(s, "base64:"))
		key, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			key, err = base64.RawStdEncoding.DecodeString(b64)
			if err != nil {
				return nil, fmt.Errorf("invalid base64 master key: %w", err)
			}
		}
		if len(key) != 32 {
			return nil, fmt.Errorf("base64 master key must decode to 32 bytes, got %d", len(key))
		}
		return key, nil
	}
	if len(s) == 64 {
		if key, err := hex.DecodeString(s); err == nil && len(key) == 32 {
			return key, nil
		}
	}
	return pbkdf2.Key(sha256.New, s, []byte("kumafs-master-key-kdf-v1"), 200000, 32)
}

// SetMasterKey enables AES-256-GCM at-rest encryption for database secrets and transparently
// upgrades any existing plaintext secrets (also verifying already-encrypted rows can be decrypted).
func (s *Store) SetMasterKey(raw string) error {
	key, err := DeriveMasterKey(raw)
	if err != nil {
		return err
	}
	if len(key) == 0 {
		s.cipherMu.Lock()
		s.cipher = nil
		s.cipherMu.Unlock()
		return nil
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return fmt.Errorf("init aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return fmt.Errorf("init gcm cipher: %w", err)
	}
	s.cipherMu.Lock()
	s.cipher = gcm
	s.cipherMu.Unlock()
	return s.EncryptExistingSecrets(context.Background())
}

func (s *Store) getCipher() cipher.AEAD {
	s.cipherMu.RLock()
	c := s.cipher
	s.cipherMu.RUnlock()
	return c
}

func (s *Store) encryptString(plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	gcm := s.getCipher()
	if gcm == nil {
		return plaintext, nil
	}
	if isEncrypted(plaintext) {
		return plaintext, nil
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return encPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

func (s *Store) decryptString(stored string) (string, error) {
	if stored == "" || !isEncrypted(stored) {
		return stored, nil
	}
	gcm := s.getCipher()
	if gcm == nil {
		return "", ErrMasterKeyRequired
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, encPrefix))
	if err != nil {
		return "", fmt.Errorf("%w: base64 decode failed", ErrMasterKeyInvalid)
	}
	nonceSize := gcm.NonceSize()
	if len(raw) < nonceSize+gcm.Overhead() {
		return "", fmt.Errorf("%w: ciphertext truncated", ErrMasterKeyInvalid)
	}
	plain, err := gcm.Open(nil, raw[:nonceSize], raw[nonceSize:], nil)
	if err != nil {
		return "", ErrMasterKeyInvalid
	}
	return string(plain), nil
}

// EncryptExistingSecrets scans sensitive columns in two phases so a wrong master key
// never partially re-encrypts the database:
//  1. Read-only pass verifies every existing encrypted value decrypts cleanly.
//  2. Single transaction encrypts all remaining plaintext rows atomically.
func (s *Store) EncryptExistingSecrets(ctx context.Context) error {
	if s.getCipher() == nil {
		return nil
	}
	type pendingUpdate struct {
		table  string
		idCol  string
		valCol string
		id     string
		plain  string
	}
	type target struct {
		table  string
		idCol  string
		valCol string
		query  string
	}
	targets := []target{
		{"settings", "`key`", "value", "SELECT `key`, value FROM settings WHERE `key` IN ('jwt_secret', 'passport_app_secret')"},
		{"credentials", "id", "secret_key", "SELECT id, secret_key FROM credentials"},
		{"channels", "id", "config_json", "SELECT id, config_json FROM channels"},
		{"passport_sessions", "session_id", "introspect_token", "SELECT session_id, introspect_token FROM passport_sessions"},
	}

	var toEncrypt []pendingUpdate
	for _, t := range targets {
		rows, err := s.db.QueryContext(ctx, t.query)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id, val string
			if err := rows.Scan(&id, &val); err != nil {
				_ = rows.Close()
				return err
			}
			if val == "" {
				continue
			}
			if isEncrypted(val) {
				if _, err := s.decryptString(val); err != nil {
					_ = rows.Close()
					return fmt.Errorf("%s.%s[%s]: %w", t.table, t.valCol, id, err)
				}
				continue
			}
			toEncrypt = append(toEncrypt, pendingUpdate{
				table: t.table, idCol: t.idCol, valCol: t.valCol, id: id, plain: val,
			})
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		_ = rows.Close()
	}

	if len(toEncrypt) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	for _, u := range toEncrypt {
		enc, err := s.encryptString(u.plain)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf("UPDATE %s SET %s = ? WHERE %s = ?", u.table, u.valCol, u.idCol), enc, u.id); err != nil {
			return err
		}
	}
	return tx.Commit()
}
