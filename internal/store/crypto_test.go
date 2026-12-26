package store

import (
	"context"
	"encoding/base64"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDeriveMasterKeyFormats(t *testing.T) {
	k, err := DeriveMasterKey("")
	if err != nil || k != nil {
		t.Fatalf("empty key should return nil, nil; got %v %v", k, err)
	}

	hexKey := strings.Repeat("ab", 32)
	k, err = DeriveMasterKey(hexKey)
	if err != nil || len(k) != 32 || k[0] != 0xab {
		t.Fatalf("hex key failed: len=%d err=%v", len(k), err)
	}

	raw32 := make([]byte, 32)
	for i := range raw32 {
		raw32[i] = byte(i + 1)
	}
	k, err = DeriveMasterKey("base64:" + base64.StdEncoding.EncodeToString(raw32))
	if err != nil || len(k) != 32 || k[31] != 32 {
		t.Fatalf("base64 key failed: len=%d err=%v", len(k), err)
	}

	if _, err := DeriveMasterKey("base64:c2hvcnQ="); err == nil {
		t.Fatal("short base64 key must fail")
	}

	k, err = DeriveMasterKey("my-strong-passphrase")
	if err != nil || len(k) != 32 {
		t.Fatalf("passphrase KDF failed: len=%d err=%v", len(k), err)
	}
}

func TestAtRestEncryptionUpgradeAndFailClosed(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "enc.db")

	// 1. Seed plaintext secrets without master key
	st, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting(ctx, "jwt_secret", "super-jwt-secret-value-1234567890123456"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting(ctx, "passport_app_secret", "super-passport-secret"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting(ctx, "s3_region", "us-west-2"); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateChannel(ctx, &Channel{
		ID: "ch-1", OwnerID: "u-1", Name: "gdrive-main", Provider: "drive",
		Config: map[string]string{"token": `{"access_token":"secret-oauth"}`}, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateCredential(ctx, &Credential{
		ID: "cred-1", OwnerID: "u-1", Name: "main", AccessKey: "KUMA1", SecretKey: "plaintext-secret-key",
		Protocols: []string{"s3"}, Permissions: []BucketRule{{Bucket: "*", Access: "readwrite"}}, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SavePassportSession(ctx, &PassportSession{
		SessionID: "sid-1", UserID: "u-1", SubjectID: "sub-1", IntrospectToken: "it-secret-token",
		VerifiedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	// 2. Re-open with MASTER_KEY -> transparently encrypts existing plaintext rows
	masterKey := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	st, err = Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetMasterKey(masterKey); err != nil {
		t.Fatalf("SetMasterKey failed: %v", err)
	}

	// Verify raw DB rows are encrypted (and non-secret s3_region remains plaintext)
	assertRaw := func(query, wantPrefix string, notContain string) {
		t.Helper()
		var raw string
		if err := st.db.QueryRowContext(ctx, query).Scan(&raw); err != nil {
			t.Fatalf("raw query %q failed: %v", query, err)
		}
		if wantPrefix != "" && !strings.HasPrefix(raw, wantPrefix) {
			t.Fatalf("expected raw %q to start with %q, got %q", query, wantPrefix, raw)
		}
		if notContain != "" && strings.Contains(raw, notContain) {
			t.Fatalf("raw %q leaked plaintext %q: %q", query, notContain, raw)
		}
	}
	assertRaw("SELECT value FROM settings WHERE `key` = 'jwt_secret'", encPrefix, "super-jwt-secret")
	assertRaw("SELECT value FROM settings WHERE `key` = 'passport_app_secret'", encPrefix, "super-passport-secret")
	assertRaw("SELECT value FROM settings WHERE `key` = 's3_region'", "us-west-2", encPrefix)
	assertRaw("SELECT secret_key FROM credentials WHERE id = 'cred-1'", encPrefix, "plaintext-secret-key")
	assertRaw("SELECT config_json FROM channels WHERE id = 'ch-1'", encPrefix, "secret-oauth")
	assertRaw("SELECT introspect_token FROM passport_sessions WHERE session_id = 'sid-1'", encPrefix, "it-secret-token")

	// Verify normal store reads decrypt cleanly
	jwtVal, err := st.GetSetting(ctx, "jwt_secret")
	if err != nil || jwtVal != "super-jwt-secret-value-1234567890123456" {
		t.Fatalf("decrypt jwt_secret failed: val=%q err=%v", jwtVal, err)
	}
	cred, err := st.GetCredential(ctx, "cred-1")
	if err != nil || cred.SecretKey != "plaintext-secret-key" {
		t.Fatalf("decrypt credential failed: %+v err=%v", cred, err)
	}
	ch, err := st.GetChannel(ctx, "ch-1")
	if err != nil || ch.Config["token"] != `{"access_token":"secret-oauth"}` {
		t.Fatalf("decrypt channel failed: %+v err=%v", ch, err)
	}
	ps, err := st.GetPassportSession(ctx, "sid-1")
	if err != nil || ps.IntrospectToken != "it-secret-token" {
		t.Fatalf("decrypt passport session failed: %+v err=%v", ps, err)
	}

	// Verify new writes are also encrypted
	if err := st.UpdateChannelConfigKey(ctx, "ch-1", "extra", "new-secret"); err != nil {
		t.Fatal(err)
	}
	assertRaw("SELECT config_json FROM channels WHERE id = 'ch-1'", encPrefix, "new-secret")
	ch, err = st.GetChannel(ctx, "ch-1")
	if err != nil || ch.Config["extra"] != "new-secret" {
		t.Fatalf("decrypt updated channel failed: %+v err=%v", ch, err)
	}
	_ = st.Close()

	// 3. Re-open WITHOUT master key -> reads fail closed with ErrMasterKeyRequired
	stNoKey, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stNoKey.GetSetting(ctx, "jwt_secret"); !errors.Is(err, ErrMasterKeyRequired) {
		t.Fatalf("expected ErrMasterKeyRequired for jwt_secret, got %v", err)
	}
	if _, err := stNoKey.GetCredential(ctx, "cred-1"); !errors.Is(err, ErrMasterKeyRequired) {
		t.Fatalf("expected ErrMasterKeyRequired for credential, got %v", err)
	}
	if _, err := stNoKey.GetChannel(ctx, "ch-1"); !errors.Is(err, ErrMasterKeyRequired) {
		t.Fatalf("expected ErrMasterKeyRequired for channel, got %v", err)
	}
	if _, err := stNoKey.GetPassportSession(ctx, "sid-1"); !errors.Is(err, ErrMasterKeyRequired) {
		t.Fatalf("expected ErrMasterKeyRequired for passport session, got %v", err)
	}
	_ = stNoKey.Close()

	// 4. Re-open with WRONG master key -> SetMasterKey fails closed immediately
	stBadKey, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := stBadKey.SetMasterKey("wrong-master-key"); !errors.Is(err, ErrMasterKeyInvalid) {
		t.Fatalf("expected ErrMasterKeyInvalid on wrong key, got %v", err)
	}
	_ = stBadKey.Close()

	// 5. Mixed DB (plaintext jwt_secret + ciphertext credential): wrong key must NOT re-encrypt jwt_secret!
	stMix, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := stMix.SetSetting(ctx, "jwt_secret", "fresh-plaintext-jwt-secret-1234567890"); err != nil {
		t.Fatal(err)
	}
	if err := stMix.SetMasterKey("wrong-key-2"); !errors.Is(err, ErrMasterKeyInvalid) {
		t.Fatalf("expected ErrMasterKeyInvalid on mixed DB, got %v", err)
	}
	var rawJWT string
	if err := stMix.db.QueryRowContext(ctx, "SELECT value FROM settings WHERE `key` = 'jwt_secret'").Scan(&rawJWT); err != nil {
		t.Fatal(err)
	}
	if rawJWT != "fresh-plaintext-jwt-secret-1234567890" {
		t.Fatalf("wrong master key mutated plaintext jwt_secret into %q", rawJWT)
	}
	_ = stMix.Close()
}
