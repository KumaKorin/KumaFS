package vfs

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"kumafs/internal/store"
)

func TestCanAccessPrefixBoundary(t *testing.T) {
	p := &Principal{
		OwnerID: "u1",
		Permissions: []store.BucketRule{
			{Bucket: "media", Prefix: "pixiv", Access: "readwrite"},
			{Bucket: "docs", Prefix: "team/public/", Access: "read"},
		},
	}

	cases := []struct {
		bucket string
		key    string
		write  bool
		want   bool
	}{
		// Strict boundary on "pixiv"
		{"media", "pixiv", false, true},
		{"media", "pixiv", true, true},
		{"media", "pixiv/image.png", false, true},
		{"media", "pixiv/2026/a.jpg", true, true},
		{"media", "/pixiv/a.jpg", true, true},
		{"media", `pixiv\sub\a.jpg`, true, true},
		// Sibling prefix must be DENIED!
		{"media", "pixiv-evil", false, false},
		{"media", "pixiv-evil", true, false},
		{"media", "pixiv-evil/secret.png", false, false},
		{"media", "pixiv-evil/secret.png", true, false},
		{"media", "pixiv2/a.png", false, false},
		// Traversal normalized before matching
		{"media", "pixiv/../pixiv-evil/x.png", false, false},
		{"media", "pixiv/../pixiv-evil/x.png", true, false},
		{"media", "pixiv/sub/../ok.png", true, true},
		// Ancestor read-only traversal
		{"media", "", false, true},
		{"media", "", true, false},
		{"media", "pix", false, false},
		{"docs", "", false, true},
		{"docs", "team", false, true},
		{"docs", "team", true, false},
		{"docs", "tea", false, false},
		{"docs", "team/public", false, true},
		{"docs", "team/public/readme.md", false, true},
		{"docs", "team/public/readme.md", true, false},
		{"docs", "team/public2/secret.md", false, false},
		{"docs", "team/private/secret.md", false, false},
		// Different bucket
		{"other", "pixiv/a.png", false, false},
	}

	for _, tc := range cases {
		got := p.CanAccess(tc.bucket, tc.key, tc.write)
		if got != tc.want {
			t.Errorf("CanAccess(%q, %q, write=%v) = %v, want %v", tc.bucket, tc.key, tc.write, got, tc.want)
		}
	}
}

func TestEmptyOwnerIDDenied(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "rbac.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Create an orphan credential with empty OwnerID directly
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(pub)
	if err := st.CreateCredential(ctx, &store.Credential{
		ID:            "cred-orphan",
		OwnerID:       "",
		Name:          "orphan",
		AccessKey:     "KUMAORPHAN",
		SecretKey:     "secret-orphan",
		Protocols:     []string{"s3", "webdav", "sftp"},
		Permissions:   []store.BucketRule{{Bucket: "*", Access: "readwrite"}},
		SSHPublicKeys: string(ssh.MarshalAuthorizedKey(sshPub)),
		Enabled:       true,
	}); err != nil {
		t.Fatal(err)
	}

	rbac := NewRBAC(st)
	if _, err := rbac.AuthenticateKey(ctx, "s3", "KUMAORPHAN"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden for orphan AuthenticateKey, got %v", err)
	}
	if _, err := rbac.AuthenticatePassword(ctx, "webdav", "KUMAORPHAN", "secret-orphan"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden for orphan AuthenticatePassword, got %v", err)
	}
	if _, err := rbac.AuthenticateSSHPublicKey(ctx, "KUMAORPHAN", sshPub); !errors.Is(err, ErrUnauthorized) && !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected error for orphan AuthenticateSSHPublicKey, got %v", err)
	}
	if _, err := rbac.GetPrincipalByID(ctx, "cred-orphan"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for orphan GetPrincipalByID, got %v", err)
	}

	// Principal.CanAccessMount must deny empty OwnerID on either side for non-admins
	orphanP := &Principal{ID: "p1", OwnerID: "", OwnerIsAdmin: false}
	userP := &Principal{ID: "p2", OwnerID: "u1", OwnerIsAdmin: false}
	adminP := &Principal{ID: "p3", OwnerID: "admin", OwnerIsAdmin: true}

	mOwned := &store.Mount{ID: "m1", OwnerID: "u1", Bucket: "b1", Enabled: true}
	mUnowned := &store.Mount{ID: "m2", OwnerID: "", Bucket: "b2", Enabled: true}

	if orphanP.CanAccessMount(mOwned) || orphanP.CanAccessMount(mUnowned) {
		t.Fatal("orphan principal must never access any mount")
	}
	if userP.CanAccessMount(mUnowned) {
		t.Fatal("non-admin principal must not access mount with empty OwnerID")
	}
	if !userP.CanAccessMount(mOwned) {
		t.Fatal("owner principal should access own mount")
	}
	if !adminP.CanAccessMount(mOwned) || !adminP.CanAccessMount(mUnowned) {
		t.Fatal("admin principal should access mounts")
	}
}

func TestTouchCredentialThrottled(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "touch.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	u := &store.AdminUser{ID: "u-1", Username: "owner", PasswordHash: "x", Role: "user", Enabled: true}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateCredential(ctx, &store.Credential{
		ID: "c-1", OwnerID: u.ID, Name: "k", AccessKey: "AK1", SecretKey: "SK1",
		Protocols: []string{"s3"}, Permissions: []store.BucketRule{{Bucket: "*", Access: "readwrite"}}, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}

	rbac := NewRBAC(st)
	rbac.touchInterval = 60 * time.Second
	for i := 0; i < 10; i++ {
		if _, err := rbac.AuthenticateKey(ctx, "s3", "AK1"); err != nil {
			t.Fatal(err)
		}
	}
	// Give async goroutine time to write once
	time.Sleep(100 * time.Millisecond)
	cred1, err := st.GetCredential(ctx, "c-1")
	if err != nil {
		t.Fatal(err)
	}
	if cred1.LastUsedAt.IsZero() {
		t.Fatal("expected LastUsedAt to be recorded on first auth")
	}

	// Simulate an older timestamp stored in DB; subsequent auth within 60s must NOT rewrite it.
	rbac.lastTouch.Store("c-1", time.Now())
	time.Sleep(1100 * time.Millisecond)
	prevTs := cred1.LastUsedAt
	if _, err := rbac.AuthenticateKey(ctx, "s3", "AK1"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	cred2, err := st.GetCredential(ctx, "c-1")
	if err != nil {
		t.Fatal(err)
	}
	if !cred2.LastUsedAt.Equal(prevTs) {
		t.Fatalf("expected throttled TouchCredentialUsed to skip write within interval: prev=%v got=%v", prevTs, cred2.LastUsedAt)
	}
}
