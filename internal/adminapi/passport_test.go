package adminapi

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"kumafs/internal/config"
	"kumafs/internal/passport"
	"kumafs/internal/store"
)

func TestPassportRotationIgnoresCanceledRequestContext(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "pp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": true, "code": 200, "message": "ok",
			"data": map[string]string{"introspect_token": "it-rotated-new"},
		})
	}))
	defer mock.Close()

	cfg := config.DefaultConfig()
	cfg.DataDir = dir
	s, err := NewServer("test", cfg, st, nil, nil, nil, "sqlite", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if err := st.SavePassportSession(context.Background(), &store.PassportSession{
		SessionID:       "sid-rot",
		UserID:          "u-1",
		SubjectID:       "sub-1",
		IntrospectToken: "it-old",
		VerifiedAt:      time.Now().UTC(),
		ExpiresAt:       time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	client := passport.NewClient(passport.Config{
		Enabled:   true,
		BaseURL:   mock.URL,
		AppID:     "app-1",
		AppSecret: "secret-1",
	})

	// Pass an ALREADY-canceled request context; rotation & DB write must still complete.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	s.rotatePassportSessionLocked(canceledCtx, client, "sid-rot", "it-old")

	ps, err := st.GetPassportSession(context.Background(), "sid-rot")
	if err != nil {
		t.Fatal(err)
	}
	if ps.IntrospectToken != "it-rotated-new" {
		t.Fatalf("expected rotated token persisted despite canceled req ctx, got %q", ps.IntrospectToken)
	}
}
