package passport

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

func TestPassportHMACSigningAndEndpoints(t *testing.T) {
	const (
		appID     = "550e8400-e29b-41d4-a716-446655440000"
		appSecret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	)

	var mu sync.Mutex
	seenNonces := map[string]bool{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawBody, _ := io.ReadAll(r.Body)
		gotAppID := r.Header.Get("x-miaomc-app-id")
		nonce := r.Header.Get("x-miaomc-app-nonce")
		expiredAt := r.Header.Get("x-miaomc-signature-expired-at")
		sig := r.Header.Get("x-miaomc-signature")

		if gotAppID != appID {
			t.Errorf("unexpected app id: %s", gotAppID)
		}
		if len(nonce) < 8 || len(nonce) > 256 {
			t.Errorf("invalid nonce length: %d", len(nonce))
		}
		mu.Lock()
		if seenNonces[nonce] {
			t.Errorf("reused nonce: %s", nonce)
		}
		seenNonces[nonce] = true
		mu.Unlock()

		// Verify exact HMAC-SHA256 formula: "{app_id}:{nonce}:{expired_at}:{raw_body}"
		mac := hmac.New(sha256.New, []byte(appSecret))
		mac.Write([]byte(gotAppID + ":" + nonce + ":" + expiredAt + ":" + string(rawBody)))
		wantSig := hex.EncodeToString(mac.Sum(nil))
		if sig != wantSig {
			t.Errorf("signature mismatch on %s %s: got %s want %s (rawBody=%q)", r.Method, r.URL.Path, sig, wantSig, string(rawBody))
		}

		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("x-miaomc-passport-request", "req-test-123")

		switch r.URL.Path {
		case "/api/v1/oauth/ticket/generate":
			if r.Header.Get("Content-Type") != "application/json" {
				t.Errorf("missing Content-Type on POST")
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":  true,
				"code":    200,
				"message": "ok",
				"data": map[string]string{
					"ticket":      "tkt-1",
					"redirect_to": "https://passport.example/authorize?ticket=tkt-1",
				},
			})
		case "/api/v1/oauth/ticket/redeem":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":  true,
				"code":    200,
				"message": "ok",
				"data": map[string]string{
					"introspect_token": "it-1",
				},
			})
		case "/api/v1/oauth/introspect/redeem":
			if len(rawBody) != 0 {
				t.Errorf("expected empty rawBody on GET, got %q", string(rawBody))
			}
			tok := r.Header.Get("x-miaomc-introspect")
			if tok == "it-revoked" {
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"status":  false,
					"code":    403,
					"message": "Subject has not authorized this app",
				})
				return
			}
			if tok == "it-500" {
				w.WriteHeader(http.StatusInternalServerError)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"status":  false,
					"code":    500,
					"message": "Upstream error",
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":  true,
				"code":    200,
				"message": "ok",
				"data": map[string]any{
					"introspect_data": map[string]any{
						"app_id":       appID,
						"subject_type": "user",
						"subject_id":   "sub-pairwise-1",
						"subject_name": "Steve",
						"need_rotate":  true,
						"meta_data": map[string]any{
							"pairwised":  true,
							"is_rotate":  false,
							"created_at": 1700000000,
							"expired_at": 1700604800,
						},
					},
					"required_data": map[string]any{
						"display_name": "Steve",
						"username":     "steve_mc",
					},
				},
			})
		case "/api/v1/oauth/introspect/rotate":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":  true,
				"code":    200,
				"message": "rotated",
				"data": map[string]string{
					"introspect_token": "it-2",
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := NewClient(Config{
		Enabled:   true,
		BaseURL:   srv.URL + "/api/v1",
		AppID:     appID,
		AppSecret: appSecret,
	})
	ctx := context.Background()

	tkt, err := client.GenerateTicket(ctx, "http://127.0.0.1:9090/api/v1/auth/passport/callback")
	if err != nil || tkt.Ticket != "tkt-1" {
		t.Fatalf("GenerateTicket failed: %+v err=%v", tkt, err)
	}
	red, err := client.RedeemTicket(ctx, tkt.Ticket)
	if err != nil || red.IntrospectToken != "it-1" {
		t.Fatalf("RedeemTicket failed: %+v err=%v", red, err)
	}
	intro, err := client.RedeemIntrospect(ctx, red.IntrospectToken)
	if err != nil || intro.IntrospectData.SubjectID != "sub-pairwise-1" || !intro.IntrospectData.NeedRotate {
		t.Fatalf("RedeemIntrospect unexpected: %+v err=%v", intro, err)
	}
	rot, err := client.RotateIntrospect(ctx, red.IntrospectToken)
	if err != nil || rot.IntrospectToken != "it-2" {
		t.Fatalf("RotateIntrospect failed: %+v err=%v", rot, err)
	}

	_, err = client.RedeemIntrospect(ctx, "it-revoked")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || !apiErr.IsRevoked() || apiErr.IsTransient() || apiErr.RequestID != "req-test-123" {
		t.Fatalf("expected revoked APIError with request ID, got %v", err)
	}

	_, err = client.RedeemIntrospect(ctx, "it-500")
	if !errors.As(err, &apiErr) || !apiErr.IsTransient() || apiErr.IsRevoked() {
		t.Fatalf("expected transient APIError, got %v", err)
	}
}
