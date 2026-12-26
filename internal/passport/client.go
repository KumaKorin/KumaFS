package passport

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const DefaultBaseURL = "https://passport.miaomc.cn/api/v1"

// Config holds MIAOMC Passport Server v1.1.0+ integration settings.
type Config struct {
	Enabled     bool
	BaseURL     string
	AppID       string
	AppSecret   string
	CallbackURL string
}

func (c Config) NormalizedBaseURL() string {
	b := strings.TrimSpace(c.BaseURL)
	if b == "" {
		b = DefaultBaseURL
	}
	return strings.TrimRight(b, "/")
}

func (c Config) IsReady() bool {
	return c.Enabled && strings.TrimSpace(c.AppID) != "" && strings.TrimSpace(c.AppSecret) != ""
}

// APIError captures non-success responses and trace IDs from MIAOMC Passport.
type APIError struct {
	StatusCode int
	Code       int
	Message    string
	RequestID  string
	RetryAfter string
}

func (e *APIError) Error() string {
	msg := strings.TrimSpace(e.Message)
	if msg == "" {
		msg = http.StatusText(e.StatusCode)
	}
	if e.RequestID != "" {
		return fmt.Sprintf("passport api error (%d): %s [req=%s]", e.StatusCode, msg, e.RequestID)
	}
	return fmt.Sprintf("passport api error (%d): %s", e.StatusCode, msg)
}

// IsRevoked reports errors indicating the ticket/token/authorization is no longer valid.
func (e *APIError) IsRevoked() bool {
	if e == nil {
		return false
	}
	switch e.StatusCode {
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusGone:
		return true
	}
	switch e.Code {
	case 400, 401, 403, 404, 410:
		return true
	}
	return false
}

// IsTransient reports temporary errors (rate limits or upstream 5xx).
func (e *APIError) IsTransient() bool {
	if e == nil {
		return false
	}
	return e.StatusCode == http.StatusTooManyRequests || e.StatusCode >= 500 || e.Code == 429 || e.Code >= 500
}

type envelope[T any] struct {
	Status  bool   `json:"status"`
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    T      `json:"data"`
}

type TicketGenerateData struct {
	Ticket     string `json:"ticket"`
	RedirectTo string `json:"redirect_to"`
}

type TicketRedeemData struct {
	IntrospectToken string `json:"introspect_token"`
}

type IntrospectMetaData struct {
	Pairwised bool   `json:"pairwised"`
	IsRotate  bool   `json:"is_rotate"`
	RotatedAt *int64 `json:"rotated_at"`
	CreatedAt int64  `json:"created_at"`
	ExpiredAt int64  `json:"expired_at"`
}

type IntrospectData struct {
	AppID        string             `json:"app_id"`
	SubjectType  string             `json:"subject_type"` // "user" | "profile"
	SubjectID    string             `json:"subject_id"`
	SubjectName  string             `json:"subject_name"`
	NeedRotate   bool               `json:"need_rotate"`
	MetaData     IntrospectMetaData `json:"meta_data"`
	RequiredData json.RawMessage    `json:"required_data"`
}

type IntrospectRedeemData struct {
	IntrospectData IntrospectData  `json:"introspect_data"`
	RequiredData   json.RawMessage `json:"required_data"`
}

type IntrospectRotateData struct {
	IntrospectToken string `json:"introspect_token"`
}

type RequireClaimData struct {
	Email  string `json:"email,omitempty"`
	RealID string `json:"real_id,omitempty"`
}

// Client speaks the MIAOMC Passport v1.1.0+ /api/v1/oauth/* protocol with HMAC-SHA256 signing.
type Client struct {
	baseURL    string
	appID      string
	appSecret  string
	httpClient *http.Client
	now        func() time.Time
}

func NewClient(cfg Config) *Client {
	return &Client{
		baseURL:    cfg.NormalizedBaseURL(),
		appID:      strings.TrimSpace(cfg.AppID),
		appSecret:  strings.TrimSpace(cfg.AppSecret),
		httpClient: &http.Client{Timeout: 10 * time.Second},
		now:        time.Now,
	}
}

func (c *Client) SetHTTPClient(hc *http.Client) {
	if hc != nil {
		c.httpClient = hc
	}
}

func (c *Client) GenerateTicket(ctx context.Context, redirectURL string) (*TicketGenerateData, error) {
	body := map[string]string{"redirect_url": strings.TrimSpace(redirectURL)}
	var env envelope[TicketGenerateData]
	if err := c.do(ctx, http.MethodPost, "/oauth/ticket/generate", body, "", &env); err != nil {
		return nil, err
	}
	return &env.Data, nil
}

func (c *Client) RedeemTicket(ctx context.Context, ticket string) (*TicketRedeemData, error) {
	body := map[string]string{"ticket": strings.TrimSpace(ticket)}
	var env envelope[TicketRedeemData]
	if err := c.do(ctx, http.MethodPost, "/oauth/ticket/redeem", body, "", &env); err != nil {
		return nil, err
	}
	return &env.Data, nil
}

func (c *Client) RedeemIntrospect(ctx context.Context, introspectToken string) (*IntrospectRedeemData, error) {
	var env envelope[IntrospectRedeemData]
	if err := c.do(ctx, http.MethodGet, "/oauth/introspect/redeem", nil, introspectToken, &env); err != nil {
		return nil, err
	}
	return &env.Data, nil
}

func (c *Client) RotateIntrospect(ctx context.Context, introspectToken string) (*IntrospectRotateData, error) {
	var env envelope[IntrospectRotateData]
	if err := c.do(ctx, http.MethodGet, "/oauth/introspect/rotate", nil, introspectToken, &env); err != nil {
		return nil, err
	}
	return &env.Data, nil
}

func (c *Client) RequireClaim(ctx context.Context, introspectToken, subjectID, required string) (*RequireClaimData, error) {
	body := map[string]string{"required": strings.TrimSpace(required)}
	if strings.TrimSpace(introspectToken) == "" && strings.TrimSpace(subjectID) != "" {
		// Note: MIAOMC Passport API specifies camelCase "subjectId" for offline lookup mode.
		body["subjectId"] = strings.TrimSpace(subjectID)
	}
	var env envelope[RequireClaimData]
	if err := c.do(ctx, http.MethodPost, "/oauth/introspect/require", body, introspectToken, &env); err != nil {
		return nil, err
	}
	return &env.Data, nil
}

func Sign(appID, appSecret, nonce, expiredAt string, rawBody []byte) string {
	mac := hmac.New(sha256.New, []byte(appSecret))
	mac.Write([]byte(appID))
	mac.Write([]byte(":"))
	mac.Write([]byte(nonce))
	mac.Write([]byte(":"))
	mac.Write([]byte(expiredAt))
	mac.Write([]byte(":"))
	mac.Write(rawBody)
	return hex.EncodeToString(mac.Sum(nil))
}

func (c *Client) do(ctx context.Context, method, path string, body any, introspectToken string, out any) error {
	upperMethod := strings.ToUpper(method)
	fullURL := c.baseURL + "/" + strings.TrimLeft(path, "/")

	var rawBody []byte
	var err error
	hasBody := upperMethod != http.MethodGet && upperMethod != http.MethodHead && body != nil
	if hasBody {
		rawBody, err = json.Marshal(body)
		if err != nil {
			return fmt.Errorf("marshal passport request: %w", err)
		}
	}

	nonceBytes := make([]byte, 16)
	if _, err := rand.Read(nonceBytes); err != nil {
		return fmt.Errorf("generate passport nonce: %w", err)
	}
	nonce := hex.EncodeToString(nonceBytes)
	expiredAt := strconv.FormatInt(c.now().Unix()+60, 10)
	signature := Sign(c.appID, c.appSecret, nonce, expiredAt, rawBody)

	var reader io.Reader
	if hasBody {
		reader = bytes.NewReader(rawBody)
	}

	req, err := http.NewRequestWithContext(ctx, upperMethod, fullURL, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("x-miaomc-app-id", c.appID)
	req.Header.Set("x-miaomc-app-nonce", nonce)
	req.Header.Set("x-miaomc-signature-expired-at", expiredAt)
	req.Header.Set("x-miaomc-signature", signature)
	if hasBody {
		req.Header.Set("Content-Type", "application/json")
	}
	if tok := strings.TrimSpace(introspectToken); tok != "" {
		req.Header.Set("x-miaomc-introspect", tok)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return err
	}
	reqID := resp.Header.Get("x-miaomc-passport-request")
	retryAfter := resp.Header.Get("retry-after")

	var meta struct {
		Status  bool   `json:"status"`
		Code    int    `json:"code"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(respBytes, &meta)

	if resp.StatusCode >= 400 || (len(respBytes) > 0 && !meta.Status) {
		code := meta.Code
		if code == 0 {
			code = resp.StatusCode
		}
		return &APIError{
			StatusCode: resp.StatusCode,
			Code:       code,
			Message:    meta.Message,
			RequestID:  reqID,
			RetryAfter: retryAfter,
		}
	}

	if out != nil {
		if err := json.Unmarshal(respBytes, out); err != nil {
			return fmt.Errorf("decode passport response: %w", err)
		}
	}
	return nil
}
