package adminapi

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

type OAuthStartRequest struct {
	Provider     string `json:"provider"`      // "drive" | "onedrive" | "googlecloudstorage"
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	RedirectURI  string `json:"redirect_uri"`
	Scope        string `json:"scope"`
}

type OAuthStartResponse struct {
	AuthURL     string `json:"auth_url"`
	RedirectURI string `json:"redirect_uri"`
	State       string `json:"state"`
	Hint        string `json:"hint"`
}

type OAuthExchangeRequest struct {
	Provider     string `json:"provider"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	RedirectURI  string `json:"redirect_uri"`
	CodeOrURL    string `json:"code_or_url"`
	Scope        string `json:"scope"`
	State        string `json:"state"`
}

type OAuthExchangeResponse struct {
	TokenJSON string `json:"token_json"`
}

func buildOAuthConfig(provider, clientID, clientSecret, redirectURI, scope string) (*oauth2.Config, error) {
	provider = strings.ToLower(strings.TrimSpace(provider))
	if strings.TrimSpace(clientID) == "" || strings.TrimSpace(clientSecret) == "" {
		return nil, fmt.Errorf("client_id and client_secret are required")
	}
	if strings.TrimSpace(redirectURI) == "" {
		redirectURI = "http://127.0.0.1:8787/callback"
	}

	switch provider {
	case "drive", "gdrive":
		s := strings.TrimSpace(scope)
		if s == "" || s == "drive" {
			s = "https://www.googleapis.com/auth/drive"
		} else if s == "drive.file" {
			s = "https://www.googleapis.com/auth/drive.file"
		} else if s == "drive.readonly" {
			s = "https://www.googleapis.com/auth/drive.readonly"
		}
		return &oauth2.Config{
			ClientID:     strings.TrimSpace(clientID),
			ClientSecret: strings.TrimSpace(clientSecret),
			RedirectURL:  redirectURI,
			Scopes:       strings.Split(s, " "),
			Endpoint:     google.Endpoint,
		}, nil

	case "googlecloudstorage", "gcs":
		return &oauth2.Config{
			ClientID:     strings.TrimSpace(clientID),
			ClientSecret: strings.TrimSpace(clientSecret),
			RedirectURL:  redirectURI,
			Scopes:       []string{"https://www.googleapis.com/auth/devstorage.full_control"},
			Endpoint:     google.Endpoint,
		}, nil

	case "onedrive":
		scopes := []string{"Files.Read", "Files.ReadWrite", "Files.Read.All", "Files.ReadWrite.All", "offline_access"}
		return &oauth2.Config{
			ClientID:     strings.TrimSpace(clientID),
			ClientSecret: strings.TrimSpace(clientSecret),
			RedirectURL:  redirectURI,
			Scopes:       scopes,
			Endpoint: oauth2.Endpoint{
				AuthURL:  "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
				TokenURL: "https://login.microsoftonline.com/common/oauth2/v2.0/token",
			},
		}, nil
	default:
		return nil, fmt.Errorf("oauth helper does not support provider %q", provider)
	}
}

func startOAuth(req OAuthStartRequest) (*OAuthStartResponse, error) {
	cfg, err := buildOAuthConfig(req.Provider, req.ClientID, req.ClientSecret, req.RedirectURI, req.Scope)
	if err != nil {
		return nil, err
	}
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	state := hex.EncodeToString(b)
	authURL := cfg.AuthCodeURL(state, oauth2.AccessTypeOffline, oauth2.ApprovalForce)
	return &OAuthStartResponse{
		AuthURL:     authURL,
		RedirectURI: cfg.RedirectURL,
		State:       state,
		Hint:        "在浏览器中打开授权链接并完成登录，随后将浏览器地址栏跳转后的完整 URL（或 code 参数值）粘贴回下方输入框即可换取 rclone 兼容 token。",
	}, nil
}

func exchangeOAuth(ctx context.Context, req OAuthExchangeRequest) (*OAuthExchangeResponse, error) {
	cfg, err := buildOAuthConfig(req.Provider, req.ClientID, req.ClientSecret, req.RedirectURI, req.Scope)
	if err != nil {
		return nil, err
	}
	if expectedState := strings.TrimSpace(req.State); expectedState != "" {
		if gotState := extractOAuthState(req.CodeOrURL); gotState != "" &&
			subtle.ConstantTimeCompare([]byte(gotState), []byte(expectedState)) != 1 {
			return nil, fmt.Errorf("oauth state mismatch: please restart authorization")
		}
	}
	code := extractOAuthCode(req.CodeOrURL)
	if code == "" {
		return nil, fmt.Errorf("no authorization code found in input")
	}
	tok, err := cfg.Exchange(ctx, code)
	if err != nil {
		return nil, fmt.Errorf("exchange token failed: %w", err)
	}
	data, err := json.Marshal(tok)
	if err != nil {
		return nil, err
	}
	return &OAuthExchangeResponse{TokenJSON: string(data)}, nil
}

func extractOAuthState(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || (!strings.Contains(raw, "://") && !strings.Contains(raw, "state=")) {
		return ""
	}
	parseTarget := raw
	if !strings.Contains(parseTarget, "://") {
		parseTarget = "http://localhost/?" + strings.TrimLeft(parseTarget, "?")
	}
	if u, err := url.Parse(parseTarget); err == nil {
		return u.Query().Get("state")
	}
	return ""
}

func extractOAuthCode(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "://") || strings.Contains(raw, "code=") {
		parseTarget := raw
		if !strings.Contains(parseTarget, "://") {
			parseTarget = "http://localhost/?" + strings.TrimLeft(parseTarget, "?")
		}
		if u, err := url.Parse(parseTarget); err == nil {
			if c := u.Query().Get("code"); c != "" {
				return c
			}
		}
	}
	return raw
}
