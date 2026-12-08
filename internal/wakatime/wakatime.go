package wakatime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"
)

const (
	defaultAPIBase = "https://wakatime.com/api/v1"
	userAgent      = "wk-heatmap-backend"
	httpTimeout    = 15 * time.Second
	maxBody        = 1 << 20
)

var (
	// ErrInvalidToken: access token is empty, invalid, or revoked (401/403).
	ErrInvalidToken = errors.New("wakatime: invalid OAuth token")
	// ErrRateLimit: WakaTime вернул 429.
	ErrRateLimit = errors.New("wakatime: rate limit")
	// ErrBadResponse: ответ не JSON или id не похож на UUID.
	ErrBadResponse = errors.New("wakatime: bad response")
)

var uuidRe = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// normalizeAccessToken removes surrounding whitespace from a pasted OAuth token.
func normalizeAccessToken(token string) string {
	return strings.TrimSpace(token)
}

type Client struct {
	http    *http.Client
	apiBase string
}

// New — клиент WakaTime. Соединение прямое: HTTP_PROXY/HTTPS_PROXY игнорируются.
func New() *Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return &Client{
		http:    &http.Client{Timeout: httpTimeout, Transport: transport},
		apiBase: defaultAPIBase,
	}
}

type currentUser struct {
	Data struct {
		ID string `json:"id"`
	} `json:"data"`
}

// CurrentUserID returns the UUID belonging to an OAuth access token.
// The token is sent to WakaTime only in the Bearer header; it is not logged or persisted.
func (c *Client) CurrentUserID(ctx context.Context, accessToken string) (string, error) {
	accessToken = normalizeAccessToken(accessToken)
	if accessToken == "" {
		return "", ErrInvalidToken
	}

	id, status, err := c.getUsersCurrent(ctx, accessToken)
	if err != nil {
		return "", err // rate limit, битый JSON, обрыв сети
	}
	if id != "" {
		return id, nil
	}
	// No query-string fallback: it could expose the OAuth token in URLs and proxy logs.
	// A failed Bearer request is an auth error, not a reason to leak the token.
	slog.Info("wakatime auth failed", "status", status)
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return "", ErrInvalidToken
	case status == http.StatusTooManyRequests:
		return "", ErrRateLimit
	default:
		return "", fmt.Errorf("wakatime: unexpected status %d", status)
	}
}

// getUsersCurrent requests /users/current with the OAuth token in Bearer Authorization.
// It returns the UUID and HTTP status; response bodies are never logged.
func (c *Client) getUsersCurrent(ctx context.Context, accessToken string) (id string, status int, err error) {
	u := c.apiBase + "/users/current"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+accessToken)

	resp, err := c.http.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	status = resp.StatusCode

	switch {
	case status == http.StatusTooManyRequests:
		return "", status, ErrRateLimit
	case status != http.StatusOK:
		return "", status, nil
	}

	var out currentUser
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", status, ErrBadResponse
	}
	id = strings.ToLower(strings.TrimSpace(out.Data.ID))
	if !uuidRe.MatchString(id) {
		return "", status, ErrBadResponse
	}
	return id, status, nil
}
