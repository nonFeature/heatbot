package wakatime

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	// ErrInvalidKey: ключ пустой, неверный или отозван (401/403).
	ErrInvalidKey = errors.New("wakatime: invalid api key")
	// ErrRateLimit: WakaTime вернул 429.
	ErrRateLimit = errors.New("wakatime: rate limit")
	// ErrBadResponse: ответ не JSON или id не похож на UUID.
	ErrBadResponse = errors.New("wakatime: bad response")
)

var uuidRe = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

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

// CurrentUserID возвращает UUID владельца API-ключа (GET /users/current).
// Ключ уходит только в заголовке и нигде не попадает в ошибки.
func (c *Client) CurrentUserID(ctx context.Context, apiKey string) (string, error) {
	apiKey = strings.TrimSpace(apiKey)
	if apiKey == "" {
		return "", ErrInvalidKey
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.apiBase+"/users/current", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(apiKey)))

	resp, err := c.http.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return "", ErrInvalidKey
	case resp.StatusCode == http.StatusTooManyRequests:
		return "", ErrRateLimit
	case resp.StatusCode != http.StatusOK:
		return "", fmt.Errorf("wakatime: unexpected status %d", resp.StatusCode)
	}

	var out currentUser
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(&out); err != nil {
		return "", ErrBadResponse
	}
	id := strings.ToLower(strings.TrimSpace(out.Data.ID))
	if !uuidRe.MatchString(id) {
		return "", ErrBadResponse
	}
	return id, nil
}