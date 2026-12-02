package wakatime

import (
	"context"
	"encoding/base64"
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
	// ErrInvalidKey: ключ пустой, неверный или отозван (401/403).
	ErrInvalidKey = errors.New("wakatime: invalid api key")
	// ErrRateLimit: WakaTime вернул 429.
	ErrRateLimit = errors.New("wakatime: rate limit")
	// ErrBadResponse: ответ не JSON или id не похож на UUID.
	ErrBadResponse = errors.New("wakatime: bad response")
)

var uuidRe = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// keyRe: допустимые символы ключа WakaTime (печатный ASCII).
var keyRe = regexp.MustCompile(`^[0-9A-Za-z._-]{20,64}$`)

// normalizeKey чистит ввод: невидимые символы (BOM, zero-width, управляющие)
// из копипаста обрезаются до TrimSpace и ломают авторизацию.
func normalizeKey(key string) string {
	var b strings.Builder
	for _, r := range key {
		if r >= 0x20 && r < 0x7f {
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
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

// CurrentUserID возвращает UUID владельца API-ключа (GET /users/current).
// Ключ уходит только в заголовке Authorization и нигде не попадает в URL, логи и ошибки.
func (c *Client) CurrentUserID(ctx context.Context, apiKey string) (string, error) {
	raw := apiKey
	apiKey = normalizeKey(apiKey)
	slog.Info("wakatime key check", "raw_len", len(raw), "clean_len", len(apiKey),
		"charset_ok", keyRe.MatchString(apiKey))
	if apiKey == "" {
		return "", ErrInvalidKey
	}

	id, status, err := c.getUsersCurrent(ctx, apiKey)
	if err != nil {
		return "", err // rate limit, битый JSON, обрыв сети
	}
	if id != "" {
		return id, nil
	}
	// Никакого fallback с ?api_key=: ключ в query утекает в логи прокси и URL.
	// Если WakaTime не принимает Basic — это ошибка ключа, а не повод светить его.
	slog.Info("wakatime auth failed", "status", status)
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return "", ErrInvalidKey
	case status == http.StatusTooManyRequests:
		return "", ErrRateLimit
	default:
		return "", fmt.Errorf("wakatime: unexpected status %d", status)
	}
}

// getUsersCurrent делает GET /users/current с ключом только в Basic Authorization.
// Возвращает id (пустой при неудаче) и HTTP-статус; тело ответа никуда не логируется.
func (c *Client) getUsersCurrent(ctx context.Context, apiKey string) (id string, status int, err error) {
	u := c.apiBase + "/users/current"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(apiKey)))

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
