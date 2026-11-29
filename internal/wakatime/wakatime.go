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
	"net/url"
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
// Ключ уходит только в заголовке/параметре и нигде не попадает в логи и ошибки.
func (c *Client) CurrentUserID(ctx context.Context, apiKey string) (string, error) {
	raw := apiKey
	apiKey = normalizeKey(apiKey)
	slog.Info("wakatime key check", "raw_len", len(raw), "clean_len", len(apiKey),
		"charset_ok", keyRe.MatchString(apiKey))
	if apiKey == "" {
		return "", ErrInvalidKey
	}

	// 1) Основной путь: HTTP Basic auth (формат из доков WakaTime).
	id, status, body, err := c.getUsersCurrent(ctx, apiKey, false)
	if err != nil {
		return "", err // rate limit, битый JSON, обрыв сети
	}
	if id != "" {
		return id, nil
	}
	// Фолбэк имеет смысл только для отказа авторизации (401/403);
	// прочие статусы — не проблема ключа.
	if status != http.StatusUnauthorized && status != http.StatusForbidden {
		return "", fmt.Errorf("wakatime: unexpected status %d", status)
	}
	// 2) Фолбэк: ключ query-параметром ?api_key= (тоже из доков).
	// WakaTime мог отдать 401/403 на basic для write-only ключа.
	slog.Info("wakatime basic auth failed", "status", status, "body", truncate(body))
	id, status, body, err = c.getUsersCurrent(ctx, apiKey, true)
	if err != nil {
		return "", err
	}
	if id != "" {
		return id, nil
	}
	slog.Info("wakatime api_key param failed", "status", status, "body", truncate(body))
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return "", ErrInvalidKey
	case status == http.StatusTooManyRequests:
		return "", ErrRateLimit
	default:
		return "", fmt.Errorf("wakatime: unexpected status %d", status)
	}
}

// getUsersCurrent делает GET /users/current; apiKeyParam=true отправляет ключ
// query-параметром вместо заголовка. Возвращает id (пустой при неудаче),
// статус и тело ответа для диагностики.
func (c *Client) getUsersCurrent(ctx context.Context, apiKey string, apiKeyParam bool) (id string, status int, body string, err error) {
	u := c.apiBase + "/users/current"
	if apiKeyParam {
		u += "?api_key=" + url.QueryEscape(apiKey)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", 0, "", err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json")
	if !apiKeyParam {
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(apiKey)))
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return "", 0, "", err
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	status = resp.StatusCode

	switch {
	case status == http.StatusTooManyRequests:
		return "", status, string(raw), ErrRateLimit
	case status != http.StatusOK:
		return "", status, string(raw), nil
	}

	var out currentUser
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", status, string(raw), ErrBadResponse
	}
	id = strings.ToLower(strings.TrimSpace(out.Data.ID))
	if !uuidRe.MatchString(id) {
		return "", status, string(raw), ErrBadResponse
	}
	return id, status, string(raw), nil
}

func truncate(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 200 {
		return s[:200]
	}
	return s
}
