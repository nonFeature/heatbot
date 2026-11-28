package githubapi

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	defaultAPIBase   = "https://api.github.com"
	defaultOAuthBase = "https://github.com/login"
	userAgent        = "gh-heatmap-backend"
	httpTimeout      = 15 * time.Second
)

var (
	// ErrPending — пользователь ещё не ввёл код на github.com/login/device.
	ErrPending = fmt.Errorf("authorization pending")
	// ErrSlowDown — GitHub просит опрашивать реже (мы его раздражаем частотой).
	ErrSlowDown = fmt.Errorf("slow down")
	// ErrExpired — код просрочен или уже использован.
	ErrExpired = fmt.Errorf("device code expired")
)

type Client struct {
	http      *http.Client
	apiBase   string
	oauthBase string
}

// New — клиент GitHub. Соединение всегда прямое: HTTP_PROXY/HTTPS_PROXY из окружения игнорируются.
func New() *Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return &Client{
		http:      &http.Client{Timeout: httpTimeout, Transport: transport},
		apiBase:   defaultAPIBase,
		oauthBase: defaultOAuthBase,
	}
}

func (c *Client) newRequest(ctx context.Context, method, rawURL string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	return req, nil
}

// postOAuth — запрос к github.com/login/*: GitHub отдаёт JSON только при Accept: application/json,
// а тело ждёт form-urlencoded. Без этих двух заголовков device flow молча ломается.
func (c *Client) postOAuth(ctx context.Context, path string, form url.Values) (*http.Response, error) {
	req, err := c.newRequest(ctx, http.MethodPost, c.oauthBase+path, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return c.http.Do(req)
}

// DeviceCode — ответ github.com/login/device/code.
type DeviceCode struct {
	DeviceCode      string `json:"device_code"`
	UserCode        string `json:"user_code"`
	VerificationURI string `json:"verification_uri"`
	ExpiresIn       int    `json:"expires_in"`
	Interval        int    `json:"interval"`
}

// StartDeviceFlow запускает OAuth device flow. Секрета не нужно: client_id публичен.
func (c *Client) StartDeviceFlow(ctx context.Context, clientID string) (DeviceCode, error) {
	form := url.Values{"client_id": {clientID}, "scope": {"read:user"}}
	resp, err := c.postOAuth(ctx, "/device/code", form)
	if err != nil {
		return DeviceCode{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests {
		return DeviceCode{}, fmt.Errorf("device/code rate limit (status %d)", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return DeviceCode{}, fmt.Errorf("device/code status %d", resp.StatusCode)
	}
	var out DeviceCode
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&out); err != nil {
		return DeviceCode{}, fmt.Errorf("device/code decode: %w", err)
	}
	if out.UserCode == "" || out.DeviceCode == "" {
		return DeviceCode{}, fmt.Errorf("device/code: empty answer")
	}
	if out.VerificationURI == "" {
		out.VerificationURI = "https://github.com/login/device"
	}
	return out, nil
}

// PollDeviceFlow меняет device_code на токен, забирает логин и сразу забывает токен.
func (c *Client) PollDeviceFlow(ctx context.Context, clientID, deviceCode string) (string, error) {
	form := url.Values{
		"client_id":   {clientID},
		"device_code": {deviceCode},
		"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
	}
	resp, err := c.postOAuth(ctx, "/oauth/access_token", form)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests {
		return "", fmt.Errorf("oauth rate limit (status %d)", resp.StatusCode)
	}
	if resp.StatusCode >= http.StatusInternalServerError {
		return "", fmt.Errorf("oauth status %d", resp.StatusCode)
	}

	var out struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&out); err != nil {
		return "", fmt.Errorf("oauth decode: %w", err)
	}
	switch out.Error {
	case "":
	case "authorization_pending":
		return "", ErrPending
	case "slow_down":
		return "", ErrSlowDown
	case "expired_token", "bad_verification_code", "incorrect_device_code":
		return "", ErrExpired
	default:
		return "", fmt.Errorf("oauth error: %s", out.Error)
	}
	if out.AccessToken == "" {
		return "", ErrPending
	}

	req, err := c.newRequest(ctx, http.MethodGet, c.apiBase+"/user", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Authorization", "Bearer "+out.AccessToken)
	userResp, err := c.http.Do(req)
	if err != nil {
		return "", err
	}
	defer userResp.Body.Close()
	if userResp.StatusCode == http.StatusTooManyRequests {
		return "", fmt.Errorf("user rate limit (status %d)", userResp.StatusCode)
	}
	if userResp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("user status %d", userResp.StatusCode)
	}
	var user struct {
		Login string `json:"login"`
	}
	if err := json.NewDecoder(io.LimitReader(userResp.Body, 1<<16)).Decode(&user); err != nil {
		return "", err
	}
	if user.Login == "" {
		return "", fmt.Errorf("empty login")
	}
	return user.Login, nil
}
