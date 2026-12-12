package oauthbridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
)

const (
	requestTimeout  = 15 * time.Second
	maxResponseSize = 1 << 20
	userAgent       = "gh-heatmap-backend/oauthbridge"
)

var (
	// ErrBusy reports that another provider's OAuth flow is already active.
	ErrBusy = errors.New("oauth bridge flow is busy")
	// ErrDisabled reports that the client lacks a bridge URL or shared secret.
	ErrDisabled = errors.New("oauth bridge is disabled")
	// ErrBridge reports transport, HTTP, or protocol failures from the bridge.
	ErrBridge = errors.New("oauth bridge request failed")
	// ErrRateLimited reports the Worker owner's request budget was exhausted.
	ErrRateLimited = errors.New("oauth bridge rate limited")
)

// Client sends authenticated requests to the OAuth bridge.
type Client struct {
	baseURL    string
	secret     string
	httpClient *http.Client
}

// Result is the OAuth flow state returned by the bridge.
type Result struct {
	Status   string `json:"status"`
	Provider string `json:"provider,omitempty"`
	Identity string `json:"identity,omitempty"`
	FlowID   string `json:"flow_id,omitempty"`
	Error    string `json:"error,omitempty"`
}

// New creates a bridge client with a bounded request timeout.
func New(baseURL, secret string) *Client {
	return &Client{
		baseURL: strings.TrimRight(baseURL, "/"),
		secret:  secret,
		httpClient: &http.Client{
			Timeout: requestTimeout,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// Start begins an authorization flow and returns the provider authorization URL.
func (c *Client) Start(ctx context.Context, ownerKey, provider string) (string, error) {
	if c == nil || c.baseURL == "" || c.secret == "" {
		return "", ErrDisabled
	}
	if !validOwnerKey(ownerKey) || !validProvider(provider) {
		return "", fmt.Errorf("%w: invalid start request", ErrBridge)
	}

	body, err := json.Marshal(struct {
		OwnerKey string `json:"owner_key"`
		Provider string `json:"provider"`
	}{OwnerKey: ownerKey, Provider: provider})
	if err != nil {
		return "", fmt.Errorf("%w: could not encode start request", ErrBridge)
	}

	response, err := c.post(ctx, "/api/auth/start", body)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()

	payload, err := readResponse(response)
	if err != nil {
		return "", err
	}
	if isRateLimitResponse(response.StatusCode, payload) {
		return "", ErrRateLimited
	}
	if response.StatusCode == http.StatusConflict {
		var result struct {
			Status string `json:"status"`
			Error  string `json:"error"`
		}
		if json.Unmarshal(payload, &result) == nil && result.Status == "error" && result.Error == "busy" {
			return "", ErrBusy
		}
		return "", fmt.Errorf("%w: unexpected HTTP status %d", ErrBridge, response.StatusCode)
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return "", fmt.Errorf("%w: unexpected HTTP status %d", ErrBridge, response.StatusCode)
	}

	var result struct {
		Status           string `json:"status"`
		AuthorizationURL string `json:"authorization_url"`
	}
	if err := json.Unmarshal(payload, &result); err != nil || result.Status != "started" {
		return "", fmt.Errorf("%w: invalid start response", ErrBridge)
	}
	if !ValidAuthorizationURL(provider, result.AuthorizationURL) {
		return "", fmt.Errorf("%w: invalid authorization URL", ErrBridge)
	}
	return result.AuthorizationURL, nil
}

// Result polls the bridge for the current authorization flow state.
func (c *Client) Result(ctx context.Context, ownerKey string) (Result, error) {
	if c == nil || c.baseURL == "" || c.secret == "" {
		return Result{}, ErrDisabled
	}
	if !validOwnerKey(ownerKey) {
		return Result{}, fmt.Errorf("%w: invalid result request", ErrBridge)
	}

	body, err := json.Marshal(struct {
		OwnerKey string `json:"owner_key"`
	}{OwnerKey: ownerKey})
	if err != nil {
		return Result{}, fmt.Errorf("%w: could not encode result request", ErrBridge)
	}

	response, err := c.post(ctx, "/api/auth/result", body)
	if err != nil {
		return Result{}, err
	}
	defer response.Body.Close()

	payload, err := readResponse(response)
	if err != nil {
		return Result{}, err
	}
	if isRateLimitResponse(response.StatusCode, payload) {
		return Result{}, ErrRateLimited
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return Result{}, fmt.Errorf("%w: unexpected HTTP status %d", ErrBridge, response.StatusCode)
	}

	var result Result
	var fields map[string]json.RawMessage
	if json.Unmarshal(payload, &result) != nil || json.Unmarshal(payload, &fields) != nil {
		return Result{}, fmt.Errorf("%w: invalid result response", ErrBridge)
	}
	switch result.Status {
	case "idle", "pending":
		if !exactFields(fields, "status") {
			return Result{}, fmt.Errorf("%w: invalid result response", ErrBridge)
		}
	case "complete":
		if !exactFields(fields, "status", "provider", "identity", "flow_id") || !validProvider(result.Provider) || result.Identity == "" || !validFlowID(result.FlowID) || result.Error != "" {
			return Result{}, fmt.Errorf("%w: invalid result response", ErrBridge)
		}
	case "error":
		if !exactFields(fields, "status", "provider", "error", "flow_id") || !validProvider(result.Provider) || !validFlowID(result.FlowID) || result.Identity != "" {
			return Result{}, fmt.Errorf("%w: invalid result response", ErrBridge)
		}
		switch result.Error {
		case "expired", "denied", "provider", "invalid_response":
		default:
			return Result{}, fmt.Errorf("%w: invalid result response", ErrBridge)
		}
	default:
		return Result{}, fmt.Errorf("%w: invalid result response", ErrBridge)
	}
	return result, nil
}

func exactFields(fields map[string]json.RawMessage, names ...string) bool {
	if len(fields) != len(names) {
		return false
	}
	for _, name := range names {
		if _, ok := fields[name]; !ok {
			return false
		}
	}
	return true
}

func isRateLimitResponse(status int, payload []byte) bool {
	if status != http.StatusTooManyRequests {
		return false
	}
	var result struct {
		Status string `json:"status"`
		Error  string `json:"error"`
	}
	return json.Unmarshal(payload, &result) == nil && result.Status == "error" && result.Error == "ratelimit"
}

// ValidAuthorizationURL accepts only a provider's exact HTTPS authorization endpoint.
func ValidAuthorizationURL(provider, raw string) bool {
	if strings.IndexFunc(raw, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 || strings.Contains(raw, "#") {
		return false
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil || parsed.Opaque != "" || parsed.RawPath != "" {
		return false
	}
	switch provider {
	case "github":
		return parsed.Host == "github.com" && parsed.Path == "/login/oauth/authorize"
	case "wakatime":
		return parsed.Host == "wakatime.com" && parsed.Path == "/oauth/authorize"
	default:
		return false
	}
}

func validProvider(provider string) bool {
	return provider == "github" || provider == "wakatime"
}

func validOwnerKey(ownerKey string) bool {
	if len(ownerKey) != 64 {
		return false
	}
	for _, c := range ownerKey {
		if !(c >= 'a' && c <= 'f' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

func validFlowID(flowID string) bool {
	if len(flowID) != 43 {
		return false
	}
	for _, c := range flowID {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// Acknowledge clears only the matching terminal OAuth flow from the bridge.
func (c *Client) Acknowledge(ctx context.Context, ownerKey, flowID string) error {
	if c == nil || c.baseURL == "" || c.secret == "" {
		return ErrDisabled
	}
	if !validOwnerKey(ownerKey) || !validFlowID(flowID) {
		return fmt.Errorf("%w: invalid acknowledgement request", ErrBridge)
	}

	body, err := json.Marshal(struct {
		OwnerKey string `json:"owner_key"`
		FlowID   string `json:"flow_id"`
	}{OwnerKey: ownerKey, FlowID: flowID})
	if err != nil {
		return fmt.Errorf("%w: could not encode acknowledgement request", ErrBridge)
	}
	return c.postStatus(ctx, "/api/auth/ack", body, "acknowledged")
}

// Cancel invalidates a provider's session, including an in-progress callback.
func (c *Client) Cancel(ctx context.Context, ownerKey, provider string) error {
	if c == nil || c.baseURL == "" || c.secret == "" {
		return ErrDisabled
	}
	if !validOwnerKey(ownerKey) || !validProvider(provider) {
		return fmt.Errorf("%w: invalid cancellation request", ErrBridge)
	}
	body, err := json.Marshal(struct {
		OwnerKey string `json:"owner_key"`
		Provider string `json:"provider"`
	}{OwnerKey: ownerKey, Provider: provider})
	if err != nil {
		return fmt.Errorf("%w: could not encode cancellation request", ErrBridge)
	}
	return c.postStatus(ctx, "/api/auth/cancel", body, "cancelled")
}

func (c *Client) postStatus(ctx context.Context, path string, body []byte, status string) error {
	response, err := c.post(ctx, path, body)
	if err != nil {
		return err
	}
	defer response.Body.Close()

	payload, err := readResponse(response)
	if err != nil {
		return err
	}
	if isRateLimitResponse(response.StatusCode, payload) {
		return ErrRateLimited
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("%w: unexpected HTTP status %d", ErrBridge, response.StatusCode)
	}

	var result struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(payload, &result); err != nil || result.Status != status {
		return fmt.Errorf("%w: invalid status response", ErrBridge)
	}
	return nil
}

func (c *Client) post(ctx context.Context, path string, body []byte) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("%w: could not create request", ErrBridge)
	}
	request.Header.Set("Authorization", "Bearer "+c.secret)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", userAgent)

	response, err := c.httpClient.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("%w: %v", ErrBridge, ctx.Err())
		}
		return nil, fmt.Errorf("%w: transport error", ErrBridge)
	}
	return response, nil
}

func readResponse(response *http.Response) ([]byte, error) {
	payload, err := io.ReadAll(io.LimitReader(response.Body, maxResponseSize+1))
	if err != nil {
		return nil, fmt.Errorf("%w: could not read response", ErrBridge)
	}
	if len(payload) > maxResponseSize {
		return nil, fmt.Errorf("%w: response is too large", ErrBridge)
	}
	return payload, nil
}
