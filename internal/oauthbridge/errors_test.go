package oauthbridge

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type bridgeRoundTripFunc func(*http.Request) (*http.Response, error)

func (f bridgeRoundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

type failingBridgeBody struct{}

func (failingBridgeBody) Read([]byte) (int, error) {
	return 0, errors.New("secret-body-marker https://private.example/?token=secret-token-marker")
}

func (failingBridgeBody) Close() error { return nil }

func bridgeOperations(client *Client) map[string]func() error {
	ownerKey := strings.Repeat("a", 64)
	return map[string]func() error{
		"start": func() error { _, err := client.Start(context.Background(), ownerKey, "github"); return err },
		"result": func() error { _, err := client.Result(context.Background(), ownerKey); return err },
		"ack": func() error { return client.Acknowledge(context.Background(), ownerKey, testFlowID) },
		"cancel": func() error { return client.Cancel(context.Background(), ownerKey, "wakatime") },
	}
}

func TestAllClientErrorsRedactResponseAndTransportDetails(t *testing.T) {
	for _, failure := range []string{"http", "invalid JSON", "oversized", "transport", "body read"} {
		t.Run(failure, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch failure {
				case "http":
					w.WriteHeader(http.StatusBadGateway)
					_, _ = io.WriteString(w, "secret-body-marker secret-token-marker")
				case "invalid JSON":
					_, _ = io.WriteString(w, "secret-body-marker secret-token-marker")
				case "oversized":
					_, _ = io.WriteString(w, "secret-body-marker"+strings.Repeat("x", maxResponseSize))
				default:
					t.Error("unexpected HTTP call")
				}
			}))
			defer server.Close()
			client := New(server.URL, "secret-token-marker")
			switch failure {
			case "transport":
				client.httpClient.Transport = bridgeRoundTripFunc(func(*http.Request) (*http.Response, error) {
					return nil, errors.New("secret-body-marker https://private.example/?token=secret-token-marker")
				})
			case "body read":
				client.httpClient.Transport = bridgeRoundTripFunc(func(*http.Request) (*http.Response, error) {
					return &http.Response{StatusCode: http.StatusOK, Body: failingBridgeBody{}}, nil
				})
			}
			for name, operation := range bridgeOperations(client) {
				t.Run(name, func(t *testing.T) {
					err := operation()
					if !errors.Is(err, ErrBridge) {
						t.Fatalf("error = %v, want ErrBridge", err)
					}
					for _, secret := range []string{"secret-token-marker", "secret-body-marker", server.URL, "private.example"} {
						if strings.Contains(err.Error(), secret) {
							t.Fatalf("client error leaked %q: %v", secret, err)
						}
					}
				})
			}
		})
	}
}

func TestAllMethodsReturnDisabledWithoutBridgeSettings(t *testing.T) {
	for _, client := range []*Client{nil, New("", "secret"), New("https://bridge.example", "")} {
		for name, operation := range bridgeOperations(client) {
			if err := operation(); !errors.Is(err, ErrDisabled) {
				t.Errorf("%s error = %v, want ErrDisabled", name, err)
			}
		}
	}
}
