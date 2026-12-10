package oauthbridge

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestStartSendsBearerJSONAndReturnsAuthorizationURL(t *testing.T) {
	const ownerKey = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const secret = "bridge-secret"
	const authorizationURL = "https://github.com/login/oauth/authorize?state=test"

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/auth/start" {
			t.Errorf("request = %s %s, want POST /api/auth/start", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer "+secret {
			t.Errorf("Authorization = %q, want bearer secret", got)
		}
		if got := r.Header.Get("Content-Type"); got != "application/json" {
			t.Errorf("Content-Type = %q, want application/json", got)
		}
		if got := r.Header.Get("User-Agent"); got != "gh-heatmap-backend/oauthbridge" {
			t.Errorf("User-Agent = %q, want descriptive bridge client value", got)
		}
		var request struct {
			OwnerKey string `json:"owner_key"`
			Provider string `json:"provider"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Errorf("decode request: %v", err)
		}
		if request.OwnerKey != ownerKey || request.Provider != "github" {
			t.Errorf("request body = %+v, want owner key and github provider", request)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"started","authorization_url":"` + authorizationURL + `"}`))
	}))
	defer server.Close()

	got, err := New(server.URL, secret).Start(context.Background(), ownerKey, "github")
	if err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	if got != authorizationURL {
		t.Fatalf("Start() URL = %q, want %q", got, authorizationURL)
	}
}

func TestResultReturnsCompletedIdentity(t *testing.T) {
	const ownerKey = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/auth/result" {
			t.Errorf("request = %s %s, want POST /api/auth/result", r.Method, r.URL.Path)
		}
		var request struct {
			OwnerKey string `json:"owner_key"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Errorf("decode request: %v", err)
		}
		if request.OwnerKey != ownerKey {
			t.Errorf("owner_key = %q, want %q", request.OwnerKey, ownerKey)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"complete","provider":"github","identity":"octocat","flow_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`))
	}))
	defer server.Close()

	got, err := New(server.URL, "bridge-secret").Result(context.Background(), ownerKey)
	if err != nil {
		t.Fatalf("Result() error = %v", err)
	}
	payload, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]string
	if err := json.Unmarshal(payload, &fields); err != nil {
		t.Fatal(err)
	}
	if fields["status"] != "complete" || fields["provider"] != "github" || fields["identity"] != "octocat" ||
		fields["flow_id"] != strings.Repeat("a", 43) {
		t.Fatalf("Result() = %s, want completed identity with its flow ID", payload)
	}
}

func TestAcknowledgePostsOwnerKeyAndAcceptsAcknowledged(t *testing.T) {
	const ownerKey = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/auth/ack" {
			t.Errorf("request = %s %s, want POST /api/auth/ack", r.Method, r.URL.Path)
		}
		var request struct {
			OwnerKey string `json:"owner_key"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Errorf("decode request: %v", err)
		}
		if request.OwnerKey != ownerKey {
			t.Errorf("owner_key = %q, want %q", request.OwnerKey, ownerKey)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"acknowledged"}`))
	}))
	defer server.Close()

	if err := New(server.URL, "bridge-secret").Acknowledge(context.Background(), ownerKey, testFlowID); err != nil {
		t.Fatalf("Acknowledge() error = %v", err)
	}
}

func TestClientDoesNotFollowRedirects(t *testing.T) {
	var redirected atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirected.Store(true)
		_, _ = w.Write([]byte(`{"status":"started","authorization_url":"https://github.com/login"}`))
	}))
	defer target.Close()

	bridge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/capture", http.StatusTemporaryRedirect)
	}))
	defer bridge.Close()

	_, err := New(bridge.URL, "bridge-secret").Start(context.Background(), "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd", "github")
	if !errors.Is(err, ErrBridge) {
		t.Fatalf("Start() error = %v, want ErrBridge", err)
	}
	if redirected.Load() {
		t.Fatal("client followed a redirect away from the configured bridge")
	}
	if strings.Contains(err.Error(), target.URL) {
		t.Fatalf("error leaked redirect URL: %v", err)
	}
}

func TestResultPreservesIdlePendingAndWorkerErrorStatuses(t *testing.T) {
	tests := []struct {
		name string
		body string
		want Result
	}{
		{name: "idle", body: `{"status":"idle"}`, want: Result{Status: "idle"}},
		{name: "pending", body: `{"status":"pending"}`, want: Result{Status: "pending"}},
		{name: "worker error", body: `{"status":"error","provider":"github","flow_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","error":"expired"}`, want: Result{Status: "error", Provider: "github", FlowID: testFlowID, Error: "expired"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/api/auth/result" {
					t.Errorf("request = %s %s, want POST /api/auth/result", r.Method, r.URL.Path)
				}
				_, _ = w.Write([]byte(test.body))
			}))
			defer server.Close()

			got, err := New(server.URL, "bridge-secret").Result(context.Background(), "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee")
			if err != nil {
				t.Fatalf("Result() error = %v", err)
			}
			if got != test.want {
				t.Fatalf("Result() = %+v, want %+v", got, test.want)
			}
		})
	}
}

func TestErrorsDoNotLeakCredentialsResponseBodiesOrURLs(t *testing.T) {
	const secret = "very-secret-bridge-token"
	const bodyMarker = "provider-response-secret"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(bodyMarker))
	}))
	defer server.Close()

	_, err := New(server.URL, secret).Start(context.Background(), "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "github")
	if !errors.Is(err, ErrBridge) {
		t.Fatalf("Start() error = %v, want ErrBridge", err)
	}
	for _, forbidden := range []string{secret, bodyMarker, server.URL} {
		if strings.Contains(err.Error(), forbidden) {
			t.Errorf("error %q leaked %q", err, forbidden)
		}
	}
}

func TestOversizedResponseReturnsSafeBridgeError(t *testing.T) {
	const marker = "sensitive-response-content"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(marker + strings.Repeat("x", maxResponseSize)))
	}))
	defer server.Close()

	_, err := New(server.URL, "bridge-secret").Start(context.Background(), "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "github")
	if !errors.Is(err, ErrBridge) {
		t.Fatalf("Start() error = %v, want ErrBridge", err)
	}
	if strings.Contains(err.Error(), marker) {
		t.Fatalf("error leaked response content: %v", err)
	}
}

func TestStartBusyMapsToErrBusy(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"status":"error","error":"busy"}`))
	}))
	defer server.Close()

	_, err := New(server.URL, "bridge-secret").Start(context.Background(), "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "wakatime")
	if !errors.Is(err, ErrBusy) {
		t.Fatalf("Start() error = %v, want ErrBusy", err)
	}
}

func TestDisabledClientReturnsErrDisabled(t *testing.T) {
	for _, client := range []*Client{New("", "secret"), New("https://bridge.example", "")} {
		if _, err := client.Start(context.Background(), "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "github"); !errors.Is(err, ErrDisabled) {
			t.Errorf("Start() error = %v, want ErrDisabled", err)
		}
		if _, err := client.Result(context.Background(), "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"); !errors.Is(err, ErrDisabled) {
			t.Errorf("Result() error = %v, want ErrDisabled", err)
		}
		if err := client.Acknowledge(context.Background(), "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", testFlowID); !errors.Is(err, ErrDisabled) {
			t.Errorf("Acknowledge() error = %v, want ErrDisabled", err)
		}
	}
}
