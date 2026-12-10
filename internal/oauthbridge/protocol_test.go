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

const testFlowID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func TestAcknowledgeRequiresFlowIDAndPostsIt(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		if r.Method != http.MethodPost || r.URL.Path != "/api/auth/ack" || len(body) != 2 || body["owner_key"] != strings.Repeat("a", 64) || body["flow_id"] != testFlowID {
			t.Errorf("ack request = %s %s %+v", r.Method, r.URL.Path, body)
		}
		_, _ = w.Write([]byte(`{"status":"acknowledged"}`))
	}))
	defer server.Close()
	client, ok := any(New(server.URL, "bridge-secret")).(interface {
		Acknowledge(context.Context, string, string) error
	})
	if !ok {
		t.Fatal("Acknowledge must require owner_key and flow_id")
	}
	if err := client.Acknowledge(context.Background(), strings.Repeat("a", 64), testFlowID); err != nil {
		t.Fatal(err)
	}
}

func TestCancelPostsOnlyOwnerAndProvider(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		if r.Method != http.MethodPost || r.URL.Path != "/api/auth/cancel" || len(body) != 2 || body["owner_key"] != strings.Repeat("a", 64) || body["provider"] != "wakatime" {
			t.Errorf("cancel request = %s %s %+v", r.Method, r.URL.Path, body)
		}
		_, _ = w.Write([]byte(`{"status":"cancelled"}`))
	}))
	defer server.Close()
	client, ok := any(New(server.URL, "bridge-secret")).(interface {
		Cancel(context.Context, string, string) error
	})
	if !ok {
		t.Fatal("Cancel must invalidate the owner's provider session")
	}
	if err := client.Cancel(context.Background(), strings.Repeat("a", 64), "wakatime"); err != nil {
		t.Fatal(err)
	}
}

func TestClientRejectsInvalidRequestFieldsWithoutCallingBridge(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{"status":"acknowledged"}`))
	}))
	defer server.Close()
	client := New(server.URL, "bridge-secret")
	ownerKey := strings.Repeat("a", 64)
	for _, badOwner := range []string{"", "short", strings.Repeat("g", 64), strings.Repeat("A", 64), ownerKey + " "} {
		if _, err := client.Start(context.Background(), badOwner, "github"); !errors.Is(err, ErrBridge) {
			t.Errorf("Start invalid owner error = %v", err)
		}
		if _, err := client.Result(context.Background(), badOwner); !errors.Is(err, ErrBridge) {
			t.Errorf("Result invalid owner error = %v", err)
		}
		if err := client.Acknowledge(context.Background(), badOwner, testFlowID); !errors.Is(err, ErrBridge) {
			t.Errorf("Acknowledge invalid owner error = %v", err)
		}
		if err := client.Cancel(context.Background(), badOwner, "github"); !errors.Is(err, ErrBridge) {
			t.Errorf("Cancel invalid owner error = %v", err)
		}
	}
	for _, provider := range []string{"", "GitHub", "other", "wakatime "} {
		if _, err := client.Start(context.Background(), ownerKey, provider); !errors.Is(err, ErrBridge) {
			t.Errorf("Start invalid provider error = %v", err)
		}
		if err := client.Cancel(context.Background(), ownerKey, provider); !errors.Is(err, ErrBridge) {
			t.Errorf("Cancel invalid provider error = %v", err)
		}
	}
	for _, flowID := range []string{"", "short", strings.Repeat("a", 42) + "+", testFlowID + " "} {
		if err := client.Acknowledge(context.Background(), ownerKey, flowID); !errors.Is(err, ErrBridge) {
			t.Errorf("Acknowledge invalid flow error = %v", err)
		}
	}
	if got := calls.Load(); got != 0 {
		t.Fatalf("invalid request fields caused %d bridge calls", got)
	}
}

func TestResultRejectsInvalidProtocolFields(t *testing.T) {
	for _, body := range []string{
		`{"status":"complete","provider":"github","identity":"octocat"}`,
		`{"status":"complete","provider":"github","identity":"octocat","flow_id":"short"}`,
		`{"status":"complete","provider":"github","identity":"octocat","flow_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa+"}`,
		`{"status":"error","provider":"github","error":"expired"}`,
		`{"status":"error","provider":"other","error":"expired","flow_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`,
		`{"status":"error","provider":"github","identity":"secret","error":"expired","flow_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`,
		`{"status":"pending","flow_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`,
		`{"status":"idle","provider":""}`,
		`{"status":"pending","unexpected":"secret"}`,
		`{"STATUS":"idle"}`,
		`{"status":"complete","PROVIDER":"github","identity":"octocat","flow_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`,
		`{"status":"error","provider":"github","ERROR":"expired","flow_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`,
	} {
		t.Run(body, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(body))
			}))
			defer server.Close()
			_, err := New(server.URL, "bridge-secret").Result(context.Background(), strings.Repeat("a", 64))
			if !errors.Is(err, ErrBridge) {
				t.Fatalf("Result() error = %v, want safe protocol rejection", err)
			}
		})
	}
}

func TestResultReturnsTerminalErrorsWithProviderAndFlowID(t *testing.T) {
	for _, provider := range []string{"github", "wakatime"} {
		for _, code := range []string{"expired", "denied", "provider", "invalid_response"} {
			t.Run(provider+"/"+code, func(t *testing.T) {
				body := `{"status":"error","provider":"` + provider + `","error":"` + code + `","flow_id":"` + testFlowID + `"}`
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_, _ = w.Write([]byte(body))
				}))
				defer server.Close()
				got, err := New(server.URL, "bridge-secret").Result(context.Background(), strings.Repeat("a", 64))
				if err != nil {
					t.Fatal(err)
				}
				payload, err := json.Marshal(got)
				if err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(string(payload), `"flow_id":"`+testFlowID+`"`) || got.Provider != provider || got.Error != code {
					t.Fatalf("terminal error = %s, want provider and flow ID", payload)
				}
			})
		}
	}
}
