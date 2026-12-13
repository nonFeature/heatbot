package inline

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nonFeature/heatbot/internal/oauthbridge"
)

func newHTTPBudgetHandler(t *testing.T, resultJSON string) (*Handler, *[]string) {
	t.Helper()
	requests := []string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/auth/start":
			_, _ = w.Write([]byte(`{"status":"started","authorization_url":"https://github.com/login/oauth/authorize?state=opaque.signed.state"}`))
		case "/api/auth/result":
			_, _ = w.Write([]byte(resultJSON))
		case "/api/auth/ack":
			_, _ = w.Write([]byte(`{"status":"acknowledged"}`))
		case "/api/auth/cancel":
			_, _ = w.Write([]byte(`{"status":"cancelled"}`))
		default:
			t.Errorf("unexpected bridge path %q", r.URL.Path)
		}
	}))
	t.Cleanup(server.Close)
	h := newOAuthHandler(t, oauthbridge.New(server.URL, "bridge-secret"))
	h.Now = func() time.Time { return time.Unix(1_800_000_000, 0) }
	return h, &requests
}

func TestOAuthBridgeDailyBudgetBlocksEveryOutboundOperation(t *testing.T) {
	for _, query := range []string{"l", "w", "u", "d", "dw", "c", "cw"} {
		for _, bound := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/bound=%v", query, bound), func(t *testing.T) {
				h, requests := newHTTPBudgetHandler(t, `{"status":"pending"}`)
				markTestFlow(t, h, "")
				h.limiter.limits.OAuthBridgePerDay = 1
				if bound {
					// Bind only for cancellation variants; starts must reach their guard.
					if query == "d" {
						if err := h.Store.ActivateOAuth(1001, "octocat"); err != nil {
							t.Fatal(err)
						}
					} else if query == "dw" {
						if err := h.Store.SetWakatime(1001, testWakaID); err != nil {
							t.Fatal(err)
						}
					}
				}
				_ = h.Handle(context.Background(), 1001, "u") // One actual HTTP call exhausts the shared budget.
				if len(*requests) != 1 {
					t.Fatalf("initial HTTP calls = %v", *requests)
				}
				if got := h.Handle(context.Background(), 1001, query); got != "err ratelimit" {
					t.Fatalf("exhausted operation %s = %q, want err ratelimit", query, got)
				}
				if len(*requests) != 1 {
					t.Fatalf("exhausted operation made HTTP calls: %v", *requests)
				}
			})
		}
	}
}

func TestOAuthBridgeAcknowledgementsShareBudgetAcrossTerminalVariants(t *testing.T) {
	for _, variant := range []struct{ name, status, provider, identity, code string }{
		{"github_complete", "complete", "github", "octocat", ""},
		{"wakatime_complete", "complete", "wakatime", testWakaID, ""},
		{"invalid_github", "complete", "github", "bad identity", ""},
		{"invalid_wakatime", "complete", "wakatime", "bad identity", ""},
		{"terminal_error", "error", "github", "", "expired"},
	} {
		t.Run(variant.name, func(t *testing.T) {
			payload := fmt.Sprintf(`{"status":%q,"provider":%q,"flow_id":%q,`, variant.status, variant.provider, bridgeFlowID)
			if variant.status == "error" {
				payload += fmt.Sprintf(`"error":%q}`, variant.code)
			} else {
				payload += fmt.Sprintf(`"identity":%q}`, variant.identity)
			}
			h, requests := newHTTPBudgetHandler(t, payload)
			markTestFlow(t, h, variant.provider)
			h.limiter.limits.OAuthBridgePerDay = 1
			if got := h.Handle(context.Background(), 1001, "u"); got != "err ratelimit" {
				t.Fatalf("ack without budget = %q, want err ratelimit", got)
			}
			if len(*requests) != 1 || (*requests)[0] != "/api/auth/result" {
				t.Fatalf("ack bypassed request budget: %v", *requests)
			}
			if variant.name == "github_complete" || variant.name == "wakatime_complete" {
				user, err := h.Store.Get(1001)
				if err != nil || (user.Login != variant.identity && user.WakatimeID != variant.identity) {
					t.Fatalf("blocked ack lost completed data: %+v, %v", user, err)
				}
			}
		})
	}
}

func TestOAuthBridgeZeroRateConfigFailsClosed(t *testing.T) {
	h, requests := newHTTPBudgetHandler(t, `{"status":"idle"}`)
	bridge := h.Bridge
	h = New(h.Store, RateConfig{})
	h.Bridge = bridge
	h.Now = func() time.Time { return time.Unix(1_800_000_000, 0) }
	if got := h.Handle(context.Background(), 1001, "l"); got != "err ratelimit" {
		t.Fatalf("zero-budget request = %q, want err ratelimit", got)
	}
	if len(*requests) != 0 {
		t.Fatalf("zero-budget handler made HTTP calls: %v", *requests)
	}
}

func TestOAuthBridgeReservationDBFailureFailsClosed(t *testing.T) {
	for _, query := range []string{"l", "w", "u", "d", "dw", "c", "cw"} {
		t.Run(query, func(t *testing.T) {
			h, requests := newHTTPBudgetHandler(t, `{"status":"idle"}`)
			if err := h.Store.Close(); err != nil {
				t.Fatal(err)
			}
			if got := h.Handle(context.Background(), 1001, query); got != "err db" {
				t.Fatalf("closed database %s = %q", query, got)
			}
			if len(*requests) != 0 {
				t.Fatalf("database failure made HTTP calls: %v", *requests)
			}
		})
	}
}

func TestOAuthBridgeWorkerRateLimitInlineMapping(t *testing.T) {
	for _, query := range []string{"l", "w", "u", "d", "dw", "c", "cw"} {
		t.Run(query, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"status":"error","error":"ratelimit"}`))
			}))
			defer server.Close()
			h := newOAuthHandler(t, oauthbridge.New(server.URL, "bridge-secret"))
			markTestFlow(t, h, "")
			if got := h.Handle(context.Background(), 1001, query); got != "err ratelimit" {
				t.Fatalf("Worker 429 on %s = %q", query, got)
			}
		})
	}
}

func TestOAuthBridgeWorkerRateLimitDuringAckPreservesCompletedBinding(t *testing.T) {
	requests := []string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/auth/result" {
			_, _ = w.Write([]byte(fmt.Sprintf(`{"status":"complete","provider":"github","identity":"octocat","flow_id":%q}`, bridgeFlowID)))
			return
		}
		if r.URL.Path == "/api/auth/ack" {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"status":"error","error":"ratelimit"}`))
			return
		}
		t.Errorf("unexpected bridge path %q", r.URL.Path)
	}))
	defer server.Close()

	h := newOAuthHandler(t, oauthbridge.New(server.URL, "bridge-secret"))
	markTestFlow(t, h, "github")
	h.limiter.limits.OAuthBridgePerDay = 2
	if got := h.Handle(context.Background(), 1001, "u"); got != "err ratelimit" {
		t.Fatalf("429 acknowledgement response = %q, want err ratelimit", got)
	}
	if len(requests) != 2 || requests[0] != "/api/auth/result" || requests[1] != "/api/auth/ack" {
		t.Fatalf("bridge calls = %v, want result then ack", requests)
	}
	user, err := h.Store.Get(1001)
	if err != nil || user.Login != "octocat" {
		t.Fatalf("Worker 429 lost persisted completion: %+v, %v", user, err)
	}
}

func TestOAuthBridgeAckBudgetRetryPreservesCompletedBinding(t *testing.T) {
	bridge := &sessionOAuthBridge{current: OAuthResult{Status: "complete", Provider: "github", Identity: "octocat", FlowID: bridgeFlowID}}
	h := newOAuthHandler(t, bridge)
	h.limiter.limits.OAuthBridgePerDay = 3
	now := time.Unix(1_800_000_000, 0)
	h.Now = func() time.Time { return now }
	markTestFlow(t, h, "github")
	// Two old reservations expire while the Worker still retains the result.
	for range 2 {
		if ok, err := h.Store.ReserveOAuthBridgeRequest(1001, 3, now.Add(-24*time.Hour+time.Minute)); err != nil || !ok {
			t.Fatalf("seed reservation: %v, %v", ok, err)
		}
	}
	if got := h.Handle(context.Background(), 1001, "u"); got != "err ratelimit" {
		t.Fatalf("blocked ack = %q", got)
	}
	if bridge.ackCalls != 0 || bridge.current.Status != "complete" {
		t.Fatal("completion consumed despite blocked ack")
	}
	if user, err := h.Store.Get(1001); err != nil || user.Login != "octocat" {
		t.Fatalf("completed data not saved: %+v, %v", user, err)
	}
	now = now.Add(time.Minute)
	if got := h.Handle(context.Background(), 1001, "u"); !strings.Contains(got, "gh=octocat") {
		t.Fatalf("retried completion = %q", got)
	}
	if bridge.ackCalls != 1 || bridge.current.Status != "idle" {
		t.Fatal("retry did not acknowledge matching completion")
	}
}
