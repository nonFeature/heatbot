package inline

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nonFeature/heatbot/internal/store"
)

func TestIdleProfileNeverCallsBridge(t *testing.T) {
	bridge := &sessionOAuthBridge{}
	h := newOAuthHandler(t, bridge)
	ctx := context.Background()
	for _, q := range []string{"u", "u - fresh", "u 1001 nonce"} {
		if got := h.Handle(ctx, 1001, q); got != "none" {
			t.Fatalf("%s: %q", q, got)
		}
	}
	bindGitHub(t, h, 1001, "octocat")
	if got := h.Handle(ctx, 1001, "u"); got != "info gh=octocat" {
		t.Fatalf("profile: %q", got)
	}
	if bridge.resultCalls != 0 {
		t.Fatalf("idle profiles polled Worker %d times", bridge.resultCalls)
	}
}

func TestOAuthMarkerSurvivesRestartAndClearsOnAck(t *testing.T) {
	ctx := context.Background()
	for _, cmd := range []string{"l", "w"} {
		t.Run(cmd, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "flow.db")
			b := &sessionOAuthBridge{current: OAuthResult{Status: "pending"}}
			open := func() *Handler {
				s, err := store.Open(path, "test-pepper")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { s.Close() })
				h := New(s, RateConfig{OAuthBridgePerDay: 10})
				h.Bridge = b
				return h
			}
			h := open()
			if got := h.Handle(ctx, 1001, cmd); !strings.HasPrefix(got, "auth ") {
				t.Fatal(got)
			}
			if err := h.Store.Close(); err != nil {
				t.Fatal(err)
			}
			h = open()
			if got := h.Handle(ctx, 1002, "u"); got != "none" {
				t.Fatalf("unrelated owner: %s", got)
			}
			if got := h.Handle(ctx, 1001, "u"); got != "pending" {
				t.Fatalf("lost after restart: %s", got)
			}
			b.current = OAuthResult{Status: "complete", Provider: "github", Identity: "octocat", FlowID: bridgeFlowID}
			want := "info gh=octocat"
			if cmd == "w" {
				b.current.Provider = "wakatime"
				b.current.Identity = testWakaID
				want = "info wk=" + testWakaID
			}
			for range 5 {
				if got := h.Handle(ctx, 1001, "u"); got != want {
					t.Fatal(got)
				}
			}
			if b.resultCalls != 2 || b.ackCalls != 1 {
				t.Fatalf("results=%d acks=%d", b.resultCalls, b.ackCalls)
			}
		})
	}
}

func TestOAuthMarkerCancelAndExpiry(t *testing.T) {
	h, c := newHandler(t)
	ctx := context.Background()
	b := &sessionOAuthBridge{current: OAuthResult{Status: "pending"}}
	h.Bridge = b
	for _, cmd := range []string{"c", "cw", "d", "dw"} {
		h.Handle(ctx, 1001, cmd)
	}
	if len(b.cancels) != 0 {
		t.Fatalf("idle cancellations = %v", b.cancels)
	}
	if got := h.Handle(ctx, 1001, "l"); !strings.HasPrefix(got, "auth ") {
		t.Fatal(got)
	}
	if got := h.Handle(ctx, 1001, "cw"); got != "cancelled" || len(b.cancels) != 0 {
		t.Fatal("wrong provider cancelled")
	}
	if got := h.Handle(ctx, 1001, "u"); got != "pending" {
		t.Fatal(got)
	}
	if got := h.Handle(ctx, 1001, "c"); got != "cancelled" || len(b.cancels) != 1 {
		t.Fatal(got)
	}
	if got := h.Handle(ctx, 1001, "u"); got != "none" {
		t.Fatal(got)
	}
	h.Handle(ctx, 1001, "w")
	c.now = c.now.Add(17 * time.Minute)
	if got := h.Handle(ctx, 1001, "u"); got != "none" || b.resultCalls != 1 {
		t.Fatalf("stale session: %s calls=%d", got, b.resultCalls)
	}
}

// Observe the follower entering its cancellable wait before releasing Result.
type waitingLookup struct {
	context.Context
	joined chan struct{}
}

func (c waitingLookup) Done() <-chan struct{} {
	select {
	case c.joined <- struct{}{}:
	default:
	}
	return c.Context.Done()
}

func TestPendingBurstSharesOneResult(t *testing.T) {
	entered, release := make(chan struct{}, 1), make(chan struct{})
	b := &sessionOAuthBridge{current: OAuthResult{Status: "pending"}, beforeResult: func() {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
	}}
	h := newOAuthHandler(t, b)
	markTestFlow(t, h, "github")
	ctx, firstTrace := WithTrace(context.Background())
	one, two := make(chan string, 1), make(chan string, 1)
	go func() { one <- h.Handle(ctx, 1001, "u - one") }()
	waitOAuthHook(t, entered)
	joined := make(chan struct{}, 1)
	other, secondTrace := WithTrace(waitingLookup{context.Background(), joined})
	go func() { two <- h.Handle(other, 1001, "u 1001 two") }()
	select {
	case <-joined:
	case <-time.After(time.Second):
	}
	close(release)
	if a, b := receiveOAuthAnswer(t, one), receiveOAuthAnswer(t, two); a != "pending" || b != a {
		t.Fatalf("%q %q", a, b)
	}
	if b.resultCalls != 1 || !secondTrace.Coalesced || len(secondTrace.Bridge) != 0 || strings.Join(firstTrace.Bridge, ",") != "result" {
		t.Fatalf("result calls=%d traces=%+v %+v", b.resultCalls, firstTrace, secondTrace)
	}
	if got := h.Handle(context.Background(), 1001, "u"); got != "pending" || b.resultCalls != 2 {
		t.Fatal("new poll incorrectly reused an old result")
	}
}

// Replay two groups of five successful lookups, three seconds apart, with the
// real HTTP bridge client. Even fully serialized deliveries should cost a
// single result + ack. Each submission still counts against the inline limit.
func TestCompletionBurstSpendsOnlyResultAndAck(t *testing.T) {
	h, requests := newHTTPBudgetHandler(t, fmt.Sprintf(`{"status":"complete","provider":"github","identity":"octocat","flow_id":%q}`, bridgeFlowID))
	h.limiter.limits.SelfLookupPerMin = 10
	now := h.Now()
	h.Now = func() time.Time { return now }
	ctx := context.Background()
	if got := h.Handle(ctx, 1001, "l"); !strings.HasPrefix(got, "auth ") {
		t.Fatal(got)
	}
	*requests = nil
	now = now.Add(167 * time.Second)
	for group := range 2 {
		for i := range 5 {
			q := fmt.Sprintf("u - %d%d", group, i)
			if got := h.Handle(ctx, 1001, q); got != "info gh=octocat" {
				t.Fatalf("%s: %q", q, got)
			}
		}
		now = now.Add(3 * time.Second)
	}
	if got := strings.Join(*requests, ","); got != "/api/auth/result,/api/auth/ack" {
		t.Fatalf("HTTP calls: %s", got)
	}
	if got := h.Handle(ctx, 1001, "u"); got != "err ratelimit" {
		t.Fatalf("self limit changed: %q", got)
	}
	t.Logf("10 inline queries, %d HTTP calls after start", len(*requests))
}
