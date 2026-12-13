package inline

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nonFeature/heatbot/internal/store"
)

type fakeOAuthBridge struct {
	startURL  string
	startErr  error
	result    OAuthResult
	resultErr error
	starts    []struct{ owner, provider string }
	polls     []string
	acks      []struct{ owner, flow string }
	cancels   []struct{ owner, provider string }
}

func (f *fakeOAuthBridge) Start(_ context.Context, ownerKey, provider string) (string, error) {
	f.starts = append(f.starts, struct{ owner, provider string }{ownerKey, provider})
	return f.startURL, f.startErr
}

func (f *fakeOAuthBridge) Result(_ context.Context, ownerKey string) (OAuthResult, error) {
	f.polls = append(f.polls, ownerKey)
	return f.result, f.resultErr
}

func (f *fakeOAuthBridge) Acknowledge(_ context.Context, ownerKey, flowID string) error {
	f.acks = append(f.acks, struct{ owner, flow string }{ownerKey, flowID})
	return nil
}

func (f *fakeOAuthBridge) Cancel(_ context.Context, ownerKey, provider string) error {
	f.cancels = append(f.cancels, struct{ owner, provider string }{ownerKey, provider})
	return nil
}

func newOAuthHandler(t *testing.T, bridge OAuthBridge) *Handler {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "oauth.db"), "test-pepper")
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	h := New(st, RateConfig{LinkPerMin: 20, SelfLookupPerMin: 20, OAuthBridgePerDay: 240})
	h.Bridge = bridge
	return h
}

// Seed a flow when the fake Worker already has a pending or terminal result.
func markTestFlow(t *testing.T, h *Handler, provider string) {
	t.Helper()
	if err := h.Store.MarkOAuthActive(1001, provider, h.now()); err != nil {
		t.Fatal(err)
	}
}

func TestGitHubLinkStartsCallback(t *testing.T) {
	bridge := &fakeOAuthBridge{startURL: "https://github.com/login/oauth/authorize?state=test"}
	h := newOAuthHandler(t, bridge)

	got := h.Handle(context.Background(), 1001, "l nonce-1")
	if got != "auth https://github.com/login/oauth/authorize?state=test" {
		t.Fatalf("link response = %q", got)
	}
	if len(bridge.starts) != 1 || bridge.starts[0].provider != "github" {
		t.Fatalf("bridge starts = %+v, want github", bridge.starts)
	}
	if bridge.starts[0].owner != h.Store.OAuthOwnerKey(1001) || strings.Contains(bridge.starts[0].owner, "1001") {
		t.Fatalf("owner key = %q, want pseudonymous key", bridge.starts[0].owner)
	}
}

func TestWakaStartUsesCallbackWithoutToken(t *testing.T) {
	for _, query := range []string{"w", "w nonce-2", "W nonce", " 	 w 	 nonce \n"} {
		t.Run(query, func(t *testing.T) {
			bridge := &fakeOAuthBridge{startURL: "https://wakatime.com/oauth/authorize?state=test"}
			h := newOAuthHandler(t, bridge)

			if got := h.Handle(context.Background(), 1001, query); got != "auth https://wakatime.com/oauth/authorize?state=test" {
				t.Fatalf("Waka start = %q", got)
			}
			if len(bridge.starts) != 1 || bridge.starts[0].provider != "wakatime" {
				t.Fatalf("bridge starts = %+v, want WakaTime", bridge.starts)
			}
		})
	}
}

func TestWakaOAuthRepeatedStartUsesMemo(t *testing.T) {
	bridge := &fakeOAuthBridge{startURL: "https://wakatime.com/oauth/authorize?state=test"}
	h := newOAuthHandler(t, bridge)
	now := time.Unix(1700000000, 0)
	h.Now = func() time.Time { return now }
	h.limiter.limits.LinkPerMin = 1

	for _, query := range []string{"w nonce-1", "W nonce-2", " 	 w 	 nonce-3 \n"} {
		if got := h.Handle(context.Background(), 1001, query); got != "auth https://wakatime.com/oauth/authorize?state=test" {
			t.Fatalf("repeated Waka start %q = %q", query, got)
		}
	}
	if len(bridge.starts) != 1 {
		t.Fatalf("repeated Waka start launched OAuth %d times, want 1", len(bridge.starts))
	}
}

func TestLegacyWakaCommandIsUnknownWithoutStartingOAuth(t *testing.T) {
	for _, query := range []string{"wa", "wa nonce", "WA nonce", " 	 wa 	 nonce \n"} {
		t.Run(query, func(t *testing.T) {
			bridge := &fakeOAuthBridge{startURL: "https://wakatime.com/oauth/authorize?state=test"}
			h := newOAuthHandler(t, bridge)

			if got := h.Handle(context.Background(), 1001, query); got != "" {
				t.Errorf("legacy Waka command = %q, want silent unknown response", got)
			}
			if len(bridge.starts) != 0 {
				t.Errorf("legacy Waka command launched OAuth: %+v", bridge.starts)
			}
		})
	}
}

func TestSelfLookupReportsBridgePending(t *testing.T) {
	bridge := &fakeOAuthBridge{result: OAuthResult{Status: "pending"}}
	h := newOAuthHandler(t, bridge)
	markTestFlow(t, h, "github")
	if got := h.Handle(context.Background(), 1001, "u - nonce"); got != "pending" {
		t.Fatalf("pending lookup = %q", got)
	}
	if len(bridge.polls) != 1 || bridge.polls[0] != h.Store.OAuthOwnerKey(1001) {
		t.Fatalf("bridge polls = %v", bridge.polls)
	}
}

func TestBridgeGitHubResultCreatesBindingAndAcknowledges(t *testing.T) {
	bridge := &fakeOAuthBridge{result: OAuthResult{Status: "complete", Provider: "github", Identity: "octocat", FlowID: bridgeFlowID}}
	h := newOAuthHandler(t, bridge)
	markTestFlow(t, h, "github")

	got := h.Handle(context.Background(), 1001, "u - nonce")
	if got != "info gh=octocat" {
		t.Fatalf("callback lookup = %q", got)
	}
	user, err := h.Store.Get(1001)
	if err != nil || !user.Verified() || user.Login != "octocat" {
		t.Fatalf("stored GitHub result = %+v, %v", user, err)
	}
	if len(bridge.acks) != 1 || bridge.acks[0].owner != h.Store.OAuthOwnerKey(1001) || bridge.acks[0].flow != bridgeFlowID {
		t.Fatalf("acknowledgements = %v", bridge.acks)
	}
}

func TestBridgeWakaResultPreservesGitHubBinding(t *testing.T) {
	bridge := &fakeOAuthBridge{result: OAuthResult{
		Status: "complete", Provider: "wakatime", Identity: "01234567-89ab-cdef-0123-456789abcdef", FlowID: bridgeFlowID,
	}}
	h := newOAuthHandler(t, bridge)
	markTestFlow(t, h, "wakatime")
	if err := h.Store.ActivateOAuth(1001, "octocat"); err != nil {
		t.Fatalf("activate GitHub: %v", err)
	}

	got := h.Handle(context.Background(), 1001, "u - nonce")
	if got != "info gh=octocat wk=01234567-89ab-cdef-0123-456789abcdef" {
		t.Fatalf("callback lookup = %q", got)
	}
	user, err := h.Store.Get(1001)
	if err != nil || user.Login != "octocat" || user.WakatimeID != "01234567-89ab-cdef-0123-456789abcdef" {
		t.Fatalf("Waka result must preserve GitHub: %+v, %v", user, err)
	}
}

func TestBridgeExpiredResultIsAcknowledged(t *testing.T) {
	bridge := &fakeOAuthBridge{result: OAuthResult{Status: "error", Provider: "github", FlowID: bridgeFlowID, Error: "expired"}}
	h := newOAuthHandler(t, bridge)
	markTestFlow(t, h, "github")
	if got := h.Handle(context.Background(), 1001, "u - nonce"); got != "err expired" {
		t.Fatalf("expired lookup = %q", got)
	}
	if len(bridge.acks) != 1 || bridge.acks[0].flow != bridgeFlowID {
		t.Fatalf("expired result should be acked, got %d acks", len(bridge.acks))
	}
}

func TestBridgeStartRejectsUnsafeAuthorizationURLs(t *testing.T) {
	for _, test := range []struct{ provider, url string }{
		{"github", "https://auth.example.workers.dev/start"},
		{"github", "https://github.com:443/login/oauth/authorize"},
		{"github", "https://user@github.com/login/oauth/authorize"},
		{"github", "https://github.com/login/oauth/authorize#token"},
		{"github", " https://github.com/login/oauth/authorize"},
		{"github", "https://github.com/login/oauth/authorize?state=one two"},
		{"wakatime", "https://github.com/login/oauth/authorize"},
		{"wakatime", "https://wakatime.com/oauth/authorize/"},
	} {
		t.Run(test.provider+"/"+test.url, func(t *testing.T) {
			bridge := &fakeOAuthBridge{startURL: test.url}
			h := newOAuthHandler(t, bridge)
			var got string
			if test.provider == "github" {
				got = h.Link(context.Background(), 1001)
			} else {
				got = h.LinkWakatimeOAuth(context.Background(), 1001)
			}
			if got != "err oauth" {
				t.Fatalf("unsafe authorization response = %q, want err oauth", got)
			}
		})
	}
}

func TestWakaOAuthAlreadyBoundReturnsAlreadyWithoutStarting(t *testing.T) {
	bridge := &fakeOAuthBridge{startURL: "https://wakatime.com/oauth/authorize?state=test"}
	h := newOAuthHandler(t, bridge)
	if err := h.Store.SetWakatime(1001, testWakaID); err != nil {
		t.Fatal(err)
	}
	h.limiter.limits.LinkPerMin = 1
	if !h.limiter.allowLink(1001, h.now()) {
		t.Fatal("could not pre-exhaust mutation limit")
	}
	if got := h.Handle(context.Background(), 1001, "w nonce"); got != "err already" {
		t.Fatalf("already bound WakaTime = %q, want err already", got)
	}
	if len(bridge.starts) != 0 {
		t.Fatalf("already bound WakaTime started OAuth: %+v", bridge.starts)
	}
}

func TestOAuthStartStoreFailureDoesNotLaunchAuthorization(t *testing.T) {
	for _, command := range []string{"l", "w"} {
		t.Run(command, func(t *testing.T) {
			bridge := &fakeOAuthBridge{startURL: "https://wakatime.com/oauth/authorize?state=test"}
			h := newOAuthHandler(t, bridge)
			if err := h.Store.Close(); err != nil {
				t.Fatal(err)
			}
			if got := h.Handle(context.Background(), 1001, command); got != "err db" {
				t.Fatalf("closed database start = %q, want err db", got)
			}
			if len(bridge.starts) != 0 {
				t.Fatalf("database failure launched OAuth: %+v", bridge.starts)
			}
		})
	}
}

func TestBridgeCompletionRejectsWhitespaceIdentityInsteadOfRepairing(t *testing.T) {
	for _, test := range []struct{ provider, identity string }{
		{"github", " octocat"},
		{"github", "octocat "},
		{"wakatime", " " + testWakaID},
		{"wakatime", testWakaID + "\n"},
	} {
		t.Run(test.provider+"/"+test.identity, func(t *testing.T) {
			bridge := &fakeOAuthBridge{result: OAuthResult{Status: "complete", Provider: test.provider, Identity: test.identity, FlowID: bridgeFlowID}}
			h := newOAuthHandler(t, bridge)
			markTestFlow(t, h, test.provider)
			if got := h.LookupAll(context.Background(), 1001, "1001"); got != "err "+test.provider {
				t.Fatalf("malformed identity was repaired and applied: %q", got)
			}
			if _, err := h.Store.Get(1001); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("invalid identity created a local binding: %v", err)
			}
		})
	}
}

func TestBridgeFailureDoesNotLeakDetails(t *testing.T) {
	bridge := &fakeOAuthBridge{startErr: errors.New("request failed with bot secret")}
	h := newOAuthHandler(t, bridge)
	if got := h.Handle(context.Background(), 1001, "l nonce"); strings.Contains(got, "secret") {
		t.Fatalf("bridge error leaked: %q", got)
	}
}
