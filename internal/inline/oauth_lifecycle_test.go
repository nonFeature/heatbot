package inline

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestUnlinkAfterNewStartDoesNotReusePreviousUnlinkMemo(t *testing.T) {
	for _, provider := range []string{"github", "wakatime"} {
		t.Run(provider, func(t *testing.T) {
			bridge := &sessionOAuthBridge{}
			h := newOAuthHandler(t, bridge)
			command, unlink := "l", "d"
			if provider == "wakatime" {
				command, unlink = "wa", "dw"
			}
			_ = h.Handle(context.Background(), 1001, unlink)
			if got := h.Handle(context.Background(), 1001, command); !strings.HasPrefix(got, "auth ") {
				t.Fatalf("start = %q", got)
			}
			bridge.mu.Lock()
			bridge.current = OAuthResult{Status: "pending", Provider: provider}
			bridge.mu.Unlock()
			_ = h.Handle(context.Background(), 1001, unlink)
			bridge.mu.Lock()
			defer bridge.mu.Unlock()
			if len(bridge.cancels) != 2 || bridge.current.Status != "idle" {
				t.Fatal("previous unlink memo skipped cancellation of new provider authorization")
			}
		})
	}
}

func TestUnlinkCancelsProviderEvenWithoutLocalBinding(t *testing.T) {
	for _, provider := range []string{"github", "wakatime"} {
		t.Run(provider, func(t *testing.T) {
			bridge := &sessionOAuthBridge{current: OAuthResult{Status: "pending", Provider: provider}}
			h := newOAuthHandler(t, bridge)
			if err := h.Store.SetPrefs(1001, "hide=1"); err != nil {
				t.Fatal(err)
			}
			command := "d"
			if provider == "wakatime" {
				command = "dw"
			}
			if got := h.Handle(context.Background(), 1001, command); got != "err none" {
				t.Fatalf("unlink with no local identity = %q, want existing err none response", got)
			}
			bridge.mu.Lock()
			cancelled := len(bridge.cancels) == 1 && bridge.cancels[0] == provider && bridge.current.Status == "idle"
			bridge.mu.Unlock()
			if !cancelled {
				t.Fatal("unlink left the provider's in-progress authorization able to bind later")
			}
			if got := h.Handle(context.Background(), 1001, "u"); got != "info prefs=hide=1" {
				t.Fatalf("cancelled flow did not preserve preferences: %q", got)
			}
		})
	}
}

func TestUnlinkCancelFailureKeepsBinding(t *testing.T) {
	for _, provider := range []string{"github", "wakatime"} {
		t.Run(provider, func(t *testing.T) {
			bridge := &sessionOAuthBridge{cancelErr: errors.New("cancellation unavailable")}
			h := newOAuthHandler(t, bridge)
			if err := h.Store.ActivateOAuth(1001, "octocat"); err != nil {
				t.Fatal(err)
			}
			if err := h.Store.SetWakatime(1001, testWakaID); err != nil {
				t.Fatal(err)
			}
			command := "d"
			if provider == "wakatime" {
				command = "dw"
			}
			if got := h.Handle(context.Background(), 1001, command); got != "err bridge" {
				t.Fatalf("failed cancellation = %q", got)
			}
			user, err := h.Store.Get(1001)
			if err != nil || user.Login != "octocat" || user.WakatimeID != testWakaID {
				t.Fatalf("failed cancellation removed binding: %+v, %v", user, err)
			}
		})
	}
}

func TestConsumedInvalidCompletionClearsStartMemo(t *testing.T) {
	for _, provider := range []string{"github", "wakatime"} {
		t.Run(provider, func(t *testing.T) {
			bridge := &sessionOAuthBridge{current: OAuthResult{Status: "complete", Provider: provider, Identity: "bad identity", FlowID: bridgeFlowID}}
			h := newOAuthHandler(t, bridge)
			link := h.Link
			if provider == "wakatime" {
				link = h.LinkWakatimeOAuth
			}
			if got := link(context.Background(), 1001); !strings.HasPrefix(got, "auth ") {
				t.Fatalf("start = %q", got)
			}
			if got := h.LookupAll(context.Background(), 1001, "1001"); got != "err "+provider {
				t.Fatalf("invalid completion = %q", got)
			}
			_ = link(context.Background(), 1001)
			if bridge.startCalls != 2 {
				t.Fatalf("consumed completion reused dead start memo: %d starts", bridge.startCalls)
			}
		})
	}
}
