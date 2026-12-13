package inline

import (
	"context"
	"strings"
	"testing"
)

func TestLookupTraceScopeAndCauses(t *testing.T) {
	h, _ := newHandler(t)
	h.limiter.limits = RateConfig{SelfLookupPerMin: 1, LookupPerMin: 2, UniqueLookupPerDay: 1, LinkPerMin: 1}
	for _, tt := range []struct{ query, scope, limit, outcome string }{
		{"u - nonce", "self", "", "none"},
		{"u 1001", "self", "self_minute", "err ratelimit"},
		{"u @1002", "public", "", "none"},
		{"u 1003", "public", "unique_day", "none"},
		{"u 1002", "public", "", "none"},
		{"u 1002", "public", "lookup_minute", "none"},
		{"u -123", "invalid", "", "none"},
		{"p hide=1", "", "", "prefs hide=1"},
		{"p -", "", "link_minute", "err ratelimit"},
	} {
		ctx, meta := WithTrace(context.Background())
		if out := h.Handle(ctx, 1001, tt.query); out != tt.outcome || meta.Scope != tt.scope || meta.Limit != tt.limit || len(meta.Bridge) != 0 {
			t.Errorf("%s: got %q %+v", tt.query, out, meta)
		}
	}
	h.limiter.limits.SilentBanAfter = 1
	h.limiter.limits.SilentBanSec = 60
	h.limiter.limits.SilentBanWindowSec = 60
	for _, reason := range []string{"self_minute", "silent_ban"} {
		ctx, meta := WithTrace(context.Background())
		if got := h.Handle(ctx, 1001, "u"); got != SilentTimeout || meta.Limit != reason || meta.Scope != "self" {
			t.Errorf("silent %q %+v", got, meta)
		}
	}
}

func TestTraceCountsActualBridgeCalls(t *testing.T) {
	b := &sessionOAuthBridge{current: OAuthResult{Status: "complete", Provider: "github", Identity: "octocat", FlowID: bridgeFlowID}}
	h := newOAuthHandler(t, b)
	h.limiter.limits.OAuthBridgePerDay = 5
	for _, tt := range []struct{ q, ops, reason string }{
		{"l", "start", ""}, {"l", "", ""}, {"u", "result,ack", ""}, {"u", "", ""}, {"w", "start", ""}, {"cw", "cancel", ""}, {"w", "", "bridge_day"},
	} {
		ctx, meta := WithTrace(context.Background())
		h.Handle(ctx, 1001, tt.q)
		if strings.Join(meta.Bridge, ",") != tt.ops || meta.Limit != tt.reason {
			t.Errorf("%s %+v", tt.q, meta)
		}
	}
	h = newOAuthHandler(t, &fakeOAuthBridge{startErr: ErrOAuthBridgeRateLimited})
	ctx, meta := WithTrace(context.Background())
	h.Handle(ctx, 1001, "l")
	if meta.Limit != "worker" || strings.Join(meta.Bridge, ",") != "start" {
		t.Fatalf("worker 429 %+v", meta)
	}
}

func TestRepeatedLimitedStartKeepsCause(t *testing.T) {
	b := &fakeOAuthBridge{startErr: ErrOAuthBridgeRateLimited}
	h := newOAuthHandler(t, b)
	for i := 0; i < 2; i++ {
		ctx, meta := WithTrace(context.Background())
		got := h.Handle(ctx, 1001, "l")
		if got != "err ratelimit" || meta.Limit != "worker" || len(b.starts) != 1 || len(meta.Bridge) != 1-i {
			t.Errorf("attempt %d: %q %+v", i, got, meta)
		}
	}
}
