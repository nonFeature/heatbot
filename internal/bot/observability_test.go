package bot

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mymmrac/telego"

	"github.com/nonFeature/heatbot/internal/config"
	"github.com/nonFeature/heatbot/internal/inline"
	"github.com/nonFeature/heatbot/internal/stats"
	"github.com/nonFeature/heatbot/internal/store"
)

func observedBot(t *testing.T, pepper string, h queryHandler) (*Bot, *bytes.Buffer) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"result":true}`))
	}))
	t.Cleanup(srv.Close)
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, nil))
	cfg := &config.Config{Token: testBotToken, DBPepper: pepper}
	b, err := New(cfg, h, log, telego.WithAPIServer(srv.URL))
	if err != nil {
		t.Fatal("new bot failed")
	}
	return b, &buf
}

func TestInlineLogUsesNumericProcessLocalAliases(t *testing.T) {
	newBot := func(pepper string) (*Bot, *bytes.Buffer) {
		b, buf := observedBot(t, pepper, stubHandler{fn: func(context.Context, int64, string) string {
			return "info gh=private-login"
		}})
		return b, buf
	}
	b, buf := newBot("actor-test-a")
	assertActor := func(bot *Bot, out *bytes.Buffer, userID int64, want float64) {
		out.Reset()
		bot.answer(context.Background(), &telego.InlineQuery{
			ID: "private-query-id", From: telego.User{ID: userID}, Query: "u 999888777 private-nonce",
		})
		for _, s := range []string{"77766655", "999888777", "private-", "actor-test-", testBotToken} {
			if strings.Contains(out.String(), s) {
				t.Fatal("private value in inline log")
			}
		}
		var event map[string]any
		if err := json.Unmarshal(out.Bytes(), &event); err != nil {
			t.Fatal("expected one inline log entry")
		}
		if event["actor"] != want {
			t.Errorf("actor alias = %v, want numeric process-local alias %v", event["actor"], want)
		}
		if event["msg"] != "inline" || event["cmd"] != "u" || event["outcome"] != "info" {
			t.Error("incorrect inline classification")
		}
	}
	assertActor(b, buf, 777666555, 1)
	assertActor(b, buf, 777666555, 1)
	assertActor(b, buf, 777666556, 2)

	// A fresh process starts a new numeric mapping independent of DB_PEPPER.
	second, secondBuf := newBot("different-pepper")
	assertActor(second, secondBuf, 777666556, 1)
}

func TestActorAliasExpiresAfterIdleAndIsReused(t *testing.T) {
	b := &Bot{}
	start := time.Date(2026, time.December, 14, 1, 0, 0, 0, time.UTC)
	alias := func(userID int64, at time.Time) int64 {
		t.Helper()
		return b.actorAttrAt(userID, at).Value.Int64()
	}
	if got := alias(111, start); got != 1 {
		t.Fatalf("first alias = %d, want 1", got)
	}
	if got := alias(222, start.Add(29*time.Minute)); got != 2 {
		t.Fatalf("second alias = %d, want 2", got)
	}
	if got := alias(333, start.Add(30*time.Minute)); got != 1 {
		t.Fatalf("expired alias = %d, want recycled alias 1", got)
	}
	if got := alias(222, start.Add(30*time.Minute+time.Nanosecond)); got != 2 {
		t.Fatalf("active alias = %d, want 2", got)
	}
}

func TestActorAliasIsStableUntilIdleTimeout(t *testing.T) {
	b := &Bot{}
	start := time.Date(2026, time.December, 14, 2, 0, 0, 0, time.UTC)
	if got := b.actorAttrAt(111, start).Value.Int64(); got != 1 {
		t.Fatalf("initial alias = %d, want 1", got)
	}
	if got := b.actorAttrAt(111, start.Add(29*time.Minute)).Value.Int64(); got != 1 {
		t.Fatalf("active alias = %d, want stable alias 1", got)
	}
	if got := b.actorAttrAt(222, start.Add(29*time.Minute+time.Nanosecond)).Value.Int64(); got != 2 {
		t.Fatalf("other user alias = %d, want 2", got)
	}
}

func TestUpdateLogPrivacy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"result":[{"update_id":1,"inline_query":{
			"id":"private-query-id","from":{"id":777666555,"first_name":"private-name"},
			"query":"u 999888777 private-nonce","offset":""}}]}`))
	}))
	defer srv.Close()
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	b, err := New(&config.Config{Token: testBotToken}, stubHandler{}, log, telego.WithAPIServer(srv.URL))
	if err != nil {
		t.Fatal("new bot failed")
	}
	updates, err := b.api.GetUpdates(context.Background(), &telego.GetUpdatesParams{})
	if err != nil || len(updates) != 1 || updates[0].InlineQuery == nil {
		t.Fatal("expected one inline query")
	}
	for _, s := range []string{"777666555", "999888777", "private-", testBotToken} {
		if strings.Contains(buf.String(), s) {
			t.Fatal("private value in Telegram debug log")
		}
	}
}

type observedBridge struct{ inline.OAuthBridge }

func (observedBridge) Start(context.Context, string, string) (string, error) {
	return "", inline.ErrOAuthBridgeBusy
}

func (observedBridge) Result(context.Context, string) (inline.OAuthResult, error) {
	return inline.OAuthResult{Status: "complete", Provider: "github", Identity: "private-login", FlowID: "private-flow"}, nil
}

func (observedBridge) Acknowledge(context.Context, string, string) error { return nil }

func observedHandler(t *testing.T, budget int) *inline.Handler {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "profile.db"), "actor-test-a")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	h := inline.New(st, inline.RateConfig{OAuthBridgePerDay: budget})
	h.Bridge = observedBridge{}
	return h
}

func TestInlineBridgeStats(t *testing.T) {
	b, buf := observedBot(t, "actor-test-a", observedHandler(t, 1))
	b.answer(context.Background(), &telego.InlineQuery{
		ID: "request", From: telego.User{ID: 777666555}, Query: "l private-nonce",
	})
	var event map[string]any
	if err := json.Unmarshal(buf.Bytes(), &event); err != nil {
		t.Fatal("expected one inline log entry")
	}
	if event["bridge"] != float64(1) || event["outcome"] != "err:busy" {
		t.Error("failed Start should count as one bridge call")
	}
	rows := b.TakeStats()
	ms, ok := event["ms"].(float64)
	if !ok || !slices.Equal(rows, []stats.Row{
		{Command: "bridge", Outcome: "start", Count: 1},
		{Command: "l", Outcome: "err:busy", Count: 1, TotalMS: int64(ms)},
	}) {
		t.Error("expected distinct bridge and inline counters")
	}

	// The other provider shares the exhausted budget but has no cached response.
	buf.Reset()
	b.answer(context.Background(), &telego.InlineQuery{
		ID: "next-request", From: telego.User{ID: 777666555}, Query: "w private-nonce",
	})
	event = nil
	if err := json.Unmarshal(buf.Bytes(), &event); err != nil {
		t.Fatal("expected one inline log entry after local rejection")
	}
	if event["bridge"] != float64(0) || event["limit"] != "bridge_day" || event["outcome"] != "err:ratelimit" {
		t.Error("local limit should record its reason and zero calls")
	}
	if rows := b.TakeStats(); len(rows) != 1 || rows[0].Command != "w" || rows[0].Outcome != "err:ratelimit" || rows[0].Count != 1 {
		t.Error("local rejection should only count as one inline request")
	}
}

func TestInlineCompletion(t *testing.T) {
	h := observedHandler(t, 2)
	if err := h.Store.MarkOAuthActive(777666555, "github", h.Now()); err != nil {
		t.Fatal(err)
	}
	b, buf := observedBot(t, "actor-test-a", h)
	b.answer(context.Background(), &telego.InlineQuery{
		ID: "request", From: telego.User{ID: 777666555}, Query: "u - private-nonce",
	})
	var event map[string]any
	if err := json.Unmarshal(buf.Bytes(), &event); err != nil || strings.Contains(buf.String(), "private-") {
		t.Fatal("expected one sanitized log entry")
	}
	if event["bridge"] != float64(2) || event["scope"] != "self" || event["outcome"] != "info" {
		t.Error("expected Result and Acknowledge on self lookup")
	}
	ms, ok := event["ms"].(float64)
	if !ok || !slices.Equal(b.TakeStats(), []stats.Row{
		{Command: "bridge", Outcome: "ack", Count: 1},
		{Command: "bridge", Outcome: "result", Count: 1},
		{Command: "u", Outcome: "info", Count: 1, TotalMS: int64(ms)},
	}) {
		t.Error("expected two bridge operations for one inline request")
	}
}
