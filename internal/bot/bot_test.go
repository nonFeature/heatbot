package bot

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mymmrac/telego"

	"github.com/nonFeature/heatbot/internal/config"
)

type stubHandler struct {
	fn func(ctx context.Context, from int64, query string) string
}

func (s stubHandler) Handle(ctx context.Context, from int64, query string) string {
	return s.fn(ctx, from, query)
}

const testBotToken = "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi"

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestRunConcurrentAndPanicIsolation(t *testing.T) {
	var updatesSent atomic.Bool
	answeredFast := make(chan string, 1)
	slowGate := make(chan struct{})
	var answeredMu sync.Mutex
	answers := map[string]string{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/getMe"):
			_, _ = w.Write([]byte(`{"ok":true,"result":{"id":1,"is_bot":true,"username":"testbot"}}`))
		case strings.HasSuffix(r.URL.Path, "/getUpdates"):
			if updatesSent.CompareAndSwap(false, true) {
				_, _ = w.Write([]byte(`{"ok":true,"result":[` +
					`{"update_id":1,"inline_query":{"id":"q-slow","from":{"id":101,"is_bot":false,"first_name":"A"},"query":"slow","offset":""}},` +
					`{"update_id":2,"inline_query":{"id":"q-panic","from":{"id":102,"is_bot":false,"first_name":"B"},"query":"panic","offset":""}},` +
					`{"update_id":3,"inline_query":{"id":"q-fast","from":{"id":103,"is_bot":false,"first_name":"C"},"query":"fast","offset":""}}` +
					`]}`))
				return
			}
			select {
			case <-r.Context().Done():
			case <-time.After(150 * time.Millisecond):
			}
			_, _ = w.Write([]byte(`{"ok":true,"result":[]}`))
		case strings.HasSuffix(r.URL.Path, "/answerInlineQuery"):
			body, _ := io.ReadAll(r.Body)
			var req struct {
				InlineQueryID string `json:"inline_query_id"`
				Results       []struct {
					InputMessageContent struct {
						MessageText string `json:"message_text"`
					} `json:"input_message_content"`
				} `json:"results"`
			}
			_ = json.Unmarshal(body, &req)
			text := ""
			if len(req.Results) > 0 {
				text = req.Results[0].InputMessageContent.MessageText
			}
			answeredMu.Lock()
			answers[req.InlineQueryID] = text
			answeredMu.Unlock()
			if req.InlineQueryID == "q-fast" {
				select {
				case answeredFast <- text:
				default:
				}
			}
			_, _ = w.Write([]byte(`{"ok":true,"result":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	h := stubHandler{fn: func(ctx context.Context, from int64, query string) string {
		switch query {
		case "slow":
			select {
			case <-slowGate:
			case <-ctx.Done():
			}
			return "login slowuser"
		case "panic":
			panic("boom")
		case "fast":
			return "login fastuser"
		default:
			return ""
		}
	}}

	cfg := &config.Config{Token: testBotToken}
	b, err := New(cfg, h, testLogger(), telego.WithAPIServer(srv.URL))
	if err != nil {
		t.Fatalf("new bot: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- b.Run(ctx)
	}()

	// Быстрый запрос должен завершиться до того, как отпустим медленный.
	select {
	case got := <-answeredFast:
		if got != "login fastuser" {
			t.Fatalf("fast answer = %q, want login fastuser", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("fast query was blocked by slow or panicking query")
	}

	close(slowGate)
	// Даём медленному ответу дойти до answerInlineQuery.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		answeredMu.Lock()
		_, ok := answers["q-slow"]
		answeredMu.Unlock()
		if ok {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	cancel()
	if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("run returned unexpected err: %v", err)
	}

	answeredMu.Lock()
	defer answeredMu.Unlock()
	if answers["q-slow"] != "login slowuser" {
		t.Fatalf("slow answer = %q", answers["q-slow"])
	}
	if _, ok := answers["q-panic"]; ok {
		t.Fatalf("panicking query must not produce an answer")
	}
}

func TestGetMeRetryAndAuthFail(t *testing.T) {
	t.Run("retries transient error", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := attempts.Add(1)
			w.Header().Set("Content-Type", "application/json")
			if n < 2 {
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write([]byte(`{"ok":false,"error_code":502,"description":"bad gateway"}`))
				return
			}
			_, _ = w.Write([]byte(`{"ok":true,"result":{"id":1,"is_bot":true,"username":"retrybot"}}`))
		}))
		defer srv.Close()

		b, err := New(&config.Config{Token: testBotToken}, stubHandler{}, testLogger(), telego.WithAPIServer(srv.URL))
		if err != nil {
			t.Fatalf("new bot: %v", err)
		}
		me, err := b.getMeWithRetry(context.Background())
		if err != nil {
			t.Fatalf("getMeWithRetry: %v", err)
		}
		if me.Username != "retrybot" {
			t.Fatalf("username = %q", me.Username)
		}
	})

	t.Run("fails fast on 401", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"ok":false,"error_code":401,"description":"Unauthorized"}`))
		}))
		defer srv.Close()

		b, err := New(&config.Config{Token: testBotToken}, stubHandler{}, testLogger(), telego.WithAPIServer(srv.URL))
		if err != nil {
			t.Fatalf("new bot: %v", err)
		}
		if _, err := b.getMeWithRetry(context.Background()); err == nil {
			t.Fatal("expected error on 401")
		}
		if attempts.Load() != 1 {
			t.Fatalf("attempts = %d, want 1", attempts.Load())
		}
	})
}

func TestCommandTagTracksOAuthCancellation(t *testing.T) {
	for query, want := range map[string]string{"c nonce": "c", " CW nonce ": "cw"} {
		if got := commandTag(query); got != want {
			t.Fatalf("commandTag(%q) = %q, want %q", query, got, want)
		}
	}
}

func TestCommandTagTracksWakatimeOAuth(t *testing.T) {
	for _, query := range []string{"w", "W nonce", " w nonce ", " 	 W 	 nonce \n"} {
		t.Run(query, func(t *testing.T) {
			if got := commandTag(query); got != "w" {
				t.Fatalf("commandTag(%q) = %q, want w", query, got)
			}
		})
	}
}

func TestCommandTagRejectsLegacyWakatimeOAuth(t *testing.T) {
	for _, query := range []string{"wa", "WA nonce", " wa nonce ", " 	 WA 	 nonce \n"} {
		t.Run(query, func(t *testing.T) {
			if got := commandTag(query); got != "unknown" {
				t.Fatalf("commandTag(%q) = %q, want unknown", query, got)
			}
		})
	}
}

func TestSanitizeErrMasksToken(t *testing.T) {
	b := &Bot{scrubber: strings.NewReplacer("12345:SECRET", "<token>")}
	got := b.sanitizeErr(errors.New(`Post "https://api.telegram.org/bot12345:SECRET/getUpdates": EOF`))
	if strings.Contains(got, "12345:SECRET") || !strings.Contains(got, "<token>") {
		t.Fatalf("token leaked: %q", got)
	}
}

func TestAnswerLogsNoPII(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	titles := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Results []struct {
				Title string `json:"title"`
			} `json:"results"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode inline answer: %v", err)
		}
		title := ""
		if len(req.Results) == 1 {
			title = req.Results[0].Title
		}
		titles <- title
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"result":true}`))
	}))
	defer srv.Close()

	h := stubHandler{fn: func(_ context.Context, _ int64, _ string) string {
		return "login secretghuser"
	}}
	b, err := New(&config.Config{Token: testBotToken}, h, log, telego.WithAPIServer(srv.URL))
	if err != nil {
		t.Fatalf("new bot: %v", err)
	}

	b.answer(context.Background(), &telego.InlineQuery{
		ID:    "qid-1",
		From:  telego.User{ID: 777666555},
		Query: "u 999888777 1732460000123",
	})
	select {
	case title := <-titles:
		if title != "heatmap" {
			t.Errorf("inline title = %q, want heatmap", title)
		}
	default:
		t.Fatal("inline answer was not sent")
	}

	logged := buf.String()
	for _, secret := range []string{"777666555", "999888777", "secretghuser"} {
		if strings.Contains(logged, secret) {
			t.Fatalf("PII %q leaked to logs: %s", secret, logged)
		}
	}
	if !strings.Contains(logged, "cmd=u ") || !strings.Contains(logged, "outcome=login") {
		t.Fatalf("expected anonymized cmd/outcome in log, got: %s", logged)
	}
}
