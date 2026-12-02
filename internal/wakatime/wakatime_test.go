package wakatime

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

const testUUID = "0b9d1f2c-3a4e-4c5d-8e6f-7a8b9c0d1e2f"

func newTestClient(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	c := New()
	c.apiBase = srv.URL
	return c
}

func TestCurrentUserID_OK(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/users/current" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		if r.URL.RawQuery != "" {
			t.Errorf("api key leaked into query: %q", r.URL.RawQuery)
		}
		want := "Basic " + base64.StdEncoding.EncodeToString([]byte("waka_secret"))
		if got := r.Header.Get("Authorization"); got != want {
			t.Errorf("Authorization = %q, want %q", got, want)
		}
		if r.Header.Get("User-Agent") != userAgent {
			t.Errorf("bad User-Agent: %q", r.Header.Get("User-Agent"))
		}
		_, _ = w.Write([]byte(`{"data":{"id":"` + testUUID + `","username":"x"}}`))
	})
	id, err := c.CurrentUserID(context.Background(), "  waka_secret  ")
	if err != nil {
		t.Fatal(err)
	}
	if id != testUUID {
		t.Fatalf("id = %q, want %q", id, testUUID)
	}
}

func TestCurrentUserID_LowercasesID(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":{"id":"0B9D1F2C-3A4E-4C5D-8E6F-7A8B9C0D1E2F"}}`))
	})
	id, err := c.CurrentUserID(context.Background(), "k")
	if err != nil || id != testUUID {
		t.Fatalf("id=%q err=%v", id, err)
	}
}

func TestCurrentUserID_EmptyKeyNoRequest(t *testing.T) {
	var hits int32
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
	})
	for _, k := range []string{"", "   "} {
		if _, err := c.CurrentUserID(context.Background(), k); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("key %q: err = %v, want ErrInvalidKey", k, err)
		}
	}
	if hits != 0 {
		t.Fatalf("server was hit %d times for empty key", hits)
	}
}

func TestCurrentUserID_Statuses(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
		want   error // nil = любая не-сентинельная ошибка
	}{
		{"401", http.StatusUnauthorized, `{}`, ErrInvalidKey},
		{"403", http.StatusForbidden, `{}`, ErrInvalidKey},
		{"429", http.StatusTooManyRequests, `{}`, ErrRateLimit},
		{"500", http.StatusInternalServerError, `oops`, nil},
		{"bad json", http.StatusOK, `not json`, ErrBadResponse},
		{"no id", http.StatusOK, `{"data":{}}`, ErrBadResponse},
		{"id not uuid", http.StatusOK, `{"data":{"id":"123"}}`, ErrBadResponse},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.RawQuery != "" {
					t.Errorf("api key leaked into query: %q", r.URL.RawQuery)
				}
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			})
			id, err := c.CurrentUserID(context.Background(), "k")
			if err == nil {
				t.Fatalf("expected error, got id %q", id)
			}
			if tt.want != nil && !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
			if tt.want == nil && (errors.Is(err, ErrInvalidKey) || errors.Is(err, ErrRateLimit) || errors.Is(err, ErrBadResponse)) {
				t.Fatalf("5xx must not map to a sentinel, got %v", err)
			}
		})
	}
}

func TestCurrentUserID_ErrorDoesNotLeakKey(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	_, err := c.CurrentUserID(context.Background(), "waka_supersecret")
	if err == nil {
		t.Fatal("expected error")
	}
	if s := err.Error(); containsAny(s, "waka_supersecret", base64.StdEncoding.EncodeToString([]byte("waka_supersecret"))) {
		t.Fatalf("error leaks key: %v", s)
	}
}

func TestCurrentUserID_ContextCancel(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := c.CurrentUserID(ctx, "k"); err == nil {
		t.Fatal("expected error on timeout")
	}
	if time.Since(start) > time.Second {
		t.Fatal("request did not respect context")
	}
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if len(sub) > 0 && len(s) >= len(sub) && indexOf(s, sub) >= 0 {
			return true
		}
	}
	return false
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
