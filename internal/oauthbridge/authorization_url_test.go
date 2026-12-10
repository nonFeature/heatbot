package oauthbridge

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestStartRejectsUnsafeAuthorizationURLs(t *testing.T) {
	for _, test := range []struct {
		provider string
		url      string
	}{
		{"github", "https://evil.example/login/oauth/authorize"},
		{"github", "https://github.com.evil.example/login/oauth/authorize"},
		{"github", "https://github.com/oauth/authorize"},
		{"github", "https://github.com/login/oauth/authorize/"},
		{"github", "https://github.com:443/login/oauth/authorize"},
		{"github", "https://user:password@github.com/login/oauth/authorize"},
		{"github", "https://github.com/login/oauth/authorize#token"},
		{"github", "https://github.com/login/oauth/authorize#"},
		{"github", " https://github.com/login/oauth/authorize"},
		{"github", "https://github.com/login/oauth/authorize "},
		{"github", "https://github.com/login/oauth/authorize?state=one two"},
		{"github", "https://github.com/login/oauth/authorize?state=one\ttwo"},
		{"github", "https://github.com/login/oauth/authorize?state=one\u00a0two"},
		{"github", "https://github.com/login/oauth/%61uthorize"},
		{"github", "http://github.com/login/oauth/authorize"},
		{"github", "https://wakatime.com/oauth/authorize"},
		{"wakatime", "https://github.com/login/oauth/authorize"},
		{"wakatime", "https://wakatime.com/oauth/authorize/"},
		{"wakatime", "https://user@wakatime.com/oauth/authorize"},
	} {
		t.Run(test.provider+"/"+test.url, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]string{"status": "started", "authorization_url": test.url})
			}))
			defer server.Close()
			_, err := New(server.URL, "bridge-secret").Start(context.Background(), strings.Repeat("a", 64), test.provider)
			if !errors.Is(err, ErrBridge) {
				t.Fatalf("Start accepted unsafe authorization URL %q: %v", test.url, err)
			}
			if strings.Contains(err.Error(), test.url) {
				t.Fatalf("error leaked authorization URL: %v", err)
			}
		})
	}
}

func TestStartAcceptsExactProviderAuthorizationURLs(t *testing.T) {
	for _, test := range []struct{ provider, url string }{
		{"github", "https://github.com/login/oauth/authorize?state=random&scope=read:user%20user:email"},
		{"wakatime", "https://wakatime.com/oauth/authorize?state=random&response_type=code"},
	} {
		t.Run(test.provider, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]string{"status": "started", "authorization_url": test.url})
			}))
			defer server.Close()
			got, err := New(server.URL, "bridge-secret").Start(context.Background(), strings.Repeat("a", 64), test.provider)
			if err != nil || got != test.url {
				t.Fatalf("Start = %q, %v, want exact provider URL", got, err)
			}
		})
	}
}
