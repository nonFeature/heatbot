package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func prepareOAuthConfigEnv(t *testing.T) {
	t.Helper()
	t.Setenv("ENV_FILE", filepath.Join(t.TempDir(), "missing.env"))
	t.Setenv("BOT_TOKEN", "123456:test-token")
	t.Setenv("DB_PEPPER", strings.Repeat("a", 64))
	t.Setenv("RATE_LOOKUP_PER_MIN", "0")
	t.Setenv("RATE_SELF_LOOKUP_PER_MIN", "0")
	t.Setenv("RATE_UNIQUE_LOOKUP_PER_DAY", "0")
	t.Setenv("RATE_LINK_PER_MIN", "0")
	t.Setenv("RATE_OAUTH_BRIDGE_PER_DAY", "240")
	t.Setenv("OAUTH_BRIDGE_URL", "")
	t.Setenv("OAUTH_BRIDGE_SECRET", "")
}

func TestLoadRejectsOAuthBridgeNonOriginURLs(t *testing.T) {
	for _, raw := range []string{
		"https://user:password@worker.example.test",
		"https://worker.example.test/",
		"https://worker.example.test/api",
		"https://worker.example.test?secret=value",
		"https://worker.example.test?",
		"https://worker.example.test#fragment",
		"https://worker.example.test#",
		" https://worker.example.test",
		"https://worker.example.test ",
		"https://worker.example.test\t",
		"https://worker.example.test/\n",
		"https://worker.example.test\u00a0",
	} {
		t.Run(raw, func(t *testing.T) {
			prepareOAuthConfigEnv(t)
			t.Setenv("OAUTH_BRIDGE_URL", raw)
			t.Setenv("OAUTH_BRIDGE_SECRET", "bot-worker-secret")
			if _, err := Load(); err == nil {
				t.Fatalf("Load accepted unsafe bridge URL %q", raw)
			}
		})
	}
}

func TestLoadOAuthBridgeDailyBudget(t *testing.T) {
	t.Run("requires a configured budget", func(t *testing.T) {
		prepareOAuthConfigEnv(t)
		if err := os.Unsetenv("RATE_OAUTH_BRIDGE_PER_DAY"); err != nil {
			t.Fatalf("unset bridge budget: %v", err)
		}
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "RATE_OAUTH_BRIDGE_PER_DAY") {
			t.Fatalf("Load error = %v, want missing OAuth bridge budget error", err)
		}
	})

	for _, raw := range []string{"", "  "} {
		t.Run("rejects blank "+raw, func(t *testing.T) {
			prepareOAuthConfigEnv(t)
			t.Setenv("RATE_OAUTH_BRIDGE_PER_DAY", raw)
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), "RATE_OAUTH_BRIDGE_PER_DAY") {
				t.Fatalf("Load error = %v, want blank OAuth bridge budget error", err)
			}
		})
	}

	t.Run("configured positive value", func(t *testing.T) {
		prepareOAuthConfigEnv(t)
		t.Setenv("RATE_OAUTH_BRIDGE_PER_DAY", "19")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.OAuthBridgePerDay != 19 {
			t.Fatalf("OAuthBridgePerDay = %d, want 19", cfg.OAuthBridgePerDay)
		}
	})

	for _, raw := range []string{"0", "-1", "not-an-int"} {
		t.Run("rejects "+raw, func(t *testing.T) {
			prepareOAuthConfigEnv(t)
			t.Setenv("RATE_OAUTH_BRIDGE_PER_DAY", raw)
			if _, err := Load(); err == nil {
				t.Fatalf("Load accepted RATE_OAUTH_BRIDGE_PER_DAY=%q", raw)
			}
		})
	}
}

func TestLoadOAuthBridgeSettings(t *testing.T) {
	t.Run("unset disables authorization", func(t *testing.T) {
		prepareOAuthConfigEnv(t)
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.OAuthBridgeURL != "" || cfg.OAuthBridgeSecret != "" {
			t.Fatalf("bridge config = %q/%q, want empty", cfg.OAuthBridgeURL, cfg.OAuthBridgeSecret)
		}
	})

	t.Run("complete pair loads", func(t *testing.T) {
		prepareOAuthConfigEnv(t)
		t.Setenv("OAUTH_BRIDGE_URL", "https://heatmap.example.workers.dev")
		t.Setenv("OAUTH_BRIDGE_SECRET", "bot-worker-secret")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.OAuthBridgeURL != "https://heatmap.example.workers.dev" || cfg.OAuthBridgeSecret != "bot-worker-secret" {
			t.Fatalf("bridge config = %q/%q", cfg.OAuthBridgeURL, cfg.OAuthBridgeSecret)
		}
	})

	t.Run("incomplete pair rejected", func(t *testing.T) {
		prepareOAuthConfigEnv(t)
		t.Setenv("OAUTH_BRIDGE_URL", "https://heatmap.example.workers.dev")
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "OAUTH_BRIDGE_URL and OAUTH_BRIDGE_SECRET") {
			t.Fatalf("Load error = %v, want incomplete bridge config error", err)
		}
	})

	t.Run("plain HTTP rejected", func(t *testing.T) {
		prepareOAuthConfigEnv(t)
		t.Setenv("OAUTH_BRIDGE_URL", "http://worker.example.test")
		t.Setenv("OAUTH_BRIDGE_SECRET", "bot-worker-secret")
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "https") {
			t.Fatalf("Load error = %v, want HTTPS requirement", err)
		}
	})
}
