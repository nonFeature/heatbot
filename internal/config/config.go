package config

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
)

// Config — минимум, который нужен инлайн-боту.
type Config struct {
	Token             string // BOT_TOKEN
	DBPath            string // DB_PATH
	DBPepper          string // DB_PEPPER — секретный ключ для HMAC и шифрования базы
	OAuthBridgeURL    string // OAUTH_BRIDGE_URL — публичный Cloudflare Worker
	OAuthBridgeSecret string // OAUTH_BRIDGE_SECRET — bearer secret для bot-only API
	StatsDir          string // STATS_DIR — каталог файлов сессий статистики

	LookupPerMin       int // RATE_LOOKUP_PER_MIN
	SelfLookupPerMin   int // RATE_SELF_LOOKUP_PER_MIN
	UniqueLookupPerDay int // RATE_UNIQUE_LOOKUP_PER_DAY
	LinkPerMin         int // RATE_LINK_PER_MIN
	OAuthBridgePerDay  int // RATE_OAUTH_BRIDGE_PER_DAY; required positive integer
	SilentBanAfter     int // RATE_SILENT_BAN_AFTER; 0 disables
	SilentBanWindowSec int // RATE_SILENT_BAN_WINDOW_SECONDS
	SilentBanSec       int // RATE_SILENT_BAN_SECONDS

	EnvFile string // какой .env читали (для диагностики)
	EnvKeys int    // сколько пар в нём разобрали
}

func Load() (*Config, error) {
	// .env рядом с бинарником/в рабочем каталоге; реальное окружение главнее.
	envFile := envOr("ENV_FILE", ".env")
	envKeys, envErr := loadDotEnv(envFile)
	if envKeys == 0 && strings.TrimSpace(os.Getenv("ENV_FILE")) == "" {
		// Двойной клик по exe: рабочий каталог может быть чужим, смотрим рядом с бинарником.
		if exe, err := os.Executable(); err == nil {
			alt := filepath.Join(filepath.Dir(exe), ".env")
			if n, altErr := loadDotEnv(alt); n > 0 {
				envFile, envKeys, envErr = alt, n, altErr
			}
		}
	}

	cfg := &Config{
		Token:             strings.TrimSpace(os.Getenv("BOT_TOKEN")),
		DBPath:            envOr("DB_PATH", "gh-heatmap.db"),
		DBPepper:          strings.TrimSpace(os.Getenv("DB_PEPPER")),
		OAuthBridgeURL:    os.Getenv("OAUTH_BRIDGE_URL"),
		OAuthBridgeSecret: strings.TrimSpace(os.Getenv("OAUTH_BRIDGE_SECRET")),
		StatsDir:          envOr("STATS_DIR", "stats"),
		EnvFile:           envFile,
		EnvKeys:           envKeys,
	}
	if (cfg.OAuthBridgeURL == "") != (cfg.OAuthBridgeSecret == "") {
		return nil, fmt.Errorf("OAUTH_BRIDGE_URL and OAUTH_BRIDGE_SECRET must be set together")
	}
	if cfg.OAuthBridgeURL != "" {
		bridgeURL, parseErr := url.Parse(cfg.OAuthBridgeURL)
		unsafeWhitespace := strings.IndexFunc(cfg.OAuthBridgeURL, func(r rune) bool {
			return unicode.IsSpace(r) || unicode.IsControl(r)
		}) >= 0
		if parseErr != nil || unsafeWhitespace || bridgeURL.Scheme != "https" ||
			bridgeURL.Host == "" || bridgeURL.Hostname() == "" || bridgeURL.User != nil ||
			bridgeURL.Path != "" || bridgeURL.RawPath != "" || bridgeURL.RawQuery != "" ||
			bridgeURL.ForceQuery || strings.Contains(cfg.OAuthBridgeURL, "#") || bridgeURL.Opaque != "" {
			return nil, fmt.Errorf("OAUTH_BRIDGE_URL must be an https origin without credentials, path, query, fragment, or whitespace")
		}
	}
	var err error
	if cfg.LookupPerMin, err = requiredEnvInt("RATE_LOOKUP_PER_MIN"); err != nil {
		return nil, err
	}
	if cfg.SelfLookupPerMin, err = requiredEnvInt("RATE_SELF_LOOKUP_PER_MIN"); err != nil {
		return nil, err
	}
	if cfg.UniqueLookupPerDay, err = requiredEnvInt("RATE_UNIQUE_LOOKUP_PER_DAY"); err != nil {
		return nil, err
	}
	if cfg.LinkPerMin, err = requiredEnvInt("RATE_LINK_PER_MIN"); err != nil {
		return nil, err
	}
	raw := strings.TrimSpace(os.Getenv("RATE_OAUTH_BRIDGE_PER_DAY"))
	value, parseErr := strconv.Atoi(raw)
	if parseErr != nil || value <= 0 {
		return nil, fmt.Errorf("RATE_OAUTH_BRIDGE_PER_DAY is required and must be a positive integer, got %q", raw)
	}
	cfg.OAuthBridgePerDay = value
	if cfg.SilentBanAfter, err = optionalEnvInt("RATE_SILENT_BAN_AFTER"); err != nil {
		return nil, err
	}
	if cfg.SilentBanWindowSec, err = optionalEnvInt("RATE_SILENT_BAN_WINDOW_SECONDS"); err != nil {
		return nil, err
	}
	if cfg.SilentBanSec, err = optionalEnvInt("RATE_SILENT_BAN_SECONDS"); err != nil {
		return nil, err
	}
	if cfg.SilentBanAfter > 0 && (cfg.SilentBanWindowSec == 0 || cfg.SilentBanSec == 0) {
		return nil, fmt.Errorf("silent ban window and duration are required when silent ban is enabled")
	}
	if cfg.Token == "" {
		detail := fmt.Sprintf("%q: %d keys", envFile, envKeys)
		if envKeys == 0 && envErr == nil {
			detail += ", file missing or unreadable from this working directory"
		}
		if envErr != nil {
			detail += ", err=" + envErr.Error()
		}
		return nil, fmt.Errorf("BOT_TOKEN is required (%s)", detail)
	}
	return cfg, nil
}

func requiredEnvInt(key string) (int, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return 0, fmt.Errorf("%s is required and must be a non-negative integer", key)
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 0 {
		return 0, fmt.Errorf("%s must be a non-negative integer, got %q", key, raw)
	}
	return value, nil
}

func optionalEnvInt(key string) (int, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return 0, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 0 {
		return 0, fmt.Errorf("%s must be a non-negative integer, got %q", key, raw)
	}
	return value, nil
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
