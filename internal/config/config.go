package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Config — минимум, который нужен инлайн-боту.
type Config struct {
	Token    string // BOT_TOKEN
	DBPath   string // DB_PATH
	DBPepper string // DB_PEPPER — секретный ключ для HMAC и шифрования базы
	ClientID string // GITHUB_CLIENT_ID — OAuth App с device flow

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
		Token:    strings.TrimSpace(os.Getenv("BOT_TOKEN")),
		DBPath:   envOr("DB_PATH", "gh-heatmap.db"),
		DBPepper: strings.TrimSpace(os.Getenv("DB_PEPPER")),
		ClientID: strings.TrimSpace(os.Getenv("GITHUB_CLIENT_ID")),
		EnvFile:  envFile,
		EnvKeys:  envKeys,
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

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
