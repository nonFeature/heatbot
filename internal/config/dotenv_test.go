package config

import (
	"os"
	"path/filepath"
	"testing"
)

func writeEnv(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), ".env")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	return path
}

func TestDotEnvParsesAndSets(t *testing.T) {
	t.Setenv("GH_TEST_BOT", "")
	os.Unsetenv("GH_TEST_BOT")

	path := writeEnv(t, `
# comment
GH_TEST_BOT=123456:AAbb
export GH_TEST_CLIENT="Iv1.abc"
GH_TEST_QUOTED='single value'
GH_TEST_HASH=plain # trailing comment
GH_TEST_EMPTY=
broken line without equals
`)
	if _, err := loadDotEnv(path); err != nil {
		t.Fatalf("load: %v", err)
	}

	cases := map[string]string{
		"GH_TEST_BOT":    "123456:AAbb",
		"GH_TEST_CLIENT": "Iv1.abc",
		"GH_TEST_QUOTED": "single value",
		"GH_TEST_HASH":   "plain",
		"GH_TEST_EMPTY":  "",
	}
	for key, want := range cases {
		if got := os.Getenv(key); got != want {
			t.Fatalf("%s = %q, want %q", key, got, want)
		}
	}
}

func TestDotEnvDoesNotOverrideRealEnv(t *testing.T) {
	t.Setenv("GH_TEST_KEEP", "from-shell")
	path := writeEnv(t, "GH_TEST_KEEP=from-file\nGH_TEST_NEW=added\n")
	if _, err := loadDotEnv(path); err != nil {
		t.Fatalf("load: %v", err)
	}
	if got := os.Getenv("GH_TEST_KEEP"); got != "from-shell" {
		t.Fatalf("override: %q", got)
	}
	if got := os.Getenv("GH_TEST_NEW"); got != "added" {
		t.Fatalf("new: %q", got)
	}
}

func TestDotEnvMissingFileIsFine(t *testing.T) {
	if _, err := loadDotEnv(filepath.Join(t.TempDir(), "nope.env")); err != nil {
		t.Fatalf("missing file: %v", err)
	}
}

func TestParseLineEdgeCases(t *testing.T) {
	if _, _, ok := parseDotEnvLine("   "); ok {
		t.Fatal("blank line parsed")
	}
	if _, _, ok := parseDotEnvLine("# KEY=1"); ok {
		t.Fatal("comment parsed")
	}
	if _, _, ok := parseDotEnvLine("=value"); ok {
		t.Fatal("empty key parsed")
	}
	key, value, ok := parseDotEnvLine(`K="a\nb"`)
	if !ok || key != "K" || value != "a\nb" {
		t.Fatalf("escape: %q %q %v", key, value, ok)
	}
}

func TestDotEnvStripsBOM(t *testing.T) {
	os.Unsetenv("GH_TEST_BOM")
	path := writeEnv(t, "\ufeffGH_TEST_BOM=with-bom\n")
	loaded, err := loadDotEnv(path)
	if err != nil || loaded != 1 {
		t.Fatalf("load: %d %v", loaded, err)
	}
	if got := os.Getenv("GH_TEST_BOM"); got != "with-bom" {
		t.Fatalf("bom key: %q", got)
	}
}

func TestLoadIgnoresUnknownKeys(t *testing.T) {
	t.Setenv("BOT_TOKEN", "123456:AAbb")
	t.Setenv("ENV_FILE", filepath.Join(t.TempDir(), ".missing.env"))
	setRateEnv(t, "7", "8", "9", "10")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.DBPepper != "" {
		t.Fatalf("unexpected DB pepper: %q", cfg.DBPepper)
	}
	if cfg.LookupPerMin != 7 || cfg.SelfLookupPerMin != 8 || cfg.UniqueLookupPerDay != 9 || cfg.LinkPerMin != 10 || cfg.OAuthBridgePerDay != 240 {
		t.Fatalf("configured limits: %+v", cfg)
	}
}

func setRateEnv(t *testing.T, lookup, self, unique, link string) {
	t.Helper()
	t.Setenv("RATE_LOOKUP_PER_MIN", lookup)
	t.Setenv("RATE_SELF_LOOKUP_PER_MIN", self)
	t.Setenv("RATE_UNIQUE_LOOKUP_PER_DAY", unique)
	t.Setenv("RATE_LINK_PER_MIN", link)
	t.Setenv("RATE_OAUTH_BRIDGE_PER_DAY", "240")
	t.Setenv("RATE_SILENT_BAN_AFTER", "0")
	t.Setenv("RATE_SILENT_BAN_WINDOW_SECONDS", "0")
	t.Setenv("RATE_SILENT_BAN_SECONDS", "0")
}

func TestLoadRateLimitEnvValues(t *testing.T) {
	t.Setenv("BOT_TOKEN", "123456:AAbb")
	t.Setenv("ENV_FILE", filepath.Join(t.TempDir(), ".missing.env"))
	t.Setenv("RATE_LOOKUP_PER_MIN", "41")
	t.Setenv("RATE_SELF_LOOKUP_PER_MIN", "17")
	t.Setenv("RATE_UNIQUE_LOOKUP_PER_DAY", "321")
	t.Setenv("RATE_LINK_PER_MIN", "9")
	t.Setenv("RATE_OAUTH_BRIDGE_PER_DAY", "240")
	t.Setenv("RATE_SILENT_BAN_AFTER", "0")
	t.Setenv("RATE_SILENT_BAN_WINDOW_SECONDS", "0")
	t.Setenv("RATE_SILENT_BAN_SECONDS", "0")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.LookupPerMin != 41 || cfg.SelfLookupPerMin != 17 || cfg.UniqueLookupPerDay != 321 || cfg.LinkPerMin != 9 || cfg.OAuthBridgePerDay != 240 {
		t.Fatalf("configured limits: %+v", cfg)
	}
}

func TestLoadSilentBanConfig(t *testing.T) {
	t.Setenv("BOT_TOKEN", "123456:AAbb")
	t.Setenv("ENV_FILE", filepath.Join(t.TempDir(), ".missing.env"))
	setRateEnv(t, "1", "1", "1", "1")
	t.Setenv("RATE_SILENT_BAN_AFTER", "3")
	t.Setenv("RATE_SILENT_BAN_WINDOW_SECONDS", "60")
	t.Setenv("RATE_SILENT_BAN_SECONDS", "300")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("silent ban config: %v", err)
	}
	if cfg.SilentBanAfter != 3 || cfg.SilentBanWindowSec != 60 || cfg.SilentBanSec != 300 {
		t.Fatalf("silent ban config mismatch: %+v", cfg)
	}
}

func TestLoadAllowsDisabledRateLimits(t *testing.T) {
	t.Setenv("BOT_TOKEN", "123456:AAbb")
	t.Setenv("ENV_FILE", filepath.Join(t.TempDir(), ".missing.env"))
	setRateEnv(t, "0", "0", "0", "0")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("zero limits: %v", err)
	}
	if cfg.LookupPerMin != 0 || cfg.SelfLookupPerMin != 0 || cfg.UniqueLookupPerDay != 0 || cfg.LinkPerMin != 0 {
		t.Fatalf("zero limits changed: %+v", cfg)
	}
}

func TestLoadRejectsInvalidRateLimit(t *testing.T) {
	t.Setenv("BOT_TOKEN", "123456:AAbb")
	t.Setenv("ENV_FILE", filepath.Join(t.TempDir(), ".missing.env"))
	setRateEnv(t, "1", "1", "1", "1")
	t.Setenv("RATE_LOOKUP_PER_MIN", "-1")
	if _, err := Load(); err == nil {
		t.Fatal("expected negative rate limit error")
	}
}

func TestLoadRequiresEveryRateLimit(t *testing.T) {
	t.Setenv("BOT_TOKEN", "123456:AAbb")
	t.Setenv("ENV_FILE", filepath.Join(t.TempDir(), ".missing.env"))
	setRateEnv(t, "1", "1", "1", "1")
	t.Setenv("RATE_LINK_PER_MIN", "")
	if _, err := Load(); err == nil {
		t.Fatal("expected missing rate limit error")
	}
}
