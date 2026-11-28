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
	cfg, err := Load()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.ClientID != "" || cfg.DBPepper != "" {
		t.Fatalf("unexpected values: %q %q", cfg.ClientID, cfg.DBPepper)
	}
}
