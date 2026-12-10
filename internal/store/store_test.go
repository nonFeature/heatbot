package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testPepper = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestActivateOAuthRebindsAndPreservesWakatime(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "rebind.db"), testPepper)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()

	const wakaID = "01234567-89ab-cdef-0123-456789abcdef"
	if err := st.SetWakatime(1001, wakaID); err != nil {
		t.Fatalf("set wakatime: %v", err)
	}
	if err := st.ActivateOAuth(1001, "tecxz5"); err != nil {
		t.Fatalf("activate 1001: %v", err)
	}

	// Новый TG подтверждает тот же GitHub: логин переезжает, WakaTime у 1001 сохраняется.
	if err := st.ActivateOAuth(2002, "TECXZ5"); err != nil {
		t.Fatalf("rebind 2002: %v", err)
	}

	oldUser, err := st.Get(1001)
	if err != nil {
		t.Fatalf("1001 row with wakatime must stay: %v", err)
	}
	if oldUser.State != StateWakatime || oldUser.Login != "" || oldUser.WakatimeID != wakaID {
		t.Fatalf("unexpected 1001 state after rebind: %+v", oldUser)
	}

	newUser, err := st.Get(2002)
	if err != nil || !newUser.Verified() || newUser.Login != "TECXZ5" {
		t.Fatalf("2002 must be verified: %+v %v", newUser, err)
	}
}

func TestOpenRequiresPepper(t *testing.T) {
	if _, err := Open(filepath.Join(t.TempDir(), "no-pepper.db"), "  "); !errors.Is(err, ErrPepperMissing) {
		t.Fatalf("empty pepper must fail, got %v", err)
	}
}

func TestSecretsAtRest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.db")
	st, err := Open(path, testPepper)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := st.ActivateOAuth(1001, "secret-gh-login"); err != nil {
		t.Fatalf("activate: %v", err)
	}
	if err := st.SetWakatime(1001, "01234567-89ab-cdef-0123-456789abcdef"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetPrefs(1001, "hide=1;waka=heatmap"); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read db: %v", err)
	}
	for _, secret := range [][]byte{[]byte("secret-gh-login"), []byte("01234567-89ab-cdef-0123-456789abcdef"), []byte("hide=1;waka=heatmap")} {
		if bytes.Contains(raw, secret) {
			t.Fatalf("plaintext secret %q remained in db file", secret)
		}
	}

	// Другой перец даёт другие HMAC-ключи — запись не находится.
	wrong, err := Open(path, "wrong-pepper")
	if err != nil {
		t.Fatalf("open wrong pepper: %v", err)
	}
	defer wrong.Close()
	if _, err := wrong.Get(1001); !errors.Is(err, ErrNotFound) {
		t.Fatalf("wrong pepper must not locate record, got %v", err)
	}
}

func TestProfileCountCountsUsersOnce(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "profiles.db"), testPepper)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()
	if err := st.ActivateOAuth(1001, "octocat"); err != nil {
		t.Fatalf("activate: %v", err)
	}
	if err := st.SetWakatime(1001, "01234567-89ab-cdef-0123-456789abcdef"); err != nil {
		t.Fatalf("wakatime: %v", err)
	}
	if err := st.SetWakatime(2002, "fedcba98-7654-3210-fedc-ba9876543210"); err != nil {
		t.Fatalf("second wakatime: %v", err)
	}
	if err := st.SetPrefs(3003, "order=github_first"); err != nil {
		t.Fatalf("prefs: %v", err)
	}
	count, err := st.ProfileCount()
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 2 {
		t.Fatalf("profile count = %d, want 2", count)
	}
}

func TestSetWakatimeRebindsAndPreservesGitHub(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "wk-rebind.db"), testPepper)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()

	const wakaID = "01234567-89ab-cdef-0123-456789abcdef"
	if err := st.ActivateOAuth(1001, "tecxz5"); err != nil {
		t.Fatalf("activate 1001: %v", err)
	}
	if err := st.SetWakatime(1001, wakaID); err != nil {
		t.Fatalf("set wakatime 1001: %v", err)
	}

	// Новый TG подтверждает тот же WakaTime (в другом регистре): GitHub у 1001 остаётся, WakaTime переезжает.
	if err := st.SetWakatime(2002, strings.ToUpper(wakaID)); err != nil {
		t.Fatalf("rebind 2002: %v", err)
	}
	u1, err := st.Get(1001)
	if err != nil {
		t.Fatalf("get 1001: %v", err)
	}
	if !u1.Verified() || u1.Login != "tecxz5" || u1.WakatimeID != "" {
		t.Fatalf("1001 must keep GitHub only: %+v", u1)
	}
	u2, err := st.Get(2002)
	if err != nil || u2.State != StateWakatime || !strings.EqualFold(u2.WakatimeID, wakaID) {
		t.Fatalf("2002 must own wakatime: %+v %v", u2, err)
	}

	// Перенос со строки без GitHub удаляет старую строку целиком.
	if err := st.SetWakatime(3003, wakaID); err != nil {
		t.Fatalf("rebind 3003: %v", err)
	}
	if _, err := st.Get(2002); !errors.Is(err, ErrNotFound) {
		t.Fatalf("2002 waka-only row must be deleted, got %v", err)
	}
	if u3, err := st.Get(3003); err != nil || u3.WakatimeID != wakaID {
		t.Fatalf("3003 must own wakatime: %+v %v", u3, err)
	}
}

func TestPrefsLifecyclePreservedAcrossUnlinks(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "prefs.db"), testPepper)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()

	const spec = "order=wakatime_first;labels=months;waka=heatmap;hide=0"
	if err := st.SetPrefs(1001, spec); err != nil {
		t.Fatalf("set prefs: %v", err)
	}
	u, err := st.Get(1001)
	if err != nil || u.State != StatePrefs || u.Prefs != spec {
		t.Fatalf("get prefs-only: %+v %v", u, err)
	}
	// Отвязка GitHub на prefs-only строке не должна удалять prefs.
	if err := st.UnlinkGitHub(1001); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unlink github on prefs-only must return ErrNotFound, got %v", err)
	}
	if u, err := st.Get(1001); err != nil || u.Prefs != spec {
		t.Fatalf("prefs lost after failed unlink: %+v %v", u, err)
	}

	// Поверх prefs привязываем GitHub + WakaTime, затем оба отвязываем — prefs остаются.
	if err := st.ActivateOAuth(1001, "octocat"); err != nil {
		t.Fatalf("activate: %v", err)
	}
	if err := st.SetWakatime(1001, "01234567-89ab-cdef-0123-456789abcdef"); err != nil {
		t.Fatalf("set wakatime: %v", err)
	}
	if err := st.UnlinkGitHub(1001); err != nil {
		t.Fatalf("unlink github: %v", err)
	}
	if err := st.UnlinkWakatime(1001); err != nil {
		t.Fatalf("unlink wakatime: %v", err)
	}
	if u, err := st.Get(1001); err != nil || u.State != StatePrefs || u.Prefs != spec {
		t.Fatalf("prefs must survive both unlinks: %+v %v", u, err)
	}

	// Очистка prefs удаляет prefs-only строку.
	if err := st.SetPrefs(1001, ""); err != nil {
		t.Fatalf("clear prefs: %v", err)
	}
	if _, err := st.Get(1001); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cleared prefs row must be deleted, got %v", err)
	}
}
