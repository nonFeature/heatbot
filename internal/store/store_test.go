package store

import (
	"bytes"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testPepper = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// Старая схема держала UNIQUE на login_lower: миграция должна сохранить данные,
// перевести их в шифрованную таблицу и разрешить несколько pending-заявок.
func TestMigrateFromOldUniqueSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open old: %v", err)
	}
	if _, err := db.Exec(`CREATE TABLE users (
		tg_id        INTEGER PRIMARY KEY,
		login        TEXT    NOT NULL,
		login_lower  TEXT    NOT NULL UNIQUE,
		state        TEXT    NOT NULL,
		device_code  TEXT    NOT NULL DEFAULT '',
		code_expires INTEGER NOT NULL DEFAULT 0,
		verified_at  INTEGER NOT NULL DEFAULT 0
	)`); err != nil {
		t.Fatalf("create old: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO users (tg_id, login, login_lower, state, verified_at) VALUES (1001, 'tecxz5', 'tecxz5', 'verified', 1)`); err != nil {
		t.Fatalf("seed old: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close old: %v", err)
	}

	st, err := Open(path, testPepper)
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	defer st.Close()

	kept, err := st.Get(1001)
	if err != nil || kept.Login != "tecxz5" || !kept.Verified() {
		t.Fatalf("verified row lost: %+v %v", kept, err)
	}

	// Две заявки без логина не должны конфликтовать по уникальному индексу.
	for _, tg := range []int64{2002, 3003} {
		if err := st.StartPending(tg, "dev", "CODE", "https://github.com/login/device", 5, time.Minute); err != nil {
			t.Fatalf("pending %d: %v", tg, err)
		}
	}

	// Один GitHub-логин — одна запись: при подтверждении OAuth на новом TG-аккаунте
	// старая привязка переносится (защита от «залипания» логина на удалённом TG).
	if err := st.Activate(2002, "TECXZ5"); err != nil {
		t.Fatalf("rebind login must succeed, got %v", err)
	}
	if _, err := st.Get(1001); !errors.Is(err, ErrNotFound) {
		t.Fatalf("old tg must be unbound, got %v", err)
	}
	if moved, err := st.Get(2002); err != nil || moved.Login != "TECXZ5" || !moved.Verified() {
		t.Fatalf("new tg must own login: %+v %v", moved, err)
	}
}

func TestActivateRebindsAndPreservesWakatime(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "rebind.db"), testPepper)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()

	const wakaID = "01234567-89ab-cdef-0123-456789abcdef"
	if err := st.SetWakatime(1001, wakaID); err != nil {
		t.Fatalf("set wakatime: %v", err)
	}
	if err := st.StartPending(1001, "dev1", "CODE1", "https://github.com/login/device", 5, time.Minute); err != nil {
		t.Fatalf("pending 1001: %v", err)
	}
	if err := st.Activate(1001, "tecxz5"); err != nil {
		t.Fatalf("activate 1001: %v", err)
	}

	// Несуществующая заявка не должна трогать чужую привязку.
	if err := st.Activate(9999, "TECXZ5"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing pending must fail with ErrNotFound, got %v", err)
	}
	if u, err := st.Get(1001); err != nil || !u.Verified() || u.Login != "tecxz5" {
		t.Fatalf("1001 must stay intact after failed activate: %+v %v", u, err)
	}

	// Новый TG подтверждает тот же GitHub: логин переезжает, WakaTime у 1001 сохраняется.
	if err := st.StartPending(2002, "dev2", "CODE2", "https://github.com/login/device", 5, time.Minute); err != nil {
		t.Fatalf("pending 2002: %v", err)
	}
	if err := st.Activate(2002, "TECXZ5"); err != nil {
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

func TestMigratePlaintextPurgesSensitiveStringsAndRequiresPepper(t *testing.T) {
	path := filepath.Join(t.TempDir(), "plain.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open plain: %v", err)
	}
	if _, err := db.Exec(`CREATE TABLE users (
		tg_id         INTEGER PRIMARY KEY,
		login         TEXT    NOT NULL DEFAULT '',
		login_lower   TEXT    NOT NULL DEFAULT '',
		state         TEXT    NOT NULL,
		device_code   TEXT    NOT NULL DEFAULT '',
		user_code     TEXT    NOT NULL DEFAULT '',
		verify_uri    TEXT    NOT NULL DEFAULT '',
		poll_interval INTEGER NOT NULL DEFAULT 0,
		next_poll     INTEGER NOT NULL DEFAULT 0,
		code_expires  INTEGER NOT NULL DEFAULT 0,
		verified_at   INTEGER NOT NULL DEFAULT 0
	)`); err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO users (tg_id, login, login_lower, state, verified_at) VALUES (1001, 'secret-gh-login', 'secret-gh-login', 'verified', 10)`); err != nil {
		t.Fatalf("seed verified: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO users (tg_id, state, device_code, user_code, code_expires) VALUES (2002, 'pending', 'dev-secret-999', 'USER-999', 9999999999)`); err != nil {
		t.Fatalf("seed pending: %v", err)
	}
	_ = db.Close()

	if _, err := Open(path, ""); !errors.Is(err, ErrPepperMissing) {
		t.Fatalf("empty pepper must fail, got %v", err)
	}

	st, err := Open(path, testPepper)
	if err != nil {
		t.Fatalf("open encrypted: %v", err)
	}
	u1, err := st.Get(1001)
	if err != nil || u1.Login != "secret-gh-login" || !u1.Verified() {
		t.Fatalf("get verified: %+v %v", u1, err)
	}
	u2, err := st.Get(2002)
	if err != nil || u2.DeviceCode != "dev-secret-999" || u2.UserCode != "USER-999" {
		t.Fatalf("get pending: %+v %v", u2, err)
	}
	_ = st.Close()

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read db: %v", err)
	}
	for _, secret := range [][]byte{[]byte("secret-gh-login"), []byte("dev-secret-999"), []byte("USER-999")} {
		if bytes.Contains(raw, secret) {
			t.Fatalf("plaintext secret %q remained in db file", secret)
		}
	}

	wrong, err := Open(path, "wrong-pepper")
	if err != nil {
		t.Fatalf("open wrong pepper: %v", err)
	}
	defer wrong.Close()
	if _, err := wrong.Get(1001); !errors.Is(err, ErrNotFound) {
		t.Fatalf("wrong pepper must not locate record, got %v", err)
	}
}

func TestCleanupExpired(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "cleanup.db"), testPepper)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()

	// Просроченная pending-заявка.
	if err := st.StartPending(1001, "dev1", "CODE1", "https://github.com/login/device", 5, -time.Minute); err != nil {
		t.Fatalf("pending expired: %v", err)
	}
	// Живая pending-заявка.
	if err := st.StartPending(1002, "dev2", "CODE2", "https://github.com/login/device", 5, 10*time.Minute); err != nil {
		t.Fatalf("pending live: %v", err)
	}
	// Подтверждённая запись.
	if err := st.StartPending(1003, "dev3", "CODE3", "https://github.com/login/device", 5, -time.Minute); err != nil {
		t.Fatalf("pending for verified: %v", err)
	}
	if err := st.Activate(1003, "octocat"); err != nil {
		t.Fatalf("activate: %v", err)
	}

	deleted, err := st.CleanupExpired(time.Now().Unix())
	if err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	if deleted != 1 {
		t.Fatalf("deleted = %d, want 1", deleted)
	}
	if _, err := st.Get(1001); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired row must be deleted, got %v", err)
	}
	if _, err := st.Get(1002); err != nil {
		t.Fatalf("live pending must stay, got %v", err)
	}
	if u, err := st.Get(1003); err != nil || !u.Verified() {
		t.Fatalf("verified row must stay, got %+v %v", u, err)
	}
}

func TestExpirePendingKeepsWakatimeAndPrefs(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "expire.db"), testPepper)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()

	const wakaID = "01234567-89ab-cdef-0123-456789abcdef"
	// Просроченная pending поверх WakaTime и prefs: заявка снимается, привязки живут.
	if err := st.SetWakatime(2001, wakaID); err != nil {
		t.Fatalf("wakatime: %v", err)
	}
	if err := st.SetPrefs(2001, "hide=1"); err != nil {
		t.Fatalf("prefs: %v", err)
	}
	if err := st.StartPending(2001, "dev", "CODE", "https://github.com/login/device", 5, -time.Minute); err != nil {
		t.Fatalf("pending: %v", err)
	}
	now := time.Now().Unix()
	if err := st.ExpirePending(2001, now); err != nil {
		t.Fatalf("expire: %v", err)
	}
	u, err := st.Get(2001)
	if err != nil {
		t.Fatalf("row must stay: %v", err)
	}
	if u.WakatimeID != wakaID || u.Prefs != "hide=1" {
		t.Fatalf("bindings lost: %+v", u)
	}
	if u.State != StateWakatime {
		t.Fatalf("state = %q, want %q", u.State, StateWakatime)
	}
	// Повторный вызов — no-op.
	if err := st.ExpirePending(2001, now); err != nil {
		t.Fatalf("second expire: %v", err)
	}

	// Голая просроченная pending удаляется целиком.
	if err := st.StartPending(2002, "dev", "CODE", "https://github.com/login/device", 5, -time.Minute); err != nil {
		t.Fatalf("pending bare: %v", err)
	}
	if err := st.ExpirePending(2002, now); err != nil {
		t.Fatalf("expire bare: %v", err)
	}
	if _, err := st.Get(2002); !errors.Is(err, ErrNotFound) {
		t.Fatalf("bare expired row must be deleted, got %v", err)
	}

	// Подтверждённая запись не трогается, даже если code_expires в прошлом.
	if err := st.StartPending(2003, "dev", "CODE", "https://github.com/login/device", 5, -time.Minute); err != nil {
		t.Fatalf("pending for verified: %v", err)
	}
	if err := st.Activate(2003, "octocat"); err != nil {
		t.Fatalf("activate: %v", err)
	}
	if err := st.ExpirePending(2003, now); err != nil {
		t.Fatalf("expire verified: %v", err)
	}
	if u, err := st.Get(2003); err != nil || !u.Verified() || u.Login != "octocat" {
		t.Fatalf("verified must stay, got %+v %v", u, err)
	}
}

func TestSetWakatimeRebindsAndPreservesGitHub(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "wk-rebind.db"), testPepper)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()

	const wakaID = "01234567-89ab-cdef-0123-456789abcdef"
	if err := st.StartPending(1001, "dev1", "CODE1", "https://github.com/login/device", 5, time.Minute); err != nil {
		t.Fatalf("pending 1001: %v", err)
	}
	if err := st.Activate(1001, "tecxz5"); err != nil {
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

func TestLegacyWakatimeBackfillAndTakeover(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wk-legacy.db")
	st, err := Open(path, testPepper)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	const waka1 = "11111111-1111-1111-1111-111111111111"
	const waka2 = "22222222-2222-2222-2222-222222222222"
	if err := st.SetWakatime(1001, waka1); err != nil {
		t.Fatalf("set 1001: %v", err)
	}
	if err := st.SetWakatime(1002, waka2); err != nil {
		t.Fatalf("set 1002: %v", err)
	}
	_ = st.Close()

	// Имитируем базу до появления колонки wakatime_hmac.
	rawDB, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open raw: %v", err)
	}
	for _, stmt := range []string{
		`DROP INDEX IF EXISTS users_wakatime_hmac_unique`,
		`ALTER TABLE users DROP COLUMN wakatime_hmac`,
	} {
		if _, err := rawDB.Exec(stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	_ = rawDB.Close()

	st, err = Open(path, testPepper)
	if err != nil {
		t.Fatalf("reopen migrated: %v", err)
	}
	defer st.Close()

	// 1) Сначала читаем 1001: backfill проставляет wakatime_hmac, затем 2002 забирает UUID.
	if u1, err := st.Get(1001); err != nil || u1.WakatimeID != waka1 {
		t.Fatalf("get 1001: %+v %v", u1, err)
	}
	if err := st.SetWakatime(2002, waka1); err != nil {
		t.Fatalf("rebind 2002: %v", err)
	}
	if _, err := st.Get(1001); !errors.Is(err, ErrNotFound) {
		t.Fatalf("1001 must be unbound after rebind, got %v", err)
	}

	// 2) 1002 ещё не читали (wakatime_hmac пустой), а 3003 уже привязал waka2:
	// при последующем чтении 1002 устаревшая запись сама очищается.
	if err := st.SetWakatime(3003, waka2); err != nil {
		t.Fatalf("set 3003: %v", err)
	}
	if _, err := st.Get(1002); !errors.Is(err, ErrNotFound) {
		t.Fatalf("stale 1002 must be cleaned up on backfill conflict, got %v", err)
	}
	if u3, err := st.Get(3003); err != nil || u3.WakatimeID != waka2 {
		t.Fatalf("3003 must keep waka2: %+v %v", u3, err)
	}
}

func TestPrefsLifecyclePreservedAcrossUnlinksAndCleanup(t *testing.T) {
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

	// Поверх prefs привязываем просроченную заявку и чистим её: строка откатывается в StatePrefs.
	if err := st.StartPending(1001, "dev", "CODE", "https://github.com/login/device", 5, -time.Minute); err != nil {
		t.Fatalf("start pending: %v", err)
	}
	if _, err := st.CleanupExpired(time.Now().Unix()); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	if u, err := st.Get(1001); err != nil || u.State != StatePrefs || u.Prefs != spec {
		t.Fatalf("prefs must survive expired cleanup: %+v %v", u, err)
	}

	// Поверх prefs привязываем GitHub + WakaTime, затем оба отвязываем — prefs остаются.
	if err := st.StartPending(1001, "dev2", "CODE2", "https://github.com/login/device", 5, time.Minute); err != nil {
		t.Fatalf("start pending 2: %v", err)
	}
	if err := st.Activate(1001, "octocat"); err != nil {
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
