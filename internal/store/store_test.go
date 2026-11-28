package store

import (
	"bytes"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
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

	// Один GitHub-логин — одна запись, даже после миграции.
	if err := st.Activate(2002, "TECXZ5"); !errors.Is(err, ErrLoginTaken) {
		t.Fatalf("duplicate login must be rejected, got %v", err)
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
