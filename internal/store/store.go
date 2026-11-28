package store

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const (
	StatePending  = "pending"
	StateVerified = "verified"
)

var (
	ErrNotFound      = errors.New("not found")
	ErrLoginTaken    = errors.New("login already bound")
	ErrPepperMissing = errors.New("db pepper is required")
)

// User — одна связка Telegram ↔ GitHub. В базе поля хранятся в хэшированном/шифрованном виде.
type User struct {
	TGID         int64
	Login        string
	State        string
	DeviceCode   string
	UserCode     string
	VerifyURI    string
	PollInterval int64
	NextPoll     int64
	CodeExpiry   int64
	VerifiedAt   int64
}

func (u User) Verified() bool { return u.State == StateVerified }

type Store struct {
	db       *sql.DB
	indexKey [32]byte
	encKey   [32]byte
}

func Open(path, pepper string) (*Store, error) {
	pepper = strings.TrimSpace(pepper)
	if pepper == "" {
		return nil, ErrPepperMissing
	}
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{
		db:       db,
		indexKey: deriveKey([]byte(pepper), "gh-heatmap:index:v1"),
		encKey:   deriveKey([]byte(pepper), "gh-heatmap:enc:v1"),
	}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

func deriveKey(master []byte, domain string) [32]byte {
	mac := hmac.New(sha256.New, master)
	_, _ = mac.Write([]byte(domain))
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

func tgBytes(tgID int64) [8]byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(tgID))
	return b
}

func (s *Store) tgHMAC(tgID int64) []byte {
	b := tgBytes(tgID)
	mac := hmac.New(sha256.New, s.indexKey[:])
	_, _ = mac.Write(b[:])
	return mac.Sum(nil)
}

func (s *Store) loginHMAC(login string) []byte {
	norm := strings.ToLower(strings.TrimSpace(login))
	if norm == "" {
		return []byte{}
	}
	mac := hmac.New(sha256.New, s.indexKey[:])
	_, _ = mac.Write([]byte(norm))
	return mac.Sum(nil)
}

func (s *Store) recordKey(tgID int64) []byte {
	b := tgBytes(tgID)
	mac := hmac.New(sha256.New, s.encKey[:])
	_, _ = mac.Write(b[:])
	return mac.Sum(nil)
}

func (s *Store) seal(tgID int64, plaintext string) ([]byte, error) {
	if plaintext == "" {
		return []byte{}, nil
	}
	block, err := aes.NewCipher(s.recordKey(tgID))
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	aad := tgBytes(tgID)
	return gcm.Seal(nonce, nonce, []byte(plaintext), aad[:]), nil
}

func (s *Store) open(tgID int64, ciphertext []byte) (string, error) {
	if len(ciphertext) == 0 {
		return "", nil
	}
	block, err := aes.NewCipher(s.recordKey(tgID))
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	ns := gcm.NonceSize()
	if len(ciphertext) < ns {
		return "", errors.New("corrupt ciphertext")
	}
	aad := tgBytes(tgID)
	plain, err := gcm.Open(nil, ciphertext[:ns], ciphertext[ns:], aad[:])
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

func (s *Store) migrate() error {
	var tableSQL string
	err := s.db.QueryRow(`SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'users'`).Scan(&tableSQL)
	if errors.Is(err, sql.ErrNoRows) {
		return s.createEncryptedSchema()
	}
	if err != nil {
		return err
	}
	if strings.Contains(tableSQL, "tg_id") {
		if err := s.migratePlaintextToEncrypted(); err != nil {
			return err
		}
	}
	return s.createEncryptedSchema()
}

func (s *Store) createEncryptedSchema() error {
	_, err := s.db.Exec(`
CREATE TABLE IF NOT EXISTS users (
  tg_hmac       BLOB    PRIMARY KEY,
  login_hmac    BLOB    NOT NULL DEFAULT x'',
  login_enc     BLOB    NOT NULL DEFAULT x'',
  state         TEXT    NOT NULL,
  device_enc    BLOB    NOT NULL DEFAULT x'',
  user_code_enc BLOB    NOT NULL DEFAULT x'',
  verify_uri    TEXT    NOT NULL DEFAULT '',
  poll_interval INTEGER NOT NULL DEFAULT 0,
  next_poll     INTEGER NOT NULL DEFAULT 0,
  code_expires  INTEGER NOT NULL DEFAULT 0,
  verified_at   INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX IF NOT EXISTS users_login_hmac_unique ON users(login_hmac) WHERE length(login_hmac) > 0;`)
	return err
}

func (s *Store) tableColumns(table string) (map[string]bool, error) {
	rows, err := s.db.Query(fmt.Sprintf(`PRAGMA table_info(%s)`, table))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	cols := map[string]bool{}
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull int
		var dflt sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return nil, err
		}
		cols[name] = true
	}
	return cols, rows.Err()
}

func (s *Store) migratePlaintextToEncrypted() error {
	have, err := s.tableColumns("users")
	if err != nil {
		return err
	}
	colOr := func(name, fallback string) string {
		if have[name] {
			return name
		}
		return fallback
	}
	query := fmt.Sprintf(
		`SELECT tg_id, login, state, %s, %s, %s, %s, %s, %s, %s FROM users`,
		colOr("device_code", "''"),
		colOr("user_code", "''"),
		colOr("verify_uri", "''"),
		colOr("poll_interval", "0"),
		colOr("next_poll", "0"),
		colOr("code_expires", "0"),
		colOr("verified_at", "0"),
	)
	rows, err := s.db.Query(query)
	if err != nil {
		return err
	}
	var legacy []User
	for rows.Next() {
		var u User
		if err := rows.Scan(&u.TGID, &u.Login, &u.State, &u.DeviceCode, &u.UserCode, &u.VerifyURI, &u.PollInterval, &u.NextPoll, &u.CodeExpiry, &u.VerifiedAt); err != nil {
			_ = rows.Close()
			return err
		}
		legacy = append(legacy, u)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	for _, stmt := range []string{
		`DROP TABLE IF EXISTS users_enc`,
		`CREATE TABLE users_enc (
  tg_hmac       BLOB    PRIMARY KEY,
  login_hmac    BLOB    NOT NULL DEFAULT x'',
  login_enc     BLOB    NOT NULL DEFAULT x'',
  state         TEXT    NOT NULL,
  device_enc    BLOB    NOT NULL DEFAULT x'',
  user_code_enc BLOB    NOT NULL DEFAULT x'',
  verify_uri    TEXT    NOT NULL DEFAULT '',
  poll_interval INTEGER NOT NULL DEFAULT 0,
  next_poll     INTEGER NOT NULL DEFAULT 0,
  code_expires  INTEGER NOT NULL DEFAULT 0,
  verified_at   INTEGER NOT NULL DEFAULT 0
)`,
	} {
		if _, err := tx.Exec(stmt); err != nil {
			return err
		}
	}

	for _, u := range legacy {
		loginEnc, err := s.seal(u.TGID, u.Login)
		if err != nil {
			return err
		}
		devEnc, err := s.seal(u.TGID, u.DeviceCode)
		if err != nil {
			return err
		}
		ucEnc, err := s.seal(u.TGID, u.UserCode)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(
			`INSERT INTO users_enc (tg_hmac, login_hmac, login_enc, state, device_enc, user_code_enc, verify_uri, poll_interval, next_poll, code_expires, verified_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			s.tgHMAC(u.TGID), s.loginHMAC(u.Login), loginEnc, u.State, devEnc, ucEnc, u.VerifyURI, u.PollInterval, u.NextPoll, u.CodeExpiry, u.VerifiedAt,
		); err != nil {
			return err
		}
	}

	for _, stmt := range []string{
		`DROP TABLE users`,
		`ALTER TABLE users_enc RENAME TO users`,
		`CREATE UNIQUE INDEX users_login_hmac_unique ON users(login_hmac) WHERE length(login_hmac) > 0`,
	} {
		if _, err := tx.Exec(stmt); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	// Очищаем освободившиеся страницы со старыми открытыми данными из .db и WAL.
	_, _ = s.db.Exec(`VACUUM`)
	_, _ = s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	return nil
}

// Get — связка по Telegram ID.
func (s *Store) Get(tgID int64) (User, error) {
	var u User
	var loginEnc, devEnc, ucEnc []byte
	err := s.db.QueryRow(
		`SELECT login_enc, state, device_enc, user_code_enc, verify_uri, poll_interval, next_poll, code_expires, verified_at
		 FROM users WHERE tg_hmac = ?`,
		s.tgHMAC(tgID),
	).Scan(&loginEnc, &u.State, &devEnc, &ucEnc, &u.VerifyURI, &u.PollInterval, &u.NextPoll, &u.CodeExpiry, &u.VerifiedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, err
	}
	u.TGID = tgID
	if u.Login, err = s.open(tgID, loginEnc); err != nil {
		return User{}, err
	}
	if u.DeviceCode, err = s.open(tgID, devEnc); err != nil {
		return User{}, err
	}
	if u.UserCode, err = s.open(tgID, ucEnc); err != nil {
		return User{}, err
	}
	return u, nil
}

// StartPending записывает заявку с кодом device flow в шифрованном виде.
func (s *Store) StartPending(tgID int64, deviceCode, userCode, verifyURI string, interval int64, ttl time.Duration) error {
	devEnc, err := s.seal(tgID, deviceCode)
	if err != nil {
		return err
	}
	ucEnc, err := s.seal(tgID, userCode)
	if err != nil {
		return err
	}
	now := time.Now()
	_, err = s.db.Exec(
		`INSERT INTO users (tg_hmac, login_hmac, login_enc, state, device_enc, user_code_enc, verify_uri, poll_interval, next_poll, code_expires, verified_at)
		 VALUES (?, x'', x'', ?, ?, ?, ?, ?, 0, ?, 0)
		 ON CONFLICT(tg_hmac) DO UPDATE SET
			login_hmac = x'', login_enc = x'', state = excluded.state,
			device_enc = excluded.device_enc, user_code_enc = excluded.user_code_enc,
			verify_uri = excluded.verify_uri, poll_interval = excluded.poll_interval,
			next_poll = 0, code_expires = excluded.code_expires, verified_at = 0`,
		s.tgHMAC(tgID), StatePending, devEnc, ucEnc, verifyURI, interval, now.Add(ttl).Unix(),
	)
	return err
}

// SetPoll запоминает интервал опроса и время следующего разрешённого запроса к GitHub.
func (s *Store) SetPoll(tgID, interval, nextPoll int64) {
	_, _ = s.db.Exec(`UPDATE users SET poll_interval = ?, next_poll = ? WHERE tg_hmac = ?`, interval, nextPoll, s.tgHMAC(tgID))
}

// Activate переводит заявку в verified атомарно в транзакции.
func (s *Store) Activate(tgID int64, login string) error {
	tgKey := s.tgHMAC(tgID)
	loginKey := s.loginHMAC(login)
	if len(loginKey) == 0 {
		return errors.New("empty login")
	}
	loginEnc, err := s.seal(tgID, login)
	if err != nil {
		return err
	}

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var otherHMAC []byte
	err = tx.QueryRow(`SELECT tg_hmac FROM users WHERE login_hmac = ?`, loginKey).Scan(&otherHMAC)
	if err == nil && !bytes.Equal(otherHMAC, tgKey) {
		return ErrLoginTaken
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}

	res, err := tx.Exec(
		`UPDATE users SET login_hmac = ?, login_enc = ?, state = ?, verified_at = ?,
		 device_enc = x'', user_code_enc = x'', verify_uri = '', poll_interval = 0, next_poll = 0, code_expires = 0
		 WHERE tg_hmac = ?`,
		loginKey, loginEnc, StateVerified, time.Now().Unix(), tgKey,
	)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return ErrLoginTaken
		}
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return tx.Commit()
}

// Delete убирает связку и освобождает логин.
func (s *Store) Delete(tgID int64) error {
	res, err := s.db.Exec(`DELETE FROM users WHERE tg_hmac = ?`, s.tgHMAC(tgID))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// CleanupExpired удаляет просроченные незавершённые заявки.
func (s *Store) CleanupExpired(now int64) (int64, error) {
	res, err := s.db.Exec(`DELETE FROM users WHERE state = ? AND code_expires > 0 AND code_expires < ?`, StatePending, now)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}
