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
	"io"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const (
	StatePending  = "pending"
	StateVerified = "verified"
	StateWakatime = "wakatime" // только WakaTime, без GitHub
	StatePrefs    = "prefs"    // только настройки кастомизации, без привязок
)

var (
	ErrNotFound      = errors.New("not found")
	ErrPepperMissing = errors.New("db pepper is required")
)

// User — одна запись пользователя: Telegram ↔ GitHub и/или WakaTime UUID.
// В базе поля хранятся в хэшированном/шифрованном виде.
type User struct {
	TGID         int64
	Login        string
	WakatimeID   string
	Prefs        string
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
	if err := s.initSchema(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

// ProfileCount возвращает число пользователей хотя бы с одной привязкой.
// GitHub и WakaTime у одного Telegram-пользователя считаются одним профилем.
func (s *Store) ProfileCount() (int64, error) {
	var count int64
	err := s.db.QueryRow(`
		SELECT COUNT(*) FROM users
		WHERE length(login_hmac) > 0 OR length(wakatime_hmac) > 0`).Scan(&count)
	return count, err
}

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

func (s *Store) wakatimeHMAC(uuid string) []byte {
	norm := strings.ToLower(strings.TrimSpace(uuid))
	if norm == "" {
		return []byte{}
	}
	mac := hmac.New(sha256.New, s.indexKey[:])
	_, _ = mac.Write([]byte("wk:" + norm))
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

func (s *Store) initSchema() error {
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
  verified_at   INTEGER NOT NULL DEFAULT 0,
  wakatime_enc  BLOB    NOT NULL DEFAULT x'',
  wakatime_hmac BLOB    NOT NULL DEFAULT x'',
  prefs_enc     BLOB    NOT NULL DEFAULT x''
);
CREATE UNIQUE INDEX IF NOT EXISTS users_login_hmac_unique ON users(login_hmac) WHERE length(login_hmac) > 0;
CREATE UNIQUE INDEX IF NOT EXISTS users_wakatime_hmac_unique ON users(wakatime_hmac) WHERE length(wakatime_hmac) > 0;`)
	return err
}

// Get — запись по Telegram ID.
func (s *Store) Get(tgID int64) (User, error) {
	var u User
	var loginEnc, devEnc, ucEnc, wkEnc, prefsEnc []byte
	err := s.db.QueryRow(
		`SELECT login_enc, state, device_enc, user_code_enc, verify_uri, poll_interval, next_poll, code_expires, verified_at, wakatime_enc, prefs_enc
		 FROM users WHERE tg_hmac = ?`,
		s.tgHMAC(tgID),
	).Scan(&loginEnc, &u.State, &devEnc, &ucEnc, &u.VerifyURI, &u.PollInterval, &u.NextPoll, &u.CodeExpiry, &u.VerifiedAt, &wkEnc, &prefsEnc)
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
	if u.WakatimeID, err = s.open(tgID, wkEnc); err != nil {
		return User{}, err
	}
	if u.Prefs, err = s.open(tgID, prefsEnc); err != nil {
		return User{}, err
	}
	return u, nil
}

// GetPublic читает только поля, нужные для просмотра профиля.
func (s *Store) GetPublic(tgID int64) (User, error) {
	var u User
	var loginEnc, wkEnc, prefsEnc []byte
	err := s.db.QueryRow(
		`SELECT login_enc, state, wakatime_enc, prefs_enc FROM users WHERE tg_hmac = ?`,
		s.tgHMAC(tgID),
	).Scan(&loginEnc, &u.State, &wkEnc, &prefsEnc)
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
	if u.WakatimeID, err = s.open(tgID, wkEnc); err != nil {
		return User{}, err
	}
	if u.Prefs, err = s.open(tgID, prefsEnc); err != nil {
		return User{}, err
	}
	return u, nil
}

// StartPending записывает заявку с кодом device flow в шифрованном виде.
// WakaTime UUID при этом не трогается.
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
// Если логин уже привязан к другому TG-аккаунту (например, удалённому),
// переносит привязку на нового владельца, не трогая чужой WakaTime UUID.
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

	var exists int
	err = tx.QueryRow(`SELECT 1 FROM users WHERE tg_hmac = ?`, tgKey).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}

	var otherHMAC []byte
	err = tx.QueryRow(`SELECT tg_hmac FROM users WHERE login_hmac = ?`, loginKey).Scan(&otherHMAC)
	if err == nil && !bytes.Equal(otherHMAC, tgKey) {
		if _, err := unlinkGitHubTx(tx, otherHMAC, false); err != nil {
			return err
		}
	} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}

	res, err := tx.Exec(
		`UPDATE users SET login_hmac = ?, login_enc = ?, state = ?, verified_at = ?,
		 device_enc = x'', user_code_enc = x'', verify_uri = '', poll_interval = 0, next_poll = 0, code_expires = 0
		 WHERE tg_hmac = ?`,
		loginKey, loginEnc, StateVerified, time.Now().Unix(), tgKey,
	)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return tx.Commit()
}

// SetWakatime сохраняет WakaTime UUID. Если строки ещё нет, создаёт её
// в состоянии StateWakatime. Если есть (pending/verified), state не меняется.
// Если этот UUID уже был привязан к другому TG-аккаунту (например, удалённому),
// переносит привязку на нового владельца, не затрагивая чужой GitHub.
func (s *Store) SetWakatime(tgID int64, uuid string) error {
	tgKey := s.tgHMAC(tgID)
	wkKey := s.wakatimeHMAC(uuid)
	if len(wkKey) == 0 {
		return errors.New("empty wakatime id")
	}
	enc, err := s.seal(tgID, uuid)
	if err != nil {
		return err
	}

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var otherHMAC []byte
	err = tx.QueryRow(`SELECT tg_hmac FROM users WHERE wakatime_hmac = ?`, wkKey).Scan(&otherHMAC)
	if err == nil && !bytes.Equal(otherHMAC, tgKey) {
		if _, err := unlinkWakatimeTx(tx, otherHMAC); err != nil {
			return err
		}
	} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}

	if _, err := tx.Exec(
		`INSERT INTO users (tg_hmac, state, wakatime_hmac, wakatime_enc) VALUES (?, ?, ?, ?)
		 ON CONFLICT(tg_hmac) DO UPDATE SET
			wakatime_hmac = excluded.wakatime_hmac,
			wakatime_enc  = excluded.wakatime_enc,
			state         = CASE WHEN users.state = ? THEN ? ELSE users.state END`,
		tgKey, StateWakatime, wkKey, enc, StatePrefs, StateWakatime,
	); err != nil {
		return err
	}
	return tx.Commit()
}

// SetPrefs сохраняет строку настроек кастомизации в зашифрованном виде.
// Если строки ещё нет, создаёт её в состоянии StatePrefs. Пустая строка очищает настройки
// (и удаляет строку, если у неё нет других привязок).
func (s *Store) SetPrefs(tgID int64, prefs string) error {
	key := s.tgHMAC(tgID)
	if prefs == "" {
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if _, err := tx.Exec(`UPDATE users SET prefs_enc = x'' WHERE tg_hmac = ?`, key); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM users WHERE tg_hmac = ? AND state = ?`, key, StatePrefs); err != nil {
			return err
		}
		return tx.Commit()
	}

	enc, err := s.seal(tgID, prefs)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		`INSERT INTO users (tg_hmac, state, prefs_enc) VALUES (?, ?, ?)
		 ON CONFLICT(tg_hmac) DO UPDATE SET prefs_enc = excluded.prefs_enc`,
		key, StatePrefs, enc,
	)
	return err
}

// unlinkGitHubTx очищает GitHub-привязку в рамках транзакции.
// При наличии WakaTime или настроек строка сохраняется в StateWakatime/StatePrefs; иначе удаляется.
func unlinkGitHubTx(tx *sql.Tx, key []byte, requireGitHubState bool) (bool, error) {
	extraCond := ""
	var stateArgs []any
	if requireGitHubState {
		extraCond = " AND state IN (?, ?)"
		stateArgs = []any{StatePending, StateVerified}
	}

	updateWith := func(nextState, extraWhere string) (bool, error) {
		args := append([]any{nextState, key}, stateArgs...)
		res, err := tx.Exec(
			`UPDATE users SET state = ?, login_hmac = x'', login_enc = x'', device_enc = x'', user_code_enc = x'',
			 verify_uri = '', poll_interval = 0, next_poll = 0, code_expires = 0, verified_at = 0
			 WHERE tg_hmac = ?`+extraCond+extraWhere,
			args...,
		)
		if err != nil {
			return false, err
		}
		n, _ := res.RowsAffected()
		return n > 0, nil
	}

	if ok, err := updateWith(StateWakatime, ` AND length(wakatime_enc) > 0`); err != nil || ok {
		return ok, err
	}
	if ok, err := updateWith(StatePrefs, ` AND length(wakatime_enc) = 0 AND length(prefs_enc) > 0`); err != nil || ok {
		return ok, err
	}

	delArgs := append([]any{key}, stateArgs...)
	res, err := tx.Exec(
		`DELETE FROM users WHERE tg_hmac = ?`+extraCond+` AND length(wakatime_enc) = 0 AND length(prefs_enc) = 0`,
		delArgs...,
	)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// UnlinkGitHub снимает GitHub-привязку (или незавершённую заявку).
// Если есть WakaTime UUID или prefs, строка остаётся в состоянии StateWakatime/StatePrefs, иначе удаляется.
func (s *Store) UnlinkGitHub(tgID int64) error {
	key := s.tgHMAC(tgID)
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	unlinked, err := unlinkGitHubTx(tx, key, true)
	if err != nil {
		return err
	}
	if !unlinked {
		return ErrNotFound // GitHub не был привязан
	}
	return tx.Commit()
}

// unlinkWakatimeTx снимает WakaTime-привязку в рамках транзакции.
// При наличии prefs строка StateWakatime переводится в StatePrefs; без prefs и GitHub — удаляется.
func unlinkWakatimeTx(tx *sql.Tx, key []byte) (bool, error) {
	res, err := tx.Exec(`UPDATE users SET wakatime_enc = x'', wakatime_hmac = x'' WHERE tg_hmac = ? AND length(wakatime_enc) > 0`, key)
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return false, nil
	}
	if _, err := tx.Exec(
		`UPDATE users SET state = ? WHERE tg_hmac = ? AND state = ? AND length(prefs_enc) > 0`,
		StatePrefs, key, StateWakatime,
	); err != nil {
		return false, err
	}
	if _, err := tx.Exec(`DELETE FROM users WHERE tg_hmac = ? AND state = ? AND length(prefs_enc) = 0`, key, StateWakatime); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Store) UnlinkWakatime(tgID int64) error {
	key := s.tgHMAC(tgID)
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	unlinked, err := unlinkWakatimeTx(tx, key)
	if err != nil {
		return err
	}
	if !unlinked {
		return ErrNotFound // UUID не был привязан
	}
	return tx.Commit()
}

// Delete полностью убирает строку: GitHub, WakaTime и prefs. Освобождает логин.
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

// ExpirePending снимает просроченную незавершённую заявку одного пользователя:
// как и CleanupExpired, строка с WakaTime/prefs откатывается в StateWakatime/StatePrefs,
// пустая — удаляется. Действует только на state=pending с истёкшим code_expires.
func (s *Store) ExpirePending(tgID int64, now int64) error {
	key := s.tgHMAC(tgID)
	cond := `tg_hmac = ? AND state = ? AND code_expires > 0 AND code_expires < ?`
	clear := `UPDATE users SET state = ?, login_hmac = x'', login_enc = x'', device_enc = x'', user_code_enc = x'',
	 verify_uri = '', poll_interval = 0, next_poll = 0, code_expires = 0, verified_at = 0 WHERE ` + cond
	if _, err := s.db.Exec(clear+` AND length(wakatime_enc) > 0`, StateWakatime, key, StatePending, now); err != nil {
		return err
	}
	if _, err := s.db.Exec(clear+` AND length(wakatime_enc) = 0 AND length(prefs_enc) > 0`, StatePrefs, key, StatePending, now); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM users WHERE `+cond+` AND length(wakatime_enc) = 0 AND length(prefs_enc) = 0`, key, StatePending, now)
	return err
}

// CleanupExpired снимает просроченные незавершённые заявки.
// Строки с WakaTime UUID / prefs откатываются в StateWakatime / StatePrefs, остальные удаляются.
func (s *Store) CleanupExpired(now int64) (int64, error) {
	cond := `state = ? AND code_expires > 0 AND code_expires < ?`
	if _, err := s.db.Exec(
		`UPDATE users SET state = ?, login_hmac = x'', login_enc = x'', device_enc = x'', user_code_enc = x'',
		 verify_uri = '', poll_interval = 0, next_poll = 0, code_expires = 0, verified_at = 0
		 WHERE `+cond+` AND length(wakatime_enc) > 0`,
		StateWakatime, StatePending, now,
	); err != nil {
		return 0, err
	}
	if _, err := s.db.Exec(
		`UPDATE users SET state = ?, login_hmac = x'', login_enc = x'', device_enc = x'', user_code_enc = x'',
		 verify_uri = '', poll_interval = 0, next_poll = 0, code_expires = 0, verified_at = 0
		 WHERE `+cond+` AND length(wakatime_enc) = 0 AND length(prefs_enc) > 0`,
		StatePrefs, StatePending, now,
	); err != nil {
		return 0, err
	}
	res, err := s.db.Exec(`DELETE FROM users WHERE `+cond+` AND length(wakatime_enc) = 0 AND length(prefs_enc) = 0`, StatePending, now)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}
