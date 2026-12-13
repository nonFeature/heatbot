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
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const (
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
	TGID       int64
	Login      string
	WakatimeID string
	Prefs      string
	State      string
	VerifiedAt int64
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

// OAuthOwnerKey returns a stable pseudonymous key for external OAuth state.
// The raw Telegram ID is never sent to the bridge.
func (s *Store) OAuthOwnerKey(tgID int64) string {
	return hex.EncodeToString(s.tgHMAC(tgID))
}

const oauthBridgeBudgetWindow = 24 * time.Hour

// ReserveOAuthBridgeRequest atomically reserves one OAuth bridge request in the
// owner's rolling 24-hour budget. The independent HMAC-keyed table survives
// profile unlink/deletion and stores no raw Telegram identifiers.
func (s *Store) ReserveOAuthBridgeRequest(tgID int64, limit int, now time.Time) (bool, error) {
	if limit <= 0 {
		return false, nil
	}

	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	key := s.tgHMAC(tgID)
	nowNanos := now.UnixNano()
	// This write acquires SQLite's write lock before reading the timestamp list,
	// so separate Store connections cannot both reserve the final slot.
	if _, err := tx.Exec(`
		INSERT INTO oauth_bridge_budgets (owner_hmac, latest_request, request_times)
		VALUES (?, ?, '[]')
		ON CONFLICT(owner_hmac) DO UPDATE SET owner_hmac = excluded.owner_hmac`, key, nowNanos); err != nil {
		return false, err
	}

	var encoded string
	if err := tx.QueryRow(`SELECT request_times FROM oauth_bridge_budgets WHERE owner_hmac = ?`, key).Scan(&encoded); err != nil {
		return false, err
	}
	var recorded []int64
	if err := json.Unmarshal([]byte(encoded), &recorded); err != nil {
		return false, err
	}
	cutoff := now.Add(-oauthBridgeBudgetWindow).UnixNano()
	active := make([]int64, 0, len(recorded)+1)
	for _, timestamp := range recorded {
		if timestamp > cutoff {
			active = append(active, timestamp)
		}
	}
	allowed := len(active) < limit
	if allowed {
		active = append(active, nowNanos)
	}
	latest := active[0]
	for _, timestamp := range active[1:] {
		if timestamp > latest {
			latest = timestamp
		}
	}
	updated, err := json.Marshal(active)
	if err != nil {
		return false, err
	}
	if _, err := tx.Exec(`UPDATE oauth_bridge_budgets SET latest_request = ?, request_times = ? WHERE owner_hmac = ?`, latest, string(updated), key); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return allowed, nil
}

// CleanupOAuthBridgeBudget removes expired per-owner budget rows.
func (s *Store) CleanupOAuthBridgeBudget(now time.Time) error {
	_, err := s.db.Exec(`DELETE FROM oauth_bridge_budgets WHERE latest_request <= ?`, now.Add(-oauthBridgeBudgetWindow).UnixNano())
	return err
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
  verified_at   INTEGER NOT NULL DEFAULT 0,
  wakatime_enc  BLOB    NOT NULL DEFAULT x'',
  wakatime_hmac BLOB    NOT NULL DEFAULT x'',
  prefs_enc     BLOB    NOT NULL DEFAULT x''
);
CREATE UNIQUE INDEX IF NOT EXISTS users_login_hmac_unique ON users(login_hmac) WHERE length(login_hmac) > 0;
CREATE UNIQUE INDEX IF NOT EXISTS users_wakatime_hmac_unique ON users(wakatime_hmac) WHERE length(wakatime_hmac) > 0;
CREATE TABLE IF NOT EXISTS oauth_bridge_budgets (
  owner_hmac     BLOB    PRIMARY KEY,
  latest_request INTEGER NOT NULL,
  request_times  TEXT    NOT NULL
);`)
	if err != nil {
		return err
	}
	return s.initOAuthActivity()
}

// Get — запись по Telegram ID.
func (s *Store) Get(tgID int64) (User, error) {
	var u User
	var loginEnc, wkEnc, prefsEnc []byte
	err := s.db.QueryRow(
		`SELECT login_enc, state, verified_at, wakatime_enc, prefs_enc
		 FROM users WHERE tg_hmac = ?`,
		s.tgHMAC(tgID),
	).Scan(&loginEnc, &u.State, &u.VerifiedAt, &wkEnc, &prefsEnc)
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

// ActivateOAuth binds a verified callback identity, creating a profile row when needed.
// Rebinding an existing GitHub login never disturbs that owner's WakaTime or prefs.
func (s *Store) ActivateOAuth(tgID int64, login string) error {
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
	if _, err := tx.Exec(`INSERT INTO users (tg_hmac, state) VALUES (?, ?) ON CONFLICT(tg_hmac) DO NOTHING`, tgKey, StatePrefs); err != nil {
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

	if _, err := tx.Exec(
		`UPDATE users SET login_hmac = ?, login_enc = ?, state = ?, verified_at = ? WHERE tg_hmac = ?`,
		loginKey, loginEnc, StateVerified, time.Now().Unix(), tgKey,
	); err != nil {
		return err
	}
	return tx.Commit()
}

// SetWakatime сохраняет WakaTime UUID. Если строки ещё нет, создаёт её
// в состоянии StateWakatime. Подтверждённая GitHub-привязка сохраняет свой state.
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
			state         = CASE WHEN length(users.login_hmac) = 0 THEN ? ELSE users.state END`,
		tgKey, StateWakatime, wkKey, enc, StateWakatime,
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
		if _, err := tx.Exec(`DELETE FROM users WHERE tg_hmac = ? AND length(login_hmac) = 0 AND length(wakatime_enc) = 0`, key); err != nil {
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
		 ON CONFLICT(tg_hmac) DO UPDATE SET
			prefs_enc = excluded.prefs_enc,
			state = CASE WHEN length(users.login_hmac) = 0 AND length(users.wakatime_enc) = 0 THEN ? ELSE users.state END`,
		key, StatePrefs, enc, StatePrefs,
	)
	return err
}

// unlinkGitHubTx очищает GitHub-привязку в рамках транзакции.
// При наличии WakaTime или настроек строка сохраняется в StateWakatime/StatePrefs; иначе удаляется.
func unlinkGitHubTx(tx *sql.Tx, key []byte, requireGitHubState bool) (bool, error) {
	extraCond := ""
	var stateArgs []any
	if requireGitHubState {
		extraCond = " AND state = ?"
		stateArgs = []any{StateVerified}
	}

	updateWith := func(nextState, extraWhere string) (bool, error) {
		args := append([]any{nextState, key}, stateArgs...)
		res, err := tx.Exec(
			`UPDATE users SET state = ?, login_hmac = x'', login_enc = x'', verified_at = 0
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

// UnlinkGitHub снимает только подтверждённую GitHub-привязку.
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
		`UPDATE users SET state = ? WHERE tg_hmac = ? AND length(login_hmac) = 0 AND length(prefs_enc) > 0`,
		StatePrefs, key,
	); err != nil {
		return false, err
	}
	if _, err := tx.Exec(`DELETE FROM users WHERE tg_hmac = ? AND length(login_hmac) = 0 AND length(prefs_enc) = 0`, key); err != nil {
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
