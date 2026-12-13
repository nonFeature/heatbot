package store

import (
	"database/sql"
	"errors"
	"time"
)

// The Worker keeps a session for 15 minutes plus one minute for expired results.
// Only the owner HMAC, provider and local deadline are needed to resume a poll.
const oauthActivityTTL = 16 * time.Minute

func (s *Store) initOAuthActivity() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var exists bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='oauth_activity')`).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return tx.Commit()
	}
	if _, err := tx.Exec(`CREATE TABLE oauth_activity (
        owner_hmac BLOB PRIMARY KEY,
        provider TEXT NOT NULL,
        expires INTEGER NOT NULL
    )`); err != nil {
		return err
	}
	// Old installations know only the last bridge request. Probe recent owners
	// once on demand. A restart must not recreate already consumed sessions.
	if _, err := tx.Exec(`INSERT INTO oauth_activity(owner_hmac, provider, expires)
        SELECT owner_hmac, '', latest_request + ? FROM oauth_bridge_budgets WHERE latest_request > ?`,
		oauthActivityTTL.Nanoseconds(), time.Now().Add(-oauthActivityTTL).UnixNano()); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) MarkOAuthActive(tgID int64, provider string, now time.Time) error {
	_, err := s.db.Exec(`INSERT INTO oauth_activity(owner_hmac, provider, expires) VALUES(?, ?, ?)
        ON CONFLICT(owner_hmac) DO UPDATE SET provider=excluded.provider, expires=excluded.expires`,
		s.tgHMAC(tgID), provider, now.Add(oauthActivityTTL).UnixNano())
	return err
}

// An empty provider asks about any pending session for this owner.
func (s *Store) OAuthActive(tgID int64, provider string, now time.Time) (bool, error) {
	var current string
	err := s.db.QueryRow(`SELECT provider FROM oauth_activity WHERE owner_hmac=? AND expires>?`, s.tgHMAC(tgID), now.UnixNano()).Scan(&current)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return provider == "" || current == "" || current == provider, nil
}

// A provider-specific cancel cannot prove that an unknown legacy session is
// gone, or remove an active session belonging to the other provider.
func (s *Store) ClearOAuthActivity(tgID int64, provider string) error {
	_, err := s.db.Exec(`DELETE FROM oauth_activity WHERE owner_hmac=? AND (?='' OR provider=?)`, s.tgHMAC(tgID), provider, provider)
	return err
}

func (s *Store) CleanupOAuthActivity(now time.Time) error {
	_, err := s.db.Exec(`DELETE FROM oauth_activity WHERE expires<=?`, now.UnixNano())
	return err
}
