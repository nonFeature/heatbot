package store

import (
	"path/filepath"
	"testing"
	"time"
)

func TestOAuthMarkerUpgradeIsOneTimeAndDoesNotResetBudget(t *testing.T) {
	path := filepath.Join(t.TempDir(), "upgrade.db")
	s := openBudgetStore(t, path)
	now := time.Now()
	for owner, at := range map[int64]time.Time{41: now.Add(-time.Minute), 42: now.Add(-time.Hour)} {
		if ok, err := s.ReserveOAuthBridgeRequest(owner, 1, at); err != nil || !ok {
			t.Fatalf("reserve %v %v", ok, err)
		}
	}
	// Reproduce a pre-upgrade database: budgets exist, no activity table.
	if _, err := s.db.Exec(`DROP TABLE oauth_activity`); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openBudgetStore(t, path)
	for owner, want := range map[int64]bool{41: true, 42: false, 43: false} {
		got, err := s.OAuthActive(owner, "", now)
		if err != nil || got != want {
			t.Errorf("active %d = %v, %v", owner, got, err)
		}
	}
	if err := s.ClearOAuthActivity(41, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openBudgetStore(t, path)
	if active, err := s.OAuthActive(41, "", now); err != nil || active {
		t.Errorf("marker reappeared: %v %v", active, err)
	}
	if ok, err := s.ReserveOAuthBridgeRequest(41, 1, now); err != nil || ok {
		t.Errorf("budget reset on upgrade: %v %v", ok, err)
	}
	if err := s.MarkOAuthActive(41, "github", now); err != nil {
		t.Fatal(err)
	}
	if err := s.CleanupOAuthActivity(now.Add(oauthActivityTTL)); err != nil {
		t.Fatal(err)
	}
	if active, err := s.OAuthActive(41, "", now); err != nil || active {
		t.Errorf("marker retained after cleanup: %v %v", active, err)
	}
}
