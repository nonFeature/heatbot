package store

import (
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func openBudgetStore(t *testing.T, path string) *Store {
	t.Helper()
	st, err := Open(path, "budget-test-pepper")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestOAuthBridgeBudgetRejectsNonPositiveLimit(t *testing.T) {
	st := openBudgetStore(t, filepath.Join(t.TempDir(), "oauth-budget-disabled.db"))
	for _, limit := range []int{0, -1} {
		if ok, err := st.ReserveOAuthBridgeRequest(55500, limit, time.Unix(1_800_000_000, 0)); err != nil || ok {
			t.Fatalf("limit %d reservation = %v, %v; want denied without error", limit, ok, err)
		}
	}
	var rows int
	if err := st.db.QueryRow(`SELECT COUNT(*) FROM oauth_bridge_budgets`).Scan(&rows); err != nil {
		t.Fatalf("count budget rows: %v", err)
	}
	if rows != 0 {
		t.Fatalf("non-positive limit created %d budget rows, want none", rows)
	}
}

func TestOAuthBridgeBudgetReservationIsAtomicAcrossStoreConnections(t *testing.T) {
	path := filepath.Join(t.TempDir(), "oauth-budget.db")
	first, second := openBudgetStore(t, path), openBudgetStore(t, path)
	stores := []*Store{first, second}
	const limit = 7
	now := time.Unix(1_800_000_000, 0)

	var wg sync.WaitGroup
	var mu sync.Mutex
	accepted := 0
	failures := make(chan error, 40)
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ok, err := stores[i%len(stores)].ReserveOAuthBridgeRequest(55501, limit, now)
			if err != nil {
				failures <- err
				return
			}
			if ok {
				mu.Lock()
				accepted++
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	close(failures)
	for err := range failures {
		t.Errorf("reservation failed: %v", err)
	}
	if accepted != limit {
		t.Fatalf("accepted reservations = %d, want exactly %d", accepted, limit)
	}
}

func TestOAuthBridgeBudgetIsolatedExpiresAndSurvivesUnlinkAndReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "oauth-budget.db")
	st := openBudgetStore(t, path)
	const firstOwner int64 = 55502
	const secondOwner int64 = 55503
	start := time.Unix(1_800_000_000, 0)

	if ok, err := st.ReserveOAuthBridgeRequest(firstOwner, 2, start); err != nil || !ok {
		t.Fatalf("first reservation = %v, %v", ok, err)
	}
	if err := st.ActivateOAuth(firstOwner, "budget-user"); err != nil {
		t.Fatalf("activate profile: %v", err)
	}
	if err := st.UnlinkGitHub(firstOwner); err != nil {
		t.Fatalf("unlink profile: %v", err)
	}
	if ok, err := st.ReserveOAuthBridgeRequest(secondOwner, 1, start); err != nil || !ok {
		t.Fatalf("isolated owner reservation = %v, %v", ok, err)
	}

	// Delete any remaining profile data; the quota must not be coupled to users.
	if err := st.SetPrefs(firstOwner, "hide=1"); err != nil {
		t.Fatalf("set prefs: %v", err)
	}
	if err := st.Delete(firstOwner); err != nil {
		t.Fatalf("delete profile: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}

	reopened := openBudgetStore(t, path)
	if ok, err := reopened.ReserveOAuthBridgeRequest(firstOwner, 2, start.Add(time.Hour)); err != nil || !ok {
		t.Fatalf("reopened owner's second reservation = %v, %v", ok, err)
	}
	if ok, err := reopened.ReserveOAuthBridgeRequest(firstOwner, 2, start.Add(2*time.Hour)); err != nil || ok {
		t.Fatalf("persisted budget third reservation = %v, %v, want denied", ok, err)
	}
	if ok, err := reopened.ReserveOAuthBridgeRequest(firstOwner, 2, start.Add(24*time.Hour)); err != nil || !ok {
		t.Fatalf("expired budget reservation = %v, %v, want accepted", ok, err)
	}

	var rows int
	if err := reopened.db.QueryRow(`SELECT COUNT(*) FROM oauth_bridge_budgets`).Scan(&rows); err != nil {
		t.Fatalf("count budget rows: %v", err)
	}
	if rows != 2 {
		t.Fatalf("budget rows = %d, want one row per owner (2)", rows)
	}
	var ownerKey []byte
	if err := reopened.db.QueryRow(`SELECT owner_hmac FROM oauth_bridge_budgets WHERE owner_hmac = ?`, reopened.tgHMAC(firstOwner)).Scan(&ownerKey); err != nil {
		t.Fatalf("find pseudonymous owner row: %v", err)
	}
	if len(ownerKey) != 32 {
		t.Fatalf("stored owner key length = %d, want 32-byte HMAC", len(ownerKey))
	}
}

func TestOAuthBridgeBudgetUsesRolling24HourWindow(t *testing.T) {
	st := openBudgetStore(t, filepath.Join(t.TempDir(), "oauth-budget-rolling.db"))
	start := time.Unix(1_800_000_000, 0)
	for _, at := range []time.Time{start, start.Add(23 * time.Hour), start.Add(24*time.Hour + time.Minute)} {
		if ok, err := st.ReserveOAuthBridgeRequest(55505, 2, at); err != nil || !ok {
			t.Fatalf("reservation at %v = %v, %v", at, ok, err)
		}
	}
	if ok, err := st.ReserveOAuthBridgeRequest(55505, 2, start.Add(24*time.Hour+2*time.Minute)); err != nil || ok {
		t.Fatalf("reservation exceeding rolling budget = %v, %v, want denied", ok, err)
	}
	if ok, err := st.ReserveOAuthBridgeRequest(55505, 2, start.Add(47*time.Hour+1*time.Minute)); err != nil || !ok {
		t.Fatalf("reservation after old requests expire = %v, %v, want accepted", ok, err)
	}
}

func TestOAuthBridgeBudgetCleanupRemovesExpiredRows(t *testing.T) {
	st := openBudgetStore(t, filepath.Join(t.TempDir(), "oauth-budget-cleanup.db"))
	start := time.Unix(1_800_000_000, 0)
	if ok, err := st.ReserveOAuthBridgeRequest(55504, 1, start); err != nil || !ok {
		t.Fatalf("reservation = %v, %v", ok, err)
	}
	if err := st.CleanupOAuthBridgeBudget(start.Add(24 * time.Hour)); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	var rows int
	if err := st.db.QueryRow(`SELECT COUNT(*) FROM oauth_bridge_budgets`).Scan(&rows); err != nil {
		t.Fatalf("count rows: %v", err)
	}
	if rows != 0 {
		t.Fatalf("expired budget rows = %d, want 0", rows)
	}
}
