package store

import (
	"encoding/hex"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestOAuthOwnerKeyIsStablePseudonymousHMAC(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "oauth-owner.db"), "test-pepper")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()

	const tgID int64 = 1234567890123
	got := st.OAuthOwnerKey(tgID)
	if len(got) != 64 {
		t.Fatalf("owner key length = %d, want 64 hex chars", len(got))
	}
	if _, err := hex.DecodeString(got); err != nil {
		t.Fatalf("owner key is not hex: %q (%v)", got, err)
	}
	if got == strconv.FormatInt(tgID, 10) || strings.Contains(got, strconv.FormatInt(tgID, 10)) {
		t.Fatalf("owner key exposes Telegram ID: %q", got)
	}
	if again := st.OAuthOwnerKey(tgID); again != got {
		t.Fatalf("owner key changed: %q != %q", got, again)
	}
	if other := st.OAuthOwnerKey(tgID + 1); other == got {
		t.Fatalf("different Telegram IDs share owner key %q", got)
	}
}

func TestActivateOAuthCreatesBindingWithoutDevicePending(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "oauth-activate.db"), "test-pepper")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()

	if err := st.ActivateOAuth(2002, "octocat"); err != nil {
		t.Fatalf("callback activation: %v", err)
	}
	user, err := st.Get(2002)
	if err != nil {
		t.Fatalf("get linked user: %v", err)
	}
	if !user.Verified() || user.Login != "octocat" {
		t.Fatalf("callback binding = %+v, want verified octocat", user)
	}
}

func TestActivateOAuthPreservesWakatimeBinding(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "oauth-preserve.db"), "test-pepper")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()

	const wakaID = "01234567-89ab-cdef-0123-456789abcdef"
	if err := st.SetWakatime(2002, wakaID); err != nil {
		t.Fatalf("set WakaTime: %v", err)
	}
	if err := st.ActivateOAuth(2002, "octocat"); err != nil {
		t.Fatalf("callback activation: %v", err)
	}
	user, err := st.Get(2002)
	if err != nil || !user.Verified() || user.Login != "octocat" || user.WakatimeID != wakaID {
		t.Fatalf("callback must preserve WakaTime: %+v, %v", user, err)
	}
}
