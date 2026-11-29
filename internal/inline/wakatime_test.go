package inline

import (
	"context"
	"errors"
	"testing"

	"github.com/tecxz5/gh-heatmap-backend/internal/store"
	"github.com/tecxz5/gh-heatmap-backend/internal/wakatime"
)

type fakeWakatime struct {
	id  string
	err error
}

func (f *fakeWakatime) CurrentUserID(_ context.Context, _ string) (string, error) {
	return f.id, f.err
}

const testWakaID = "01234567-89ab-cdef-0123-456789abcdef"

// l-wk: ключ уходит в WakaTime, в базе и в ответе всплывает только публичный UUID.
func TestLinkWakatimeStoresPublicID(t *testing.T) {
	h, _ := newHandler(t)
	h.Wakatime = &fakeWakatime{id: testWakaID}

	got := h.Handle(context.Background(), 1001, "l-wk secret-key")
	if got != "wakatime "+testWakaID {
		t.Fatalf("link-wakatime: %q", got)
	}
	user, err := h.Store.Get(1001)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	if user.WakatimeID != testWakaID {
		t.Fatalf("stored id: %q", user.WakatimeID)
	}
	if user.State != store.StateWakatime {
		t.Fatalf("state: %q", user.State)
	}
}

// Все коды ошибок — однословные, как у остального протокола.
func TestLinkWakatimeErrors(t *testing.T) {
	h, _ := newHandler(t)
	h.Wakatime = &fakeWakatime{err: wakatime.ErrInvalidKey}
	if got := h.Handle(context.Background(), 1001, "l-wk k"); got != "err key" {
		t.Fatalf("invalid key: %q", got)
	}
	h.Wakatime = &fakeWakatime{err: wakatime.ErrRateLimit}
	if got := h.Handle(context.Background(), 1002, "l-wk k"); got != "err ratelimit" {
		t.Fatalf("rate limit: %q", got)
	}
	h.Wakatime = &fakeWakatime{err: errors.New("boom")}
	if got := h.Handle(context.Background(), 1003, "l-wk k"); got != "err wakatime" {
		t.Fatalf("bad response: %q", got)
	}
	h.Wakatime = nil
	if got := h.Handle(context.Background(), 1004, "l-wk k"); got != "err disabled" {
		t.Fatalf("disabled: %q", got)
	}
	if got := h.Handle(context.Background(), 1005, "l-wk"); got != "err token" {
		t.Fatalf("no key: %q", got)
	}
}

// ua видит привязку WakaTime и без GitHub-аккаунта: state не важен, важен WakatimeID.
func TestLookupAllWakaOnly(t *testing.T) {
	h, _ := newHandler(t)
	h.Wakatime = &fakeWakatime{id: testWakaID}
	h.Handle(context.Background(), 1001, "l-wk k")

	if got := h.Handle(context.Background(), 2002, "ua 1001"); got != "info - "+testWakaID+" -" {
		t.Fatalf("lookup: %q", got)
	}
	if got := h.Handle(context.Background(), 2002, "ua 3003"); got != "none" {
		t.Fatalf("unknown: %q", got)
	}
	if got := h.Handle(context.Background(), 2002, "ua abc"); got != "err id" {
		t.Fatalf("bad arg: %q", got)
	}
}

// d-wk снимает только WakaTime: GitHub-привязка живёт, waka-only строка удаляется.
func TestUnlinkWakatimeKeepsGitHub(t *testing.T) {
	h, gh := newHandler(t)
	h.Wakatime = &fakeWakatime{id: testWakaID}
	h.Handle(context.Background(), 1001, "l-wk k")

	// Полный GitHub-цикл поверх waka-строки.
	gh.poll = "octocat"
	h.Handle(context.Background(), 1001, "l")
	if got := h.Handle(context.Background(), 1001, "ua 1001"); got != "info octocat "+testWakaID+" -" {
		t.Fatalf("github flow: %q", got)
	}

	if got := h.Handle(context.Background(), 1001, "d-wk"); got != "deleted" {
		t.Fatalf("unlink: %q", got)
	}
	if got := h.Handle(context.Background(), 2002, "ua 1001"); got != "info octocat - -" {
		t.Fatalf("github kept, waka gone: %q", got)
	}
	if got := h.Handle(context.Background(), 1001, "d-wk"); got != "err none" {
		t.Fatalf("double unlink: %q", got)
	}
}

// d-wk у waka-only юзера убирает строку целиком.
func TestUnlinkWakatimeWakaOnly(t *testing.T) {
	h, _ := newHandler(t)
	h.Wakatime = &fakeWakatime{id: testWakaID}
	h.Handle(context.Background(), 1001, "l-wk k")

	if got := h.Handle(context.Background(), 1001, "d-wk"); got != "deleted" {
		t.Fatalf("unlink: %q", got)
	}
	if _, err := h.Store.Get(1001); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("row should be gone, got %v", err)
	}
}

// Повторная привязка WakaTime обновляет UUID, а не дублирует.
func TestLinkWakatimeOverwrites(t *testing.T) {
	h, _ := newHandler(t)
	h.Wakatime = &fakeWakatime{id: testWakaID}
	h.Handle(context.Background(), 1001, "l-wk k1")

	h.Wakatime = &fakeWakatime{id: "ffffffff-ffff-ffff-ffff-ffffffffffff"}
	if got := h.Handle(context.Background(), 1001, "l-wk k2"); got != "wakatime ffffffff-ffff-ffff-ffff-ffffffffffff" {
		t.Fatalf("relink: %q", got)
	}
	user, err := h.Store.Get(1001)
	if err != nil || user.WakatimeID != "ffffffff-ffff-ffff-ffff-ffffffffffff" {
		t.Fatalf("stored after relink: %q %v", user.WakatimeID, err)
	}
}

// Повторная привязка того же WakaTime-ключа с нового TG-аккаунта переносит UUID
// на нового владельца, не затрагивая GitHub-привязку старого.
func TestLinkWakatimeRebindTransfersOwnership(t *testing.T) {
	h, gh := newHandler(t)
	h.Wakatime = &fakeWakatime{id: testWakaID}

	_ = h.Handle(context.Background(), 1001, "l")
	gh.poll = "octocat"
	_ = h.Handle(context.Background(), 1001, "ua 1001")
	if got := h.Handle(context.Background(), 1001, "l-wk key-1"); got != "wakatime "+testWakaID {
		t.Fatalf("first link-wakatime: %q", got)
	}

	if got := h.Handle(context.Background(), 2002, "l-wk key-2"); got != "wakatime "+testWakaID {
		t.Fatalf("rebind link-wakatime: %q", got)
	}
	if got := h.Handle(context.Background(), 3003, "ua 2002"); got != "info - "+testWakaID+" -" {
		t.Fatalf("lookup new owner: %q", got)
	}
	if got := h.Handle(context.Background(), 3003, "ua 1001"); got != "info octocat - -" {
		t.Fatalf("old owner: waka unbound, github stays: %q", got)
	}
	if got := h.Handle(context.Background(), 1001, "d-wk"); got != "err none" {
		t.Fatalf("unlink old owner wakatime: %q", got)
	}
}
