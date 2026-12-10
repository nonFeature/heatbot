package inline

import (
	"context"
	"errors"
	"testing"

	"github.com/nonFeature/heatbot/internal/store"
)

const testWakaID = "01234567-89ab-cdef-0123-456789abcdef"

// u видит привязку WakaTime и без GitHub-аккаунта: state не важен, важен WakatimeID.
func TestLookupAllWakaOnly(t *testing.T) {
	h, _ := newHandler(t)
	bindWakatime(t, h, 1001, testWakaID)

	if got := h.Handle(context.Background(), 2002, "u 1001"); got != "info wk="+testWakaID {
		t.Fatalf("lookup: %q", got)
	}
	if got := h.Handle(context.Background(), 2002, "u 3003"); got != "none" {
		t.Fatalf("unknown: %q", got)
	}
	if got := h.Handle(context.Background(), 2002, "u abc"); got != "err id" {
		t.Fatalf("bad arg: %q", got)
	}
}

// dw снимает только WakaTime: GitHub-привязка живёт, waka-only строка удаляется.
func TestUnlinkWakatimeKeepsGitHub(t *testing.T) {
	h, _ := newHandler(t)
	bindWakatime(t, h, 1001, testWakaID)

	// Полный GitHub-цикл поверх waka-строки.
	bindGitHub(t, h, 1001, "octocat")
	if got := h.Handle(context.Background(), 1001, "u 1001"); got != "info gh=octocat wk="+testWakaID {
		t.Fatalf("github flow: %q", got)
	}

	if got := h.Handle(context.Background(), 1001, "dw"); got != "deleted" {
		t.Fatalf("unlink: %q", got)
	}
	if got := h.Handle(context.Background(), 2002, "u 1001"); got != "info gh=octocat" {
		t.Fatalf("github kept, waka gone: %q", got)
	}
	if got := h.Handle(context.Background(), 1001, "dw"); got != "deleted" {
		t.Fatalf("double unlink: %q", got)
	}
}

// dw у waka-only юзера убирает строку целиком.
func TestUnlinkWakatimeWakaOnly(t *testing.T) {
	h, _ := newHandler(t)
	bindWakatime(t, h, 1001, testWakaID)

	if got := h.Handle(context.Background(), 1001, "dw"); got != "deleted" {
		t.Fatalf("unlink: %q", got)
	}
	if _, err := h.Store.Get(1001); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("row should be gone, got %v", err)
	}
}
