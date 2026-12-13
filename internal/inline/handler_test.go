package inline

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/nonFeature/heatbot/internal/store"
)

type handlerClock struct{ now time.Time }

func newHandler(t *testing.T) (*Handler, *handlerClock) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"), "test-pepper")
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	clock := &handlerClock{now: time.Now()}
	h := New(st, RateConfig{LookupPerMin: 50, SelfLookupPerMin: 40, UniqueLookupPerDay: 300, LinkPerMin: 40, OAuthBridgePerDay: 240})
	h.Now = func() time.Time { return clock.now }
	return h, clock
}

func bindGitHub(t *testing.T, h *Handler, from int64, login string) {
	t.Helper()
	if err := h.Store.ActivateOAuth(from, login); err != nil {
		t.Fatal(err)
	}
}

func bindWakatime(t *testing.T, h *Handler, from int64, id string) {
	t.Helper()
	if err := h.Store.SetWakatime(from, id); err != nil {
		t.Fatal(err)
	}
}

func TestLoginRebindTransfersOwnership(t *testing.T) {
	h, _ := newHandler(t)
	bindGitHub(t, h, 1001, "tecxz5")
	if got := h.Handle(context.Background(), 1001, "u 1001"); got != "info gh=tecxz5" {
		t.Fatalf("first bind: %q", got)
	}

	bindGitHub(t, h, 2002, "tecxz5")
	if got := h.Handle(context.Background(), 2002, "u 2002"); got != "info gh=tecxz5" {
		t.Fatalf("rebind: %q", got)
	}
	if got := h.Handle(context.Background(), 3003, "u 2002"); got != "info gh=tecxz5" {
		t.Fatalf("lookup new owner: %q", got)
	}
	if got := h.Handle(context.Background(), 3003, "u 1001"); got != "none" {
		t.Fatalf("old owner must be unbound: %q", got)
	}
	if got := h.Handle(context.Background(), 1001, "d"); got != "err none" {
		t.Fatalf("unlink old owner: %q", got)
	}
}

func TestLookupAllIsOpenToAnyone(t *testing.T) {
	h, _ := newHandler(t)
	bindGitHub(t, h, 1001, "tecxz5")
	_ = h.Handle(context.Background(), 1001, "u 1001")

	const want = "info gh=tecxz5"
	if got := h.Handle(context.Background(), 1001, "u 1001"); got != want {
		t.Fatalf("self lookup: %q", got)
	}
	// Чужой аккаунт без всякой привязки тоже получает логин.
	if got := h.Handle(context.Background(), 2002, "u 1001"); got != want {
		t.Fatalf("anonymous: %q", got)
	}
	if got := h.Handle(context.Background(), 999_999, "u 1001"); got != want {
		t.Fatalf("stranger: %q", got)
	}
	// Записи нет — none; pending наружу не отдаётся.
	if got := h.Handle(context.Background(), 2002, "u 9999"); got != "none" {
		t.Fatalf("missing: %q", got)
	}
	_ = h.Handle(context.Background(), 3003, "l")
	if got := h.Handle(context.Background(), 2002, "u 3003"); got != "none" {
		t.Fatalf("pending must stay hidden: %q", got)
	}
	// Каналы и группы живут в отрицательных id — не резолвятся вообще.
	if got := h.Handle(context.Background(), 2002, "u -1001234567890"); got != "none" {
		t.Fatalf("channel id: %q", got)
	}
}

func TestLookupRateLimit(t *testing.T) {
	h, clock := newHandler(t)
	bindGitHub(t, h, 1001, "tecxz5")
	_ = h.Handle(context.Background(), 1001, "u 1001")

	const want = "info gh=tecxz5"
	for i := 0; i < h.limiter.limits.LookupPerMin; i++ {
		if got := h.Handle(context.Background(), 2002, "u 1001"); got != want {
			t.Fatalf("lookup #%d = %q, want %q", i, got, want)
		}
	}
	// Превышение лимита на чужой профиль маскируется под "none".
	if got := h.Handle(context.Background(), 2002, "u 1001"); got != "none" {
		t.Fatalf("over minute limit = %q, want none", got)
	}
	// Свой профиль использует отдельный счётчик.
	for i := 0; i < h.limiter.limits.SelfLookupPerMin-1; i++ {
		if got := h.Handle(context.Background(), 1001, "u 1001"); got != want {
			t.Fatalf("self lookup #%d = %q, want %q", i, got, want)
		}
	}
	if got := h.Handle(context.Background(), 1001, "u 1001"); got != "err ratelimit" {
		t.Fatalf("self over limit = %q, want err ratelimit", got)
	}
	// Через минуту лимит восстанавливается.
	clock.now = clock.now.Add(61 * time.Second)
	if got := h.Handle(context.Background(), 2002, "u 1001"); got != want {
		t.Fatalf("after minute reset = %q, want %q", got, want)
	}
	if got := h.Handle(context.Background(), 1001, "u 1001"); got != want {
		t.Fatalf("self after minute reset = %q, want %q", got, want)
	}

	// Суточный лимит уникальных целей.
	for i := 1; i < h.limiter.limits.UniqueLookupPerDay; i++ {
		if i%h.limiter.limits.LookupPerMin == 0 {
			clock.now = clock.now.Add(61 * time.Second)
		}
		_ = h.Handle(context.Background(), 2002, fmt.Sprintf("u %d", 50000+i))
	}
	clock.now = clock.now.Add(61 * time.Second)
	if got := h.Handle(context.Background(), 2002, "u 999999"); got != "none" {
		t.Fatalf("over daily unique limit = %q, want none", got)
	}
}

func TestPrefsSyncSetAndGet(t *testing.T) {
	h, _ := newHandler(t)
	if got := h.Handle(context.Background(), 1001, "u 1001"); got != "none" {
		t.Fatalf("empty prefs: %q", got)
	}
	if got := h.Handle(context.Background(), 1001, "p bad=1"); got != "err prefs" {
		t.Fatalf("invalid prefs: %q", got)
	}
	if got := h.Handle(context.Background(), 1001, "p"); got != "err prefs" {
		t.Fatalf("missing prefs arg: %q", got)
	}

	got := h.Handle(context.Background(), 1001, "p waka=heatmap;wk_view=large;gh_palette=mono;wk_palette=service;order=wakatime_first;gh_view=compact;hide=1 1732460000123")
	want := "prefs order=wakatime_first;waka=heatmap;gh_view=compact;wk_view=large;gh_palette=mono;wk_palette=service;hide=1"
	if got != want {
		t.Fatalf("p = %q, want %q", got, want)
	}
	info := "info prefs=order=wakatime_first;waka=heatmap;gh_view=compact;wk_view=large;gh_palette=mono;wk_palette=service;hide=1"
	if got := h.Handle(context.Background(), 2002, "u 1001 1732460000124"); got != info {
		t.Fatalf("u stranger = %q, want %q", got, info)
	}
	if got := h.Handle(context.Background(), 2002, "u -100"); got != "none" {
		t.Fatalf("u negative = %q", got)
	}
	if got := h.Handle(context.Background(), 2002, "u abc"); got != "err id" {
		t.Fatalf("u invalid = %q", got)
	}
}

// «p -» сбрасывает кастомизацию: prefs пропадают из ответа, а prefs-only
// запись удаляется из базы целиком.
func TestPrefsRepeatedSameValueDoesNotConsumeRateLimit(t *testing.T) {
	h, _ := newHandler(t)
	const stable = "hide=1"
	if got := h.Handle(context.Background(), 1001, "p "+stable); got != "prefs "+stable {
		t.Fatalf("first set: %q", got)
	}
	for i := 0; i < h.limiter.limits.LinkPerMin; i++ {
		if got := h.Handle(context.Background(), 1001, "p "+stable); got != "prefs "+stable {
			t.Fatalf("repeat #%d: %q", i, got)
		}
	}
	if got := h.Handle(context.Background(), 1001, "p order=wakatime_first"); got != "prefs order=wakatime_first" {
		t.Fatalf("changed value after repeats: %q", got)
	}
}

func TestConfiguredLinkLimitAppliesToPrefs(t *testing.T) {
	h, _ := newHandler(t)
	h.limiter.limits = RateConfig{
		LookupPerMin:       4,
		SelfLookupPerMin:   3,
		UniqueLookupPerDay: 5,
		LinkPerMin:         1,
		OAuthBridgePerDay:  240,
	}
	if got := h.Handle(context.Background(), 1001, "p hide=1"); got != "prefs hide=1" {
		t.Fatalf("first prefs: %q", got)
	}
	if got := h.Handle(context.Background(), 1001, "p order=wakatime_first"); got != "err ratelimit" {
		t.Fatalf("second changed prefs = %q, want err ratelimit", got)
	}
}

func TestSilentBanReturnsTimeoutAfterViolations(t *testing.T) {
	h, _ := newHandler(t)
	h.limiter.limits.SelfLookupPerMin = 1
	h.limiter.limits.SilentBanAfter = 2
	h.limiter.limits.SilentBanWindowSec = 60
	h.limiter.limits.SilentBanSec = 300
	if err := h.Store.ActivateOAuth(1001, "tecxz5"); err != nil {
		t.Fatalf("activate: %v", err)
	}
	if got := h.Handle(context.Background(), 1001, "u"); got != "info gh=tecxz5" {
		t.Fatalf("first self: %q", got)
	}
	if got := h.Handle(context.Background(), 1001, "u"); got != "err ratelimit" {
		t.Fatalf("first violation: %q", got)
	}
	if got := h.Handle(context.Background(), 1001, "u"); got != SilentTimeout {
		t.Fatalf("ban: %q", got)
	}
}

func TestUnlinkUsesMutationLimitButNoopDoesNot(t *testing.T) {
	h, _ := newHandler(t)
	h.limiter.limits.LinkPerMin = 1
	if err := h.Store.ActivateOAuth(1001, "tecxz5"); err != nil {
		t.Fatalf("activate: %v", err)
	}
	if got := h.Handle(context.Background(), 1001, "d"); got != "deleted" {
		t.Fatalf("unlink: %q", got)
	}
	if got := h.Handle(context.Background(), 1001, "d"); got != "deleted" {
		t.Fatalf("empty unlink: %q", got)
	}
	if err := h.Store.ActivateOAuth(1001, "tecxz5"); err != nil {
		t.Fatalf("reactivate: %v", err)
	}
	h.memo.clear(1001)
	if got := h.Handle(context.Background(), 1001, "d"); got != "err ratelimit" {
		t.Fatalf("second real unlink: %q", got)
	}
}

func TestRepeatedMutationUsesMemoWithoutStore(t *testing.T) {
	h, _ := newHandler(t)
	if err := h.Store.ActivateOAuth(1001, "tecxz5"); err != nil {
		t.Fatalf("activate: %v", err)
	}
	if got := h.Handle(context.Background(), 1001, "d"); got != "deleted" {
		t.Fatalf("first unlink: %q", got)
	}
	if err := h.Store.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}
	if got := h.Handle(context.Background(), 1001, "d"); got != "deleted" {
		t.Fatalf("memoized unlink: %q", got)
	}
}

func TestForeignLookupUsesPublicMemo(t *testing.T) {
	h, _ := newHandler(t)
	if err := h.Store.ActivateOAuth(1001, "tecxz5"); err != nil {
		t.Fatalf("activate: %v", err)
	}
	if got := h.Handle(context.Background(), 2002, "u 1001"); got != "info gh=tecxz5" {
		t.Fatalf("first lookup: %q", got)
	}
	if err := h.Store.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}
	if got := h.Handle(context.Background(), 2002, "u 1001"); got != "info gh=tecxz5" {
		t.Fatalf("memoized lookup: %q", got)
	}
}

func TestPrefsReset(t *testing.T) {
	h, _ := newHandler(t)
	if got := h.Handle(context.Background(), 1001, "p hide=1"); got != "prefs hide=1" {
		t.Fatalf("set prefs: %q", got)
	}
	if got := h.Handle(context.Background(), 2002, "u 1001"); got != "info prefs=hide=1" {
		t.Fatalf("before reset: %q", got)
	}
	if got := h.Handle(context.Background(), 1001, "p -"); got != "prefs -" {
		t.Fatalf("reset: %q", got)
	}
	if got := h.Handle(context.Background(), 2002, "u 1001"); got != "none" {
		t.Fatalf("after reset: %q", got)
	}
	if _, err := h.Store.Get(1001); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("prefs-only row should be gone, got %v", err)
	}
	// Повторный сброс идемпотентен.
	if got := h.Handle(context.Background(), 1001, "p -"); got != "prefs -" {
		t.Fatalf("second reset: %q", got)
	}
}

// «u» без id — профиль автора запроса: бот сам подставляет from, плагину
// не нужно знать свой tg_id. С id — чужой профиль, как раньше.
func TestLookupSelfWithoutID(t *testing.T) {
	h, _ := newHandler(t)
	if got := h.Handle(context.Background(), 1001, "u"); got != "none" {
		t.Fatalf("empty: %q", got)
	}
	bindGitHub(t, h, 1001, "tecxz5")
	for _, query := range []string{"u", "u - 1732460000123", "u 1001"} {
		if got := h.Handle(context.Background(), 1001, query); got != "info gh=tecxz5" {
			t.Fatalf("%q: %q", query, got)
		}
	}
	if got := h.Handle(context.Background(), 2002, "u 1001"); got != "info gh=tecxz5" {
		t.Fatalf("foreign: %q", got)
	}
	for i := 0; i < h.limiter.limits.SelfLookupPerMin-4; i++ {
		if got := h.Handle(context.Background(), 1001, "u"); got != "info gh=tecxz5" {
			t.Fatalf("lookup #%d: %q", i, got)
		}
	}
	if got := h.Handle(context.Background(), 1001, "u"); got != "err ratelimit" {
		t.Fatalf("limit: %q", got)
	}
	if got := h.Handle(context.Background(), 2002, "u abc"); got != "err id" {
		t.Fatalf("bad id: %q", got)
	}
}

// u отдаёт всё разом: GitHub-логин, WakaTime UUID и prefs одной строкой.
func TestLookupAllCombined(t *testing.T) {
	h, _ := newHandler(t)
	bindGitHub(t, h, 1001, "tecxz5")
	_ = h.Handle(context.Background(), 1001, "u 1001")
	bindWakatime(t, h, 1001, testWakaID)
	_ = h.Handle(context.Background(), 1001, "p order=wakatime_first;hide=1")

	want := "info gh=tecxz5 wk=" + testWakaID + " prefs=order=wakatime_first;hide=1"
	if got := h.Handle(context.Background(), 2002, "u 1001 1732460000123"); got != want {
		t.Fatalf("u full = %q, want %q", got, want)
	}
}

// Ответ печатает только непустые поля с ключами; dw снимает WakaTime.
func TestLookupFormat(t *testing.T) {
	h, _ := newHandler(t)
	bindWakatime(t, h, 3001, testWakaID)
	if got := h.Handle(context.Background(), 2002, "u 3001"); got != "info wk="+testWakaID {
		t.Fatalf("waka-only = %q", got)
	}
	if got := h.Handle(context.Background(), 3002, "p hide=1"); got != "prefs hide=1" {
		t.Fatalf("p = %q", got)
	}
	if got := h.Handle(context.Background(), 2002, "u 3002"); got != "info prefs=hide=1" {
		t.Fatalf("prefs-only = %q", got)
	}
	if got := h.Handle(context.Background(), 3001, "dw"); got != "deleted" {
		t.Fatalf("dw = %q", got)
	}
	if got := h.Handle(context.Background(), 2002, "u 3001"); got != "none" {
		t.Fatalf("after dw = %q", got)
	}
}

// Частичные привязки: отсутствующие поля просто не печатаются.
func TestLookupAllPartial(t *testing.T) {
	h, _ := newHandler(t)

	// Только WakaTime, без GitHub и prefs.
	bindWakatime(t, h, 3001, testWakaID)
	want := "info wk=" + testWakaID
	if got := h.Handle(context.Background(), 2002, "u 3001"); got != want {
		t.Fatalf("u waka-only = %q, want %q", got, want)
	}

	// Только GitHub.
	bindGitHub(t, h, 3002, "tecxz5")
	_ = h.Handle(context.Background(), 3002, "u 3002")
	if got := h.Handle(context.Background(), 2002, "u 3002"); got != "info gh=tecxz5" {
		t.Fatalf("u gh-only = %q", got)
	}

	// Только prefs.
	_ = h.Handle(context.Background(), 3003, "p hide=1")
	if got := h.Handle(context.Background(), 2002, "u 3003"); got != "info prefs=hide=1" {
		t.Fatalf("u prefs-only = %q", got)
	}

	// Ничего нет / не тот id / pending наружу не светится.
	if got := h.Handle(context.Background(), 2002, "u 9999"); got != "none" {
		t.Fatalf("u missing = %q", got)
	}
	if got := h.Handle(context.Background(), 2002, "u -100"); got != "none" {
		t.Fatalf("u negative = %q", got)
	}
	if got := h.Handle(context.Background(), 2002, "u abc"); got != "err id" {
		t.Fatalf("u invalid = %q", got)
	}
	// Голый «u» — свой профиль: у 2002 привязки нет.
	if got := h.Handle(context.Background(), 2002, "u"); got != "none" {
		t.Fatalf("u self = %q", got)
	}
	_ = h.Handle(context.Background(), 3004, "l")
	if got := h.Handle(context.Background(), 2002, "u 3004"); got != "none" {
		t.Fatalf("u pending must stay hidden = %q", got)
	}
}

func TestMemoCleanupRemovesExpiredEntries(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var mutations mutationMemo
	var public publicMemo
	mutations.put(context.Background(), mutationMemoKey{from: 1, op: "p", arg: "a"}, "old", now.Add(-mutationMemoTTL-time.Second))
	public.put(1, "old", now.Add(-publicMemoTTL-time.Second))
	mutations.put(context.Background(), mutationMemoKey{from: 2, op: "p", arg: "b"}, "new", now)
	public.put(2, "new", now)

	mutations.cleanup(now)
	public.cleanup(now)
	if _, ok := mutations.items[mutationMemoKey{from: 1, op: "p", arg: "a"}]; ok {
		t.Fatal("expired mutation entry survived cleanup")
	}
	if _, ok := public.items[1]; ok {
		t.Fatal("expired public entry survived cleanup")
	}
	if _, ok := mutations.get(context.Background(), mutationMemoKey{from: 2, op: "p", arg: "b"}, now); !ok {
		t.Fatal("live mutation entry was removed")
	}
	if _, ok := public.get(2, now); !ok {
		t.Fatal("live public entry was removed")
	}
}

func TestAbuseCleanupKeepsActiveBans(t *testing.T) {
	rl := rateLimiter{limits: RateConfig{SilentBanAfter: 1, SilentBanWindowSec: 60, SilentBanSec: 300}}
	now := time.Unix(1_700_000_000, 0)
	if !rl.violation(1, now) || !rl.banned(1, now.Add(time.Second)) {
		t.Fatal("expected active ban")
	}
	rl.cleanup(now.Add(61 * time.Second))
	if !rl.banned(1, now.Add(61*time.Second)) {
		t.Fatal("cleanup removed an active ban")
	}
	rl.cleanup(now.Add(301 * time.Second))
	if _, ok := rl.abuse[1]; ok {
		t.Fatal("expired ban survived cleanup")
	}
}

func TestAbuseViolationKeepsBanAfterWindowExpires(t *testing.T) {
	rl := rateLimiter{limits: RateConfig{SilentBanAfter: 2, SilentBanWindowSec: 60, SilentBanSec: 300}}
	now := time.Unix(1_700_000_000, 0)
	if rl.violation(1, now) || !rl.violation(1, now) {
		t.Fatal("expected a ban on the second violation")
	}
	deadline := rl.abuse[1].bannedTill
	if !rl.violation(1, now.Add(61*time.Second)) || !rl.banned(1, now.Add(61*time.Second)) {
		t.Fatal("a later violation reset the active ban after its counting window expired")
	}
	if !rl.abuse[1].bannedTill.Equal(deadline) {
		t.Fatal("a later violation changed the active ban's deadline")
	}
}

func TestHandlerCleanupCachesDropsStaleEntries(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	h := New(nil, RateConfig{OAuthBridgePerDay: 240, SilentBanAfter: 2, SilentBanWindowSec: 60, SilentBanSec: 300})
	oldKey := mutationMemoKey{from: 1, op: "l"}
	liveKey := mutationMemoKey{from: 2, op: "l"}
	h.memo.put(context.Background(), oldKey, "auth old", now.Add(-mutationMemoTTL))
	h.memo.put(context.Background(), liveKey, "auth live", now)
	h.public.put(1, "old", now.Add(-publicMemoTTL))
	h.public.put(2, "live", now)
	h.limiter.users = map[int64]*userRate{
		1: {lastSeen: now.Add(-24*time.Hour - time.Nanosecond)},
		2: {lastSeen: now, minSelf: 1},
	}
	h.limiter.abuse = map[int64]*abuseState{
		1: {started: now.Add(-time.Minute), violations: 1},
		2: {started: now, violations: 1},
		3: {started: now.Add(-time.Hour), bannedTill: now.Add(time.Hour)},
	}
	h.CleanupCaches(now)
	if len(h.memo.items) != 1 || h.memo.items[liveKey].response != "auth live" {
		t.Fatalf("unexpected remaining mutation entries: %+v", h.memo.items)
	}
	if len(h.public.items) != 1 || h.public.items[2].response != "live" {
		t.Fatalf("unexpected remaining public entries: %+v", h.public.items)
	}
	if len(h.limiter.users) != 1 || h.limiter.users[2] == nil || h.limiter.users[2].minSelf != 1 {
		t.Fatal("cleanup must remove idle rate entries but preserve active quotas")
	}
	if len(h.limiter.abuse) != 2 || h.limiter.abuse[2] == nil || h.limiter.abuse[2].violations != 1 || !h.limiter.banned(3, now) {
		t.Fatal("cleanup must keep an active counting window and an active long ban")
	}
}

func TestAbuseMapCapacityPreservesBans(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	rl := rateLimiter{limits: RateConfig{SilentBanAfter: 2, SilentBanWindowSec: 60, SilentBanSec: 300}, abuse: make(map[int64]*abuseState)}
	for id := int64(0); id < maxAbuseEntries; id++ {
		rl.abuse[id] = &abuseState{started: now.Add(-time.Minute), bannedTill: now.Add(time.Hour)}
	}
	if !rl.violation(maxAbuseEntries, now) {
		t.Fatal("an untracked violator must get a silent response at capacity")
	}
	if len(rl.abuse) != maxAbuseEntries {
		t.Fatalf("abuse entries = %d, want %d", len(rl.abuse), maxAbuseEntries)
	}
	for id := int64(0); id < maxAbuseEntries; id++ {
		if !rl.banned(id, now) {
			t.Fatalf("active ban %d was evicted", id)
		}
	}
	rl.abuse[0].bannedTill = now
	if rl.violation(maxAbuseEntries, now) {
		t.Fatal("expired state should free capacity for a new counting window")
	}
	if len(rl.abuse) != maxAbuseEntries || rl.abuse[maxAbuseEntries] == nil {
		t.Fatal("new violation was not tracked after freeing an expired ban")
	}
}

func TestMemoMapsStayBounded(t *testing.T) {
	const limit = 10_000
	now := time.Unix(1_700_000_000, 0)
	var mutations mutationMemo
	var public publicMemo

	for i := 0; i <= limit; i++ {
		entryNow := now.Add(time.Duration(i) * time.Nanosecond)
		mutations.put(context.Background(), mutationMemoKey{from: int64(i), op: "p", arg: fmt.Sprint(i)}, "prefs", entryNow)
		public.put(int64(i), "info gh=user", entryNow)
	}

	if got := len(mutations.items); got > limit {
		t.Fatalf("mutation memo grew to %d entries, limit %d", got, limit)
	}
	if got := len(public.items); got > limit {
		t.Fatalf("public memo grew to %d entries, limit %d", got, limit)
	}
	if got, ok := mutations.get(context.Background(), mutationMemoKey{from: limit, op: "p", arg: fmt.Sprint(limit)}, now); !ok || got != "prefs" {
		t.Fatalf("latest mutation entry = %q, %v; want prefs, hit", got, ok)
	}
	if got, ok := public.get(limit, now); !ok || got != "info gh=user" {
		t.Fatalf("latest public entry = %q, %v; want info, hit", got, ok)
	}
	if _, ok := mutations.items[mutationMemoKey{from: 0, op: "p", arg: "0"}]; ok {
		t.Fatal("oldest mutation entry was not evicted")
	}
	if _, ok := public.items[0]; ok {
		t.Fatal("oldest public entry was not evicted")
	}
}

func TestMemoRefreshAtCapacityDoesNotEvictAnotherEntry(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var mutations mutationMemo
	var public publicMemo
	for id := int64(0); id < maxMemoEntries; id++ {
		mutations.put(context.Background(), mutationMemoKey{from: id, op: "l"}, "old", now)
		public.put(id, "old", now)
	}
	mutations.put(context.Background(), mutationMemoKey{from: 0, op: "l"}, "refreshed", now.Add(time.Second))
	public.put(0, "refreshed", now.Add(time.Second))
	if len(mutations.items) != maxMemoEntries || len(public.items) != maxMemoEntries {
		t.Fatal("refreshing an existing entry evicted an unrelated entry")
	}
	mutations.put(context.Background(), mutationMemoKey{from: maxMemoEntries, op: "l"}, "new", now.Add(time.Second))
	public.put(maxMemoEntries, "new", now.Add(time.Second))
	if got, _ := mutations.get(context.Background(), mutationMemoKey{from: 0, op: "l"}, now.Add(time.Second)); got != "refreshed" {
		t.Fatal("refreshed mutation entry was evicted before an older entry")
	}
	if got, _ := public.get(0, now.Add(time.Second)); got != "refreshed" {
		t.Fatal("refreshed public entry was evicted before an older entry")
	}
}

func TestCleanupCachesConcurrentWithRequests(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	h := New(nil, RateConfig{SelfLookupPerMin: 100, OAuthBridgePerDay: 240, SilentBanAfter: 2, SilentBanWindowSec: 60, SilentBanSec: 300})
	var workers sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		workers.Add(1)
		go func(worker int) {
			defer workers.Done()
			for i := 0; i < 200; i++ {
				id := int64(worker*200 + i)
				key := mutationMemoKey{from: id, op: "p"}
				h.memo.put(context.Background(), key, "prefs", now)
				h.public.put(id, "info", now)
				h.memo.get(context.Background(), key, now)
				h.public.get(id, now)
				h.limiter.allowSelfLookup(id, now)
				h.limiter.violation(id, now)
				h.limiter.banned(id, now)
				h.CleanupCaches(now)
				h.memo.clear(id)
				h.public.clear(id)
			}
		}(worker)
	}
	workers.Wait()
	h.CleanupCaches(now.Add(25 * time.Hour))
	if len(h.memo.items) != 0 || len(h.public.items) != 0 || len(h.limiter.users) != 0 || len(h.limiter.abuse) != 0 {
		t.Fatal("expired entries remained after concurrent traffic and cleanup")
	}
}
