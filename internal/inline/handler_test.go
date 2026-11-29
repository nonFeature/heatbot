package inline

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tecxz5/gh-heatmap-backend/internal/githubapi"
	"github.com/tecxz5/gh-heatmap-backend/internal/store"
)

type fakeGitHub struct {
	poll     string
	pollErr  error
	startErr error
	started  int
	polls    int
	now      time.Time
}

func (f *fakeGitHub) StartDeviceFlow(_ context.Context, _ string) (githubapi.DeviceCode, error) {
	f.started++
	if f.startErr != nil {
		return githubapi.DeviceCode{}, f.startErr
	}
	return githubapi.DeviceCode{DeviceCode: "dev", UserCode: "ABCD-1234", VerificationURI: "https://github.com/login/device"}, nil
}

func (f *fakeGitHub) PollDeviceFlow(_ context.Context, _, _ string) (string, error) {
	f.polls++
	return f.poll, f.pollErr
}

func newHandler(t *testing.T) (*Handler, *fakeGitHub) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"), "test-pepper")
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	gh := &fakeGitHub{now: time.Now()}
	h := New(st, gh, "client-id")
	h.Now = func() time.Time { return gh.now }
	return h, gh
}

// Привязка начинается без логина: его даст OAuth-приложение после подтверждения кода.
func TestLinkThenCheck(t *testing.T) {
	h, gh := newHandler(t)

	if got := h.Handle(context.Background(), 1001, "l"); got != "code ABCD-1234 https://github.com/login/device" {
		t.Fatalf("link: %q", got)
	}
	pending, err := h.Store.Get(1001)
	if err != nil {
		t.Fatalf("pending row: %v", err)
	}
	if pending.Login != "" {
		t.Fatalf("pending must not know the login yet, got %q", pending.Login)
	}

	// Код ещё не введён: «ua» по своему id двигает device flow.
	gh.pollErr = githubapi.ErrPending
	if got := h.Handle(context.Background(), 1001, "ua 1001"); !strings.HasPrefix(got, "pending") {
		t.Fatalf("pending: %q", got)
	}
	// GitHub подтвердил: логин пришёл из /user, а не из запроса.
	gh.now = gh.now.Add(10 * time.Second)
	gh.pollErr = nil
	gh.poll = "tecxz5"
	if got := h.Handle(context.Background(), 1001, "ua 1001"); got != "info tecxz5 - -" {
		t.Fatalf("confirm: %q", got)
	}
	// Повторный запрос отвечает из базы, не дёргая GitHub.
	polls := gh.polls
	if got := h.Handle(context.Background(), 1001, "ua 1001"); got != "info tecxz5 - -" {
		t.Fatalf("verified: %q", got)
	}
	if gh.polls != polls {
		t.Fatalf("GitHub polled after activation: %d -> %d", polls, gh.polls)
	}
}

// Старый клиент шлёт «l <login>»: аргумент игнорируется, логин всё равно берётся из OAuth.
func TestLegacyLoginArgIgnored(t *testing.T) {
	h, gh := newHandler(t)
	if got := h.Handle(context.Background(), 1001, "l ghost-user"); !strings.HasPrefix(got, "code ") {
		t.Fatalf("legacy link: %q", got)
	}
	if gh.started != 1 {
		t.Fatalf("device flow started %d times", gh.started)
	}
	pending, _ := h.Store.Get(1001)
	if pending.Login != "" {
		t.Fatalf("login from the query must be ignored, got %q", pending.Login)
	}
}

// Повторная OAuth-привязка того же GitHub-логина с другого TG-аккаунта переносит
// привязку на нового владельца (спасает от блокировки логина при удалении старого TG).
func TestLoginRebindTransfersOwnership(t *testing.T) {
	h, gh := newHandler(t)
	_ = h.Handle(context.Background(), 1001, "l")
	gh.poll = "tecxz5"
	if got := h.Handle(context.Background(), 1001, "ua 1001"); got != "info tecxz5 - -" {
		t.Fatalf("first bind: %q", got)
	}

	_ = h.Handle(context.Background(), 2002, "l")
	if got := h.Handle(context.Background(), 2002, "ua 2002"); got != "info tecxz5 - -" {
		t.Fatalf("rebind: %q", got)
	}
	if got := h.Handle(context.Background(), 3003, "ua 2002"); got != "info tecxz5 - -" {
		t.Fatalf("lookup new owner: %q", got)
	}
	if got := h.Handle(context.Background(), 3003, "ua 1001"); got != "none" {
		t.Fatalf("old owner must be unbound: %q", got)
	}
	if got := h.Handle(context.Background(), 1001, "d"); got != "err none" {
		t.Fatalf("unlink old owner: %q", got)
	}
}

func TestLookupAllIsOpenToAnyone(t *testing.T) {
	h, gh := newHandler(t)
	_ = h.Handle(context.Background(), 1001, "l")
	gh.poll = "tecxz5"
	_ = h.Handle(context.Background(), 1001, "ua 1001")

	const want = "info tecxz5 - -"
	if got := h.Handle(context.Background(), 1001, "ua 1001"); got != want {
		t.Fatalf("self lookup: %q", got)
	}
	// Чужой аккаунт без всякой привязки тоже получает логин.
	if got := h.Handle(context.Background(), 2002, "ua 1001"); got != want {
		t.Fatalf("anonymous: %q", got)
	}
	if got := h.Handle(context.Background(), 999_999, "ua 1001"); got != want {
		t.Fatalf("stranger: %q", got)
	}
	// Записи нет — none; pending наружу не отдаётся.
	if got := h.Handle(context.Background(), 2002, "ua 9999"); got != "none" {
		t.Fatalf("missing: %q", got)
	}
	_ = h.Handle(context.Background(), 3003, "l")
	if got := h.Handle(context.Background(), 2002, "ua 3003"); got != "none" {
		t.Fatalf("pending must stay hidden: %q", got)
	}
	// Каналы и группы живут в отрицательных id — не резолвятся вообще.
	if got := h.Handle(context.Background(), 2002, "ua -1001234567890"); got != "none" {
		t.Fatalf("channel id: %q", got)
	}
}

func TestUnlinkFreesLogin(t *testing.T) {
	h, gh := newHandler(t)
	_ = h.Handle(context.Background(), 1001, "l")
	gh.poll = "tecxz5"
	_ = h.Handle(context.Background(), 1001, "ua 1001")
	if got := h.Handle(context.Background(), 1001, "d"); got != "deleted" {
		t.Fatalf("unlink: %q", got)
	}
	// Логин свободен: другой аккаунт может начать привязку.
	if got := h.Handle(context.Background(), 2002, "l"); got != "code ABCD-1234 https://github.com/login/device" {
		t.Fatalf("rebind: %q", got)
	}
}

func TestExpiredPending(t *testing.T) {
	h, _ := newHandler(t)
	_ = h.Handle(context.Background(), 1001, "l")
	h.Now = func() time.Time { return time.Now().Add(2 * PendingTTL) }
	if got := h.Handle(context.Background(), 1001, "ua 1001"); got != "err expired" {
		t.Fatalf("expired: %q", got)
	}
	// Просроченная заявка снята: следующий запрос — уже none.
	if got := h.Handle(context.Background(), 1001, "ua 1001"); got != "none" {
		t.Fatalf("after expiry: %q", got)
	}
}

func TestDisabledWithoutClientID(t *testing.T) {
	h, _ := newHandler(t)
	h.ClientID = ""
	if got := h.Handle(context.Background(), 1001, "l"); got != "err disabled" {
		t.Fatalf("disabled: %q", got)
	}
}

// Ошибка GitHub при выдаче кода различается: лимит и сеть — разные ответы.
func TestLinkGithubErrors(t *testing.T) {
	h, gh := newHandler(t)
	gh.startErr = errors.New("github rate limit (remaining=0 reset=123)")
	if got := h.Handle(context.Background(), 4001, "l"); got != "err ratelimit" {
		t.Fatalf("rate limit answer: %q", got)
	}
	gh.startErr = errors.New("github status 500")
	if got := h.Handle(context.Background(), 4002, "l"); got != "err github" {
		t.Fatalf("network answer: %q", got)
	}
}

// Пустой запрос не должен рождать подсказку: только пустая строка и никакой выдачи.
func TestEmptyQueryIsSilent(t *testing.T) {
	h, _ := newHandler(t)
	for _, query := range []string{"", "   "} {
		if got := h.Handle(context.Background(), 5001, query); got != "" {
			t.Fatalf("empty query %q -> %q", query, got)
		}
	}
}

// Любой непонятный запрос — пустая выдача, без подсказок. Удалённые команды
// старого протокола (c/u/u-wk/gp) тоже молчат.
func TestUnknownQueryIsSilent(t *testing.T) {
	h, _ := newHandler(t)
	for _, query := range []string{"help", "hello", "dunno 123", "/start", "c", "u 1001", "u-wk 1001", "gp 1001"} {
		if got := h.Handle(context.Background(), 6001, query); got != "" {
			t.Fatalf("query %q -> %q", query, got)
		}
	}
}

// Повторное нажатие «привязать» отдаёт тот же код, а не новый device_code.
func TestLinkIsIdempotent(t *testing.T) {
	h, gh := newHandler(t)
	first := h.Handle(context.Background(), 7001, "l")
	second := h.Handle(context.Background(), 7001, "l")
	if first != second {
		t.Fatalf("code changed: %q vs %q", first, second)
	}
	if gh.started != 1 {
		t.Fatalf("device flow started %d times", gh.started)
	}
	// После отвязки — новая заявка с новым device flow.
	_ = h.Store.Activate(7001, "tecxz5")
	_ = h.Handle(context.Background(), 7001, "d")
	if got := h.Handle(context.Background(), 7001, "l"); !strings.HasPrefix(got, "code ") {
		t.Fatalf("relink: %q", got)
	}
	if gh.started != 2 {
		t.Fatalf("device flow should restart after unlink, started=%d", gh.started)
	}
}

// slow_down и просроченный код должны отличаться от «ещё не ввели».
func TestLookupAllSlowDownAndExpired(t *testing.T) {
	h, gh := newHandler(t)
	if got := h.Handle(context.Background(), 9001, "l"); !strings.HasPrefix(got, "code ") {
		t.Fatalf("link: %q", got)
	}

	gh.pollErr = githubapi.ErrSlowDown
	if got := h.Handle(context.Background(), 9001, "ua 9001"); got != "pending slow" {
		t.Fatalf("slow down: %q", got)
	}

	gh.now = gh.now.Add(15 * time.Second)
	gh.pollErr = githubapi.ErrExpired
	if got := h.Handle(context.Background(), 9001, "ua 9001"); got != "err expired" {
		t.Fatalf("expired: %q", got)
	}
	// Просроченная заявка удалена: следующий опрос уже без записи.
	if got := h.Handle(context.Background(), 9001, "ua 9001"); got != "none" {
		t.Fatalf("after expiry: %q", got)
	}
}

// Пока не истёк интервал, бот не дёргает GitHub повторно — иначе slow_down навсегда.
func TestLookupAllThrottlesPolls(t *testing.T) {
	h, gh := newHandler(t)
	_ = h.Handle(context.Background(), 9101, "l")

	gh.pollErr = githubapi.ErrPending
	_ = h.Handle(context.Background(), 9101, "ua 9101")
	if gh.polls != 1 {
		t.Fatalf("first poll: %d", gh.polls)
	}
	// Сразу же: ответ из троттлинга, GitHub не тронут.
	if got := h.Handle(context.Background(), 9101, "ua 9101"); !strings.HasPrefix(got, "pending") {
		t.Fatalf("throttled: %q", got)
	}
	if gh.polls != 1 {
		t.Fatalf("poll while throttled: %d", gh.polls)
	}
	gh.now = gh.now.Add(6 * time.Second)
	_ = h.Handle(context.Background(), 9101, "ua 9101")
	if gh.polls != 2 {
		t.Fatalf("after interval: %d", gh.polls)
	}
}

// Ссылка — ровно та, что вернул GitHub: без самодельных query-параметров.
func TestCodeAnswerKeepsGitHubURL(t *testing.T) {
	h, _ := newHandler(t)
	got := h.Handle(context.Background(), 9201, "l")
	want := "code ABCD-1234 https://github.com/login/device"
	if got != want {
		t.Fatalf("plain uri: %q", got)
	}
}

func TestLookupRateLimitReturnsNone(t *testing.T) {
	h, gh := newHandler(t)
	_ = h.Handle(context.Background(), 1001, "l")
	gh.poll = "tecxz5"
	_ = h.Handle(context.Background(), 1001, "ua 1001")

	const want = "info tecxz5 - -"
	for i := 0; i < lookupPerMin; i++ {
		if got := h.Handle(context.Background(), 2002, "ua 1001"); got != want {
			t.Fatalf("lookup #%d = %q, want %q", i, got, want)
		}
	}
	// Превышение лимита в минуту маскируется под "none".
	if got := h.Handle(context.Background(), 2002, "ua 1001"); got != "none" {
		t.Fatalf("over minute limit = %q, want none", got)
	}
	// Свой id лимитом не режется: клиент опрашивает его в цикле привязки.
	for i := 0; i < lookupPerMin+5; i++ {
		if got := h.Handle(context.Background(), 1001, "ua 1001"); got != want {
			t.Fatalf("self lookup #%d = %q, want %q", i, got, want)
		}
	}
	// Через минуту лимит восстанавливается.
	gh.now = gh.now.Add(61 * time.Second)
	if got := h.Handle(context.Background(), 2002, "ua 1001"); got != want {
		t.Fatalf("after minute reset = %q, want %q", got, want)
	}

	// Суточный лимит уникальных целей.
	for i := 1; i < lookupUniquePerDay; i++ {
		if i%lookupPerMin == 0 {
			gh.now = gh.now.Add(61 * time.Second)
		}
		_ = h.Handle(context.Background(), 2002, fmt.Sprintf("ua %d", 50000+i))
	}
	gh.now = gh.now.Add(61 * time.Second)
	if got := h.Handle(context.Background(), 2002, "ua 999999"); got != "none" {
		t.Fatalf("over daily unique limit = %q, want none", got)
	}
}

func TestPrefsSyncSetAndGet(t *testing.T) {
	h, _ := newHandler(t)
	if got := h.Handle(context.Background(), 1001, "ua 1001"); got != "none" {
		t.Fatalf("empty prefs: %q", got)
	}
	if got := h.Handle(context.Background(), 1001, "sp bad=1"); got != "err prefs" {
		t.Fatalf("invalid prefs: %q", got)
	}
	if got := h.Handle(context.Background(), 1001, "sp"); got != "err prefs" {
		t.Fatalf("missing prefs arg: %q", got)
	}

	got := h.Handle(context.Background(), 1001, "sp waka=heatmap;wk_view=large;order=wakatime_first;gh_view=compact;hide=1 1732460000123")
	want := "prefs order=wakatime_first;waka=heatmap;gh_view=compact;wk_view=large;hide=1"
	if got != want {
		t.Fatalf("sp = %q, want %q", got, want)
	}
	info := "info - - order=wakatime_first;waka=heatmap;gh_view=compact;wk_view=large;hide=1"
	if got := h.Handle(context.Background(), 2002, "ua 1001 1732460000124"); got != info {
		t.Fatalf("ua stranger = %q, want %q", got, info)
	}
	if got := h.Handle(context.Background(), 2002, "ua -100"); got != "none" {
		t.Fatalf("ua negative = %q", got)
	}
	if got := h.Handle(context.Background(), 2002, "ua abc"); got != "err id" {
		t.Fatalf("ua invalid = %q", got)
	}
}

// ua отдаёт всё разом: GitHub-логин, WakaTime UUID и prefs одной строкой.
func TestLookupAllCombined(t *testing.T) {
	h, gh := newHandler(t)
	h.Wakatime = &fakeWakatime{id: testWakaID}
	_ = h.Handle(context.Background(), 1001, "l")
	gh.poll = "tecxz5"
	_ = h.Handle(context.Background(), 1001, "ua 1001")
	_ = h.Handle(context.Background(), 1001, "l-wk secret-key")
	_ = h.Handle(context.Background(), 1001, "sp order=wakatime_first;hide=1")

	want := "info tecxz5 " + testWakaID + " order=wakatime_first;hide=1"
	if got := h.Handle(context.Background(), 2002, "ua 1001 1732460000123"); got != want {
		t.Fatalf("ua full = %q, want %q", got, want)
	}
	// Алиас и лишний nonce-хвост не ломают разбор.
	if got := h.Handle(context.Background(), 2002, "get-all 1001"); got != want {
		t.Fatalf("get-all = %q, want %q", got, want)
	}
}

// Частичные привязки: отсутствующие куски подставляются прочерком.
func TestLookupAllPartial(t *testing.T) {
	h, gh := newHandler(t)
	h.Wakatime = &fakeWakatime{id: testWakaID}

	// Только WakaTime, без GitHub и prefs.
	_ = h.Handle(context.Background(), 3001, "l-wk secret-key")
	want := "info - " + testWakaID + " -"
	if got := h.Handle(context.Background(), 2002, "ua 3001"); got != want {
		t.Fatalf("ua waka-only = %q, want %q", got, want)
	}

	// Только GitHub.
	_ = h.Handle(context.Background(), 3002, "l")
	gh.poll = "tecxz5"
	_ = h.Handle(context.Background(), 3002, "ua 3002")
	if got := h.Handle(context.Background(), 2002, "ua 3002"); got != "info tecxz5 - -" {
		t.Fatalf("ua gh-only = %q", got)
	}

	// Только prefs.
	_ = h.Handle(context.Background(), 3003, "sp hide=1")
	if got := h.Handle(context.Background(), 2002, "ua 3003"); got != "info - - hide=1" {
		t.Fatalf("ua prefs-only = %q", got)
	}

	// Ничего нет / не тот id / pending наружу не светится.
	if got := h.Handle(context.Background(), 2002, "ua 9999"); got != "none" {
		t.Fatalf("ua missing = %q", got)
	}
	if got := h.Handle(context.Background(), 2002, "ua -100"); got != "none" {
		t.Fatalf("ua negative = %q", got)
	}
	if got := h.Handle(context.Background(), 2002, "ua abc"); got != "err id" {
		t.Fatalf("ua invalid = %q", got)
	}
	if got := h.Handle(context.Background(), 2002, "ua"); got != "err id" {
		t.Fatalf("ua no arg = %q", got)
	}
	_ = h.Handle(context.Background(), 3004, "l")
	if got := h.Handle(context.Background(), 2002, "ua 3004"); got != "none" {
		t.Fatalf("ua pending must stay hidden = %q", got)
	}
}
