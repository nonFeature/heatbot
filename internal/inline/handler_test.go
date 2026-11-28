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

	// Код ещё не введён.
	gh.pollErr = githubapi.ErrPending
	if got := h.Handle(context.Background(), 1001, "c"); !strings.HasPrefix(got, "pending") {
		t.Fatalf("pending: %q", got)
	}
	// GitHub подтвердил: логин пришёл из /user, а не из запроса.
	gh.now = gh.now.Add(10 * time.Second)
	gh.pollErr = nil
	gh.poll = "tecxz5"
	if got := h.Handle(context.Background(), 1001, "c"); got != "login tecxz5" {
		t.Fatalf("check: %q", got)
	}
	// Повторный check отвечает из базы, не дёргая GitHub.
	gh.started = 0
	if got := h.Handle(context.Background(), 1001, "c"); got != "login tecxz5" {
		t.Fatalf("verified: %q", got)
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

func TestLoginTakenByOther(t *testing.T) {
	h, gh := newHandler(t)
	_ = h.Handle(context.Background(), 1001, "l")
	gh.poll = "tecxz5"
	if got := h.Handle(context.Background(), 1001, "c"); got != "login tecxz5" {
		t.Fatalf("first bind: %q", got)
	}

	_ = h.Handle(context.Background(), 2002, "l")
	if got := h.Handle(context.Background(), 2002, "c"); got != "err taken" {
		t.Fatalf("taken: %q", got)
	}
	// Заявка второго аккаунта удалена, чтобы он не зациклился на том же логине.
	if got := h.Handle(context.Background(), 2002, "c"); got != "err none" {
		t.Fatalf("after taken: %q", got)
	}
}

func TestLookupIsOpenToAnyone(t *testing.T) {
	h, gh := newHandler(t)
	_ = h.Handle(context.Background(), 1001, "l")
	gh.poll = "tecxz5"
	_ = h.Handle(context.Background(), 1001, "c")

	if got := h.Handle(context.Background(), 1001, "u 1001"); got != "login tecxz5" {
		t.Fatalf("self lookup: %q", got)
	}
	// Чужой аккаунт без всякой привязки тоже получает логин.
	if got := h.Handle(context.Background(), 2002, "u 1001"); got != "login tecxz5" {
		t.Fatalf("anonymous: %q", got)
	}
	if got := h.Handle(context.Background(), 999_999, "u 1001"); got != "login tecxz5" {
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

func TestUnlinkFreesLogin(t *testing.T) {
	h, gh := newHandler(t)
	_ = h.Handle(context.Background(), 1001, "l")
	gh.poll = "tecxz5"
	_ = h.Handle(context.Background(), 1001, "c")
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
	if got := h.Handle(context.Background(), 1001, "c"); got != "err expired" {
		t.Fatalf("expired: %q", got)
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

// Любой непонятный запрос — пустая выдача, без подсказок.
func TestUnknownQueryIsSilent(t *testing.T) {
	h, _ := newHandler(t)
	for _, query := range []string{"help", "hello", "dunno 123", "/start"} {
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
func TestCheckSlowDownAndExpired(t *testing.T) {
	h, gh := newHandler(t)
	if got := h.Handle(context.Background(), 9001, "l"); !strings.HasPrefix(got, "code ") {
		t.Fatalf("link: %q", got)
	}

	gh.pollErr = githubapi.ErrSlowDown
	if got := h.Handle(context.Background(), 9001, "c"); got != "pending slow" {
		t.Fatalf("slow down: %q", got)
	}

	gh.now = gh.now.Add(15 * time.Second)
	gh.pollErr = githubapi.ErrExpired
	if got := h.Handle(context.Background(), 9001, "c"); got != "err expired" {
		t.Fatalf("expired: %q", got)
	}
	// Просроченная заявка удалена: следующий опрос уже без записи.
	if got := h.Handle(context.Background(), 9001, "c"); got != "err none" {
		t.Fatalf("after expiry: %q", got)
	}
}

// Пока не истёк интервал, бот не дёргает GitHub повторно — иначе slow_down навсегда.
func TestCheckThrottlesPolls(t *testing.T) {
	h, gh := newHandler(t)
	_ = h.Handle(context.Background(), 9101, "l")

	gh.pollErr = githubapi.ErrPending
	_ = h.Handle(context.Background(), 9101, "c")
	if gh.polls != 1 {
		t.Fatalf("first poll: %d", gh.polls)
	}
	// Сразу же: ответ из троттлинга, GitHub не тронут.
	if got := h.Handle(context.Background(), 9101, "c"); !strings.HasPrefix(got, "pending") {
		t.Fatalf("throttled: %q", got)
	}
	if gh.polls != 1 {
		t.Fatalf("poll while throttled: %d", gh.polls)
	}
	gh.now = gh.now.Add(6 * time.Second)
	_ = h.Handle(context.Background(), 9101, "c")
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
	_ = h.Handle(context.Background(), 1001, "c")

	for i := 0; i < lookupPerMin; i++ {
		if got := h.Handle(context.Background(), 2002, "u 1001"); got != "login tecxz5" {
			t.Fatalf("lookup #%d = %q, want login tecxz5", i, got)
		}
	}
	// Превышение лимита в минуту маскируется под "none".
	if got := h.Handle(context.Background(), 2002, "u 1001"); got != "none" {
		t.Fatalf("over minute limit = %q, want none", got)
	}
	// Через минуту лимит восстанавливается.
	gh.now = gh.now.Add(61 * time.Second)
	if got := h.Handle(context.Background(), 2002, "u 1001"); got != "login tecxz5" {
		t.Fatalf("after minute reset = %q, want login tecxz5", got)
	}

	// Суточный лимит уникальных целей.
	for i := 1; i < lookupUniquePerDay; i++ {
		if i%lookupPerMin == 0 {
			gh.now = gh.now.Add(61 * time.Second)
		}
		_ = h.Handle(context.Background(), 2002, fmt.Sprintf("u %d", 50000+i))
	}
	gh.now = gh.now.Add(61 * time.Second)
	if got := h.Handle(context.Background(), 2002, "u 999999"); got != "none" {
		t.Fatalf("over daily unique limit = %q, want none", got)
	}
}
