// Package inline — вся логика бота: строковые запросы и строковые ответы.
// Ни HTTP, ни токенов: бот только пишет пары Telegram↔GitHub/WakaTime и читает их.
package inline

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tecxz5/gh-heatmap-backend/internal/githubapi"
	"github.com/tecxz5/gh-heatmap-backend/internal/store"
	"github.com/tecxz5/gh-heatmap-backend/internal/wakatime"
)

const (
	PendingTTL         = 15 * time.Minute
	lookupPerMin       = 30
	lookupUniquePerDay = 200
	linkPerMin         = 10
	maxRateEntries     = 10_000
)

var loginRe = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$`)

// GitHub — то, что нужно от GitHub API (в тестах подменяется).
type GitHub interface {
	StartDeviceFlow(ctx context.Context, clientID string) (githubapi.DeviceCode, error)
	PollDeviceFlow(ctx context.Context, clientID, deviceCode string) (string, error)
}

type Wakatime interface {
	CurrentUserID(ctx context.Context, apiKey string) (string, error)
}

type userRate struct {
	minStart   time.Time
	minLookups int
	minLinks   int
	dayStart   time.Time
	dayTargets map[int64]struct{}
	lastSeen   time.Time
}

type rateLimiter struct {
	mu    sync.Mutex
	users map[int64]*userRate
}

func (rl *rateLimiter) entryLocked(from int64, now time.Time) *userRate {
	if rl.users == nil {
		rl.users = make(map[int64]*userRate)
	}
	if len(rl.users) >= maxRateEntries {
		for k, v := range rl.users {
			if now.Sub(v.lastSeen) > 24*time.Hour {
				delete(rl.users, k)
			}
		}
		if len(rl.users) >= maxRateEntries {
			for k := range rl.users {
				delete(rl.users, k)
				break
			}
		}
	}
	u := rl.users[from]
	if u == nil {
		u = &userRate{
			minStart:   now,
			dayStart:   now,
			dayTargets: make(map[int64]struct{}),
			lastSeen:   now,
		}
		rl.users[from] = u
	}
	u.lastSeen = now
	if now.Sub(u.minStart) >= time.Minute {
		u.minStart = now
		u.minLookups = 0
		u.minLinks = 0
	}
	if now.Sub(u.dayStart) >= 24*time.Hour {
		u.dayStart = now
		clear(u.dayTargets)
	}
	return u
}

func (rl *rateLimiter) allowLookup(from, target int64, now time.Time) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	u := rl.entryLocked(from, now)
	if u.minLookups >= lookupPerMin {
		return false
	}
	if _, seen := u.dayTargets[target]; !seen {
		if len(u.dayTargets) >= lookupUniquePerDay {
			return false
		}
		u.dayTargets[target] = struct{}{}
	}
	u.minLookups++
	return true
}

func (rl *rateLimiter) allowLink(from int64, now time.Time) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	u := rl.entryLocked(from, now)
	if u.minLinks >= linkPerMin {
		return false
	}
	u.minLinks++
	return true
}

type Handler struct {
	Store    *store.Store
	GitHub   GitHub
	Wakatime Wakatime
	ClientID string
	Now      func() time.Time
	Log      *slog.Logger
	limiter  rateLimiter
}

// answerCode превращает ошибку GitHub в код протокола и пишет причину в лог.
func (h *Handler) answerCode(step string, err error) string {
	if h.Log != nil {
		h.Log.Error("github", "step", step, "err", err)
	}
	if strings.Contains(err.Error(), "rate limit") {
		return "err ratelimit"
	}
	return "err github"
}

func New(st *store.Store, gh GitHub, clientID string) *Handler {
	return &Handler{Store: st, GitHub: gh, ClientID: clientID, Now: time.Now}
}

// Handle — точка входа: query из inline-запроса, from — автор запроса.
func (h *Handler) Handle(ctx context.Context, from int64, query string) string {
	fields := strings.Fields(strings.TrimSpace(query))
	if len(fields) == 0 {
		// Пустой инлайн-запрос: никаких подсказок в списке, просто пустая выдача.
		return ""
	}
	switch strings.ToLower(fields[0]) {
	case "l", "link":
		// Логин больше не спрашиваем: его вернёт OAuth-приложение после подтверждения.
		// Старые клиенты присылали «l <login>» — лишний аргумент просто игнорируем.
		return h.Link(ctx, from)
	case "l-wk", "link-wakatime":
		if len(fields) < 2 {
			return "err token"
		}
		return h.LinkWakatime(ctx, from, fields[1])
	case "u-wk", "get-wakatime":
		if len(fields) < 2 {
			return "err id"
		}
		return h.LookupWakatime(from, fields[1])
	case "d-wk", "delete-wakatime":
		return h.UnlinkWakatime(from)
	case "c", "check":
		return h.Check(ctx, from)
	case "u", "get":
		if len(fields) < 2 {
			return "err id"
		}
		return h.Lookup(from, fields[1])
	case "d", "delete":
		return h.Unlink(from)
	default:
		// Неизвестный запрос — тоже тишина: никаких подсказок в выдаче.
		return ""
	}
}

// Link — «l»: заявка + код device flow для автора запроса. Логин не спрашиваем:
// OAuth-приложение само вернёт его из GET /user после подтверждения кода.
func (h *Handler) Link(ctx context.Context, from int64) string {
	if h.ClientID == "" {
		return "err disabled"
	}
	current, currentErr := h.Store.Get(from)
	if currentErr == nil && current.Verified() {
		return "err already"
	}
	// Пока код жив, повторное «l» отдаёт ту же пару: новый device_code сделал бы
	// только что введённый код недействительным.
	if currentErr == nil && current.State == store.StatePending && current.DeviceCode != "" && current.UserCode != "" && current.CodeExpiry > h.Now().Unix() {
		return codeAnswer(current.UserCode, current.VerifyURI)
	}
	if !h.limiter.allowLink(from, h.Now()) {
		return "err ratelimit"
	}

	dev, err := h.GitHub.StartDeviceFlow(ctx, h.ClientID)
	if err != nil {
		return h.answerCode("device", err)
	}
	uri := dev.VerificationURI
	interval := int64(dev.Interval)
	if interval <= 0 {
		interval = 5
	}
	if err := h.Store.StartPending(from, dev.DeviceCode, dev.UserCode, uri, interval, PendingTTL); err != nil {
		return "err db"
	}
	if h.Log != nil {
		h.Log.Info("oauth start", "expires_min", int64(PendingTTL/time.Minute))
	}
	return codeAnswer(dev.UserCode, uri)
}

// codeAnswer — формат ответа: код и ссылка на страницу ввода, как её отдал GitHub.
func codeAnswer(userCode, uri string) string {
	if uri == "" {
		uri = "https://github.com/login/device"
	}
	return fmt.Sprintf("code %s %s", userCode, uri)
}

// LinkWakatime — «l-wk <api-ключ>»: ключ один раз показывается WakaTime и сразу
// забывается. В базе и в ответе — только публичный UUID, который WakaTime вернула
// для владельца ключа; секретный ключ нигде не хранится и не выдаётся.
func (h *Handler) LinkWakatime(ctx context.Context, from int64, key string) string {
	key = strings.TrimSpace(key)
	if key == "" {
		return "err token"
	}
	if !h.limiter.allowLink(from, h.Now()) {
		return "err ratelimit"
	}
	if h.Wakatime == nil {
		return "err disabled"
	}
	id, err := h.Wakatime.CurrentUserID(ctx, key)
	if err != nil {
		switch {
		case errors.Is(err, wakatime.ErrInvalidKey):
			return "err key"
		case errors.Is(err, wakatime.ErrRateLimit):
			return "err ratelimit"
		default:
			return "err wakatime"
		}
	}
	if err := h.Store.SetWakatime(from, id); err != nil {
		return "err db"
	}
	return "wakatime " + id
}

// Check — «c»: опрос device flow, при успехе запись становится verified.
func (h *Handler) Check(ctx context.Context, from int64) string {
	current, err := h.Store.Get(from)
	if err != nil {
		return "err none"
	}
	if current.Verified() {
		return "login " + current.Login
	}
	now := h.Now().Unix()
	if current.CodeExpiry < now {
		_ = h.Store.Delete(from)
		return "err expired"
	}
	// GitHub нельзя опрашивать чаще разрешённого: он отвечает slow_down и не отдаёт токен.
	if current.NextPoll > now {
		left := (current.CodeExpiry - now) / 60
		if left < 0 {
			left = 0
		}
		return fmt.Sprintf("pending %d", left)
	}
	interval := current.PollInterval
	if interval <= 0 {
		interval = 5
	}
	login, err := h.GitHub.PollDeviceFlow(ctx, h.ClientID, current.DeviceCode)
	if errors.Is(err, githubapi.ErrSlowDown) {
		interval += 5
		h.Store.SetPoll(from, interval, now+interval)
		if h.Log != nil {
			h.Log.Info("oauth slow_down", "interval", interval)
		}
		return "pending slow"
	}
	if errors.Is(err, githubapi.ErrExpired) {
		_ = h.Store.Delete(from)
		return "err expired"
	}
	if errors.Is(err, githubapi.ErrPending) {
		h.Store.SetPoll(from, interval, now+interval)
		if h.Log != nil {
			h.Log.Info("oauth pending", "left_s", current.CodeExpiry-now)
		}
		left := (current.CodeExpiry - now) / 60
		if left < 0 {
			left = 0
		}
		return fmt.Sprintf("pending %d", left)
	}
	if err != nil {
		return h.answerCode("poll", err)
	}
	// Логин пришёл из GET /user по токену, который выдал GitHub: это и есть владелец аккаунта.
	login = strings.TrimSpace(login)
	if !loginRe.MatchString(login) {
		_ = h.Store.Delete(from)
		if h.Log != nil {
			h.Log.Error("oauth login invalid")
		}
		return "err github"
	}
	if err := h.Store.Activate(from, login); err != nil {
		if errors.Is(err, store.ErrLoginTaken) {
			_ = h.Store.Delete(from)
			return "err taken"
		}
		return "err db"
	}
	if h.Log != nil {
		h.Log.Info("oauth confirmed")
	}
	return "login " + login
}

// Lookup — «u <id>»: отдаёт связку с учётом rate limit. При превышении лимита
// возвращает none, чтобы не подсвечивать скрейперам факт ограничения.
func (h *Handler) Lookup(from int64, raw string) string {
	id, err := strconv.ParseInt(strings.TrimPrefix(raw, "@"), 10, 64)
	if err != nil {
		return "err id"
	}
	// Каналы и группы живут в отрицательных id: это не профили пользователей.
	if id <= 0 {
		return "none"
	}
	if !h.limiter.allowLookup(from, id, h.Now()) {
		return "none"
	}
	user, err := h.Store.Get(id)
	if err != nil || !user.Verified() {
		return "none"
	}
	return "login " + user.Login
}

// LookupWakatime — «u-wk <id>»: публичный UUID привязки WakaTime. Привязка
// самодостаточна: state не смотрим, важен только факт наличия WakatimeID.
func (h *Handler) LookupWakatime(from int64, raw string) string {
	id, err := strconv.ParseInt(strings.TrimPrefix(raw, "@"), 10, 64)
	if err != nil {
		return "err id"
	}
	if id <= 0 || !h.limiter.allowLookup(from, id, h.Now()) {
		return "none"
	}
	user, err := h.Store.Get(id)
	if err != nil || user.WakatimeID == "" {
		return "none"
	}
	return "wakatime " + user.WakatimeID
}

// Unlink — «d»: снимает GitHub, WakaTime не трогает.
func (h *Handler) Unlink(from int64) string {
	if err := h.Store.UnlinkGitHub(from); err != nil {
		return "err none"
	}
	return "deleted"
}

// UnlinkWakatime — «d-wk»: снимает WakaTime, GitHub не трогает.
func (h *Handler) UnlinkWakatime(from int64) string {
	if err := h.Store.UnlinkWakatime(from); err != nil {
		return "err none"
	}
	return "deleted"
}
