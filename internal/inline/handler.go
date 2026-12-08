// Package inline — вся логика бота: строковые запросы и строковые ответы.
// Ни HTTP, ни токенов: бот только пишет пары Telegram↔GitHub/WakaTime и читает их.
package inline

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nonFeature/heatbot/internal/githubapi"
	"github.com/nonFeature/heatbot/internal/store"
	"github.com/nonFeature/heatbot/internal/wakatime"
)

const (
	PendingTTL      = 15 * time.Minute
	maxRateEntries  = 10_000
	maxMemoEntries  = 10_000
	maxAbuseEntries = 10_000
	publicMemoTTL   = 5 * time.Second
)

const SilentTimeout = "\x00silent_timeout"

type RateConfig struct {
	LookupPerMin       int
	SelfLookupPerMin   int
	UniqueLookupPerDay int
	LinkPerMin         int
	SilentBanAfter     int
	SilentBanWindowSec int
	SilentBanSec       int
}

var loginRe = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$`)

// GitHub — то, что нужно от GitHub API (в тестах подменяется).
type GitHub interface {
	StartDeviceFlow(ctx context.Context, clientID string) (githubapi.DeviceCode, error)
	PollDeviceFlow(ctx context.Context, clientID, deviceCode string) (string, error)
}

type Wakatime interface {
	CurrentUserID(ctx context.Context, accessToken string) (string, error)
}

type userRate struct {
	minStart   time.Time
	minLookups int
	minSelf    int
	minLinks   int
	dayStart   time.Time
	dayTargets map[int64]struct{}
	lastSeen   time.Time
}

type rateLimiter struct {
	mu     sync.Mutex
	users  map[int64]*userRate
	limits RateConfig
	abuse  map[int64]*abuseState
}

type abuseState struct {
	started    time.Time
	violations int
	bannedTill time.Time
}

func (rl *rateLimiter) banned(from int64, now time.Time) bool {
	if rl.limits.SilentBanAfter == 0 {
		return false
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	state := rl.abuse[from]
	return state != nil && now.Before(state.bannedTill)
}

func (rl *rateLimiter) violation(from int64, now time.Time) bool {
	if rl.limits.SilentBanAfter == 0 {
		return false
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if rl.abuse == nil {
		rl.abuse = make(map[int64]*abuseState)
	}
	state := rl.abuse[from]
	window := time.Duration(rl.limits.SilentBanWindowSec) * time.Second
	if state == nil {
		if len(rl.abuse) >= maxAbuseEntries {
			rl.cleanupAbuseLocked(now, window)
		}
		if len(rl.abuse) >= maxAbuseEntries {
			// Preserve active bans; when full, fail closed for an untracked violator.
			return true
		}
		state = &abuseState{started: now}
		rl.abuse[from] = state
	} else if now.Before(state.bannedTill) {
		return true
	} else if !now.Before(state.started.Add(window)) {
		state = &abuseState{started: now}
		rl.abuse[from] = state
	}
	state.violations++
	if state.violations >= rl.limits.SilentBanAfter {
		state.bannedTill = now.Add(time.Duration(rl.limits.SilentBanSec) * time.Second)
		state.violations = 0
		return true
	}
	return false
}

func (rl *rateLimiter) cleanupAbuseLocked(now time.Time, window time.Duration) {
	for from, state := range rl.abuse {
		if !now.Before(state.bannedTill) && !now.Before(state.started.Add(window)) {
			delete(rl.abuse, from)
		}
	}
}

func (rl *rateLimiter) cleanup(now time.Time) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	for from, entry := range rl.users {
		if now.Sub(entry.lastSeen) >= 24*time.Hour {
			delete(rl.users, from)
		}
	}
	rl.cleanupAbuseLocked(now, time.Duration(rl.limits.SilentBanWindowSec)*time.Second)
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
		u.minSelf = 0
		u.minLinks = 0
	}
	if now.Sub(u.dayStart) >= 24*time.Hour {
		u.dayStart = now
		clear(u.dayTargets)
	}
	return u
}

func (rl *rateLimiter) allowLookup(from, target int64, now time.Time) bool {
	if rl.limits.LookupPerMin == 0 && rl.limits.UniqueLookupPerDay == 0 {
		return true
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	u := rl.entryLocked(from, now)
	if rl.limits.LookupPerMin > 0 && u.minLookups >= rl.limits.LookupPerMin {
		return false
	}
	if rl.limits.UniqueLookupPerDay > 0 {
		if _, seen := u.dayTargets[target]; !seen {
			if len(u.dayTargets) >= rl.limits.UniqueLookupPerDay {
				return false
			}
			u.dayTargets[target] = struct{}{}
		}
	}
	u.minLookups++
	return true
}

// allowSelfLookup — отдельный счётчик для своего профиля: клиент опрашивает
// его каждые 5 секунд при привязке, и чужие просмотры не должны съедать этот лимит.
func (rl *rateLimiter) allowSelfLookup(from int64, now time.Time) bool {
	if rl.limits.SelfLookupPerMin == 0 {
		return true
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	u := rl.entryLocked(from, now)
	if u.minSelf >= rl.limits.SelfLookupPerMin {
		return false
	}
	u.minSelf++
	return true
}

func (rl *rateLimiter) allowLink(from int64, now time.Time) bool {
	if rl.limits.LinkPerMin == 0 {
		return true
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	u := rl.entryLocked(from, now)
	if u.minLinks >= rl.limits.LinkPerMin {
		return false
	}
	u.minLinks++
	return true
}

type mutationMemoKey struct {
	from int64
	op   string
	arg  string
}

type mutationMemoEntry struct {
	response string
	expires  time.Time
}

type mutationMemo struct {
	mu    sync.Mutex
	items map[mutationMemoKey]mutationMemoEntry
}

const mutationMemoTTL = 5 * time.Second

func (m *mutationMemo) get(key mutationMemoKey, now time.Time) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	entry, ok := m.items[key]
	if !ok {
		return "", false
	}
	if !now.Before(entry.expires) {
		delete(m.items, key)
		return "", false
	}
	return entry.response, true
}

func (m *mutationMemo) put(key mutationMemoKey, response string, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.items == nil {
		m.items = make(map[mutationMemoKey]mutationMemoEntry)
	}
	if _, exists := m.items[key]; !exists && len(m.items) >= maxMemoEntries {
		m.makeRoomLocked(now)
	}
	m.items[key] = mutationMemoEntry{response: response, expires: now.Add(mutationMemoTTL)}
}

func (m *mutationMemo) makeRoomLocked(now time.Time) {
	for key, entry := range m.items {
		if !now.Before(entry.expires) {
			delete(m.items, key)
		}
	}
	if len(m.items) < maxMemoEntries {
		return
	}
	var oldestKey mutationMemoKey
	var oldestExpiry time.Time
	first := true
	for key, entry := range m.items {
		if first || entry.expires.Before(oldestExpiry) {
			oldestKey, oldestExpiry, first = key, entry.expires, false
		}
	}
	delete(m.items, oldestKey)
}

func (m *mutationMemo) cleanup(now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for key, entry := range m.items {
		if !now.Before(entry.expires) {
			delete(m.items, key)
		}
	}
}

func (m *mutationMemo) clear(from int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for key := range m.items {
		if key.from == from {
			delete(m.items, key)
		}
	}
}

type Handler struct {
	Store    *store.Store
	GitHub   GitHub
	Wakatime Wakatime
	ClientID string
	Now      func() time.Time
	Log      *slog.Logger
	limiter  rateLimiter
	memo     mutationMemo
	public   publicMemo
}

type publicMemoEntry struct {
	response string
	expires  time.Time
}

type publicMemo struct {
	mu    sync.Mutex
	items map[int64]publicMemoEntry
}

func (m *publicMemo) get(id int64, now time.Time) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	entry, ok := m.items[id]
	if !ok {
		return "", false
	}
	if !now.Before(entry.expires) {
		delete(m.items, id)
		return "", false
	}
	return entry.response, true
}

func (m *publicMemo) put(id int64, response string, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.items == nil {
		m.items = make(map[int64]publicMemoEntry)
	}
	if _, exists := m.items[id]; !exists && len(m.items) >= maxMemoEntries {
		m.makeRoomLocked(now)
	}
	m.items[id] = publicMemoEntry{response: response, expires: now.Add(publicMemoTTL)}
}

func (m *publicMemo) makeRoomLocked(now time.Time) {
	for id, entry := range m.items {
		if !now.Before(entry.expires) {
			delete(m.items, id)
		}
	}
	if len(m.items) < maxMemoEntries {
		return
	}
	var oldestID int64
	var oldestExpiry time.Time
	first := true
	for id, entry := range m.items {
		if first || entry.expires.Before(oldestExpiry) {
			oldestID, oldestExpiry, first = id, entry.expires, false
		}
	}
	delete(m.items, oldestID)
}

func (m *publicMemo) cleanup(now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, entry := range m.items {
		if !now.Before(entry.expires) {
			delete(m.items, id)
		}
	}
}

func (m *publicMemo) clear(id int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.items, id)
}

func (h *Handler) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

func (h *Handler) memoGet(from int64, op, arg string) (string, bool) {
	return h.memo.get(mutationMemoKey{from: from, op: op, arg: arg}, h.now())
}

func (h *Handler) memoPut(from int64, op, arg, response string) {
	h.memo.put(mutationMemoKey{from: from, op: op, arg: arg}, response, h.now())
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

func New(st *store.Store, gh GitHub, clientID string, limits RateConfig) *Handler {
	return &Handler{Store: st, GitHub: gh, ClientID: clientID, Now: time.Now, limiter: rateLimiter{limits: limits}}
}

// CleanupCaches frees expired in-memory entries without touching stored profiles.
func (h *Handler) CleanupCaches(now time.Time) {
	if h == nil {
		return
	}
	h.memo.cleanup(now)
	h.public.cleanup(now)
	h.limiter.cleanup(now)
}

func (h *Handler) limited(from int64, response string) string {
	if h.limiter.violation(from, h.now()) {
		return SilentTimeout
	}
	return response
}

// Handle — точка входа: query из inline-запроса, from — автор запроса.
func (h *Handler) Handle(ctx context.Context, from int64, query string) string {
	if h.limiter.banned(from, h.now()) {
		return SilentTimeout
	}
	fields := strings.Fields(strings.TrimSpace(query))
	if len(fields) == 0 {
		// Пустой инлайн-запрос: никаких подсказок в списке, просто пустая выдача.
		return ""
	}
	switch strings.ToLower(fields[0]) {
	case "l":
		// Логин больше не спрашиваем: его вернёт OAuth-приложение после подтверждения.
		// Старые клиенты присылали «l <login>» — лишний аргумент просто игнорируем.
		return h.Link(ctx, from)
	case "w":
		if len(fields) < 2 {
			return "err token"
		}
		return h.LinkWakatime(ctx, from, fields[1])
	case "dw":
		return h.UnlinkWakatime(from)
	case "u":
		// Без id — свой профиль: from уже есть. «u - <nonce>» — то же
		// самое, но с хвостом против кеша; прочерк не спутать с id.
		raw := strconv.FormatInt(from, 10)
		if len(fields) > 1 && fields[1] != "-" {
			raw = fields[1]
		}
		return h.LookupAll(ctx, from, raw)
	case "d":
		return h.Unlink(from)
	case "p":
		if len(fields) < 2 {
			return "err prefs"
		}
		return h.SetPrefs(from, fields[1])
	default:
		// Неизвестный запрос — тоже тишина: никаких подсказок в выдаче.
		return ""
	}
}

// Link — «l»: заявка + код device flow для автора запроса. Логин не спрашиваем:
// OAuth-приложение само вернёт его из GET /user после подтверждения кода.
func (h *Handler) Link(ctx context.Context, from int64) string {
	if response, ok := h.memoGet(from, "l", ""); ok {
		return response
	}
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
		return h.limited(from, "err ratelimit")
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
	h.memo.clear(from)
	h.public.clear(from)
	if h.Log != nil {
		h.Log.Info("oauth start", "expires_min", int64(PendingTTL/time.Minute))
	}
	response := codeAnswer(dev.UserCode, uri)
	h.memoPut(from, "l", "", response)
	return response
}

// codeAnswer — формат ответа: код и ссылка на страницу ввода, как её отдал GitHub.
func codeAnswer(userCode, uri string) string {
	if uri == "" {
		uri = "https://github.com/login/device"
	}
	return fmt.Sprintf("code %s %s", userCode, uri)
}

// LinkWakatime принимает OAuth-токен, проверяет его в WakaTime и сохраняет только публичный UUID.
func (h *Handler) LinkWakatime(ctx context.Context, from int64, accessToken string) string {
	accessToken = strings.TrimSpace(accessToken)
	if accessToken == "" {
		return "err token"
	}
	tokenHash := fmt.Sprintf("%x", sha256.Sum256([]byte(accessToken)))
	if response, ok := h.memoGet(from, "w", tokenHash); ok {
		return response
	}
	if !h.limiter.allowLink(from, h.Now()) {
		return h.limited(from, "err ratelimit")
	}
	if h.Wakatime == nil {
		return "err disabled"
	}
	id, err := h.Wakatime.CurrentUserID(ctx, accessToken)
	if err != nil {
		switch {
		case errors.Is(err, wakatime.ErrInvalidToken):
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
	h.memo.clear(from)
	h.public.clear(from)
	response := "wakatime " + id
	h.memoPut(from, "w", id, response)
	return response
}

// pendingAnswer — «pending <минут до истечения кода>».
func pendingAnswer(expiry, now int64) string {
	left := (expiry - now) / 60
	if left < 0 {
		left = 0
	}
	return fmt.Sprintf("pending %d", left)
}

// advancePending — один тик device flow по живой pending-заявке: опрос GitHub с
// троттлингом (NextPoll), slow_down растягивает интервал, просроченная заявка
// снимается через ExpirePending (WakaTime/prefs записи при этом не трогаются).
// activated=true — заявка только что подтвердилась, логин уже в базе.
func (h *Handler) advancePending(ctx context.Context, from int64, current store.User) (answer string, activated bool) {
	now := h.Now().Unix()
	if current.CodeExpiry < now {
		_ = h.Store.ExpirePending(from, now)
		return "err expired", false
	}
	// GitHub нельзя опрашивать чаще разрешённого: он отвечает slow_down и не отдаёт токен.
	if current.NextPoll > now {
		return pendingAnswer(current.CodeExpiry, now), false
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
		return "pending slow", false
	}
	if errors.Is(err, githubapi.ErrExpired) {
		// GitHub сообщил о смерти кода раньше нашего срока: считаем заявку просроченной.
		_ = h.Store.ExpirePending(from, current.CodeExpiry+1)
		return "err expired", false
	}
	if errors.Is(err, githubapi.ErrPending) {
		h.Store.SetPoll(from, interval, now+interval)
		if h.Log != nil {
			h.Log.Info("oauth pending", "left_s", current.CodeExpiry-now)
		}
		return pendingAnswer(current.CodeExpiry, now), false
	}
	if err != nil {
		return h.answerCode("poll", err), false
	}
	// Логин пришёл из GET /user по токену, который выдал GitHub: это и есть владелец аккаунта.
	login = strings.TrimSpace(login)
	if !loginRe.MatchString(login) {
		_ = h.Store.ExpirePending(from, current.CodeExpiry+1)
		if h.Log != nil {
			h.Log.Error("oauth login invalid")
		}
		return "err github", false
	}
	if err := h.Store.Activate(from, login); err != nil {
		return "err db", false
	}
	if h.Log != nil {
		h.Log.Info("oauth confirmed")
	}
	return "login " + login, true
}

// LookupAll — «u [id]»: профиль одной строкой, «info gh=… wk=… prefs=…»,
// пустые поля не печатаются. Без id — свой, с id — чужой. Чужой режется
// 30/мин и 200 id/сутки и на превышении молчит (none); свой — 20/мин и
// отвечает err ratelimit. Свой профиль двигает device flow: pending/err,
// после подтверждения — сразу info.
func (h *Handler) LookupAll(ctx context.Context, from int64, raw string) string {
	id, err := strconv.ParseInt(strings.TrimPrefix(raw, "@"), 10, 64)
	if err != nil {
		return "err id"
	}
	// Каналы и группы живут в отрицательных id: это не профили пользователей.
	if id <= 0 {
		return "none"
	}
	self := from == id
	if self {
		if !h.limiter.allowSelfLookup(from, h.Now()) {
			return h.limited(from, "err ratelimit")
		}
	} else if !h.limiter.allowLookup(from, id, h.Now()) {
		// Чужой профиль маскируем под none, чтобы не подсвечивать лимит скрейперам.
		if h.limiter.violation(from, h.now()) {
			return SilentTimeout
		}
		return "none"
	}
	if !self {
		if response, ok := h.public.get(id, h.now()); ok {
			return response
		}
	}
	var user store.User
	if self {
		user, err = h.Store.Get(id)
	} else {
		user, err = h.Store.GetPublic(id)
	}
	if self && err == nil && user.State == store.StatePending && user.DeviceCode != "" {
		answer, activated := h.advancePending(ctx, id, user)
		if !activated {
			return answer
		}
		if user, err = h.Store.Get(id); err != nil {
			return "none"
		}
	} else if err != nil {
		return "none"
	}
	login, waka, prefs := "", "", ""
	if user.Verified() && user.Login != "" {
		login = user.Login
	}
	if user.WakatimeID != "" {
		waka = user.WakatimeID
	}
	if user.Prefs != "" {
		prefs = user.Prefs
	}
	response := formatInfo(login, waka, prefs)
	if !self {
		h.public.put(id, response, h.now())
	}
	return response
}

// formatInfo — только непустые поля с ключами: парсер не сдвинется,
// если завтра добавить новое.
func formatInfo(login, waka, prefs string) string {
	parts := make([]string, 0, 3)
	if login != "" {
		parts = append(parts, "gh="+login)
	}
	if waka != "" {
		parts = append(parts, "wk="+waka)
	}
	if prefs != "" {
		parts = append(parts, "prefs="+prefs)
	}
	if len(parts) == 0 {
		return "none"
	}
	return "info " + strings.Join(parts, " ")
}

// Unlink — «d»: снимает GitHub, WakaTime не трогает.
func (h *Handler) Unlink(from int64) string {
	if response, ok := h.memoGet(from, "d", ""); ok {
		return response
	}
	current, err := h.Store.Get(from)
	if errors.Is(err, store.ErrNotFound) || (err == nil && current.Login == "") {
		response := "err none"
		h.memoPut(from, "d", "", response)
		return response
	}
	if err != nil {
		return "err db"
	}
	if !h.limiter.allowLink(from, h.Now()) {
		return h.limited(from, "err ratelimit")
	}
	if err := h.Store.UnlinkGitHub(from); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			response := "err none"
			h.memoPut(from, "d", "", response)
			return response
		}
		return "err none"
	}
	h.memo.clear(from)
	h.public.clear(from)
	h.memoPut(from, "d", "", "deleted")
	return "deleted"
}

// UnlinkWakatime — «dw»: снимает WakaTime, GitHub не трогает.
func (h *Handler) UnlinkWakatime(from int64) string {
	if response, ok := h.memoGet(from, "dw", ""); ok {
		return response
	}
	current, err := h.Store.Get(from)
	if errors.Is(err, store.ErrNotFound) || (err == nil && current.WakatimeID == "") {
		response := "err none"
		h.memoPut(from, "dw", "", response)
		return response
	}
	if err != nil {
		return "err db"
	}
	if !h.limiter.allowLink(from, h.Now()) {
		return h.limited(from, "err ratelimit")
	}
	if err := h.Store.UnlinkWakatime(from); err != nil {
		return "err none"
	}
	h.memo.clear(from)
	h.public.clear(from)
	h.memoPut(from, "dw", "", "deleted")
	return "deleted"
}

// normalizePrefs проверяет и канонизирует строку кастомизации профиля:
// «order=...;waka=...;gh_view=...;wk_view=...;gh_palette=...;wk_palette=...;palette=...;hide=...»
// (без пробелов, только известные значения). palette — старый общий ключ.
func normalizePrefs(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 256 {
		return "", false
	}
	viewAllowed := map[string]bool{"auto": true, "large": true, "compact": true, "full": true}
	paletteAllowed := map[string]bool{"theme": true, "mono": true, "service": true, "music": true, "profile": true}
	allowed := map[string]map[string]bool{
		"order":      {"github_first": true, "wakatime_first": true},
		"waka":       {"both": true, "heatmap": true, "stats": true},
		"gh_view":    viewAllowed,
		"wk_view":    viewAllowed,
		"gh_palette": paletteAllowed,
		"wk_palette": paletteAllowed,
		"palette":    paletteAllowed,
		"hide":       {"0": true, "1": true},
	}
	parsed := make(map[string]string, 6)
	for _, part := range strings.Split(raw, ";") {
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			return "", false
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.ToLower(strings.TrimSpace(v))
		vals, validKey := allowed[k]
		if !validKey || !vals[v] {
			return "", false
		}
		parsed[k] = v
	}
	if len(parsed) == 0 {
		return "", false
	}
	var out []string
	for _, k := range []string{"order", "waka", "gh_view", "wk_view", "gh_palette", "wk_palette", "palette", "hide"} {
		if v, ok := parsed[k]; ok {
			out = append(out, k+"="+v)
		}
	}
	return strings.Join(out, ";"), true
}

// SetPrefs — «p <spec>»: кастомизация автора запроса. «p -» сбрасывает:
// Store.SetPrefs("") чистит prefs_enc и удаляет запись, если кроме prefs
// в ней ничего нет.
func (h *Handler) SetPrefs(from int64, raw string) string {
	if from <= 0 {
		return "err id"
	}
	if strings.TrimSpace(raw) == "-" {
		if response, ok := h.memoGet(from, "p", "-"); ok {
			return response
		}
		current, err := h.Store.Get(from)
		if errors.Is(err, store.ErrNotFound) || (err == nil && current.Prefs == "") {
			response := "prefs -"
			h.memoPut(from, "p", "-", response)
			return response
		}
		if !h.limiter.allowLink(from, h.Now()) {
			return "err ratelimit"
		}
		if err := h.Store.SetPrefs(from, ""); err != nil {
			return "err db"
		}
		h.memo.clear(from)
		h.public.clear(from)
		response := "prefs -"
		h.memoPut(from, "p", "-", response)
		return response
	}
	canonical, ok := normalizePrefs(raw)
	if !ok {
		return "err prefs"
	}
	if response, ok := h.memoGet(from, "p", canonical); ok {
		return response
	}
	current, err := h.Store.Get(from)
	if err == nil && current.Prefs == canonical {
		response := "prefs " + canonical
		h.memoPut(from, "p", canonical, response)
		return response
	}
	if !h.limiter.allowLink(from, h.Now()) {
		return h.limited(from, "err ratelimit")
	}
	if err := h.Store.SetPrefs(from, canonical); err != nil {
		return "err db"
	}
	h.memo.clear(from)
	h.public.clear(from)
	response := "prefs " + canonical
	h.memoPut(from, "p", canonical, response)
	return response
}
