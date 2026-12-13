// Package inline — вся логика бота: строковые запросы и строковые ответы.
// Ни HTTP, ни токенов: бот только пишет пары Telegram↔GitHub/WakaTime и читает их.
package inline

import (
	"context"
	"errors"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nonFeature/heatbot/internal/oauthbridge"
	"github.com/nonFeature/heatbot/internal/store"
)

const (
	maxRateEntries   = 10_000
	maxMemoEntries   = 10_000
	maxAbuseEntries  = 10_000
	publicMemoTTL    = 5 * time.Second
	ownerLockStripes = 256
)

const SilentTimeout = "\x00silent_timeout"

type RateConfig struct {
	LookupPerMin       int
	SelfLookupPerMin   int
	UniqueLookupPerDay int
	LinkPerMin         int
	OAuthBridgePerDay  int
	SilentBanAfter     int
	SilentBanWindowSec int
	SilentBanSec       int
}

var loginRe = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$`)

// OAuthBridge is the bot-only transport to the public callback Worker.
type OAuthBridge interface {
	Start(ctx context.Context, ownerKey, provider string) (string, error)
	Result(ctx context.Context, ownerKey string) (OAuthResult, error)
	Acknowledge(ctx context.Context, ownerKey, flowID string) error
	Cancel(ctx context.Context, ownerKey, provider string) error
}

type OAuthResult = oauthbridge.Result

var (
	ErrOAuthBridgeBusy        = oauthbridge.ErrBusy
	ErrOAuthBridgeDisabled    = oauthbridge.ErrDisabled
	ErrOAuthBridgeRateLimited = oauthbridge.ErrRateLimited
	errOAuthBudgetExhausted   = errors.New("local OAuth bridge budget exhausted")
	errOAuthBridgeDB          = errors.New("oauth bridge budget database failure")
)

var wakaUUIDRe = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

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

func (rl *rateLimiter) allowLookup(ctx context.Context, from, target int64, now time.Time) bool {
	if rl.limits.LookupPerMin == 0 && rl.limits.UniqueLookupPerDay == 0 {
		return true
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	u := rl.entryLocked(from, now)
	if rl.limits.LookupPerMin > 0 && u.minLookups >= rl.limits.LookupPerMin {
		traceLimit(ctx, "lookup_minute")
		return false
	}
	if rl.limits.UniqueLookupPerDay > 0 {
		if _, seen := u.dayTargets[target]; !seen {
			if len(u.dayTargets) >= rl.limits.UniqueLookupPerDay {
				traceLimit(ctx, "unique_day")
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
	limit    string
	expires  time.Time
}

type mutationMemo struct {
	mu    sync.Mutex
	items map[mutationMemoKey]mutationMemoEntry
}

const mutationMemoTTL = 5 * time.Second

func (m *mutationMemo) get(ctx context.Context, key mutationMemoKey, now time.Time) (string, bool) {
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
	traceLimit(ctx, entry.limit)
	return entry.response, true
}

func (m *mutationMemo) put(ctx context.Context, key mutationMemoKey, response string, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.items == nil {
		m.items = make(map[mutationMemoKey]mutationMemoEntry)
	}
	if _, exists := m.items[key]; !exists && len(m.items) >= maxMemoEntries {
		m.makeRoomLocked(now)
	}
	entry := mutationMemoEntry{response: response, expires: now.Add(mutationMemoTTL)}
	if t := requestTrace(ctx); t != nil {
		entry.limit = t.Limit
	}
	m.items[key] = entry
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
	Store   *store.Store
	Bridge  OAuthBridge
	Now     func() time.Time
	Log     *slog.Logger
	limiter rateLimiter
	memo    mutationMemo
	public  publicMemo
	owners  [ownerLockStripes]sync.Mutex
	lookups sync.Map // Telegram owner -> *selfLookup, only while in flight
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

// ownerLock serializes an owner's OAuth lifecycle without an unbounded lock map.
func (h *Handler) ownerLock(from int64) *sync.Mutex {
	return &h.owners[uint64(from)%uint64(len(h.owners))]
}

func (h *Handler) memoGet(ctx context.Context, from int64, op, arg string) (string, bool) {
	return h.memo.get(ctx, mutationMemoKey{from: from, op: op, arg: arg}, h.now())
}

func (h *Handler) memoPut(ctx context.Context, from int64, op, arg, response string) {
	h.memo.put(ctx, mutationMemoKey{from: from, op: op, arg: arg}, response, h.now())
}

func New(st *store.Store, limits RateConfig) *Handler {
	return &Handler{Store: st, Now: time.Now, limiter: rateLimiter{limits: limits}}
}

// CleanupCaches frees expired in-memory entries without touching stored profiles.
func (h *Handler) CleanupCaches(now time.Time) {
	if h == nil {
		return
	}
	if h.Store != nil {
		if err := h.Store.CleanupOAuthActivity(now); err != nil && h.Log != nil {
			h.Log.Warn("oauth activity cleanup failed", "err", err)
		}
		if err := h.Store.CleanupOAuthBridgeBudget(now); err != nil && h.Log != nil {
			h.Log.Warn("oauth bridge budget cleanup failed", "err", err)
		}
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

// reserveOAuthBridge must succeed before each outbound call, including ack and
// cancellation of owners without a local profile. A reservation is never refunded.
func (h *Handler) reserveOAuthBridge(from int64) error {
	if h.limiter.limits.OAuthBridgePerDay <= 0 {
		return errOAuthBudgetExhausted
	}
	allowed, err := h.Store.ReserveOAuthBridgeRequest(from, h.limiter.limits.OAuthBridgePerDay, h.now())
	if err != nil {
		if h.Log != nil {
			h.Log.Error("oauth bridge budget reservation failed", "err", err)
		}
		return errOAuthBridgeDB
	}
	if !allowed {
		return errOAuthBudgetExhausted
	}
	return nil
}

// oauthBudgetResponse applies the same abuse behavior to local and Worker limits.
func (h *Handler) oauthBudgetResponse(ctx context.Context, from int64, err error) string {
	switch {
	case errors.Is(err, errOAuthBridgeDB):
		return "err db"
	case errors.Is(err, errOAuthBudgetExhausted):
		traceLimit(ctx, "bridge_day")
		return h.limited(from, "err ratelimit")
	case errors.Is(err, oauthbridge.ErrRateLimited):
		traceLimit(ctx, "worker")
		return h.limited(from, "err ratelimit")
	default:
		return ""
	}
}

func (h *Handler) acknowledgeOAuthBridge(ctx context.Context, from int64, flowID string) error {
	if err := h.reserveOAuthBridge(from); err != nil {
		return err
	}
	traceBridge(ctx, "ack")
	if err := h.Bridge.Acknowledge(ctx, h.Store.OAuthOwnerKey(from), flowID); err != nil {
		return err
	}
	if err := h.Store.ClearOAuthActivity(from, ""); err != nil {
		return errOAuthBridgeDB
	}
	return nil
}

func (h *Handler) cancelOAuthBridge(ctx context.Context, from int64, provider string) string {
	active, err := h.Store.OAuthActive(from, provider, h.now())
	if err != nil {
		return "err db"
	}
	if !active {
		return ""
	}
	if err := h.reserveOAuthBridge(from); err != nil {
		return h.oauthBudgetResponse(ctx, from, err)
	}
	traceBridge(ctx, "cancel")
	if err := h.Bridge.Cancel(ctx, h.Store.OAuthOwnerKey(from), provider); err != nil {
		if response := h.oauthBudgetResponse(ctx, from, err); response != "" {
			return response
		}
		return "err bridge"
	}
	if err := h.Store.ClearOAuthActivity(from, provider); err != nil {
		return "err db"
	}
	return ""
}

// Handle — точка входа: query из inline-запроса, from — автор запроса.
func (h *Handler) Handle(ctx context.Context, from int64, query string) string {
	fields := strings.Fields(query)
	if h.limiter.banned(from, h.now()) {
		traceLimit(ctx, "silent_ban")
		if len(fields) > 0 && strings.EqualFold(fields[0], "u") {
			lookupTarget(ctx, from, lookupArgument(fields, from))
		}
		return SilentTimeout
	}
	if len(fields) == 0 {
		// Пустой инлайн-запрос: никаких подсказок в списке, просто пустая выдача.
		return ""
	}
	switch strings.ToLower(fields[0]) {
	case "l":
		// Логин вернёт OAuth-приложение после подтверждения; хвост — nonce для inline-кеша.
		return h.Link(ctx, from)
	case "w":
		return h.LinkWakatimeOAuth(ctx, from)
	case "c":
		return h.cancelLink(ctx, from, "github")
	case "cw":
		return h.cancelLink(ctx, from, "wakatime")
	case "dw":
		return h.unlinkWakatime(ctx, from)
	case "u":
		// Без id — свой профиль: from уже есть. «u - <nonce>» — то же
		// самое, но с хвостом против кеша; прочерк не спутать с id.
		return h.LookupAll(ctx, from, lookupArgument(fields, from))
	case "d":
		return h.unlink(ctx, from)
	case "p":
		if len(fields) < 2 {
			return "err prefs"
		}
		return h.setPrefs(ctx, from, fields[1])
	default:
		// Неизвестный запрос — тоже тишина: никаких подсказок в выдаче.
		return ""
	}
}

// Link — «l»: callback URL для автора запроса.
// Логин всегда проверяется у GitHub, а не берётся из inline-запроса.
func (h *Handler) Link(ctx context.Context, from int64) string {
	lock := h.ownerLock(from)
	lock.Lock()
	defer lock.Unlock()
	if response, ok := h.memoGet(ctx, from, "l", ""); ok {
		return response
	}
	if h.Bridge == nil {
		return "err disabled"
	}
	current, currentErr := h.Store.Get(from)
	if currentErr != nil && !errors.Is(currentErr, store.ErrNotFound) {
		return "err db"
	}
	if currentErr == nil && current.Verified() {
		return "err already"
	}
	if !h.limiter.allowLink(from, h.Now()) {
		traceLimit(ctx, "link_minute")
		return h.limited(from, "err ratelimit")
	}
	response := h.startOAuthBridge(ctx, from, "github")
	h.memoPut(ctx, from, "l", "", response)
	return response
}

func (h *Handler) LinkWakatimeOAuth(ctx context.Context, from int64) string {
	lock := h.ownerLock(from)
	lock.Lock()
	defer lock.Unlock()
	current, err := h.Store.Get(from)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return "err db"
	}
	if err == nil && current.WakatimeID != "" {
		return "err already"
	}
	if h.Bridge == nil {
		return "err disabled"
	}
	if response, ok := h.memoGet(ctx, from, "w", ""); ok {
		return response
	}
	if !h.limiter.allowLink(from, h.Now()) {
		traceLimit(ctx, "link_minute")
		return h.limited(from, "err ratelimit")
	}
	response := h.startOAuthBridge(ctx, from, "wakatime")
	h.memoPut(ctx, from, "w", "", response)
	return response
}

func (h *Handler) startOAuthBridge(ctx context.Context, from int64, provider string) string {
	if err := h.reserveOAuthBridge(from); err != nil {
		return h.oauthBudgetResponse(ctx, from, err)
	}
	traceBridge(ctx, "start")
	authorizationURL, err := h.Bridge.Start(ctx, h.Store.OAuthOwnerKey(from), provider)
	if err != nil {
		if response := h.oauthBudgetResponse(ctx, from, err); response != "" {
			return response
		}
		switch {
		case errors.Is(err, ErrOAuthBridgeBusy):
			return "err busy"
		case errors.Is(err, ErrOAuthBridgeDisabled):
			return "err disabled"
		default:
			if h.Log != nil {
				h.Log.Warn("oauth bridge start failed", "provider", provider, "err", err)
			}
			if provider == "github" {
				return "err github"
			}
			return "err wakatime"
		}
	}
	if !oauthbridge.ValidAuthorizationURL(provider, authorizationURL) {
		if h.Log != nil {
			h.Log.Error("oauth bridge returned invalid authorization URL", "provider", provider)
		}
		return "err oauth"
	}
	// Never hand out a URL unless a later self lookup can resume this flow.
	if err := h.Store.MarkOAuthActive(from, provider, h.now()); err != nil {
		return "err db"
	}
	h.memo.clear(from)
	return "auth " + authorizationURL
}

func lookupArgument(fields []string, from int64) string {
	if len(fields) > 1 && fields[1] != "-" {
		return fields[1]
	}
	return strconv.FormatInt(from, 10)
}

func lookupTarget(ctx context.Context, from int64, raw string) (int64, error) {
	id, err := strconv.ParseInt(strings.TrimPrefix(raw, "@"), 10, 64)
	switch {
	case err != nil || id <= 0:
		traceScope(ctx, "invalid")
	case id == from:
		traceScope(ctx, "self")
	default:
		traceScope(ctx, "public")
	}
	return id, err
}

// LookupAll — «u [tg_id]»: профиль и результат callback для автора запроса.
func (h *Handler) LookupAll(ctx context.Context, from int64, raw string) string {
	id, err := lookupTarget(ctx, from, raw)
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
			traceLimit(ctx, "self_minute")
			return h.limited(from, "err ratelimit")
		}
		return h.lookupSelf(ctx, from)
	}
	if !h.limiter.allowLookup(ctx, from, id, h.Now()) {
		if h.limiter.violation(from, h.now()) {
			return SilentTimeout
		}
		return "none"
	}
	if response, ok := h.public.get(id, h.now()); ok {
		return response
	}
	user, err := h.Store.GetPublic(id)
	if err != nil {
		return "none"
	}
	response := profileInfo(user)
	h.public.put(id, response, h.now())
	return response
}

type selfLookup struct {
	done     chan struct{}
	response string
	limit    string
}

// Only overlapping reads share work. Never cache a pending result across polls.
func (h *Handler) lookupSelf(ctx context.Context, from int64) string {
	call := &selfLookup{done: make(chan struct{}), response: "err bridge"}
	if existing, loaded := h.lookups.LoadOrStore(from, call); loaded {
		traceCoalesced(ctx)
		pending := existing.(*selfLookup)
		select {
		case <-pending.done:
			traceLimit(ctx, pending.limit)
			return pending.response
		case <-ctx.Done():
			return "err bridge"
		}
	}
	lock := h.ownerLock(from)
	lock.Lock()
	defer lock.Unlock()
	defer func() {
		if t := requestTrace(ctx); t != nil {
			call.limit = t.Limit
		}
		h.lookups.Delete(from)
		close(call.done)
	}()
	call.response = h.readSelf(ctx, from)
	return call.response
}

func (h *Handler) readSelf(ctx context.Context, from int64) string {
	if ctx.Err() != nil {
		return "err bridge"
	}
	if h.Bridge != nil {
		active, err := h.Store.OAuthActive(from, "", h.now())
		if err != nil {
			return "err db"
		}
		if active {
			answer, completed, handled := h.advanceOAuthBridge(ctx, from)
			if handled && !completed {
				return answer
			}
		}
	}
	user, err := h.Store.Get(from)
	if errors.Is(err, store.ErrNotFound) {
		return "none"
	}
	if err != nil {
		return "err db"
	}
	return profileInfo(user)
}

func profileInfo(user store.User) string {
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
	return formatInfo(login, waka, prefs)
}

func (h *Handler) advanceOAuthBridge(ctx context.Context, from int64) (answer string, completed, handled bool) {
	if err := h.reserveOAuthBridge(from); err != nil {
		return h.oauthBudgetResponse(ctx, from, err), false, true
	}
	ownerKey := h.Store.OAuthOwnerKey(from)
	traceBridge(ctx, "result")
	result, err := h.Bridge.Result(ctx, ownerKey)
	if err != nil {
		if response := h.oauthBudgetResponse(ctx, from, err); response != "" {
			return response, false, true
		}
		if h.Log != nil {
			h.Log.Warn("oauth bridge result failed", "err", err)
		}
		return "err bridge", false, true
	}
	switch result.Status {
	case "idle":
		if err := h.Store.ClearOAuthActivity(from, ""); err != nil {
			return "err db", false, true
		}
		h.memo.clear(from)
		return "", false, false
	case "pending":
		return "pending", false, true
	case "error":
		h.memo.clear(from)
		if response := h.oauthBudgetResponse(ctx, from, h.acknowledgeOAuthBridge(ctx, from, result.FlowID)); response != "" {
			return response, false, true
		}
		switch result.Error {
		case "expired":
			return "err expired", false, true
		case "denied":
			return "err denied", false, true
		case "provider":
			if result.Provider == "github" {
				return "err github", false, true
			}
			return "err wakatime", false, true
		default:
			return "err oauth", false, true
		}
	case "complete":
		h.memo.clear(from)
		switch result.Provider {
		case "github":
			login := result.Identity
			if !loginRe.MatchString(login) {
				if response := h.oauthBudgetResponse(ctx, from, h.acknowledgeOAuthBridge(ctx, from, result.FlowID)); response != "" {
					return response, false, true
				}
				return "err github", false, true
			}
			if err := h.Store.ActivateOAuth(from, login); err != nil {
				return "err db", false, true
			}
		case "wakatime":
			id := result.Identity
			if !wakaUUIDRe.MatchString(id) {
				if response := h.oauthBudgetResponse(ctx, from, h.acknowledgeOAuthBridge(ctx, from, result.FlowID)); response != "" {
					return response, false, true
				}
				return "err wakatime", false, true
			}
			if err := h.Store.SetWakatime(from, id); err != nil {
				return "err db", false, true
			}
		default:
			if response := h.oauthBudgetResponse(ctx, from, h.acknowledgeOAuthBridge(ctx, from, result.FlowID)); response != "" {
				return response, false, true
			}
			return "err oauth", false, true
		}
		h.memo.clear(from)
		h.public.clear(from)
		if err := h.acknowledgeOAuthBridge(ctx, from, result.FlowID); err != nil {
			// The identity is already persisted. Do not discard it or acknowledge
			// without a reservation; retrying the matching completion is safe.
			if response := h.oauthBudgetResponse(ctx, from, err); response != "" {
				return response, false, true
			}
			if h.Log != nil {
				h.Log.Warn("oauth bridge acknowledgement failed", "err", err)
			}
		}
		return "", true, true
	default:
		return "err oauth", false, true
	}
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

// «c» и «cw» отменяют только OAuth. Если «u» уже сохранил привязку,
// возвращаем её клиенту, даже если ответ на «u» ещё в пути.
func (h *Handler) cancelLink(ctx context.Context, from int64, provider string) string {
	lock := h.ownerLock(from)
	lock.Lock()
	defer lock.Unlock()
	if h.Bridge == nil {
		return "err disabled"
	}
	if response, ok := h.memoGet(ctx, from, "cancel", provider); ok {
		return response
	}
	user, err := h.Store.Get(from)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return "err db"
	}
	if provider == "github" && user.Verified() && user.Login != "" {
		return formatInfo(user.Login, "", "")
	}
	if provider == "wakatime" && user.WakatimeID != "" {
		return formatInfo("", user.WakatimeID, "")
	}
	if response := h.cancelOAuthBridge(ctx, from, provider); response != "" {
		return response
	}
	h.memo.clear(from)
	h.memoPut(ctx, from, "cancel", provider, "cancelled")
	return "cancelled"
}

// Unlink — «d»: снимает GitHub, WakaTime не трогает.
func (h *Handler) Unlink(from int64) string {
	return h.unlink(context.Background(), from)
}

func (h *Handler) unlink(ctx context.Context, from int64) string {
	lock := h.ownerLock(from)
	lock.Lock()
	defer lock.Unlock()
	if response, ok := h.memoGet(ctx, from, "d", ""); ok {
		return response
	}
	current, err := h.Store.Get(from)
	if errors.Is(err, store.ErrNotFound) || (err == nil && current.Login == "") {
		if h.Bridge != nil {
			if response := h.cancelOAuthBridge(ctx, from, "github"); response != "" {
				return response
			}
			h.memo.clear(from)
		}
		response := "err none"
		h.memoPut(ctx, from, "d", "", response)
		return response
	}
	if err != nil {
		return "err db"
	}
	if !h.limiter.allowLink(from, h.Now()) {
		traceLimit(ctx, "link_minute")
		return h.limited(from, "err ratelimit")
	}
	if h.Bridge != nil {
		if response := h.cancelOAuthBridge(ctx, from, "github"); response != "" {
			return response
		}
	}
	if err := h.Store.UnlinkGitHub(from); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			response := "err none"
			h.memoPut(ctx, from, "d", "", response)
			return response
		}
		return "err none"
	}
	h.memo.clear(from)
	h.public.clear(from)
	h.memoPut(ctx, from, "d", "", "deleted")
	return "deleted"
}

// UnlinkWakatime — «dw»: снимает WakaTime, GitHub не трогает.
func (h *Handler) UnlinkWakatime(from int64) string {
	return h.unlinkWakatime(context.Background(), from)
}

func (h *Handler) unlinkWakatime(ctx context.Context, from int64) string {
	lock := h.ownerLock(from)
	lock.Lock()
	defer lock.Unlock()
	if response, ok := h.memoGet(ctx, from, "dw", ""); ok {
		return response
	}
	current, err := h.Store.Get(from)
	if errors.Is(err, store.ErrNotFound) || (err == nil && current.WakatimeID == "") {
		if h.Bridge != nil {
			if response := h.cancelOAuthBridge(ctx, from, "wakatime"); response != "" {
				return response
			}
			h.memo.clear(from)
		}
		response := "err none"
		h.memoPut(ctx, from, "dw", "", response)
		return response
	}
	if err != nil {
		return "err db"
	}
	if !h.limiter.allowLink(from, h.Now()) {
		traceLimit(ctx, "link_minute")
		return h.limited(from, "err ratelimit")
	}
	if h.Bridge != nil {
		if response := h.cancelOAuthBridge(ctx, from, "wakatime"); response != "" {
			return response
		}
	}
	if err := h.Store.UnlinkWakatime(from); err != nil {
		return "err none"
	}
	h.memo.clear(from)
	h.public.clear(from)
	h.memoPut(ctx, from, "dw", "", "deleted")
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
	return h.setPrefs(context.Background(), from, raw)
}

func (h *Handler) setPrefs(ctx context.Context, from int64, raw string) string {
	if from <= 0 {
		return "err id"
	}
	if strings.TrimSpace(raw) == "-" {
		if response, ok := h.memoGet(ctx, from, "p", "-"); ok {
			return response
		}
		current, err := h.Store.Get(from)
		if errors.Is(err, store.ErrNotFound) || (err == nil && current.Prefs == "") {
			response := "prefs -"
			h.memoPut(ctx, from, "p", "-", response)
			return response
		}
		if !h.limiter.allowLink(from, h.Now()) {
			traceLimit(ctx, "link_minute")
			return "err ratelimit"
		}
		if err := h.Store.SetPrefs(from, ""); err != nil {
			return "err db"
		}
		h.memo.clear(from)
		h.public.clear(from)
		response := "prefs -"
		h.memoPut(ctx, from, "p", "-", response)
		return response
	}
	canonical, ok := normalizePrefs(raw)
	if !ok {
		return "err prefs"
	}
	if response, ok := h.memoGet(ctx, from, "p", canonical); ok {
		return response
	}
	current, err := h.Store.Get(from)
	if err == nil && current.Prefs == canonical {
		response := "prefs " + canonical
		h.memoPut(ctx, from, "p", canonical, response)
		return response
	}
	if !h.limiter.allowLink(from, h.Now()) {
		traceLimit(ctx, "link_minute")
		return h.limited(from, "err ratelimit")
	}
	if err := h.Store.SetPrefs(from, canonical); err != nil {
		return "err db"
	}
	h.memo.clear(from)
	h.public.clear(from)
	response := "prefs " + canonical
	h.memoPut(ctx, from, "p", canonical, response)
	return response
}
