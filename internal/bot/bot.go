package bot

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/mymmrac/telego"
	"github.com/mymmrac/telego/telegoapi"

	"github.com/tecxz5/gh-heatmap-backend/internal/config"
	"github.com/tecxz5/gh-heatmap-backend/internal/inline"
	"github.com/tecxz5/gh-heatmap-backend/internal/stats"
)

const (
	longPollTimeoutSec = 15
	httpClientTimeout  = 30 * time.Second
	queryTimeout       = 12 * time.Second
	maxInlineWorkers   = 16
	getMeMaxBackoff    = 30 * time.Second
)

type queryHandler interface {
	Handle(ctx context.Context, from int64, query string) string
}

// Bot — только инлайн-режим: ответ на запрос, без чатов и команд.
type Bot struct {
	api      *telego.Bot
	h        queryHandler
	log      *slog.Logger
	scrubber *strings.Replacer
	stats    *stats.Collector
}

type slogTelegoLogger struct {
	log      *slog.Logger
	scrubber *strings.Replacer
}

func (l slogTelegoLogger) Debugf(format string, args ...any) {
	l.log.Debug(l.scrubber.Replace(fmt.Sprintf(format, args...)))
}

func (l slogTelegoLogger) Errorf(format string, args ...any) {
	l.log.Error(l.scrubber.Replace(fmt.Sprintf(format, args...)))
}

func newHTTPClient() *http.Client {
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 25 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	return &http.Client{
		Timeout:   httpClientTimeout,
		Transport: transport,
	}
}

func New(cfg *config.Config, h queryHandler, log *slog.Logger, extraOpts ...telego.BotOption) (*Bot, error) {
	scrubber := strings.NewReplacer(cfg.Token, "<token>")
	opts := []telego.BotOption{
		telego.WithHTTPClient(newHTTPClient()),
		telego.WithLogger(slogTelegoLogger{log: log, scrubber: scrubber}),
	}
	opts = append(opts, extraOpts...)
	api, err := telego.NewBot(cfg.Token, opts...)
	if err != nil {
		return nil, err
	}
	return &Bot{api: api, h: h, log: log, scrubber: scrubber, stats: stats.New()}, nil
}

func (b *Bot) TakeStats() []stats.Row {
	if b == nil || b.stats == nil {
		return nil
	}
	return b.stats.Take()
}

func (b *Bot) sanitizeErr(err error) string {
	if err == nil {
		return ""
	}
	if b.scrubber == nil {
		return err.Error()
	}
	return b.scrubber.Replace(err.Error())
}

func (b *Bot) getMeWithRetry(ctx context.Context) (*telego.BotFullInfo, error) {
	backoff := time.Second
	for {
		reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		me, err := b.api.GetMe(reqCtx)
		cancel()
		if err == nil {
			return me, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var apiErr *telegoapi.Error
		if errors.As(err, &apiErr) && (apiErr.ErrorCode == http.StatusUnauthorized || apiErr.ErrorCode == http.StatusNotFound) {
			return nil, fmt.Errorf("getMe: %w", err)
		}

		wait := backoff
		if errors.As(err, &apiErr) && apiErr.Parameters != nil && apiErr.Parameters.RetryAfter > 0 {
			wait = time.Duration(apiErr.Parameters.RetryAfter) * time.Second
		} else {
			backoff *= 2
			if backoff > getMeMaxBackoff {
				backoff = getMeMaxBackoff
			}
		}

		b.log.Warn("getMe failed, retrying", "wait", wait, "err", b.sanitizeErr(err))
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

func (b *Bot) Run(ctx context.Context) error {
	me, err := b.getMeWithRetry(ctx)
	if err != nil {
		return err
	}
	b.log.Info("bot started", "username", me.Username)

	updates, err := b.api.UpdatesViaLongPolling(ctx, &telego.GetUpdatesParams{
		Timeout:        longPollTimeoutSec,
		AllowedUpdates: []string{"inline_query"},
	})
	if err != nil {
		return fmt.Errorf("long polling: %w", err)
	}

	sem := make(chan struct{}, maxInlineWorkers)
	var wg sync.WaitGroup
	defer wg.Wait()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case update, ok := <-updates:
			if !ok {
				return nil
			}
			if update.InlineQuery == nil {
				continue
			}
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return ctx.Err()
			}
			wg.Add(1)
			go func(q *telego.InlineQuery) {
				defer wg.Done()
				defer func() { <-sem }()
				defer func() {
					if r := recover(); r != nil {
						b.log.Error("inline panic", "panic", r, "stack", string(debug.Stack()))
					}
				}()
				qCtx, cancel := context.WithTimeout(ctx, queryTimeout)
				defer cancel()
				b.answer(qCtx, q)
			}(update.InlineQuery)
		}
	}
}

func isExpiredQueryErr(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(err.Error(), "query is too old")
}

func (b *Bot) answer(ctx context.Context, q *telego.InlineQuery) {
	started := time.Now()
	cmd := commandTag(q.Query)
	text := b.h.Handle(ctx, q.From.ID, q.Query)
	ms := time.Since(started).Milliseconds()
	if text == inline.SilentTimeout {
		b.stats.Observe(cmd, "silent_timeout", ms)
		b.log.Info("inline", "cmd", cmd, "outcome", "silent_timeout", "ms", ms)
		return
	}
	if text == "" {
		b.stats.Observe(cmd, "empty", ms)
		// Пустое поле: отвечаем пустой выдачей, без карточки-подсказки.
		b.log.Info("inline", "cmd", cmd, "outcome", "empty", "ms", ms)
		if err := b.api.AnswerInlineQuery(ctx, &telego.AnswerInlineQueryParams{
			InlineQueryID: q.ID,
			CacheTime:     0,
			IsPersonal:    true,
			Results:       []telego.InlineQueryResult{},
		}); err != nil {
			b.logAnswerErr(ctx, err)
		}
		return
	}
	outcome := answerOutcome(text)
	b.stats.Observe(cmd, outcome, ms)
	b.log.Info("inline", "cmd", cmd, "outcome", outcome, "ms", ms)

	params := &telego.AnswerInlineQueryParams{
		InlineQueryID: q.ID,
		CacheTime:     0,
		IsPersonal:    true,
		Results: []telego.InlineQueryResult{&telego.InlineQueryResultArticle{
			Type:  "article",
			ID:    "r",
			Title: "gh-heatmap",
			InputMessageContent: &telego.InputTextMessageContent{
				MessageText: text,
			},
		}},
	}
	if err := b.api.AnswerInlineQuery(ctx, params); err != nil {
		b.logAnswerErr(ctx, err)
	}
}

func commandTag(query string) string {
	fields := strings.Fields(strings.TrimSpace(query))
	if len(fields) == 0 {
		return "empty"
	}
	switch strings.ToLower(fields[0]) {
	case "l":
		return "l"
	case "w":
		return "w"
	case "dw":
		return "dw"
	case "u":
		return "u"
	case "d":
		return "d"
	case "p":
		return "p"
	default:
		return "unknown"
	}
}

func answerOutcome(text string) string {
	fields := strings.Fields(text)
	if len(fields) == 0 {
		return "empty"
	}
	if fields[0] == "err" && len(fields) > 1 {
		return "err:" + fields[1]
	}
	return fields[0]
}

func (b *Bot) logAnswerErr(ctx context.Context, err error) {
	switch {
	case ctx.Err() != nil && errors.Is(err, context.Canceled):
		b.log.Debug("answer inline canceled", "err", b.sanitizeErr(err))
	case isExpiredQueryErr(err):
		b.log.Debug("answer inline expired", "err", b.sanitizeErr(err))
	default:
		b.log.Warn("answer inline", "err", b.sanitizeErr(err))
	}
}
