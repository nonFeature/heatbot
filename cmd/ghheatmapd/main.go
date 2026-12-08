// Инлайн-бот для привязки внешних сервисов к Telegram и синхронизации настроек heatmap.
package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/nonFeature/heatbot/internal/bot"
	"github.com/nonFeature/heatbot/internal/config"
	"github.com/nonFeature/heatbot/internal/githubapi"
	"github.com/nonFeature/heatbot/internal/inline"
	"github.com/nonFeature/heatbot/internal/stats"
	"github.com/nonFeature/heatbot/internal/store"
	"github.com/nonFeature/heatbot/internal/wakatime"
)

const (
	cleanupInterval      = 10 * time.Minute
	cacheCleanupInterval = time.Minute
)

func main() {
	log := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	cfg, err := config.Load()
	if err != nil {
		log.Error("config", "err", err)
		os.Exit(1)
	}
	log.Info("config", "env_file", cfg.EnvFile, "env_keys", cfg.EnvKeys, "db", cfg.DBPath, "oauth", cfg.ClientID != "")
	if cfg.DBPepper == "" {
		log.Error("DB_PEPPER is required (generate with: openssl rand -hex 32)")
		os.Exit(1)
	}

	st, err := store.Open(cfg.DBPath, cfg.DBPepper)
	if err != nil {
		log.Error("open db", "err", err)
		os.Exit(1)
	}
	defer st.Close()

	gh := githubapi.New()
	handler := inline.New(st, gh, cfg.ClientID, inline.RateConfig{
		LookupPerMin:       cfg.LookupPerMin,
		SelfLookupPerMin:   cfg.SelfLookupPerMin,
		UniqueLookupPerDay: cfg.UniqueLookupPerDay,
		LinkPerMin:         cfg.LinkPerMin,
		SilentBanAfter:     cfg.SilentBanAfter,
		SilentBanWindowSec: cfg.SilentBanWindowSec,
		SilentBanSec:       cfg.SilentBanSec,
	})
	handler.Wakatime = wakatime.New()
	handler.Log = log
	b, err := bot.New(cfg, handler, log)
	if err != nil {
		log.Error("bot init", "err", err)
		os.Exit(1)
	}
	if cfg.ClientID == "" {
		log.Warn("GITHUB_CLIENT_ID is empty: linking answers err disabled")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	session, statsPath, statsErr := stats.Start(cfg.StatsDir, time.Now())
	if statsErr != nil {
		log.Warn("stats session unavailable", "err", statsErr)
	} else {
		log.Info("stats session started", "file", statsPath)
	}

	var cleanupWG sync.WaitGroup
	runStats := func() {
		rows := b.TakeStats()
		if len(rows) == 0 {
			return
		}
		if session != nil {
			if err := session.Snapshot(time.Now(), rows); err != nil {
				log.Warn("write stats snapshot", "err", err)
			}
		}
		for _, row := range rows {
			log.Info("stats", "cmd", row.Command, "outcome", row.Outcome, "count", row.Count, "total_ms", row.TotalMS)
		}
	}
	cleanupWG.Add(1)
	go func() {
		defer cleanupWG.Done()
		runCleanup := func() {
			if n, err := st.CleanupExpired(time.Now().Unix()); err != nil {
				log.Warn("cleanup expired", "err", err)
			} else if n > 0 {
				log.Info("cleanup expired", "deleted", n)
			}
		}
		runCleanup()
		handler.CleanupCaches(time.Now())
		ticker := time.NewTicker(cleanupInterval)
		defer ticker.Stop()
		cacheTicker := time.NewTicker(cacheCleanupInterval)
		defer cacheTicker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				runCleanup()
				runStats()
			case now := <-cacheTicker.C:
				handler.CleanupCaches(now)
			}
		}
	}()

	err = b.Run(ctx)
	stop()
	cleanupWG.Wait()
	finalRows := b.TakeStats()
	profiles, profileErr := st.ProfileCount()
	if profileErr != nil {
		log.Warn("count profiles", "err", profileErr)
		profiles = 0
	}
	if session != nil {
		if err := session.Close(time.Now(), finalRows, profiles); err != nil {
			log.Warn("close stats session", "err", err)
		}
	}
	log.Info("stats", "profiles", profiles)
	for _, row := range finalRows {
		log.Info("stats", "cmd", row.Command, "outcome", row.Outcome, "count", row.Count, "total_ms", row.TotalMS)
	}
	if err != nil && !errors.Is(err, context.Canceled) {
		log.Error("bot", "err", err)
		os.Exit(1)
	}
	log.Info("stopped")
}
