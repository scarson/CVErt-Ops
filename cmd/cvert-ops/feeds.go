// ABOUTME: Loads the generic feeds a serve or worker process runs: selected vendor presets and feed files.
// ABOUTME: Registers each feed name with the ingest registry so the scheduler and admin API know it.
package main

import (
	"log/slog"

	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/feed/generic"
	"github.com/scarson/cvert-ops/internal/ingest"
)

// loadGenericFeeds resolves the presets named in CVERTOPS_FEED_PRESETS and the
// feed files in CVERTOPS_FEEDS_DIR, registers them, and returns them. A config
// that is invalid, names an unknown preset or repeats a feed name is logged
// and skipped; the others still run.
func loadGenericFeeds(cfg *config.Config) []generic.Config {
	if cfg.FeedsDir == "" && len(cfg.FeedPresets) == 0 {
		return nil
	}
	configs, errs := generic.ResolveFeeds(cfg.FeedsDir, cfg.FeedPresets)
	for _, e := range errs {
		slog.Warn("invalid feed config", "error", e)
	}
	for _, gc := range configs {
		ingest.RegisterFeed(gc.Name)
	}
	slog.Info("loaded generic feed configs", "count", len(configs), "dir", cfg.FeedsDir, "presets", cfg.FeedPresets)
	return configs
}
