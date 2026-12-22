// ABOUTME: Scheduled retention cleanup job that deletes old data per §21.
// ABOUTME: Runs as a job_queue entry with bounded-batch deletes per table.
package retention

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/tier"
)

// The retention cleanup job: its queue, the lock key that keeps it to one job at a time,
// and the time from a completed run to the next.
const (
	JobQueue    = "retention_cleanup"
	JobLockKey  = "cleanup:retention"
	JobInterval = 24 * time.Hour
)

// Config holds retention runner parameters.
type Config struct {
	Enabled           bool
	BatchSize         int
	MaxRuntimeSeconds int
	// Per-table retention windows (global tables). In every window of this struct a
	// negative value keeps the table's rows for ever; config.Load refuses 0.
	RawPayloadDays     int
	FeedFetchLogDays   int
	JobQueueHours      int
	AILogDays          int
	SecurityEventsDays int
	// WatchlistItemsDays is how long a soft-deleted watchlist item is kept before
	// it is purged. Positive values below minWatchlistItemsDays are raised to it.
	WatchlistItemsDays int
	// Per-table retention windows (tier-gated tables — fallback defaults).
	AlertEventsDays int
	NotifDelivDays  int
	AuditLogDays    int
}

// Runner executes bounded-batch retention cleanup across all tables.
type Runner struct {
	store *store.Store
	cfg   Config
	log   *slog.Logger
	now   func() time.Time
}

// NewRunner creates a retention runner.
func NewRunner(s *store.Store, cfg Config, log *slog.Logger) *Runner {
	return &Runner{
		store: s,
		cfg:   cfg,
		log:   log,
		now:   time.Now,
	}
}

// Run executes retention cleanup across all tables. Errors per table are logged
// but don't stop the run. A run that gets to the end, errors and an exceeded max runtime
// included, is recorded as completed, which puts the next one JobInterval later. Returns
// an error, with no run recorded, when the context is cancelled, the database's time or
// the orgs cannot be read, or the run cannot be recorded.
func (r *Runner) Run(ctx context.Context) error {
	if !r.cfg.Enabled {
		r.log.Info("retention cleanup disabled, skipping")
		return nil
	}

	// The ages of rows are counted back from the database server's clock, which stamps most
	// of them. A host whose own clock is ahead would delete rows that are too young.
	start, err := r.store.DatabaseTime(ctx)
	if err != nil {
		return fmt.Errorf("retention cleanup: %w", err)
	}
	runStart := r.now()
	deadline := runStart.Add(time.Duration(r.cfg.MaxRuntimeSeconds) * time.Second)
	r.log.Info("retention cleanup started", "batch_size", r.cfg.BatchSize, "max_runtime_seconds", r.cfg.MaxRuntimeSeconds)

	// Global tables (no org filtering).
	r.cleanupWindow(ctx, "cve_raw_payloads", r.cfg.RawPayloadDays, day, start, deadline, func(ctx context.Context, cutoff time.Time, batch int) (int64, error) {
		return r.store.CleanupCveRawPayloads(ctx, cutoff, batch)
	})

	r.cleanupWindow(ctx, "feed_fetch_log", r.cfg.FeedFetchLogDays, day, start, deadline, func(ctx context.Context, cutoff time.Time, batch int) (int64, error) {
		return r.store.CleanupFeedFetchLog(ctx, cutoff, batch)
	})

	r.cleanupWindow(ctx, "job_queue", r.cfg.JobQueueHours, time.Hour, start, deadline, func(ctx context.Context, cutoff time.Time, batch int) (int64, error) {
		return r.store.CleanupJobQueue(ctx, cutoff, batch)
	})

	r.cleanupTable(ctx, "refresh_tokens", deadline, func(ctx context.Context, cutoff time.Time, batch int) (int64, error) {
		return r.store.CleanupRefreshTokens(ctx, cutoff, batch)
	}, start.Add(-60*time.Second)) // 60s retention margin past expiry, longer than the refresh grace window

	// A challenge is kept for a minute past its expiry: a request reads the clock before
	// it consumes its challenge, so a challenge that was unexpired by the request's clock
	// can have expired by the time the request consumes it.
	r.cleanupTable(ctx, "dbsc_challenges", deadline, func(ctx context.Context, cutoff time.Time, batch int) (int64, error) {
		return r.store.CleanupDBSCChallenges(ctx, cutoff, batch)
	}, start.Add(-time.Minute))

	// Runs after the refresh_tokens cleanup: a session with a refresh token expiring at
	// or after the cutoff is kept, so the expired tokens must be gone first. An ended
	// session is kept for at least a day, and until its last refresh token expires
	// (logout retires tokens without shortening their expiry), so its end reason stays
	// available for investigation; its browser's refresh is answered with termination
	// meanwhile.
	r.cleanupTable(ctx, "browser_sessions", deadline, func(ctx context.Context, cutoff time.Time, batch int) (int64, error) {
		return r.store.CleanupBrowserSessions(ctx, cutoff, batch)
	}, start.Add(-24*time.Hour))

	r.cleanupWindow(ctx, "ai_request_log", r.cfg.AILogDays, day, start, deadline, func(ctx context.Context, cutoff time.Time, batch int) (int64, error) {
		return r.store.CleanupAIRequestLogBatch(ctx, cutoff, batch)
	})

	r.cleanupTable(ctx, "ai_cache", deadline, func(ctx context.Context, cutoff time.Time, batch int) (int64, error) {
		return r.store.CleanupAICacheBatch(ctx, cutoff, batch)
	}, start) // TTL-based — delete anything expired before now

	r.cleanupWindow(ctx, "ai_usage_counters", r.cfg.AILogDays, day, start, deadline, func(ctx context.Context, cutoff time.Time, batch int) (int64, error) {
		return r.store.CleanupAIUsageCounters(ctx, cutoff, batch)
	})

	r.cleanupWindow(ctx, "security_events", r.cfg.SecurityEventsDays, day, start, deadline, func(ctx context.Context, cutoff time.Time, batch int) (int64, error) {
		return r.store.CleanupSecurityEvents(ctx, cutoff, batch)
	})

	r.cleanupWindow(ctx, "watchlist_items", r.watchlistItemsDays(), day, start, deadline, func(ctx context.Context, cutoff time.Time, batch int) (int64, error) {
		return r.store.CleanupWatchlistItems(ctx, cutoff, batch)
	})

	// An expired token still counts toward the hourly limit on requests for one.
	r.cleanupTable(ctx, "password_reset_tokens", deadline, func(ctx context.Context, cutoff time.Time, batch int) (int64, error) {
		return r.store.CleanupPasswordResetTokens(ctx, cutoff, batch)
	}, start.Add(-24*time.Hour))
	r.cleanupTable(ctx, "email_verification_tokens", deadline, func(ctx context.Context, cutoff time.Time, batch int) (int64, error) {
		return r.store.CleanupEmailVerificationTokens(ctx, cutoff, batch)
	}, start.Add(-24*time.Hour))

	r.cleanupTable(ctx, "org_invitations", deadline, func(ctx context.Context, cutoff time.Time, batch int) (int64, error) {
		return r.store.CleanupOrgInvitations(ctx, cutoff, batch)
	}, start.AddDate(0, 0, -30))

	// Check for context cancellation between global and tier-gated phases.
	if err := ctx.Err(); err != nil {
		return err
	}

	// Tier-gated tables: group orgs by retention window, run per-group cleanup.
	if err := r.cleanupTierGated(ctx, deadline, start); err != nil {
		r.log.Error("tier-gated retention cleanup", "error", err)
		return fmt.Errorf("tier-gated cleanup: %w", err)
	}

	elapsed := r.now().Sub(runStart)
	r.log.Info("retention cleanup finished", "elapsed", elapsed)
	if err := ctx.Err(); err != nil {
		return err
	}
	return r.store.RecordSystemJobRun(ctx, JobQueue, start)
}

// minWatchlistItemsDays is the shortest time a soft-deleted watchlist item is kept.
// The batch and EPSS alert evaluators read CVE items removed since their cursor to
// resolve the removed CVEs' alert events. The EPSS evaluator runs daily and can hold
// its cursor for three runs, so the run that finally advances it reads items removed
// up to four days earlier. Seven days adds room for a missed daily run.
const minWatchlistItemsDays = 7

// watchlistItemsDays returns the configured watchlist item retention window, raised
// to minWatchlistItemsDays if it is shorter. A negative window (keep for ever) is
// returned as it is.
func (r *Runner) watchlistItemsDays() int {
	if r.cfg.WatchlistItemsDays >= 0 && r.cfg.WatchlistItemsDays < minWatchlistItemsDays {
		r.log.Warn("watchlist item retention window below minimum, using minimum",
			"configured_days", r.cfg.WatchlistItemsDays, "minimum_days", minWatchlistItemsDays)
		return minWatchlistItemsDays
	}
	return r.cfg.WatchlistItemsDays
}

// cleanupTierGated handles org-scoped tables with tier-configurable retention windows.
func (r *Runner) cleanupTierGated(ctx context.Context, deadline, start time.Time) error {
	orgs, err := r.store.ListAllOrgs(ctx)
	if err != nil {
		return err
	}

	// Group orgs by alert_events retention window.
	alertGroups := r.groupByRetentionDays(orgs, "retention_alert_events_days", r.cfg.AlertEventsDays)
	for days, orgIDs := range alertGroups {
		r.cleanupWindow(ctx, "alert_events", days, day, start, deadline, func(ctx context.Context, cutoff time.Time, batch int) (int64, error) {
			return r.store.CleanupAlertEvents(ctx, orgIDs, cutoff, batch)
		})
	}

	// Group orgs by notification_deliveries retention window.
	notifGroups := r.groupByRetentionDays(orgs, "retention_notification_deliveries_days", r.cfg.NotifDelivDays)
	for days, orgIDs := range notifGroups {
		r.cleanupWindow(ctx, "notification_deliveries", days, day, start, deadline, func(ctx context.Context, cutoff time.Time, batch int) (int64, error) {
			return r.store.CleanupNotificationDeliveries(ctx, orgIDs, cutoff, batch)
		})
	}

	// Group orgs by audit_log retention window.
	auditGroups := r.groupByRetentionDays(orgs, "retention_audit_log_days", r.cfg.AuditLogDays)
	for days, orgIDs := range auditGroups {
		r.cleanupWindow(ctx, "audit_log", days, day, start, deadline, func(ctx context.Context, cutoff time.Time, batch int) (int64, error) {
			return r.store.CleanupAuditLog(ctx, orgIDs, cutoff, batch)
		})
	}

	return nil
}

// groupByRetentionDays groups orgs by their effective retention window (days).
// The overrideName is checked in each org's tier_overrides; if absent, the tier
// resolver falls back to defaultDays for all tiers. An override of 0 would delete the
// org's whole history, so it is ignored. Orgs with a negative window keep their rows
// for ever and are in no group.
func (r *Runner) groupByRetentionDays(orgs []store.OrgTierRow, overrideName string, defaultDays int) map[int][]uuid.UUID {
	groups := make(map[int][]uuid.UUID)
	for _, org := range orgs {
		resolver := &tier.Resolver{Tier: org.Tier, Overrides: org.Overrides}
		days := resolver.IntLimit(overrideName, defaultDays, defaultDays, defaultDays)
		if days == 0 {
			r.log.Warn("retention override of 0 days ignored, using the instance's window",
				"org_id", org.ID, "override", overrideName, "window_days", defaultDays)
			days = defaultDays
		}
		if days < 0 {
			continue // unlimited retention — skip this org
		}
		groups[days] = append(groups[days], org.ID)
	}
	return groups
}

type cleanupFunc func(ctx context.Context, cutoff time.Time, batchSize int) (int64, error)

const day = 24 * time.Hour

// maxWindow is the longest retention window that deletes anything. No row is this old. A
// far longer window, set to mean "for ever", would overflow a time.Duration or a
// timestamp and put the cutoff in the future, which deletes every row.
const maxWindow = 100 * 365 * day

// cleanupWindow cleans a table that has a configured retention window, counted in units
// back from the run's start. A negative window and one longer than maxWindow keep every
// row.
func (r *Runner) cleanupWindow(ctx context.Context, table string, window int, unit time.Duration, start, deadline time.Time, fn cleanupFunc) {
	if window < 0 || window > int(maxWindow/unit) {
		return
	}
	r.cleanupTable(ctx, table, deadline, fn, start.Add(-time.Duration(window)*unit))
}

// cleanupTable runs bounded-batch deletes in a loop until 0 rows deleted or
// deadline reached. The cutoff parameter is passed through to fn.
func (r *Runner) cleanupTable(ctx context.Context, table string, deadline time.Time, fn cleanupFunc, cutoff time.Time) {
	var totalDeleted int64
	tableStart := r.now()

	for {
		if !r.now().Before(deadline) {
			r.log.Warn("retention max runtime reached, stopping", "table", table, "deleted_so_far", totalDeleted)
			return
		}

		if err := ctx.Err(); err != nil {
			r.log.Warn("retention context cancelled", "table", table, "deleted_so_far", totalDeleted)
			return
		}

		n, err := fn(ctx, cutoff, r.cfg.BatchSize)
		if err != nil {
			r.log.Error("retention cleanup error", "table", table, "error", err, "deleted_so_far", totalDeleted)
			return
		}

		totalDeleted += n
		if n == 0 {
			break
		}
	}

	if totalDeleted > 0 {
		elapsed := r.now().Sub(tableStart)
		r.log.Info("retention cleanup completed", "table", table, "deleted", totalDeleted, "elapsed", elapsed)
	}
}
