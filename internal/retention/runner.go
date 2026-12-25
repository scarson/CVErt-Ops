// ABOUTME: Scheduled retention cleanup job that deletes old data per §21.
// ABOUTME: Runs as a job_queue entry with bounded-batch deletes per table.
package retention

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/tier"
)

// The retention cleanup job: its queue, the lock key that keeps it to one job at a time,
// the time from a completed cleanup to the next, and the pause between two runs of a cleanup
// that did not finish within the max runtime. The pause keeps a backlog from loading the
// database without a break.
const (
	JobQueue    = "retention_cleanup"
	JobLockKey  = "cleanup:retention"
	JobInterval = 24 * time.Hour
	RunPause    = time.Hour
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
	AlertRuleRunsDays  int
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

// Progress is the payload of a retention cleanup job, for a cleanup that takes several runs.
type Progress struct {
	// First names the step the next run starts with. Empty means the first of all.
	First string `json:"first,omitempty"`
}

// step is a part of the cleanup that a run finishes or stops in: one table, or tables that
// must be cleaned in order. clean reports whether it finished. An error for one table is
// logged and does not leave the step unfinished.
type step struct {
	name  string
	clean func(ctx context.Context, start, deadline time.Time) (bool, error)
}

// Run executes one run of the cleanup: every step once, starting with the one progress
// names, or as many as fit in the max runtime. It returns where the next run starts, which
// is after the step that this one stopped in, so a table with a large backlog does not keep
// the others waiting. Errors per table are logged but don't stop the run.
//
// A run that got through every step, errors included, returns no next step. It is recorded
// as completed, which puts the next cleanup JobInterval later. Run returns an error, with no
// run recorded, when the context is cancelled, the database's time or the orgs cannot be
// read, or the run cannot be recorded.
func (r *Runner) Run(ctx context.Context, progress Progress) (Progress, error) {
	if !r.cfg.Enabled {
		r.log.Info("retention cleanup disabled, skipping")
		return Progress{}, nil
	}

	// The ages of rows are counted back from the database server's clock, which stamps most
	// of them. A host whose own clock is ahead would delete rows that are too young.
	start, err := r.store.DatabaseTime(ctx)
	if err != nil {
		return Progress{}, fmt.Errorf("retention cleanup: %w", err)
	}
	runStart := r.now()
	deadline := runStart.Add(time.Duration(r.cfg.MaxRuntimeSeconds) * time.Second)
	r.log.Info("retention cleanup started", "batch_size", r.cfg.BatchSize, "max_runtime_seconds", r.cfg.MaxRuntimeSeconds)

	steps := r.steps()
	first := max(0, slices.IndexFunc(steps, func(s step) bool { return s.name == progress.First }))
	steps = append(slices.Clone(steps[first:]), steps[:first]...)
	for i, s := range steps {
		if !r.now().Before(deadline) {
			return r.continueWith(s), nil
		}
		finished, err := s.clean(ctx, start, deadline)
		if ctx.Err() != nil {
			return Progress{}, ctx.Err()
		}
		if err != nil {
			return Progress{}, fmt.Errorf("retention cleanup of %s: %w", s.name, err)
		}
		if !finished {
			return r.continueWith(steps[(i+1)%len(steps)]), nil
		}
	}

	r.log.Info("retention cleanup finished", "elapsed", r.now().Sub(runStart))
	return Progress{}, r.store.RecordSystemJobRun(ctx, JobQueue, start)
}

// continueWith logs that a run reached its max runtime, and returns the progress of a
// cleanup whose next run starts with s.
func (r *Runner) continueWith(s step) Progress {
	r.log.Info("retention cleanup goes on in another run", "first", s.name)
	return Progress{First: s.name}
}

// steps returns every step of the cleanup, in the order of its first run.
func (r *Runner) steps() []step {
	// Only the steps that read the orgs can fail a run.
	global := func(name string, clean func(ctx context.Context, start, deadline time.Time) bool) step {
		return step{name, func(ctx context.Context, start, deadline time.Time) (bool, error) {
			return clean(ctx, start, deadline), nil
		}}
	}
	window := func(table string, size int, unit time.Duration, fn cleanupFunc) step {
		return global(table, func(ctx context.Context, start, deadline time.Time) bool {
			return r.cleanupWindow(ctx, table, size, unit, start, deadline, fn)
		})
	}
	// fixed cleans a table whose rows go once they are past the margin.
	fixed := func(table string, margin time.Duration, fn cleanupFunc) step {
		return global(table, func(ctx context.Context, start, deadline time.Time) bool {
			return r.cleanupTable(ctx, table, deadline, fn, start.Add(-margin))
		})
	}

	return []step{
		// Global tables (no org filtering).
		window("cve_raw_payloads", r.cfg.RawPayloadDays, day, r.store.CleanupCveRawPayloads),
		window("feed_fetch_log", r.cfg.FeedFetchLogDays, day, r.store.CleanupFeedFetchLog),
		window("job_queue", r.cfg.JobQueueHours, time.Hour, r.store.CleanupJobQueue),
		global("browser_sessions", r.cleanupSessions),
		window("ai_request_log", r.cfg.AILogDays, day, r.store.CleanupAIRequestLogBatch),
		fixed("ai_cache", 0, r.store.CleanupAICacheBatch), // TTL-based — delete anything expired before now
		window("ai_usage_counters", r.cfg.AILogDays, day, r.store.CleanupAIUsageCounters),
		window("security_events", r.cfg.SecurityEventsDays, day, r.store.CleanupSecurityEvents),
		window("watchlist_items", r.watchlistItemsDays(), day, r.store.CleanupWatchlistItems),
		window("alert_rule_runs", r.cfg.AlertRuleRunsDays, day, r.store.CleanupAlertRuleRuns),
		// An expired token still counts toward the hourly limit on requests for one.
		fixed("password_reset_tokens", day, r.store.CleanupPasswordResetTokens),
		fixed("email_verification_tokens", day, r.store.CleanupEmailVerificationTokens),
		fixed("org_invitations", 30*day, r.store.CleanupOrgInvitations),
		// A mail counts toward the hourly limits on invitation mails for an hour.
		fixed("invitation_mails", day, r.store.CleanupInvitationMails),

		// Tier-gated tables: orgs are grouped by retention window, one cleanup per group.
		r.tierGated("alert_events", "retention_alert_events_days", r.cfg.AlertEventsDays, r.store.CleanupAlertEvents),
		r.tierGated("notification_deliveries", "retention_notification_deliveries_days", r.cfg.NotifDelivDays, r.store.CleanupNotificationDeliveries),
		r.tierGated("audit_log", "retention_audit_log_days", r.cfg.AuditLogDays, r.store.CleanupAuditLog),
	}
}

// cleanupSessions cleans the tables of browser sessions, in an order that must be kept, and
// reports whether it finished them.
func (r *Runner) cleanupSessions(ctx context.Context, start, deadline time.Time) bool {
	return r.cleanupTable(ctx, "refresh_tokens", deadline, r.store.CleanupRefreshTokens,
		start.Add(-60*time.Second)) && // 60s retention margin past expiry, longer than the refresh grace window

		// A challenge is kept for a minute past its expiry: a request reads the clock before
		// it consumes its challenge, so a challenge that was unexpired by the request's clock
		// can have expired by the time the request consumes it.
		r.cleanupTable(ctx, "dbsc_challenges", deadline, r.store.CleanupDBSCChallenges, start.Add(-time.Minute)) &&

		// Runs after the refresh_tokens cleanup: a session with a refresh token expiring at
		// or after the cutoff is kept, so the expired tokens must be gone first. An ended
		// session is kept for at least a day, and until its last refresh token expires
		// (logout retires tokens without shortening their expiry), so its end reason stays
		// available for investigation; its browser's refresh is answered with termination
		// meanwhile.
		r.cleanupTable(ctx, "browser_sessions", deadline, r.store.CleanupBrowserSessions, start.Add(-24*time.Hour))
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

// tierGated returns the step of an org-scoped table with tier-configurable retention
// windows. overrideName is the tier override that sets an org's window in days. Go visits
// the groups in a different order each run, so one with a large backlog does not keep the
// same others waiting.
func (r *Runner) tierGated(table, overrideName string, defaultDays int, fn func(ctx context.Context, orgIDs []uuid.UUID, cutoff time.Time, batchSize int) (int64, error)) step {
	return step{table, func(ctx context.Context, start, deadline time.Time) (bool, error) {
		orgs, err := r.store.ListAllOrgs(ctx)
		if err != nil {
			return false, err
		}
		for days, orgIDs := range r.groupByRetentionDays(orgs, overrideName, defaultDays) {
			if !r.cleanupWindow(ctx, table, days, day, start, deadline, func(ctx context.Context, cutoff time.Time, batch int) (int64, error) {
				return fn(ctx, orgIDs, cutoff, batch)
			}) {
				return false, nil
			}
		}
		return true, nil
	}}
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
// back from the run's start, and reports whether it finished. A negative window and one
// longer than maxWindow keep every row.
func (r *Runner) cleanupWindow(ctx context.Context, table string, window int, unit time.Duration, start, deadline time.Time, fn cleanupFunc) bool {
	if window < 0 || window > int(maxWindow/unit) {
		return true
	}
	return r.cleanupTable(ctx, table, deadline, fn, start.Add(-time.Duration(window)*unit))
}

// cleanupTable runs bounded-batch deletes in a loop until 0 rows deleted or
// deadline reached. The cutoff parameter is passed through to fn. It returns false when the
// deadline or the end of ctx stopped it. After an error, which it logs, it returns true: the
// table is left to the next cleanup, a day later.
func (r *Runner) cleanupTable(ctx context.Context, table string, deadline time.Time, fn cleanupFunc, cutoff time.Time) bool {
	var totalDeleted int64
	tableStart := r.now()

	for {
		if !r.now().Before(deadline) {
			r.log.Warn("retention max runtime reached, stopping", "table", table, "deleted_so_far", totalDeleted)
			return false
		}

		if err := ctx.Err(); err != nil {
			r.log.Warn("retention context cancelled", "table", table, "deleted_so_far", totalDeleted)
			return false
		}

		n, err := fn(ctx, cutoff, r.cfg.BatchSize)
		if err != nil {
			r.log.Error("retention cleanup error", "table", table, "error", err, "deleted_so_far", totalDeleted)
			return true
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
	return true
}
