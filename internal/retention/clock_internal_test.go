// ABOUTME: Tests that retention windows are counted back from the database server's clock.
// ABOUTME: Sets the runner's own clock, which times the run, far ahead.
package retention

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// TestRunner_HostClockAhead covers a host whose clock is years ahead: the ages of rows are
// judged by the clock that stamps them, so a recent row must stay.
func TestRunner_HostClockAhead(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	if _, err := db.Pool().Exec(ctx,
		`INSERT INTO security_events (event_type, severity, created_at)
		 VALUES ('recent', 'info', now() - interval '1 day'), ('expired', 'info', now() - interval '100 days')`); err != nil {
		t.Fatalf("seed security events: %v", err)
	}
	runner := NewRunner(db.Store, Config{
		Enabled: true, BatchSize: 100, MaxRuntimeSeconds: 60, SecurityEventsDays: 90,
		RawPayloadDays: 90, FeedFetchLogDays: 90, JobQueueHours: 24, AILogDays: 90,
		WatchlistItemsDays: 30, AlertRuleRunsDays: 30, AlertEventsDays: 365, NotifDelivDays: 90, AuditLogDays: 365,
	}, slog.New(slog.DiscardHandler))
	runner.now = func() time.Time { return time.Now().AddDate(3, 0, 0) }
	if _, err := runner.Run(ctx, Progress{}); err != nil {
		t.Fatalf("Run: %v", err)
	}
	var left []string
	if err := db.Pool().QueryRow(ctx, "SELECT array_agg(event_type) FROM security_events").Scan(&left); err != nil {
		t.Fatalf("read security events: %v", err)
	}
	if len(left) != 1 || left[0] != "recent" {
		t.Errorf("security events left = %q, want only the recent one", left)
	}
}
