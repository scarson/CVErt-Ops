// ABOUTME: Tests what `cvert-ops serve` and `worker` schedule, as separate processes on a real database.
// ABOUTME: With the feed scheduler off, alert rules are still evaluated and no feed is fetched.
package main

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/scarson/cvert-ops/internal/alert"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// TestFeedSchedulerOff_AlertJobsStillRun covers an installation that gets its CVEs from the
// ingest endpoint: its batch and EPSS rules are evaluated and rules stuck
// in activation are swept, whichever process runs, and each run is recorded so that a
// second process finds it done.
func TestFeedSchedulerOff_AlertJobsStillRun(t *testing.T) {
	t.Parallel()
	for _, command := range []string{"serve", "worker"} {
		t.Run(command, func(t *testing.T) {
			t.Parallel()
			db := testutil.NewTestDB(t)
			p := startProcess(t, db, command, "RETENTION_CLEANUP_ENABLED=false")

			want := []string{"alert:batch", "alert:epss", "alert:zombie_sweep"}
			p.waitFor(t, "the alert jobs to be done", func() bool {
				return slices.Equal(column(t, db, "SELECT payload->>'feed_name' FROM job_queue WHERE status = 'succeeded' ORDER BY 1"), want)
			})
			if got := column(t, db, "SELECT DISTINCT payload->>'feed_name' FROM job_queue ORDER BY 1"); !slices.Equal(got, want) {
				t.Errorf("scheduled jobs = %v, want %v and no feed", got, want)
			}
			if got := column(t, db, "SELECT feed_name FROM feed_sync_state WHERE last_success_at IS NOT NULL ORDER BY 1"); !slices.Equal(got, want) {
				t.Errorf("recorded runs = %v, want %v", got, want)
			}
			if strings.Contains(p.output.String(), `"level":"ERROR"`) || strings.Contains(p.output.String(), "level=ERROR") {
				t.Errorf("%s logged an error", command)
			}
		})
	}
}

// TestAlertZombieSweepHandler_FailedSweepIsNotRecorded: a sweep that could not read the
// rules leaves no run in feed_sync_state, so the scheduler does not count it as done.
func TestAlertZombieSweepHandler_FailedSweepIsNotRecorded(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := t.Context()
	alertDB := stdlib.OpenDBFromPool(db.Pool())
	t.Cleanup(func() { _ = alertDB.Close() })
	sweep := alertZombieSweepHandler(alert.New(alertDB, db.Store, alert.NewRuleCache(), slog.New(slog.DiscardHandler), 0), db.Store)

	if _, err := db.Pool().Exec(ctx, "ALTER TABLE alert_rules RENAME TO alert_rules_away"); err != nil {
		t.Fatalf("rename alert_rules: %v", err)
	}
	if err := sweep(ctx, nil); err == nil {
		t.Error("the sweep reported success without the alert_rules table")
	}
	if got := column(t, db, "SELECT feed_name FROM feed_sync_state"); len(got) != 0 {
		t.Errorf("recorded runs after a failed sweep = %v, want none", got)
	}
}

// column returns the values of a query with one text column.
func column(t *testing.T, db *testutil.TestDB, query string) []string {
	t.Helper()
	rows, err := db.Pool().Query(context.Background(), query)
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	values, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return values
}

// waitFor waits until done reports true, and fails the test if the process ends first or
// a minute passes.
func (p *workerProcess) waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	timeout := time.After(time.Minute)
	for !done() {
		select {
		case <-p.exited:
			t.Fatalf("the process ended while the test waited for %s", what)
		case <-timeout:
			t.Fatalf("a minute passed waiting for %s", what)
		case <-ticker.C:
		}
	}
}
