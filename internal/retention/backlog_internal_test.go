// ABOUTME: Tests of a cleanup that takes several runs because one table has a large backlog.
// ABOUTME: The runner's clock advances by one second at each reading, so a run's length does not depend on the machine.
package retention

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// TestRunner_BacklogDoesNotHoldUpOtherTables gives the first table more expired rows than a
// run can delete. The next run must clean the other tables before it goes on with the first,
// again and again, and only the run that gets through everything completes the cleanup.
func TestRunner_BacklogDoesNotHoldUpOtherTables(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	count := func(query string) int {
		t.Helper()
		var n int
		if err := db.Pool().QueryRow(ctx, query).Scan(&n); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		return n
	}
	payloads := func() int { return count("SELECT count(*) FROM cve_raw_payloads") }
	events := func() int { return count("SELECT count(*) FROM security_events") }
	completed := func() int { return count("SELECT count(*) FROM system_jobs_log WHERE job_type = 'retention_cleanup'") }
	addEvent := func() {
		t.Helper()
		if _, err := db.Pool().Exec(ctx,
			`INSERT INTO security_events (event_type, severity, created_at) VALUES ('expired', 'info', now() - interval '100 days')`); err != nil {
			t.Fatalf("seed security event: %v", err)
		}
	}
	if _, err := db.Pool().Exec(ctx,
		`INSERT INTO cve_raw_payloads (cve_id, source_name, payload, ingested_at)
		 SELECT 'CVE-2024-1', 'nvd', '{}', now() - interval '100 days' FROM generate_series(1, 300)`); err != nil {
		t.Fatalf("seed payloads: %v", err)
	}

	runner := NewRunner(db.Store, Config{
		Enabled: true, BatchSize: 1, MaxRuntimeSeconds: 100, SecurityEventsDays: 90,
		RawPayloadDays: 90, FeedFetchLogDays: 90, JobQueueHours: 24, AILogDays: 90,
		WatchlistItemsDays: 30, AlertRuleRunsDays: 30, AlertEventsDays: 365, NotifDelivDays: 90, AuditLogDays: 365,
	}, slog.New(slog.DiscardHandler))
	clock := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	runner.now = func() time.Time {
		clock = clock.Add(time.Second)
		return clock
	}

	addEvent()
	next, err := runner.Run(ctx, Progress{})
	if err != nil {
		t.Fatalf("first run: %v", err)
	}
	if next.First != "feed_fetch_log" {
		t.Errorf("the second run starts with %q, want the table after the unfinished one", next.First)
	}
	left := payloads()
	if left == 0 || left == 300 || events() != 1 {
		t.Fatalf("after the first run: %d payloads and %d events, want part of 300 and 1", left, events())
	}

	for run := 2; next.First != ""; run++ {
		if run > 20 {
			t.Fatalf("the cleanup did not finish in %d runs; %d payloads left", run, payloads())
		}
		if completed() != 0 {
			t.Fatalf("run %d recorded a completed cleanup with work left", run-1)
		}
		if next, err = runner.Run(ctx, next); err != nil {
			t.Fatalf("run %d: %v", run, err)
		}
		if events() != 0 {
			t.Errorf("run %d did not clean security_events", run)
		}
		if now := payloads(); now >= left && left > 0 {
			t.Errorf("run %d left %d payloads, as many as before it", run, now)
		} else {
			left = now
		}
		addEvent()
	}
	if payloads() != 0 || completed() != 1 {
		t.Errorf("at the end: %d payloads and %d completed cleanups, want 0 and 1", payloads(), completed())
	}
}
