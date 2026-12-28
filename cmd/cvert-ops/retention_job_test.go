// ABOUTME: Test of the retention cleanup job handler: a run stopped at its time limit continues in the same job.
// ABOUTME: Checks the pause before the next run, where that run starts, that no second job is enqueued meanwhile, and that a configured window reaches the run.
package main

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/retention"
	"github.com/scarson/cvert-ops/internal/testutil"
	"github.com/scarson/cvert-ops/internal/worker"
)

func TestRetentionHandler_ContinuesUnfinishedCleanup(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := t.Context()
	lockKey := retention.JobLockKey
	jobID, err := tdb.EnqueueJob(ctx, retention.JobQueue, 0, json.RawMessage(`{"first":"job_queue"}`), &lockKey, 1, nil)
	if err != nil {
		t.Fatalf("EnqueueJob: %v", err)
	}

	// A max runtime of 0 has every run reach its limit before the first table.
	handler := retentionHandler(tdb.Store, &config.Config{ //nolint:exhaustruct // test: the run ends before it reads another setting
		RetentionCleanupEnabled: true, RetentionCleanupBatchSize: 10,
	})
	poolCtx, stopPool := context.WithCancel(ctx)
	defer stopPool()
	pool := worker.New(tdb.Store)
	pool.Register(retention.JobQueue, func(ctx context.Context, payload json.RawMessage) error {
		defer stopPool()
		return handler(ctx, payload)
	})
	pool.Start(poolCtx) // returns once the run that stopped it is recorded

	var status, first string
	var pauseLeft bool
	if err := tdb.Pool().QueryRow(ctx,
		`SELECT status, payload->>'first', run_after > created_at + interval '1 hour' FROM job_queue WHERE id = $1`, jobID,
	).Scan(&status, &first, &pauseLeft); err != nil {
		t.Fatalf("read job: %v", err)
	}
	if status != "pending" || first != "job_queue" || !pauseLeft {
		t.Errorf("job is %q, starts with %q, waits an hour: %v; want pending, job_queue, true", status, first, pauseLeft)
	}
	second, err := tdb.EnqueueJobIfDue(ctx, retention.JobQueue, retention.JobLockKey, retention.JobInterval)
	if err != nil {
		t.Fatalf("EnqueueJobIfDue: %v", err)
	}
	if second {
		t.Error("a second retention job was enqueued while the first one waits for its next run")
	}
}

// TestRetentionHandler_UsesConfiguredRuleRunWindow runs the job with a rule run window of 5
// days and every other window set to keep rows for ever. A run 6 days old must go and one 4
// days old stay: a window that does not reach the runner is 0, which deletes both.
func TestRetentionHandler_UsesConfiguredRuleRunWindow(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := t.Context()
	org := tdb.MustCreateOrg(t, ctx, "RuleRunWindowOrg")
	rule := tdb.MustCreateAlertRule(t, ctx, org.ID, "rule")
	now := time.Now()
	tdb.MustRecordRuleRun(t, ctx, org.ID, rule.ID, "complete", now.AddDate(0, 0, -6))
	kept := tdb.MustRecordRuleRun(t, ctx, org.ID, rule.ID, "complete", now.AddDate(0, 0, -4))

	handler := retentionHandler(tdb.Store, &config.Config{ //nolint:exhaustruct // test: only the settings the job reads
		RetentionCleanupEnabled: true, RetentionCleanupBatchSize: 10, RetentionMaxRuntimeSeconds: 60,
		RetentionAlertRuleRunsDays: 5,
		RetentionRawPayloadDays:    -1, RetentionFeedFetchLogDays: -1, RetentionJobQueueHours: -1, AILogRetentionDays: -1,
		RetentionSecurityEventsDays: -1, RetentionWatchlistItemsDays: -1, RetentionAlertEventsDays: -1,
		RetentionNotifDeliveriesDays: -1, RetentionAuditLogDays: -1,
	})
	if err := handler(ctx, json.RawMessage(`{}`)); err != nil {
		t.Fatalf("retention job: %v", err)
	}
	var left []uuid.UUID
	if err := tdb.Pool().QueryRow(ctx, "SELECT array_agg(id) FROM alert_rule_runs").Scan(&left); err != nil {
		t.Fatalf("read rule runs: %v", err)
	}
	if !slices.Equal(left, []uuid.UUID{kept}) {
		t.Errorf("runs left = %v, want only the one 4 days old, %v", left, kept)
	}
}
