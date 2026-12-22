// ABOUTME: Test of the retention cleanup job handler: a run stopped at its time limit continues in the same job.
// ABOUTME: Checks the pause before the next run, where that run starts, and that no second job is enqueued meanwhile.
package main

import (
	"context"
	"encoding/json"
	"testing"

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
