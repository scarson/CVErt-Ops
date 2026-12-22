// ABOUTME: Integration tests for enqueueing periodic jobs when they are due.
// ABOUTME: Covers the interval since the last completed run and callers that overlap.
package store_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/testutil"
)

const (
	periodicQueue    = "periodic_test"
	periodicLockKey  = "periodic:test"
	periodicInterval = 24 * time.Hour
)

func enqueueIfDue(t *testing.T, db *testutil.TestDB) bool {
	t.Helper()
	enqueued, err := db.EnqueueJobIfDue(context.Background(), periodicQueue, periodicLockKey, periodicInterval)
	if err != nil {
		t.Fatalf("EnqueueJobIfDue: %v", err)
	}
	return enqueued
}

// execSystemJobSQL runs a statement that arranges the queue or the run log.
func execSystemJobSQL(t *testing.T, db *testutil.TestDB, query string, args ...any) {
	t.Helper()
	if _, err := db.Pool().Exec(context.Background(), query, args...); err != nil {
		t.Fatalf("exec %q: %v", query, err)
	}
}

func TestEnqueueJobIfDue(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	if !enqueueIfDue(t, db) {
		t.Fatal("no run recorded: job not enqueued")
	}
	if enqueueIfDue(t, db) {
		t.Error("job pending: enqueued a second one")
	}
	execSystemJobSQL(t, db, `UPDATE job_queue SET status = 'running' WHERE queue = $1`, periodicQueue)
	if enqueueIfDue(t, db) {
		t.Error("job running: enqueued a second one")
	}

	if err := db.RecordSystemJobRun(ctx, periodicQueue, time.Now()); err != nil {
		t.Fatalf("RecordSystemJobRun: %v", err)
	}
	// The finished job's row is gone, as after a retention cleanup of job_queue.
	execSystemJobSQL(t, db, `DELETE FROM job_queue WHERE queue = $1`, periodicQueue)
	if enqueueIfDue(t, db) {
		t.Error("run completed within the interval: enqueued another")
	}

	execSystemJobSQL(t, db, `UPDATE system_jobs_log SET ended_at = now() - interval '23 hours 59 minutes'`)
	if enqueueIfDue(t, db) {
		t.Error("run completed 23 h 59 min ago: enqueued another")
	}
	execSystemJobSQL(t, db, `UPDATE system_jobs_log SET ended_at = now() - interval '24 hours 1 minute'`)
	if !enqueueIfDue(t, db) {
		t.Error("run completed 24 h 1 min ago: job not enqueued")
	}
}

// TestEnqueueJobIfDue_RunRecordedInTheFuture covers a run recorded while the database
// server's clock was ahead: once the clock is right again, the record must not hold back
// every run until its date is reached.
func TestEnqueueJobIfDue_RunRecordedInTheFuture(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	if err := db.RecordSystemJobRun(context.Background(), periodicQueue, time.Now()); err != nil {
		t.Fatalf("RecordSystemJobRun: %v", err)
	}
	execSystemJobSQL(t, db, `UPDATE system_jobs_log SET ended_at = now() + interval '1 year'`)
	if !enqueueIfDue(t, db) {
		t.Error("the last run is recorded a year in the future: job not enqueued")
	}
}

// TestEnqueueJobIfDue_AfterFailedRun covers a run that never completed: its dead job
// must not count as a run.
func TestEnqueueJobIfDue_AfterFailedRun(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	enqueueIfDue(t, db)
	execSystemJobSQL(t, db, `UPDATE job_queue SET status = 'dead', finished_at = now() WHERE queue = $1`, periodicQueue)
	if !enqueueIfDue(t, db) {
		t.Error("the last run failed: job not enqueued")
	}
}

func TestEnqueueJobIfDue_ConcurrentCallers(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	const callers = 8
	results := make([]bool, callers)
	errs := make([]error, callers)
	var wg sync.WaitGroup
	for i := range callers {
		wg.Go(func() {
			results[i], errs[i] = db.EnqueueJobIfDue(context.Background(), periodicQueue, periodicLockKey, periodicInterval)
		})
	}
	wg.Wait()
	enqueued := 0
	for i := range callers {
		if errs[i] != nil {
			t.Errorf("caller %d: %v", i, errs[i])
		}
		if results[i] {
			enqueued++
		}
	}
	if enqueued != 1 {
		t.Errorf("%d callers enqueued the job, want 1", enqueued)
	}
}

// TestEnqueueJobIfDue_OverlapsWholeRun covers a caller that is held up while another
// process enqueues the job and the job runs to its end: the caller must see that run.
func TestEnqueueJobIfDue_OverlapsWholeRun(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	other, err := db.Pool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer other.Rollback(ctx) //nolint:errcheck // no effect after the commit
	if _, err := other.Exec(ctx, "SELECT pg_advisory_xact_lock(1246708307, hashtext($1))", periodicLockKey); err != nil {
		t.Fatalf("lock schedule: %v", err)
	}

	var enqueued bool
	var enqueueErr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		enqueued, enqueueErr = db.EnqueueJobIfDue(ctx, periodicQueue, periodicLockKey, periodicInterval)
	}()
	db.WaitForLockWait(t, ctx, "LockPeriodicJobSchedule", done)

	if _, err := other.Exec(ctx,
		`INSERT INTO job_queue (queue, payload, lock_key, status, finished_at) VALUES ($1, '{}', $2, 'succeeded', now())`,
		periodicQueue, periodicLockKey); err != nil {
		t.Fatalf("insert finished job: %v", err)
	}
	if _, err := other.Exec(ctx,
		`INSERT INTO system_jobs_log (job_type, ended_at, status) VALUES ($1, now(), 'success')`, periodicQueue); err != nil {
		t.Fatalf("insert completed run: %v", err)
	}
	if err := other.Commit(ctx); err != nil {
		t.Fatalf("commit: %v", err)
	}
	<-done
	if enqueueErr != nil {
		t.Fatalf("EnqueueJobIfDue: %v", enqueueErr)
	}
	if enqueued {
		t.Error("enqueued the job again right after another process's run completed")
	}
}
