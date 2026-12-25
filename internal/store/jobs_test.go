// ABOUTME: Integration tests for job queue store methods against real Postgres.
// ABOUTME: Validates enqueue, claim, complete, fail (backoff + dead), recover stale, and dedup check.
package store_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/scarson/cvert-ops/internal/store"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// ── EnqueueJob tests ──────────────────────────────────────────────────────────

func TestEnqueueJob_Basic(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	payload := json.RawMessage(`{"feed":"nvd"}`)
	id, err := db.EnqueueJob(ctx, "feed_ingest", 0, payload, nil, 3, nil)
	if err != nil {
		t.Fatalf("EnqueueJob: %v", err)
	}
	if id == uuid.Nil {
		t.Error("EnqueueJob should return a non-nil UUID")
	}
}

func TestEnqueueJob_WithLockKey(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	payload := json.RawMessage(`{"feed":"mitre"}`)
	lk := "feed:mitre"
	id, err := db.EnqueueJob(ctx, "feed_ingest", 0, payload, &lk, 3, nil)
	if err != nil {
		t.Fatalf("EnqueueJob(lockKey): %v", err)
	}
	if id == uuid.Nil {
		t.Error("EnqueueJob should return a non-nil UUID")
	}
}

func TestEnqueueJob_WithRunAfter(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	payload := json.RawMessage(`{"feed":"epss"}`)
	future := time.Now().Add(1 * time.Hour)
	id, err := db.EnqueueJob(ctx, "feed_ingest", 0, payload, nil, 3, &future)
	if err != nil {
		t.Fatalf("EnqueueJob(runAfter): %v", err)
	}
	if id == uuid.Nil {
		t.Error("EnqueueJob should return a non-nil UUID")
	}

	// Claiming should return nil because run_after is in the future.
	job, err := db.ClaimJob(ctx, "feed_ingest", "worker-1")
	if err != nil {
		t.Fatalf("ClaimJob: %v", err)
	}
	if job != nil {
		t.Error("ClaimJob should return nil for future run_after job")
	}
}

func TestEnqueueJob_DedupByLockKey(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	lk := "feed:dedup-test"
	payload := json.RawMessage(`{"feed":"dedup"}`)

	// First enqueue — should succeed.
	id1, err := db.EnqueueJob(ctx, "feed_ingest", 0, payload, &lk, 3, nil)
	if err != nil {
		t.Fatalf("first EnqueueJob: %v", err)
	}
	if id1 == uuid.Nil {
		t.Fatal("first EnqueueJob should return a non-nil UUID")
	}

	// Second enqueue with same lock_key — should return uuid.Nil (conflict).
	id2, err := db.EnqueueJob(ctx, "feed_ingest", 0, payload, &lk, 3, nil)
	if err != nil {
		t.Fatalf("second EnqueueJob: unexpected error: %v", err)
	}
	if id2 != uuid.Nil {
		t.Errorf("second EnqueueJob should return uuid.Nil for dedup, got %v", id2)
	}
}

// ── EnqueueJobOrRerun tests ───────────────────────────────────────────────────

// jobRunState is what decides whether and how a job runs again.
type jobRunState struct {
	Status   string
	Attempts int32
	Finished bool
	Jobs     int // jobs in the table
}

func readJobRunState(t *testing.T, db *testutil.TestDB, id uuid.UUID) jobRunState {
	t.Helper()
	var s jobRunState
	if err := db.Pool().QueryRow(t.Context(),
		"SELECT status, attempts, finished_at IS NOT NULL, (SELECT count(*) FROM job_queue) FROM job_queue WHERE id = $1", id,
	).Scan(&s.Status, &s.Attempts, &s.Finished, &s.Jobs); err != nil {
		t.Fatalf("read job: %v", err)
	}
	return s
}

// TestEnqueueJobOrRerun checks the job after its run ends, by outcome, when it was enqueued
// during the run and when it was not.
func TestEnqueueJobOrRerun(t *testing.T) {
	t.Parallel()
	const queue, lockKey, maxAttempts = "rerunnable", "rerun:1", 2
	enqueue := func(t *testing.T, db *testutil.TestDB) {
		t.Helper()
		if err := db.AppStore.EnqueueJobOrRerun(t.Context(), queue, 10, json.RawMessage(`{}`), lockKey, maxAttempts); err != nil {
			t.Fatalf("EnqueueJobOrRerun: %v", err)
		}
	}
	claim := func(t *testing.T, db *testutil.TestDB) *store.Job {
		t.Helper()
		job, err := db.AppStore.ClaimJob(t.Context(), queue, "worker-1")
		if err != nil || job == nil {
			t.Fatalf("ClaimJob = %+v, %v; want a job", job, err)
		}
		return job
	}
	complete := func(t *testing.T, db *testutil.TestDB, job *store.Job) {
		t.Helper()
		if err := db.AppStore.CompleteJob(t.Context(), job); err != nil {
			t.Fatalf("CompleteJob: %v", err)
		}
	}
	fail := func(t *testing.T, db *testutil.TestDB, job *store.Job) {
		t.Helper()
		if err := db.AppStore.FailJob(t.Context(), job, "run failed"); err != nil {
			t.Fatalf("FailJob: %v", err)
		}
	}

	for _, tt := range []struct {
		name           string
		attemptsUsed   int // before the claim
		enqueuesDuring int // while the job runs
		outcome        func(t *testing.T, db *testutil.TestDB, job *store.Job)
		want           jobRunState
	}{
		{"completed, not enqueued during the run", 0, 0, complete, jobRunState{Status: "succeeded", Attempts: 1, Finished: true, Jobs: 1}},
		{"completed, enqueued during the run", 0, 1, complete, jobRunState{Status: "pending", Jobs: 1}},
		{"completed, enqueued twice during the run", 0, 2, complete, jobRunState{Status: "pending", Jobs: 1}},
		{"failed with an attempt left, enqueued during the run", 0, 1, fail, jobRunState{Status: "pending", Jobs: 1}},
		{"failed on the last attempt, enqueued during the run", maxAttempts - 1, 1, fail, jobRunState{Status: "pending", Jobs: 1}},
		{"failed on the last attempt, not enqueued during the run", maxAttempts - 1, 0, fail, jobRunState{Status: "dead", Attempts: maxAttempts, Finished: true, Jobs: 1}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			db := testutil.NewTestDB(t)
			enqueue(t, db)
			enqueue(t, db) // leaves the pending job as it is
			if _, err := db.Pool().Exec(t.Context(), "UPDATE job_queue SET attempts = $1", tt.attemptsUsed); err != nil {
				t.Fatalf("use up attempts: %v", err)
			}
			job := claim(t, db)
			for range tt.enqueuesDuring {
				enqueue(t, db)
			}
			// The rerun waits for this run: no second job runs beside it.
			if beside, err := db.AppStore.ClaimJob(t.Context(), queue, "worker-2"); err != nil || beside != nil {
				t.Fatalf("claim during the run = %+v, %v; want no job", beside, err)
			}
			tt.outcome(t, db, job)
			if got := readJobRunState(t, db, job.ID); got != tt.want {
				t.Fatalf("job after its run = %+v, want %+v", got, tt.want)
			}
			if tt.want.Status != "pending" {
				return
			}
			// It can be claimed at once, and runs once more, not again after that.
			complete(t, db, claim(t, db))
			if got, want := readJobRunState(t, db, job.ID), (jobRunState{Status: "succeeded", Attempts: 1, Finished: true, Jobs: 1}); got != want {
				t.Errorf("job after its second run = %+v, want %+v", got, want)
			}
		})
	}

	t.Run("after the job finished", func(t *testing.T) {
		t.Parallel()
		db := testutil.NewTestDB(t)
		enqueue(t, db)
		first := claim(t, db)
		complete(t, db, first)
		enqueue(t, db)
		if second := claim(t, db); second.ID == first.ID {
			t.Errorf("claimed the finished job %s again, want another job", first.ID)
		}
	})

	t.Run("job waiting to retry", func(t *testing.T) {
		t.Parallel()
		db := testutil.NewTestDB(t)
		enqueue(t, db)
		fail(t, db, claim(t, db))
		readRunAfter := func() (runAfter time.Time) {
			t.Helper()
			if err := db.Pool().QueryRow(t.Context(), "SELECT run_after FROM job_queue").Scan(&runAfter); err != nil {
				t.Fatalf("read run_after: %v", err)
			}
			return runAfter
		}
		before := readRunAfter()
		enqueue(t, db)
		if after := readRunAfter(); !after.Equal(before) {
			t.Errorf("run_after = %v, want %v: the pending job keeps its backoff", after, before)
		}
	})

	t.Run("waits behind jobs enqueued before the request", func(t *testing.T) {
		t.Parallel()
		db := testutil.NewTestDB(t)
		enqueue(t, db)
		running := claim(t, db)
		otherKey := "rerun:2"
		otherID, err := db.AppStore.EnqueueJob(t.Context(), queue, 10, json.RawMessage(`{}`), &otherKey, maxAttempts, nil)
		if err != nil {
			t.Fatalf("EnqueueJob: %v", err)
		}
		enqueue(t, db)
		complete(t, db, running)
		if next := claim(t, db); next.ID != otherID {
			t.Errorf("claimed job %s after the run, want %s, which was enqueued before the rerun was", next.ID, otherID)
		}
		if last := claim(t, db); last.ID != running.ID {
			t.Errorf("claimed job %s last, want the rerun of %s", last.ID, running.ID)
		}
	})

	t.Run("clock set back since the claim", func(t *testing.T) {
		t.Parallel()
		db := testutil.NewTestDB(t)
		enqueue(t, db)
		job := claim(t, db)
		if err := db.Pool().QueryRow(t.Context(),
			"UPDATE job_queue SET locked_at = locked_at + interval '1 hour' WHERE id = $1 RETURNING locked_at", job.ID).Scan(&job.LockedAt); err != nil {
			t.Fatalf("move the claim into the future: %v", err)
		}
		enqueue(t, db)
		complete(t, db, job)
		if got := readJobRunState(t, db, job.ID); got.Status != "pending" {
			t.Errorf("job status = %q, want pending", got.Status)
		}
	})
}

// TestEnqueueJobOrRerun_AtTheSameTimeAsTheOutcome checks that a run follows the request when
// the request and the end of the running job wait for each other, whichever is first.
func TestEnqueueJobOrRerun_AtTheSameTimeAsTheOutcome(t *testing.T) {
	t.Parallel()
	const queue, lockKey, worker = "rerunnable", "rerun:1", "worker-1"
	request := func(ctx context.Context, q *generated.Queries) error {
		return q.EnqueueJobOrRerun(ctx, generated.EnqueueJobOrRerunParams{Queue: queue, Payload: json.RawMessage(`{}`), LockKey: lockKey, MaxAttempts: 3})
	}
	for _, tt := range []struct {
		name     string
		first    func(ctx context.Context, q *generated.Queries, job *store.Job) error
		second   func(ctx context.Context, s *store.Store, job *store.Job) error
		waiting  string // the second one's query
		wantJobs int
	}{
		{
			"request first",
			func(ctx context.Context, q *generated.Queries, _ *store.Job) error { return request(ctx, q) },
			func(ctx context.Context, s *store.Store, job *store.Job) error { return s.CompleteJob(ctx, job) },
			"name: CompleteJob", 1,
		},
		{
			"outcome first",
			func(ctx context.Context, q *generated.Queries, job *store.Job) error {
				_, err := q.CompleteJob(ctx, generated.CompleteJobParams{
					ID: job.ID, Attempts: job.Attempts,
					LockedBy: sql.NullString{String: job.LockedBy, Valid: true},
					LockedAt: sql.NullTime{Time: job.LockedAt, Valid: true},
				})
				return err
			},
			func(ctx context.Context, s *store.Store, _ *store.Job) error {
				return s.EnqueueJobOrRerun(ctx, queue, 0, json.RawMessage(`{}`), lockKey, 3)
			},
			"name: EnqueueJobOrRerun", 2,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			db := testutil.NewTestDB(t)
			if err := db.AppStore.EnqueueJobOrRerun(ctx, queue, 0, json.RawMessage(`{}`), lockKey, 3); err != nil {
				t.Fatalf("EnqueueJobOrRerun: %v", err)
			}
			job, err := db.AppStore.ClaimJob(ctx, queue, worker)
			if err != nil || job == nil {
				t.Fatalf("ClaimJob = %+v, %v; want a job", job, err)
			}

			tx, err := db.AppStore.DB().BeginTx(ctx, nil)
			if err != nil {
				t.Fatalf("begin: %v", err)
			}
			defer tx.Rollback() //nolint:errcheck // no-op after Commit
			if err := tt.first(ctx, generated.New(tx), job); err != nil {
				t.Fatalf("first statement: %v", err)
			}
			var secondErr error
			done := make(chan struct{})
			go func() {
				defer close(done)
				secondErr = tt.second(ctx, db.AppStore, job)
			}()
			db.WaitForLockWait(t, ctx, tt.waiting, done)
			if err := tx.Commit(); err != nil {
				t.Fatalf("commit: %v", err)
			}
			<-done
			if secondErr != nil {
				t.Fatalf("second statement: %v", secondErr)
			}

			next, err := db.AppStore.ClaimJob(ctx, queue, worker)
			if err != nil || next == nil {
				t.Fatalf("claim after the request = %+v, %v; want a job", next, err)
			}
			if got, want := readJobRunState(t, db, next.ID), (jobRunState{Status: "running", Attempts: 1, Jobs: tt.wantJobs}); got != want {
				t.Errorf("job = %+v, want %+v", got, want)
			}
		})
	}
}

// TestEnqueueJobOrRerun_WorkerStopsResponding checks a job enqueued again during a run that
// stale recovery ends: with an attempt left it runs once more, and on its last attempt it is
// dead and the request is dropped.
func TestEnqueueJobOrRerun_WorkerStopsResponding(t *testing.T) {
	t.Parallel()
	const queue, lockKey = "rerunnable", "rerun:1"
	for _, tt := range []struct {
		name        string
		maxAttempts int32
		want        jobRunState
	}{
		{"attempt left", 2, jobRunState{Status: "pending", Attempts: 1, Jobs: 1}},
		{"last attempt", 1, jobRunState{Status: "dead", Attempts: 1, Finished: true, Jobs: 1}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			db := testutil.NewTestDB(t)
			enqueue := func() {
				t.Helper()
				if err := db.AppStore.EnqueueJobOrRerun(ctx, queue, 0, json.RawMessage(`{}`), lockKey, tt.maxAttempts); err != nil {
					t.Fatalf("EnqueueJobOrRerun: %v", err)
				}
			}
			claim := func() *store.Job {
				t.Helper()
				job, err := db.AppStore.ClaimJob(ctx, queue, "worker-1")
				if err != nil || job == nil {
					t.Fatalf("ClaimJob = %+v, %v; want a job", job, err)
				}
				return job
			}
			enqueue()
			job := claim()
			enqueue()
			if _, err := db.Pool().Exec(ctx, "UPDATE job_queue SET locked_at = locked_at - interval '1 hour'"); err != nil {
				t.Fatalf("backdate locked_at: %v", err)
			}
			if n, err := db.AppStore.RecoverStaleJobs(ctx, 5*time.Minute); err != nil || n != 1 {
				t.Fatalf("RecoverStaleJobs = %d, %v; want 1 job", n, err)
			}
			if got := readJobRunState(t, db, job.ID); got != tt.want {
				t.Fatalf("job after recovery = %+v, want %+v", got, tt.want)
			}
			if tt.want.Status != "pending" {
				return
			}
			if err := db.AppStore.CompleteJob(ctx, claim()); err != nil {
				t.Fatalf("CompleteJob: %v", err)
			}
			if got, want := readJobRunState(t, db, job.ID), (jobRunState{Status: "succeeded", Attempts: 2, Finished: true, Jobs: 1}); got != want {
				t.Errorf("job after its next run = %+v, want %+v", got, want)
			}
		})
	}
}

// ── ClaimJob tests ────────────────────────────────────────────────────────────

func TestClaimJob_HappyPath(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	payload := json.RawMessage(`{"cve":"CVE-2024-0001"}`)
	_, err := db.EnqueueJob(ctx, "alert_eval", 0, payload, nil, 3, nil)
	if err != nil {
		t.Fatalf("EnqueueJob: %v", err)
	}

	job, err := db.ClaimJob(ctx, "alert_eval", "worker-1")
	if err != nil {
		t.Fatalf("ClaimJob: %v", err)
	}
	if job == nil {
		t.Fatal("ClaimJob returned nil, expected a job")
	}
	if job.Queue != "alert_eval" {
		t.Errorf("Queue = %q, want alert_eval", job.Queue)
	}
	if job.Attempts != 1 {
		t.Errorf("Attempts = %d, want 1 (incremented by claim)", job.Attempts)
	}
}

func TestClaimJob_NoPendingJobs(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	// No jobs enqueued.
	job, err := db.ClaimJob(ctx, "empty_queue", "worker-1")
	if err != nil {
		t.Fatalf("ClaimJob: %v", err)
	}
	if job != nil {
		t.Error("ClaimJob should return nil when no pending jobs exist")
	}
}

func TestClaimJob_SkipsRunningJobs(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	payload := json.RawMessage(`{"task":"only-one"}`)
	_, err := db.EnqueueJob(ctx, "single_task", 0, payload, nil, 3, nil)
	if err != nil {
		t.Fatalf("EnqueueJob: %v", err)
	}

	// First claim succeeds.
	job1, err := db.ClaimJob(ctx, "single_task", "worker-1")
	if err != nil {
		t.Fatalf("ClaimJob(1): %v", err)
	}
	if job1 == nil {
		t.Fatal("first claim should succeed")
	}

	// Second claim returns nil — the only job is now running.
	job2, err := db.ClaimJob(ctx, "single_task", "worker-2")
	if err != nil {
		t.Fatalf("ClaimJob(2): %v", err)
	}
	if job2 != nil {
		t.Error("second claim should return nil (job already running)")
	}
}

// ── CompleteJob tests ─────────────────────────────────────────────────────────

func TestCompleteJob_HappyPath(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	payload := json.RawMessage(`{"task":"complete-me"}`)
	if _, err := db.EnqueueJob(ctx, "completable", 0, payload, nil, 3, nil); err != nil {
		t.Fatalf("EnqueueJob: %v", err)
	}

	// Claim first.
	claimed, err := db.ClaimJob(ctx, "completable", "worker-1")
	if err != nil || claimed == nil {
		t.Fatalf("ClaimJob = %+v, %v; want a job", claimed, err)
	}

	// Complete.
	if err := db.CompleteJob(ctx, claimed); err != nil {
		t.Fatalf("CompleteJob: %v", err)
	}

	// Verify job is no longer claimable (status = 'succeeded').
	job, err := db.ClaimJob(ctx, "completable", "worker-2")
	if err != nil {
		t.Fatalf("ClaimJob after complete: %v", err)
	}
	if job != nil {
		t.Error("completed job should not be claimable")
	}
}

func TestCompleteJob_NonexistentID(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	job := &store.Job{ID: uuid.New(), Queue: "gone", Attempts: 1, LockedBy: "worker-1"} //nolint:exhaustruct // test: a job with no row
	if err := db.CompleteJob(ctx, job); !errors.Is(err, store.ErrJobNotOwned) {
		t.Fatalf("CompleteJob(nonexistent) = %v, want ErrJobNotOwned", err)
	}
}

// jobRow is the part of a job_queue row an outcome write changes.
type jobRow struct {
	Status     string
	LockedBy   sql.NullString
	Attempts   int32
	LastError  sql.NullString
	FinishedAt sql.NullTime
}

func readJobRow(t *testing.T, db *testutil.TestDB, id uuid.UUID) jobRow {
	t.Helper()
	var r jobRow
	if err := db.DB().QueryRowContext(context.Background(),
		"SELECT status, locked_by, attempts, last_error, finished_at FROM job_queue WHERE id = $1", id,
	).Scan(&r.Status, &r.LockedBy, &r.Attempts, &r.LastError, &r.FinishedAt); err != nil {
		t.Fatalf("read job: %v", err)
	}
	return r
}

// TestJobOutcome_LostOwnership covers a worker that finishes a job after stale recovery
// took it away: its outcome must not change the row, whoever holds the job by then.
func TestJobOutcome_LostOwnership(t *testing.T) {
	t.Parallel()
	outcomes := map[string]func(ctx context.Context, db *testutil.TestDB, job *store.Job) error{
		"complete": func(ctx context.Context, db *testutil.TestDB, job *store.Job) error { return db.CompleteJob(ctx, job) },
		"fail": func(ctx context.Context, db *testutil.TestDB, job *store.Job) error {
			return db.FailJob(ctx, job, "late failure")
		},
		"continue": func(ctx context.Context, db *testutil.TestDB, job *store.Job) error {
			return db.ContinueJob(ctx, job, json.RawMessage(`{"late":true}`), 0)
		},
	}
	// Each case moves a claimed job on from the first claim, made by worker-1.
	cases := map[string]func(t *testing.T, db *testutil.TestDB){
		"returned to pending": func(*testing.T, *testutil.TestDB) {},
		"claimed by another worker": func(t *testing.T, db *testutil.TestDB) {
			if job, err := db.ClaimJob(t.Context(), "owned", "worker-2"); err != nil || job == nil {
				t.Fatalf("second claim = %+v, %v; want a job", job, err)
			}
		},
		"claimed again by the same worker": func(t *testing.T, db *testutil.TestDB) {
			if job, err := db.ClaimJob(t.Context(), "owned", "worker-1"); err != nil || job == nil {
				t.Fatalf("second claim = %+v, %v; want a job", job, err)
			}
		},
		// ContinueJob sets attempts back, so this claim has the worker and the attempt
		// number of the first one.
		"continued and claimed again by the same worker": func(t *testing.T, db *testutil.TestDB) {
			job, err := db.ClaimJob(t.Context(), "owned", "worker-1")
			if err != nil || job == nil {
				t.Fatalf("second claim = %+v, %v; want a job", job, err)
			}
			if err := db.ContinueJob(t.Context(), job, json.RawMessage(`{}`), 0); err != nil {
				t.Fatalf("ContinueJob by the owner: %v", err)
			}
			if job, err = db.ClaimJob(t.Context(), "owned", "worker-1"); err != nil || job == nil {
				t.Fatalf("third claim = %+v, %v; want a job", job, err)
			}
		},
		"finished by another worker": func(t *testing.T, db *testutil.TestDB) {
			job, err := db.ClaimJob(t.Context(), "owned", "worker-2")
			if err != nil || job == nil {
				t.Fatalf("second claim = %+v, %v; want a job", job, err)
			}
			if err := db.CompleteJob(t.Context(), job); err != nil {
				t.Fatalf("CompleteJob by the owner: %v", err)
			}
		},
	}
	for outcomeName, record := range outcomes {
		for caseName, moveOn := range cases {
			t.Run(outcomeName+"/"+caseName, func(t *testing.T) {
				t.Parallel()
				db := testutil.NewTestDB(t)
				due := time.Now().Add(-time.Hour)
				id, err := db.EnqueueJob(t.Context(), "owned", 0, json.RawMessage(`{}`), nil, 5, &due)
				if err != nil {
					t.Fatalf("EnqueueJob: %v", err)
				}
				lost, err := db.ClaimJob(t.Context(), "owned", "worker-1")
				if err != nil || lost == nil {
					t.Fatalf("ClaimJob = %+v, %v; want a job", lost, err)
				}
				if _, err := db.DB().ExecContext(t.Context(),
					"UPDATE job_queue SET locked_at = now() - interval '1 hour' WHERE id = $1", id); err != nil {
					t.Fatalf("backdate locked_at: %v", err)
				}
				if n, err := db.RecoverStaleJobs(t.Context(), time.Minute); err != nil || n != 1 {
					t.Fatalf("RecoverStaleJobs = %d, %v; want 1", n, err)
				}
				moveOn(t, db)
				before := readJobRow(t, db, id)

				if err := record(t.Context(), db, lost); !errors.Is(err, store.ErrJobNotOwned) {
					t.Errorf("outcome of a lost job = %v, want ErrJobNotOwned", err)
				}
				if after := readJobRow(t, db, id); after != before {
					t.Errorf("job row changed by a worker that lost it:\n before %+v\n after  %+v", before, after)
				}
			})
		}
	}
}

// TestContinueJob covers a job that runs again: it takes its next payload and all its
// attempts, and its lock key keeps a second job out between the runs.
func TestContinueJob(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := t.Context()
	lockKey := "continued"
	id, err := db.EnqueueJob(ctx, "continued", 0, json.RawMessage(`{}`), &lockKey, 2, nil)
	if err != nil {
		t.Fatalf("EnqueueJob: %v", err)
	}
	job, err := db.ClaimJob(ctx, "continued", "worker-1")
	if err != nil || job == nil {
		t.Fatalf("ClaimJob = %+v, %v; want a job", job, err)
	}
	if err := db.ContinueJob(ctx, job, json.RawMessage(`{"after":"x"}`), 0); err != nil {
		t.Fatalf("ContinueJob: %v", err)
	}
	second, err := db.EnqueueJob(ctx, "continued", 0, json.RawMessage(`{}`), &lockKey, 2, nil)
	if err != nil || second != uuid.Nil {
		t.Errorf("enqueue between runs = %s, %v; want no job", second, err)
	}
	next, err := db.ClaimJob(ctx, "continued", "worker-2")
	if err != nil || next == nil {
		t.Fatalf("claim of the continued job = %+v, %v; want it at once", next, err)
	}
	if next.ID != id || next.Attempts != 1 {
		t.Errorf("continued job = %s on attempt %d, want %s on attempt 1", next.ID, next.Attempts, id)
	}
	var payload struct {
		After string `json:"after"`
	}
	if err := json.Unmarshal(next.Payload, &payload); err != nil || payload.After != "x" {
		t.Errorf("payload = %s (%v), want the continuation's", next.Payload, err)
	}
}

// TestContinueJob_Delay requires a continued job to wait for its delay, and to keep other
// jobs with its lock key out while it does.
func TestContinueJob_Delay(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := t.Context()
	lockKey := "delayed"
	if _, err := db.EnqueueJob(ctx, "delayed", 0, json.RawMessage(`{}`), &lockKey, 1, nil); err != nil {
		t.Fatalf("EnqueueJob: %v", err)
	}
	job, err := db.ClaimJob(ctx, "delayed", "worker-1")
	if err != nil || job == nil {
		t.Fatalf("ClaimJob = %+v, %v; want a job", job, err)
	}
	if err := db.ContinueJob(ctx, job, json.RawMessage(`{}`), time.Hour); err != nil {
		t.Fatalf("ContinueJob: %v", err)
	}
	if early, err := db.ClaimJob(ctx, "delayed", "worker-2"); err != nil || early != nil {
		t.Errorf("claim before the delay has passed = %+v, %v; want no job", early, err)
	}
	if second, err := db.EnqueueJob(ctx, "delayed", 0, json.RawMessage(`{}`), &lockKey, 1, nil); err != nil || second != uuid.Nil {
		t.Errorf("enqueue during the delay = %s, %v; want no job", second, err)
	}
	if _, err := db.Pool().Exec(ctx, "UPDATE job_queue SET run_after = run_after - interval '1 hour'"); err != nil {
		t.Fatalf("let the delay pass: %v", err)
	}
	if next, err := db.ClaimJob(ctx, "delayed", "worker-2"); err != nil || next == nil {
		t.Errorf("claim after the delay = %+v, %v; want the job", next, err)
	}
}

// ── FailJob tests ─────────────────────────────────────────────────────────────

func TestFailJob_BackoffRetry(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	payload := json.RawMessage(`{"task":"fail-retry"}`)
	if _, err := db.EnqueueJob(ctx, "failable", 0, payload, nil, 3, nil); err != nil {
		t.Fatalf("EnqueueJob: %v", err)
	}

	// Claim and fail.
	claimed, err := db.ClaimJob(ctx, "failable", "worker-1")
	if err != nil || claimed == nil {
		t.Fatalf("ClaimJob = %+v, %v; want a job", claimed, err)
	}

	if err := db.FailJob(ctx, claimed, "temporary error"); err != nil {
		t.Fatalf("FailJob: %v", err)
	}

	// The job should be back to 'pending' with a future run_after (backoff).
	// Since run_after is in the future, immediate claim should return nil.
	job, err := db.ClaimJob(ctx, "failable", "worker-2")
	if err != nil {
		t.Fatalf("ClaimJob after fail: %v", err)
	}
	if job != nil {
		t.Error("failed job should have backoff run_after in the future")
	}
}

func TestFailJob_MaxAttemptsExhausted(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	payload := json.RawMessage(`{"task":"die"}`)
	id, err := db.EnqueueJob(ctx, "mortal", 0, payload, nil, 1, nil) // max_attempts = 1
	if err != nil {
		t.Fatalf("EnqueueJob: %v", err)
	}

	// Claim increments attempts to 1 (= max_attempts).
	claimed, err := db.ClaimJob(ctx, "mortal", "worker-1")
	if err != nil || claimed == nil {
		t.Fatalf("ClaimJob = %+v, %v; want a job", claimed, err)
	}

	if err := db.FailJob(ctx, claimed, "fatal error"); err != nil {
		t.Fatalf("FailJob: %v", err)
	}

	// Job should be 'dead' — verify by checking it's not claimable.
	job, err := db.ClaimJob(ctx, "mortal", "worker-2")
	if err != nil {
		t.Fatalf("ClaimJob after dead: %v", err)
	}
	if job != nil {
		t.Error("dead job should not be claimable")
	}

	// Verify the status is 'dead' via direct query.
	var status string
	if err := db.DB().QueryRowContext(ctx,
		"SELECT status FROM job_queue WHERE id = $1", id,
	).Scan(&status); err != nil {
		t.Fatalf("query status: %v", err)
	}
	if status != "dead" {
		t.Errorf("status = %q, want dead", status)
	}
}

// ── RecoverStaleJobs tests ────────────────────────────────────────────────────

func TestRecoverStaleJobs_RecoversStuck(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	payload := json.RawMessage(`{"task":"stuck"}`)
	id, err := db.EnqueueJob(ctx, "recoverable", 0, payload, nil, 3, nil)
	if err != nil {
		t.Fatalf("EnqueueJob: %v", err)
	}

	// Claim the job.
	_, err = db.ClaimJob(ctx, "recoverable", "worker-1")
	if err != nil {
		t.Fatalf("ClaimJob: %v", err)
	}

	// Manually backdate locked_at to simulate a stuck job.
	_, err = db.DB().ExecContext(ctx,
		"UPDATE job_queue SET locked_at = $1 WHERE id = $2",
		time.Now().Add(-10*time.Minute), id,
	)
	if err != nil {
		t.Fatalf("backdate locked_at: %v", err)
	}

	// Recover jobs stuck for > 5 minutes.
	n, err := db.RecoverStaleJobs(ctx, 5*time.Minute)
	if err != nil {
		t.Fatalf("RecoverStaleJobs: %v", err)
	}
	if n != 1 {
		t.Fatalf("expected 1 recovered job, got %d", n)
	}

	// The recovered job should be claimable again.
	job, err := db.ClaimJob(ctx, "recoverable", "worker-2")
	if err != nil {
		t.Fatalf("ClaimJob after recovery: %v", err)
	}
	if job == nil {
		t.Error("recovered job should be claimable")
	}
}

// staleJobState is the row state RecoverStaleJobs writes.
type staleJobState struct {
	Status     string
	LockedBy   *string
	LockedAt   *time.Time
	FinishedAt *time.Time
	LastError  *string
}

// claimAndBackdate enqueues a job with maxAttempts, claims it once, and moves its
// locked_at 20 minutes into the past so RecoverStaleJobs sees it as stuck.
func claimAndBackdate(t *testing.T, db *testutil.TestDB, queue string, maxAttempts int32) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	id, err := db.EnqueueJob(ctx, queue, 0, json.RawMessage(`{}`), nil, maxAttempts, nil)
	if err != nil {
		t.Fatalf("EnqueueJob: %v", err)
	}
	if _, err := db.ClaimJob(ctx, queue, "worker-1"); err != nil {
		t.Fatalf("ClaimJob: %v", err)
	}
	if _, err := db.DB().ExecContext(ctx,
		"UPDATE job_queue SET locked_at = now() - interval '20 minutes' WHERE id = $1", id,
	); err != nil {
		t.Fatalf("backdate locked_at: %v", err)
	}
	return id
}

func readStaleJobState(t *testing.T, db *testutil.TestDB, id uuid.UUID) staleJobState {
	t.Helper()
	var s staleJobState
	if err := db.DB().QueryRowContext(context.Background(),
		"SELECT status, locked_by, locked_at, finished_at, last_error FROM job_queue WHERE id = $1", id,
	).Scan(&s.Status, &s.LockedBy, &s.LockedAt, &s.FinishedAt, &s.LastError); err != nil {
		t.Fatalf("read job %s: %v", id, err)
	}
	return s
}

func TestRecoverStaleJobs_ExhaustedJobBecomesDead(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	// max_attempts = 1: the one claim used the job's only attempt.
	exhausted := claimAndBackdate(t, db, "exhausted", 1)
	// max_attempts = 3: two attempts remain.
	retryable := claimAndBackdate(t, db, "retryable", 3)

	n, err := db.RecoverStaleJobs(ctx, 5*time.Minute)
	if err != nil {
		t.Fatalf("RecoverStaleJobs: %v", err)
	}
	if n != 2 {
		t.Fatalf("RecoverStaleJobs = %d, want 2", n)
	}

	dead := readStaleJobState(t, db, exhausted)
	if dead.Status != "dead" {
		t.Errorf("exhausted job status = %q, want dead", dead.Status)
	}
	if dead.FinishedAt == nil {
		t.Error("exhausted job finished_at is NULL, want set")
	}
	if dead.LastError == nil || *dead.LastError == "" {
		t.Error("exhausted job last_error is empty, want a message")
	}
	if dead.LockedBy != nil || dead.LockedAt != nil {
		t.Errorf("exhausted job lock not cleared: locked_by=%v locked_at=%v", dead.LockedBy, dead.LockedAt)
	}

	pending := readStaleJobState(t, db, retryable)
	if pending.Status != "pending" {
		t.Errorf("retryable job status = %q, want pending", pending.Status)
	}
	if pending.FinishedAt != nil {
		t.Errorf("retryable job finished_at = %v, want NULL", pending.FinishedAt)
	}
	if pending.LastError != nil {
		t.Errorf("retryable job last_error = %q, want NULL", *pending.LastError)
	}
	if pending.LockedBy != nil || pending.LockedAt != nil {
		t.Errorf("retryable job lock not cleared: locked_by=%v locked_at=%v", pending.LockedBy, pending.LockedAt)
	}

	// The dead job must not be claimable; the retryable one must be.
	if job, err := db.ClaimJob(ctx, "exhausted", "worker-2"); err != nil {
		t.Fatalf("ClaimJob(exhausted): %v", err)
	} else if job != nil {
		t.Error("dead job should not be claimable")
	}
	if job, err := db.ClaimJob(ctx, "retryable", "worker-2"); err != nil {
		t.Fatalf("ClaimJob(retryable): %v", err)
	} else if job == nil {
		t.Error("retryable job should be claimable")
	}
}

func TestRecoverStaleJobs_NoStaleJobs(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	// No jobs at all.
	n, err := db.RecoverStaleJobs(ctx, 5*time.Minute)
	if err != nil {
		t.Fatalf("RecoverStaleJobs: %v", err)
	}
	if n != 0 {
		t.Errorf("expected 0 recovered jobs, got %d", n)
	}
}

func TestRecoverStaleJobs_RecentRunningNotRecovered(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	payload := json.RawMessage(`{"task":"not-stuck"}`)
	_, err := db.EnqueueJob(ctx, "fresh", 0, payload, nil, 3, nil)
	if err != nil {
		t.Fatalf("EnqueueJob: %v", err)
	}

	// Claim the job — locked_at is now().
	_, err = db.ClaimJob(ctx, "fresh", "worker-1")
	if err != nil {
		t.Fatalf("ClaimJob: %v", err)
	}

	// Recover with 5-minute threshold — recently claimed job should not be recovered.
	n, err := db.RecoverStaleJobs(ctx, 5*time.Minute)
	if err != nil {
		t.Fatalf("RecoverStaleJobs: %v", err)
	}
	if n != 0 {
		t.Errorf("expected 0 recovered (job is recent), got %d", n)
	}
}

// ── HasPendingOrRunningJob tests ──────────────────────────────────────────────

func TestHasPendingOrRunningJob_Pending(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	lk := "feed:nvd"
	_, err := db.EnqueueJob(ctx, "feed_ingest", 0, json.RawMessage(`{}`), &lk, 3, nil)
	if err != nil {
		t.Fatalf("EnqueueJob: %v", err)
	}

	has, err := db.HasPendingOrRunningJob(ctx, "feed:nvd")
	if err != nil {
		t.Fatalf("HasPendingOrRunningJob: %v", err)
	}
	if !has {
		t.Error("should return true for pending job with matching lock_key")
	}
}

func TestHasPendingOrRunningJob_Running(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	lk := "feed:mitre"
	_, err := db.EnqueueJob(ctx, "feed_ingest", 0, json.RawMessage(`{}`), &lk, 3, nil)
	if err != nil {
		t.Fatalf("EnqueueJob: %v", err)
	}

	// Claim to move to 'running'.
	_, err = db.ClaimJob(ctx, "feed_ingest", "worker-1")
	if err != nil {
		t.Fatalf("ClaimJob: %v", err)
	}

	has, err := db.HasPendingOrRunningJob(ctx, "feed:mitre")
	if err != nil {
		t.Fatalf("HasPendingOrRunningJob: %v", err)
	}
	if !has {
		t.Error("should return true for running job with matching lock_key")
	}
}

func TestHasPendingOrRunningJob_Succeeded(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	lk := "feed:kev"
	// Due an hour ago, so the claim does not depend on the clock between transactions.
	due := time.Now().Add(-time.Hour)
	id, err := db.EnqueueJob(ctx, "feed_ingest", 0, json.RawMessage(`{}`), &lk, 3, &due)
	if err != nil {
		t.Fatalf("EnqueueJob: %v", err)
	}

	job, err := db.ClaimJob(ctx, "feed_ingest", "worker-1")
	if err != nil {
		t.Fatalf("ClaimJob: %v", err)
	}
	if job == nil || job.ID != id {
		t.Fatalf("ClaimJob = %+v, want the enqueued job %s", job, id)
	}
	if err := db.CompleteJob(ctx, job); err != nil {
		t.Fatalf("CompleteJob: %v", err)
	}

	has, err := db.HasPendingOrRunningJob(ctx, "feed:kev")
	if err != nil {
		t.Fatalf("HasPendingOrRunningJob: %v", err)
	}
	if has {
		t.Error("should return false for succeeded job")
	}
}

func TestHasPendingOrRunningJob_Dead(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	lk := "feed:epss"
	// Due an hour ago, so the claim does not depend on the clock between transactions.
	due := time.Now().Add(-time.Hour)
	id, err := db.EnqueueJob(ctx, "feed_ingest", 0, json.RawMessage(`{}`), &lk, 1, &due) // max 1 attempt
	if err != nil {
		t.Fatalf("EnqueueJob: %v", err)
	}

	job, err := db.ClaimJob(ctx, "feed_ingest", "worker-1")
	if err != nil {
		t.Fatalf("ClaimJob: %v", err)
	}
	if job == nil || job.ID != id {
		t.Fatalf("ClaimJob = %+v, want the enqueued job %s", job, id)
	}
	if err := db.FailJob(ctx, job, "fatal"); err != nil {
		t.Fatalf("FailJob: %v", err)
	}

	has, err := db.HasPendingOrRunningJob(ctx, "feed:epss")
	if err != nil {
		t.Fatalf("HasPendingOrRunningJob: %v", err)
	}
	if has {
		t.Error("should return false for dead job")
	}
}

func TestHasPendingOrRunningJob_NoMatch(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	has, err := db.HasPendingOrRunningJob(ctx, "nonexistent:key")
	if err != nil {
		t.Fatalf("HasPendingOrRunningJob: %v", err)
	}
	if has {
		t.Error("should return false for non-existent lock_key")
	}
}

func TestClaimJob_PriorityOrdering(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	// Enqueue low priority first, high priority second.
	_, err := db.EnqueueJob(ctx, "priority_q", 1, json.RawMessage(`{"p":"low"}`), nil, 3, nil)
	if err != nil {
		t.Fatalf("EnqueueJob low: %v", err)
	}
	_, err = db.EnqueueJob(ctx, "priority_q", 10, json.RawMessage(`{"p":"high"}`), nil, 3, nil)
	if err != nil {
		t.Fatalf("EnqueueJob high: %v", err)
	}

	// Claim should return the higher priority job first.
	job, err := db.ClaimJob(ctx, "priority_q", "worker-1")
	if err != nil {
		t.Fatalf("ClaimJob: %v", err)
	}
	if job == nil {
		t.Fatal("ClaimJob returned nil")
	}

	var p struct {
		P string `json:"p"`
	}
	if err := json.Unmarshal(job.Payload, &p); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if p.P != "high" {
		t.Errorf("expected high-priority job first, got %q", p.P)
	}
}
