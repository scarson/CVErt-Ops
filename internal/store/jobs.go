// ABOUTME: Store methods for the job queue — claim, complete, fail, recover stale, and enqueue.
// ABOUTME: Wraps sqlc-generated queries with domain types and error formatting.
//
// Most methods use s.q (bound to the raw pool) rather than a transaction helper.
// The jobs table is not org-scoped and has no RLS policies, so withOrgTx provides
// no safety benefit. HasPendingOrRunningJob uses withBypassTx because it runs
// within an existing handler flow that needs transaction isolation.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/scarson/cvert-ops/internal/dbutil"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// Job is a claimed job ready for execution by the worker pool. LockedBy, LockedAt and
// Attempts identify the claim: CompleteJob, FailJob and ContinueJob record an outcome
// only while it holds the job.
type Job struct {
	ID       uuid.UUID
	Queue    string
	Payload  json.RawMessage
	Attempts int32
	LockedBy string
	LockedAt time.Time
}

// ErrJobNotOwned is returned when a claim no longer holds the job whose outcome it
// records: stale recovery released the job, and another claim may have taken it.
// Nothing was written.
var ErrJobNotOwned = errors.New("job is no longer held by this claim")

// ClaimJob atomically claims one pending job from the named queue for the
// given workerID using FOR UPDATE SKIP LOCKED. Returns (nil, nil) when no
// job is currently available.
func (s *Store) ClaimJob(ctx context.Context, queue, workerID string) (*Job, error) {
	row, err := s.q.ClaimJob(ctx, generated.ClaimJobParams{
		Queue:    queue,
		LockedBy: dbutil.NullString(workerID),
	})
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("claim job: %w", err)
	}
	return &Job{
		ID:       row.ID,
		Queue:    row.Queue,
		Payload:  row.Payload,
		Attempts: row.Attempts,
		LockedBy: workerID,
		LockedAt: row.LockedAt.Time,
	}, nil
}

// CompleteJob marks a claimed job as succeeded, or returns it to 'pending' if
// EnqueueJobOrRerun asked for another run while it ran. It returns ErrJobNotOwned, and writes
// nothing, when the claim no longer holds the job.
func (s *Store) CompleteJob(ctx context.Context, job *Job) error {
	n, err := s.q.CompleteJob(ctx, generated.CompleteJobParams{
		ID:       job.ID,
		LockedBy: dbutil.NullString(job.LockedBy),
		Attempts: job.Attempts,
		LockedAt: sql.NullTime{Time: job.LockedAt, Valid: true},
	})
	return jobOutcomeError("complete", job, n, err)
}

// FailJob marks a claimed job as failed, applying exponential backoff for retry or
// moving it to 'dead' status if max_attempts is exhausted. If EnqueueJobOrRerun asked for
// another run while it ran, the job returns to 'pending' at once with all its attempts. It
// returns ErrJobNotOwned, and writes nothing, when the claim no longer holds the job.
func (s *Store) FailJob(ctx context.Context, job *Job, errMsg string) error {
	n, err := s.q.FailJob(ctx, generated.FailJobParams{
		ID:        job.ID,
		LockedBy:  dbutil.NullString(job.LockedBy),
		Attempts:  job.Attempts,
		LockedAt:  sql.NullTime{Time: job.LockedAt, Valid: true},
		LastError: dbutil.NullString(errMsg),
	})
	return jobOutcomeError("fail", job, n, err)
}

// ContinueJob returns a claimed job to 'pending', to run again from payload, with all its
// attempts, once delay has passed. The job keeps its ID and its lock key. It returns
// ErrJobNotOwned, and writes nothing, when the claim no longer holds the job.
func (s *Store) ContinueJob(ctx context.Context, job *Job, payload json.RawMessage, delay time.Duration) error {
	n, err := s.q.ContinueJob(ctx, generated.ContinueJobParams{
		ID:           job.ID,
		LockedBy:     dbutil.NullString(job.LockedBy),
		Attempts:     job.Attempts,
		LockedAt:     sql.NullTime{Time: job.LockedAt, Valid: true},
		Payload:      payload,
		DelaySeconds: int64(delay.Seconds()),
	})
	return jobOutcomeError("continue", job, n, err)
}

// jobOutcomeError returns the error of an outcome write that changed n rows.
func jobOutcomeError(action string, job *Job, n int64, err error) error {
	if err == nil && n == 0 {
		err = ErrJobNotOwned
	}
	if err != nil {
		return fmt.Errorf("%s job %s: %w", action, job.ID, err)
	}
	return nil
}

// RecoverStaleJobs releases jobs stuck in 'running' state longer than staleAfter.
// A job with attempts left goes back to 'pending'; a job that has used all its
// attempts becomes 'dead' with finished_at and last_error set. Returns the number
// of jobs released.
func (s *Store) RecoverStaleJobs(ctx context.Context, staleAfter time.Duration) (int, error) {
	rows, err := s.q.RecoverStaleJobs(ctx, int64(staleAfter.Seconds()))
	if err != nil {
		return 0, fmt.Errorf("recover stale jobs: %w", err)
	}
	return len(rows), nil
}

// CountPendingJobs returns the number of jobs in 'pending' status across all queues.
func (s *Store) CountPendingJobs(ctx context.Context) (int64, error) {
	var count int64
	err := s.pool.QueryRow(ctx, "SELECT count(*) FROM job_queue WHERE status = 'pending'").Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("count pending jobs: %w", err)
	}
	return count, nil
}

// EnqueueJob inserts a new job into the named queue and returns its ID.
// lockKey prevents concurrent execution of jobs with the same key.
// runAfter defaults to now() when nil.
// Returns (uuid.Nil, nil) when a pending/running job with the same lock_key
// already exists (ON CONFLICT DO NOTHING).
func (s *Store) EnqueueJob(
	ctx context.Context,
	queue string,
	priority int32,
	payload json.RawMessage,
	lockKey *string,
	maxAttempts int32,
	runAfter *time.Time,
) (uuid.UUID, error) {
	return enqueueJob(ctx, s.q, queue, priority, payload, lockKey, maxAttempts, runAfter)
}

// AdminJob is a job that a site admin starts, to run at once.
type AdminJob struct {
	Queue       string
	Payload     json.RawMessage
	LockKey     string
	MaxAttempts int32
	// ReplacePending gives a job that is already waiting with the same lock key this payload.
	ReplacePending bool
}

// AdminEnqueueJob enqueues job and returns its ID, or that of the waiting job whose payload it
// replaced. The events returned for that ID are stored in the same transaction. It returns
// uuid.Nil if a job with the same lock key prevents the run.
func (s *Store) AdminEnqueueJob(ctx context.Context, job AdminJob, events func(jobID uuid.UUID) []InsertSecurityEventParams) (uuid.UUID, error) {
	var id uuid.UUID
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		id, err = enqueueJob(ctx, q, job.Queue, 0, job.Payload, &job.LockKey, job.MaxAttempts, nil)
		if err == nil && id == uuid.Nil && job.ReplacePending {
			id, err = setPendingJobPayload(ctx, q, job.LockKey, job.Payload)
		}
		if err != nil || id == uuid.Nil {
			return err
		}
		return insertSecurityEvents(ctx, q, events(id)...)
	})
	if err != nil {
		return uuid.Nil, err
	}
	return id, nil
}

// enqueueJob is EnqueueJob with q's connection.
func enqueueJob(ctx context.Context, q *generated.Queries, queue string, priority int32, payload json.RawMessage, lockKey *string, maxAttempts int32, runAfter *time.Time) (uuid.UUID, error) {
	lk := dbutil.NullStringPtr(lockKey)

	var ra interface{}
	if runAfter != nil {
		ra = *runAfter
	}

	id, err := q.EnqueueJob(ctx, generated.EnqueueJobParams{
		Queue:       queue,
		Priority:    priority,
		Payload:     payload,
		LockKey:     lk,
		MaxAttempts: maxAttempts,
		Column6:     ra,
	})
	if errors.Is(err, sql.ErrNoRows) {
		return uuid.Nil, nil // dedup: job with same lock_key already pending/running
	}
	if err != nil {
		return uuid.Nil, fmt.Errorf("enqueue job: %w", err)
	}
	return id, nil
}

// EnqueueJobOrRerun enqueues a job so that a run of it starts after this call, whatever the
// job with the same lock key is doing: a pending job is left to run, and a running one runs
// once more after its present run ends, however many calls were made during that run. That
// run waits behind the jobs of its queue enqueued before the last call. A job that exists
// keeps its own payload. Use it for a job that reads its input when it starts and must see
// input saved before this call.
// Jobs with one lock key never run side by side. The one request that is dropped is for a
// job whose worker stops responding on its last attempt: stale recovery marks it 'dead'.
func (s *Store) EnqueueJobOrRerun(ctx context.Context, queue string, priority int32, payload json.RawMessage, lockKey string, maxAttempts int32) error {
	if err := s.q.EnqueueJobOrRerun(ctx, generated.EnqueueJobOrRerunParams{
		Queue:       queue,
		Priority:    priority,
		Payload:     payload,
		LockKey:     lockKey,
		MaxAttempts: maxAttempts,
	}); err != nil {
		return fmt.Errorf("enqueue job or rerun: %w", err)
	}
	return nil
}

// HasPendingOrRunningJob checks if a job with the given lock_key exists in pending or running state.
func (s *Store) HasPendingOrRunningJob(ctx context.Context, lockKey string) (bool, error) {
	var has bool
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		has, err = q.HasPendingOrRunningJob(ctx, lockKey)
		return err
	})
	if err != nil {
		return false, fmt.Errorf("has pending or running job: %w", err)
	}
	return has, nil
}

// SetPendingJobPayload replaces the payload of the pending job with lockKey and returns
// the job's ID, or uuid.Nil when there is no such job, it is running, or it has this
// payload already.
func (s *Store) SetPendingJobPayload(ctx context.Context, lockKey string, payload json.RawMessage) (uuid.UUID, error) {
	return setPendingJobPayload(ctx, s.q, lockKey, payload)
}

// setPendingJobPayload is SetPendingJobPayload with q's connection.
func setPendingJobPayload(ctx context.Context, q *generated.Queries, lockKey string, payload json.RawMessage) (uuid.UUID, error) {
	id, err := q.SetPendingJobPayload(ctx, generated.SetPendingJobPayloadParams{LockKey: lockKey, Payload: payload})
	if errors.Is(err, sql.ErrNoRows) {
		return uuid.Nil, nil
	}
	if err != nil {
		return uuid.Nil, fmt.Errorf("set pending job payload: %w", err)
	}
	return id, nil
}
