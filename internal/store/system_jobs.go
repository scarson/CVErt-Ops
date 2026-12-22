// ABOUTME: Store methods for jobs that run at a fixed interval — enqueue when due, record a completed run.
// ABOUTME: Completed runs are kept in system_jobs_log, which the retention cleanup does not touch.
package store

import (
	"context"
	"fmt"
	"time"

	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// EnqueueJobIfDue enqueues a job of the named queue with one attempt, unless one with
// lockKey is pending or running or RecordSystemJobRun recorded a run of the queue within
// interval. It reports whether it enqueued the job. Of processes that call it at the
// same time, one enqueues.
func (s *Store) EnqueueJobIfDue(ctx context.Context, queue, lockKey string, interval time.Duration) (bool, error) {
	var n int64
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		if err := q.LockPeriodicJobSchedule(ctx, lockKey); err != nil {
			return err
		}
		var err error
		n, err = q.EnqueuePeriodicJob(ctx, generated.EnqueuePeriodicJobParams{
			Queue:           queue,
			LockKey:         lockKey,
			IntervalSeconds: int64(interval.Seconds()),
		})
		return err
	})
	if err != nil {
		return false, fmt.Errorf("enqueue %s job if due: %w", queue, err)
	}
	return n > 0, nil
}

// RecordSystemJobRun records that a run of the queue's periodic job, started at
// startedAt, has completed.
func (s *Store) RecordSystemJobRun(ctx context.Context, queue string, startedAt time.Time) error {
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		return q.RecordSystemJobRun(ctx, generated.RecordSystemJobRunParams{JobType: queue, StartedAt: startedAt})
	})
	if err != nil {
		return fmt.Errorf("record %s run: %w", queue, err)
	}
	return nil
}

// DatabaseTime returns the database server's time, the clock that stamps created_at and
// the other columns with a default of now().
func (s *Store) DatabaseTime(ctx context.Context) (time.Time, error) {
	var t time.Time
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		t, err = q.GetDatabaseTime(ctx)
		return err
	})
	if err != nil {
		return time.Time{}, fmt.Errorf("read database time: %w", err)
	}
	return t, nil
}
