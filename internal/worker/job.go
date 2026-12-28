// Package worker provides a goroutine pool that claims and executes jobs
// from the job_queue table using FOR UPDATE SKIP LOCKED.
//
// Handlers are registered per queue name before calling Pool.Start.
// Each queue gets a dedicated polling goroutine; a shared recovery goroutine
// resets any jobs stuck in 'running' state.
package worker

import (
	"context"
	"encoding/json"
	"time"
)

// Handler is the function executed for each claimed job.
// A non-nil return value triggers retry logic (exponential backoff up to
// max_attempts, then dead status). A nil return marks the job succeeded, and the
// value of ContinueWith or ContinueAfter has the job run again. After either of the first
// two, a job that store.EnqueueJobOrRerun asked for during the run goes back to its queue
// to run once more.
type Handler func(ctx context.Context, payload json.RawMessage) error

// continuation is the error value a handler returns to have its job run again.
type continuation struct {
	payload json.RawMessage
	delay   time.Duration
}

func (*continuation) Error() string { return "job continues in another run" }

// ContinueWith is what a handler returns when it has done part of its work: the job goes
// back to its queue and runs again from payload, with all its attempts. It suits work
// that takes longer than one job may run. A run that fails or is cut off starts again from
// the payload it was given, so work saved by a continuation is not repeated. The job keeps
// its ID and lock key, so no second job with that key is enqueued until the work ends.
func ContinueWith(payload json.RawMessage) error {
	return ContinueAfter(0, payload)
}

// ContinueAfter is ContinueWith for a job that must first leave the database alone for
// delay, counted from the end of this run.
func ContinueAfter(delay time.Duration, payload json.RawMessage) error {
	return &continuation{payload: payload, delay: delay}
}
