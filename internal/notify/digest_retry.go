// ABOUTME: Spaces out the retries of digest reports whose run failed, so that they do not take every tick from the others.
// ABOUTME: The waits are kept in memory: each worker process has its own, and a restart forgets them.
package notify

import (
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/store"
)

// The wait after a report's first failed run in a row, which doubles with each further one,
// and the longest wait. A run can fail for minutes, at its statement timeout, and a tick
// runs the longest-due reports first: without a wait, digestReportsPerTick reports that
// always fail would be all that a worker ever runs.
const (
	digestRetryMinWait = time.Minute
	digestRetryMaxWait = time.Hour
)

// digestRetries holds the reports whose last run failed. It is not safe for concurrent use.
type digestRetries map[uuid.UUID]digestRetry

type digestRetry struct {
	failures  int // in a row
	notBefore time.Time
	updatedAt time.Time // of the report that failed: the wait ends when the report changes
}

// failed records that report, last changed at updatedAt, failed its run at now, and returns
// the wait until the next one. A change of the report does not restart the count: whether it
// repaired the report shows in the run that follows it.
func (r digestRetries) failed(report uuid.UUID, updatedAt, now time.Time) time.Duration {
	failures := r[report].failures + 1
	wait := digestRetryMinWait
	for i := 1; i < failures && wait < digestRetryMaxWait; i++ {
		wait *= 2
	}
	wait = min(wait, digestRetryMaxWait)
	r[report] = digestRetry{failures: failures, notBefore: now.Add(wait), updatedAt: updatedAt}
	return wait
}

// waiting returns the reports that must not run yet at now unless they have changed. It
// forgets those that could run for longer than digestRetryMaxWait and did not, such as
// deleted or paused ones.
func (r digestRetries) waiting(now time.Time) []store.DigestSkip {
	var skip []store.DigestSkip
	for id, retry := range r {
		switch {
		case retry.notBefore.After(now):
			skip = append(skip, store.DigestSkip{ReportID: id, UpdatedAt: retry.updatedAt})
		case now.Sub(retry.notBefore) > digestRetryMaxWait:
			delete(r, id)
		}
	}
	return skip
}
