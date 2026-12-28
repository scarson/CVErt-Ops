// ABOUTME: Test helper that waits until a statement of the test database is blocked on a lock.
// ABOUTME: Lets contention tests release a held lock only after the contending statement waits on it.
package testutil

import (
	"context"
	"errors"
	"testing"
	"time"
)

const (
	// lockWaitDeadline bounds the wait for a statement to block on a lock.
	lockWaitDeadline = 10 * time.Second
	// lockWaitPollInterval is the pause between reads of pg_stat_activity.
	lockWaitPollInterval = 10 * time.Millisecond

	// lockWaitersSQL counts other client sessions of this database whose current
	// statement text holds $1 and that are waiting for a lock. Only client backends
	// count: a parallel worker of a waiting statement reports the same query text.
	lockWaitersSQL = `
SELECT count(*) FROM pg_stat_activity
WHERE datname = current_database() AND pid <> pg_backend_pid()
  AND backend_type = 'client backend'
  AND wait_event_type = 'Lock' AND position($1 in query) > 0`
)

// WaitForLockWait returns once a statement of this test's database whose text holds
// queryName is waiting for a lock. It fails the test after ten seconds, or as soon as
// finished is closed: finished marks the end of the operation that was meant to
// wait, so a closed channel means it returned without waiting on the lock. A nil
// finished never fires.
func (tdb *TestDB) WaitForLockWait(t testing.TB, ctx context.Context, queryName string, finished <-chan struct{}) {
	t.Helper()
	tdb.WaitForLockWaiters(t, ctx, queryName, 1, finished)
}

// WaitForLockWaiters returns once at least n sessions of this test's database are
// waiting for a lock in a statement whose text holds queryName. It fails the test
// after ten seconds, or as soon as any finished channel is closed: each marks the
// end of an operation that was meant to wait, so a closed channel means one
// returned without waiting on the lock. A nil channel never fires.
func (tdb *TestDB) WaitForLockWaiters(t testing.TB, ctx context.Context, queryName string, n int, finished ...<-chan struct{}) {
	t.Helper()
	// The deadline also bounds each poll query, so a poll that blocks cannot hold the
	// test past it.
	pollCtx, cancel := context.WithTimeout(ctx, lockWaitDeadline)
	defer cancel()
	for {
		var waiting int
		err := tdb.DB().QueryRowContext(pollCtx, lockWaitersSQL, queryName).Scan(&waiting)
		if err == nil && waiting >= n {
			return
		}
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(pollCtx.Err(), context.DeadlineExceeded) {
			t.Fatalf("fewer than %d %s statements waited for a lock within %v", n, queryName, lockWaitDeadline)
		}
		if err != nil {
			t.Fatalf("read lock waits: %v", err)
		}
		for _, f := range finished {
			select {
			case <-f:
				t.Fatalf("an operation running %s returned before it waited on a lock", queryName)
			default:
			}
		}
		time.Sleep(lockWaitPollInterval)
	}
}
