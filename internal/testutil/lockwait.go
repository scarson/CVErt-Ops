// ABOUTME: Test helper that waits until a statement of the test database is blocked on a lock.
// ABOUTME: Lets contention tests release a held lock only after the contending statement waits on it.
package testutil

import (
	"context"
	"testing"
	"time"
)

const (
	// lockWaitDeadline bounds the wait for a statement to block on a lock.
	lockWaitDeadline = 10 * time.Second
	// lockWaitPollInterval is the pause between reads of pg_stat_activity.
	lockWaitPollInterval = 10 * time.Millisecond

	// lockWaitersSQL counts other sessions of this database whose current statement
	// text holds $1 and that are waiting for a lock.
	lockWaitersSQL = `
SELECT count(*) FROM pg_stat_activity
WHERE datname = current_database() AND pid <> pg_backend_pid()
  AND wait_event_type = 'Lock' AND position($1 in query) > 0`
)

// WaitForLockWait returns once a statement of this test's database whose text holds
// queryName is waiting for a lock. It fails the test after ten seconds, or as soon as
// finished is closed: finished marks the end of the operation that was meant to
// wait, so a closed channel means it returned without waiting on the lock. A nil
// finished never fires.
func (tdb *TestDB) WaitForLockWait(t *testing.T, ctx context.Context, queryName string, finished <-chan struct{}) {
	t.Helper()
	deadline := time.Now().Add(lockWaitDeadline)
	for {
		var waiting int
		if err := tdb.DB().QueryRowContext(ctx, lockWaitersSQL, queryName).Scan(&waiting); err != nil {
			t.Fatalf("read lock waits: %v", err)
		}
		if waiting > 0 {
			return
		}
		select {
		case <-finished:
			t.Fatalf("the operation running %s returned before it waited on a lock", queryName)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("no %s statement waited for a lock within %v", queryName, lockWaitDeadline)
		}
		time.Sleep(lockWaitPollInterval)
	}
}
