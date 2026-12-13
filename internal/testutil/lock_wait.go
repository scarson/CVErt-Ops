// ABOUTME: Test helper that waits until another connection's statement is blocked on a lock.
// ABOUTME: Lets concurrency tests prove that a statement waited, by polling pg_stat_activity.
package testutil

import (
	"context"
	"testing"
	"time"
)

// WaitForLockWait returns once a statement of this test's database whose text holds
// queryName is waiting for a lock, failing the test after ten seconds. sqlc puts the
// query's "-- name:" comment in the statement text, so a sqlc query name matches.
func (tdb *TestDB) WaitForLockWait(t *testing.T, ctx context.Context, queryName string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var waiting int
		if err := tdb.DB().QueryRowContext(ctx,
			`SELECT count(*) FROM pg_stat_activity
			 WHERE datname = current_database() AND pid <> pg_backend_pid()
			   AND wait_event_type = 'Lock' AND position($1 in query) > 0`, queryName).Scan(&waiting); err != nil {
			t.Fatalf("read lock waits: %v", err)
		}
		if waiting > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no %s statement waited for a lock within 10s", queryName)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
