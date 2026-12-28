// ABOUTME: Tests for the lock-wait helpers against a real database: a row lock held by
// ABOUTME: the test, and statements that wait on it from other connections.
package testutil

import (
	"context"
	"database/sql"
	"fmt"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// probeLockSQL waits on the row lock of lockwait_probe's only row. Its comment is
// the text WaitForLockWaiters looks for.
const probeLockSQL = `SELECT 1 /* LockWaitProbe */ FROM lockwait_probe WHERE id = 1 FOR UPDATE`

// probeWaiter is a probeLockSQL statement running on its own connection.
type probeWaiter struct {
	finished <-chan struct{} // closed when the statement returns
	err      <-chan error    // the statement's error, sent before finished is closed
}

// startProbeWaiter runs probeLockSQL on its own connection until the lock is
// released or ctx ends.
func startProbeWaiter(ctx context.Context, tdb *TestDB) probeWaiter {
	done := make(chan struct{})
	errc := make(chan error, 1)
	go func() {
		defer close(done)
		_, err := tdb.DB().ExecContext(ctx, probeLockSQL)
		errc <- err
	}()
	return probeWaiter{finished: done, err: errc}
}

// requireProbeReturned fails the test unless the waiter's statement returns, without
// an error, before ctx ends.
func requireProbeReturned(t *testing.T, ctx context.Context, w probeWaiter) {
	t.Helper()
	select {
	case err := <-w.err:
		if err != nil {
			t.Errorf("waiting statement: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("a waiting statement did not return after the lock was released")
	}
}

// createProbeLock creates lockwait_probe with one row and returns a transaction
// holding that row's lock, rolled back when the test ends.
func createProbeLock(t *testing.T, ctx context.Context, tdb *TestDB) *sql.Tx {
	t.Helper()
	if _, err := tdb.DB().ExecContext(ctx, `CREATE TABLE lockwait_probe (id int PRIMARY KEY)`); err != nil {
		t.Fatalf("create probe table: %v", err)
	}
	if _, err := tdb.DB().ExecContext(ctx, `INSERT INTO lockwait_probe VALUES (1)`); err != nil {
		t.Fatalf("insert probe row: %v", err)
	}
	tx, err := tdb.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	t.Cleanup(func() { _ = tx.Rollback() }) // a no-op once the test released the lock
	if _, err := tx.ExecContext(ctx, `SELECT 1 FROM lockwait_probe WHERE id = 1 FOR UPDATE`); err != nil {
		t.Fatalf("hold probe lock: %v", err)
	}
	return tx
}

func TestWaitForLockWaiters(t *testing.T) {
	t.Parallel()
	tdb := NewTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tx := createProbeLock(t, ctx, tdb)

	first := startProbeWaiter(ctx, tdb)
	tdb.WaitForLockWaiters(t, ctx, "LockWaitProbe", 1, first.finished)

	// The second waiter starts only after a 300 ms pause. A helper that returned on
	// fewer than two waiters would return during the pause, before secondStarted is
	// set, and fail the check below. A correct helper passes whatever the timing.
	var secondStarted atomic.Bool
	var second probeWaiter
	secondReady := make(chan struct{})
	go func() {
		time.Sleep(300 * time.Millisecond)
		secondStarted.Store(true)
		second = startProbeWaiter(ctx, tdb)
		close(secondReady)
	}()
	tdb.WaitForLockWaiters(t, ctx, "LockWaitProbe", 2, first.finished)
	if !secondStarted.Load() {
		t.Fatal("WaitForLockWaiters(2) returned while only one statement waited")
	}
	<-secondReady

	var waiting int
	if err := tdb.DB().QueryRowContext(ctx, lockWaitersSQL, "LockWaitProbe").Scan(&waiting); err != nil {
		t.Fatalf("count waiters: %v", err)
	}
	if waiting != 2 {
		t.Errorf("waiting statements after WaitForLockWaiters(2) = %d, want 2", waiting)
	}

	if err := tx.Rollback(); err != nil {
		t.Fatalf("release probe lock: %v", err)
	}
	requireProbeReturned(t, ctx, first)
	requireProbeReturned(t, ctx, second)
}

// fatalRecorder is a testing.TB whose Fatalf records the message and stops the
// calling goroutine, as testing.T does, without failing the test that owns it.
type fatalRecorder struct {
	testing.TB
	fatal atomic.Pointer[string]
}

func (r *fatalRecorder) Fatalf(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	r.fatal.Store(&msg)
	runtime.Goexit()
}

// TestWaitForLockWaiters_FinishedOperation covers an operation that returns without
// ever waiting on a lock: the helper fails the test as soon as its finished channel
// is closed, rather than at the ten-second deadline.
func TestWaitForLockWaiters_FinishedOperation(t *testing.T) {
	t.Parallel()
	tdb := NewTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	finished := make(chan struct{})
	close(finished)
	rec := &fatalRecorder{TB: t}
	returned := make(chan struct{})
	start := time.Now()
	go func() {
		defer close(returned)
		tdb.WaitForLockWaiters(rec, ctx, "LockWaitProbeNeverRuns", 1, nil, finished)
	}()
	select {
	case <-returned:
	case <-ctx.Done():
		t.Fatal("WaitForLockWaiters did not return")
	}

	msg := rec.fatal.Load()
	if msg == nil {
		t.Fatal("WaitForLockWaiters returned without failing the test")
	}
	if !strings.Contains(*msg, "returned before it waited on a lock") {
		t.Errorf("failure = %q, want the finished-operation message", *msg)
	}
	if elapsed := time.Since(start); elapsed >= lockWaitDeadline {
		t.Errorf("WaitForLockWaiters failed after %v, want before the %v deadline", elapsed, lockWaitDeadline)
	}
}
