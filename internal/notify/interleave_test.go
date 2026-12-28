// ABOUTME: Test helpers that force interleavings of database writers: held calls, lock-holding transactions and test triggers.
// ABOUTME: Gate triggers stop a statement on an advisory lock the test holds, so a test can release writers in a chosen order.
package notify_test

import (
	"context"
	"database/sql"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// callResult is what one call started by startHeldCall returned.
type callResult[T any] struct {
	val T
	err error
}

// startHeldCall runs call in a goroutine with a 30-second deadline, for a test that holds
// a lock the call will wait on. It returns a channel that receives the result and one
// that is closed when the call returns. Its cleanup calls release, which must free every
// lock the test holds, and then waits for the call, so a failing test leaves no statement
// running; registered after mustBegin, it runs before mustBegin's rollback.
func startHeldCall[T any](t *testing.T, ctx context.Context, release func(), call func(context.Context) (T, error)) (<-chan callResult[T], <-chan struct{}) {
	t.Helper()
	callCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	res := make(chan callResult[T], 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer cancel()
		val, err := call(callCtx)
		res <- callResult[T]{val, err}
	}()
	t.Cleanup(func() {
		release()
		<-done
	})
	return res, done
}

// mustBegin begins a transaction on db and rolls it back at the end of the test.
func mustBegin(t *testing.T, db *sql.DB) *sql.Tx {
	t.Helper()
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	t.Cleanup(func() { _ = tx.Rollback() })
	return tx
}

// mustExec runs query in tx, failing the test on an error.
func mustExec(t *testing.T, tx *sql.Tx, query string, args ...any) {
	t.Helper()
	if _, err := tx.ExecContext(context.Background(), query, args...); err != nil {
		t.Fatalf("exec %q: %v", query, err)
	}
}

// mustCommit commits tx, failing the test on an error. Committing releases the locks
// the transaction holds.
func mustCommit(t *testing.T, tx *sql.Tx) {
	t.Helper()
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
}

// installTrigger creates the PL/pgSQL function test_<name>, whose body is the statements
// in body, and a trigger of the same name on table that runs it: CREATE TRIGGER
// test_<name> <when> ON <table> <scope> EXECUTE FUNCTION test_<name>(), where when is for
// example "BEFORE INSERT" and scope "FOR EACH STATEMENT". It returns a function that drops
// both; the test's cleanup drops them if the test has not.
func installTrigger(t *testing.T, ctx context.Context, s *testutil.TestDB, name, when, table, scope, body string) (drop func()) {
	t.Helper()
	fn := "test_" + name
	for _, ddl := range []string{
		fmt.Sprintf(`CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			%s
		END
		$$`, fn, body),
		fmt.Sprintf(`CREATE TRIGGER %s %s ON %s %s EXECUTE FUNCTION %s()`, fn, when, table, scope, fn),
	} {
		if _, err := s.DB().ExecContext(ctx, ddl); err != nil {
			t.Fatalf("create trigger %s: %v", fn, err)
		}
	}
	var once sync.Once
	drop = func() {
		once.Do(func() {
			for _, ddl := range []string{
				fmt.Sprintf(`DROP TRIGGER %s ON %s`, fn, table),
				fmt.Sprintf(`DROP FUNCTION %s()`, fn),
			} {
				if _, err := s.DB().ExecContext(context.Background(), ddl); err != nil {
					t.Errorf("drop trigger %s: %v", fn, err)
				}
			}
		})
	}
	t.Cleanup(drop)
	return drop
}

// gateLockKey is the advisory lock the gate triggers of these tests wait on. Advisory
// locks are local to a database, and each test has its own.
const gateLockKey = 7340052

// installGate creates a statement-level trigger named test_<name> on table, firing at
// when (for example "AFTER UPDATE"), whose function waits on gateLockKey. While the test
// holds the lock (holdGate), a statement that fires the trigger stops there with the
// locks its transaction has taken so far. The trigger is dropped at the end of the test.
func installGate(t *testing.T, ctx context.Context, s *testutil.TestDB, name, when, table string) {
	t.Helper()
	installTrigger(t, ctx, s, name, when, table, "FOR EACH STATEMENT",
		fmt.Sprintf("PERFORM pg_advisory_xact_lock(%d);\nRETURN NULL;", gateLockKey))
}

// holdGate takes gateLockKey in a transaction of the test and returns it. Committing or
// rolling it back releases the gate.
func holdGate(t *testing.T, s *testutil.TestDB) *sql.Tx {
	t.Helper()
	gate := mustBegin(t, s.DB())
	mustExec(t, gate, "SELECT pg_advisory_xact_lock($1)", gateLockKey)
	return gate
}
