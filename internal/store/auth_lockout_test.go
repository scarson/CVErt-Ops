// ABOUTME: Direct tests for the login lockout store methods: failure counting, the lock at the threshold, and the reset.
// ABOUTME: The lockout manager in internal/api relies on sql.ErrNoRows for unknown emails.
package store_test

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// lockoutFixedTime is a lock time set with SQL, so no check compares two
// transactions' now().
var lockoutFixedTime = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func TestLoginLockout(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	const threshold = 3

	// newUser creates a user with the given failure count and lock time, so each
	// subtest sets up its own starting state.
	newUser := func(t *testing.T, email string, failed int, lockedAt *time.Time) {
		t.Helper()
		tdb.MustCreateUser(t, ctx, email, "Lockout User", "", 0)
		if _, err := tdb.DB().ExecContext(ctx,
			"UPDATE users SET failed_login_count = $1, locked_at = $2 WHERE email = $3", failed, lockedAt, email); err != nil {
			t.Fatalf("setup: lockout state for %s: %v", email, err)
		}
	}
	fail := func(t *testing.T, email string, threshold int) *store.LoginLockoutState {
		t.Helper()
		st, err := tdb.RecordLoginFailure(ctx, email, threshold)
		if err != nil {
			t.Fatalf("RecordLoginFailure(%s): %v", email, err)
		}
		return st
	}
	state := func(t *testing.T, email string) *store.LoginLockoutState {
		t.Helper()
		st, err := tdb.GetLoginLockoutState(ctx, email)
		if err != nil {
			t.Fatalf("GetLoginLockoutState(%s): %v", email, err)
		}
		return st
	}
	locked := func(t *testing.T, what string, st *store.LoginLockoutState, count int32, at time.Time) {
		t.Helper()
		if st.FailedCount != count || st.LockedAt == nil || !st.LockedAt.Equal(at) {
			t.Errorf("%s: count %d, locked at %v; want %d, locked at %v", what, st.FailedCount, st.LockedAt, count, at)
		}
	}
	unlocked := func(t *testing.T, what string, st *store.LoginLockoutState, count int32) {
		t.Helper()
		if st.FailedCount != count || st.LockedAt != nil {
			t.Errorf("%s: count %d, locked at %v; want %d, not locked", what, st.FailedCount, st.LockedAt, count)
		}
	}

	t.Run("failures_below_threshold_count_up", func(t *testing.T) {
		const email = "lockout-below@example.com"
		newUser(t, email, 0, nil)
		for want := int32(1); want < threshold; want++ {
			unlocked(t, "failure", fail(t, email, threshold), want)
			unlocked(t, "state", state(t, email), want)
		}
	})
	t.Run("failure_at_threshold_locks", func(t *testing.T) {
		const email = "lockout-at@example.com"
		newUser(t, email, threshold-1, nil)
		st := fail(t, email, threshold)
		if st.FailedCount != threshold || st.LockedAt == nil {
			t.Fatalf("failure at threshold: count %d, locked at %v; want %d and locked", st.FailedCount, st.LockedAt, threshold)
		}
		locked(t, "state", state(t, email), threshold, *st.LockedAt)
	})
	t.Run("failure_after_lock_keeps_lock_time", func(t *testing.T) {
		const email = "lockout-after@example.com"
		newUser(t, email, threshold, &lockoutFixedTime)
		locked(t, "failure", fail(t, email, threshold), threshold+1, lockoutFixedTime)
		locked(t, "state", state(t, email), threshold+1, lockoutFixedTime)
	})
	t.Run("raised_threshold_keeps_existing_lock", func(t *testing.T) {
		// Below a raised threshold the SQL keeps locked_at as it is: it does not unlock.
		const email = "lockout-raised@example.com"
		newUser(t, email, threshold, &lockoutFixedTime)
		locked(t, "failure", fail(t, email, 10), threshold+1, lockoutFixedTime)
	})
	t.Run("threshold_one_locks_on_first_failure", func(t *testing.T) {
		const email = "lockout-single@example.com"
		newUser(t, email, 0, nil)
		if st := fail(t, email, 1); st.FailedCount != 1 || st.LockedAt == nil {
			t.Errorf("first failure: count %d, locked at %v; want 1 and locked", st.FailedCount, st.LockedAt)
		}
	})
	t.Run("success_resets_only_that_user", func(t *testing.T) {
		const a, b = "lockout-reset-a@example.com", "lockout-reset-b@example.com"
		newUser(t, a, threshold, &lockoutFixedTime)
		newUser(t, b, threshold, &lockoutFixedTime)
		if err := tdb.RecordLoginSuccess(ctx, a); err != nil {
			t.Fatalf("RecordLoginSuccess: %v", err)
		}
		unlocked(t, "user A after success", state(t, a), 0)
		locked(t, "user B after A's success", state(t, b), threshold, lockoutFixedTime)
	})
	t.Run("failure_counts_only_that_user", func(t *testing.T) {
		const a, b = "lockout-count-a@example.com", "lockout-count-b@example.com"
		newUser(t, a, 0, nil)
		newUser(t, b, 0, nil)
		fail(t, a, 1)
		unlocked(t, "user B after A's failure", state(t, b), 0)
	})
	t.Run("unknown_email", func(t *testing.T) {
		const unknown, other = "nobody@example.com", "lockout-other@example.com"
		newUser(t, other, threshold, &lockoutFixedTime)
		if _, err := tdb.RecordLoginFailure(ctx, unknown, threshold); !errors.Is(err, sql.ErrNoRows) {
			t.Errorf("RecordLoginFailure(unknown) error = %v, want sql.ErrNoRows", err)
		}
		if _, err := tdb.GetLoginLockoutState(ctx, unknown); !errors.Is(err, sql.ErrNoRows) {
			t.Errorf("GetLoginLockoutState(unknown) error = %v, want sql.ErrNoRows", err)
		}
		if err := tdb.RecordLoginSuccess(ctx, unknown); err != nil {
			t.Errorf("RecordLoginSuccess(unknown) = %v, want nil", err)
		}
		locked(t, "existing user after unknown-email calls", state(t, other), threshold, lockoutFixedTime)
	})
}

// TestRecordLoginFailure_ConcurrentCasings requires simultaneous failures typed in
// different casings to each count once toward the one account's lockout.
func TestRecordLoginFailure_ConcurrentCasings(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := testutil.NewTestDB(t)
	const stored, attempts = "Parallel.Failures@Example.com", 12
	db.MustCreateUser(t, ctx, stored, "Parallel", "hash", 1)

	casings := []string{stored, strings.ToLower(stored), strings.ToUpper(stored)}
	errs := make(chan error, attempts)
	for i := range attempts {
		go func() {
			_, err := db.RecordLoginFailure(ctx, casings[i%len(casings)], attempts)
			errs <- err
		}()
	}
	for range attempts {
		if err := <-errs; err != nil {
			t.Errorf("RecordLoginFailure: %v", err)
		}
	}
	state, err := db.GetLoginLockoutState(ctx, stored)
	if err != nil {
		t.Fatalf("GetLoginLockoutState: %v", err)
	}
	if state.FailedCount != attempts || state.LockedAt == nil {
		t.Errorf("state = %d failures, locked at %v; want %d and locked", state.FailedCount, state.LockedAt, attempts)
	}
}
