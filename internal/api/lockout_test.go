// ABOUTME: Tests for the DB-backed account lockout manager.
// ABOUTME: Decision logic and fail-open use fake stores; casing, per-email counts and admin unlock use the real store.
package api

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"

	logpkg "github.com/scarson/cvert-ops/internal/log"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// mockLockoutStore simulates the database lockout operations for unit testing.
type mockLockoutStore struct {
	failedCount int32
	lockedAt    *time.Time
	threshold   int // last threshold passed to RecordLoginFailure
	email       string
	exists      bool // whether the user exists in the mock
}

func (m *mockLockoutStore) RecordLoginFailure(_ context.Context, email string, threshold int) (*store.LoginLockoutState, error) {
	if !m.exists {
		return nil, sql.ErrNoRows
	}
	m.email = email
	m.threshold = threshold
	m.failedCount++
	if int(m.failedCount) >= threshold && m.lockedAt == nil {
		now := time.Now()
		m.lockedAt = &now
	}
	return &store.LoginLockoutState{
		FailedCount: m.failedCount,
		LockedAt:    m.lockedAt,
	}, nil
}

func (m *mockLockoutStore) RecordLoginSuccess(_ context.Context, _ string) error {
	if !m.exists {
		return nil
	}
	m.failedCount = 0
	m.lockedAt = nil
	return nil
}

func (m *mockLockoutStore) ClearLoginLock(_ context.Context, _ string, lockedAt time.Time) error {
	if m.lockedAt != nil && m.lockedAt.Equal(lockedAt) {
		m.failedCount = 0
		m.lockedAt = nil
	}
	return nil
}

func (m *mockLockoutStore) GetLoginLockoutState(_ context.Context, _ string) (*store.LoginLockoutState, error) {
	if !m.exists {
		return nil, sql.ErrNoRows
	}
	return &store.LoginLockoutState{
		FailedCount: m.failedCount,
		LockedAt:    m.lockedAt,
	}, nil
}

func TestDBLockout_AllowsFirstAttempt(t *testing.T) {
	t.Parallel()
	mock := &mockLockoutStore{exists: true}
	m := newLockoutManager(mock, 5, 15*time.Minute)
	ctx := context.Background()

	allowed, retryAfter := m.Check(ctx, "test@example.com")
	if !allowed {
		t.Error("expected allowed on first attempt")
	}
	if retryAfter != 0 {
		t.Errorf("retryAfter = %v, want 0", retryAfter)
	}
}

func TestDBLockout_LocksAfterThreshold(t *testing.T) {
	t.Parallel()
	mock := &mockLockoutStore{exists: true}
	m := newLockoutManager(mock, 5, 15*time.Minute)
	ctx := context.Background()

	for range 5 {
		m.RecordFailure(ctx, "locked@example.com")
	}

	allowed, retryAfter := m.Check(ctx, "locked@example.com")
	if allowed {
		t.Error("expected locked after 5 failures")
	}
	if retryAfter <= 0 {
		t.Errorf("retryAfter = %v, want > 0", retryAfter)
	}
}

func TestDBLockout_AutoUnlocksAfterDuration(t *testing.T) {
	t.Parallel()
	past := time.Now().Add(-16 * time.Minute)
	mock := &mockLockoutStore{
		exists:      true,
		failedCount: 5,
		lockedAt:    &past,
	}
	m := newLockoutManager(mock, 5, 15*time.Minute)
	ctx := context.Background()

	allowed, retryAfter := m.Check(ctx, "expiry@example.com")
	if !allowed {
		t.Error("expected allowed after lockout expired")
	}
	if retryAfter != 0 {
		t.Errorf("retryAfter = %v, want 0", retryAfter)
	}
	// Auto-unlock should have reset the mock state.
	if mock.failedCount != 0 {
		t.Errorf("failedCount = %d, want 0 after auto-unlock", mock.failedCount)
	}
	if mock.lockedAt != nil {
		t.Error("lockedAt should be nil after auto-unlock")
	}
}

func TestDBLockout_SuccessResetsCounter(t *testing.T) {
	t.Parallel()
	mock := &mockLockoutStore{exists: true}
	m := newLockoutManager(mock, 5, 15*time.Minute)
	ctx := context.Background()

	for range 4 {
		m.RecordFailure(ctx, "reset@example.com")
	}
	m.RecordSuccess(ctx, "reset@example.com")

	// After success, counter is reset — one more failure is attempt 1, not 5.
	m.RecordFailure(ctx, "reset@example.com")
	allowed, _ := m.Check(ctx, "reset@example.com")
	if !allowed {
		t.Error("expected allowed after success reset + 1 failure")
	}
}

func TestDBLockout_NonexistentUserAllowed(t *testing.T) {
	t.Parallel()
	mock := &mockLockoutStore{exists: false}
	m := newLockoutManager(mock, 5, 15*time.Minute)
	ctx := context.Background()

	allowed, retryAfter := m.Check(ctx, "unknown@example.com")
	if !allowed {
		t.Error("expected nonexistent user to be allowed")
	}
	if retryAfter != 0 {
		t.Errorf("retryAfter = %v, want 0", retryAfter)
	}

	// RecordFailure for nonexistent user should be a no-op.
	m.RecordFailure(ctx, "unknown@example.com")
}

// requireLockoutState reads email's stored lockout state and requires the given
// failure count and lock, failing the test at once if the state cannot be read.
func requireLockoutState(t *testing.T, ctx context.Context, db *testutil.TestDB, email string, wantCount int32, wantLocked bool) {
	t.Helper()
	state, err := db.GetLoginLockoutState(ctx, email)
	if err != nil || state == nil {
		t.Fatalf("GetLoginLockoutState(%s): state %v, err %v", email, state, err)
	}
	if state.FailedCount != wantCount || (state.LockedAt != nil) != wantLocked {
		t.Errorf("%s: failed_login_count %d, locked %v; want %d, locked %v",
			email, state.FailedCount, state.LockedAt != nil, wantCount, wantLocked)
	}
}

// TestDBLockout_AdminUnlockWorks locks an account through the real store, unlocks
// it with the store's admin unlock, and requires the stored lockout state to be
// cleared by that call, before Check runs: Check clears an expired lock itself,
// so checking only Check's answer would also accept an unlock that merely
// backdated the lock.
func TestDBLockout_AdminUnlockWorks(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	const email = "admin-unlock@example.com"
	user := db.MustCreateUser(t, ctx, email, "Test User", "hash", 1)
	m := newLockoutManager(db.Store, 5, 15*time.Minute)

	// Lock the account.
	for range 5 {
		m.RecordFailure(ctx, email)
	}
	if allowed, _ := m.Check(ctx, email); allowed {
		t.Fatal("expected locked after 5 failures")
	}
	requireLockoutState(t, ctx, db, email, 5, true)

	if _, err := db.AdminUnlockUser(ctx, user.ID); err != nil {
		t.Fatalf("AdminUnlockUser: %v", err)
	}
	requireLockoutState(t, ctx, db, email, 0, false)

	allowed, retryAfter := m.Check(ctx, email)
	if !allowed {
		t.Error("expected allowed after admin unlock")
	}
	if retryAfter != 0 {
		t.Errorf("retryAfter = %v, want 0", retryAfter)
	}
}

// TestDBLockout_CaseInsensitive records failures under three casings of one
// address, for an address stored in lower case and one stored with capitals,
// and requires them to count for the one account and a success typed in another
// casing to clear them.
func TestDBLockout_CaseInsensitive(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	m := newLockoutManager(db.Store, 3, 15*time.Minute)

	for _, stored := range []string{"victim@example.com", "Target.User@Example.com"} {
		db.MustCreateUser(t, ctx, stored, "Test User", "hash", 1)
		lower, upper := strings.ToLower(stored), strings.ToUpper(stored)
		title := upper[:1] + lower[1:]

		for _, typed := range []string{title, lower, upper} {
			m.RecordFailure(ctx, typed)
		}
		requireLockoutState(t, ctx, db, stored, 3, true)
		for _, typed := range []string{stored, title, lower, upper} {
			allowed, retryAfter := m.Check(ctx, typed)
			if allowed || retryAfter <= 0 {
				t.Errorf("Check(%s) = allowed %v, retry after %v; want locked regardless of email casing", typed, allowed, retryAfter)
			}
		}

		m.RecordSuccess(ctx, title)
		requireLockoutState(t, ctx, db, stored, 0, false)
	}
}

// TestDBLockout_DifferentEmails locks one account through the real store and
// requires another account's stored count and lock, and its login, to be
// untouched.
func TestDBLockout_DifferentEmails(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	db.MustCreateUser(t, ctx, "locked@example.com", "Test User", "hash", 1)
	db.MustCreateUser(t, ctx, "other@example.com", "Test User", "hash", 1)
	m := newLockoutManager(db.Store, 5, 15*time.Minute)

	for range 5 {
		m.RecordFailure(ctx, "locked@example.com")
	}

	requireLockoutState(t, ctx, db, "locked@example.com", 5, true)
	requireLockoutState(t, ctx, db, "other@example.com", 0, false)
	if allowed, retryAfter := m.Check(ctx, "locked@example.com"); allowed || retryAfter <= 0 {
		t.Errorf("locked@example.com: allowed %v, retry after %v; want locked", allowed, retryAfter)
	}
	if allowed, retryAfter := m.Check(ctx, "other@example.com"); !allowed || retryAfter != 0 {
		t.Errorf("other@example.com: allowed %v, retry after %v; want allowed, 0", allowed, retryAfter)
	}
}

// interruptedLockoutStore is the real store, with afterRead run once between the first read
// of a lockout state and whatever the reader does with it.
type interruptedLockoutStore struct {
	*store.Store
	afterRead func()
}

func (s *interruptedLockoutStore) GetLoginLockoutState(ctx context.Context, email string) (*store.LoginLockoutState, error) {
	state, err := s.Store.GetLoginLockoutState(ctx, email)
	if run := s.afterRead; run != nil {
		s.afterRead = nil
		run()
	}
	return state, err
}

// TestDBLockout_ExpiredLockIsClearedOnce interleaves two attempts at a lock that has expired.
// The first reads the lock and stops. The second clears it and fails some guesses, which must
// still count when the first goes on.
func TestDBLockout_ExpiredLockIsClearedOnce(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	const threshold = 5
	for _, tc := range []struct {
		name     string
		failures int
		locked   bool
	}{
		{"guesses below the threshold", threshold - 1, false},
		{"guesses that lock the account again", threshold, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			email := fmt.Sprintf("expired-lock-%d@example.com", tc.failures)
			db.MustCreateUser(t, ctx, email, "Test User", "hash", 1)
			if _, err := db.DB().ExecContext(ctx,
				"UPDATE users SET failed_login_count = $2, locked_at = now() - interval '16 minutes' WHERE email = $1", email, threshold); err != nil {
				t.Fatalf("store an expired lock: %v", err)
			}
			second := newLockoutManager(db.Store, threshold, 15*time.Minute)
			first := newLockoutManager(&interruptedLockoutStore{Store: db.Store, afterRead: func() {
				if allowed, _ := second.Check(ctx, email); !allowed {
					t.Error("second attempt refused after the lock expired")
				}
				requireLockoutState(t, ctx, db, email, 0, false)
				for range tc.failures {
					second.RecordFailure(ctx, email)
				}
			}}, threshold, 15*time.Minute)

			first.Check(ctx, email)
			requireLockoutState(t, ctx, db, email, int32(tc.failures), tc.locked) //nolint:gosec // G115: a handful of guesses
		})
	}
}

// TestDBLockout_DoesNotDependOnTheClient runs the lockout for requests that are already
// cancelled: a failure counts and a lock holds whether or not the client is still there.
func TestDBLockout_DoesNotDependOnTheClient(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	const email = "client-gone@example.com"
	db.MustCreateUser(t, ctx, email, "Test User", "hash", 1)
	m := newLockoutManager(db.Store, 2, 15*time.Minute)
	gone, cancel := context.WithCancel(ctx)
	cancel()

	m.RecordFailure(gone, email)
	requireLockoutState(t, ctx, db, email, 1, false)
	m.RecordFailure(gone, email)
	requireLockoutState(t, ctx, db, email, 2, true)
	if allowed, retryAfter := m.Check(gone, email); allowed || retryAfter <= 0 {
		t.Errorf("locked account: allowed = %t, retryAfter = %v, want a refusal", allowed, retryAfter)
	}

	if _, err := db.DB().ExecContext(ctx, "UPDATE users SET locked_at = now() - interval '16 minutes' WHERE email = $1", email); err != nil {
		t.Fatalf("let the lock expire: %v", err)
	}
	if allowed, _ := m.Check(gone, email); !allowed {
		t.Error("refused after the lock expired")
	}
	requireLockoutState(t, ctx, db, email, 0, false)
	m.RecordFailure(ctx, email)
	m.RecordSuccess(gone, email)
	requireLockoutState(t, ctx, db, email, 0, false)
}

// failingLockoutStore always returns an error from GetLoginLockoutState.
type failingLockoutStore struct{}

func (f *failingLockoutStore) RecordLoginFailure(_ context.Context, _ string, _ int) (*store.LoginLockoutState, error) {
	return nil, fmt.Errorf("simulated DB failure")
}

func (f *failingLockoutStore) RecordLoginSuccess(_ context.Context, _ string) error {
	return fmt.Errorf("simulated DB failure")
}

func (f *failingLockoutStore) ClearLoginLock(_ context.Context, _ string, _ time.Time) error {
	return fmt.Errorf("simulated DB failure")
}

func (f *failingLockoutStore) GetLoginLockoutState(_ context.Context, _ string) (*store.LoginLockoutState, error) {
	return nil, fmt.Errorf("simulated DB failure")
}

// Regression: lockout must fail open on DB errors — rate limiter is secondary defense.
// This verifies the intentional fail-open behavior documented at lockout.go:53-54
// to prevent an inadvertent change to fail-closed (which would lock out all users
// during a database outage). It also requires the one ERROR record the failure
// logs. It captures the default logger, so it does not run in parallel.
func TestDBLockout_FailOpenOnDBError(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	m := newLockoutManager(&failingLockoutStore{}, 5, 15*time.Minute)
	ctx := logpkg.Enrich(context.Background(), "request_id", t.Name())

	allowed, retryAfter := m.Check(ctx, "any@example.com")
	if !allowed {
		t.Fatal("lockout must fail open on DB errors — got denied")
	}
	if retryAfter != 0 {
		t.Errorf("retryAfter = %v, want 0 on DB error fail-open", retryAfter)
	}
	records := logs.JSONRecords(t, "request_id", t.Name())
	if len(records) != 1 || records[0]["level"] != "ERROR" || records[0]["msg"] != "lockout: get state" {
		t.Errorf("log records = %v, want exactly one ERROR \"lockout: get state\"", records)
	}
}
