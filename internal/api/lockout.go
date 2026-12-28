// ABOUTME: DB-backed account lockout manager to prevent brute-force login attacks.
// ABOUTME: Locks accounts after repeated failed login attempts for a configurable duration.
package api

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"time"

	"github.com/scarson/cvert-ops/internal/store"
)

// lockoutStore defines the database operations needed by the lockout manager.
// Each finds the account by email whatever the letter case, as login does.
type lockoutStore interface {
	RecordLoginFailure(ctx context.Context, email string, threshold int) (*store.LoginLockoutState, error)
	RecordLoginSuccess(ctx context.Context, email string) error
	ClearLoginLock(ctx context.Context, email string, lockedAt time.Time) error
	GetLoginLockoutState(ctx context.Context, email string) (*store.LoginLockoutState, error)
}

// lockoutTimeout bounds the store calls of one lockout operation.
const lockoutTimeout = 5 * time.Second

// lockoutManager tracks failed login attempts and temporarily locks accounts
// using the database as the source of truth. Survives server restarts and
// works across multi-instance deployments. Its store calls do not end with the
// request (lockoutContext).
type lockoutManager struct {
	store     lockoutStore
	threshold int
	duration  time.Duration
}

// newLockoutManager creates a lockout manager backed by the given store.
func newLockoutManager(s lockoutStore, threshold int, duration time.Duration) *lockoutManager {
	return &lockoutManager{
		store:     s,
		threshold: threshold,
		duration:  duration,
	}
}

// lockoutContext returns the context of a lockout operation. It keeps the values of ctx but
// not its cancellation: whether an attempt is counted or refused is not up to the client's
// connection.
func lockoutContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), lockoutTimeout)
}

// Check returns whether the email is allowed to attempt login.
// If locked, retryAfter indicates the remaining lockout duration.
// Nonexistent users are always allowed (timing normalization handles them).
func (m *lockoutManager) Check(ctx context.Context, email string) (allowed bool, retryAfter time.Duration) {
	ctx, cancel := lockoutContext(ctx)
	defer cancel()
	state, err := m.store.GetLoginLockoutState(ctx, email)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return true, 0
		}
		slog.ErrorContext(ctx, "lockout: get state", "error", err)
		// Fail open on DB errors — rate limiter provides a secondary defense.
		return true, 0
	}

	if state.LockedAt == nil {
		return true, 0
	}

	remaining := m.duration - time.Since(*state.LockedAt)
	if remaining <= 0 {
		// Lockout expired — reset state so the user can try again. Only the lock read
		// above is cleared: another request may have cleared it and counted failures since.
		if err := m.store.ClearLoginLock(ctx, email, *state.LockedAt); err != nil {
			slog.ErrorContext(ctx, "lockout: auto-unlock", "error", err)
		}
		return true, 0
	}

	return false, remaining
}

// accountLockedError builds the 429 response returned while an account is
// locked, with the remaining lockout time in Retry-After.
func accountLockedError(retryAfter time.Duration) error {
	return tooManyRequestsError("account temporarily locked due to too many failed login attempts", retryAfter)
}

// RecordFailure increments the failure count for an email.
// When the threshold is reached, the account becomes locked.
// Nonexistent users are silently ignored.
func (m *lockoutManager) RecordFailure(ctx context.Context, email string) {
	ctx, cancel := lockoutContext(ctx)
	defer cancel()
	_, err := m.store.RecordLoginFailure(ctx, email, m.threshold)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return
		}
		slog.ErrorContext(ctx, "lockout: record failure", "error", err)
	}
}

// RecordSuccess resets the failure count for an email.
func (m *lockoutManager) RecordSuccess(ctx context.Context, email string) {
	ctx, cancel := lockoutContext(ctx)
	defer cancel()
	if err := m.store.RecordLoginSuccess(ctx, email); err != nil {
		slog.ErrorContext(ctx, "lockout: record success", "error", err)
	}
}
