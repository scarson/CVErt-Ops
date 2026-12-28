// ABOUTME: Store methods for password reset token operations.
// ABOUTME: Global table (no org_id, no RLS) — uses withBypassTx for auth-path consistency.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// PasswordResetToken is the application-level representation of a password reset token.
type PasswordResetToken struct {
	ID        uuid.UUID
	UserID    uuid.UUID
	ExpiresAt time.Time
	UsedAt    sql.NullTime
	CreatedAt time.Time
}

// ErrUserDisabled reports that a user's account is disabled, so it gets no credential.
var ErrUserDisabled = errors.New("user is disabled")

// CreatePasswordResetToken inserts a hashed password reset token for the given user. For a
// disabled user it stores nothing and returns ErrUserDisabled: disabling has ended the
// user's reset links, and this one must not outlive it. If maxPerHour or more tokens were
// stored for the user in the last hour, used or not, it stores nothing and returns a
// MailLimitError.
func (s *Store) CreatePasswordResetToken(ctx context.Context, userID uuid.UUID, tokenHash []byte, expiresAt time.Time, maxPerHour int) error {
	return s.withBypassTx(ctx, func(q *generated.Queries) error {
		user, err := q.LockUserForCredentialChange(ctx, userID)
		if err != nil {
			return err
		}
		if user.DisabledAt.Valid {
			return ErrUserDisabled
		}
		if err := requireBelowMailLimit(maxPerHour, func(since time.Time) ([]time.Time, error) {
			return q.ListRecentPasswordResetTokenTimes(ctx, generated.ListRecentPasswordResetTokenTimesParams{UserID: userID, Since: since})
		}); err != nil {
			return err
		}
		return q.CreatePasswordResetToken(ctx, generated.CreatePasswordResetTokenParams{
			UserID:    userID,
			TokenHash: tokenHash,
			ExpiresAt: expiresAt,
		})
	})
}

// ResetPassword sets the password of the user a reset token belongs to and consumes
// the token, in one transaction, so a reset that fails leaves the token usable. The
// password is set as replacePassword describes. It returns the consumed token and
// the user's token_version after the reset, or a nil token and no error when the
// token does not exist, is expired or used, or its user is disabled; a disabled
// user's token is consumed without setting the password.
//
// The caller hashes the password first and should check the token with
// GetPasswordResetTokenByHash before spending that work.
func (s *Store) ResetPassword(ctx context.Context, tokenHash []byte, passwordHash string, hashVersion int) (tok *PasswordResetToken, tokenVersion int32, err error) {
	err = s.withBypassTx(ctx, func(q *generated.Queries) error {
		tok, tokenVersion = nil, 0
		// The user's row is locked before any token row: a reset writes every token
		// row of the user, so two resets with different tokens that each held their
		// own token first would deadlock.
		presented, err := q.GetPasswordResetTokenByHash(ctx, tokenHash)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		user, err := q.LockUserForCredentialChange(ctx, presented.UserID)
		if err != nil {
			return err
		}
		// Another reset or password change may have used the token while this
		// transaction waited for the lock.
		row, err := q.ConsumePasswordResetToken(ctx, tokenHash)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if user.DisabledAt.Valid {
			return nil
		}
		tokenVersion, err = replacePassword(ctx, q, row.UserID, user.TokenVersion, passwordHash, hashVersion)
		if err != nil {
			return err
		}
		tok = &PasswordResetToken{
			ID:        row.ID,
			UserID:    row.UserID,
			ExpiresAt: row.ExpiresAt,
			UsedAt:    row.UsedAt,
			CreatedAt: row.CreatedAt,
		}
		return nil
	})
	if err != nil {
		return nil, 0, fmt.Errorf("reset password: %w", err)
	}
	return tok, tokenVersion, nil
}

// GetPasswordResetTokenByHash returns the valid (unused, unexpired) token matching the hash,
// or (nil, nil) if not found.
func (s *Store) GetPasswordResetTokenByHash(ctx context.Context, tokenHash []byte) (*PasswordResetToken, error) {
	var tok *PasswordResetToken
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		row, err := q.GetPasswordResetTokenByHash(ctx, tokenHash)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		tok = &PasswordResetToken{
			ID:        row.ID,
			UserID:    row.UserID,
			ExpiresAt: row.ExpiresAt,
			UsedAt:    row.UsedAt,
			CreatedAt: row.CreatedAt,
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("get password reset token by hash: %w", err)
	}
	return tok, nil
}

// MarkPasswordResetTokenUsed marks a token as used.
func (s *Store) MarkPasswordResetTokenUsed(ctx context.Context, tokenID uuid.UUID) error {
	return s.withBypassTx(ctx, func(q *generated.Queries) error {
		return q.MarkPasswordResetTokenUsed(ctx, tokenID)
	})
}

// CountRecentPasswordResetTokens returns the number of password reset tokens
// created for a user since the given time.
func (s *Store) CountRecentPasswordResetTokens(ctx context.Context, userID uuid.UUID, since time.Time) (int64, error) {
	var count int64
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		times, err := q.ListRecentPasswordResetTokenTimes(ctx, generated.ListRecentPasswordResetTokenTimesParams{UserID: userID, Since: since})
		count = int64(len(times))
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("count recent password reset tokens: %w", err)
	}
	return count, nil
}
