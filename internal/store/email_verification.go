// ABOUTME: Store methods for email verification token operations.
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

// EmailVerificationToken is the application-level representation of an email verification token.
type EmailVerificationToken struct {
	ID        uuid.UUID
	UserID    uuid.UUID
	ExpiresAt time.Time
	UsedAt    sql.NullTime
	CreatedAt time.Time
}

// CreateEmailVerificationToken inserts a hashed email verification token for the given user. If
// maxPerHour or more tokens were stored for the user in the last hour, used or not, it stores
// nothing and returns a MailLimitError.
func (s *Store) CreateEmailVerificationToken(ctx context.Context, userID uuid.UUID, tokenHash []byte, expiresAt time.Time, maxPerHour int) error {
	return s.withBypassTx(ctx, func(q *generated.Queries) error {
		if _, err := q.LockUserForCredentialChange(ctx, userID); err != nil {
			return err
		}
		if err := requireBelowMailLimit(maxPerHour, func(since time.Time) ([]time.Time, error) {
			return q.ListRecentEmailVerificationTokenTimes(ctx, generated.ListRecentEmailVerificationTokenTimesParams{UserID: userID, Since: since})
		}); err != nil {
			return err
		}
		return q.CreateEmailVerificationToken(ctx, generated.CreateEmailVerificationTokenParams{
			UserID:    userID,
			TokenHash: tokenHash,
			ExpiresAt: expiresAt,
		})
	})
}

// GetEmailVerificationTokenByHash returns the valid (unused, unexpired) token matching the hash,
// or (nil, nil) if not found.
func (s *Store) GetEmailVerificationTokenByHash(ctx context.Context, tokenHash []byte) (*EmailVerificationToken, error) {
	var tok *EmailVerificationToken
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		row, err := q.GetEmailVerificationTokenByHash(ctx, tokenHash)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		tok = &EmailVerificationToken{
			ID:        row.ID,
			UserID:    row.UserID,
			ExpiresAt: row.ExpiresAt,
			UsedAt:    row.UsedAt,
			CreatedAt: row.CreatedAt,
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("get email verification token by hash: %w", err)
	}
	return tok, nil
}

// VerifyEmail uses the verification token and marks its user's address verified, in one
// transaction. It returns false, and changes nothing, when the token does not exist, or is
// expired or used, as setUserEmail leaves every token mailed to another address than the user has.
func (s *Store) VerifyEmail(ctx context.Context, tokenHash []byte) (bool, error) {
	verified := false
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		verified = false
		presented, err := q.GetEmailVerificationTokenByHash(ctx, tokenHash)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		// The user's row comes first, as in setUserEmail.
		if _, err := q.LockUserForCredentialChange(ctx, presented.UserID); err != nil {
			return err
		}
		// An address change may have ended the token while this transaction waited for the lock.
		user, err := q.ConsumeEmailVerificationToken(ctx, tokenHash)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := q.SetEmailVerified(ctx, generated.SetEmailVerifiedParams(user)); err != nil {
			return err
		}
		verified = true
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("verify email: %w", err)
	}
	return verified, nil
}

// SetEmailVerified records that the user has shown email to be theirs. It changes nothing when
// the user has another address by now.
func (s *Store) SetEmailVerified(ctx context.Context, userID uuid.UUID, email string) error {
	return s.withBypassTx(ctx, func(q *generated.Queries) error {
		return q.SetEmailVerified(ctx, generated.SetEmailVerifiedParams{ID: userID, Email: TrimEmail(email)})
	})
}

// CountRecentEmailVerificationTokens returns the number of email verification tokens
// created for a user since the given time.
func (s *Store) CountRecentEmailVerificationTokens(ctx context.Context, userID uuid.UUID, since time.Time) (int64, error) {
	var count int64
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		times, err := q.ListRecentEmailVerificationTokenTimes(ctx, generated.ListRecentEmailVerificationTokenTimesParams{UserID: userID, Since: since})
		count = int64(len(times))
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("count recent email verification tokens: %w", err)
	}
	return count, nil
}
