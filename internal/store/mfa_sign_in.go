// ABOUTME: Consumes the MFA code of a sign-in and starts its browser session in one transaction.
// ABOUTME: Defines the kinds of code a sign-in accepts: TOTP step, emailed code and recovery code.
package store

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"

	"github.com/google/uuid"

	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// MFACode is a second-factor code that is consumed when it is accepted: a TOTPStep, an
// EmailCode or a RecoveryCode.
type MFACode interface {
	// consume checks the code against the user's stored factor and, if it is good, marks it
	// used. It locks the factor's row, so of several transactions with one code only one
	// that commits has it accepted.
	consume(ctx context.Context, q *generated.Queries, userID uuid.UUID) (MFACodeResult, error)
}

// MFACodeResult is what became of a submitted MFA code.
type MFACodeResult struct {
	Accepted           bool
	EmailCodeExhausted bool // this failed guess was the last one allowed: the emailed code cannot be used any more
	RecoveryCodesLeft  int  // unused recovery codes, for a RecoveryCode only
}

// SignInSession is the session a completed sign-in starts, and the one it ends.
type SignInSession struct {
	NewBrowserSession
	PriorSessionID uuid.UUID // the session the browser held before, or uuid.Nil
}

// AcceptMFACode consumes the user's MFA code and, when the code is good and session is not
// nil, ends the browser's earlier session and starts session, all in one transaction. When
// any of it fails, the code can be used again and the earlier session is still live. A
// refused code changes neither session, and a failed guess at an emailed code is counted.
//
// The code's row is locked first, then the earlier session and its tokens in the order
// RefreshBrowserSession gives. This cannot deadlock: no transaction waits for a code's row
// while it holds a session or token row. RemoveMFAMethod, ResetUserMFA, setUserEmail and
// CreateEmailOTPChallenge wait for one while they hold the users row, but FOR NO KEY UPDATE,
// which does not block the FOR KEY SHARE that the inserts here take on it. UpdateSCIMUser alone
// takes FOR UPDATE on it before setUserEmail, and only for an account without a password or
// another sign-in identity, so without a sign-in in progress. If the identity went while its
// user was entering a code, PostgreSQL may abort one of the two, and a retry succeeds.
// Uses withBypassTx since it runs from sign-in before org context.
func (s *Store) AcceptMFACode(ctx context.Context, userID uuid.UUID, code MFACode, session *SignInSession) (MFACodeResult, error) {
	var res MFACodeResult
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		res, err = code.consume(ctx, q, userID)
		if err != nil || !res.Accepted || session == nil {
			return err
		}
		if session.PriorSessionID != uuid.Nil {
			if err := endLiveSession(ctx, q, session.PriorSessionID, endReasonSignIn, session.Now); err != nil {
				return fmt.Errorf("end earlier session %s: %w", session.PriorSessionID, err)
			}
		}
		if err := insertBrowserSession(ctx, q, session.NewBrowserSession); err != nil {
			return fmt.Errorf("create browser session: %w", err)
		}
		return nil
	})
	if err != nil {
		return MFACodeResult{}, fmt.Errorf("accept mfa code: %w", err)
	}
	return res, nil
}

// TOTPStep is the time step a TOTP code belongs to, not one derived from the time of
// verification. It is accepted when it is later than the last step used. A transaction that
// is using a step makes the others wait (FOR UPDATE), so they see whether it was used.
type TOTPStep int64

func (step TOTPStep) consume(ctx context.Context, q *generated.Queries, userID uuid.UUID) (MFACodeResult, error) {
	cred, err := q.GetMFACredentialByUserAndMethodForUpdate(ctx, generated.GetMFACredentialByUserAndMethodForUpdateParams{
		UserID: userID,
		Method: "totp",
	})
	if err != nil {
		return MFACodeResult{}, fmt.Errorf("lock totp credential: %w", err)
	}
	if cred.LastUsedStep.Valid && cred.LastUsedStep.Int64 >= int64(step) {
		return MFACodeResult{}, nil
	}
	if err := q.UpdateMFACredentialLastUsed(ctx, generated.UpdateMFACredentialLastUsedParams{
		ID:           cred.ID,
		LastUsedStep: sql.NullInt64{Int64: int64(step), Valid: true},
	}); err != nil {
		return MFACodeResult{}, fmt.Errorf("record totp step: %w", err)
	}
	return MFACodeResult{Accepted: true}, nil
}

// EmailCode is a guess at the code emailed to the user, by its hash. Each guess is counted.
// The code cannot be used again once it is accepted, or after MaxAttempts wrong guesses. A
// transaction that is using the code makes the others skip it (SKIP LOCKED), as if there
// were none.
type EmailCode struct {
	Hash        string
	MaxAttempts int32
}

func (code EmailCode) consume(ctx context.Context, q *generated.Queries, userID uuid.UUID) (MFACodeResult, error) {
	challenge, err := q.GetActiveEmailOTPChallengeForUpdate(ctx, userID)
	if errors.Is(err, sql.ErrNoRows) {
		return MFACodeResult{}, nil
	}
	if err != nil {
		return MFACodeResult{}, fmt.Errorf("lock email code: %w", err)
	}

	attempts, err := q.IncrementChallengeAttempts(ctx, challenge.ID)
	if err != nil {
		return MFACodeResult{}, fmt.Errorf("count email code attempt: %w", err)
	}
	res := MFACodeResult{Accepted: subtle.ConstantTimeCompare([]byte(challenge.TokenHash), []byte(code.Hash)) == 1}
	res.EmailCodeExhausted = !res.Accepted && attempts >= code.MaxAttempts
	if res.Accepted || res.EmailCodeExhausted {
		if err := q.RetireEmailOTPChallenge(ctx, challenge.ID); err != nil {
			return MFACodeResult{}, fmt.Errorf("retire email code: %w", err)
		}
	}
	return res, nil
}

// RecoveryCode is a recovery code as the user typed it. A transaction that is using the
// code makes the others skip it (SKIP LOCKED), as if it were used.
type RecoveryCode string

func (code RecoveryCode) consume(ctx context.Context, q *generated.Queries, userID uuid.UUID) (MFACodeResult, error) {
	var res MFACodeResult
	row, err := q.GetUnusedRecoveryCodeByHashForUpdate(ctx, generated.GetUnusedRecoveryCodeByHashForUpdateParams{
		UserID:   userID,
		CodeHash: hashRecoveryCode(string(code)),
	})
	switch {
	case errors.Is(err, sql.ErrNoRows): // unknown or already used
	case err != nil:
		return MFACodeResult{}, fmt.Errorf("lock recovery code: %w", err)
	default:
		if err := q.MarkRecoveryCodeUsed(ctx, row.ID); err != nil {
			return MFACodeResult{}, fmt.Errorf("mark recovery code used: %w", err)
		}
		res.Accepted = true
	}
	left, err := q.CountUnusedRecoveryCodes(ctx, userID)
	if err != nil {
		return MFACodeResult{}, fmt.Errorf("count recovery codes: %w", err)
	}
	res.RecoveryCodesLeft = int(left)
	return res, nil
}
