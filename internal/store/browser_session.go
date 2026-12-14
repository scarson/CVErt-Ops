// ABOUTME: Store methods for browser sessions: creation with the first refresh token, and the
// ABOUTME: refresh decision made under the session row's lock. Global tables, no orgID, no RLS.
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

// NewBrowserSession describes a session to create with its first refresh token.
type NewBrowserSession struct {
	SessionID        uuid.UUID
	UserID           uuid.UUID
	TokenVersion     int
	Now              time.Time
	IdleTTL          time.Duration // the session ends after this long without a renewal
	RefreshJTI       uuid.UUID
	RefreshExpiresAt time.Time
}

// CreateBrowserSession stores a new browser session and its first refresh token
// in one transaction.
// Uses withBypassTx since it runs from sign-in before org context.
func (s *Store) CreateBrowserSession(ctx context.Context, p NewBrowserSession) error {
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		if err := q.CreateBrowserSession(ctx, generated.CreateBrowserSessionParams{
			ID:            p.SessionID,
			UserID:        p.UserID,
			TokenVersion:  int32(p.TokenVersion), //nolint:gosec // tokenVersion is a small counter
			Now:           p.Now,
			IdleExpiresAt: p.Now.Add(p.IdleTTL),
		}); err != nil {
			return err
		}
		return q.CreateRefreshToken(ctx, refreshTokenParams(p.RefreshJTI, p.UserID, p.SessionID, p.TokenVersion, p.RefreshExpiresAt, p.Now))
	})
	if err != nil {
		return fmt.Errorf("create browser session: %w", err)
	}
	return nil
}

// RefreshOutcome is what RefreshBrowserSession decided about a presented refresh token.
type RefreshOutcome int

// The outcomes of RefreshBrowserSession. Only RefreshRotated and RefreshReuseDetected
// change stored state.
const (
	RefreshUnknownToken    RefreshOutcome = iota // no row for the JTI
	RefreshSessionClosed                         // the session is DBSC-confirmed, ended or idle-expired; nothing changed
	RefreshUserDisabled                          // nothing changed
	RefreshVersionMismatch                       // nothing changed
	RefreshRotated                               // replacement stored; old token marked used by it
	RefreshGrace                                 // used token inside the grace window; re-sign Replacement
	RefreshGraceUnusable                         // used inside the window, but the replacement is unusable
	RefreshReuseDetected                         // used outside the window; users.token_version incremented
)

// String names the outcome, for test failures and logs.
func (o RefreshOutcome) String() string {
	switch o {
	case RefreshUnknownToken:
		return "RefreshUnknownToken"
	case RefreshSessionClosed:
		return "RefreshSessionClosed"
	case RefreshUserDisabled:
		return "RefreshUserDisabled"
	case RefreshVersionMismatch:
		return "RefreshVersionMismatch"
	case RefreshRotated:
		return "RefreshRotated"
	case RefreshGrace:
		return "RefreshGrace"
	case RefreshGraceUnusable:
		return "RefreshGraceUnusable"
	case RefreshReuseDetected:
		return "RefreshReuseDetected"
	}
	return fmt.Sprintf("RefreshOutcome(%d)", int(o))
}

// RefreshResult is RefreshBrowserSession's decision and what the caller needs to act on it.
type RefreshResult struct {
	Outcome   RefreshOutcome
	User      generated.User // set for every outcome except RefreshUnknownToken
	SessionID uuid.UUID
	// For RefreshRotated: the stored replacement. For RefreshGrace: the existing replacement.
	JTI       uuid.UUID
	ExpiresAt time.Time
	// For RefreshSessionClosed: true when the session was confirmed (not ended or idle-expired).
	Confirmed bool
}

// RefreshParams describes one refresh of a presented refresh token.
type RefreshParams struct {
	PresentedJTI uuid.UUID
	NewJTI       uuid.UUID // the replacement's JTI, stored only for RefreshRotated
	Now          time.Time
	RefreshTTL   time.Duration // new token expires at Now + RefreshTTL
	Grace        time.Duration // how long after its use a token still yields its replacement
	IdleTTL      time.Duration // a rotation extends the session's idle expiry to Now + IdleTTL
}

// RefreshBrowserSession makes the whole refresh decision for the presented token
// under the session row's lock, in one transaction. A session that is ended,
// DBSC-confirmed, or whose idle expiry is not after p.Now is closed: the call
// reports RefreshSessionClosed and changes nothing.
//
// Locks are taken in the order session row, then token rows, then users row; a
// writer that takes more than one must follow it. The token is re-read after the
// session lock, which relies on READ COMMITTED (withBypassTx's default): each
// statement sees the changes committed before it started, so the re-read sees what
// a lock holder committed while this call waited, and against every writer that
// takes the session lock the decision holds until the commit.
//
// Writers of refresh_tokens that do not take the session lock:
//   - retention's expired-token cleanup (DeleteExpiredRefreshTokens). This is safe:
//     it deletes only tokens more than 60 s past their expiry, whose signed refresh
//     JWTs have expired too, so the refresh handler refuses them before this call.
//   - ConsumeRefreshToken, CreateRefreshToken and the logout's
//     MarkRefreshTokenUsed.
//
// Any error rolls back everything, including the token_version increment of a
// detected reuse: an error never reports a decision.
// Uses withBypassTx since it runs from the refresh flow before org context.
func (s *Store) RefreshBrowserSession(ctx context.Context, p RefreshParams) (*RefreshResult, error) {
	var res RefreshResult
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		res = RefreshResult{}
		token, err := q.GetRefreshToken(ctx, p.PresentedJTI)
		if errors.Is(err, sql.ErrNoRows) {
			res.Outcome = RefreshUnknownToken
			return nil
		}
		if err != nil {
			return err
		}
		// While this transaction waited for the lock, the session may have been
		// deleted, and its tokens with it, or the token may have been used.
		session, err := q.LockBrowserSession(ctx, token.SessionID)
		if errors.Is(err, sql.ErrNoRows) {
			res.Outcome = RefreshUnknownToken
			return nil
		}
		if err != nil {
			return err
		}
		token, err = q.GetRefreshToken(ctx, p.PresentedJTI)
		if errors.Is(err, sql.ErrNoRows) {
			res.Outcome = RefreshUnknownToken
			return nil
		}
		if err != nil {
			return err
		}
		user, err := q.GetUserByID(ctx, token.UserID)
		if err != nil {
			return err
		}
		res.User = user
		res.SessionID = session.ID

		switch {
		case session.EndedAt.Valid:
			res.Outcome = RefreshSessionClosed
			return nil
		case session.DbscConfirmedAt.Valid:
			res.Outcome, res.Confirmed = RefreshSessionClosed, true
			return nil
		case !session.IdleExpiresAt.After(p.Now):
			res.Outcome = RefreshSessionClosed
			return nil
		case !token.UsedAt.Valid:
			return rotateRefreshToken(ctx, q, p, token, &res)
		case p.Now.Sub(token.UsedAt.Time) <= p.Grace:
			return graceRefreshToken(ctx, q, token, &res)
		}
		if _, err := q.IncrementTokenVersion(ctx, user.ID); err != nil {
			return err
		}
		res.Outcome = RefreshReuseDetected
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("refresh browser session: %w", err)
	}
	return &res, nil
}

// errRefreshTokenChangedOutsideLock reports a token that RefreshBrowserSession read as
// unused under the session lock but could not mark used: a writer that does not
// take the session lock (see RefreshBrowserSession) used or deleted it in between.
var errRefreshTokenChangedOutsideLock = errors.New("refresh token used by a writer that did not hold the session lock")

// rotateRefreshToken decides about an unused token: it stores the replacement,
// marks the token used by it and renews the session, unless the user is disabled
// or the token's version is stale.
func rotateRefreshToken(ctx context.Context, q *generated.Queries, p RefreshParams, token generated.RefreshToken, res *RefreshResult) error {
	if res.User.DisabledAt.Valid {
		res.Outcome = RefreshUserDisabled
		return nil
	}
	if res.User.TokenVersion != token.TokenVersion {
		res.Outcome = RefreshVersionMismatch
		return nil
	}
	expiresAt := p.Now.Add(p.RefreshTTL)
	// The replacement goes in first because replaced_by_jti references it.
	if err := q.CreateRefreshToken(ctx, refreshTokenParams(p.NewJTI, res.User.ID, token.SessionID, int(res.User.TokenVersion), expiresAt, p.Now)); err != nil {
		return err
	}
	_, err := q.MarkRefreshTokenUsedIfUnused(ctx, generated.MarkRefreshTokenUsedIfUnusedParams{
		UsedAt:        p.Now,
		ReplacedByJti: uuid.NullUUID{UUID: p.NewJTI, Valid: true},
		Jti:           token.Jti,
	})
	if errors.Is(err, sql.ErrNoRows) {
		return errRefreshTokenChangedOutsideLock
	}
	if err != nil {
		return err
	}
	if err := q.RenewBrowserSession(ctx, generated.RenewBrowserSessionParams{
		Now:           p.Now,
		IdleExpiresAt: p.Now.Add(p.IdleTTL),
		ID:            token.SessionID,
	}); err != nil {
		return err
	}
	res.Outcome, res.JTI, res.ExpiresAt = RefreshRotated, p.NewJTI, expiresAt
	return nil
}

// graceRefreshToken decides about a token used inside the grace window: the
// caller may re-sign its replacement if the replacement is unused and current for
// an enabled user. It stores nothing.
func graceRefreshToken(ctx context.Context, q *generated.Queries, token generated.RefreshToken, res *RefreshResult) error {
	if !token.ReplacedByJti.Valid {
		res.Outcome = RefreshGraceUnusable
		return nil
	}
	replacement, err := q.GetRefreshToken(ctx, token.ReplacedByJti.UUID)
	if errors.Is(err, sql.ErrNoRows) {
		res.Outcome = RefreshGraceUnusable
		return nil
	}
	if err != nil {
		return err
	}
	switch {
	case replacement.UsedAt.Valid:
		res.Outcome = RefreshGraceUnusable
	case res.User.DisabledAt.Valid:
		res.Outcome = RefreshUserDisabled
	case res.User.TokenVersion != replacement.TokenVersion:
		res.Outcome = RefreshVersionMismatch
	default:
		res.Outcome, res.JTI, res.ExpiresAt = RefreshGrace, replacement.Jti, replacement.ExpiresAt
	}
	return nil
}
