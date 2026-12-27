// ABOUTME: Store methods for browser sessions: creation, the refresh decision, DBSC registration,
// ABOUTME: renewal, challenges and ending, each under the session row's lock. Global tables, no RLS.
package store

import (
	"context"
	"crypto/sha256"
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
		return insertBrowserSession(ctx, q, p)
	})
	if err != nil {
		return fmt.Errorf("create browser session: %w", err)
	}
	return nil
}

// insertBrowserSession inserts a session and its first refresh token.
func insertBrowserSession(ctx context.Context, q *generated.Queries, p NewBrowserSession) error {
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
}

// SignInState says how a signed-in user can show, before a change to the account's sign-in
// methods, that the account is theirs.
type SignInState struct {
	HasPassword      bool
	SignedInRecently bool // the session began within the window asked about
}

// GetSignInState returns the state of userID for a request made in the browser session
// sessionID (uuid.Nil for none). Only a session of that user that has not ended counts, and
// its age is that of the sign-in that started it, by the database's clock: a renewal does not
// make it younger. One statement reads both, so they belong to one moment.
// Uses withBypassTx since browser_sessions is a global table.
func (s *Store) GetSignInState(ctx context.Context, userID, sessionID uuid.UUID, window time.Duration) (SignInState, error) {
	var state SignInState
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		row, err := q.GetSignInState(ctx, generated.GetSignInStateParams{
			SessionID: sessionID, WindowSecs: window.Seconds(), UserID: userID,
		})
		state = SignInState{HasPassword: row.HasPassword, SignedInRecently: row.SignedInRecently}
		return err
	})
	if err != nil {
		return SignInState{}, fmt.Errorf("get sign-in state: %w", err)
	}
	return state, nil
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
	RefreshReuseDetected                         // used outside the window, at the user's version; users.token_version incremented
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
	// For RefreshSessionClosed: true when the session is confirmed and not ended
	// (a confirmed session past its idle expiry also reports true).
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
// The locks this code takes explicitly come in the order session row
// (LockBrowserSession, FOR UPDATE), then token rows (the UPDATEs of
// refresh_tokens), then users row (RevokeTokenVersion, an UPDATE of a non-key
// column, so FOR NO KEY UPDATE); a writer that takes more than one must follow it.
// AcceptMFACode locks the row of the MFA code it consumes before all of them. Nothing
// that holds a session or token row waits for such a row.
//
// PostgreSQL also takes FOR KEY SHARE on each row a new or changed foreign key
// references, outside that order: CreateBrowserSession's session insert and its
// token insert lock the users row, and the token insert also locks the session
// row (inserted by the same transaction); a rotation's replacement insert locks
// the users row and the session row (held FOR UPDATE by the same transaction)
// before the presented token is updated. FOR KEY SHARE conflicts only with FOR
// UPDATE. An UPDATE takes that only when it changes a column of a unique index on
// plain columns, which on users is id alone (users_email_lower_uq is on an
// expression, so an email change takes FOR NO KEY UPDATE like any other), and no
// query issues a DELETE. The one query that takes FOR UPDATE on users is
// LockAccountForSCIMUser (UpdateSCIMUser). Its transaction, like every one that
// changes an email (setUserEmail), can hold the users row while it waits for another
// lock, for example on that index's uniqueness check or, as in ResetUserMFA, for the
// row of an emailed code (see AcceptMFACode), and a session-locked writer can wait for
// that users row. None of them takes a session or refresh token lock, so they delay
// the writer but cannot close a cycle with it.
//
// The token is re-read after the
// session lock, which relies on READ COMMITTED (withBypassTx's default): each
// statement sees the changes committed before it started, so the re-read sees what
// a lock holder committed while this call waited, and against every writer that
// takes the session lock the decision holds until the commit.
//
// Writers of refresh_tokens that do not take the session lock:
//   - retention's expired-token cleanup (CleanupRefreshTokens, run by
//     internal/retention/runner.go) and DeleteExpiredRefreshTokens. This is safe for
//     the decision: both delete only tokens more than 60 s past their expiry, whose
//     signed refresh JWTs have expired too, so the refresh handler refuses them
//     before this call. RetireSessionRefreshTokens (EndBrowserSession, and a
//     sign-in's retirement of the session's other tokens) can deadlock with either
//     cleanup, because both touch the expired, unused tokens of a live session in
//     no common order. PostgreSQL then aborts one of the transactions, so a sign-in
//     or logout answers 500 once and a retry succeeds.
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
		return revokeReusedRefreshToken(ctx, q, token, &res)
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

// refuseTokenOfUser sets the refusal outcome and reports true when the user is
// disabled or is no longer at tokenVersion, the version a refresh token was issued at.
func refuseTokenOfUser(res *RefreshResult, tokenVersion int32) bool {
	switch {
	case res.User.DisabledAt.Valid:
		res.Outcome = RefreshUserDisabled
	case res.User.TokenVersion != tokenVersion:
		res.Outcome = RefreshVersionMismatch
	default:
		return false
	}
	return true
}

// revokeReusedRefreshToken decides about a token used outside the grace window: it
// increments the user's token_version, unless the user is disabled or the token's
// version is stale. The sessions a reuse at a stale version could revoke are the
// ones the user started after that version was revoked, so a stale token must not
// touch them; otherwise anyone holding one could sign the user out repeatedly.
//
// It leaves the session row as it is. The increment already ends every session of
// the user, this one included: no refresh token or DBSC operation of a session is
// honoured at another token_version.
func revokeReusedRefreshToken(ctx context.Context, q *generated.Queries, token generated.RefreshToken, res *RefreshResult) error {
	if refuseTokenOfUser(res, token.TokenVersion) {
		return nil
	}
	revoked, err := q.RevokeTokenVersion(ctx, generated.RevokeTokenVersionParams{ID: res.User.ID, TokenVersion: token.TokenVersion})
	if err != nil {
		return err
	}
	if revoked == 0 {
		// The user was read without a lock, and another revocation has committed since.
		res.Outcome = RefreshVersionMismatch
		return nil
	}
	res.Outcome = RefreshReuseDetected
	return nil
}

// rotateRefreshToken decides about an unused token: it stores the replacement,
// marks the token used by it and renews the session, unless the user is disabled
// or the token's version is stale.
func rotateRefreshToken(ctx context.Context, q *generated.Queries, p RefreshParams, token generated.RefreshToken, res *RefreshResult) error {
	if refuseTokenOfUser(res, token.TokenVersion) {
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
	if replacement.UsedAt.Valid {
		res.Outcome = RefreshGraceUnusable
		return nil
	}
	if refuseTokenOfUser(res, replacement.TokenVersion) {
		return nil
	}
	res.Outcome, res.JTI, res.ExpiresAt = RefreshGrace, replacement.Jti, replacement.ExpiresAt
	return nil
}

// DBSC challenge purposes, as dbsc_challenges.purpose stores them.
const (
	dbscPurposeRegistration = "registration"
	dbscPurposeRefresh      = "refresh"
)

// endReasonUserState is the end_reason of a session a DBSC operation ended because
// its user was disabled or is at another token_version.
const endReasonUserState = "user_state"

// endReasonSignIn is the end_reason of a session a sign-in replaced: AcceptMFACode ended
// it, or a DBSC renewal did because a newer session's access cookie came with it.
const endReasonSignIn = "sign_in"

// DBSCRefusal is the result of a DBSC store operation: DBSCAccepted, or why the
// operation did not do what was asked. Only two refusals can come with a
// committed change. DBSCSessionEnded: when the call itself found the user
// disabled or at another token_version, it ended the session (reason
// "user_state") and retired its refresh tokens before returning.
// DBSCNewerSession from RenewDBSCSession: it consumed the challenge, then ended
// the session (reason "sign_in") and retired its refresh tokens. Every other
// refusal committed nothing.
//
// Every DBSC method takes locks in RefreshBrowserSession's order: the session row
// first (LockBrowserSession), then the session's challenge and token rows, then
// nothing on users (GetUserByID only reads). No method writes a challenge or a
// refresh token of a session before it holds that session's lock.
type DBSCRefusal int

// The results of the DBSC store operations.
const (
	DBSCAccepted             DBSCRefusal = iota
	DBSCChallengeInvalid                 // unknown, used, expired, wrong purpose or another session's
	DBSCSessionEnded                     // ended, idle-expired, unknown, or ended by this call (see above)
	DBSCSessionNotRegistered             // refresh for a session with no key
	DBSCAlreadyRegistered                // registration for a session registered and not lapsed, or confirmed
	DBSCKeyChanged                       // the key was replaced after the caller loaded it
	DBSCRefreshTokenInvalid              // registration presenting no usable refresh token of the session
	DBSCNewerSession                     // the request's access cookie names a live session created after this one
)

// String names the refusal, for test failures and logs.
func (r DBSCRefusal) String() string {
	switch r {
	case DBSCAccepted:
		return "DBSCAccepted"
	case DBSCChallengeInvalid:
		return "DBSCChallengeInvalid"
	case DBSCSessionEnded:
		return "DBSCSessionEnded"
	case DBSCSessionNotRegistered:
		return "DBSCSessionNotRegistered"
	case DBSCAlreadyRegistered:
		return "DBSCAlreadyRegistered"
	case DBSCKeyChanged:
		return "DBSCKeyChanged"
	case DBSCRefreshTokenInvalid:
		return "DBSCRefreshTokenInvalid"
	case DBSCNewerSession:
		return "DBSCNewerSession"
	}
	return fmt.Sprintf("DBSCRefusal(%d)", int(r))
}

// challengeHash is the stored form of a DBSC challenge: a database read does not
// hand out live challenges.
func challengeHash(challenge string) []byte {
	h := sha256.Sum256([]byte(challenge))
	return h[:]
}

// sessionLive reports whether a locked session row may still be used at now.
func sessionLive(s generated.BrowserSession, now time.Time) bool {
	return !s.EndedAt.Valid && s.IdleExpiresAt.After(now)
}

// registrationOpen reports whether a session may register a key at now: it has
// never registered, or it registered, never confirmed, and registered at least
// lapse ago (exactly lapse ago counts as lapsed).
func registrationOpen(s generated.BrowserSession, now time.Time, lapse time.Duration) bool {
	if !s.DbscRegisteredAt.Valid {
		return true
	}
	return !s.DbscConfirmedAt.Valid && !s.DbscRegisteredAt.Time.After(now.Add(-lapse))
}

// userAllowsSession reports whether the session's user is enabled and still at the
// token_version the session was created with.
func userAllowsSession(user generated.User, s generated.BrowserSession) bool {
	return !user.DisabledAt.Valid && user.TokenVersion == s.TokenVersion
}

// endSession ends a live session for reason at now and retires its unused refresh
// tokens. The caller holds the session row's lock.
func endSession(ctx context.Context, q *generated.Queries, sessionID uuid.UUID, reason string, now time.Time) error {
	if err := q.EndBrowserSession(ctx, generated.EndBrowserSessionParams{Now: now, EndReason: reason, ID: sessionID}); err != nil {
		return err
	}
	_, err := q.RetireSessionRefreshTokens(ctx, generated.RetireSessionRefreshTokensParams{Now: now, SessionID: sessionID})
	return err
}

// OfferDBSCRegistration stores a registration challenge for the session when it
// is live, eligible and no registration challenge was created for it within
// minInterval. Eligible: never registered, or registered, unconfirmed and
// registered at least lapse ago. Returns false, nil when nothing was offered,
// including for an unknown session.
//
// A challenge created exactly minInterval before now does not throttle. The
// session row's lock is taken before any other statement, so two offers for one
// session do not both pass the throttle.
// Uses withBypassTx since browser_sessions is a global table.
func (s *Store) OfferDBSCRegistration(ctx context.Context, sessionID uuid.UUID, challenge string, now time.Time, ttl, minInterval, lapse time.Duration) (bool, error) {
	var offered bool
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		offered = false
		session, err := q.LockBrowserSession(ctx, sessionID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if !sessionLive(session, now) || !registrationOpen(session, now, lapse) {
			return nil
		}
		throttled, err := q.DBSCChallengeCreatedSince(ctx, generated.DBSCChallengeCreatedSinceParams{
			SessionID: sessionID,
			Purpose:   dbscPurposeRegistration,
			Since:     now.Add(-minInterval),
		})
		if err != nil || throttled {
			return err
		}
		if err := q.CreateDBSCChallenge(ctx, generated.CreateDBSCChallengeParams{
			ChallengeHash: challengeHash(challenge),
			SessionID:     sessionID,
			Purpose:       dbscPurposeRegistration,
			Now:           now,
			ExpiresAt:     now.Add(ttl),
		}); err != nil {
			return err
		}
		offered = true
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("offer dbsc registration: %w", err)
	}
	return offered, nil
}

// RegisterDBSCKeyParams describes the registration a verified registration proof asks for.
type RegisterDBSCKeyParams struct {
	Challenge string // the proof's jti: the registration challenge
	// RefreshJTI is the JTI of the refresh token the request presented. It must
	// be a token of the challenge's session, unused, or used at most
	// RefreshGrace before Now with an unused replacement in the session.
	RefreshJTI   uuid.UUID
	RefreshGrace time.Duration
	// CookieSessionID is the session the request's unexpired access cookie
	// names, or uuid.Nil when it carries none.
	CookieSessionID uuid.UUID
	// PublicKeyJWK is the canonical public JWK auth.VerifyDBSCRegistration
	// returns: only kty, crv, x and y, or kty, n and e, re-encoded from the
	// parsed key, never the jwk header as the browser sent it.
	PublicKeyJWK  []byte
	Alg           string // "ES256" or "RS256"
	Now           time.Time
	Lapse         time.Duration // a registered, unconfirmed session may register again this long after
	NextChallenge string        // first refresh challenge, sent in advance
	NextTTL       time.Duration // the refresh challenge expires at Now + NextTTL
}

// DBSCRegistration is RegisterDBSCKey's result.
type DBSCRegistration struct {
	Refused   DBSCRefusal    // DBSCAccepted on success
	SessionID uuid.UUID      // the challenge's session; unset for DBSCChallengeInvalid before the lock
	User      generated.User // for the new access token; set once the user was read
}

// RegisterDBSCKey consumes a registration challenge and stores the key on the
// session it was issued to, with the first refresh challenge.
//
// The challenge is looked up first, without a lock, to learn which session to
// lock, so a challenge presented a second time is DBSCChallengeInvalid whatever
// the session's state. Under the session row's lock: a session not live is
// DBSCSessionEnded; one registered and confirmed, or registered less than Lapse
// ago, is DBSCAlreadyRegistered; a p.RefreshJTI that is not a token of the
// session, unused or used at most p.RefreshGrace ago with an unused replacement
// in the session (the tokens /auth/refresh would still honour), is
// DBSCRefreshTokenInvalid. That refusal is all: a used token presented here is
// not treated as reuse, and token_version is not incremented, because
// /auth/refresh detects reuse when the token is presented there;
// a p.CookieSessionID naming another session that is live and was created after
// this one is DBSCNewerSession; a disabled user or a changed token_version ends
// the session (reason "user_state") and is DBSCSessionEnded; a challenge used
// while this call waited for the lock is DBSCChallengeInvalid, unless a
// concurrent registration of the same session used it, which the registered
// check above answers as DBSCAlreadyRegistered. The challenge is
// consumed only after those checks, so a refusal leaves it unused.
// Uses withBypassTx since browser_sessions is a global table.
func (s *Store) RegisterDBSCKey(ctx context.Context, p RegisterDBSCKeyParams) (*DBSCRegistration, error) {
	var res DBSCRegistration
	hash := challengeHash(p.Challenge)
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		res = DBSCRegistration{Refused: DBSCChallengeInvalid}
		sessionID, err := q.GetUsableDBSCChallengeSession(ctx, generated.GetUsableDBSCChallengeSessionParams{
			ChallengeHash: hash,
			Purpose:       dbscPurposeRegistration,
			Now:           p.Now,
		})
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		// The session, and its challenges with it, may have been deleted while this
		// transaction waited for the lock.
		session, err := q.LockBrowserSession(ctx, sessionID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		res.SessionID = sessionID
		if !sessionLive(session, p.Now) {
			res.Refused = DBSCSessionEnded
			return nil
		}
		if !registrationOpen(session, p.Now, p.Lapse) {
			res.Refused = DBSCAlreadyRegistered
			return nil
		}
		usable, err := refreshTokenUsableForSession(ctx, q, p.RefreshJTI, sessionID, p.Now, p.RefreshGrace)
		if err != nil {
			return err
		}
		if !usable {
			res.Refused = DBSCRefreshTokenInvalid
			return nil
		}
		superseded, err := newerLiveSession(ctx, q, p.CookieSessionID, session, p.Now)
		if err != nil {
			return err
		}
		if superseded {
			res.Refused = DBSCNewerSession
			return nil
		}
		user, err := q.GetUserByID(ctx, session.UserID)
		if err != nil {
			return err
		}
		res.User = user
		if !userAllowsSession(user, session) {
			res.Refused = DBSCSessionEnded
			return endSession(ctx, q, sessionID, endReasonUserState, p.Now)
		}
		_, err = q.UseDBSCChallengeForSession(ctx, generated.UseDBSCChallengeForSessionParams{
			Now:           p.Now,
			ChallengeHash: hash,
			Purpose:       dbscPurposeRegistration,
			SessionID:     sessionID,
		})
		if errors.Is(err, sql.ErrNoRows) {
			res.Refused = DBSCChallengeInvalid
			return nil
		}
		if err != nil {
			return err
		}
		if err := q.SetBrowserSessionDBSCKey(ctx, generated.SetBrowserSessionDBSCKeyParams{
			PublicKey: p.PublicKeyJWK,
			Alg:       p.Alg,
			Now:       p.Now,
			ID:        sessionID,
		}); err != nil {
			return err
		}
		if err := storeRefreshChallenge(ctx, q, sessionID, p.NextChallenge, p.Now, p.NextTTL); err != nil {
			return err
		}
		res.Refused = DBSCAccepted
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("register dbsc key: %w", err)
	}
	return &res, nil
}

// refreshTokenUsableForSession reports whether the refresh token jti belongs to
// the session and is unused, or is a token RefreshBrowserSession would answer
// with its replacement: used at most grace before now, with a replacement that
// exists, belongs to the session and is unused (graceRefreshToken's rule). The
// caller holds the session row's lock, so no rotation of the session's tokens
// runs meanwhile.
func refreshTokenUsableForSession(ctx context.Context, q *generated.Queries, jti, sessionID uuid.UUID, now time.Time, grace time.Duration) (bool, error) {
	token, err := q.GetRefreshToken(ctx, jti)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if token.SessionID != sessionID {
		return false, nil
	}
	if !token.UsedAt.Valid {
		return true, nil
	}
	if now.Sub(token.UsedAt.Time) > grace || !token.ReplacedByJti.Valid {
		return false, nil
	}
	replacement, err := q.GetRefreshToken(ctx, token.ReplacedByJti.UUID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return replacement.SessionID == sessionID && !replacement.UsedAt.Valid, nil
}

// newerLiveSession reports whether otherID names a session other than session
// that is live at now and was created after it. It reads the other row without
// locking it: taking a second session lock would need an order between sessions.
func newerLiveSession(ctx context.Context, q *generated.Queries, otherID uuid.UUID, session generated.BrowserSession, now time.Time) (bool, error) {
	if otherID == uuid.Nil || otherID == session.ID {
		return false, nil
	}
	other, err := q.GetBrowserSession(ctx, otherID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return sessionLive(other, now) && other.CreatedAt.After(session.CreatedAt), nil
}

// DBSCSessionKey is what the refresh endpoint needs about a session before it
// verifies a proof. It hides the generated nullable types (sql.NullTime,
// sql.NullString, and the nullable jsonb type sqlc generates for
// dbsc_public_key) from the API package.
type DBSCSessionKey struct {
	SessionID    uuid.UUID
	CreatedAt    time.Time
	Live         bool      // not ended and idle_expires_at after now
	Registered   bool      // a key is stored
	PublicKeyJWK []byte    // nil when not registered
	Alg          string    // "" when not registered
	RegisteredAt time.Time // zero when not registered
}

// LoadDBSCKey returns the session's key state at now, without a lock, or
// (nil, nil) when no session has that ID. The caller verifies the proof, then
// calls RenewDBSCSession with RegisteredAt, so a key replaced in between is
// detected under the lock.
// Uses withBypassTx since browser_sessions is a global table.
func (s *Store) LoadDBSCKey(ctx context.Context, sessionID uuid.UUID, now time.Time) (*DBSCSessionKey, error) {
	var key *DBSCSessionKey
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		key = nil
		session, err := q.GetBrowserSession(ctx, sessionID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		key = &DBSCSessionKey{
			SessionID: session.ID,
			CreatedAt: session.CreatedAt,
			Live:      sessionLive(session, now),
		}
		if session.DbscRegisteredAt.Valid {
			key.Registered = true
			key.PublicKeyJWK = session.DbscPublicKey.RawMessage
			key.Alg = session.DbscAlg.String
			key.RegisteredAt = session.DbscRegisteredAt.Time
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("load dbsc key: %w", err)
	}
	return key, nil
}

// storeRefreshChallenge stores a refresh challenge of the session created at now and
// expiring ttl later, then keeps five unused refresh challenges of the session: the
// one just stored and the four newest others. The stored one is always kept because
// the caller returns it, and its creation time can be equal to or older than another
// stored one's: the handlers pick now before they take the session lock. The caller
// holds the session row's lock.
func storeRefreshChallenge(ctx context.Context, q *generated.Queries, sessionID uuid.UUID, challenge string, now time.Time, ttl time.Duration) error {
	hash := challengeHash(challenge)
	if err := q.CreateDBSCChallenge(ctx, generated.CreateDBSCChallengeParams{
		ChallengeHash: hash,
		SessionID:     sessionID,
		Purpose:       dbscPurposeRefresh,
		Now:           now,
		ExpiresAt:     now.Add(ttl),
	}); err != nil {
		return err
	}
	return q.TrimDBSCRefreshChallenges(ctx, generated.TrimDBSCRefreshChallengesParams{SessionID: sessionID, KeptHash: hash})
}

// IssueDBSCRefreshChallenge stores a refresh challenge for a live, registered
// session and keeps at most five unused ones. An unknown, ended or idle-expired
// session is DBSCSessionEnded; a session with no key is DBSCSessionNotRegistered.
// Uses withBypassTx since browser_sessions is a global table.
func (s *Store) IssueDBSCRefreshChallenge(ctx context.Context, sessionID uuid.UUID, challenge string, now time.Time, ttl time.Duration) (DBSCRefusal, error) {
	var refused DBSCRefusal
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		refused = DBSCSessionEnded
		session, err := q.LockBrowserSession(ctx, sessionID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if !sessionLive(session, now) {
			return nil
		}
		if !session.DbscRegisteredAt.Valid {
			refused = DBSCSessionNotRegistered
			return nil
		}
		if err := storeRefreshChallenge(ctx, q, sessionID, challenge, now, ttl); err != nil {
			return err
		}
		refused = DBSCAccepted
		return nil
	})
	if err != nil {
		return DBSCSessionEnded, fmt.Errorf("issue dbsc refresh challenge: %w", err)
	}
	return refused, nil
}

// RenewDBSCParams describes the renewal a verified refresh proof asks for.
type RenewDBSCParams struct {
	SessionID       uuid.UUID
	Challenge       string    // the proof's jti
	KeyRegisteredAt time.Time // dbsc_registered_at seen by LoadDBSCKey
	// CookieSessionID is the session the request's unexpired access cookie
	// names, or uuid.Nil when it carries none.
	CookieSessionID uuid.UUID
	Now             time.Time
	IdleTTL         time.Duration // the renewal extends the session's idle expiry to Now + IdleTTL
	NextChallenge   string        // refresh challenge sent in advance with the response
	NextTTL         time.Duration // the next challenge expires at Now + NextTTL
}

// DBSCRenewal is RenewDBSCSession's result.
type DBSCRenewal struct {
	Refused      DBSCRefusal
	ConfirmedNow bool           // this renewal confirmed the session and retired its refresh tokens
	User         generated.User // for the new access token; set once the user was read
}

// RenewDBSCSession consumes a refresh challenge and renews the session; at the
// first renewal it also confirms the session and retires its refresh tokens.
//
// Under the session row's lock, in order: a session unknown, ended or not live is
// DBSCSessionEnded; one with no key is DBSCSessionNotRegistered; a key registered
// at another time than p.KeyRegisteredAt is DBSCKeyChanged; a disabled user or a
// changed token_version ends the session (reason "user_state") and is
// DBSCSessionEnded. Only then is the challenge consumed, and only if it is an
// unused, unexpired refresh challenge of this session (else DBSCChallengeInvalid),
// so a refused session does not burn a challenge and a challenge refusal ends
// nothing. After the challenge is consumed, a p.CookieSessionID naming another
// session that is live and was created after this one means a sign-in replaced
// this session in the browser: the session is ended (reason "sign_in", refresh
// tokens retired) and the result is DBSCNewerSession. Applying that rule only
// to a proof for an unused challenge keeps a replayed proof from ending a
// session. The lock serializes this with sign-in and logout, which end the
// session under the same lock: a renewal that waited on one decides on the
// ended session.
// Uses withBypassTx since browser_sessions is a global table.
func (s *Store) RenewDBSCSession(ctx context.Context, p RenewDBSCParams) (*DBSCRenewal, error) {
	var res DBSCRenewal
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		res = DBSCRenewal{Refused: DBSCSessionEnded}
		session, err := q.LockBrowserSession(ctx, p.SessionID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if !sessionLive(session, p.Now) {
			return nil
		}
		if !session.DbscRegisteredAt.Valid {
			res.Refused = DBSCSessionNotRegistered
			return nil
		}
		if !session.DbscRegisteredAt.Time.Equal(p.KeyRegisteredAt) {
			res.Refused = DBSCKeyChanged
			return nil
		}
		user, err := q.GetUserByID(ctx, session.UserID)
		if err != nil {
			return err
		}
		res.User = user
		if !userAllowsSession(user, session) {
			return endSession(ctx, q, p.SessionID, endReasonUserState, p.Now)
		}
		_, err = q.UseDBSCChallengeForSession(ctx, generated.UseDBSCChallengeForSessionParams{
			Now:           p.Now,
			ChallengeHash: challengeHash(p.Challenge),
			Purpose:       dbscPurposeRefresh,
			SessionID:     p.SessionID,
		})
		if errors.Is(err, sql.ErrNoRows) {
			res.Refused = DBSCChallengeInvalid
			return nil
		}
		if err != nil {
			return err
		}
		superseded, err := newerLiveSession(ctx, q, p.CookieSessionID, session, p.Now)
		if err != nil {
			return err
		}
		if superseded {
			res.Refused = DBSCNewerSession
			return endSession(ctx, q, p.SessionID, endReasonSignIn, p.Now)
		}
		if !session.DbscConfirmedAt.Valid {
			if err := q.ConfirmBrowserSessionDBSC(ctx, generated.ConfirmBrowserSessionDBSCParams{Now: p.Now, ID: p.SessionID}); err != nil {
				return err
			}
			if _, err := q.RetireSessionRefreshTokens(ctx, generated.RetireSessionRefreshTokensParams{Now: p.Now, SessionID: p.SessionID}); err != nil {
				return err
			}
			res.ConfirmedNow = true
		}
		if err := q.RenewBrowserSession(ctx, generated.RenewBrowserSessionParams{
			Now:           p.Now,
			IdleExpiresAt: p.Now.Add(p.IdleTTL),
			ID:            p.SessionID,
		}); err != nil {
			return err
		}
		if err := storeRefreshChallenge(ctx, q, p.SessionID, p.NextChallenge, p.Now, p.NextTTL); err != nil {
			return err
		}
		res.Refused = DBSCAccepted
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("renew dbsc session: %w", err)
	}
	return &res, nil
}

// EndBrowserSession ends a session and retires its refresh tokens. Ending an
// ended session changes nothing and is not an error, and neither is ending an
// unknown one. The database refuses a reason other than those end_reason allows.
// Uses withBypassTx since it runs from sign-in and logout before org context.
func (s *Store) EndBrowserSession(ctx context.Context, sessionID uuid.UUID, reason string, now time.Time) error {
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		return endLiveSession(ctx, q, sessionID, reason, now)
	})
	if err != nil {
		return fmt.Errorf("end browser session: %w", err)
	}
	return nil
}

// endLiveSession takes the session row's lock and ends the session as endSession does. It
// changes nothing for a session that is ended or unknown.
func endLiveSession(ctx context.Context, q *generated.Queries, sessionID uuid.UUID, reason string, now time.Time) error {
	session, err := q.LockBrowserSession(ctx, sessionID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if session.EndedAt.Valid {
		return nil
	}
	return endSession(ctx, q, sessionID, reason, now)
}
