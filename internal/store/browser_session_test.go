// ABOUTME: Integration tests for browser sessions: the schema's checks and cascades, session
// ABOUTME: creation, the refresh decision, and DBSC registration, renewal, challenges and ending.
package store_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/scarson/cvert-ops/internal/store"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// Lifetimes the refresh tests pass, matching the API's refresh token lifetime,
// grace window and session idle lifetime.
const (
	testRefreshTTL = 7 * 24 * time.Hour
	testGrace      = 30 * time.Second
	testIdleTTL    = 7 * 24 * time.Hour
)

// confirmSessionSQL marks session $1 registered and confirmed at $2 with a stub key,
// which the schema's checks require of a confirmed session.
const confirmSessionSQL = `UPDATE browser_sessions
	SET dbsc_public_key = '{"kty":"EC"}', dbsc_alg = 'ES256', dbsc_registered_at = $2, dbsc_confirmed_at = $2
	WHERE id = $1`

// testNow returns the current time at the precision PostgreSQL stores.
func testNow() time.Time {
	return time.Now().UTC().Truncate(time.Microsecond)
}

// databaseClock reads the database's clock, which can differ from the test process's.
func databaseClock(t *testing.T, ctx context.Context, db *testutil.TestDB) time.Time {
	t.Helper()
	var now time.Time
	if err := db.DB().QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatalf("read the database clock: %v", err)
	}
	return now.UTC()
}

// requireStartedAt checks the created_at of a session created with the server's time
// serverNow, between the database clock readings before and after. The insert stores the
// earlier of serverNow and its transaction's start, which lies between the two readings, so
// created_at lies between the earlier of serverNow and before and the earlier of serverNow
// and after. When serverNow is not after before, only serverNow itself is accepted. It
// assumes that the database's clock does not step backwards between the readings.
func requireStartedAt(t *testing.T, createdAt, serverNow, before, after time.Time) {
	t.Helper()
	earliest, latest := serverNow, serverNow
	if before.Before(earliest) {
		earliest = before
	}
	if after.Before(latest) {
		latest = after
	}
	if createdAt.Before(earliest) || createdAt.After(latest) {
		t.Errorf("session created_at = %v, want from %v to %v (server's time %v, database's time from %v to %v)",
			createdAt, earliest, latest, serverNow, before, after)
	}
}

// createSessionWithToken creates a session of userID and its first refresh token
// at now, at the user's current token_version, through CreateBrowserSession.
func createSessionWithToken(t *testing.T, ctx context.Context, db *testutil.TestDB, userID uuid.UUID, now time.Time) (sessionID, jti uuid.UUID) {
	t.Helper()
	jti = uuid.New()
	return createSessionWithTokenExpiring(t, ctx, db, userID, jti, now.Add(testRefreshTTL), now), jti
}

// createSessionWithTokenExpiring creates a session of userID at now, at the user's
// current token_version, whose first refresh token is jti expiring at expiresAt,
// through CreateBrowserSession. It returns the session ID.
func createSessionWithTokenExpiring(t *testing.T, ctx context.Context, db *testutil.TestDB, userID, jti uuid.UUID, expiresAt, now time.Time) uuid.UUID {
	t.Helper()
	user, err := db.GetUserByID(ctx, userID)
	if err != nil || user == nil {
		t.Fatalf("GetUserByID(%v) = %v, %v", userID, user, err)
	}
	sessionID := uuid.New()
	if err := db.CreateBrowserSession(ctx, store.NewBrowserSession{
		SessionID:        sessionID,
		UserID:           userID,
		TokenVersion:     int(user.TokenVersion),
		Now:              now,
		IdleTTL:          testIdleTTL,
		RefreshJTI:       jti,
		RefreshExpiresAt: expiresAt,
	}); err != nil {
		t.Fatalf("CreateBrowserSession: %v", err)
	}
	return sessionID
}

// insertSessionWithoutToken inserts, with raw SQL, a session of userID at token_version 1
// created at now with no refresh token, for fixtures that need a session but no token
// row, which CreateBrowserSession cannot produce. It returns the session ID.
func insertSessionWithoutToken(t *testing.T, ctx context.Context, db *testutil.TestDB, userID uuid.UUID, now time.Time) uuid.UUID {
	t.Helper()
	sessionID := uuid.New()
	if _, err := db.DB().ExecContext(ctx, `INSERT INTO browser_sessions
		(id, user_id, token_version, created_at, last_renewed_at, idle_expires_at)
		VALUES ($1, $2, 1, $3, $3, $4)`, sessionID, userID, now, now.Add(testIdleTTL)); err != nil {
		t.Fatalf("insert session: %v", err)
	}
	return sessionID
}

// markSessionConfirmed marks the session DBSC-registered and confirmed at now.
func markSessionConfirmed(t *testing.T, ctx context.Context, db *testutil.TestDB, sessionID uuid.UUID, now time.Time) {
	t.Helper()
	if _, err := db.DB().ExecContext(ctx, confirmSessionSQL, sessionID, now); err != nil {
		t.Fatalf("mark session confirmed: %v", err)
	}
}

// markSessionEnded marks the session ended by logout at now.
func markSessionEnded(t *testing.T, ctx context.Context, db *testutil.TestDB, sessionID uuid.UUID, now time.Time) {
	t.Helper()
	if _, err := db.DB().ExecContext(ctx,
		`UPDATE browser_sessions SET ended_at = $2, end_reason = 'logout' WHERE id = $1`, sessionID, now); err != nil {
		t.Fatalf("mark session ended: %v", err)
	}
}

// loadSession reads the session row, failing the test if it is missing.
func loadSession(t *testing.T, ctx context.Context, db *testutil.TestDB, sessionID uuid.UUID) generated.BrowserSession {
	t.Helper()
	row, err := generated.New(db.DB()).GetBrowserSession(ctx, sessionID)
	if err != nil {
		t.Fatalf("GetBrowserSession(%v): %v", sessionID, err)
	}
	return row
}

// loadToken reads the refresh token row, failing the test if it is missing.
func loadToken(t *testing.T, ctx context.Context, db *testutil.TestDB, jti uuid.UUID) *generated.RefreshToken {
	t.Helper()
	rt, err := db.GetRefreshToken(ctx, jti)
	if err != nil || rt == nil {
		t.Fatalf("GetRefreshToken(%v) = %v, %v; want a row", jti, rt, err)
	}
	return rt
}

// requireTokenUnused fails the test unless the token exists, unused, with no replacement.
func requireTokenUnused(t *testing.T, ctx context.Context, db *testutil.TestDB, jti uuid.UUID) {
	t.Helper()
	if rt := loadToken(t, ctx, db, jti); rt.UsedAt.Valid || rt.ReplacedByJti.Valid {
		t.Errorf("token %v = %+v, want unused with no replacement", jti, rt)
	}
}

// requireFirstLinkUnchanged fails the test unless the token jti is still used at
// usedAt and replaced by replacedBy, as the rotation that used it left it.
func requireFirstLinkUnchanged(t *testing.T, ctx context.Context, db *testutil.TestDB, jti uuid.UUID, usedAt time.Time, replacedBy uuid.UUID) {
	t.Helper()
	rt := loadToken(t, ctx, db, jti)
	if !rt.UsedAt.Valid || !rt.UsedAt.Time.Equal(usedAt) || !rt.ReplacedByJti.Valid || rt.ReplacedByJti.UUID != replacedBy {
		t.Errorf("token %v used_at, replaced_by_jti = %v, %v; want %v, %v", jti, rt.UsedAt, rt.ReplacedByJti, usedAt, replacedBy)
	}
}

// userTokenVersion returns the user's current token_version.
func userTokenVersion(t *testing.T, ctx context.Context, db *testutil.TestDB, userID uuid.UUID) int32 {
	t.Helper()
	user, err := db.GetUserByID(ctx, userID)
	if err != nil || user == nil {
		t.Fatalf("GetUserByID(%v) = %v, %v", userID, user, err)
	}
	return user.TokenVersion
}

// sessionTokenCount returns how many refresh tokens the session has.
func sessionTokenCount(t *testing.T, ctx context.Context, db *testutil.TestDB, sessionID uuid.UUID) int {
	t.Helper()
	return countRows(t, ctx, db, `SELECT count(*) FROM refresh_tokens WHERE session_id = $1`, sessionID)
}

// refreshParams builds the parameters of a refresh of presented at now, with a fresh NewJTI.
func refreshParams(presented uuid.UUID, now time.Time) store.RefreshParams {
	return store.RefreshParams{
		PresentedJTI: presented,
		NewJTI:       uuid.New(),
		Now:          now,
		RefreshTTL:   testRefreshTTL,
		Grace:        testGrace,
		IdleTTL:      testIdleTTL,
	}
}

// mustRefresh runs RefreshBrowserSession and fails the test on an error or an outcome other than want.
func mustRefresh(t *testing.T, ctx context.Context, db *testutil.TestDB, p store.RefreshParams, want store.RefreshOutcome) *store.RefreshResult {
	t.Helper()
	res, err := db.RefreshBrowserSession(ctx, p)
	if err != nil {
		t.Fatalf("RefreshBrowserSession: %v", err)
	}
	if res.Outcome != want {
		t.Fatalf("RefreshBrowserSession outcome = %v, want %v", res.Outcome, want)
	}
	return res
}

// requirePgCode fails the test unless err is a PostgreSQL error with SQLSTATE code.
func requirePgCode(t *testing.T, err error, code, what string) {
	t.Helper()
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != code {
		t.Errorf("%s: error = %v, want SQLSTATE %s", what, err, code)
	}
}

// requirePgConstraint fails the test unless err is a PostgreSQL error with SQLSTATE
// code raised by the named constraint.
func requirePgConstraint(t *testing.T, err error, code, constraint, what string) {
	t.Helper()
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != code || pgErr.ConstraintName != constraint {
		t.Errorf("%s: error = %v, want SQLSTATE %s from %s", what, err, code, constraint)
	}
}

// countRows returns the result of a count(*) query with one argument.
func countRows(t *testing.T, ctx context.Context, s *testutil.TestDB, query string, arg any) int {
	t.Helper()
	var n int
	if err := s.DB().QueryRowContext(ctx, query, arg).Scan(&n); err != nil {
		t.Fatalf("count rows: %v", err)
	}
	return n
}

func TestBrowserSessionSchema(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "session-schema@example.com", "SessionSchema", "", 0)
	now := time.Now().UTC().Truncate(time.Microsecond)
	idle := now.Add(7 * 24 * time.Hour)

	// Each refused row sets the columns listed after the required ones, from $3 (now).
	refused := []struct {
		what, columns, values, constraint string
	}{
		{"session with a key but no algorithm or registration time",
			"dbsc_public_key", `'{"kty":"EC"}'`, "browser_sessions_key_complete"},
		{"session with a key and algorithm but no registration time",
			"dbsc_public_key, dbsc_alg", `'{"kty":"EC"}', 'ES256'`, "browser_sessions_key_complete"},
		{"confirmed session without a key",
			"dbsc_confirmed_at", "$3", "browser_sessions_confirmed_needs_key"},
		{"ended session without an end reason",
			"ended_at", "$3", "browser_sessions_end_complete"},
		{"session with an unknown end reason",
			"ended_at, end_reason", "$3, 'expired'", "browser_sessions_end_reason_check"},
		{"session ended for an invalid proof, which ends no session",
			"ended_at, end_reason", "$3, 'invalid_proof'", "browser_sessions_end_reason_check"},
		{"session with an unknown key algorithm",
			"dbsc_public_key, dbsc_alg, dbsc_registered_at", `'{"kty":"EC"}', 'HS256', $3`, "browser_sessions_dbsc_alg_check"},
	}
	for _, c := range refused {
		_, err := s.DB().ExecContext(ctx, `INSERT INTO browser_sessions
			(id, user_id, token_version, created_at, last_renewed_at, idle_expires_at, `+c.columns+`)
			VALUES ($1, $2, 1, $3, $3, $4, `+c.values+`)`, uuid.New(), user.ID, now, idle)
		requirePgConstraint(t, err, "23514", c.constraint, c.what)
	}

	sessionID := uuid.New()
	if _, err := s.DB().ExecContext(ctx, `INSERT INTO browser_sessions
		(id, user_id, token_version, created_at, last_renewed_at, idle_expires_at)
		VALUES ($1, $2, 1, $3, $3, $4)`, sessionID, user.ID, now, idle); err != nil {
		t.Fatalf("insert valid session: %v", err)
	}

	_, err := s.DB().ExecContext(ctx, `INSERT INTO refresh_tokens
		(jti, user_id, token_version, expires_at, created_at) VALUES ($1, $2, 1, $3, $4)`,
		uuid.New(), user.ID, idle, now)
	requirePgCode(t, err, "23502", "refresh token without a session")

	jti := uuid.New()
	if _, err := s.DB().ExecContext(ctx, `INSERT INTO refresh_tokens
		(jti, user_id, token_version, expires_at, created_at, session_id) VALUES ($1, $2, 1, $3, $4, $5)`,
		jti, user.ID, idle, now, sessionID); err != nil {
		t.Fatalf("insert refresh token of the session: %v", err)
	}
	if _, err := s.DB().ExecContext(ctx, `INSERT INTO dbsc_challenges
		(challenge_hash, session_id, purpose, created_at, expires_at) VALUES ($1, $2, 'registration', $3, $4)`,
		[]byte("challenge-hash"), sessionID, now, now.Add(5*time.Minute)); err != nil {
		t.Fatalf("insert challenge of the session: %v", err)
	}

	if _, err := s.DB().ExecContext(ctx, `DELETE FROM browser_sessions WHERE id = $1`, sessionID); err != nil {
		t.Fatalf("delete session: %v", err)
	}
	if n := countRows(t, ctx, s, `SELECT count(*) FROM refresh_tokens WHERE session_id = $1`, sessionID); n != 0 {
		t.Errorf("refresh tokens left after deleting their session = %d, want 0", n)
	}
	if n := countRows(t, ctx, s, `SELECT count(*) FROM dbsc_challenges WHERE session_id = $1`, sessionID); n != 0 {
		t.Errorf("challenges left after deleting their session = %d, want 0", n)
	}

	deleted := s.MustCreateUser(t, ctx, "session-schema-deleted@example.com", "SessionSchemaDeleted", "", 0)
	deletedSessionID := insertSessionWithoutToken(t, ctx, s, deleted.ID, now)
	if _, err := s.DB().ExecContext(ctx, `DELETE FROM users WHERE id = $1`, deleted.ID); err != nil {
		t.Fatalf("delete user: %v", err)
	}
	if n := countRows(t, ctx, s, `SELECT count(*) FROM browser_sessions WHERE id = $1`, deletedSessionID); n != 0 {
		t.Errorf("sessions left after deleting their user = %d, want 0", n)
	}
}

func TestCreateBrowserSession_StoresSessionAndToken(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "session-create@example.com", "SessionCreate", "", 0)
	if _, err := s.IncrementTokenVersion(ctx, user.ID); err != nil {
		t.Fatalf("IncrementTokenVersion: %v", err)
	}
	now := testNow()

	before := databaseClock(t, ctx, s)
	sessionID, jti := createSessionWithToken(t, ctx, s, user.ID, now)
	after := databaseClock(t, ctx, s)

	sess := loadSession(t, ctx, s, sessionID)
	if sess.UserID != user.ID || sess.TokenVersion != 2 {
		t.Errorf("session user, token_version = %v, %d; want %v, 2", sess.UserID, sess.TokenVersion, user.ID)
	}
	requireStartedAt(t, sess.CreatedAt, now, before, after)
	if !sess.LastRenewedAt.Equal(now) || !sess.IdleExpiresAt.Equal(now.Add(testIdleTTL)) {
		t.Errorf("session last_renewed_at, idle_expires_at = %v, %v; want %v, %v",
			sess.LastRenewedAt, sess.IdleExpiresAt, now, now.Add(testIdleTTL))
	}
	if sess.EndedAt.Valid || sess.EndReason.Valid || sess.DbscPublicKey.Valid || sess.DbscAlg.Valid ||
		sess.DbscRegisteredAt.Valid || sess.DbscConfirmedAt.Valid {
		t.Errorf("session = %+v, want not ended and not registered", sess)
	}

	rt := loadToken(t, ctx, s, jti)
	if rt.SessionID != sessionID || rt.UserID != user.ID || rt.TokenVersion != 2 {
		t.Errorf("token session, user, token_version = %v, %v, %d; want %v, %v, 2", rt.SessionID, rt.UserID, rt.TokenVersion, sessionID, user.ID)
	}
	if !rt.CreatedAt.Equal(now) || !rt.ExpiresAt.Equal(now.Add(testRefreshTTL)) || rt.UsedAt.Valid || rt.ReplacedByJti.Valid {
		t.Errorf("token = %+v, want created at %v, expiring at %v, unused", rt, now, now.Add(testRefreshTTL))
	}
}

// TestCreateBrowserSession_StartIsNotAheadOfTheDatabase creates a session on a server whose
// clock runs ahead: it begins at the database's time.
func TestCreateBrowserSession_StartIsNotAheadOfTheDatabase(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "session-ahead@example.com", "SessionAhead", "", 0)
	before := databaseClock(t, ctx, s)
	ahead := before.Add(time.Hour)
	sessionID, _ := createSessionWithToken(t, ctx, s, user.ID, ahead)
	after := databaseClock(t, ctx, s)
	sess := loadSession(t, ctx, s, sessionID)
	requireStartedAt(t, sess.CreatedAt, ahead, before, after)
	if !sess.LastRenewedAt.Equal(ahead) {
		t.Errorf("last_renewed_at = %v, want the server's time %v", sess.LastRenewedAt, ahead)
	}
}

// TestGetSignInState covers both sides of the window, sessions that do not count, and that
// nothing a session goes through after its sign-in makes it younger.
func TestGetSignInState(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	const window = 10 * time.Minute
	user := s.MustCreateUser(t, ctx, "sign-in-state@example.com", "SignInState", "", 0)
	other := s.MustCreateUser(t, ctx, "sign-in-state-other@example.com", "Other", "a-hash", 1)
	now := databaseClock(t, ctx, s) // the clock the window is measured by
	require := func(what string, userID, sessionID uuid.UUID, want store.SignInState) {
		t.Helper()
		if got, err := s.AppStore.GetSignInState(ctx, userID, sessionID, window); err != nil || got != want {
			t.Errorf("%s: state = %+v (%v), want %+v", what, got, err, want)
		}
	}
	recent, stale := store.SignInState{SignedInRecently: true}, store.SignInState{} //nolint:exhaustruct // the other fields are false

	inTime, _ := createSessionWithToken(t, ctx, s, user.ID, now.Add(time.Minute-window))
	require("a minute inside the window", user.ID, inTime, recent)
	tooOld, _ := createSessionWithToken(t, ctx, s, user.ID, now.Add(-window))
	require("just past the window", user.ID, tooOld, stale)
	require("no session", user.ID, uuid.Nil, stale)
	require("another user's session", other.ID, inTime, store.SignInState{HasPassword: true, SignedInRecently: false})
	othersOwn, _ := createSessionWithToken(t, ctx, s, other.ID, now)
	require("an account with a password", other.ID, othersOwn, store.SignInState{HasPassword: true, SignedInRecently: true})
	markSessionEnded(t, ctx, s, inTime, now)
	require("an ended session", user.ID, inTime, stale)
	if _, err := s.GetSignInState(ctx, uuid.New(), inTime, window); err == nil {
		t.Error("an unknown user: no error, want one")
	}

	signedIn := now.Add(-time.Hour)
	sessionID, jti := createSessionWithToken(t, ctx, s, user.ID, signedIn)
	unmoved := func(after string) {
		t.Helper()
		if got := loadSession(t, ctx, s, sessionID).CreatedAt; !got.Equal(signedIn) {
			t.Errorf("created_at after %s = %v, want %v", after, got, signedIn)
		}
		require("after "+after, user.ID, sessionID, stale)
	}
	rotation := refreshParams(jti, now)
	mustRefresh(t, ctx, s, rotation, store.RefreshRotated)
	unmoved("a token rotation")
	mustRefresh(t, ctx, s, refreshParams(jti, now), store.RefreshGrace)
	unmoved("a refresh within the grace window")
	_, challenge := registerSession(t, ctx, s, sessionID, now)
	unmoved("a device registration")
	issue(t, ctx, s, sessionID, newChallenge(), now, store.DBSCAccepted)
	unmoved("a refresh challenge")
	mustRenew(t, ctx, s, renewParams(sessionID, challenge, now, now), store.DBSCAccepted)
	unmoved("a device-bound renewal")
}

// TestBrowserSession_AppRoleGrants runs session creation, token lookup and refresh as
// the application role (cvert_ops_app), so a missing GRANT on browser_sessions or
// refresh_tokens fails here rather than in production.
func TestBrowserSession_AppRoleGrants(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "session-grants@example.com", "SessionGrants", "", 0)
	app := s.AppStore
	created := testNow().Add(-time.Hour)
	sessionID, jti := uuid.New(), uuid.New()

	if err := app.CreateBrowserSession(ctx, store.NewBrowserSession{
		SessionID: sessionID, UserID: user.ID, TokenVersion: 1, Now: created, IdleTTL: testIdleTTL,
		RefreshJTI: jti, RefreshExpiresAt: created.Add(testRefreshTTL),
	}); err != nil {
		t.Fatalf("CreateBrowserSession as the app role: %v", err)
	}
	rt, err := app.GetRefreshToken(ctx, jti)
	if err != nil || rt == nil || rt.SessionID != sessionID {
		t.Fatalf("GetRefreshToken as the app role = %+v, %v; want the token of session %v", rt, err, sessionID)
	}
	p := refreshParams(jti, testNow())
	res, err := app.RefreshBrowserSession(ctx, p)
	if err != nil {
		t.Fatalf("RefreshBrowserSession as the app role: %v", err)
	}
	if res.Outcome != store.RefreshRotated || res.JTI != p.NewJTI {
		t.Errorf("RefreshBrowserSession as the app role = %+v, want RefreshRotated to %v", res, p.NewJTI)
	}
}

// TestCreateBrowserSession_TokenInsertFails covers a first token that cannot be
// stored: the session row is rolled back with it.
func TestCreateBrowserSession_TokenInsertFails(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "session-create-fail@example.com", "SessionCreateFail", "", 0)
	if _, err := s.DB().ExecContext(ctx, `ALTER TABLE refresh_tokens ADD CONSTRAINT test_refuse_insert CHECK (false) NOT VALID`); err != nil {
		t.Fatalf("add refusing constraint: %v", err)
	}
	now := testNow()
	sessionID := uuid.New()

	err := s.CreateBrowserSession(ctx, store.NewBrowserSession{
		SessionID: sessionID, UserID: user.ID, TokenVersion: 1, Now: now, IdleTTL: testIdleTTL,
		RefreshJTI: uuid.New(), RefreshExpiresAt: now.Add(testRefreshTTL),
	})
	requirePgCode(t, err, "23514", "CreateBrowserSession with a refused token insert")
	if n := countRows(t, ctx, s, `SELECT count(*) FROM browser_sessions WHERE id = $1`, sessionID); n != 0 {
		t.Errorf("session rows after a failed create = %d, want 0", n)
	}
}

// TestRefreshBrowserSession_Rotates covers a refresh of an unused token, then a
// second refresh of the same token inside the grace window, which stores nothing.
func TestRefreshBrowserSession_Rotates(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "refresh-rotate@example.com", "RefreshRotate", "", 0)
	if _, err := s.IncrementTokenVersion(ctx, user.ID); err != nil {
		t.Fatalf("IncrementTokenVersion: %v", err)
	}
	created := testNow().Add(-time.Hour)
	sessionID, oldJTI := createSessionWithToken(t, ctx, s, user.ID, created)
	now := testNow()

	p := refreshParams(oldJTI, now)
	res := mustRefresh(t, ctx, s, p, store.RefreshRotated)
	if res.User.ID != user.ID || res.SessionID != sessionID || res.JTI != p.NewJTI || !res.ExpiresAt.Equal(now.Add(testRefreshTTL)) {
		t.Errorf("result = %+v, want user %v, session %v, JTI %v expiring %v", res, user.ID, sessionID, p.NewJTI, now.Add(testRefreshTTL))
	}

	old := loadToken(t, ctx, s, oldJTI)
	if !old.UsedAt.Valid || !old.UsedAt.Time.Equal(now) || old.ReplacedByJti.UUID != p.NewJTI {
		t.Errorf("old token = %+v, want used at %v and replaced by %v", old, now, p.NewJTI)
	}
	replacement := loadToken(t, ctx, s, p.NewJTI)
	if replacement.UserID != user.ID || replacement.TokenVersion != 2 || replacement.SessionID != sessionID ||
		replacement.UsedAt.Valid || replacement.ReplacedByJti.Valid {
		t.Errorf("replacement = %+v, want unused token of user %v in session %v at token_version 2", replacement, user.ID, sessionID)
	}
	if !replacement.ExpiresAt.Equal(now.Add(testRefreshTTL)) || !replacement.CreatedAt.Equal(now) {
		t.Errorf("replacement expires_at, created_at = %v, %v; want %v, %v", replacement.ExpiresAt, replacement.CreatedAt, now.Add(testRefreshTTL), now)
	}
	sess := loadSession(t, ctx, s, sessionID)
	if !sess.LastRenewedAt.Equal(now) || !sess.IdleExpiresAt.Equal(now.Add(testIdleTTL)) || !sess.CreatedAt.Equal(created) {
		t.Errorf("session created_at, last_renewed_at, idle_expires_at = %v, %v, %v; want %v, %v, %v",
			sess.CreatedAt, sess.LastRenewedAt, sess.IdleExpiresAt, created, now, now.Add(testIdleTTL))
	}

	second := refreshParams(oldJTI, now.Add(time.Second))
	res = mustRefresh(t, ctx, s, second, store.RefreshGrace)
	if res.JTI != p.NewJTI {
		t.Errorf("second refresh JTI = %v, want the first replacement %v", res.JTI, p.NewJTI)
	}
	assertRefreshTokenAbsent(t, s, ctx, second.NewJTI)
	assertRefreshTokenReplacedBy(t, s, ctx, oldJTI, p.NewJTI)
	requireFirstLinkUnchanged(t, ctx, s, oldJTI, now, p.NewJTI)
	requireTokenUnused(t, ctx, s, p.NewJTI)
	if n := sessionTokenCount(t, ctx, s, sessionID); n != 2 {
		t.Errorf("session tokens = %d, want 2", n)
	}
}

func TestRefreshBrowserSession_UnknownToken(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	p := refreshParams(uuid.New(), testNow())
	res := mustRefresh(t, ctx, s, p, store.RefreshUnknownToken)
	if res.User.ID != uuid.Nil || res.SessionID != uuid.Nil {
		t.Errorf("result = %+v, want no user and no session", res)
	}
	assertRefreshTokenAbsent(t, s, ctx, p.NewJTI)
}

// rotateOnce creates a session with its first token at created and rotates it at
// rotated, returning the session, the used token and its replacement.
func rotateOnce(t *testing.T, ctx context.Context, db *testutil.TestDB, userID uuid.UUID, created, rotated time.Time) (sessionID, oldJTI, replacementJTI uuid.UUID) {
	t.Helper()
	sessionID, oldJTI = createSessionWithToken(t, ctx, db, userID, created)
	p := refreshParams(oldJTI, rotated)
	mustRefresh(t, ctx, db, p, store.RefreshRotated)
	return sessionID, oldJTI, p.NewJTI
}

func TestRefreshBrowserSession_GraceReturnsReplacement(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "refresh-grace@example.com", "RefreshGrace", "", 0)
	rotated := testNow()
	sessionID, oldJTI, replacementJTI := rotateOnce(t, ctx, s, user.ID, rotated.Add(-time.Hour), rotated)
	replacement := loadToken(t, ctx, s, replacementJTI)
	requireFirstLinkUnchanged(t, ctx, s, oldJTI, rotated, replacementJTI)

	p := refreshParams(oldJTI, rotated.Add(10*time.Second))
	res := mustRefresh(t, ctx, s, p, store.RefreshGrace)
	if res.JTI != replacementJTI || !res.ExpiresAt.Equal(replacement.ExpiresAt) || res.User.ID != user.ID || res.SessionID != sessionID {
		t.Errorf("result = %+v, want replacement %v expiring %v of user %v in session %v",
			res, replacementJTI, replacement.ExpiresAt, user.ID, sessionID)
	}
	assertRefreshTokenAbsent(t, s, ctx, p.NewJTI)
	requireFirstLinkUnchanged(t, ctx, s, oldJTI, rotated, replacementJTI)
	requireTokenUnused(t, ctx, s, replacementJTI)
	if n := sessionTokenCount(t, ctx, s, sessionID); n != 2 {
		t.Errorf("session tokens = %d, want 2", n)
	}
	if sess := loadSession(t, ctx, s, sessionID); !sess.LastRenewedAt.Equal(rotated) {
		t.Errorf("session last_renewed_at = %v, want %v (a grace refresh renews nothing)", sess.LastRenewedAt, rotated)
	}
}

func TestRefreshBrowserSession_GraceBoundary(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "refresh-grace-edge@example.com", "RefreshGraceEdge", "", 0)
	rotated := testNow()
	_, oldJTI, replacementJTI := rotateOnce(t, ctx, s, user.ID, rotated.Add(-time.Hour), rotated)

	res := mustRefresh(t, ctx, s, refreshParams(oldJTI, rotated.Add(testGrace)), store.RefreshGrace)
	if res.JTI != replacementJTI {
		t.Errorf("grace JTI = %v, want %v", res.JTI, replacementJTI)
	}
	if v := userTokenVersion(t, ctx, s, user.ID); v != 1 {
		t.Errorf("token_version after a refresh at the window's end = %d, want 1", v)
	}

	mustRefresh(t, ctx, s, refreshParams(oldJTI, rotated.Add(testGrace+time.Microsecond)), store.RefreshReuseDetected)
	if v := userTokenVersion(t, ctx, s, user.ID); v != 2 {
		t.Errorf("token_version after a refresh just past the window = %d, want 2", v)
	}
}

func TestRefreshBrowserSession_GraceReplacementUsed(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "refresh-grace-used@example.com", "RefreshGraceUsed", "", 0)
	rotated := testNow()
	sessionID, oldJTI, replacementJTI := rotateOnce(t, ctx, s, user.ID, rotated.Add(-time.Hour), rotated)
	mustRefresh(t, ctx, s, refreshParams(replacementJTI, rotated.Add(time.Second)), store.RefreshRotated)
	tokensBefore := sessionTokenCount(t, ctx, s, sessionID)

	p := refreshParams(oldJTI, rotated.Add(2*time.Second))
	res := mustRefresh(t, ctx, s, p, store.RefreshGraceUnusable)
	if res.User.ID != user.ID || res.SessionID != sessionID {
		t.Errorf("result = %+v, want user %v and session %v", res, user.ID, sessionID)
	}
	assertRefreshTokenAbsent(t, s, ctx, p.NewJTI)
	if n := sessionTokenCount(t, ctx, s, sessionID); n != tokensBefore {
		t.Errorf("session tokens = %d, want %d", n, tokensBefore)
	}
	if v := userTokenVersion(t, ctx, s, user.ID); v != 1 {
		t.Errorf("token_version = %d, want 1", v)
	}

	// A token used with no replacement at all is unusable in the window too.
	_, noReplacementJTI := createSessionWithToken(t, ctx, s, user.ID, rotated)
	if _, err := s.DB().ExecContext(ctx, `UPDATE refresh_tokens SET used_at = $2 WHERE jti = $1`, noReplacementJTI, rotated); err != nil {
		t.Fatalf("mark token used without a replacement: %v", err)
	}
	mustRefresh(t, ctx, s, refreshParams(noReplacementJTI, rotated.Add(time.Second)), store.RefreshGraceUnusable)
}

func TestRefreshBrowserSession_GraceVersionMismatch(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "refresh-grace-version@example.com", "RefreshGraceVersion", "", 0)
	rotated := testNow()
	sessionID, oldJTI, replacementJTI := rotateOnce(t, ctx, s, user.ID, rotated.Add(-time.Hour), rotated)
	if _, err := s.IncrementTokenVersion(ctx, user.ID); err != nil {
		t.Fatalf("IncrementTokenVersion: %v", err)
	}

	p := refreshParams(oldJTI, rotated.Add(time.Second))
	res := mustRefresh(t, ctx, s, p, store.RefreshVersionMismatch)
	if res.User.ID != user.ID || res.User.TokenVersion != 2 {
		t.Errorf("result user = %+v, want user %v at token_version 2", res.User, user.ID)
	}
	assertRefreshTokenAbsent(t, s, ctx, p.NewJTI)
	requireTokenUnused(t, ctx, s, replacementJTI)
	if n := sessionTokenCount(t, ctx, s, sessionID); n != 2 {
		t.Errorf("session tokens = %d, want 2", n)
	}
	if v := userTokenVersion(t, ctx, s, user.ID); v != 2 {
		t.Errorf("token_version = %d, want 2 (no further increment)", v)
	}
}

func TestRefreshBrowserSession_ReuseIncrementsTokenVersion(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "refresh-reuse@example.com", "RefreshReuse", "", 0)
	rotated := testNow().Add(-time.Hour)
	sessionID, oldJTI, replacementJTI := rotateOnce(t, ctx, s, user.ID, rotated.Add(-time.Hour), rotated)

	p := refreshParams(oldJTI, testNow())
	res := mustRefresh(t, ctx, s, p, store.RefreshReuseDetected)
	if res.User.ID != user.ID || res.SessionID != sessionID {
		t.Errorf("result = %+v, want user %v and session %v", res, user.ID, sessionID)
	}
	if v := userTokenVersion(t, ctx, s, user.ID); v != 2 {
		t.Errorf("token_version = %d, want 2", v)
	}
	assertRefreshTokenAbsent(t, s, ctx, p.NewJTI)
	assertRefreshTokenReplacedBy(t, s, ctx, oldJTI, replacementJTI)
	requireTokenUnused(t, ctx, s, replacementJTI)
	if sess := loadSession(t, ctx, s, sessionID); !sess.LastRenewedAt.Equal(rotated) {
		t.Errorf("session last_renewed_at = %v, want %v", sess.LastRenewedAt, rotated)
	}
}

// A reuse detected while another revocation of the user commits increments nothing
// more: the token belongs to the version that revocation ended, and a second
// increment would end a session the user has started in between.
func TestRefreshBrowserSession_ReuseBehindAnotherRevocation(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	user := s.MustCreateUser(t, ctx, "refresh-reuse-race@example.com", "RefreshReuseRace", "", 0)
	rotated := testNow().Add(-time.Hour)
	_, oldJTI, _ := rotateOnce(t, ctx, s, user.ID, rotated.Add(-time.Hour), rotated)

	tx, err := s.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	if _, err := tx.ExecContext(ctx, "UPDATE users SET token_version = token_version + 1 WHERE id = $1", user.ID); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	done := make(chan lockedCall[*store.RefreshResult], 1)
	go func() {
		res, err := s.RefreshBrowserSession(ctx, refreshParams(oldJTI, testNow()))
		done <- lockedCall[*store.RefreshResult]{res, err}
	}()
	s.WaitForLockWait(t, ctx, "UPDATE users SET token_version", nil)
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}

	if got := <-done; got.err != nil || got.res.Outcome != store.RefreshVersionMismatch {
		t.Errorf("refresh = %+v, %v; want %v", got.res, got.err, store.RefreshVersionMismatch)
	}
	if v := userTokenVersion(t, ctx, s, user.ID); v != user.TokenVersion+1 {
		t.Errorf("token_version = %d, want %d (one increment)", v, user.TokenVersion+1)
	}
}

// A used token presented after the grace window again, once its reuse has revoked
// the user's sessions, belongs to a revoked version: it must not revoke the
// sessions the user has started since.
func TestRefreshBrowserSession_ReuseOfRevokedToken(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "refresh-reuse-twice@example.com", "RefreshReuseTwice", "", 0)
	rotated := testNow().Add(-time.Hour)
	sessionID, oldJTI, replacementJTI := rotateOnce(t, ctx, s, user.ID, rotated.Add(-time.Hour), rotated)
	mustRefresh(t, ctx, s, refreshParams(oldJTI, testNow()), store.RefreshReuseDetected)
	before := snapshotSession(t, ctx, s, sessionID)

	p := refreshParams(oldJTI, testNow())
	res := mustRefresh(t, ctx, s, p, store.RefreshVersionMismatch)
	if res.User.ID != user.ID || res.User.TokenVersion != 2 || res.SessionID != sessionID {
		t.Errorf("result = %+v, want user %v at token_version 2 and session %v", res, user.ID, sessionID)
	}
	if v := userTokenVersion(t, ctx, s, user.ID); v != 2 {
		t.Errorf("token_version = %d, want 2 (one increment for one detected reuse)", v)
	}
	assertRefreshTokenAbsent(t, s, ctx, p.NewJTI)
	requireFirstLinkUnchanged(t, ctx, s, oldJTI, rotated, replacementJTI)
	requireSessionUnchanged(t, ctx, s, sessionID, before)
}

func TestRefreshBrowserSession_DisabledUser(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	t.Run("unused token", func(t *testing.T) {
		user := s.MustCreateUser(t, ctx, "refresh-disabled@example.com", "RefreshDisabled", "", 0)
		now := testNow()
		sessionID, jti := createSessionWithToken(t, ctx, s, user.ID, now.Add(-time.Hour))
		if _, err := s.AdminDisableUser(ctx, user.ID); err != nil {
			t.Fatalf("AdminDisableUser: %v", err)
		}

		p := refreshParams(jti, now)
		res := mustRefresh(t, ctx, s, p, store.RefreshUserDisabled)
		if res.User.ID != user.ID || !res.User.DisabledAt.Valid {
			t.Errorf("result user = %+v, want disabled user %v", res.User, user.ID)
		}
		requireTokenUnused(t, ctx, s, jti)
		assertRefreshTokenAbsent(t, s, ctx, p.NewJTI)
		if sess := loadSession(t, ctx, s, sessionID); !sess.LastRenewedAt.Equal(now.Add(-time.Hour)) {
			t.Errorf("session last_renewed_at = %v, want %v", sess.LastRenewedAt, now.Add(-time.Hour))
		}
	})

	t.Run("used token in the grace window", func(t *testing.T) {
		user := s.MustCreateUser(t, ctx, "refresh-disabled-grace@example.com", "RefreshDisabledGrace", "", 0)
		rotated := testNow()
		sessionID, oldJTI, replacementJTI := rotateOnce(t, ctx, s, user.ID, rotated.Add(-time.Hour), rotated)
		if _, err := s.AdminDisableUser(ctx, user.ID); err != nil {
			t.Fatalf("AdminDisableUser: %v", err)
		}
		versionBefore := userTokenVersion(t, ctx, s, user.ID)

		p := refreshParams(oldJTI, rotated.Add(time.Second))
		res := mustRefresh(t, ctx, s, p, store.RefreshUserDisabled)
		if res.User.ID != user.ID || !res.User.DisabledAt.Valid || res.SessionID != sessionID ||
			res.JTI != uuid.Nil || !res.ExpiresAt.IsZero() {
			t.Errorf("result = %+v, want disabled user %v in session %v and no replacement", res, user.ID, sessionID)
		}
		requireTokenUnused(t, ctx, s, replacementJTI)
		requireFirstLinkUnchanged(t, ctx, s, oldJTI, rotated, replacementJTI)
		assertRefreshTokenAbsent(t, s, ctx, p.NewJTI)
		if n := sessionTokenCount(t, ctx, s, sessionID); n != 2 {
			t.Errorf("session tokens = %d, want 2", n)
		}
		if sess := loadSession(t, ctx, s, sessionID); !sess.LastRenewedAt.Equal(rotated) {
			t.Errorf("session last_renewed_at = %v, want %v", sess.LastRenewedAt, rotated)
		}
		if v := userTokenVersion(t, ctx, s, user.ID); v != versionBefore {
			t.Errorf("token_version = %d, want %d (unchanged by the refresh)", v, versionBefore)
		}
	})

	t.Run("used token after the grace window, at the current version", func(t *testing.T) {
		user := s.MustCreateUser(t, ctx, "refresh-disabled-reuse@example.com", "RefreshDisabledReuse", "", 0)
		rotated := testNow().Add(-time.Hour)
		sessionID, oldJTI, replacementJTI := rotateOnce(t, ctx, s, user.ID, rotated.Add(-time.Hour), rotated)
		setUserDisabled(t, ctx, s, user.ID, testNow())

		p := refreshParams(oldJTI, testNow())
		res := mustRefresh(t, ctx, s, p, store.RefreshUserDisabled)
		if res.User.ID != user.ID || !res.User.DisabledAt.Valid || res.SessionID != sessionID {
			t.Errorf("result = %+v, want disabled user %v in session %v", res, user.ID, sessionID)
		}
		requireFirstLinkUnchanged(t, ctx, s, oldJTI, rotated, replacementJTI)
		assertRefreshTokenAbsent(t, s, ctx, p.NewJTI)
		if v := userTokenVersion(t, ctx, s, user.ID); v != 1 {
			t.Errorf("token_version = %d, want 1 (unchanged by the refresh)", v)
		}
	})
}

func TestRefreshBrowserSession_VersionMismatch(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "refresh-version@example.com", "RefreshVersion", "", 0)
	now := testNow()
	sessionID, jti := createSessionWithToken(t, ctx, s, user.ID, now.Add(-time.Hour))
	if _, err := s.IncrementTokenVersion(ctx, user.ID); err != nil {
		t.Fatalf("IncrementTokenVersion: %v", err)
	}

	p := refreshParams(jti, now)
	res := mustRefresh(t, ctx, s, p, store.RefreshVersionMismatch)
	if res.User.ID != user.ID || res.SessionID != sessionID {
		t.Errorf("result = %+v, want user %v and session %v", res, user.ID, sessionID)
	}
	requireTokenUnused(t, ctx, s, jti)
	assertRefreshTokenAbsent(t, s, ctx, p.NewJTI)
	if v := userTokenVersion(t, ctx, s, user.ID); v != 2 {
		t.Errorf("token_version = %d, want 2", v)
	}
	if sess := loadSession(t, ctx, s, sessionID); !sess.LastRenewedAt.Equal(now.Add(-time.Hour)) {
		t.Errorf("session last_renewed_at = %v, want %v", sess.LastRenewedAt, now.Add(-time.Hour))
	}
}

func TestRefreshBrowserSession_ConfirmedSession(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "refresh-confirmed@example.com", "RefreshConfirmed", "", 0)
	now := testNow()
	sessionID, jti := createSessionWithToken(t, ctx, s, user.ID, now.Add(-time.Hour))
	markSessionConfirmed(t, ctx, s, sessionID, now.Add(-time.Minute))
	before := snapshotSession(t, ctx, s, sessionID)

	p := refreshParams(jti, now)
	res := mustRefresh(t, ctx, s, p, store.RefreshSessionClosed)
	if !res.Confirmed || res.User.ID != user.ID || res.SessionID != sessionID {
		t.Errorf("result = %+v, want a confirmed closed session %v of user %v", res, sessionID, user.ID)
	}
	requireSessionUnchanged(t, ctx, s, sessionID, before)
	requireTokenUnused(t, ctx, s, jti)
	assertRefreshTokenAbsent(t, s, ctx, p.NewJTI)
	if v := userTokenVersion(t, ctx, s, user.ID); v != 1 {
		t.Errorf("token_version = %d, want 1", v)
	}
}

func TestRefreshBrowserSession_EndedSession(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	t.Run("unused token", func(t *testing.T) {
		user := s.MustCreateUser(t, ctx, "refresh-ended@example.com", "RefreshEnded", "", 0)
		now := testNow()
		sessionID, jti := createSessionWithToken(t, ctx, s, user.ID, now.Add(-time.Hour))
		markSessionEnded(t, ctx, s, sessionID, now.Add(-time.Minute))
		before := snapshotSession(t, ctx, s, sessionID)

		p := refreshParams(jti, now)
		res := mustRefresh(t, ctx, s, p, store.RefreshSessionClosed)
		if res.Confirmed || res.User.ID != user.ID || res.SessionID != sessionID {
			t.Errorf("result = %+v, want an ended, unconfirmed session %v of user %v", res, sessionID, user.ID)
		}
		requireSessionUnchanged(t, ctx, s, sessionID, before)
		requireTokenUnused(t, ctx, s, jti)
		assertRefreshTokenAbsent(t, s, ctx, p.NewJTI)
		if v := userTokenVersion(t, ctx, s, user.ID); v != 1 {
			t.Errorf("token_version = %d, want 1", v)
		}
	})

	t.Run("used token past the grace window", func(t *testing.T) {
		user := s.MustCreateUser(t, ctx, "refresh-ended-used@example.com", "RefreshEndedUsed", "", 0)
		rotated := testNow().Add(-time.Hour)
		sessionID, oldJTI, _ := rotateOnce(t, ctx, s, user.ID, rotated.Add(-time.Hour), rotated)
		markSessionEnded(t, ctx, s, sessionID, rotated.Add(time.Minute))
		before := snapshotSession(t, ctx, s, sessionID)

		mustRefresh(t, ctx, s, refreshParams(oldJTI, testNow()), store.RefreshSessionClosed)
		requireSessionUnchanged(t, ctx, s, sessionID, before)
		if v := userTokenVersion(t, ctx, s, user.ID); v != 1 {
			t.Errorf("token_version = %d, want 1 (a closed session is not a reuse)", v)
		}
	})
}

// TestRefreshBrowserSession_IdleExpiredSession covers a session not renewed within its
// idle lifetime: a refresh of its unused, unexpired token reports the session closed
// and changes nothing. A session whose idle expiry is still after Now rotates.
func TestRefreshBrowserSession_IdleExpiredSession(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	t.Run("idle expiry passed", func(t *testing.T) {
		user := s.MustCreateUser(t, ctx, "refresh-idle@example.com", "RefreshIdle", "", 0)
		now := testNow()
		created := now.Add(-testIdleTTL - time.Hour)
		jti := uuid.New()
		sessionID := createSessionWithTokenExpiring(t, ctx, s, user.ID, jti, now.Add(time.Hour), created)

		p := refreshParams(jti, now)
		res := mustRefresh(t, ctx, s, p, store.RefreshSessionClosed)
		if res.Confirmed || res.User.ID != user.ID || res.SessionID != sessionID {
			t.Errorf("result = %+v, want an unconfirmed closed session %v of user %v", res, sessionID, user.ID)
		}
		requireTokenUnused(t, ctx, s, jti)
		assertRefreshTokenAbsent(t, s, ctx, p.NewJTI)
		sess := loadSession(t, ctx, s, sessionID)
		if !sess.LastRenewedAt.Equal(created) || !sess.IdleExpiresAt.Equal(created.Add(testIdleTTL)) || sess.EndedAt.Valid {
			t.Errorf("session last_renewed_at, idle_expires_at, ended_at = %v, %v, %v; want %v, %v, not ended",
				sess.LastRenewedAt, sess.IdleExpiresAt, sess.EndedAt, created, created.Add(testIdleTTL))
		}
		if v := userTokenVersion(t, ctx, s, user.ID); v != 1 {
			t.Errorf("token_version = %d, want 1", v)
		}
	})

	t.Run("used token past the grace window", func(t *testing.T) {
		user := s.MustCreateUser(t, ctx, "refresh-idle-used@example.com", "RefreshIdleUsed", "", 0)
		now := testNow()
		rotated := now.Add(-testIdleTTL - time.Hour)
		sessionID, oldJTI, replacementJTI := rotateOnce(t, ctx, s, user.ID, rotated.Add(-time.Hour), rotated)

		p := refreshParams(oldJTI, now)
		res := mustRefresh(t, ctx, s, p, store.RefreshSessionClosed)
		if res.Confirmed || res.User.ID != user.ID || res.SessionID != sessionID {
			t.Errorf("result = %+v, want an unconfirmed closed session %v of user %v", res, sessionID, user.ID)
		}
		if v := userTokenVersion(t, ctx, s, user.ID); v != 1 {
			t.Errorf("token_version = %d, want 1 (an idle-expired session is not a reuse)", v)
		}
		assertRefreshTokenAbsent(t, s, ctx, p.NewJTI)
		requireFirstLinkUnchanged(t, ctx, s, oldJTI, rotated, replacementJTI)
		requireTokenUnused(t, ctx, s, replacementJTI)
		if n := sessionTokenCount(t, ctx, s, sessionID); n != 2 {
			t.Errorf("session tokens = %d, want 2", n)
		}
		if sess := loadSession(t, ctx, s, sessionID); !sess.LastRenewedAt.Equal(rotated) {
			t.Errorf("session last_renewed_at = %v, want %v", sess.LastRenewedAt, rotated)
		}
	})

	t.Run("idle expiry at Now", func(t *testing.T) {
		user := s.MustCreateUser(t, ctx, "refresh-idle-edge@example.com", "RefreshIdleEdge", "", 0)
		now := testNow()
		created := now.Add(-testIdleTTL)
		jti := uuid.New()
		createSessionWithTokenExpiring(t, ctx, s, user.ID, jti, now.Add(time.Hour), created)

		p := refreshParams(jti, now)
		mustRefresh(t, ctx, s, p, store.RefreshSessionClosed)
		requireTokenUnused(t, ctx, s, jti)
		assertRefreshTokenAbsent(t, s, ctx, p.NewJTI)
	})

	t.Run("idle expiry just after Now", func(t *testing.T) {
		user := s.MustCreateUser(t, ctx, "refresh-idle-live@example.com", "RefreshIdleLive", "", 0)
		now := testNow()
		created := now.Add(-testIdleTTL + time.Microsecond)
		jti := uuid.New()
		createSessionWithTokenExpiring(t, ctx, s, user.ID, jti, now.Add(time.Hour), created)

		mustRefresh(t, ctx, s, refreshParams(jti, now), store.RefreshRotated)
	})
}

// refreshCall is the result of one RefreshBrowserSession call run in a goroutine.
type refreshCall struct {
	p   store.RefreshParams
	res *store.RefreshResult
	err error
}

// startRefresh runs RefreshBrowserSession in a goroutine bounded by a deadline.
// The result arrives on result, and finished is closed once the call has returned.
func startRefresh(ctx context.Context, db *testutil.TestDB, p store.RefreshParams) (result <-chan refreshCall, finished <-chan struct{}) {
	out := make(chan refreshCall, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		callCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		res, err := db.RefreshBrowserSession(callCtx, p)
		out <- refreshCall{p: p, res: res, err: err}
	}()
	return out, done
}

// awaitRefresh returns the call's result, failing the test if it does not arrive in time.
func awaitRefresh(t *testing.T, call <-chan refreshCall) refreshCall {
	t.Helper()
	select {
	case r := <-call:
		return r
	case <-time.After(30 * time.Second):
		t.Fatal("refresh call did not return")
	}
	return refreshCall{}
}

// sessionLock is a test transaction holding a session row's lock, and the refresh
// calls started against it.
type sessionLock struct {
	*sql.Tx
	calls []<-chan struct{} // each closed when its call has returned
}

// lockSession begins a transaction holding the session row's lock. When the test
// ends, the transaction is rolled back (a no-op once it was committed) and the
// cleanup waits for every call started with startRefresh, so a failed test does
// not leave calls running while its database is torn down.
func lockSession(t *testing.T, ctx context.Context, db *testutil.TestDB, sessionID uuid.UUID) *sessionLock {
	t.Helper()
	tx, err := db.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	lock := &sessionLock{Tx: tx}
	t.Cleanup(func() {
		_ = tx.Rollback()
		for _, finished := range lock.calls {
			select {
			case <-finished:
			case <-time.After(30 * time.Second):
				t.Error("a refresh call did not return after the session lock was released")
			}
		}
	})
	if _, err := lock.ExecContext(ctx, `SELECT 1 FROM browser_sessions WHERE id = $1 FOR UPDATE`, sessionID); err != nil {
		t.Fatalf("lock session: %v", err)
	}
	return lock
}

// startRefresh starts a RefreshBrowserSession call, as the package-level
// startRefresh does, that the test's cleanup waits for.
func (l *sessionLock) startRefresh(ctx context.Context, db *testutil.TestDB, p store.RefreshParams) (result <-chan refreshCall, finished <-chan struct{}) {
	result, finished = startRefresh(ctx, db, p)
	l.calls = append(l.calls, finished)
	return result, finished
}

// TestRefreshBrowserSession_ConcurrentSameToken covers two refreshes of one unused
// token, both waiting on the session lock: exactly one rotates, the other gets the
// winner's replacement through the grace window, and only one replacement is stored.
func TestRefreshBrowserSession_ConcurrentSameToken(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "refresh-race@example.com", "RefreshRace", "", 0)
	now := testNow()
	sessionID, oldJTI := createSessionWithToken(t, ctx, s, user.ID, now.Add(-time.Hour))

	lock := lockSession(t, ctx, s, sessionID)
	callA, finishedA := lock.startRefresh(ctx, s, refreshParams(oldJTI, now))
	s.WaitForLockWaiters(t, ctx, "LockBrowserSession", 1, finishedA)
	callB, finishedB := lock.startRefresh(ctx, s, refreshParams(oldJTI, now.Add(time.Millisecond)))
	s.WaitForLockWaiters(t, ctx, "LockBrowserSession", 2, finishedA, finishedB)
	if err := lock.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}

	a, b := awaitRefresh(t, callA), awaitRefresh(t, callB)
	if a.err != nil || b.err != nil {
		t.Fatalf("RefreshBrowserSession errors = %v, %v", a.err, b.err)
	}
	winner, loser := a, b
	if b.res.Outcome == store.RefreshRotated {
		winner, loser = b, a
	}
	if winner.res.Outcome != store.RefreshRotated || loser.res.Outcome != store.RefreshGrace {
		t.Fatalf("outcomes = %v, %v; want one RefreshRotated and one RefreshGrace", a.res.Outcome, b.res.Outcome)
	}
	if loser.res.JTI != winner.p.NewJTI {
		t.Errorf("grace JTI = %v, want the winner's replacement %v", loser.res.JTI, winner.p.NewJTI)
	}
	assertRefreshTokenReplacedBy(t, s, ctx, oldJTI, winner.p.NewJTI)
	assertRefreshTokenAbsent(t, s, ctx, loser.p.NewJTI)
	if n := sessionTokenCount(t, ctx, s, sessionID); n != 2 {
		t.Errorf("session tokens = %d, want 2 (the first token and one replacement)", n)
	}
	if sess := loadSession(t, ctx, s, sessionID); !sess.LastRenewedAt.Equal(winner.p.Now) {
		t.Errorf("session last_renewed_at = %v, want the winner's %v", sess.LastRenewedAt, winner.p.Now)
	}
}

// TestRefreshBrowserSession_WaitsForSessionLock covers a refresh that waits on the
// session lock while another transaction confirms the session: the refresh decides
// on the confirmed session and stores nothing.
func TestRefreshBrowserSession_WaitsForSessionLock(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "refresh-lock@example.com", "RefreshLock", "", 0)
	now := testNow()
	sessionID, jti := createSessionWithToken(t, ctx, s, user.ID, now.Add(-time.Hour))

	lock := lockSession(t, ctx, s, sessionID)
	p := refreshParams(jti, now)
	call, finished := lock.startRefresh(ctx, s, p)
	s.WaitForLockWait(t, ctx, "LockBrowserSession", finished)
	if _, err := lock.ExecContext(ctx, confirmSessionSQL, sessionID, now); err != nil {
		t.Fatalf("confirm session: %v", err)
	}
	if err := lock.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}

	r := awaitRefresh(t, call)
	if r.err != nil {
		t.Fatalf("RefreshBrowserSession: %v", r.err)
	}
	if r.res.Outcome != store.RefreshSessionClosed || !r.res.Confirmed {
		t.Errorf("result = %+v, want RefreshSessionClosed with Confirmed", r.res)
	}
	requireTokenUnused(t, ctx, s, jti)
	assertRefreshTokenAbsent(t, s, ctx, p.NewJTI)
}

// TestRefreshBrowserSession_SessionDeletedWhileWaiting covers a refresh that read the
// token, then waited on the session lock while another transaction deleted the
// session, and with it the token: the token no longer exists, so the call reports
// RefreshUnknownToken, not an error.
func TestRefreshBrowserSession_SessionDeletedWhileWaiting(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "refresh-deleted@example.com", "RefreshDeleted", "", 0)
	now := testNow()
	sessionID, jti := createSessionWithToken(t, ctx, s, user.ID, now.Add(-time.Hour))

	lock := lockSession(t, ctx, s, sessionID)
	p := refreshParams(jti, now)
	call, finished := lock.startRefresh(ctx, s, p)
	s.WaitForLockWait(t, ctx, "LockBrowserSession", finished)
	if _, err := lock.ExecContext(ctx, `DELETE FROM browser_sessions WHERE id = $1`, sessionID); err != nil {
		t.Fatalf("delete session: %v", err)
	}
	if err := lock.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}

	r := awaitRefresh(t, call)
	if r.err != nil {
		t.Fatalf("RefreshBrowserSession: %v", r.err)
	}
	if r.res.Outcome != store.RefreshUnknownToken {
		t.Errorf("outcome = %v, want RefreshUnknownToken", r.res.Outcome)
	}
	assertRefreshTokenAbsent(t, s, ctx, p.NewJTI)
	if v := userTokenVersion(t, ctx, s, user.ID); v != 1 {
		t.Errorf("token_version = %d, want 1", v)
	}
}

// TestRefreshBrowserSession_InsertFails covers a replacement that cannot be stored:
// the call reports the error and changes nothing.
func TestRefreshBrowserSession_InsertFails(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "refresh-insert-fail@example.com", "RefreshInsertFail", "", 0)
	created := testNow().Add(-time.Hour)
	sessionID, jti := createSessionWithToken(t, ctx, s, user.ID, created)
	if _, err := s.DB().ExecContext(ctx, `ALTER TABLE refresh_tokens ADD CONSTRAINT test_refuse_insert CHECK (false) NOT VALID`); err != nil {
		t.Fatalf("add refusing constraint: %v", err)
	}

	p := refreshParams(jti, testNow())
	res, err := s.RefreshBrowserSession(ctx, p)
	if err == nil {
		t.Fatalf("RefreshBrowserSession = %+v, want an error", res)
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != "test_refuse_insert" {
		t.Errorf("error = %v, want a check violation of test_refuse_insert (SQLSTATE 23514)", err)
	}
	requireTokenUnused(t, ctx, s, jti)
	assertRefreshTokenAbsent(t, s, ctx, p.NewJTI)
	if sess := loadSession(t, ctx, s, sessionID); !sess.LastRenewedAt.Equal(created) || !sess.IdleExpiresAt.Equal(created.Add(testIdleTTL)) {
		t.Errorf("session last_renewed_at, idle_expires_at = %v, %v; want %v, %v",
			sess.LastRenewedAt, sess.IdleExpiresAt, created, created.Add(testIdleTTL))
	}
	if n := sessionTokenCount(t, ctx, s, sessionID); n != 1 {
		t.Errorf("session tokens = %d, want 1", n)
	}
}

// TestRefreshBrowserSession_IncrementFails covers a reuse whose token_version
// increment fails: the call reports the error, not a reuse decision.
func TestRefreshBrowserSession_IncrementFails(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "refresh-incr-fail@example.com", "RefreshIncrFail", "", 0)
	rotated := testNow().Add(-time.Hour)
	_, oldJTI, _ := rotateOnce(t, ctx, s, user.ID, rotated.Add(-time.Hour), rotated)
	if _, err := s.DB().ExecContext(ctx, `ALTER TABLE users ADD CONSTRAINT test_refuse_tv CHECK (token_version < 2) NOT VALID`); err != nil {
		t.Fatalf("add refusing constraint: %v", err)
	}

	res, err := s.RefreshBrowserSession(ctx, refreshParams(oldJTI, testNow()))
	if err == nil {
		t.Fatalf("RefreshBrowserSession = %+v, want an error", res)
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.ConstraintName != "test_refuse_tv" {
		t.Errorf("error = %v, want a violation of test_refuse_tv", err)
	}
	if v := userTokenVersion(t, ctx, s, user.ID); v != 1 {
		t.Errorf("token_version = %d, want 1", v)
	}
}

// Lifetimes the DBSC tests pass, matching the API's registration challenge lifetime,
// offer interval, registration lapse and refresh challenge lifetime.
const (
	testRegistrationTTL     = 5 * time.Minute
	testOfferInterval       = 2 * time.Minute
	testRegistrationLapse   = 20 * time.Minute
	testRefreshChallengeTTL = 15 * time.Minute
)

// newChallenge returns a random challenge, as the API sends one to the browser.
func newChallenge() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // crypto/rand.Read never returns an error
	return base64.RawURLEncoding.EncodeToString(b)
}

// hashChallenge returns the stored form of a challenge.
func hashChallenge(challenge string) []byte {
	h := sha256.Sum256([]byte(challenge))
	return h[:]
}

// testP256JWK returns the public JWK of a new P-256 key, as a registration proof's
// jwk header carries it.
func testP256JWK(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-256 key: %v", err)
	}
	point, err := key.PublicKey.Bytes() // 0x04 || x || y
	if err != nil {
		t.Fatalf("encode P-256 public key: %v", err)
	}
	jwk, err := json.Marshal(map[string]string{
		"kty": "EC",
		"crv": "P-256",
		"x":   base64.RawURLEncoding.EncodeToString(point[1:33]),
		"y":   base64.RawURLEncoding.EncodeToString(point[33:]),
	})
	if err != nil {
		t.Fatalf("marshal JWK: %v", err)
	}
	return jwk
}

// requireJSONEqual fails the test unless got and want encode the same JSON value.
// jsonb keeps neither key order nor spacing, so bytes are not compared.
func requireJSONEqual(t *testing.T, what string, got, want []byte) {
	t.Helper()
	var g, w any
	if err := json.Unmarshal(got, &g); err != nil {
		t.Fatalf("%s: unmarshal %s: %v", what, got, err)
	}
	if err := json.Unmarshal(want, &w); err != nil {
		t.Fatalf("%s: unmarshal %s: %v", what, want, err)
	}
	if !reflect.DeepEqual(g, w) {
		t.Errorf("%s = %s, want %s", what, got, want)
	}
}

// offer runs OfferDBSCRegistration with the test lifetimes and fails the test on an error.
func offer(t *testing.T, ctx context.Context, db *testutil.TestDB, sessionID uuid.UUID, challenge string, now time.Time) bool {
	t.Helper()
	offered, err := db.OfferDBSCRegistration(ctx, sessionID, challenge, now, testRegistrationTTL, testOfferInterval, testRegistrationLapse)
	if err != nil {
		t.Fatalf("OfferDBSCRegistration: %v", err)
	}
	return offered
}

// mustOffer offers registration to the session at now and returns the challenge,
// failing the test unless the offer was made.
func mustOffer(t *testing.T, ctx context.Context, db *testutil.TestDB, sessionID uuid.UUID, now time.Time) string {
	t.Helper()
	challenge := newChallenge()
	if !offer(t, ctx, db, sessionID, challenge, now) {
		t.Fatalf("OfferDBSCRegistration(%v at %v) = false, want true", sessionID, now)
	}
	return challenge
}

// registerParams builds a registration with challenge of the ES256 key jwk at now,
// presenting the refresh token refreshJTI, with no access cookie and a fresh
// advance refresh challenge.
func registerParams(challenge string, refreshJTI uuid.UUID, jwk []byte, now time.Time) store.RegisterDBSCKeyParams {
	return store.RegisterDBSCKeyParams{
		Challenge:     challenge,
		RefreshJTI:    refreshJTI,
		RefreshGrace:  testGrace,
		PublicKeyJWK:  jwk,
		Alg:           "ES256",
		Now:           now,
		Lapse:         testRegistrationLapse,
		NextChallenge: newChallenge(),
		NextTTL:       testRefreshChallengeTTL,
	}
}

// sessionRefreshJTI returns the JTI of the session's one unused refresh token,
// failing the test unless it has exactly one.
func sessionRefreshJTI(t *testing.T, ctx context.Context, db *testutil.TestDB, sessionID uuid.UUID) uuid.UUID {
	t.Helper()
	rows, err := db.DB().QueryContext(ctx, `SELECT jti FROM refresh_tokens WHERE session_id = $1 AND used_at IS NULL`, sessionID)
	if err != nil {
		t.Fatalf("read unused refresh tokens: %v", err)
	}
	defer rows.Close() //nolint:errcheck // read-only rows
	var jtis []uuid.UUID
	for rows.Next() {
		var jti uuid.UUID
		if err := rows.Scan(&jti); err != nil {
			t.Fatalf("scan refresh token: %v", err)
		}
		jtis = append(jtis, jti)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read unused refresh tokens: %v", err)
	}
	if len(jtis) != 1 {
		t.Fatalf("session %v has %d unused refresh tokens, want 1", sessionID, len(jtis))
	}
	return jtis[0]
}

// mustRegister runs RegisterDBSCKey and fails the test on an error or a result other than want.
func mustRegister(t *testing.T, ctx context.Context, db *testutil.TestDB, p store.RegisterDBSCKeyParams, want store.DBSCRefusal) *store.DBSCRegistration {
	t.Helper()
	res, err := db.RegisterDBSCKey(ctx, p)
	if err != nil {
		t.Fatalf("RegisterDBSCKey: %v", err)
	}
	if res.Refused != want {
		t.Fatalf("RegisterDBSCKey refused = %v, want %v", res.Refused, want)
	}
	return res
}

// registerSession registers a new P-256 key on the session at now through
// OfferDBSCRegistration and RegisterDBSCKey. It returns the key and the refresh
// challenge sent in advance.
func registerSession(t *testing.T, ctx context.Context, db *testutil.TestDB, sessionID uuid.UUID, now time.Time) (jwk []byte, refreshChallenge string) {
	t.Helper()
	jwk = testP256JWK(t)
	p := registerParams(mustOffer(t, ctx, db, sessionID, now), sessionRefreshJTI(t, ctx, db, sessionID), jwk, now)
	mustRegister(t, ctx, db, p, store.DBSCAccepted)
	return jwk, p.NextChallenge
}

// insertChallenge inserts, with raw SQL, an unused challenge of the purpose for the
// session, created at now and expiring ttl later, for fixtures the store methods
// refuse to produce.
func insertChallenge(t *testing.T, ctx context.Context, db *testutil.TestDB, sessionID uuid.UUID, purpose string, now time.Time, ttl time.Duration) string {
	t.Helper()
	challenge := newChallenge()
	if _, err := db.DB().ExecContext(ctx, `INSERT INTO dbsc_challenges
		(challenge_hash, session_id, purpose, created_at, expires_at) VALUES ($1, $2, $3, $4, $5)`,
		hashChallenge(challenge), sessionID, purpose, now, now.Add(ttl)); err != nil {
		t.Fatalf("insert %s challenge: %v", purpose, err)
	}
	return challenge
}

// loadChallenge reads the stored row of a challenge, failing the test if it is missing.
func loadChallenge(t *testing.T, ctx context.Context, db *testutil.TestDB, challenge string) generated.DbscChallenge {
	t.Helper()
	var c generated.DbscChallenge
	if err := db.DB().QueryRowContext(ctx, `SELECT challenge_hash, session_id, purpose, created_at, expires_at, used_at
		FROM dbsc_challenges WHERE challenge_hash = $1`, hashChallenge(challenge)).Scan(
		&c.ChallengeHash, &c.SessionID, &c.Purpose, &c.CreatedAt, &c.ExpiresAt, &c.UsedAt); err != nil {
		t.Fatalf("load challenge: %v", err)
	}
	return c
}

// requireChallengeStored fails the test unless the challenge is stored unused for the
// session with the purpose, created at now and expiring ttl later.
func requireChallengeStored(t *testing.T, ctx context.Context, db *testutil.TestDB, challenge string, sessionID uuid.UUID, purpose string, now time.Time, ttl time.Duration) {
	t.Helper()
	c := loadChallenge(t, ctx, db, challenge)
	if c.SessionID != sessionID || c.Purpose != purpose || !c.CreatedAt.Equal(now) || !c.ExpiresAt.Equal(now.Add(ttl)) || c.UsedAt.Valid {
		t.Errorf("challenge = %+v, want an unused %s challenge of session %v created at %v expiring at %v",
			c, purpose, sessionID, now, now.Add(ttl))
	}
}

// requireChallengeUsed fails the test unless the challenge is stored and was used at usedAt.
func requireChallengeUsed(t *testing.T, ctx context.Context, db *testutil.TestDB, challenge string, usedAt time.Time) {
	t.Helper()
	if c := loadChallenge(t, ctx, db, challenge); !c.UsedAt.Valid || !c.UsedAt.Time.Equal(usedAt) {
		t.Errorf("challenge used_at = %v, want %v", c.UsedAt, usedAt)
	}
}

// requireChallengeAbsent fails the test if the challenge is stored.
func requireChallengeAbsent(t *testing.T, ctx context.Context, db *testutil.TestDB, challenge string) {
	t.Helper()
	if n := countRows(t, ctx, db, `SELECT count(*) FROM dbsc_challenges WHERE challenge_hash = $1`, hashChallenge(challenge)); n != 0 {
		t.Errorf("challenge rows = %d, want 0", n)
	}
}

// sessionChallengeCount returns how many challenges of the purpose the session has,
// and how many of them are unused.
func sessionChallengeCount(t *testing.T, ctx context.Context, db *testutil.TestDB, sessionID uuid.UUID, purpose string) (all, unused int) {
	t.Helper()
	if err := db.DB().QueryRowContext(ctx, `SELECT count(*), count(*) FILTER (WHERE used_at IS NULL)
		FROM dbsc_challenges WHERE session_id = $1 AND purpose = $2`, sessionID, purpose).Scan(&all, &unused); err != nil {
		t.Fatalf("count challenges: %v", err)
	}
	return all, unused
}

// sessionState is everything stored about one session: its row, its challenges and
// its refresh tokens.
type sessionState struct {
	Session    generated.BrowserSession
	Challenges []generated.DbscChallenge
	Tokens     []generated.RefreshToken
}

// snapshotSession reads everything stored about the session.
func snapshotSession(t *testing.T, ctx context.Context, db *testutil.TestDB, sessionID uuid.UUID) sessionState {
	t.Helper()
	st := sessionState{Session: loadSession(t, ctx, db, sessionID)}
	rows, err := db.DB().QueryContext(ctx, `SELECT challenge_hash, session_id, purpose, created_at, expires_at, used_at
		FROM dbsc_challenges WHERE session_id = $1 ORDER BY challenge_hash`, sessionID)
	if err != nil {
		t.Fatalf("read challenges: %v", err)
	}
	for rows.Next() {
		var c generated.DbscChallenge
		if err := rows.Scan(&c.ChallengeHash, &c.SessionID, &c.Purpose, &c.CreatedAt, &c.ExpiresAt, &c.UsedAt); err != nil {
			t.Fatalf("scan challenge: %v", err)
		}
		st.Challenges = append(st.Challenges, c)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read challenges: %v", err)
	}
	_ = rows.Close()
	rows, err = db.DB().QueryContext(ctx, `SELECT jti, user_id, token_version, expires_at, used_at, replaced_by_jti, created_at, session_id
		FROM refresh_tokens WHERE session_id = $1 ORDER BY jti`, sessionID)
	if err != nil {
		t.Fatalf("read refresh tokens: %v", err)
	}
	for rows.Next() {
		var rt generated.RefreshToken
		if err := rows.Scan(&rt.Jti, &rt.UserID, &rt.TokenVersion, &rt.ExpiresAt, &rt.UsedAt, &rt.ReplacedByJti, &rt.CreatedAt, &rt.SessionID); err != nil {
			t.Fatalf("scan refresh token: %v", err)
		}
		st.Tokens = append(st.Tokens, rt)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read refresh tokens: %v", err)
	}
	_ = rows.Close()
	return st
}

// requireSessionUnchanged fails the test unless everything stored about the session
// is as it was in before.
func requireSessionUnchanged(t *testing.T, ctx context.Context, db *testutil.TestDB, sessionID uuid.UUID, before sessionState) {
	t.Helper()
	if after := snapshotSession(t, ctx, db, sessionID); !reflect.DeepEqual(after, before) {
		t.Errorf("session state changed:\nbefore %+v\nafter  %+v", before, after)
	}
}

// requireEndedForUserState fails the test unless the session was ended at now with
// end_reason 'user_state', is not registered, and every refresh token of it was
// retired at now.
func requireEndedForUserState(t *testing.T, ctx context.Context, db *testutil.TestDB, sessionID uuid.UUID, now time.Time) {
	t.Helper()
	st := snapshotSession(t, ctx, db, sessionID)
	if !st.Session.EndedAt.Valid || !st.Session.EndedAt.Time.Equal(now) || st.Session.EndReason.String != "user_state" {
		t.Errorf("session ended_at, end_reason = %v, %v; want %v, user_state", st.Session.EndedAt, st.Session.EndReason, now)
	}
	if st.Session.DbscConfirmedAt.Valid {
		t.Errorf("session dbsc_confirmed_at = %v, want unset", st.Session.DbscConfirmedAt)
	}
	if len(st.Tokens) == 0 {
		t.Fatalf("session %v has no refresh tokens; the fixture must create one for retirement to be checked", sessionID)
	}
	for _, rt := range st.Tokens {
		if !rt.UsedAt.Valid || !rt.UsedAt.Time.Equal(now) || rt.ReplacedByJti.UUID != rt.Jti {
			t.Errorf("token %v used_at, replaced_by_jti = %v, %v; want retired at %v naming itself", rt.Jti, rt.UsedAt, rt.ReplacedByJti, now)
		}
	}
}

// setUserDisabled marks the user disabled without changing its token_version, which
// AdminDisableUser would also increment.
func setUserDisabled(t *testing.T, ctx context.Context, db *testutil.TestDB, userID uuid.UUID, at time.Time) {
	t.Helper()
	if _, err := db.DB().ExecContext(ctx, `UPDATE users SET disabled_at = $2 WHERE id = $1`, userID, at); err != nil {
		t.Fatalf("disable user: %v", err)
	}
}

// lockedCall is the result of a store call run in a goroutine while a test holds a
// session lock.
type lockedCall[T any] struct {
	res T
	err error
}

// startLocked runs call in a goroutine bounded by a deadline, and registers it with
// the lock so the test's cleanup waits for it. The result arrives on result, and
// finished is closed once the call has returned.
func startLocked[T any](ctx context.Context, l *sessionLock, call func(context.Context) (T, error)) (result <-chan lockedCall[T], finished <-chan struct{}) {
	out := make(chan lockedCall[T], 1)
	done := make(chan struct{})
	l.calls = append(l.calls, done)
	go func() {
		defer close(done)
		callCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		res, err := call(callCtx)
		out <- lockedCall[T]{res: res, err: err}
	}()
	return out, done
}

// awaitLocked returns the call's result, failing the test if it does not arrive in
// time or the call returned an error.
func awaitLocked[T any](t *testing.T, result <-chan lockedCall[T]) T {
	t.Helper()
	select {
	case r := <-result:
		if r.err != nil {
			t.Fatalf("call: %v", r.err)
		}
		return r.res
	case <-time.After(30 * time.Second):
		t.Fatal("call did not return")
	}
	var zero T
	return zero
}

func TestOfferDBSCRegistration_StoresHashedChallenge(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "dbsc-offer@example.com", "DBSCOffer", "", 0)
	now := testNow()
	sessionID, _ := createSessionWithToken(t, ctx, s, user.ID, now.Add(-time.Hour))

	challenge := newChallenge()
	if !offer(t, ctx, s, sessionID, challenge, now) {
		t.Fatal("OfferDBSCRegistration = false, want true")
	}

	st := snapshotSession(t, ctx, s, sessionID)
	if len(st.Challenges) != 1 || !bytes.Equal(st.Challenges[0].ChallengeHash, hashChallenge(challenge)) {
		t.Fatalf("challenges = %+v, want one stored as sha256 of the challenge", st.Challenges)
	}
	requireChallengeStored(t, ctx, s, challenge, sessionID, "registration", now, testRegistrationTTL)
	if n := countRows(t, ctx, s, `SELECT count(*) FROM dbsc_challenges
		WHERE position(convert_to($1, 'UTF8') in challenge_hash) > 0`, challenge); n != 0 {
		t.Errorf("rows holding the plain challenge = %d, want 0", n)
	}
	if st.Session.DbscRegisteredAt.Valid || st.Session.EndedAt.Valid || !st.Session.LastRenewedAt.Equal(now.Add(-time.Hour)) {
		t.Errorf("session = %+v, want unregistered, not ended and not renewed by an offer", st.Session)
	}
}

// TestOfferDBSCRegistration_SessionNotEligible covers sessions that are offered
// nothing: confirmed, ended, idle-expired and unknown ones.
func TestOfferDBSCRegistration_SessionNotEligible(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "dbsc-offer-none@example.com", "DBSCOfferNone", "", 0)
	now := testNow()

	cases := []struct {
		name    string
		session func() uuid.UUID
	}{
		{"confirmed", func() uuid.UUID {
			id, _ := createSessionWithToken(t, ctx, s, user.ID, now.Add(-time.Hour))
			markSessionConfirmed(t, ctx, s, id, now.Add(-time.Hour))
			return id
		}},
		{"ended", func() uuid.UUID {
			id, _ := createSessionWithToken(t, ctx, s, user.ID, now.Add(-time.Hour))
			markSessionEnded(t, ctx, s, id, now.Add(-time.Minute))
			return id
		}},
		{"idle expiry at now", func() uuid.UUID {
			id, _ := createSessionWithToken(t, ctx, s, user.ID, now.Add(-testIdleTTL))
			return id
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sessionID := c.session()
			before := snapshotSession(t, ctx, s, sessionID)
			if offer(t, ctx, s, sessionID, newChallenge(), now) {
				t.Error("OfferDBSCRegistration = true, want false")
			}
			requireSessionUnchanged(t, ctx, s, sessionID, before)
		})
	}

	t.Run("unknown session", func(t *testing.T) {
		challenge := newChallenge()
		if offer(t, ctx, s, uuid.New(), challenge, now) {
			t.Error("OfferDBSCRegistration = true, want false")
		}
		requireChallengeAbsent(t, ctx, s, challenge)
	})
}

// TestOfferDBSCRegistration_ThrottleBoundary covers the offer interval: a registration
// challenge created less than the interval ago throttles, one created exactly the
// interval ago does not. Each case has its own session, offered first at t0.
func TestOfferDBSCRegistration_ThrottleBoundary(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "dbsc-offer-throttle@example.com", "DBSCOfferThrottle", "", 0)
	t0 := testNow()

	cases := []struct {
		name  string
		after time.Duration
		want  bool
	}{
		{"just inside the interval", testOfferInterval - time.Microsecond, false},
		{"exactly the interval", testOfferInterval, true},
		{"just past the interval", testOfferInterval + time.Microsecond, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sessionID, _ := createSessionWithToken(t, ctx, s, user.ID, t0.Add(-time.Hour))
			mustOffer(t, ctx, s, sessionID, t0)

			second := newChallenge()
			if got := offer(t, ctx, s, sessionID, second, t0.Add(c.after)); got != c.want {
				t.Errorf("second offer at t0+%v = %v, want %v", c.after, got, c.want)
			}
			wantCount := 1
			if c.want {
				wantCount = 2
				requireChallengeStored(t, ctx, s, second, sessionID, "registration", t0.Add(c.after), testRegistrationTTL)
			} else {
				requireChallengeAbsent(t, ctx, s, second)
			}
			if n, _ := sessionChallengeCount(t, ctx, s, sessionID, "registration"); n != wantCount {
				t.Errorf("registration challenges = %d, want %d", n, wantCount)
			}
		})
	}
}

// TestOfferDBSCRegistration_LapseBoundary covers a session registered and never
// confirmed: it is offered registration again once it was registered at least the
// lapse ago. Each case has its own session, offered registration a minute before
// t0 and registered at t0, so the lapse is measured from dbsc_registered_at and
// not from the offer.
func TestOfferDBSCRegistration_LapseBoundary(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "dbsc-offer-lapse@example.com", "DBSCOfferLapse", "", 0)
	t0 := testNow()

	cases := []struct {
		name  string
		after time.Duration
		want  bool
	}{
		{"just before the lapse", testRegistrationLapse - time.Microsecond, false},
		{"exactly the lapse", testRegistrationLapse, true},
		{"just past the lapse", testRegistrationLapse + time.Microsecond, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sessionID, _ := createSessionWithToken(t, ctx, s, user.ID, t0.Add(-time.Hour))
			jwk := testP256JWK(t)
			first := mustOffer(t, ctx, s, sessionID, t0.Add(-time.Minute))
			mustRegister(t, ctx, s, registerParams(first, sessionRefreshJTI(t, ctx, s, sessionID), jwk, t0), store.DBSCAccepted)

			again := newChallenge()
			if got := offer(t, ctx, s, sessionID, again, t0.Add(c.after)); got != c.want {
				t.Errorf("offer at t0+%v = %v, want %v", c.after, got, c.want)
			}
			wantCount := 1
			if c.want {
				wantCount = 2
				requireChallengeStored(t, ctx, s, again, sessionID, "registration", t0.Add(c.after), testRegistrationTTL)
			} else {
				requireChallengeAbsent(t, ctx, s, again)
			}
			if n, _ := sessionChallengeCount(t, ctx, s, sessionID, "registration"); n != wantCount {
				t.Errorf("registration challenges = %d, want %d", n, wantCount)
			}
			sess := loadSession(t, ctx, s, sessionID)
			requireJSONEqual(t, "stored key", sess.DbscPublicKey.RawMessage, jwk)
			if !sess.DbscRegisteredAt.Time.Equal(t0) {
				t.Errorf("dbsc_registered_at = %v, want %v (an offer changes no key)", sess.DbscRegisteredAt, t0)
			}
		})
	}
}

func TestRegisterDBSCKey_Accepted(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "dbsc-register@example.com", "DBSCRegister", "", 0)
	created := testNow().Add(-time.Hour)
	sessionID, jti := createSessionWithToken(t, ctx, s, user.ID, created)
	offered := testNow()
	challenge := mustOffer(t, ctx, s, sessionID, offered)

	jwk := testP256JWK(t)
	p := registerParams(challenge, sessionRefreshJTI(t, ctx, s, sessionID), jwk, offered.Add(time.Second))
	res := mustRegister(t, ctx, s, p, store.DBSCAccepted)
	if res.SessionID != sessionID || res.User.ID != user.ID {
		t.Errorf("result = %+v, want session %v of user %v", res, sessionID, user.ID)
	}

	sess := loadSession(t, ctx, s, sessionID)
	if !sess.DbscPublicKey.Valid {
		t.Fatal("dbsc_public_key not stored")
	}
	requireJSONEqual(t, "stored key", sess.DbscPublicKey.RawMessage, jwk)
	if sess.DbscAlg.String != "ES256" || !sess.DbscRegisteredAt.Valid || !sess.DbscRegisteredAt.Time.Equal(p.Now) {
		t.Errorf("dbsc_alg, dbsc_registered_at = %v, %v; want ES256, %v", sess.DbscAlg, sess.DbscRegisteredAt, p.Now)
	}
	if sess.DbscConfirmedAt.Valid || sess.EndedAt.Valid || !sess.LastRenewedAt.Equal(created) {
		t.Errorf("session = %+v, want unconfirmed, not ended and not renewed by a registration", sess)
	}
	requireChallengeUsed(t, ctx, s, challenge, p.Now)
	requireChallengeStored(t, ctx, s, p.NextChallenge, sessionID, "refresh", p.Now, testRefreshChallengeTTL)
	requireTokenUnused(t, ctx, s, jti)
}

// TestRegisterDBSCKey_ChallengeRefused covers registration challenges that cannot be
// used: one already used, one at or past its expiry, and a refresh challenge. Each
// is refused before the session is examined and changes nothing.
func TestRegisterDBSCKey_ChallengeRefused(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "dbsc-register-refused@example.com", "DBSCRegisterRefused", "", 0)
	t0 := testNow()

	t.Run("presented again after success", func(t *testing.T) {
		sessionID, _ := createSessionWithToken(t, ctx, s, user.ID, t0.Add(-time.Hour))
		challenge := mustOffer(t, ctx, s, sessionID, t0)
		mustRegister(t, ctx, s, registerParams(challenge, sessionRefreshJTI(t, ctx, s, sessionID), testP256JWK(t), t0), store.DBSCAccepted)
		before := snapshotSession(t, ctx, s, sessionID)

		p := registerParams(challenge, sessionRefreshJTI(t, ctx, s, sessionID), testP256JWK(t), t0.Add(time.Second))
		mustRegister(t, ctx, s, p, store.DBSCChallengeInvalid)
		requireSessionUnchanged(t, ctx, s, sessionID, before)
		requireChallengeAbsent(t, ctx, s, p.NextChallenge)
	})

	t.Run("at expiry", func(t *testing.T) {
		sessionID, _ := createSessionWithToken(t, ctx, s, user.ID, t0.Add(-time.Hour))
		challenge := mustOffer(t, ctx, s, sessionID, t0)
		before := snapshotSession(t, ctx, s, sessionID)

		p := registerParams(challenge, sessionRefreshJTI(t, ctx, s, sessionID), testP256JWK(t), t0.Add(testRegistrationTTL))
		mustRegister(t, ctx, s, p, store.DBSCChallengeInvalid)
		requireSessionUnchanged(t, ctx, s, sessionID, before)
		requireChallengeAbsent(t, ctx, s, p.NextChallenge)
	})

	t.Run("just before expiry", func(t *testing.T) {
		sessionID, _ := createSessionWithToken(t, ctx, s, user.ID, t0.Add(-time.Hour))
		challenge := mustOffer(t, ctx, s, sessionID, t0)
		mustRegister(t, ctx, s, registerParams(challenge, sessionRefreshJTI(t, ctx, s, sessionID), testP256JWK(t), t0.Add(testRegistrationTTL-time.Microsecond)), store.DBSCAccepted)
	})

	t.Run("refresh challenge", func(t *testing.T) {
		sessionID, _ := createSessionWithToken(t, ctx, s, user.ID, t0.Add(-time.Hour))
		challenge := insertChallenge(t, ctx, s, sessionID, "refresh", t0, testRefreshChallengeTTL)
		before := snapshotSession(t, ctx, s, sessionID)

		p := registerParams(challenge, sessionRefreshJTI(t, ctx, s, sessionID), testP256JWK(t), t0.Add(time.Second))
		mustRegister(t, ctx, s, p, store.DBSCChallengeInvalid)
		requireSessionUnchanged(t, ctx, s, sessionID, before)
		requireChallengeAbsent(t, ctx, s, p.NextChallenge)
	})

	t.Run("unknown challenge", func(t *testing.T) {
		p := registerParams(newChallenge(), uuid.New(), testP256JWK(t), t0)
		mustRegister(t, ctx, s, p, store.DBSCChallengeInvalid)
		requireChallengeAbsent(t, ctx, s, p.NextChallenge)
	})
}

// TestRegisterDBSCKey_SessionNotLive covers a registration for an ended or
// idle-expired session: it is refused and changes nothing.
func TestRegisterDBSCKey_SessionNotLive(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "dbsc-register-closed@example.com", "DBSCRegisterClosed", "", 0)
	now := testNow()

	t.Run("ended", func(t *testing.T) {
		sessionID, _ := createSessionWithToken(t, ctx, s, user.ID, now.Add(-time.Hour))
		challenge := mustOffer(t, ctx, s, sessionID, now.Add(-time.Minute))
		markSessionEnded(t, ctx, s, sessionID, now.Add(-time.Second))
		before := snapshotSession(t, ctx, s, sessionID)

		p := registerParams(challenge, sessionRefreshJTI(t, ctx, s, sessionID), testP256JWK(t), now)
		mustRegister(t, ctx, s, p, store.DBSCSessionEnded)
		requireSessionUnchanged(t, ctx, s, sessionID, before)
		requireChallengeAbsent(t, ctx, s, p.NextChallenge)
	})

	t.Run("idle expiry at now", func(t *testing.T) {
		sessionID, _ := createSessionWithToken(t, ctx, s, user.ID, now.Add(-testIdleTTL))
		challenge := mustOffer(t, ctx, s, sessionID, now.Add(-time.Minute))
		before := snapshotSession(t, ctx, s, sessionID)

		p := registerParams(challenge, sessionRefreshJTI(t, ctx, s, sessionID), testP256JWK(t), now)
		mustRegister(t, ctx, s, p, store.DBSCSessionEnded)
		requireSessionUnchanged(t, ctx, s, sessionID, before)
		requireChallengeAbsent(t, ctx, s, p.NextChallenge)
	})
}

// TestRegisterDBSCKey_AlreadyRegistered covers a usable registration challenge for a
// session whose registration has not lapsed, or that is confirmed: it is refused and
// changes nothing.
func TestRegisterDBSCKey_AlreadyRegistered(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "dbsc-register-twice@example.com", "DBSCRegisterTwice", "", 0)
	t0 := testNow()

	t.Run("registered, not lapsed", func(t *testing.T) {
		sessionID, _ := createSessionWithToken(t, ctx, s, user.ID, t0.Add(-time.Hour))
		registerSession(t, ctx, s, sessionID, t0)
		challenge := insertChallenge(t, ctx, s, sessionID, "registration", t0.Add(time.Minute), testRegistrationTTL)
		before := snapshotSession(t, ctx, s, sessionID)

		p := registerParams(challenge, sessionRefreshJTI(t, ctx, s, sessionID), testP256JWK(t), t0.Add(2*time.Minute))
		mustRegister(t, ctx, s, p, store.DBSCAlreadyRegistered)
		requireSessionUnchanged(t, ctx, s, sessionID, before)
		requireChallengeAbsent(t, ctx, s, p.NextChallenge)
	})

	t.Run("registered, just before the lapse", func(t *testing.T) {
		sessionID, _ := createSessionWithToken(t, ctx, s, user.ID, t0.Add(-time.Hour))
		registerSession(t, ctx, s, sessionID, t0)
		justBefore := t0.Add(testRegistrationLapse - time.Microsecond)
		challenge := insertChallenge(t, ctx, s, sessionID, "registration", justBefore, testRegistrationTTL)
		before := snapshotSession(t, ctx, s, sessionID)

		p := registerParams(challenge, sessionRefreshJTI(t, ctx, s, sessionID), testP256JWK(t), justBefore)
		mustRegister(t, ctx, s, p, store.DBSCAlreadyRegistered)
		requireSessionUnchanged(t, ctx, s, sessionID, before)
		requireChallengeAbsent(t, ctx, s, p.NextChallenge)
	})

	t.Run("confirmed, registered longer ago than the lapse", func(t *testing.T) {
		sessionID, _ := createSessionWithToken(t, ctx, s, user.ID, t0.Add(-time.Hour))
		markSessionConfirmed(t, ctx, s, sessionID, t0)
		later := t0.Add(testRegistrationLapse + time.Minute)
		challenge := insertChallenge(t, ctx, s, sessionID, "registration", later, testRegistrationTTL)
		before := snapshotSession(t, ctx, s, sessionID)

		p := registerParams(challenge, sessionRefreshJTI(t, ctx, s, sessionID), testP256JWK(t), later)
		mustRegister(t, ctx, s, p, store.DBSCAlreadyRegistered)
		requireSessionUnchanged(t, ctx, s, sessionID, before)
		requireChallengeAbsent(t, ctx, s, p.NextChallenge)
	})
}

// TestRegisterDBSCKey_LapsedReregistration covers a session registered and never
// confirmed within the lapse: a new registration replaces its key.
func TestRegisterDBSCKey_LapsedReregistration(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "dbsc-register-lapsed@example.com", "DBSCRegisterLapsed", "", 0)
	t0 := testNow()
	sessionID, _ := createSessionWithToken(t, ctx, s, user.ID, t0.Add(-time.Hour))
	registerSession(t, ctx, s, sessionID, t0)

	lapsed := t0.Add(testRegistrationLapse)
	jwk := testP256JWK(t)
	p := registerParams(mustOffer(t, ctx, s, sessionID, lapsed), sessionRefreshJTI(t, ctx, s, sessionID), jwk, lapsed)
	mustRegister(t, ctx, s, p, store.DBSCAccepted)

	sess := loadSession(t, ctx, s, sessionID)
	requireJSONEqual(t, "stored key", sess.DbscPublicKey.RawMessage, jwk)
	if !sess.DbscRegisteredAt.Time.Equal(lapsed) || sess.DbscConfirmedAt.Valid {
		t.Errorf("dbsc_registered_at, dbsc_confirmed_at = %v, %v; want %v, unset", sess.DbscRegisteredAt, sess.DbscConfirmedAt, lapsed)
	}
	requireChallengeStored(t, ctx, s, p.NextChallenge, sessionID, "refresh", lapsed, testRefreshChallengeTTL)
}

// TestRegisterDBSCKey_UserState covers a registration for a disabled user, or for a
// session at a token_version the user no longer has: the call ends the session with
// end_reason 'user_state', retires its refresh tokens, and stores no key.
func TestRegisterDBSCKey_UserState(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	now := testNow()

	cases := []struct {
		name   string
		change func(t *testing.T, userID uuid.UUID)
	}{
		{"user disabled", func(t *testing.T, userID uuid.UUID) { setUserDisabled(t, ctx, s, userID, now.Add(-time.Second)) }},
		{"token_version changed", func(t *testing.T, userID uuid.UUID) {
			if _, err := s.IncrementTokenVersion(ctx, userID); err != nil {
				t.Fatalf("IncrementTokenVersion: %v", err)
			}
		}},
	}
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			user := s.MustCreateUser(t, ctx, fmt.Sprintf("dbsc-register-user-%d@example.com", i), fmt.Sprintf("DBSCRegisterUser%d", i), "", 0)
			sessionID, _ := createSessionWithToken(t, ctx, s, user.ID, now.Add(-time.Hour))
			challenge := mustOffer(t, ctx, s, sessionID, now.Add(-time.Minute))
			c.change(t, user.ID)

			p := registerParams(challenge, sessionRefreshJTI(t, ctx, s, sessionID), testP256JWK(t), now)
			res := mustRegister(t, ctx, s, p, store.DBSCSessionEnded)
			if res.SessionID != sessionID || res.User.ID != user.ID {
				t.Errorf("result = %+v, want session %v of user %v", res, sessionID, user.ID)
			}
			requireEndedForUserState(t, ctx, s, sessionID, now)
			if sess := loadSession(t, ctx, s, sessionID); sess.DbscPublicKey.Valid || sess.DbscRegisteredAt.Valid {
				t.Errorf("session = %+v, want no key stored", sess)
			}
			if stored := loadChallenge(t, ctx, s, challenge); stored.UsedAt.Valid {
				t.Errorf("registration challenge used_at = %v, want unused", stored.UsedAt)
			}
			requireChallengeAbsent(t, ctx, s, p.NextChallenge)
		})
	}
}

// TestRegisterDBSCKey_ConcurrentSameChallenge covers two registrations with one
// challenge, both waiting on the session lock: exactly one stores its key, and the
// other finds the session registered.
func TestRegisterDBSCKey_ConcurrentSameChallenge(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "dbsc-register-race@example.com", "DBSCRegisterRace", "", 0)
	now := testNow()
	sessionID, _ := createSessionWithToken(t, ctx, s, user.ID, now.Add(-time.Hour))
	challenge := mustOffer(t, ctx, s, sessionID, now)

	lock := lockSession(t, ctx, s, sessionID)
	pA := registerParams(challenge, sessionRefreshJTI(t, ctx, s, sessionID), testP256JWK(t), now.Add(time.Second))
	pB := registerParams(challenge, sessionRefreshJTI(t, ctx, s, sessionID), testP256JWK(t), now.Add(2*time.Second))
	register := func(p store.RegisterDBSCKeyParams) func(context.Context) (*store.DBSCRegistration, error) {
		return func(ctx context.Context) (*store.DBSCRegistration, error) { return s.RegisterDBSCKey(ctx, p) }
	}
	callA, finishedA := startLocked(ctx, lock, register(pA))
	s.WaitForLockWaiters(t, ctx, "LockBrowserSession", 1, finishedA)
	callB, finishedB := startLocked(ctx, lock, register(pB))
	s.WaitForLockWaiters(t, ctx, "LockBrowserSession", 2, finishedA, finishedB)
	if err := lock.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}

	a, b := awaitLocked(t, callA), awaitLocked(t, callB)
	winner, loser, won, lost := pA, pB, a, b
	if b.Refused == store.DBSCAccepted {
		winner, loser, won, lost = pB, pA, b, a
	}
	if won.Refused != store.DBSCAccepted || lost.Refused != store.DBSCAlreadyRegistered {
		t.Fatalf("results = %v, %v; want one DBSCAccepted and one DBSCAlreadyRegistered", a.Refused, b.Refused)
	}
	sess := loadSession(t, ctx, s, sessionID)
	requireJSONEqual(t, "stored key", sess.DbscPublicKey.RawMessage, winner.PublicKeyJWK)
	if !sess.DbscRegisteredAt.Time.Equal(winner.Now) {
		t.Errorf("dbsc_registered_at = %v, want the winner's %v", sess.DbscRegisteredAt, winner.Now)
	}
	requireChallengeUsed(t, ctx, s, challenge, winner.Now)
	requireChallengeStored(t, ctx, s, winner.NextChallenge, sessionID, "refresh", winner.Now, testRefreshChallengeTTL)
	requireChallengeAbsent(t, ctx, s, loser.NextChallenge)
}

// TestRegisterDBSCKey_ChallengeUsedWhileWaiting covers a registration that found its
// challenge usable, then waited on the session lock while another transaction used
// it: the registration is refused and stores nothing.
func TestRegisterDBSCKey_ChallengeUsedWhileWaiting(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "dbsc-register-wait@example.com", "DBSCRegisterWait", "", 0)
	now := testNow()
	sessionID, _ := createSessionWithToken(t, ctx, s, user.ID, now.Add(-time.Hour))
	challenge := mustOffer(t, ctx, s, sessionID, now)

	lock := lockSession(t, ctx, s, sessionID)
	p := registerParams(challenge, sessionRefreshJTI(t, ctx, s, sessionID), testP256JWK(t), now.Add(time.Second))
	call, finished := startLocked(ctx, lock, func(ctx context.Context) (*store.DBSCRegistration, error) {
		return s.RegisterDBSCKey(ctx, p)
	})
	s.WaitForLockWait(t, ctx, "LockBrowserSession", finished)
	if _, err := lock.ExecContext(ctx, `UPDATE dbsc_challenges SET used_at = $2 WHERE challenge_hash = $1`,
		hashChallenge(challenge), now); err != nil {
		t.Fatalf("use challenge: %v", err)
	}
	if err := lock.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}

	if res := awaitLocked(t, call); res.Refused != store.DBSCChallengeInvalid {
		t.Errorf("refused = %v, want DBSCChallengeInvalid", res.Refused)
	}
	sess := loadSession(t, ctx, s, sessionID)
	if sess.DbscPublicKey.Valid || sess.DbscRegisteredAt.Valid || sess.EndedAt.Valid {
		t.Errorf("session = %+v, want not registered and not ended", sess)
	}
	requireChallengeUsed(t, ctx, s, challenge, now) // as the test transaction left it
	requireChallengeAbsent(t, ctx, s, p.NextChallenge)
}

// TestRegisterDBSCKey_RefreshToken covers the refresh token a registration must
// present, so that holding only the session's short-lived access cookie (which
// reads the offered challenge from /auth/me) does not let a holder bind the
// session to a key of their own. A token of the session that is unused, or was
// used at most the grace window ago with an unused replacement (a concurrent
// /auth/refresh rotated it), is accepted. A token used longer ago, one used
// inside the window whose replacement is used or absent, another session's
// token or an unknown JTI is DBSCRefreshTokenInvalid, and nothing is committed.
func TestRegisterDBSCKey_RefreshToken(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "dbsc-register-token@example.com", "DBSCRegisterToken", "", 0)
	t0 := testNow()

	t.Run("unused token", func(t *testing.T) {
		sessionID, jti := createSessionWithToken(t, ctx, s, user.ID, t0.Add(-time.Hour))
		p := registerParams(mustOffer(t, ctx, s, sessionID, t0), jti, testP256JWK(t), t0)
		mustRegister(t, ctx, s, p, store.DBSCAccepted)
		requireTokenUnused(t, ctx, s, jti)
	})

	t.Run("used exactly the grace window ago", func(t *testing.T) {
		sessionID, oldJTI, replacementJTI := rotateOnce(t, ctx, s, user.ID, t0.Add(-time.Hour), t0)
		p := registerParams(mustOffer(t, ctx, s, sessionID, t0), oldJTI, testP256JWK(t), t0.Add(testGrace))
		mustRegister(t, ctx, s, p, store.DBSCAccepted)
		requireFirstLinkUnchanged(t, ctx, s, oldJTI, t0, replacementJTI)
		requireTokenUnused(t, ctx, s, replacementJTI)
	})

	const anotherSessionsToken = "another session's token"
	refused := []struct {
		name  string
		setup func(t *testing.T) (sessionID, presented uuid.UUID, now time.Time)
	}{
		{"used just past the grace window", func(t *testing.T) (uuid.UUID, uuid.UUID, time.Time) {
			sessionID, oldJTI, _ := rotateOnce(t, ctx, s, user.ID, t0.Add(-time.Hour), t0)
			return sessionID, oldJTI, t0.Add(testGrace + time.Microsecond)
		}},
		{"used inside the grace window, replacement used", func(t *testing.T) (uuid.UUID, uuid.UUID, time.Time) {
			sessionID, oldJTI, replacementJTI := rotateOnce(t, ctx, s, user.ID, t0.Add(-time.Hour), t0)
			mustRefresh(t, ctx, s, refreshParams(replacementJTI, t0.Add(time.Second)), store.RefreshRotated)
			return sessionID, oldJTI, t0.Add(2 * time.Second)
		}},
		{"used inside the grace window without a replacement", func(t *testing.T) (uuid.UUID, uuid.UUID, time.Time) {
			sessionID, jti := createSessionWithToken(t, ctx, s, user.ID, t0.Add(-time.Hour))
			if _, err := s.DB().ExecContext(ctx, `UPDATE refresh_tokens SET used_at = $2 WHERE jti = $1`, jti, t0); err != nil {
				t.Fatalf("mark token used without a replacement: %v", err)
			}
			return sessionID, jti, t0.Add(time.Second)
		}},
		{anotherSessionsToken, func(t *testing.T) (uuid.UUID, uuid.UUID, time.Time) {
			sessionID, _ := createSessionWithToken(t, ctx, s, user.ID, t0.Add(-time.Hour))
			_, otherJTI := createSessionWithToken(t, ctx, s, user.ID, t0.Add(-time.Hour))
			return sessionID, otherJTI, t0
		}},
		{"no such token", func(t *testing.T) (uuid.UUID, uuid.UUID, time.Time) {
			sessionID, _ := createSessionWithToken(t, ctx, s, user.ID, t0.Add(-time.Hour))
			return sessionID, uuid.New(), t0
		}},
	}
	for _, c := range refused {
		t.Run(c.name, func(t *testing.T) {
			sessionID, presented, now := c.setup(t)
			challenge := mustOffer(t, ctx, s, sessionID, t0)
			before := snapshotSession(t, ctx, s, sessionID)
			token, err := s.GetRefreshToken(ctx, presented)
			if err != nil {
				t.Fatalf("GetRefreshToken: %v", err)
			}
			otherSession := token != nil && token.SessionID != sessionID
			if want := c.name == anotherSessionsToken; otherSession != want {
				t.Fatalf("presented token = %+v, belongs to another session = %v, want %v", token, otherSession, want)
			}
			var otherBefore *sessionState
			if otherSession {
				st := snapshotSession(t, ctx, s, token.SessionID)
				otherBefore = &st
			}

			p := registerParams(challenge, presented, testP256JWK(t), now)
			res := mustRegister(t, ctx, s, p, store.DBSCRefreshTokenInvalid)
			if res.SessionID != sessionID {
				t.Errorf("result session = %v, want %v", res.SessionID, sessionID)
			}
			requireSessionUnchanged(t, ctx, s, sessionID, before)
			requireChallengeAbsent(t, ctx, s, p.NextChallenge)
			if otherBefore != nil {
				requireSessionUnchanged(t, ctx, s, otherBefore.Session.ID, *otherBefore)
			}
		})
	}
}

// TestRegisterDBSCKey_NewerSession covers the session the registration request's
// access cookie names. When it is another session, live and created after the
// registering session, a sign-in replaced the registering session in this
// browser while its registration was in flight: the registration is
// DBSCNewerSession and commits nothing, so its response cannot set the old
// session's cookie over the new one. An older, ended or unknown session named by
// the cookie, or the registering session itself, does not refuse.
func TestRegisterDBSCKey_NewerSession(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "dbsc-register-newer@example.com", "DBSCRegisterNewer", "", 0)
	t0 := testNow()

	t.Run("live newer session refuses", func(t *testing.T) {
		sessionID, jti := createSessionWithToken(t, ctx, s, user.ID, t0.Add(-time.Hour))
		newerID, _ := createSessionWithToken(t, ctx, s, user.ID, t0.Add(-time.Minute))
		challenge := mustOffer(t, ctx, s, sessionID, t0)
		before := snapshotSession(t, ctx, s, sessionID)
		newerBefore := snapshotSession(t, ctx, s, newerID)

		p := registerParams(challenge, jti, testP256JWK(t), t0)
		p.CookieSessionID = newerID
		res := mustRegister(t, ctx, s, p, store.DBSCNewerSession)
		if res.SessionID != sessionID {
			t.Errorf("result session = %v, want %v", res.SessionID, sessionID)
		}
		requireSessionUnchanged(t, ctx, s, sessionID, before)
		requireSessionUnchanged(t, ctx, s, newerID, newerBefore)
		requireChallengeAbsent(t, ctx, s, p.NextChallenge)
	})

	accepted := []struct {
		name   string
		cookie func(t *testing.T, sessionID uuid.UUID) uuid.UUID
	}{
		{"older session", func(t *testing.T, _ uuid.UUID) uuid.UUID {
			id, _ := createSessionWithToken(t, ctx, s, user.ID, t0.Add(-2*time.Hour))
			return id
		}},
		{"ended newer session", func(t *testing.T, _ uuid.UUID) uuid.UUID {
			id, _ := createSessionWithToken(t, ctx, s, user.ID, t0.Add(-time.Minute))
			markSessionEnded(t, ctx, s, id, t0.Add(-time.Second))
			return id
		}},
		{"unknown session", func(_ *testing.T, _ uuid.UUID) uuid.UUID { return uuid.New() }},
		{"the registering session", func(_ *testing.T, sessionID uuid.UUID) uuid.UUID { return sessionID }},
	}
	for _, c := range accepted {
		t.Run(c.name, func(t *testing.T) {
			sessionID, jti := createSessionWithToken(t, ctx, s, user.ID, t0.Add(-time.Hour))
			p := registerParams(mustOffer(t, ctx, s, sessionID, t0), jti, testP256JWK(t), t0)
			p.CookieSessionID = c.cookie(t, sessionID)
			mustRegister(t, ctx, s, p, store.DBSCAccepted)
		})
	}
}

func TestLoadDBSCKey(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "dbsc-load@example.com", "DBSCLoad", "", 0)
	now := testNow()
	created := now.Add(-time.Hour)
	registered := now.Add(-time.Minute)

	load := func(t *testing.T, sessionID uuid.UUID) *store.DBSCSessionKey {
		t.Helper()
		key, err := s.LoadDBSCKey(ctx, sessionID, now)
		if err != nil {
			t.Fatalf("LoadDBSCKey: %v", err)
		}
		if key == nil {
			t.Fatal("LoadDBSCKey = nil, want the session's key state")
		}
		if key.SessionID != sessionID {
			t.Errorf("SessionID = %v, want %v", key.SessionID, sessionID)
		}
		return key
	}
	requireUnregistered := func(t *testing.T, key *store.DBSCSessionKey) {
		t.Helper()
		if key.Registered || key.PublicKeyJWK != nil || key.Alg != "" || !key.RegisteredAt.IsZero() {
			t.Errorf("key = %+v, want not registered, with no key, alg or registration time", key)
		}
	}
	requireRegistered := func(t *testing.T, key *store.DBSCSessionKey, jwk []byte) {
		t.Helper()
		if !key.Registered || key.Alg != "ES256" || !key.RegisteredAt.Equal(registered) {
			t.Errorf("key Registered, Alg, RegisteredAt = %v, %v, %v; want true, ES256, %v", key.Registered, key.Alg, key.RegisteredAt, registered)
		}
		requireJSONEqual(t, "PublicKeyJWK", key.PublicKeyJWK, jwk)
	}

	t.Run("unknown session", func(t *testing.T) {
		key, err := s.LoadDBSCKey(ctx, uuid.New(), now)
		if key != nil || err != nil {
			t.Errorf("LoadDBSCKey = %+v, %v; want nil, nil", key, err)
		}
	})

	t.Run("unregistered", func(t *testing.T) {
		sessionID, _ := createSessionWithToken(t, ctx, s, user.ID, created)
		key := load(t, sessionID)
		if !key.Live || !key.CreatedAt.Equal(created) {
			t.Errorf("key Live, CreatedAt = %v, %v; want true, %v", key.Live, key.CreatedAt, created)
		}
		requireUnregistered(t, key)
	})

	t.Run("registered", func(t *testing.T) {
		sessionID, _ := createSessionWithToken(t, ctx, s, user.ID, created)
		jwk, _ := registerSession(t, ctx, s, sessionID, registered)
		key := load(t, sessionID)
		if !key.Live || !key.CreatedAt.Equal(created) {
			t.Errorf("key Live, CreatedAt = %v, %v; want true, %v", key.Live, key.CreatedAt, created)
		}
		requireRegistered(t, key, jwk)
	})

	t.Run("registered and ended", func(t *testing.T) {
		sessionID, _ := createSessionWithToken(t, ctx, s, user.ID, created)
		jwk, _ := registerSession(t, ctx, s, sessionID, registered)
		markSessionEnded(t, ctx, s, sessionID, now.Add(-time.Second))
		key := load(t, sessionID)
		if key.Live {
			t.Error("Live = true, want false for an ended session")
		}
		requireRegistered(t, key, jwk)
	})

	t.Run("idle expiry at now", func(t *testing.T) {
		sessionID, _ := createSessionWithToken(t, ctx, s, user.ID, now.Add(-testIdleTTL))
		key := load(t, sessionID)
		if key.Live {
			t.Error("Live = true, want false for an idle-expired session")
		}
		requireUnregistered(t, key)
	})
}

// issue runs IssueDBSCRefreshChallenge with the test lifetime and fails the test on
// an error or a result other than want.
func issue(t *testing.T, ctx context.Context, db *testutil.TestDB, sessionID uuid.UUID, challenge string, now time.Time, want store.DBSCRefusal) {
	t.Helper()
	got, err := db.IssueDBSCRefreshChallenge(ctx, sessionID, challenge, now, testRefreshChallengeTTL)
	if err != nil {
		t.Fatalf("IssueDBSCRefreshChallenge: %v", err)
	}
	if got != want {
		t.Fatalf("IssueDBSCRefreshChallenge = %v, want %v", got, want)
	}
}

func TestIssueDBSCRefreshChallenge_Stores(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "dbsc-issue@example.com", "DBSCIssue", "", 0)
	t0 := testNow()
	sessionID, _ := createSessionWithToken(t, ctx, s, user.ID, t0.Add(-time.Hour))
	registerSession(t, ctx, s, sessionID, t0)
	before := loadSession(t, ctx, s, sessionID)

	challenge := newChallenge()
	issue(t, ctx, s, sessionID, challenge, t0.Add(time.Minute), store.DBSCAccepted)
	requireChallengeStored(t, ctx, s, challenge, sessionID, "refresh", t0.Add(time.Minute), testRefreshChallengeTTL)
	if after := loadSession(t, ctx, s, sessionID); !reflect.DeepEqual(after, before) {
		t.Errorf("session = %+v, want %+v (issuing a challenge changes no session)", after, before)
	}
}

// TestIssueDBSCRefreshChallenge_Refused covers sessions that get no refresh
// challenge: ended, idle-expired, unknown and unregistered ones.
func TestIssueDBSCRefreshChallenge_Refused(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "dbsc-issue-refused@example.com", "DBSCIssueRefused", "", 0)
	now := testNow()

	cases := []struct {
		name    string
		session func(t *testing.T) uuid.UUID
		want    store.DBSCRefusal
	}{
		{"ended", func(t *testing.T) uuid.UUID {
			id, _ := createSessionWithToken(t, ctx, s, user.ID, now.Add(-time.Hour))
			registerSession(t, ctx, s, id, now.Add(-time.Minute))
			markSessionEnded(t, ctx, s, id, now.Add(-time.Second))
			return id
		}, store.DBSCSessionEnded},
		{"idle expiry at now", func(t *testing.T) uuid.UUID {
			id, _ := createSessionWithToken(t, ctx, s, user.ID, now.Add(-testIdleTTL))
			registerSession(t, ctx, s, id, now.Add(-time.Minute))
			return id
		}, store.DBSCSessionEnded},
		{"unregistered", func(t *testing.T) uuid.UUID {
			id, _ := createSessionWithToken(t, ctx, s, user.ID, now.Add(-time.Hour))
			return id
		}, store.DBSCSessionNotRegistered},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sessionID := c.session(t)
			before := snapshotSession(t, ctx, s, sessionID)
			challenge := newChallenge()
			issue(t, ctx, s, sessionID, challenge, now, c.want)
			requireSessionUnchanged(t, ctx, s, sessionID, before)
			requireChallengeAbsent(t, ctx, s, challenge)
		})
	}

	t.Run("unknown session", func(t *testing.T) {
		challenge := newChallenge()
		issue(t, ctx, s, uuid.New(), challenge, now, store.DBSCSessionEnded)
		requireChallengeAbsent(t, ctx, s, challenge)
	})
}

// TestIssueDBSCRefreshChallenge_KeepsFiveUnused covers the cap on unused refresh
// challenges: after six more issues only the five newest unused ones remain, and a
// used challenge is kept.
func TestIssueDBSCRefreshChallenge_KeepsFiveUnused(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "dbsc-issue-cap@example.com", "DBSCIssueCap", "", 0)
	t0 := testNow()
	sessionID, _ := createSessionWithToken(t, ctx, s, user.ID, t0.Add(-time.Hour))
	_, advance := registerSession(t, ctx, s, sessionID, t0)
	renewal := renewParams(sessionID, advance, t0, t0.Add(time.Second))
	mustRenew(t, ctx, s, renewal, store.DBSCAccepted)

	issued := make([]string, 6)
	for i := range issued {
		issued[i] = newChallenge()
		issue(t, ctx, s, sessionID, issued[i], t0.Add(time.Duration(i+2)*time.Second), store.DBSCAccepted)
	}

	if all, unused := sessionChallengeCount(t, ctx, s, sessionID, "refresh"); all != 6 || unused != 5 {
		t.Errorf("refresh challenges, unused = %d, %d; want 6, 5", all, unused)
	}
	requireChallengeUsed(t, ctx, s, advance, renewal.Now)
	requireChallengeAbsent(t, ctx, s, renewal.NextChallenge)
	requireChallengeAbsent(t, ctx, s, issued[0])
	for i, c := range issued[1:] {
		requireChallengeStored(t, ctx, s, c, sessionID, "refresh", t0.Add(time.Duration(i+3)*time.Second), testRefreshChallengeTTL)
	}
}

// TestIssueDBSCRefreshChallenge_KeepsIssuedChallenge verifies that the cap on
// unused refresh challenges never deletes the challenge the call stores and the
// handler returns, even when that challenge is not among the five newest: the
// handlers pick the time before they take the session lock, so a challenge can be
// stored with a creation time equal to or older than the newest stored one.
func TestIssueDBSCRefreshChallenge_KeepsIssuedChallenge(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "dbsc-issue-keep@example.com", "DBSCIssueKeep", "", 0)
	t0 := testNow()
	sessionID, _ := createSessionWithToken(t, ctx, s, user.ID, t0.Add(-time.Hour))
	registerSession(t, ctx, s, sessionID, t0) // stores the first unused refresh challenge
	for i := 1; i <= 4; i++ {
		issue(t, ctx, s, sessionID, newChallenge(), t0.Add(time.Duration(i)*time.Second), store.DBSCAccepted)
	}
	if _, unused := sessionChallengeCount(t, ctx, s, sessionID, "refresh"); unused != 5 {
		t.Fatalf("unused refresh challenges before the test = %d, want 5", unused)
	}
	newest := t0.Add(4 * time.Second)

	for _, c := range []struct {
		name string
		at   time.Time
	}{
		{"created at the newest time", newest},
		{"created before the newest time", t0.Add(500 * time.Millisecond)},
	} {
		challenge := newChallenge()
		issue(t, ctx, s, sessionID, challenge, c.at, store.DBSCAccepted)
		requireChallengeStored(t, ctx, s, challenge, sessionID, "refresh", c.at, testRefreshChallengeTTL)
		if _, unused := sessionChallengeCount(t, ctx, s, sessionID, "refresh"); unused != 5 {
			t.Errorf("%s: unused refresh challenges = %d, want 5", c.name, unused)
		}
	}
}

// renewParams builds a renewal of the session with challenge at now, for a key
// registered at keyRegisteredAt, with a fresh next challenge.
func renewParams(sessionID uuid.UUID, challenge string, keyRegisteredAt, now time.Time) store.RenewDBSCParams {
	return store.RenewDBSCParams{
		SessionID:       sessionID,
		Challenge:       challenge,
		KeyRegisteredAt: keyRegisteredAt,
		Now:             now,
		IdleTTL:         testIdleTTL,
		NextChallenge:   newChallenge(),
		NextTTL:         testRefreshChallengeTTL,
	}
}

// mustRenew runs RenewDBSCSession and fails the test on an error or a result other than want.
func mustRenew(t *testing.T, ctx context.Context, db *testutil.TestDB, p store.RenewDBSCParams, want store.DBSCRefusal) *store.DBSCRenewal {
	t.Helper()
	res, err := db.RenewDBSCSession(ctx, p)
	if err != nil {
		t.Fatalf("RenewDBSCSession: %v", err)
	}
	if res.Refused != want {
		t.Fatalf("RenewDBSCSession refused = %v, want %v", res.Refused, want)
	}
	return res
}

// TestRenewDBSCSession_FirstRenewalConfirms covers the first renewal of a registered
// session, which confirms it and retires its unused refresh tokens, and a second
// renewal, which only renews.
func TestRenewDBSCSession_FirstRenewalConfirms(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "dbsc-renew@example.com", "DBSCRenew", "", 0)
	now := testNow()
	created := now.Add(-2 * time.Hour)
	rotated := created.Add(time.Minute)
	sessionID, oldJTI, replacementJTI := rotateOnce(t, ctx, s, user.ID, created, rotated)
	otherID, otherJTI := createSessionWithToken(t, ctx, s, user.ID, created)
	otherBefore := snapshotSession(t, ctx, s, otherID)
	registered := now.Add(-10 * time.Minute)
	_, advance := registerSession(t, ctx, s, sessionID, registered)

	p := renewParams(sessionID, advance, registered, now)
	res := mustRenew(t, ctx, s, p, store.DBSCAccepted)
	if !res.ConfirmedNow || res.User.ID != user.ID {
		t.Errorf("result = %+v, want ConfirmedNow for user %v", res, user.ID)
	}
	sess := loadSession(t, ctx, s, sessionID)
	if !sess.DbscConfirmedAt.Valid || !sess.DbscConfirmedAt.Time.Equal(now) || sess.EndedAt.Valid {
		t.Errorf("dbsc_confirmed_at, ended_at = %v, %v; want %v, unset", sess.DbscConfirmedAt, sess.EndedAt, now)
	}
	if !sess.LastRenewedAt.Equal(now) || !sess.IdleExpiresAt.Equal(now.Add(testIdleTTL)) {
		t.Errorf("last_renewed_at, idle_expires_at = %v, %v; want %v, %v", sess.LastRenewedAt, sess.IdleExpiresAt, now, now.Add(testIdleTTL))
	}
	requireChallengeUsed(t, ctx, s, advance, now)
	requireChallengeStored(t, ctx, s, p.NextChallenge, sessionID, "refresh", now, testRefreshChallengeTTL)
	if rt := loadToken(t, ctx, s, replacementJTI); !rt.UsedAt.Valid || !rt.UsedAt.Time.Equal(now) || rt.ReplacedByJti.UUID != replacementJTI {
		t.Errorf("unused token after confirmation = %+v, want used at %v naming itself", rt, now)
	}
	requireFirstLinkUnchanged(t, ctx, s, oldJTI, rotated, replacementJTI)
	requireTokenUnused(t, ctx, s, otherJTI)

	second := renewParams(sessionID, p.NextChallenge, registered, now.Add(time.Minute))
	if res := mustRenew(t, ctx, s, second, store.DBSCAccepted); res.ConfirmedNow {
		t.Error("second renewal ConfirmedNow = true, want false")
	}
	sess = loadSession(t, ctx, s, sessionID)
	if !sess.DbscConfirmedAt.Time.Equal(now) || !sess.LastRenewedAt.Equal(second.Now) || !sess.IdleExpiresAt.Equal(second.Now.Add(testIdleTTL)) {
		t.Errorf("dbsc_confirmed_at, last_renewed_at, idle_expires_at = %v, %v, %v; want %v, %v, %v",
			sess.DbscConfirmedAt, sess.LastRenewedAt, sess.IdleExpiresAt, now, second.Now, second.Now.Add(testIdleTTL))
	}
	requireChallengeUsed(t, ctx, s, p.NextChallenge, second.Now)
	requireChallengeStored(t, ctx, s, second.NextChallenge, sessionID, "refresh", second.Now, testRefreshChallengeTTL)
	requireTokenUnused(t, ctx, s, otherJTI)
	// The user's other session stays unconfirmed: confirmation is per session.
	if other := loadSession(t, ctx, s, otherID); other.DbscConfirmedAt.Valid {
		t.Errorf("other session dbsc_confirmed_at = %v, want unset", other.DbscConfirmedAt)
	}
	requireSessionUnchanged(t, ctx, s, otherID, otherBefore)
}

// TestRenewDBSCSession_NewerSession covers the newer-session rule, applied under
// the lock only after the renewal consumed an unused challenge of the session.
// When p.CookieSessionID names another session, live and created after the
// refreshing one, a sign-in replaced the refreshing session in this browser: the
// call ends it (reason sign_in, refresh tokens retired), keeps the challenge
// used, confirms and renews nothing, and is DBSCNewerSession. A proof for a used
// challenge, as a replay of a captured proof would send, is DBSCChallengeInvalid
// and ends nothing whatever cookie comes with it. An older, ended or unknown
// session named by the cookie, or the refreshing session itself, does not
// refuse.
func TestRenewDBSCSession_NewerSession(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "dbsc-renew-newer@example.com", "DBSCRenewNewer", "", 0)
	now := testNow()
	registered := now.Add(-10 * time.Minute)

	t.Run("live newer session ends the refreshing session", func(t *testing.T) {
		sessionID, _ := createSessionWithToken(t, ctx, s, user.ID, now.Add(-time.Hour))
		_, advance := registerSession(t, ctx, s, sessionID, registered)
		newerID, _ := createSessionWithToken(t, ctx, s, user.ID, now.Add(-time.Minute))
		newerBefore := snapshotSession(t, ctx, s, newerID)

		p := renewParams(sessionID, advance, registered, now)
		p.CookieSessionID = newerID
		mustRenew(t, ctx, s, p, store.DBSCNewerSession)
		st := snapshotSession(t, ctx, s, sessionID)
		if !st.Session.EndedAt.Valid || !st.Session.EndedAt.Time.Equal(now) || st.Session.EndReason.String != "sign_in" {
			t.Errorf("ended_at, end_reason = %v, %v; want %v, sign_in", st.Session.EndedAt, st.Session.EndReason, now)
		}
		if st.Session.DbscConfirmedAt.Valid || !st.Session.LastRenewedAt.Equal(now.Add(-time.Hour)) {
			t.Errorf("session = %+v, want unconfirmed and not renewed", st.Session)
		}
		if len(st.Tokens) != 1 {
			t.Fatalf("session has %d refresh tokens, want 1", len(st.Tokens))
		}
		for _, rt := range st.Tokens {
			if !rt.UsedAt.Valid || !rt.UsedAt.Time.Equal(now) || rt.ReplacedByJti.UUID != rt.Jti {
				t.Errorf("token %v used_at, replaced_by_jti = %v, %v; want retired at %v naming itself", rt.Jti, rt.UsedAt, rt.ReplacedByJti, now)
			}
		}
		requireChallengeUsed(t, ctx, s, advance, now)
		requireChallengeAbsent(t, ctx, s, p.NextChallenge)
		requireSessionUnchanged(t, ctx, s, newerID, newerBefore)
	})

	t.Run("used challenge ends nothing", func(t *testing.T) {
		sessionID, _ := createSessionWithToken(t, ctx, s, user.ID, now.Add(-time.Hour))
		_, advance := registerSession(t, ctx, s, sessionID, registered)
		first := renewParams(sessionID, advance, registered, now.Add(-time.Minute))
		mustRenew(t, ctx, s, first, store.DBSCAccepted)
		newerID, _ := createSessionWithToken(t, ctx, s, user.ID, now.Add(-30*time.Second))
		before := snapshotSession(t, ctx, s, sessionID)

		p := renewParams(sessionID, advance, registered, now)
		p.CookieSessionID = newerID
		mustRenew(t, ctx, s, p, store.DBSCChallengeInvalid)
		requireSessionUnchanged(t, ctx, s, sessionID, before)
		requireChallengeAbsent(t, ctx, s, p.NextChallenge)
	})

	accepted := []struct {
		name   string
		cookie func(t *testing.T, sessionID uuid.UUID) uuid.UUID
	}{
		{"older session", func(t *testing.T, _ uuid.UUID) uuid.UUID {
			id, _ := createSessionWithToken(t, ctx, s, user.ID, now.Add(-2*time.Hour))
			return id
		}},
		{"ended newer session", func(t *testing.T, _ uuid.UUID) uuid.UUID {
			id, _ := createSessionWithToken(t, ctx, s, user.ID, now.Add(-time.Minute))
			markSessionEnded(t, ctx, s, id, now.Add(-time.Second))
			return id
		}},
		{"unknown session", func(_ *testing.T, _ uuid.UUID) uuid.UUID { return uuid.New() }},
		{"the refreshing session", func(_ *testing.T, sessionID uuid.UUID) uuid.UUID { return sessionID }},
	}
	for _, c := range accepted {
		t.Run(c.name, func(t *testing.T) {
			sessionID, _ := createSessionWithToken(t, ctx, s, user.ID, now.Add(-time.Hour))
			_, advance := registerSession(t, ctx, s, sessionID, registered)
			p := renewParams(sessionID, advance, registered, now)
			p.CookieSessionID = c.cookie(t, sessionID)
			if res := mustRenew(t, ctx, s, p, store.DBSCAccepted); !res.ConfirmedNow {
				t.Error("ConfirmedNow = false, want the renewal to confirm the session")
			}
		})
	}
}

// TestRenewDBSCSession_ChallengeRefused covers refresh challenges a renewal cannot
// use: one already used, another session's, one at its expiry, a registration
// challenge and an unknown one. Each changes nothing, for either session. One
// presented just before its expiry is accepted, which places the boundary.
func TestRenewDBSCSession_ChallengeRefused(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "dbsc-renew-challenge@example.com", "DBSCRenewChallenge", "", 0)
	t0 := testNow()

	// registered creates a session registered at t0 and returns it with its advance challenge.
	registered := func(t *testing.T) (uuid.UUID, string) {
		t.Helper()
		sessionID, _ := createSessionWithToken(t, ctx, s, user.ID, t0.Add(-time.Hour))
		_, advance := registerSession(t, ctx, s, sessionID, t0)
		return sessionID, advance
	}
	requireRefused := func(t *testing.T, p store.RenewDBSCParams) {
		t.Helper()
		before := snapshotSession(t, ctx, s, p.SessionID)
		mustRenew(t, ctx, s, p, store.DBSCChallengeInvalid)
		requireSessionUnchanged(t, ctx, s, p.SessionID, before)
		requireChallengeAbsent(t, ctx, s, p.NextChallenge)
	}

	t.Run("used", func(t *testing.T) {
		sessionID, advance := registered(t)
		mustRenew(t, ctx, s, renewParams(sessionID, advance, t0, t0.Add(time.Second)), store.DBSCAccepted)
		requireRefused(t, renewParams(sessionID, advance, t0, t0.Add(2*time.Second)))
	})

	t.Run("another session's", func(t *testing.T) {
		sessionID, _ := registered(t)
		otherID, otherChallenge := registered(t)
		otherBefore := snapshotSession(t, ctx, s, otherID)
		requireRefused(t, renewParams(sessionID, otherChallenge, t0, t0.Add(time.Second)))
		requireSessionUnchanged(t, ctx, s, otherID, otherBefore)
	})

	t.Run("at expiry", func(t *testing.T) {
		sessionID, advance := registered(t)
		requireRefused(t, renewParams(sessionID, advance, t0, t0.Add(testRefreshChallengeTTL)))
	})

	t.Run("just before expiry is accepted", func(t *testing.T) {
		sessionID, advance := registered(t)
		p := renewParams(sessionID, advance, t0, t0.Add(testRefreshChallengeTTL-time.Microsecond))
		mustRenew(t, ctx, s, p, store.DBSCAccepted)
		requireChallengeUsed(t, ctx, s, advance, p.Now)
	})

	t.Run("registration challenge", func(t *testing.T) {
		sessionID, _ := registered(t)
		challenge := insertChallenge(t, ctx, s, sessionID, "registration", t0, testRegistrationTTL)
		requireRefused(t, renewParams(sessionID, challenge, t0, t0.Add(time.Second)))
	})

	t.Run("unknown", func(t *testing.T) {
		sessionID, _ := registered(t)
		requireRefused(t, renewParams(sessionID, newChallenge(), t0, t0.Add(time.Second)))
	})
}

// TestRenewDBSCSession_KeyChanged covers a renewal for a key the session no longer
// has: the session re-registered after the caller loaded its key.
func TestRenewDBSCSession_KeyChanged(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "dbsc-renew-key@example.com", "DBSCRenewKey", "", 0)
	t0 := testNow()
	sessionID, _ := createSessionWithToken(t, ctx, s, user.ID, t0.Add(-time.Hour))
	registerSession(t, ctx, s, sessionID, t0)
	lapsed := t0.Add(testRegistrationLapse)
	_, advance := registerSession(t, ctx, s, sessionID, lapsed)
	before := snapshotSession(t, ctx, s, sessionID)

	p := renewParams(sessionID, advance, t0, lapsed.Add(time.Second))
	mustRenew(t, ctx, s, p, store.DBSCKeyChanged)
	requireSessionUnchanged(t, ctx, s, sessionID, before)
	requireChallengeAbsent(t, ctx, s, p.NextChallenge)
}

// TestRenewDBSCSession_UserState covers a renewal for a disabled user, or for a
// session at a token_version the user no longer has: the call ends the session with
// end_reason 'user_state', retires its refresh tokens, and neither confirms the
// session nor uses the challenge.
func TestRenewDBSCSession_UserState(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	now := testNow()

	cases := []struct {
		name   string
		change func(t *testing.T, userID uuid.UUID)
	}{
		{"user disabled", func(t *testing.T, userID uuid.UUID) { setUserDisabled(t, ctx, s, userID, now.Add(-time.Second)) }},
		{"token_version changed", func(t *testing.T, userID uuid.UUID) {
			if _, err := s.IncrementTokenVersion(ctx, userID); err != nil {
				t.Fatalf("IncrementTokenVersion: %v", err)
			}
		}},
	}
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			user := s.MustCreateUser(t, ctx, fmt.Sprintf("dbsc-renew-user-%d@example.com", i), fmt.Sprintf("DBSCRenewUser%d", i), "", 0)
			sessionID, _ := createSessionWithToken(t, ctx, s, user.ID, now.Add(-time.Hour))
			registered := now.Add(-time.Minute)
			_, advance := registerSession(t, ctx, s, sessionID, registered)
			c.change(t, user.ID)

			p := renewParams(sessionID, advance, registered, now)
			if res := mustRenew(t, ctx, s, p, store.DBSCSessionEnded); res.ConfirmedNow || res.User.ID != user.ID {
				t.Errorf("result = %+v, want not confirmed, for user %v", res, user.ID)
			}
			requireEndedForUserState(t, ctx, s, sessionID, now)
			if stored := loadChallenge(t, ctx, s, advance); stored.UsedAt.Valid {
				t.Errorf("refresh challenge used_at = %v, want unused", stored.UsedAt)
			}
			if sess := loadSession(t, ctx, s, sessionID); !sess.LastRenewedAt.Equal(now.Add(-time.Hour)) {
				t.Errorf("last_renewed_at = %v, want %v", sess.LastRenewedAt, now.Add(-time.Hour))
			}
			requireChallengeAbsent(t, ctx, s, p.NextChallenge)
		})
	}
}

// TestRenewDBSCSession_SessionRefused covers renewals of sessions that cannot renew:
// ended, idle-expired, unknown and unregistered ones. Each changes nothing.
func TestRenewDBSCSession_SessionRefused(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "dbsc-renew-session@example.com", "DBSCRenewSession", "", 0)
	now := testNow()
	registered := now.Add(-time.Minute)

	cases := []struct {
		name    string
		session func(t *testing.T) (uuid.UUID, string)
		want    store.DBSCRefusal
	}{
		{"ended", func(t *testing.T) (uuid.UUID, string) {
			id, _ := createSessionWithToken(t, ctx, s, user.ID, now.Add(-time.Hour))
			_, advance := registerSession(t, ctx, s, id, registered)
			markSessionEnded(t, ctx, s, id, now.Add(-time.Second))
			return id, advance
		}, store.DBSCSessionEnded},
		{"idle expiry at now", func(t *testing.T) (uuid.UUID, string) {
			id, _ := createSessionWithToken(t, ctx, s, user.ID, now.Add(-testIdleTTL))
			_, advance := registerSession(t, ctx, s, id, registered)
			return id, advance
		}, store.DBSCSessionEnded},
		{"unregistered", func(t *testing.T) (uuid.UUID, string) {
			id, _ := createSessionWithToken(t, ctx, s, user.ID, now.Add(-time.Hour))
			return id, insertChallenge(t, ctx, s, id, "refresh", registered, testRefreshChallengeTTL)
		}, store.DBSCSessionNotRegistered},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sessionID, challenge := c.session(t)
			before := snapshotSession(t, ctx, s, sessionID)
			p := renewParams(sessionID, challenge, registered, now)
			if res := mustRenew(t, ctx, s, p, c.want); res.ConfirmedNow {
				t.Error("ConfirmedNow = true, want false")
			}
			requireSessionUnchanged(t, ctx, s, sessionID, before)
			requireChallengeAbsent(t, ctx, s, p.NextChallenge)
		})
	}

	t.Run("unknown session", func(t *testing.T) {
		p := renewParams(uuid.New(), newChallenge(), registered, now)
		mustRenew(t, ctx, s, p, store.DBSCSessionEnded)
		requireChallengeAbsent(t, ctx, s, p.NextChallenge)
	})
}

// TestRenewDBSCSession_KeepsFiveUnused covers the cap on unused refresh challenges
// after a renewal stores its next challenge: the five newest unused ones remain, and
// the challenge the renewal used is kept.
func TestRenewDBSCSession_KeepsFiveUnused(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "dbsc-renew-cap@example.com", "DBSCRenewCap", "", 0)
	t0 := testNow()
	sessionID, _ := createSessionWithToken(t, ctx, s, user.ID, t0.Add(-time.Hour))
	_, advance := registerSession(t, ctx, s, sessionID, t0)
	// Inserted directly: IssueDBSCRefreshChallenge would trim them as it went.
	inserted := make([]string, 6)
	for i := range inserted {
		inserted[i] = insertChallenge(t, ctx, s, sessionID, "refresh", t0.Add(time.Duration(i+1)*time.Second), testRefreshChallengeTTL)
	}

	p := renewParams(sessionID, advance, t0, t0.Add(time.Minute))
	mustRenew(t, ctx, s, p, store.DBSCAccepted)

	if all, unused := sessionChallengeCount(t, ctx, s, sessionID, "refresh"); all != 6 || unused != 5 {
		t.Errorf("refresh challenges, unused = %d, %d; want 6, 5", all, unused)
	}
	requireChallengeUsed(t, ctx, s, advance, p.Now)
	requireChallengeStored(t, ctx, s, p.NextChallenge, sessionID, "refresh", p.Now, testRefreshChallengeTTL)
	requireChallengeAbsent(t, ctx, s, inserted[0])
	requireChallengeAbsent(t, ctx, s, inserted[1])
	for i, c := range inserted[2:] {
		requireChallengeStored(t, ctx, s, c, sessionID, "refresh", t0.Add(time.Duration(i+3)*time.Second), testRefreshChallengeTTL)
	}
}

// TestRenewDBSCSession_WaitsForSessionLock covers a renewal that waits on the session
// lock while a sign-in ends the session: the renewal decides on the ended session,
// and neither confirms it nor uses the challenge.
func TestRenewDBSCSession_WaitsForSessionLock(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "dbsc-renew-lock@example.com", "DBSCRenewLock", "", 0)
	now := testNow()
	sessionID, jti := createSessionWithToken(t, ctx, s, user.ID, now.Add(-time.Hour))
	registered := now.Add(-time.Minute)
	_, advance := registerSession(t, ctx, s, sessionID, registered)

	lock := lockSession(t, ctx, s, sessionID)
	p := renewParams(sessionID, advance, registered, now)
	call, finished := startLocked(ctx, lock, func(ctx context.Context) (*store.DBSCRenewal, error) {
		return s.RenewDBSCSession(ctx, p)
	})
	s.WaitForLockWait(t, ctx, "LockBrowserSession", finished)
	if _, err := lock.ExecContext(ctx, `UPDATE browser_sessions SET ended_at = $2, end_reason = 'sign_in' WHERE id = $1`,
		sessionID, now); err != nil {
		t.Fatalf("end session: %v", err)
	}
	if err := lock.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}

	res := awaitLocked(t, call)
	if res.Refused != store.DBSCSessionEnded || res.ConfirmedNow {
		t.Errorf("result = %+v, want DBSCSessionEnded, not confirmed", res)
	}
	sess := loadSession(t, ctx, s, sessionID)
	if sess.DbscConfirmedAt.Valid || sess.EndReason.String != "sign_in" || !sess.LastRenewedAt.Equal(now.Add(-time.Hour)) {
		t.Errorf("session = %+v, want unconfirmed, ended by sign_in, not renewed", sess)
	}
	if stored := loadChallenge(t, ctx, s, advance); stored.UsedAt.Valid {
		t.Errorf("refresh challenge used_at = %v, want unused", stored.UsedAt)
	}
	requireChallengeAbsent(t, ctx, s, p.NextChallenge)
	requireTokenUnused(t, ctx, s, jti)
}

// TestRenewDBSCSession_ConcurrentSameChallenge covers two renewals with one
// challenge, both waiting on the session lock: exactly one renews and confirms, the
// other finds the challenge used.
func TestRenewDBSCSession_ConcurrentSameChallenge(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "dbsc-renew-race@example.com", "DBSCRenewRace", "", 0)
	now := testNow()
	sessionID, _ := createSessionWithToken(t, ctx, s, user.ID, now.Add(-time.Hour))
	registered := now.Add(-time.Minute)
	_, advance := registerSession(t, ctx, s, sessionID, registered)

	lock := lockSession(t, ctx, s, sessionID)
	pA := renewParams(sessionID, advance, registered, now)
	pB := renewParams(sessionID, advance, registered, now.Add(time.Millisecond))
	renew := func(p store.RenewDBSCParams) func(context.Context) (*store.DBSCRenewal, error) {
		return func(ctx context.Context) (*store.DBSCRenewal, error) { return s.RenewDBSCSession(ctx, p) }
	}
	callA, finishedA := startLocked(ctx, lock, renew(pA))
	s.WaitForLockWaiters(t, ctx, "LockBrowserSession", 1, finishedA)
	callB, finishedB := startLocked(ctx, lock, renew(pB))
	s.WaitForLockWaiters(t, ctx, "LockBrowserSession", 2, finishedA, finishedB)
	if err := lock.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}

	a, b := awaitLocked(t, callA), awaitLocked(t, callB)
	winner, loser, won, lost := pA, pB, a, b
	if b.Refused == store.DBSCAccepted {
		winner, loser, won, lost = pB, pA, b, a
	}
	if won.Refused != store.DBSCAccepted || !won.ConfirmedNow || lost.Refused != store.DBSCChallengeInvalid || lost.ConfirmedNow {
		t.Fatalf("results = %+v, %+v; want one confirming DBSCAccepted and one DBSCChallengeInvalid", a, b)
	}
	sess := loadSession(t, ctx, s, sessionID)
	if !sess.DbscConfirmedAt.Time.Equal(winner.Now) || !sess.LastRenewedAt.Equal(winner.Now) {
		t.Errorf("dbsc_confirmed_at, last_renewed_at = %v, %v; want the winner's %v", sess.DbscConfirmedAt, sess.LastRenewedAt, winner.Now)
	}
	requireChallengeUsed(t, ctx, s, advance, winner.Now)
	requireChallengeStored(t, ctx, s, winner.NextChallenge, sessionID, "refresh", winner.Now, testRefreshChallengeTTL)
	requireChallengeAbsent(t, ctx, s, loser.NextChallenge)
}

// TestEndBrowserSession covers ending a session: it records the time and reason and
// retires the session's unused refresh tokens only. Ending it again changes nothing,
// and ending an unknown session is not an error.
func TestEndBrowserSession(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "session-end@example.com", "SessionEnd", "", 0)
	now := testNow()
	created := now.Add(-time.Hour)
	rotated := created.Add(time.Minute)
	sessionID, oldJTI, replacementJTI := rotateOnce(t, ctx, s, user.ID, created, rotated)
	otherID, otherJTI := createSessionWithToken(t, ctx, s, user.ID, created)
	otherBefore := snapshotSession(t, ctx, s, otherID)

	if err := s.EndBrowserSession(ctx, sessionID, "logout", now); err != nil {
		t.Fatalf("EndBrowserSession: %v", err)
	}
	requireSessionUnchanged(t, ctx, s, otherID, otherBefore)
	sess := loadSession(t, ctx, s, sessionID)
	if !sess.EndedAt.Valid || !sess.EndedAt.Time.Equal(now) || sess.EndReason.String != "logout" {
		t.Errorf("ended_at, end_reason = %v, %v; want %v, logout", sess.EndedAt, sess.EndReason, now)
	}
	if rt := loadToken(t, ctx, s, replacementJTI); !rt.UsedAt.Valid || !rt.UsedAt.Time.Equal(now) || rt.ReplacedByJti.UUID != replacementJTI {
		t.Errorf("unused token after the end = %+v, want used at %v naming itself", rt, now)
	}
	requireFirstLinkUnchanged(t, ctx, s, oldJTI, rotated, replacementJTI)
	requireTokenUnused(t, ctx, s, otherJTI)

	before := snapshotSession(t, ctx, s, sessionID)
	if err := s.EndBrowserSession(ctx, sessionID, "sign_in", now.Add(time.Minute)); err != nil {
		t.Fatalf("second EndBrowserSession: %v", err)
	}
	requireSessionUnchanged(t, ctx, s, sessionID, before)

	if err := s.EndBrowserSession(ctx, uuid.New(), "logout", now); err != nil {
		t.Errorf("EndBrowserSession of an unknown session: %v", err)
	}
}

// TestEndBrowserSession_Fails covers an end the database refuses: the call reports
// the error and retires no token.
func TestEndBrowserSession_Fails(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "session-end-fail@example.com", "SessionEndFail", "", 0)
	now := testNow()
	sessionID, jti := createSessionWithToken(t, ctx, s, user.ID, now.Add(-time.Hour))
	if _, err := s.DB().ExecContext(ctx, `ALTER TABLE browser_sessions ADD CONSTRAINT test_refuse_end CHECK (ended_at IS NULL) NOT VALID`); err != nil {
		t.Fatalf("add refusing constraint: %v", err)
	}
	before := snapshotSession(t, ctx, s, sessionID)

	err := s.EndBrowserSession(ctx, sessionID, "logout", now)
	requirePgConstraint(t, err, "23514", "test_refuse_end", "EndBrowserSession with a refused end")
	requireSessionUnchanged(t, ctx, s, sessionID, before)
	requireTokenUnused(t, ctx, s, jti)
}

// TestBrowserSession_DBSCAppRoleGrants runs every DBSC operation as the application
// role (cvert_ops_app), so a missing GRANT on dbsc_challenges or browser_sessions
// fails here rather than in production.
func TestBrowserSession_DBSCAppRoleGrants(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	user := s.MustCreateUser(t, ctx, "dbsc-grants@example.com", "DBSCGrants", "", 0)
	app := s.AppStore
	now := testNow()
	sessionID, refreshJTI := uuid.New(), uuid.New()
	if err := app.CreateBrowserSession(ctx, store.NewBrowserSession{
		SessionID: sessionID, UserID: user.ID, TokenVersion: 1, Now: now.Add(-time.Hour), IdleTTL: testIdleTTL,
		RefreshJTI: refreshJTI, RefreshExpiresAt: now.Add(testRefreshTTL),
	}); err != nil {
		t.Fatalf("CreateBrowserSession as the app role: %v", err)
	}

	challenge := newChallenge()
	offered, err := app.OfferDBSCRegistration(ctx, sessionID, challenge, now, testRegistrationTTL, testOfferInterval, testRegistrationLapse)
	if err != nil || !offered {
		t.Fatalf("OfferDBSCRegistration as the app role = %v, %v; want true", offered, err)
	}
	p := registerParams(challenge, refreshJTI, testP256JWK(t), now)
	reg, err := app.RegisterDBSCKey(ctx, p)
	if err != nil || reg.Refused != store.DBSCAccepted {
		t.Fatalf("RegisterDBSCKey as the app role = %+v, %v; want DBSCAccepted", reg, err)
	}
	key, err := app.LoadDBSCKey(ctx, sessionID, now)
	if err != nil || key == nil || !key.Registered {
		t.Fatalf("LoadDBSCKey as the app role = %+v, %v; want a registered key", key, err)
	}
	if got, err := app.IssueDBSCRefreshChallenge(ctx, sessionID, newChallenge(), now, testRefreshChallengeTTL); err != nil || got != store.DBSCAccepted {
		t.Fatalf("IssueDBSCRefreshChallenge as the app role = %v, %v; want DBSCAccepted", got, err)
	}
	renewal, err := app.RenewDBSCSession(ctx, renewParams(sessionID, p.NextChallenge, key.RegisteredAt, now.Add(time.Second)))
	if err != nil || renewal.Refused != store.DBSCAccepted || !renewal.ConfirmedNow {
		t.Fatalf("RenewDBSCSession as the app role = %+v, %v; want a confirming DBSCAccepted", renewal, err)
	}
	if err := app.EndBrowserSession(ctx, sessionID, "logout", now.Add(2*time.Second)); err != nil {
		t.Fatalf("EndBrowserSession as the app role: %v", err)
	}
	if sess := loadSession(t, ctx, s, sessionID); !sess.EndedAt.Valid {
		t.Errorf("session = %+v, want ended", sess)
	}
}
