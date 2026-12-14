// ABOUTME: Integration tests for browser sessions: the schema's checks and cascades,
// ABOUTME: session creation, and the single-transaction refresh decision.
package store_test

import (
	"context"
	"database/sql"
	"errors"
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

	sessionID, jti := createSessionWithToken(t, ctx, s, user.ID, now)

	sess := loadSession(t, ctx, s, sessionID)
	if sess.UserID != user.ID || sess.TokenVersion != 2 {
		t.Errorf("session user, token_version = %v, %d; want %v, 2", sess.UserID, sess.TokenVersion, user.ID)
	}
	if !sess.CreatedAt.Equal(now) || !sess.LastRenewedAt.Equal(now) || !sess.IdleExpiresAt.Equal(now.Add(testIdleTTL)) {
		t.Errorf("session created_at, last_renewed_at, idle_expires_at = %v, %v, %v; want %v, %v, %v",
			sess.CreatedAt, sess.LastRenewedAt, sess.IdleExpiresAt, now, now, now.Add(testIdleTTL))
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

	p := refreshParams(jti, now)
	res := mustRefresh(t, ctx, s, p, store.RefreshSessionClosed)
	if !res.Confirmed || res.User.ID != user.ID || res.SessionID != sessionID {
		t.Errorf("result = %+v, want a confirmed closed session %v of user %v", res, sessionID, user.ID)
	}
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

		p := refreshParams(jti, now)
		res := mustRefresh(t, ctx, s, p, store.RefreshSessionClosed)
		if res.Confirmed || res.User.ID != user.ID || res.SessionID != sessionID {
			t.Errorf("result = %+v, want an ended, unconfirmed session %v of user %v", res, sessionID, user.ID)
		}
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

		mustRefresh(t, ctx, s, refreshParams(oldJTI, testNow()), store.RefreshSessionClosed)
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
