// ABOUTME: Tests of the browser session cookie helpers and of ending browser sessions:
// ABOUTME: a sign-in ends the session its access cookie names, and logout ends its own session.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"

	"github.com/scarson/cvert-ops/internal/auth"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// parseSetCookie parses one Set-Cookie header value, failing the test on error.
func parseSetCookie(t *testing.T, header string) *http.Cookie {
	t.Helper()
	c, err := http.ParseSetCookie(header)
	if err != nil {
		t.Fatalf("parse Set-Cookie %q: %v", header, err)
	}
	return c
}

// TestAccessCookie_MatchesDBSCCookieAttributes verifies that the attributes a
// DBSC session registration names for its bound cookie describe the same cookie
// accessCookie sets: Chrome matches the bound cookie by name and attributes.
func TestAccessCookie_MatchesDBSCCookieAttributes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		secure    bool
		wantAttrs string
	}{
		{secure: true, wantAttrs: "Path=/; HttpOnly; SameSite=Lax; Secure"},
		{secure: false, wantAttrs: "Path=/; HttpOnly; SameSite=Lax"},
	} {
		attrs := dbscCookieAttributes(tc.secure)
		if attrs != tc.wantAttrs {
			t.Errorf("dbscCookieAttributes(%v) = %q, want %q", tc.secure, attrs, tc.wantAttrs)
		}
		access := parseSetCookie(t, accessCookie("token", boundAccessTokenTTL, tc.secure))
		described := parseSetCookie(t, "access_token=token; "+attrs)
		if access.Name != "access_token" {
			t.Errorf("secure=%v: access cookie name = %q, want access_token", tc.secure, access.Name)
		}
		if access.Path != described.Path || access.Domain != described.Domain || access.HttpOnly != described.HttpOnly ||
			access.SameSite != described.SameSite || access.Secure != described.Secure {
			t.Errorf("secure=%v: access cookie path=%q domain=%q httponly=%v samesite=%v secure=%v, DBSC attributes describe path=%q domain=%q httponly=%v samesite=%v secure=%v",
				tc.secure, access.Path, access.Domain, access.HttpOnly, access.SameSite, access.Secure,
				described.Path, described.Domain, described.HttpOnly, described.SameSite, described.Secure)
		}
	}
}

// TestAccessCookie_MaxAgeFollowsTTL verifies that accessCookie sets the token as
// its value and the given lifetime as its Max-Age, so a bound session's shorter
// access token gets a cookie that expires with it.
func TestAccessCookie_MaxAgeFollowsTTL(t *testing.T) {
	t.Parallel()
	for _, ttl := range []time.Duration{accessTokenTTL, boundAccessTokenTTL} {
		c := parseSetCookie(t, accessCookie("token-value", ttl, true))
		if c.Value != "token-value" {
			t.Errorf("ttl %v: value = %q, want token-value", ttl, c.Value)
		}
		if c.MaxAge != int(ttl.Seconds()) {
			t.Errorf("ttl %v: Max-Age = %d, want %d", ttl, c.MaxAge, int(ttl.Seconds()))
		}
	}
}

// TestRefreshCookies_ScopedToAuthPath verifies that refreshCookie and
// clearRefreshCookie set and expire the same cookie: refresh_token at
// /api/v1/auth with the access cookie's protections.
func TestRefreshCookies_ScopedToAuthPath(t *testing.T) {
	t.Parallel()
	for _, secure := range []bool{true, false} {
		set := parseSetCookie(t, refreshCookie("refresh-value", secure))
		cleared := parseSetCookie(t, clearRefreshCookie(secure))
		for _, c := range []*http.Cookie{set, cleared} {
			if c.Name != "refresh_token" || c.Path != "/api/v1/auth" || !c.HttpOnly ||
				c.SameSite != http.SameSiteLaxMode || c.Secure != secure {
				t.Errorf("secure=%v: cookie name=%q path=%q httponly=%v samesite=%v secure=%v, want refresh_token at /api/v1/auth, HttpOnly, Lax, secure=%v",
					secure, c.Name, c.Path, c.HttpOnly, c.SameSite, c.Secure, secure)
			}
		}
		if set.Value != "refresh-value" || set.MaxAge != int(refreshTokenTTL.Seconds()) {
			t.Errorf("secure=%v: refresh cookie value=%q Max-Age=%d, want refresh-value and %d",
				secure, set.Value, set.MaxAge, int(refreshTokenTTL.Seconds()))
		}
		if cleared.Value != "" || cleared.MaxAge >= 0 {
			t.Errorf("secure=%v: cleared refresh cookie value=%q Max-Age=%d, want empty and expired",
				secure, cleared.Value, cleared.MaxAge)
		}
	}
}

// ── Ending browser sessions ──────────────────────────────────────────────────

// testPassword is the password of the users these tests register.
const testPassword = "test-password-1234"

// postLogin sends a password sign-in for email with cookies and returns the
// response; the caller closes its body.
func postLogin(t *testing.T, ctx context.Context, ts *httptest.Server, email, password string, cookies ...*http.Cookie) *http.Response {
	t.Helper()
	body := fmt.Sprintf(`{"email":%q,"password":%q}`, email, password)
	resp, err := ts.Client().Do(authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/login", body, cookies)) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("login request: %v", err)
	}
	return resp
}

// signedInSession signs in email without cookies and returns the access and
// refresh tokens of the full session the sign-in starts, and that session's ID.
// secret verifies the tokens.
func signedInSession(t *testing.T, ctx context.Context, ts *httptest.Server, db *testutil.TestDB, secret []byte, email string, userID uuid.UUID) (access, refresh string, sessionID uuid.UUID) {
	t.Helper()
	resp := postLogin(t, ctx, ts, email, testPassword)
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login of %s: got %d, want 200", email, resp.StatusCode)
	}
	access, refresh = cookieValue(resp, "access_token"), cookieValue(resp, "refresh_token")
	return access, refresh, requireSignInSession(t, ctx, db, secret, access, refresh, userID)
}

// browserSessionState returns the session's end_reason ("" while it is live) and
// the number of its refresh tokens not yet used.
func browserSessionState(t *testing.T, ctx context.Context, db *testutil.TestDB, sessionID uuid.UUID) (endReason string, unusedTokens int) {
	t.Helper()
	var ended bool
	err := db.DB().QueryRowContext(ctx,
		`SELECT ended_at IS NOT NULL, COALESCE(end_reason, ''),
		        (SELECT count(*) FROM refresh_tokens WHERE session_id = $1 AND used_at IS NULL)
		   FROM browser_sessions WHERE id = $1`, sessionID).Scan(&ended, &endReason, &unusedTokens)
	if err != nil {
		t.Fatalf("read browser session %s: %v", sessionID, err)
	}
	if ended != (endReason != "") {
		t.Fatalf("browser session %s: ended=%v with end_reason %q", sessionID, ended, endReason)
	}
	return endReason, unusedTokens
}

// requireSessionEnded fails the test unless the session is ended with reason and
// none of its refresh tokens is left unused.
func requireSessionEnded(t *testing.T, ctx context.Context, db *testutil.TestDB, sessionID uuid.UUID, reason string) {
	t.Helper()
	if gotReason, unused := browserSessionState(t, ctx, db, sessionID); gotReason != reason || unused != 0 {
		t.Errorf("session %s: end_reason=%q unused tokens=%d, want ended with %q and no unused token", sessionID, gotReason, unused, reason)
	}
}

// requireSessionLive fails the test unless the session is not ended and still has
// exactly one unused refresh token, as a sign-in leaves it.
func requireSessionLive(t *testing.T, ctx context.Context, db *testutil.TestDB, sessionID uuid.UUID) {
	t.Helper()
	if gotReason, unused := browserSessionState(t, ctx, db, sessionID); gotReason != "" || unused != 1 {
		t.Errorf("session %s: end_reason=%q unused tokens=%d, want live with one unused token", sessionID, gotReason, unused)
	}
}

// refuseSessionEnds makes the test database refuse to end any browser session.
func refuseSessionEnds(t *testing.T, ctx context.Context, db *testutil.TestDB) {
	t.Helper()
	if _, err := db.DB().ExecContext(ctx,
		`ALTER TABLE browser_sessions ADD CONSTRAINT test_refuse_end CHECK (ended_at IS NULL) NOT VALID`); err != nil {
		t.Fatalf("add refusing constraint: %v", err)
	}
}

// logRecordsWithPrefix returns the JSON log records whose message starts with prefix.
func logRecordsWithPrefix(t *testing.T, logs *testutil.CapturedLog, prefix string) []map[string]any {
	t.Helper()
	var records []map[string]any
	for line := range bytes.Lines(logs.Bytes()) {
		var record map[string]any
		if err := json.Unmarshal(line, &record); err != nil {
			t.Fatalf("parse log line %q: %v", line, err)
		}
		if msg, _ := record["msg"].(string); strings.HasPrefix(msg, prefix) {
			records = append(records, record)
		}
	}
	return records
}

// requireOneErrorRecord fails the test unless records holds exactly one ERROR
// record, with message msg and an error naming constraint.
func requireOneErrorRecord(t *testing.T, records []map[string]any, msg, constraint string) {
	t.Helper()
	if len(records) != 1 || records[0]["level"] != "ERROR" || records[0]["msg"] != msg ||
		!strings.Contains(fmt.Sprint(records[0]["error"]), constraint) {
		t.Errorf("log records = %v, want one ERROR %q naming %s", records, msg, constraint)
	}
}

// requireNoAuthCookies fails the test if resp sets or expires the access or refresh cookie.
func requireNoAuthCookies(t *testing.T, resp *http.Response) {
	t.Helper()
	for _, c := range resp.Cookies() {
		if c.Name == "access_token" || c.Name == "refresh_token" {
			t.Errorf("response sets cookie %s=%q (Max-Age %d), want no auth cookie", c.Name, c.Value, c.MaxAge)
		}
	}
}

// requireAuthCookiesExpired fails the test unless resp expires the access and
// refresh cookies at the paths they are set at.
func requireAuthCookiesExpired(t *testing.T, resp *http.Response) {
	t.Helper()
	if !cookieExpired(resp, "access_token", "/") {
		t.Error("access_token is not expired at path /")
	}
	if !cookieExpired(resp, "refresh_token", "/api/v1/auth") {
		t.Error("refresh_token is not expired at path /api/v1/auth")
	}
}

// TestLogin_EndsSessionNamedByAccessCookie verifies that a password sign-in ends
// the session the browser's access cookie names, even when it signs in another
// user, so the earlier session cannot renew and overwrite the new cookies. The
// earlier user's other session stays live.
func TestLogin_EndsSessionNamedByAccessCookie(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newRegisterServer(t, db, "open")

	userA := uuid.MustParse(doRegister(t, ctx, ts, "end-by-login-a@example.com", testPassword).UserID)
	userB := uuid.MustParse(doRegister(t, ctx, ts, "end-by-login-b@example.com", testPassword).UserID)
	accessA, _, sessionA := signedInSession(t, ctx, ts, db, srv.jwtSecret(), "end-by-login-a@example.com", userA)
	_, _, otherA := signedInSession(t, ctx, ts, db, srv.jwtSecret(), "end-by-login-a@example.com", userA)

	resp := postLogin(t, ctx, ts, "end-by-login-b@example.com", testPassword, requestCookie("access_token", accessA))
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login of B with A's access cookie: got %d, want 200", resp.StatusCode)
	}

	requireSessionEnded(t, ctx, db, sessionA, "sign_in")
	requireSessionLive(t, ctx, db, otherA)
	sessionB := requireSignInSession(t, ctx, db, srv.jwtSecret(),
		cookieValue(resp, "access_token"), cookieValue(resp, "refresh_token"), userB)
	requireSessionLive(t, ctx, db, sessionB)
}

// TestLogin_PendingStepEndsEarlierSession verifies that a password sign-in that
// leaves an MFA challenge pending also ends the session the access cookie names:
// the credentials are verified, so the earlier session ends at once.
func TestLogin_PendingStepEndsEarlierSession(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	userA := uuid.MustParse(doRegister(t, ctx, ts, "pending-end-a@example.com", testPassword).UserID)
	userB := uuid.MustParse(doRegister(t, ctx, ts, "pending-end-b@example.com", testPassword).UserID)
	enrollTOTP(t, ctx, srv, userB)
	accessA, _, sessionA := signedInSession(t, ctx, ts, db, srv.jwtSecret(), "pending-end-a@example.com", userA)

	resp := postLogin(t, ctx, ts, "pending-end-b@example.com", testPassword, requestCookie("access_token", accessA))
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK || cookieValue(resp, "mfa_pending_token") == "" {
		t.Fatalf("login of B with A's access cookie: got %d (pending cookie %q), want 200 with a pending token",
			resp.StatusCode, cookieValue(resp, "mfa_pending_token"))
	}

	requireSessionEnded(t, ctx, db, sessionA, "sign_in")
	requireBrowserSessionRows(t, db, userB, 0, "after B's pending sign-in")
}

// TestLogin_FailedPasswordKeepsSession verifies that a sign-in whose password is
// wrong ends nothing: only verified credentials end the earlier session.
func TestLogin_FailedPasswordKeepsSession(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newRegisterServer(t, db, "open")

	userA := uuid.MustParse(doRegister(t, ctx, ts, "failed-keep-a@example.com", testPassword).UserID)
	doRegister(t, ctx, ts, "failed-keep-b@example.com", testPassword)
	accessA, _, sessionA := signedInSession(t, ctx, ts, db, srv.jwtSecret(), "failed-keep-a@example.com", userA)

	resp := postLogin(t, ctx, ts, "failed-keep-b@example.com", "wrong-password-12345", requestCookie("access_token", accessA))
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("login with a wrong password: got %d, want 401", resp.StatusCode)
	}

	requireSessionLive(t, ctx, db, sessionA)
}

// TestLogin_UnusableAccessCookieEndsNothing verifies that an access cookie that
// does not name a session through a valid token ends nothing and does not stop the
// sign-in: an unparseable value, a token without sid, an expired token that names
// a live session, a token signed with another secret that names it, and a pending
// token.
func TestLogin_UnusableAccessCookieEndsNothing(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newRegisterServer(t, db, "open")

	userA := uuid.MustParse(doRegister(t, ctx, ts, "unusable-a@example.com", testPassword).UserID)
	doRegister(t, ctx, ts, "unusable-b@example.com", testPassword)
	_, _, sessionA := signedInSession(t, ctx, ts, db, srv.jwtSecret(), "unusable-a@example.com", userA)

	noSID, err := auth.IssueAccessToken(srv.jwtSecret(), userA, 0, uuid.Nil, accessTokenTTL)
	if err != nil {
		t.Fatalf("IssueAccessToken without sid: %v", err)
	}
	expired, err := auth.IssueAccessToken(srv.jwtSecret(), userA, 0, sessionA, -time.Minute)
	if err != nil {
		t.Fatalf("IssueAccessToken expired: %v", err)
	}
	otherSecret, err := auth.IssueAccessToken([]byte("another-secret-that-is-at-least-32-bytes"), userA, 0, sessionA, accessTokenTTL)
	if err != nil {
		t.Fatalf("IssueAccessToken with another secret: %v", err)
	}
	pending, err := auth.IssuePendingToken(srv.jwtSecret(), userA, 0, []string{"mfa_challenge"}, []string{"totp"}, nil, time.Minute)
	if err != nil {
		t.Fatalf("IssuePendingToken: %v", err)
	}
	for _, tc := range []struct{ name, value string }{
		{"unparseable", "not-a-jwt"},
		{"no sid", noSID},
		{"expired", expired},
		{"signed with another secret", otherSecret},
		{"pending token", pending},
	} {
		resp := postLogin(t, ctx, ts, "unusable-b@example.com", testPassword, requestCookie("access_token", tc.value))
		resp.Body.Close() //nolint:errcheck,gosec // G104
		if resp.StatusCode != http.StatusOK {
			t.Errorf("%s access cookie: login got %d, want 200", tc.name, resp.StatusCode)
		}
		requireSessionLive(t, ctx, db, sessionA)
	}
}

// TestLogin_EndSessionFails_500 verifies that a sign-in that cannot end the
// session its access cookie names answers 500 with no auth cookies and starts no
// session: the earlier session could otherwise renew and overwrite the new
// cookies. Not parallel: it replaces the default logger to check the record.
func TestLogin_EndSessionFails_500(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)

	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newRegisterServer(t, db, "open")

	userA := uuid.MustParse(doRegister(t, ctx, ts, "end-fails-a@example.com", testPassword).UserID)
	userB := uuid.MustParse(doRegister(t, ctx, ts, "end-fails-b@example.com", testPassword).UserID)
	accessA, _, sessionA := signedInSession(t, ctx, ts, db, srv.jwtSecret(), "end-fails-a@example.com", userA)
	refuseSessionEnds(t, ctx, db)

	resp := postLogin(t, ctx, ts, "end-fails-b@example.com", testPassword, requestCookie("access_token", accessA))
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("login whose earlier session cannot end: got %d, want 500", resp.StatusCode)
	}
	requireNoAuthCookies(t, resp)
	requireSessionLive(t, ctx, db, sessionA)
	requireBrowserSessionRows(t, db, userB, 0, "after the failed login")
	requireOneErrorRecord(t, logRecordsWithPrefix(t, logs, "sign-in"), "sign-in: end earlier session", "test_refuse_end")
}

// TestLogin_PendingEndSessionFails_500 verifies that a sign-in that leaves an MFA
// challenge pending, and cannot end the session its access cookie names, answers
// 500 with no auth or pending cookie: the earlier session would otherwise stay
// live while the browser holds the pending sign-in. Not parallel: it replaces the
// default logger to check the record.
func TestLogin_PendingEndSessionFails_500(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)

	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	userA := uuid.MustParse(doRegister(t, ctx, ts, "pending-fails-a@example.com", testPassword).UserID)
	userB := uuid.MustParse(doRegister(t, ctx, ts, "pending-fails-b@example.com", testPassword).UserID)
	enrollTOTP(t, ctx, srv, userB)
	accessA, _, sessionA := signedInSession(t, ctx, ts, db, srv.jwtSecret(), "pending-fails-a@example.com", userA)
	refuseSessionEnds(t, ctx, db)

	resp := postLogin(t, ctx, ts, "pending-fails-b@example.com", testPassword, requestCookie("access_token", accessA))
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("pending login whose earlier session cannot end: got %d, want 500", resp.StatusCode)
	}
	requireNoAuthCookies(t, resp)
	if v := liveCookieValue(resp, "mfa_pending_token"); v != "" {
		t.Error("a failed sign-in must not issue a pending token")
	}
	requireSessionLive(t, ctx, db, sessionA)
	requireBrowserSessionRows(t, db, userB, 0, "after the failed login")
	requireOneErrorRecord(t, logRecordsWithPrefix(t, logs, "sign-in"), "sign-in: end earlier session", "test_refuse_end")
}

// resetToPendingEnrollment registers B, whose organization mandates MFA, and A,
// signs A in, and returns A's access token and session and a password reset
// token for B, whose reset ends at the mandated-enrollment pending step.
func resetToPendingEnrollment(t *testing.T, ctx context.Context, srv *Server, ts *httptest.Server, db *testutil.TestDB, prefix string) (userB uuid.UUID, accessA string, sessionA uuid.UUID, resetToken string) {
	t.Helper()
	// B registers first: only the first registration returns an org to mandate MFA on.
	regB := doRegister(t, ctx, ts, prefix+"-b@example.com", testPassword)
	userB = uuid.MustParse(regB.UserID)
	requireMFAForOrg(t, ctx, db, regB.OrgID)
	userA := uuid.MustParse(doRegister(t, ctx, ts, prefix+"-a@example.com", testPassword).UserID)
	accessA, _, sessionA = signedInSession(t, ctx, ts, db, srv.jwtSecret(), prefix+"-a@example.com", userA)
	return userB, accessA, sessionA, createResetToken(t, ctx, db, userB)
}

// TestResetPassword_PendingStepEndsEarlierSession verifies that a password reset
// that leaves an MFA step pending ends the session the access cookie names, as a
// pending password sign-in does: otherwise that session, which Chrome may renew
// for a device-bound session, would send its access cookie with the pending
// steps of another user.
func TestResetPassword_PendingStepEndsEarlierSession(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	userB, accessA, sessionA, resetToken := resetToPendingEnrollment(t, ctx, srv, ts, db, "reset-pending-end")

	resp := doSessionRequest(t, ctx, ts, http.MethodPost, "/api/v1/auth/reset-password",
		fmt.Sprintf(`{"token":%q,"new_password":"brand-new-password-123"}`, resetToken),
		[]*http.Cookie{requestCookie("access_token", accessA)})
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK || liveCookieValue(resp, "mfa_pending_token") == "" {
		t.Fatalf("reset of B with A's access cookie: got %d (pending cookie %q), want 200 with a pending token",
			resp.StatusCode, liveCookieValue(resp, "mfa_pending_token"))
	}

	requireSessionEnded(t, ctx, db, sessionA, "sign_in")
	requireAuthCookiesExpired(t, resp)
	requireBrowserSessionRows(t, db, userB, 0, "after B's pending reset")
}

// TestResetPassword_PendingEndSessionFails_500 verifies that a password reset
// that leaves an MFA step pending, and cannot end the session its access cookie
// names, answers 500 with no auth or pending cookie. The new password is already
// set and the reset token consumed, while the earlier session, possibly another
// account's, is still live, so the problem detail tells the user to sign out and
// then sign in with the new password. Not parallel: it replaces the default
// logger to check the record.
func TestResetPassword_PendingEndSessionFails_500(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)

	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	userB, accessA, sessionA, resetToken := resetToPendingEnrollment(t, ctx, srv, ts, db, "reset-pending-fails")
	refuseSessionEnds(t, ctx, db)

	resp := doSessionRequest(t, ctx, ts, http.MethodPost, "/api/v1/auth/reset-password",
		fmt.Sprintf(`{"token":%q,"new_password":"brand-new-password-123"}`, resetToken),
		[]*http.Cookie{requestCookie("access_token", accessA)})
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("pending reset whose earlier session cannot end: got %d, want 500", resp.StatusCode)
	}
	var problem struct {
		Detail string `json:"detail"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
		t.Fatalf("decode problem: %v", err)
	}
	if want := "Your password was changed. Sign out, then sign in with your new password."; problem.Detail != want {
		t.Errorf("detail = %q, want %q", problem.Detail, want)
	}
	requireNoAuthCookies(t, resp)
	if v := liveCookieValue(resp, "mfa_pending_token"); v != "" {
		t.Error("a failed reset must not issue a pending token")
	}
	requireSessionLive(t, ctx, db, sessionA)
	requireBrowserSessionRows(t, db, userB, 0, "after the failed reset")
	requireOneErrorRecord(t, logRecordsWithPrefix(t, logs, "reset-password"), "reset-password: end earlier session", "test_refuse_end")
}

// TestMFAVerify_EndsSessionNamedByAccessCookie verifies that completing an MFA
// challenge ends the session the access cookie of that request names.
func TestMFAVerify_EndsSessionNamedByAccessCookie(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	userA := uuid.MustParse(doRegister(t, ctx, ts, "verify-end-a@example.com", testPassword).UserID)
	userB := uuid.MustParse(doRegister(t, ctx, ts, "verify-end-b@example.com", testPassword).UserID)
	secret := enrollTOTP(t, ctx, srv, userB)
	accessA, _, sessionA := signedInSession(t, ctx, ts, db, srv.jwtSecret(), "verify-end-a@example.com", userA)
	pending := pendingCookie(t, ctx, ts, "verify-end-b@example.com", testPassword)
	requireSessionLive(t, ctx, db, sessionA)

	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatalf("generate TOTP code: %v", err)
	}
	resp := doSessionRequest(t, ctx, ts, http.MethodPost, "/api/v1/auth/mfa/verify",
		fmt.Sprintf(`{"method":"totp","code":%q}`, code), []*http.Cookie{pending, requestCookie("access_token", accessA)})
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("verify TOTP with A's access cookie: got %d, want 200", resp.StatusCode)
	}

	requireSessionEnded(t, ctx, db, sessionA, "sign_in")
	sessionB := requireSignInSession(t, ctx, db, srv.jwtSecret(),
		cookieValue(resp, "access_token"), cookieValue(resp, "refresh_token"), userB)
	requireSessionLive(t, ctx, db, sessionB)
}

// TestEnrollmentCompletion_EndsSessionNamedByAccessCookie verifies that completing
// a mandated MFA enrollment, by TOTP or by email OTP, which issues full tokens,
// ends the session the access cookie names: here the user's own session from
// before the mandate.
func TestEnrollmentCompletion_EndsSessionNamedByAccessCookie(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		// confirm completes the enrollment for e's pending sign-in, sending
		// e.access as the access cookie of the confirmation, and returns the
		// confirmation's response; the caller closes its body.
		confirm func(t *testing.T, ctx context.Context, e enrollmentCompletion) *http.Response
	}{
		{"totp", func(t *testing.T, ctx context.Context, e enrollmentCompletion) *http.Response {
			t.Helper()
			setupResp := doSessionRequest(t, ctx, e.ts, http.MethodPost, "/api/v1/auth/mfa/totp/setup", "", []*http.Cookie{e.pending})
			var setup struct {
				Secret string `json:"secret"`
			}
			if err := json.NewDecoder(setupResp.Body).Decode(&setup); err != nil {
				t.Fatalf("decode TOTP setup: %v", err)
			}
			setupResp.Body.Close() //nolint:errcheck,gosec // G104
			enrollToken := cookieValue(setupResp, "mfa_enroll_token")
			if setupResp.StatusCode != http.StatusOK || enrollToken == "" {
				t.Fatalf("TOTP setup: got %d (enroll cookie %q), want 200 with an enrollment cookie", setupResp.StatusCode, enrollToken)
			}
			requireSessionLive(t, ctx, e.db, e.earlier)
			code, err := totp.GenerateCode(setup.Secret, time.Now())
			if err != nil {
				t.Fatalf("generate TOTP code: %v", err)
			}
			return doSessionRequest(t, ctx, e.ts, http.MethodPost, "/api/v1/auth/mfa/totp/confirm", fmt.Sprintf(`{"code":%q}`, code),
				[]*http.Cookie{e.pending, requestCookie("mfa_enroll_token", enrollToken), requestCookie("access_token", e.access)})
		}},
		{"email otp", func(t *testing.T, ctx context.Context, e enrollmentCompletion) *http.Response {
			t.Helper()
			// The setup step only mails a code; the challenge is stored directly
			// so the test knows the code.
			code := "654321"
			if err := e.srv.store.CreateEmailOTPChallenge(ctx, e.userID, sha256Hex(code), time.Now().Add(10*time.Minute), 5); err != nil {
				t.Fatalf("create email OTP challenge: %v", err)
			}
			return doSessionRequest(t, ctx, e.ts, http.MethodPost, "/api/v1/auth/mfa/email-otp/confirm", fmt.Sprintf(`{"code":%q}`, code),
				[]*http.Cookie{e.pending, requestCookie("access_token", e.access)})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			db := testutil.NewTestDB(t)
			ctx := context.Background()
			srv, ts := newMFAServer(t, db)

			reg := doRegister(t, ctx, ts, "enroll-end@example.com", testPassword)
			userID := uuid.MustParse(reg.UserID)
			access, _, earlier := signedInSession(t, ctx, ts, db, srv.jwtSecret(), "enroll-end@example.com", userID)
			requireMFAForOrg(t, ctx, db, reg.OrgID)
			pending := pendingCookie(t, ctx, ts, "enroll-end@example.com", testPassword)
			requireSessionLive(t, ctx, db, earlier)

			resp := tc.confirm(t, ctx, enrollmentCompletion{
				srv: srv, ts: ts, db: db, userID: userID, earlier: earlier, pending: pending, access: access,
			})
			resp.Body.Close() //nolint:errcheck,gosec // G104
			if resp.StatusCode != http.StatusOK || cookieValue(resp, "access_token") == "" {
				t.Fatalf("%s confirm: got %d (access cookie %q), want 200 with full tokens", tc.name, resp.StatusCode, cookieValue(resp, "access_token"))
			}

			requireSessionEnded(t, ctx, db, earlier, "sign_in")
			requireSessionLive(t, ctx, db, requireSignInSession(t, ctx, db, srv.jwtSecret(),
				cookieValue(resp, "access_token"), cookieValue(resp, "refresh_token"), userID))
		})
	}
}

// enrollmentCompletion is a mandated enrollment ready to be confirmed: the user's
// pending sign-in cookie, and the access token of the user's earlier session, which
// the confirmation sends.
type enrollmentCompletion struct {
	srv     *Server
	ts      *httptest.Server
	db      *testutil.TestDB
	userID  uuid.UUID
	earlier uuid.UUID // the session access names
	pending *http.Cookie
	access  string
}

// TestChangePassword_RestrictedCompletionEndsSessionNamedByAccessCookie verifies
// that a forced password change that completes a sign-in, which issues full
// tokens, ends the session the access cookie names. The cookie's token is from
// before a token_version change, so the handler takes the restricted path.
func TestChangePassword_RestrictedCompletionEndsSessionNamedByAccessCookie(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newRegisterServer(t, db, "open")

	userID := uuid.MustParse(doRegister(t, ctx, ts, "forced-end@example.com", testPassword).UserID)
	access, _, earlier := signedInSession(t, ctx, ts, db, srv.jwtSecret(), "forced-end@example.com", userID)
	if _, err := db.AdminForcePasswordReset(ctx, userID); err != nil {
		t.Fatalf("AdminForcePasswordReset: %v", err)
	}
	if _, err := db.IncrementTokenVersion(ctx, userID); err != nil {
		t.Fatalf("IncrementTokenVersion: %v", err)
	}
	pending := pendingCookie(t, ctx, ts, "forced-end@example.com", testPassword)
	requireSessionLive(t, ctx, db, earlier)

	resp := doSessionRequest(t, ctx, ts, http.MethodPost, "/api/v1/auth/change-password",
		`{"new_password":"a-new-password-5678"}`, []*http.Cookie{pending, requestCookie("access_token", access)})
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK || cookieValue(resp, "access_token") == "" {
		t.Fatalf("forced change-password: got %d (access cookie %q), want 200 with full tokens", resp.StatusCode, cookieValue(resp, "access_token"))
	}

	requireSessionEnded(t, ctx, db, earlier, "sign_in")
	requireSessionLive(t, ctx, db, requireSignInSession(t, ctx, db, srv.jwtSecret(),
		cookieValue(resp, "access_token"), cookieValue(resp, "refresh_token"), userID))
}

// providerStart sends the provider's start request with cookies and returns the
// response, which the caller closes. fetchSite is the request's Sec-Fetch-Site
// header, which a browser sets; "" sends none. The client does not follow the
// redirect.
func (p *providerSignIn) providerStart(t *testing.T, fetchSite string, cookies ...*http.Cookie) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, p.ts.URL+p.initPath, nil)
	if err != nil {
		t.Fatalf("new start request: %v", err)
	}
	if fetchSite != "" {
		req.Header.Set("Sec-Fetch-Site", fetchSite)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err := newSignInClient(t).Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	return resp
}

// providerSession signs the linked user in through the provider and returns the
// access token and ID of the session the sign-in starts.
func (p *providerSignIn) providerSession(t *testing.T, ctx context.Context, userID uuid.UUID) (access string, sessionID uuid.UUID) {
	t.Helper()
	resp := p.signIn(t, newSignInClient(t))
	resp.Body.Close() //nolint:errcheck,gosec // G104
	access = liveCookieValue(resp, "access_token")
	return access, requireSignInSession(t, ctx, p.db, p.srv.jwtSecret(),
		access, liveCookieValue(resp, "refresh_token"), userID)
}

// TestProviderStart_EndsSessionNamedByAccessCookie verifies that starting a
// provider sign-in from the app (Sec-Fetch-Site same-origin), from the address
// bar (none) or from a client that sends no Sec-Fetch-Site ends the session the
// access cookie names before redirecting to the provider, so no callback is needed
// for the earlier session to end. The redirect expires the auth cookies, so the
// browser keeps no access token of the ended session and no retired refresh token.
// Each case has its own server, so the sign-ins stay within the per-IP rate limit.
func TestProviderStart_EndsSessionNamedByAccessCookie(t *testing.T) {
	t.Parallel()
	for _, fx := range providerSignInFixtures {
		for _, fetchSite := range []string{"", "same-origin", "none"} {
			name := fetchSite
			if name == "" {
				name = "no Sec-Fetch-Site"
			}
			t.Run(fx.name+"/"+name, func(t *testing.T) {
				t.Parallel()
				p := fx.setup(t)
				ctx := context.Background()
				user := p.newLinkedUser(t, "start-end@example.com", "")
				access, sessionID := p.providerSession(t, ctx, user.ID)
				_, otherID := p.providerSession(t, ctx, user.ID)

				resp := p.providerStart(t, fetchSite, requestCookie("access_token", access))
				resp.Body.Close() //nolint:errcheck,gosec // G104
				p.requireProviderRedirect(t, resp)
				requireAuthCookiesExpired(t, resp)

				requireSessionEnded(t, ctx, p.db, sessionID, "sign_in")
				requireSessionLive(t, ctx, p.db, otherID)
			})
		}
	}
}

// TestProviderStart_CrossSiteKeepsSession verifies that a provider sign-in start
// another site sends (Sec-Fetch-Site cross-site or same-site) with an access cookie
// that names a session ends nothing and does not start the provider flow: it
// redirects to the app, where the user is still signed in. SameSite=Lax sends the
// access cookie on a cross-site top-level GET, so otherwise any site could sign the
// user out by linking to a start route. Without a usable access cookie (none, an
// unparseable value, or an expired token that names the live session) the start
// proceeds, because there is no session to protect. Each case has its own server,
// so the requests stay within the per-IP rate limit.
func TestProviderStart_CrossSiteKeepsSession(t *testing.T) {
	t.Parallel()
	for _, fx := range providerSignInFixtures {
		for _, fetchSite := range []string{"cross-site", "same-site"} {
			t.Run(fx.name+"/"+fetchSite, func(t *testing.T) {
				t.Parallel()
				p := fx.setup(t)
				ctx := context.Background()
				user := p.newLinkedUser(t, "start-cross-site@example.com", "")
				access, sessionID := p.providerSession(t, ctx, user.ID)

				resp := p.providerStart(t, fetchSite, requestCookie("access_token", access))
				resp.Body.Close() //nolint:errcheck,gosec // G104
				if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != p.rootLocation {
					t.Errorf("start with a session's access cookie: got %d to %q, want 302 to %q",
						resp.StatusCode, resp.Header.Get("Location"), p.rootLocation)
				}
				for _, c := range resp.Cookies() {
					t.Errorf("start with a session's access cookie sets cookie %s=%q, want none", c.Name, c.Value)
				}
				requireSessionLive(t, ctx, p.db, sessionID)

				// An expired token that names the live session names nothing usable:
				// the start proceeds and this request ends nothing.
				expired, err := auth.IssueAccessToken(p.srv.jwtSecret(), user.ID, int(user.TokenVersion), sessionID, -time.Minute)
				if err != nil {
					t.Fatalf("IssueAccessToken expired: %v", err)
				}
				for _, cookies := range [][]*http.Cookie{
					nil,
					{requestCookie("access_token", "not-a-jwt")},
					{requestCookie("access_token", expired)},
				} {
					resp := p.providerStart(t, fetchSite, cookies...)
					resp.Body.Close() //nolint:errcheck,gosec // G104
					p.requireProviderRedirect(t, resp)
				}
				requireSessionLive(t, ctx, p.db, sessionID)
			})
		}
	}
}

// TestOIDCStart_DiscoveryFailureKeepsSession verifies that an OIDC sign-in start
// whose identity provider cannot be discovered answers an error and ends nothing:
// the session the access cookie names is ended only once the start can redirect.
// Not parallel: it replaces the default logger to check the record.
func TestOIDCStart_DiscoveryFailureKeepsSession(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)

	db := testutil.NewTestDB(t)
	ctx := context.Background()
	// Nothing listens on port 1. A port that a closed provider had can belong to a server
	// of another package's tests, which run at the same time.
	unreachable := &testutil.MockOIDC{Server: &httptest.Server{URL: "http://127.0.0.1:1"}, ClientID: "test-sso-client"}
	srv, ts := newOIDCTestServer(t, db, unreachable)
	_, connID := setupOIDCConnection(t, db, srv, ts, unreachable, "discovery-owner@example.com", nil, true)
	userID := uuid.MustParse(doRegister(t, ctx, ts, "discovery-user@example.com", testPassword).UserID)
	access, _, sessionID := signedInSession(t, ctx, ts, db, srv.jwtSecret(), "discovery-user@example.com", userID)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/auth/oidc/"+connID+"/login", nil)
	if err != nil {
		t.Fatalf("new start request: %v", err)
	}
	req.AddCookie(requestCookie("access_token", access))
	resp, err := newSignInClient(t).Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("start whose provider cannot be discovered: got %d, want 500", resp.StatusCode)
	}
	requireNoAuthCookies(t, resp)
	requireSessionLive(t, ctx, db, sessionID)
	records := logRecordsWithPrefix(t, logs, "oidc init")
	if len(records) != 1 || records[0]["level"] != "ERROR" || records[0]["msg"] != "oidc init: build config" {
		t.Errorf("log records = %v, want one ERROR \"oidc init: build config\"", records)
	}
}

// TestProviderCallback_EndsSessionNamedByAccessCookie verifies that a provider
// callback that carries an access cookie the start did not see, as when the
// browser signed in elsewhere between the start and the callback, ends the session
// that cookie names.
func TestProviderCallback_EndsSessionNamedByAccessCookie(t *testing.T) {
	t.Parallel()
	for _, fx := range providerSignInFixtures {
		t.Run(fx.name, func(t *testing.T) {
			t.Parallel()
			p := fx.setup(t)
			ctx := context.Background()
			user := p.newLinkedUser(t, "callback-end@example.com", "")
			access, sessionID := p.providerSession(t, ctx, user.ID)

			resp := p.signIn(t, newSignInClient(t), requestCookie("access_token", access))
			resp.Body.Close() //nolint:errcheck,gosec // G104
			p.requireFullSession(t, resp, user.ID)

			requireSessionEnded(t, ctx, p.db, sessionID, "sign_in")
			requireSessionLive(t, ctx, p.db, requireSignInSession(t, ctx, p.db, p.srv.jwtSecret(),
				liveCookieValue(resp, "access_token"), liveCookieValue(resp, "refresh_token"), user.ID))
		})
	}
}

// TestProviderStart_EndSessionFails_500 verifies that a provider sign-in start
// that cannot end the session its access cookie names answers 500 instead of
// redirecting to the provider. Not parallel: it replaces the default logger to
// check the record.
func TestProviderStart_EndSessionFails_500(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	for _, fx := range providerSignInFixtures {
		t.Run(fx.name, func(t *testing.T) {
			logs.Reset()
			p := fx.setup(t)
			ctx := context.Background()
			user := p.newLinkedUser(t, "start-end-fails@example.com", "")
			signInResp := p.signIn(t, newSignInClient(t))
			signInResp.Body.Close() //nolint:errcheck,gosec // G104
			access := liveCookieValue(signInResp, "access_token")
			sessionID := requireSignInSession(t, ctx, p.db, p.srv.jwtSecret(),
				access, liveCookieValue(signInResp, "refresh_token"), user.ID)
			refuseSessionEnds(t, ctx, p.db)

			resp := p.providerStart(t, "", requestCookie("access_token", access))
			resp.Body.Close() //nolint:errcheck,gosec // G104
			if resp.StatusCode != http.StatusInternalServerError {
				t.Fatalf("start whose earlier session cannot end: got %d, want 500", resp.StatusCode)
			}
			requireNoAuthCookies(t, resp)
			requireSessionLive(t, ctx, p.db, sessionID)
			requireOneErrorRecord(t, logRecordsWithPrefix(t, logs, "provider sign-in start"),
				"provider sign-in start: end earlier session", "test_refuse_end")
		})
	}
}

// postLogout sends a logout with cookies and returns the response; the caller
// closes its body.
func postLogout(t *testing.T, ctx context.Context, ts *httptest.Server, cookies ...*http.Cookie) *http.Response {
	t.Helper()
	return doSessionRequest(t, ctx, ts, http.MethodPost, "/api/v1/auth/logout", "", cookies)
}

// TestLogout_EndsSessionFromAccessCookie verifies that logout ends the session the
// access cookie's sid names, and no other session of the user, and expires the
// auth cookies.
func TestLogout_EndsSessionFromAccessCookie(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newRegisterServer(t, db, "open")

	userID := uuid.MustParse(doRegister(t, ctx, ts, "logout-access@example.com", testPassword).UserID)
	access, _, sessionID := signedInSession(t, ctx, ts, db, srv.jwtSecret(), "logout-access@example.com", userID)
	_, _, otherID := signedInSession(t, ctx, ts, db, srv.jwtSecret(), "logout-access@example.com", userID)

	resp := postLogout(t, ctx, ts, requestCookie("access_token", access))
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("logout: got %d, want 200", resp.StatusCode)
	}
	requireAuthCookiesExpired(t, resp)
	requireSessionEnded(t, ctx, db, sessionID, "logout")
	requireSessionLive(t, ctx, db, otherID)
}

// TestLogout_CookiesNameDifferentSessions verifies that a logout whose access
// cookie and refresh cookie name different sessions ends both. A late access
// cookie can name a session already ended while the refresh cookie names the live
// one the browser renews; ending only the access cookie's session would leave the
// live one renewing after the user signed out.
func TestLogout_CookiesNameDifferentSessions(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newRegisterServer(t, db, "open")

	userID := uuid.MustParse(doRegister(t, ctx, ts, "logout-two@example.com", testPassword).UserID)
	for _, tc := range []struct {
		name string
		// endFirst ends the access cookie's session before the logout, and is the
		// end_reason it must keep; "" leaves the session live.
		endFirst string
	}{
		{"both live", ""},
		{"access cookie names an ended session", "sign_in"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			access, _, accessSession := signedInSession(t, ctx, ts, db, srv.jwtSecret(), "logout-two@example.com", userID)
			_, refresh, refreshSession := signedInSession(t, ctx, ts, db, srv.jwtSecret(), "logout-two@example.com", userID)
			wantAccessReason := "logout"
			if tc.endFirst != "" {
				if err := db.EndBrowserSession(ctx, accessSession, tc.endFirst, time.Now()); err != nil {
					t.Fatalf("EndBrowserSession: %v", err)
				}
				wantAccessReason = tc.endFirst
			}

			resp := postLogout(t, ctx, ts, requestCookie("access_token", access), requestCookie("refresh_token", refresh))
			resp.Body.Close() //nolint:errcheck,gosec // G104
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("logout: got %d, want 200", resp.StatusCode)
			}
			requireAuthCookiesExpired(t, resp)
			requireSessionEnded(t, ctx, db, accessSession, wantAccessReason)
			requireSessionEnded(t, ctx, db, refreshSession, "logout")
		})
	}
}

// TestLogout_GetRefreshTokenFails_500 verifies that a logout that cannot read the
// refresh cookie's token row answers 500 without expiring the auth cookies and
// ends nothing, since it cannot tell which sessions to end. Renaming a column the
// read selects makes the read fail. Not parallel: it replaces the default logger
// to check the record.
func TestLogout_GetRefreshTokenFails_500(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)

	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newRegisterServer(t, db, "open")

	userID := uuid.MustParse(doRegister(t, ctx, ts, "logout-read-fails@example.com", testPassword).UserID)
	access, refresh, sessionID := signedInSession(t, ctx, ts, db, srv.jwtSecret(), "logout-read-fails@example.com", userID)
	if _, err := db.DB().ExecContext(ctx,
		`ALTER TABLE refresh_tokens RENAME COLUMN replaced_by_jti TO test_unreadable`); err != nil {
		t.Fatalf("rename column: %v", err)
	}

	resp := postLogout(t, ctx, ts, requestCookie("access_token", access), requestCookie("refresh_token", refresh))
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("logout whose refresh token cannot be read: got %d, want 500", resp.StatusCode)
	}
	requireNoAuthCookies(t, resp)
	requireSessionLive(t, ctx, db, sessionID)
	requireOneErrorRecord(t, logRecordsWithPrefix(t, logs, "logout"), "logout: get refresh token", "replaced_by_jti")
}

// TestLogout_EndsSessionFromRefreshCookie verifies that logout without an access
// cookie ends the session of the refresh cookie's token row.
func TestLogout_EndsSessionFromRefreshCookie(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newRegisterServer(t, db, "open")

	userID := uuid.MustParse(doRegister(t, ctx, ts, "logout-refresh@example.com", testPassword).UserID)
	_, refresh, sessionID := signedInSession(t, ctx, ts, db, srv.jwtSecret(), "logout-refresh@example.com", userID)

	resp := postLogout(t, ctx, ts, requestCookie("refresh_token", refresh))
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("logout: got %d, want 200", resp.StatusCode)
	}
	requireAuthCookiesExpired(t, resp)
	requireSessionEnded(t, ctx, db, sessionID, "logout")
}

// TestLogout_NoCookies verifies that logout without auth cookies answers 200 and
// expires the auth cookies.
func TestLogout_NoCookies(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	resp := postLogout(t, ctx, ts)
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("logout: got %d, want 200", resp.StatusCode)
	}
	requireAuthCookiesExpired(t, resp)
}

// TestLogout_StoreErrorKeepsCookies verifies that a logout whose session cannot be
// ended answers 500 without expiring the auth cookies, so the browser does not
// show the user signed out while the session can still renew. Not parallel: it
// replaces the default logger to check the record.
func TestLogout_StoreErrorKeepsCookies(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)

	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newRegisterServer(t, db, "open")

	userID := uuid.MustParse(doRegister(t, ctx, ts, "logout-fails@example.com", testPassword).UserID)
	access, refresh, sessionID := signedInSession(t, ctx, ts, db, srv.jwtSecret(), "logout-fails@example.com", userID)
	refuseSessionEnds(t, ctx, db)

	resp := postLogout(t, ctx, ts, requestCookie("access_token", access), requestCookie("refresh_token", refresh))
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("logout whose session cannot end: got %d, want 500", resp.StatusCode)
	}
	requireNoAuthCookies(t, resp)
	requireSessionLive(t, ctx, db, sessionID)
	requireOneErrorRecord(t, logRecordsWithPrefix(t, logs, "logout"), "logout: end browser session", "test_refuse_end")
}

// TestLogout_ThenRefresh_401WithEvent verifies that a logged-out refresh token
// presented after the grace window is refused as a token of a closed session: a
// security event and no revocation of the user's other sessions.
func TestLogout_ThenRefresh_401WithEvent(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts, ew := newRegisterServerWithEvents(t, db)

	userID := uuid.MustParse(doRegister(t, ctx, ts, "logout-refresh-later@example.com", testPassword).UserID)
	access, refresh, sessionID := signedInSession(t, ctx, ts, db, srv.jwtSecret(), "logout-refresh-later@example.com", userID)
	version := userTokenVersion(t, ctx, db, userID)

	logout := postLogout(t, ctx, ts, requestCookie("access_token", access), requestCookie("refresh_token", refresh))
	logout.Body.Close() //nolint:errcheck,gosec // G104
	if logout.StatusCode != http.StatusOK {
		t.Fatalf("logout: got %d, want 200", logout.StatusCode)
	}
	if _, err := db.DB().ExecContext(ctx,
		"UPDATE refresh_tokens SET used_at = used_at - interval '2 minutes' WHERE session_id = $1", sessionID); err != nil {
		t.Fatalf("move used_at before the grace window: %v", err)
	}
	if row := mustGetRefreshToken(t, ctx, db, refreshTokenJTI(t, refresh)); !row.UsedAt.Valid || time.Since(row.UsedAt.Time) <= gracePeriod {
		t.Fatalf("logged-out token used_at = %v, want set and more than %v ago", row.UsedAt, gracePeriod)
	}

	res, err := postRefresh(ctx, ts.Client(), ts.URL, refresh)
	if err != nil {
		t.Fatalf("refresh after logout: %v", err)
	}
	if res.status != http.StatusUnauthorized || res.detail != "session invalidated" || len(res.setCookies) != 0 {
		t.Errorf("refresh after logout: status=%d detail=%q cookies=%q, want 401 \"session invalidated\" with no cookies",
			res.status, res.detail, res.setCookies)
	}
	if v := userTokenVersion(t, ctx, db, userID); v != version {
		t.Errorf("token_version = %d, want %d (unchanged)", v, version)
	}
	requireClosedSessionRefreshEvent(t, ew, db, userID, sessionID, false)
}
