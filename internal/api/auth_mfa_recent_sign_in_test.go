// ABOUTME: Tests for adding an MFA method to an account without a password: allowed soon after signing in.
// ABOUTME: Covers both sides of the limit, sessions that do not count, renewals, and set-ups that finish later.
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/auth"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// signedInWithoutPassword creates an account without a password and signs it in as every
// provider sign-in ends. It returns the session and its cookies.
func signedInWithoutPassword(t *testing.T, ctx context.Context, srv *Server, db *testutil.TestDB, email string) (*generated.User, uuid.UUID, []*http.Cookie) {
	t.Helper()
	user, err := db.CreateUser(ctx, email, "No Password", "", 0)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	set, err := srv.issueFullAuthTokens(ctx, user, "")
	if err != nil {
		t.Fatalf("issueFullAuthTokens: %v", err)
	}
	resp := &http.Response{Header: http.Header{"Set-Cookie": set}} //nolint:exhaustruct // only the cookies are read
	access := cookieValue(resp, "access_token")
	return user, srv.sessionNamedByAccessToken(access), []*http.Cookie{
		requestCookie("access_token", access), requestCookie("refresh_token", cookieValue(resp, "refresh_token")),
	}
}

// setSessionAge makes the session have begun age ago by the database's clock.
func setSessionAge(t *testing.T, ctx context.Context, db *testutil.TestDB, sessionID uuid.UUID, age time.Duration) {
	t.Helper()
	res, err := db.DB().ExecContext(ctx,
		`UPDATE browser_sessions SET created_at = now() - make_interval(secs => $2) WHERE id = $1`, sessionID, age.Seconds())
	if err != nil {
		t.Fatalf("set session age: %v", err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		t.Fatalf("set session age: %d rows (%v), want 1", n, err)
	}
}

// requireSetup starts to add method, "totp" or "email-otp", and checks the answer: 200, or
// wantStatus with problem type wantType and nothing begun. For "totp" it returns the enrollment
// cookie and the secret.
func requireSetup(t *testing.T, ctx context.Context, ts *httptest.Server, method, body string, cookies []*http.Cookie, wantStatus int, wantType string) (enrollment *http.Cookie, secret string) {
	t.Helper()
	resp := doSessionRequest(t, ctx, ts, http.MethodPost, "/api/v1/auth/mfa/"+method+"/setup", body, cookies)
	defer resp.Body.Close() //nolint:errcheck // read below
	answer, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.StatusCode != wantStatus {
		t.Fatalf("%s setup: got %d %s, want %d", method, resp.StatusCode, answer, wantStatus)
	}
	if wantStatus != http.StatusOK {
		if problemType, _, _ := problemOf(t, answer); problemType != wantType {
			t.Errorf("%s setup: problem type = %q, want %q", method, problemType, wantType)
		}
		if cookieValue(resp, "mfa_enroll_token") != "" {
			t.Errorf("%s setup: a refused setup set an enrollment cookie", method)
		}
	}
	var setup struct {
		Secret string `json:"secret"`
	}
	if method == "totp" && wantStatus == http.StatusOK {
		if err := json.Unmarshal(answer, &setup); err != nil {
			t.Fatalf("decode %s: %v", answer, err)
		}
	}
	return requestCookie("mfa_enroll_token", cookieValue(resp, "mfa_enroll_token")), setup.Secret
}

var mfaSetupMethods = []string{"totp", "email-otp"}

// TestMFASetup_WithoutPasswordNeedsRecentSignIn covers both sides of the limit, which is the 10
// minutes that the refusal and the account page name. A password in the request changes nothing,
// because there is none to compare it with.
func TestMFASetup_WithoutPasswordNeedsRecentSignIn(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)
	useSharedSMTP(t, srv)
	user, sessionID, cookies := signedInWithoutPassword(t, ctx, srv, db, "recent-sign-in@example.com")

	for _, method := range mfaSetupMethods {
		setSessionAge(t, ctx, db, sessionID, 10*time.Minute+time.Second)
		requireSetup(t, ctx, ts, method, "", cookies, http.StatusForbidden, problemTypeRecentSignInRequired)
		requireSetup(t, ctx, ts, method, addMethodBody, cookies, http.StatusForbidden, problemTypeRecentSignInRequired)
	}
	if n := emailCodeCount(t, ctx, srv, user.ID); n != 0 {
		t.Errorf("email codes stored by refused setups = %d, want 0", n)
	}
	for _, method := range mfaSetupMethods {
		setSessionAge(t, ctx, db, sessionID, 9*time.Minute)
		requireSetup(t, ctx, ts, method, "", cookies, http.StatusOK, "")
	}
	requireSetup(t, ctx, ts, "totp", addMethodBody, cookies, http.StatusOK, "")
	if n := failedLoginCount(t, ctx, db, user.Email); n != 0 {
		t.Errorf("failed_login_count = %d, want 0: no password was tried", n)
	}
}

// TestMFASetup_WithoutPasswordNeedsItsOwnLiveSession covers access tokens of an account
// without a password that name no session of that account that is still live.
func TestMFASetup_WithoutPasswordNeedsItsOwnLiveSession(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)
	user, endedID, ended := signedInWithoutPassword(t, ctx, srv, db, "own-session@example.com")
	if err := srv.endBrowserSession(ctx, endedID, "logout"); err != nil {
		t.Fatalf("endBrowserSession: %v", err)
	}
	_, otherID, _ := signedInWithoutPassword(t, ctx, srv, db, "other-session@example.com")
	tokenNaming := func(sessionID uuid.UUID) []*http.Cookie {
		token, err := auth.IssueAccessToken(srv.jwtSecret(), user.ID, int(user.TokenVersion), sessionID, accessTokenTTL)
		if err != nil {
			t.Fatalf("IssueAccessToken: %v", err)
		}
		return []*http.Cookie{requestCookie("access_token", token)}
	}
	for name, cookies := range map[string][]*http.Cookie{
		"no session":             tokenNaming(uuid.Nil),
		"a session never stored": tokenNaming(uuid.New()),
		"another user's session": tokenNaming(otherID),
		"an ended session":       ended,
	} {
		t.Run(name, func(t *testing.T) {
			for _, method := range mfaSetupMethods {
				requireSetup(t, ctx, ts, method, "", cookies, http.StatusForbidden, problemTypeRecentSignInRequired)
			}
		})
	}
}

// TestMFASetup_RefreshIsNoSignIn renews a session that began too long ago: the new access
// token names the same session, which is as old as before.
func TestMFASetup_RefreshIsNoSignIn(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)
	_, sessionID, cookies := signedInWithoutPassword(t, ctx, srv, db, "refresh-no-sign-in@example.com")
	setSessionAge(t, ctx, db, sessionID, recentSignInWindow+time.Second)

	resp := doSessionRequest(t, ctx, ts, http.MethodPost, "/api/v1/auth/refresh", "", cookies)
	defer resp.Body.Close() //nolint:errcheck // nothing is read from it
	renewed := cookieValue(resp, "access_token")
	if resp.StatusCode != http.StatusOK || srv.sessionNamedByAccessToken(renewed) != sessionID {
		t.Fatalf("refresh: got %d with a token of session %s, want 200 and %s", resp.StatusCode, srv.sessionNamedByAccessToken(renewed), sessionID)
	}
	requireSetup(t, ctx, ts, "totp", "", []*http.Cookie{requestCookie("access_token", renewed)}, http.StatusForbidden, problemTypeRecentSignInRequired)
}

// TestMFASetup_RecentSignInDoesNotReplaceThePassword checks that an account which has a
// password gives it, however recent its session is, also when it had none at sign-in.
func TestMFASetup_RecentSignInDoesNotReplaceThePassword(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)
	user, _, cookies := signedInWithoutPassword(t, ctx, srv, db, "gains-password@example.com")
	hash, err := auth.HashPassword("test-password-1234")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	// Only the hash, so that the session goes on.
	if _, err := db.DB().ExecContext(ctx, `UPDATE users SET password_hash = $2, password_hash_version = 1 WHERE id = $1`, user.ID, hash); err != nil {
		t.Fatalf("set the password: %v", err)
	}
	for _, method := range mfaSetupMethods {
		requireSetup(t, ctx, ts, method, "", cookies, http.StatusUnprocessableEntity, "")
	}
	requireSetup(t, ctx, ts, "totp", addMethodBody, cookies, http.StatusOK, "")
}

// TestMFAConfirm_WithoutPasswordFinishesAfterTheWindow starts both set-ups in time and
// confirms them when the sign-in is no longer recent.
func TestMFAConfirm_WithoutPasswordFinishesAfterTheWindow(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)
	useSharedSMTP(t, srv)
	user, sessionID, cookies := signedInWithoutPassword(t, ctx, srv, db, "finishes-later@example.com")

	enrollment, secret := requireSetup(t, ctx, ts, "totp", "", cookies, http.StatusOK, "")
	requireSetup(t, ctx, ts, "email-otp", "", cookies, http.StatusOK, "")
	emailCode := knownEmailCode(t, ctx, srv, user.ID)
	setSessionAge(t, ctx, db, sessionID, recentSignInWindow+time.Second)

	for method, code := range map[string]string{"totp": totpCode(t, secret), "email-otp": emailCode} {
		resp := doSessionRequest(t, ctx, ts, http.MethodPost, "/api/v1/auth/mfa/"+method+"/confirm",
			fmt.Sprintf(`{"code":%q}`, code), append(cookies, enrollment))
		resp.Body.Close() //nolint:errcheck,gosec // G104
		if resp.StatusCode != http.StatusOK {
			t.Errorf("%s confirm: got %d, want 200", method, resp.StatusCode)
		}
	}
	creds, err := db.GetMFACredentialsByUserID(ctx, user.ID)
	if err != nil || len(creds) != 2 {
		t.Errorf("enrolled methods = %d (%v), want 2", len(creds), err)
	}
	// The next method would need another sign-in.
	requireSetup(t, ctx, ts, "totp", "", cookies, http.StatusForbidden, problemTypeRecentSignInRequired)
}

// TestMFAConfirm_RefusedAfterAPasswordIsSet sets a password between set-up and confirmation,
// which ends every session of the account.
func TestMFAConfirm_RefusedAfterAPasswordIsSet(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)
	user, _, cookies := signedInWithoutPassword(t, ctx, srv, db, "password-between@example.com")
	enrollment, secret := requireSetup(t, ctx, ts, "totp", "", cookies, http.StatusOK, "")
	hash, err := auth.HashPassword("test-password-1234")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if _, err := db.UpdatePasswordHash(ctx, user.ID, user.TokenVersion, hash, 1); err != nil {
		t.Fatalf("UpdatePasswordHash: %v", err)
	}
	resp := doSessionRequest(t, ctx, ts, http.MethodPost, "/api/v1/auth/mfa/totp/confirm",
		fmt.Sprintf(`{"code":%q}`, totpCode(t, secret)), append(cookies, enrollment))
	defer resp.Body.Close() //nolint:errcheck // nothing is read from it
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("confirm: got %d, want 401", resp.StatusCode)
	}
	if creds, err := db.GetMFACredentialsByUserID(ctx, user.ID); err != nil || len(creds) != 0 {
		t.Errorf("enrolled methods = %d (%v), want 0", len(creds), err)
	}
}
