// ABOUTME: Integration tests for credential changes that overlap another change of the same account.
// ABOUTME: A request verified against credentials that have changed since must not take effect.
package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"

	"github.com/scarson/cvert-ops/internal/auth"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// credentialRaceTimeout bounds a request that waits on a lock a test holds.
const credentialRaceTimeout = 30 * time.Second

// holdLock runs lockQuery in a transaction, which holds the locks it takes until the
// test commits it. Cleanup rolls it back.
func holdLock(t *testing.T, ctx context.Context, db *testutil.TestDB, lockQuery string, args ...any) *sql.Tx {
	t.Helper()
	tx, err := db.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin lock transaction: %v", err)
	}
	t.Cleanup(func() { _ = tx.Rollback() })
	if _, err := tx.ExecContext(ctx, lockQuery, args...); err != nil {
		t.Fatalf("take test lock: %v", err)
	}
	return tx
}

// holdUserRow takes the lock on the user's row that every credential change needs.
func holdUserRow(t *testing.T, ctx context.Context, db *testutil.TestDB, userID uuid.UUID) *sql.Tx {
	t.Helper()
	return holdLock(t, ctx, db, "SELECT 1 FROM users WHERE id = $1 FOR NO KEY UPDATE", userID)
}

// lockedResponse is the outcome of a request sendUntilLockWait sent. The body has been
// read and closed.
type lockedResponse struct {
	*http.Response
	body []byte
}

// sendUntilLockWait sends a request in the background and returns once waiters
// statements whose text holds waitingQuery wait for a lock. The response arrives on
// the returned channel, which is closed without one if the request failed.
func sendUntilLockWait(t *testing.T, ctx context.Context, db *testutil.TestDB, ts *httptest.Server, method, path, body string, cookies []*http.Cookie, waitingQuery string, waiters int) <-chan lockedResponse {
	t.Helper()
	reqCtx, cancel := context.WithTimeout(ctx, credentialRaceTimeout)
	req := authedRequest(t, reqCtx, method, ts.URL+path, body, cookies)
	responses := make(chan lockedResponse, 1)
	finished := make(chan struct{})
	t.Cleanup(func() {
		cancel()
		<-finished
	})
	go func() {
		defer close(finished)
		defer close(responses)
		resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
		if err != nil {
			t.Errorf("%s %s: %v", method, path, err)
			return
		}
		defer resp.Body.Close() //nolint:errcheck,gosec // G104
		respBody, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Errorf("%s %s: read body: %v", method, path, err)
			return
		}
		responses <- lockedResponse{resp, respBody}
	}()
	db.WaitForLockWaiters(t, ctx, waitingQuery, waiters, finished)
	return responses
}

// receiveResponse waits for a response of sendUntilLockWait and fails the test if
// the request failed.
func receiveResponse(t *testing.T, responses <-chan lockedResponse) lockedResponse {
	t.Helper()
	resp, ok := <-responses
	if !ok {
		t.FailNow()
	}
	return resp
}

// A password change verified against the account's credentials is refused when a
// reset replaces them before it is stored, in both modes of change-password: the
// reset's password stays, and the caller, whose session the reset ended, gets the
// 401 of an ended session and no cookies.
func TestChangePassword_RefusedAfterConcurrentReset(t *testing.T) {
	t.Parallel()
	const (
		password        = "test-password-1234"
		resetPassword   = "password-set-by-the-reset"
		changedPassword = "password-set-by-the-change"
	)
	for _, tc := range []struct {
		name     string
		email    string
		signIn   func(t *testing.T, ctx context.Context, db *testutil.TestDB, srv *Server, ts *httptest.Server, email string) (uuid.UUID, []*http.Cookie)
		body     string
		wantType string
	}{
		{
			name:  "with the current password",
			email: "change-race@example.com",
			// With MFA enrolled, a correct password does not reset the lockout counter,
			// so the password update is the first statement to wait on the user's row.
			signIn: func(t *testing.T, ctx context.Context, _ *testutil.TestDB, srv *Server, ts *httptest.Server, email string) (uuid.UUID, []*http.Cookie) {
				return fullTOTPLogin(t, ctx, srv, ts, email, password)
			},
			body:     fmt.Sprintf(`{"current_password":%q,"new_password":%q}`, password, changedPassword),
			wantType: "",
		},
		{
			name:  "as a sign-in step",
			email: "change-race-forced@example.com",
			signIn: func(t *testing.T, ctx context.Context, db *testutil.TestDB, _ *Server, ts *httptest.Server, email string) (uuid.UUID, []*http.Cookie) {
				userID := uuid.MustParse(doRegister(t, ctx, ts, email, password).UserID)
				if _, err := db.AdminForcePasswordReset(ctx, userID); err != nil {
					t.Fatalf("AdminForcePasswordReset: %v", err)
				}
				return userID, []*http.Cookie{pendingCookie(t, ctx, ts, email, password)}
			},
			body:     fmt.Sprintf(`{"new_password":%q}`, changedPassword),
			wantType: problemTypePendingSessionInvalid,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			db := testutil.NewTestDB(t)
			ctx := context.Background()
			srv, ts := newMFAServer(t, db)
			userID, cookies := tc.signIn(t, ctx, db, srv, ts, tc.email)
			version := userTokenVersion(t, ctx, db, userID)
			link := createResetToken(t, ctx, db, userID)

			tx := holdUserRow(t, ctx, db, userID)
			reset := sendUntilLockWait(t, ctx, db, ts, http.MethodPost, "/api/v1/auth/reset-password",
				fmt.Sprintf(`{"token":%q,"new_password":%q}`, link, resetPassword), nil, "name: LockUserForCredentialChange", 1)
			change := sendUntilLockWait(t, ctx, db, ts, http.MethodPost, "/api/v1/auth/change-password", tc.body, cookies, "name: UpdatePasswordHash", 1)
			if err := tx.Commit(); err != nil {
				t.Fatalf("release the user's row: %v", err)
			}

			resetResp := receiveResponse(t, reset)
			if resetResp.StatusCode != http.StatusOK {
				t.Fatalf("reset: got %d, want 200", resetResp.StatusCode)
			}
			changeResp := receiveResponse(t, change)
			if changeResp.StatusCode != http.StatusUnauthorized {
				t.Errorf("change-password: got %d, want 401", changeResp.StatusCode)
			}
			var problem struct {
				Type string `json:"type"`
			}
			if err := json.Unmarshal(changeResp.body, &problem); err != nil || problem.Type != tc.wantType {
				t.Errorf("change-password problem type = %q err=%v, want %q", problem.Type, err, tc.wantType)
			}
			if got := changeResp.Header.Values("Set-Cookie"); len(got) != 0 {
				t.Errorf("change-password set cookies %q, want none", got)
			}
			if v := userTokenVersion(t, ctx, db, userID); v != version+1 {
				t.Errorf("token_version = %d, want %d (one increment, by the reset)", v, version+1)
			}
			for pw, want := range map[string]int{resetPassword: http.StatusOK, changedPassword: http.StatusUnauthorized} {
				resp := doLogin(t, ctx, ts, tc.email, pw)
				resp.Body.Close() //nolint:errcheck,gosec // G104
				if resp.StatusCode != want {
					t.Errorf("login with %q: got %d, want %d", pw, resp.StatusCode, want)
				}
			}
		})
	}
}

// setPassword replaces the user's password in the store, as a change or reset does.
func setPassword(t *testing.T, ctx context.Context, db *testutil.TestDB, userID uuid.UUID, password string) {
	t.Helper()
	hash, err := auth.HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if _, err := db.UpdatePasswordHash(ctx, userID, userTokenVersion(t, ctx, db, userID), hash, 1); err != nil {
		t.Fatalf("UpdatePasswordHash: %v", err)
	}
}

// totpCode returns the secret's current code.
func totpCode(t *testing.T, secret string) string {
	t.Helper()
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatalf("generate TOTP: %v", err)
	}
	return code
}

// A sign-in that finishes with mandated MFA enrollment starts its session at the
// token_version the pending token was accepted at: when the password changes during
// the enrollment, the session is ended from the start, as every other one is.
func TestEnrollment_SessionStaleAfterConcurrentPasswordChange(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newMFAServer(t, db)
	const email, password = "enroll-race@example.com", "test-password-1234"
	reg := doRegister(t, ctx, ts, email, password)
	requireMFAForOrg(t, ctx, db, reg.OrgID)
	pending := pendingCookie(t, ctx, ts, email, password)

	setupResp := doSessionRequest(t, ctx, ts, http.MethodPost, "/api/v1/auth/mfa/totp/setup", "", []*http.Cookie{pending})
	defer setupResp.Body.Close() //nolint:errcheck,gosec // G104
	var setup struct {
		Secret string `json:"secret"`
	}
	if err := json.NewDecoder(setupResp.Body).Decode(&setup); err != nil || setup.Secret == "" {
		t.Fatalf("TOTP setup: status %d, secret %q, err %v", setupResp.StatusCode, setup.Secret, err)
	}

	tx := holdLock(t, ctx, db, "LOCK TABLE mfa_credentials IN SHARE MODE")
	confirm := sendUntilLockWait(t, ctx, db, ts, http.MethodPost, "/api/v1/auth/mfa/totp/confirm",
		fmt.Sprintf(`{"code":%q}`, totpCode(t, setup.Secret)),
		[]*http.Cookie{pending, requestCookie("mfa_enroll_token", cookieValue(setupResp, "mfa_enroll_token"))}, "name: CreateMFACredential", 1)
	setPassword(t, ctx, db, uuid.MustParse(reg.UserID), "password-set-meanwhile")
	if err := tx.Commit(); err != nil {
		t.Fatalf("release mfa_credentials: %v", err)
	}

	resp := receiveResponse(t, confirm)
	access, refresh := cookieValue(resp.Response, "access_token"), cookieValue(resp.Response, "refresh_token")
	if resp.StatusCode != http.StatusOK || access == "" || refresh == "" {
		t.Fatalf("confirm: got %d (access %t, refresh %t), want 200 with both cookies", resp.StatusCode, access != "", refresh != "")
	}
	if status, body := sendWithCookies(t, ctx, ts, http.MethodGet, "/api/v1/auth/me", "", []*http.Cookie{requestCookie("access_token", access)}); status != http.StatusUnauthorized {
		t.Errorf("GET /auth/me with the session's access token: got %d, want 401; body: %s", status, body)
	}
	if res, err := postRefresh(ctx, ts.Client(), ts.URL, refresh); err != nil || res.status != http.StatusUnauthorized {
		t.Errorf("refresh of the session: status=%d err=%v, want 401", res.status, err)
	}
}

// A sign-in that asks to remember the device remembers nothing when the password
// changes before it completes: the change forgets every device of the user, and one
// stored after it would skip the MFA challenge of a sign-in with the new password.
func TestMFAVerify_RemembersNoDeviceAfterConcurrentPasswordChange(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)
	const email, password, newPassword = "remember-race@example.com", "test-password-1234", "password-set-meanwhile"
	userID := uuid.MustParse(doRegister(t, ctx, ts, email, password).UserID)
	secret := enrollTOTP(t, ctx, srv, userID)
	pending := pendingCookie(t, ctx, ts, email, password)

	tx := holdLock(t, ctx, db, "LOCK TABLE browser_sessions IN SHARE MODE")
	verify := sendUntilLockWait(t, ctx, db, ts, http.MethodPost, "/api/v1/auth/mfa/verify",
		fmt.Sprintf(`{"method":"totp","code":%q,"remember_device":true}`, totpCode(t, secret)),
		[]*http.Cookie{pending}, "name: CreateBrowserSession", 1)
	setPassword(t, ctx, db, userID, newPassword)
	if err := tx.Commit(); err != nil {
		t.Fatalf("release browser_sessions: %v", err)
	}

	resp := receiveResponse(t, verify)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("verify: got %d, want 200", resp.StatusCode)
	}
	deviceToken := cookieValue(resp.Response, "mfa_device_token")
	if deviceToken != "" {
		t.Error("verify set an mfa_device_token cookie, want none")
	}
	loginResp := loginWithDeviceToken(t, ctx, ts, email, newPassword, deviceToken)
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	requireMFAChallengePending(t, loginResp)
}

// Two removals of a user's two MFA methods that overlap: MFA is mandated, so the one
// that comes second would remove the last method and is refused.
func TestMFARemoveMethod_ConcurrentRemovalsKeepMandatedMethod(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)
	const email, password = "remove-race@example.com", "test-password-1234"
	userID, cookies := fullTOTPLogin(t, ctx, srv, ts, email, password)
	enrollEmailOTP(t, ctx, srv, userID)
	orgs, err := db.ListUserOrgs(ctx, userID)
	if err != nil || len(orgs) != 1 {
		t.Fatalf("ListUserOrgs: %v, %v; want one org", orgs, err)
	}
	requireMFAForOrg(t, ctx, db, orgs[0].OrgID.String())

	tx := holdLock(t, ctx, db, "LOCK TABLE mfa_credentials IN SHARE MODE")
	body := fmt.Sprintf(`{"current_password":%q}`, password)
	first := sendUntilLockWait(t, ctx, db, ts, http.MethodDelete, "/api/v1/auth/mfa/methods/totp", body, cookies, "-- name: ", 1)
	second := sendUntilLockWait(t, ctx, db, ts, http.MethodDelete, "/api/v1/auth/mfa/methods/email_otp", body, cookies, "-- name: ", 2)
	if err := tx.Commit(); err != nil {
		t.Fatalf("release mfa_credentials: %v", err)
	}

	statuses := map[int]int{}
	for _, responses := range []<-chan lockedResponse{first, second} {
		statuses[receiveResponse(t, responses).StatusCode]++
	}
	if statuses[http.StatusNoContent] != 1 || statuses[http.StatusForbidden] != 1 {
		t.Errorf("statuses = %v, want one 204 and one 403", statuses)
	}
	if n, err := db.CountMFACredentialsByUser(ctx, userID); err != nil || n != 1 {
		t.Errorf("MFA methods left = %d err=%v, want 1", n, err)
	}
}
