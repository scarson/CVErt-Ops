// ABOUTME: Integration tests for the rate limit and account lockout on current-password checks.
// ABOUTME: Covers change-password, adding and removing an MFA method, and recovery code regeneration.
package api

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/secure"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// currentPasswordEndpoints are the endpoints that ask a signed-in user for the
// current password. body formats a request body holding that password.
var currentPasswordEndpoints = []struct {
	name, method, path, body string
	action                   string // the "method" detail of the endpoint's failure events
}{
	{"change password", http.MethodPost, "/api/v1/auth/change-password", `{"current_password":%q,"new_password":"brand-new-password-123"}`, "change-password"},
	{"add an authenticator app", http.MethodPost, "/api/v1/auth/mfa/totp/setup", `{"current_password":%q}`, "mfa-add"},
	{"add email codes", http.MethodPost, "/api/v1/auth/mfa/email-otp/setup", `{"current_password":%q}`, "mfa-add"},
	{"remove MFA method", http.MethodDelete, "/api/v1/auth/mfa/methods/email_otp", `{"current_password":%q}`, "mfa-remove"},
	{"regenerate recovery codes", http.MethodPost, "/api/v1/auth/mfa/recovery-codes/regenerate", `{"current_password":%q}`, "recovery-regen"},
}

// sendWithCookies sends a request with the session's cookies and returns the status and body.
func sendWithCookies(t *testing.T, ctx context.Context, ts *httptest.Server, method, path, body string, cookies []*http.Cookie) (int, string) {
	t.Helper()
	resp, err := ts.Client().Do(authedRequest(t, ctx, method, ts.URL+path, body, cookies)) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return resp.StatusCode, string(respBody)
}

// requireWrongPasswordRefused fails the test unless the response is the typed
// refusal of a wrong current password.
func requireWrongPasswordRefused(t *testing.T, status int, body string) {
	t.Helper()
	if status != http.StatusUnauthorized || !strings.Contains(body, problemTypeInvalidPassword) {
		t.Fatalf("wrong password: got %d, want 401 %s; body: %s", status, problemTypeInvalidPassword, body)
	}
}

// failedLoginCount reads the account's lockout counter.
func failedLoginCount(t *testing.T, ctx context.Context, db *testutil.TestDB, email string) int32 {
	t.Helper()
	state, err := db.GetLoginLockoutState(ctx, email)
	if err != nil {
		t.Fatalf("GetLoginLockoutState: %v", err)
	}
	return state.FailedCount
}

// Wrong current passwords lock the account at every endpoint that asks for one, and
// the lock holds for password sign-in too.
func TestCurrentPassword_FailuresLockAccount(t *testing.T) {
	t.Parallel()
	for _, ep := range currentPasswordEndpoints {
		t.Run(ep.name, func(t *testing.T) {
			t.Parallel()
			db := testutil.NewTestDB(t)
			ctx := context.Background()
			srv, ts, ew := newMFAServerWithEvents(t, db)
			srv.lockout = newLockoutManager(db.Store, mfaLockoutThreshold, time.Hour)

			const email, password = "reauth-lock@example.com", "test-password-1234"
			userID, cookies := fullTOTPLogin(t, ctx, srv, ts, email, password)
			enrollEmailOTP(t, ctx, srv, userID)

			for range mfaLockoutThreshold {
				status, body := sendWithCookies(t, ctx, ts, ep.method, ep.path, fmt.Sprintf(ep.body, "wrong-password"), cookies)
				requireWrongPasswordRefused(t, status, body)
			}
			status, body := sendWithCookies(t, ctx, ts, ep.method, ep.path, fmt.Sprintf(ep.body, password), cookies)
			assertAccountLocked(t, status, body)
			status, body = sendWithCookies(t, ctx, ts, http.MethodPost, "/api/v1/auth/login",
				fmt.Sprintf(`{"email":%q,"password":%q}`, email, password), nil)
			assertAccountLocked(t, status, body)

			var reasons []string
			for _, ev := range flushAndQueryEvents(t, ew, db, secure.EventAuthLoginFailed) {
				uid, _ := ev["user_id"].(*uuid.UUID)
				details, _ := ev["details"].(map[string]any)
				if uid != nil && *uid == userID && details["method"] == ep.action {
					reasons = append(reasons, fmt.Sprint(details["reason"]))
				}
			}
			counts := map[string]int{}
			for _, reason := range reasons {
				counts[reason]++
			}
			if counts["invalid credentials"] != mfaLockoutThreshold || counts["account locked"] != 1 || len(reasons) != mfaLockoutThreshold+1 {
				t.Errorf("%s event reasons = %v, want %d of \"invalid credentials\" and 1 of \"account locked\"",
					secure.EventAuthLoginFailed, reasons, mfaLockoutThreshold)
			}
			if events := flushAndQueryEvents(t, ew, db, secure.EventAuthAccountLocked); len(events) != 1 {
				t.Errorf("%s events = %v, want 1", secure.EventAuthAccountLocked, events)
			}
		})
	}
}

// Sign-in and the current-password checks count failures together.
func TestCurrentPassword_SharesLoginFailureCount(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newMFALockoutServer(t, db)

	const email, password = "reauth-shared@example.com", "test-password-1234"
	doRegister(t, ctx, ts, email, password)
	loginResp := doLogin(t, ctx, ts, email, password)
	cookies := authedCookies(t, loginResp)
	loginResp.Body.Close() //nolint:errcheck,gosec // G104

	for range mfaLockoutThreshold - 1 {
		resp := doLogin(t, ctx, ts, email, "wrong-password-1234")
		resp.Body.Close() //nolint:errcheck,gosec // G104
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("wrong login: got %d, want 401", resp.StatusCode)
		}
	}
	const change = `{"current_password":%q,"new_password":"brand-new-password-123"}`
	status, body := sendWithCookies(t, ctx, ts, http.MethodPost, "/api/v1/auth/change-password", fmt.Sprintf(change, "wrong-password"), cookies)
	requireWrongPasswordRefused(t, status, body)
	status, body = sendWithCookies(t, ctx, ts, http.MethodPost, "/api/v1/auth/change-password", fmt.Sprintf(change, password), cookies)
	assertAccountLocked(t, status, body)
}

// A correct current password clears the failures only for an account without MFA, as
// a password sign-in does: password and MFA failures share the counter, so clearing
// it on the password alone would also clear failed guesses at the MFA code.
func TestCurrentPassword_SuccessResetsFailuresOnlyWithoutMFA(t *testing.T) {
	t.Parallel()

	t.Run("without MFA", func(t *testing.T) {
		t.Parallel()
		db := testutil.NewTestDB(t)
		ctx := context.Background()
		_, ts := newMFALockoutServer(t, db)
		const email, password = "reauth-reset@example.com", "test-password-1234"
		doRegister(t, ctx, ts, email, password)
		loginResp := doLogin(t, ctx, ts, email, password)
		cookies := authedCookies(t, loginResp)
		loginResp.Body.Close() //nolint:errcheck,gosec // G104

		const change = `{"current_password":%q,"new_password":"brand-new-password-123"}`
		for range mfaLockoutThreshold - 1 {
			status, body := sendWithCookies(t, ctx, ts, http.MethodPost, "/api/v1/auth/change-password", fmt.Sprintf(change, "wrong-password"), cookies)
			requireWrongPasswordRefused(t, status, body)
		}
		if n := failedLoginCount(t, ctx, db, email); n != mfaLockoutThreshold-1 {
			t.Fatalf("failed_login_count = %d, want %d", n, mfaLockoutThreshold-1)
		}
		if status, body := sendWithCookies(t, ctx, ts, http.MethodPost, "/api/v1/auth/change-password", fmt.Sprintf(change, password), cookies); status != http.StatusOK {
			t.Fatalf("change password: got %d, want 200; body: %s", status, body)
		}
		if n := failedLoginCount(t, ctx, db, email); n != 0 {
			t.Errorf("failed_login_count after a correct password = %d, want 0", n)
		}
	})

	t.Run("with MFA", func(t *testing.T) {
		t.Parallel()
		db := testutil.NewTestDB(t)
		ctx := context.Background()
		srv, ts := newMFALockoutServer(t, db)
		const email, password = "reauth-keep@example.com", "test-password-1234"
		_, cookies := fullTOTPLogin(t, ctx, srv, ts, email, password)

		const path = "/api/v1/auth/mfa/recovery-codes/regenerate"
		for range mfaLockoutThreshold - 1 {
			status, body := sendWithCookies(t, ctx, ts, http.MethodPost, path, `{"current_password":"wrong-password"}`, cookies)
			requireWrongPasswordRefused(t, status, body)
		}
		if status, body := sendWithCookies(t, ctx, ts, http.MethodPost, path, fmt.Sprintf(`{"current_password":%q}`, password), cookies); status != http.StatusOK {
			t.Fatalf("regenerate: got %d, want 200; body: %s", status, body)
		}
		if n := failedLoginCount(t, ctx, db, email); n != mfaLockoutThreshold-1 {
			t.Errorf("failed_login_count after a correct password = %d, want %d (only a passed MFA challenge clears it)", n, mfaLockoutThreshold-1)
		}
	})
}

// The current-password endpoints draw on the per-IP auth rate limit that sign-in uses.
func TestCurrentPassword_AuthRateLimit(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)
	const email, password = "reauth-rate@example.com", "test-password-1234"
	_, cookies := fullTOTPLogin(t, ctx, srv, ts, email, password)
	const testClientIP = "127.0.0.1"

	for _, ep := range currentPasswordEndpoints {
		for srv.rateLimiter.Allow(testClientIP) { //nolint:revive // empty body: the call itself uses up the burst
		}
		status, body := sendWithCookies(t, ctx, ts, ep.method, ep.path, fmt.Sprintf(ep.body, "wrong-password"), cookies)
		if status != http.StatusTooManyRequests || !strings.Contains(body, "rate limit exceeded") {
			t.Errorf("%s with the burst used up: got %d, want 429 rate limit; body: %s", ep.name, status, body)
		}
	}
	if n := failedLoginCount(t, ctx, db, email); n != 0 {
		t.Errorf("failed_login_count = %d, want 0 (a rate-limited request checks no password)", n)
	}
}

// Adding an MFA method asks a signed-in user for the current password: without it, or with
// a wrong one, no secret is issued and no code is stored. An account without a password is
// refused as it is when it removes a method.
func TestMFASetup_NeedsCurrentPassword(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)
	const password = "test-password-1234"
	userID := uuid.MustParse(doRegister(t, ctx, ts, "setup-password@example.com", password).UserID)
	cookies := fullSessionCookies(t, ctx, ts, "setup-password@example.com", password)

	sso, err := db.CreateUser(ctx, "setup-sso@example.com", "SSO Only", "", 0)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	ssoCookies := []*http.Cookie{requestCookie("access_token", currentAccessToken(t, srv, sso))}

	for _, tc := range []struct {
		name, body string
		cookies    []*http.Cookie
		status     int
		detail     string
	}{
		{"no body", "", cookies, http.StatusUnprocessableEntity, "current_password is required"},
		{"no password", `{}`, cookies, http.StatusUnprocessableEntity, "current_password is required"},
		{"empty password", `{"current_password":""}`, cookies, http.StatusUnprocessableEntity, "body.current_password"},
		{"wrong password", `{"current_password":"wrong-password"}`, cookies, http.StatusUnauthorized, problemTypeInvalidPassword},
		{"account without a password", `{"current_password":"any-password"}`, ssoCookies, http.StatusBadRequest, "account uses OAuth"},
	} {
		for _, method := range []string{"totp", "email-otp"} {
			resp, err := ts.Client().Do(authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/"+method+"/setup", tc.body, tc.cookies)) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
			if err != nil {
				t.Fatalf("%s setup: %v", method, err)
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close() //nolint:errcheck,gosec // G104
			if err != nil {
				t.Fatalf("read body: %v", err)
			}
			if resp.StatusCode != tc.status || !strings.Contains(string(body), tc.detail) {
				t.Errorf("%s, %s: got %d %s, want %d with %q", method, tc.name, resp.StatusCode, body, tc.status, tc.detail)
			}
			if cookieValue(resp, "mfa_enroll_token") != "" {
				t.Errorf("%s, %s: a refused setup set an enrollment cookie", method, tc.name)
			}
		}
	}
	if n := failedLoginCount(t, ctx, db, "setup-password@example.com"); n != 2 {
		t.Errorf("failed_login_count = %d, want 2 (one wrong password for each method)", n)
	}
	if n := emailCodeCount(t, ctx, srv, userID) + emailCodeCount(t, ctx, srv, sso.ID); n != 0 {
		t.Errorf("email codes stored = %d, want 0", n)
	}

	resp := doSessionRequest(t, ctx, ts, http.MethodPost, "/api/v1/auth/mfa/totp/setup", fmt.Sprintf(`{"current_password":%q}`, password), cookies)
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK || cookieValue(resp, "mfa_enroll_token") == "" {
		t.Errorf("setup with the current password: got %d, want 200 with an enrollment cookie", resp.StatusCode)
	}
}
