// ABOUTME: Integration tests that every 429 of the authentication handlers says how long to wait in Retry-After.
// ABOUTME: Covers the per-IP limit, the account lockout during MFA verification and the hourly mail limits.
package api

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"
	"golang.org/x/time/rate"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// requireRetryAfter sends a request that must be refused with 429 and requires
// its Retry-After to be a whole number of seconds from low to high.
func requireRetryAfter(t *testing.T, ts *httptest.Server, req *http.Request, low, high int) {
	t.Helper()
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("%s %s: %v", req.Method, req.URL.Path, err)
	}
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("%s %s: got %d, want 429", req.Method, req.URL.Path, resp.StatusCode)
	}
	seconds, err := strconv.Atoi(resp.Header.Get("Retry-After"))
	if err != nil || seconds < low || seconds > high {
		t.Errorf("%s %s: Retry-After = %q, want %d to %d", req.Method, req.URL.Path, resp.Header.Get("Retry-After"), low, high)
	}
}

// TestAuthRetryAfter_PerIPLimit covers every handler that checks the per-IP limit
// itself rather than through the authRateLimit middleware.
func TestAuthRetryAfter_PerIPLimit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	srv, ts := newMFAServer(t, testutil.NewTestDB(t))
	srv.rateLimiter.Stop()
	srv.rateLimiter = newIPRateLimiter(rate.Every(time.Hour), 0, time.Minute)

	const signIn = `{"email":"limited@example.com","password":"test-password-1234"}`
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodPost, "/register", signIn},
		{http.MethodPost, "/login", signIn},
		{http.MethodGet, "/sign-in-state", ""},
		{http.MethodPost, "/refresh", ""},
		{http.MethodPost, "/forgot-password", `{"email":"limited@example.com"}`},
		{http.MethodPost, "/reset-password", `{"token":"00","new_password":"test-password-5678"}`},
		{http.MethodPost, "/verify-email", `{"token":"00"}`},
		{http.MethodPost, "/resend-verification", ""},
		{http.MethodPost, "/mfa/challenge", `{"method":"totp"}`},
		{http.MethodPost, "/mfa/verify", `{"method":"totp","code":"000000"}`},
	} {
		req, err := http.NewRequestWithContext(ctx, tc.method, ts.URL+"/api/v1/auth"+tc.path, bytes.NewBufferString(tc.body))
		if err != nil {
			t.Fatalf("%s: %v", tc.path, err)
		}
		if tc.body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("X-Requested-By", "CVErt-Ops")
		requireRetryAfter(t, ts, req, 60, 60)
	}
}

// TestAuthRetryAfter_MFAVerifyWhileLocked requires MFA verification on a locked
// account to give the time left of the lockout, as sign-in does.
func TestAuthRetryAfter_MFAVerifyWhileLocked(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := testutil.NewTestDB(t)
	srv, ts := newMFALockoutServer(t, db) // locks for an hour
	const email, password = "retry-after-mfa@example.com", "test-password-1234"
	enrollTOTP(t, ctx, srv, uuid.MustParse(doRegister(t, ctx, ts, email, password).UserID))
	pending := loginForPendingToken(t, ctx, ts, email, password)
	if _, err := db.Pool().Exec(ctx,
		"UPDATE users SET failed_login_count = 3, locked_at = now() - interval '30 minutes' WHERE email = $1", email); err != nil {
		t.Fatalf("lock account: %v", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/verify",
		bytes.NewBufferString(`{"method":"totp","code":"000000"}`))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(requestCookie("mfa_pending_token", pending))
	// 1800 seconds remain; allow a slow run a minute.
	requireRetryAfter(t, ts, req, 1740, 1800)
}

// TestAuthRetryAfter_HourlyMailLimits covers the limits on mails sent to one user in the
// last hour. The wait ends when the oldest mail that counts is an hour old.
func TestAuthRetryAfter_HourlyMailLimits(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := testutil.NewTestDB(t)
	srv, ts := newMFAServer(t, db)
	useSharedSMTP(t, srv)
	const password = "test-password-1234"
	registered := doRegister(t, ctx, ts, "retry-after-mail@example.com", password)
	login := doLogin(t, ctx, ts, "retry-after-mail@example.com", password)
	cookies := authedCookies(t, login)
	login.Body.Close() //nolint:errcheck,gosec // G104
	enrolled := doRegister(t, ctx, ts, "retry-after-otp@example.com", password)
	enrollEmailOTP(t, ctx, srv, uuid.MustParse(enrolled.UserID))
	pending := loginForPendingToken(t, ctx, ts, "retry-after-otp@example.com", password)

	limited := func(t *testing.T, maxPerHour, low, high int) {
		t.Helper()
		srv.cfg.EmailVerificationMaxPerHour = maxPerHour
		srv.cfg.MFAEmailOTPMaxPerHour = maxPerHour
		requireRetryAfter(t, ts, authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/resend-verification", "", cookies), low, high)
		requireRetryAfter(t, ts, authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/email-otp/setup", addMethodBody, cookies), low, high)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/challenge",
			bytes.NewBufferString(`{"method":"email_otp"}`))
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(requestCookie("mfa_pending_token", pending))
		requireRetryAfter(t, ts, req, low, high)
	}

	// A limit of none refuses the first mail.
	limited(t, 0, 3600, 3600)

	// Registration sent a verification link, and each user was sent a code.
	knownEmailCode(t, ctx, srv, uuid.MustParse(registered.UserID))
	knownEmailCode(t, ctx, srv, uuid.MustParse(enrolled.UserID))
	for _, table := range []string{"email_verification_tokens", "mfa_challenges"} {
		if _, err := db.Pool().Exec(ctx, "UPDATE "+table+" SET created_at = created_at - interval '40 minutes'"); err != nil {
			t.Fatalf("backdate %s: %v", table, err)
		}
	}
	// 1200 seconds remain; allow a slow run a minute.
	limited(t, 1, 1140, 1200)
}
