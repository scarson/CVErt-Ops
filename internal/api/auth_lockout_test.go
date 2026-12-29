// ABOUTME: Integration tests for account lockout on repeated failed login attempts.
// ABOUTME: Uses real Postgres via testutil.NewTestDB and the full srv.Handler() stack.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// newLockoutServer creates a Server + httptest.Server on db that locks an
// account for duration after 3 failed logins.
func newLockoutServer(t *testing.T, db *testutil.TestDB, duration time.Duration) *httptest.Server {
	t.Helper()
	cfg := &config.Config{ //nolint:exhaustruct // test: only relevant fields set
		JWTSecret:           "lockouttest-secret-key",
		RegistrationMode:    "open",
		Argon2MaxConcurrent: 5,
		LockoutThreshold:    3, // low threshold for faster tests
		LockoutDuration:     duration,
	}
	srv, err := NewServer(db.Store, cfg, ServerDeps{})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	t.Cleanup(srv.Close)
	return ts
}

func TestLogin_AccountLockout(t *testing.T) {
	t.Parallel()
	ts := newLockoutServer(t, testutil.NewTestDB(t), 2*time.Second)
	ctx := context.Background()

	doRegister(t, ctx, ts, "lockout@example.com", "test-password-1234")

	// Fail login 3 times (threshold).
	for i := range 3 {
		body := `{"email":"lockout@example.com","password":"wrong-password-wrong"}`
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/login", bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
		if err != nil {
			t.Fatalf("login attempt %d: %v", i, err)
		}
		resp.Body.Close() //nolint:errcheck,gosec // G104
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d: got %d, want 401", i, resp.StatusCode)
		}
	}

	// 4th attempt with correct password — should be locked out (429).
	body := `{"email":"lockout@example.com","password":"test-password-1234"}`
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/login", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("locked attempt: %v", err)
	}
	resp.Body.Close() //nolint:errcheck,gosec // G104

	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("locked: got %d, want 429", resp.StatusCode)
	}

	// Wait for lockout to expire.
	time.Sleep(3 * time.Second)

	// Correct password should now succeed.
	loginResp := doLogin(t, ctx, ts, "lockout@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("after expiry: got %d, want 200", loginResp.StatusCode)
	}
}

// loginStatus logs in and returns the response's status and headers.
func loginStatus(t *testing.T, ctx context.Context, ts *httptest.Server, email, password string) (int, http.Header) {
	t.Helper()
	resp := doLogin(t, ctx, ts, email, password)
	resp.Body.Close() //nolint:errcheck,gosec // G104
	return resp.StatusCode, resp.Header
}

// TestLogin_LockoutIgnoresEmailCase locks an account through the login route
// with the address typed in several casings, for an address stored in lower
// case and one stored with capitals, and requires the lock to hold for every
// casing.
func TestLogin_LockoutIgnoresEmailCase(t *testing.T) {
	t.Parallel()
	const password, wrong = "test-password-1234", "wrong-password-wrong"
	for _, stored := range []string{"mixed.case@example.com", "Mixed.Case@Example.com"} {
		t.Run(stored, func(t *testing.T) {
			t.Parallel()
			db := testutil.NewTestDB(t)
			ts := newLockoutServer(t, db, time.Hour)
			ctx := context.Background()
			doRegister(t, ctx, ts, stored, password)

			for _, typed := range []string{"Mixed.Case@Example.com", "mixed.case@example.com", "MIXED.CASE@EXAMPLE.COM"} {
				if status, _ := loginStatus(t, ctx, ts, typed, wrong); status != http.StatusUnauthorized {
					t.Fatalf("wrong password as %s: got %d, want 401", typed, status)
				}
			}
			requireLockoutState(t, ctx, db, stored, 3, true)
			for _, typed := range []string{stored, "mixed.case@example.com", "MIXED.case@example.com"} {
				if status, _ := loginStatus(t, ctx, ts, typed, password); status != http.StatusTooManyRequests {
					t.Errorf("right password as %s on the locked account: got %d, want 429", typed, status)
				}
			}
		})
	}
}

// TestLogin_SuccessResetsLockoutWhateverTheEmailCase requires a login typed in
// one casing to clear the failures recorded for the account under another.
func TestLogin_SuccessResetsLockoutWhateverTheEmailCase(t *testing.T) {
	t.Parallel()
	const stored, password = "Reset.Case@Example.com", "test-password-1234"
	db := testutil.NewTestDB(t)
	ts := newLockoutServer(t, db, time.Hour)
	ctx := context.Background()
	doRegister(t, ctx, ts, stored, password)

	for _, typed := range []string{stored, "RESET.CASE@example.com"} {
		if status, _ := loginStatus(t, ctx, ts, typed, "wrong-password-wrong"); status != http.StatusUnauthorized {
			t.Fatalf("wrong password as %s: got %d, want 401", typed, status)
		}
	}
	requireLockoutState(t, ctx, db, stored, 2, false)
	if status, _ := loginStatus(t, ctx, ts, "reset.case@example.com", password); status != http.StatusOK {
		t.Fatalf("right password: got %d, want 200", status)
	}
	requireLockoutState(t, ctx, db, stored, 0, false)
}

// TestLogin_LockedAccountSaysHowLongToWait requires the 429 of a locked account
// to carry the remaining lockout time in Retry-After.
func TestLogin_LockedAccountSaysHowLongToWait(t *testing.T) {
	t.Parallel()
	const email, password = "wait@example.com", "test-password-1234"
	const lockout = 10 * time.Minute
	db := testutil.NewTestDB(t)
	ts := newLockoutServer(t, db, lockout)
	ctx := context.Background()
	doRegister(t, ctx, ts, email, password)
	// The wait is counted from the lock time, so set one that has part of the
	// lockout behind it.
	if _, err := db.Pool().Exec(ctx,
		"UPDATE users SET failed_login_count = 3, locked_at = $2 WHERE email = $1", email, time.Now().Add(-4*time.Minute)); err != nil {
		t.Fatalf("lock account: %v", err)
	}

	resp := doLogin(t, ctx, ts, email, password)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("locked: got %d, want 429", resp.StatusCode)
	}
	var problem map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
		t.Fatalf("decode problem: %v", err)
	}
	if problem["detail"] != "account temporarily locked due to too many failed login attempts" || problem["errors"] != nil {
		t.Errorf("problem = %v, want the lockout detail and no errors", problem)
	}
	// About 360 seconds remain; allow a slow run a minute.
	seconds, err := strconv.Atoi(resp.Header.Get("Retry-After"))
	if err != nil || seconds < 300 || seconds > 360 {
		t.Errorf("Retry-After = %q, want the seconds left of the lockout, about 360", resp.Header.Get("Retry-After"))
	}
}
