// ABOUTME: Integration tests that a pending sign-in can be finished only with an MFA method the user has enrolled.
// ABOUTME: Covers MFA challenge and verify for TOTP-only users, users with both methods, and methods removed after sign-in.
package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"

	"github.com/scarson/cvert-ops/internal/auth"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// knownEmailCode stores an email OTP code for userID whose value the test
// knows, as the challenge endpoint would store a code it emails.
func knownEmailCode(t *testing.T, ctx context.Context, srv *Server, userID uuid.UUID) string {
	t.Helper()
	const code = "123456"
	if err := srv.store.CreateEmailOTPChallenge(ctx, userID, sha256Hex(code), time.Now().Add(10*time.Minute), 5); err != nil {
		t.Fatalf("CreateEmailOTPChallenge: %v", err)
	}
	return code
}

// emailCodeCount returns the number of email OTP codes created for userID in
// the last hour.
func emailCodeCount(t *testing.T, ctx context.Context, srv *Server, userID uuid.UUID) int64 {
	t.Helper()
	n, err := srv.store.CountRecentEmailOTPChallenges(ctx, userID, time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatalf("CountRecentEmailOTPChallenges: %v", err)
	}
	return n
}

// requireNoFullSession checks that a refused MFA request issued no tokens.
func requireNoFullSession(t *testing.T, db *testutil.TestDB, resp *http.Response, userID uuid.UUID) {
	t.Helper()
	for _, name := range []string{"access_token", "refresh_token"} {
		if cookieValue(resp, name) != "" {
			t.Errorf("refused request set a %s cookie", name)
		}
	}
	if n := refreshTokenRows(t, db, userID); n != 0 {
		t.Errorf("refresh_tokens rows = %d, want 0", n)
	}
}

func TestMFAChallenge_RefusesEmailOTPForTOTPOnlyUser(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	reg := doRegister(t, ctx, ts, "totp-only-challenge@example.com", "test-password-1234")
	userID := uuid.MustParse(reg.UserID)
	enrollTOTP(t, ctx, srv, userID)
	pending := pendingCookie(t, ctx, ts, "totp-only-challenge@example.com", "test-password-1234")

	resp := doSessionRequest(t, ctx, ts, http.MethodPost, "/api/v1/auth/mfa/challenge",
		`{"method":"email_otp"}`, []*http.Cookie{pending})
	defer resp.Body.Close() //nolint:errcheck,gosec // G104

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
	if got := resp.Header.Values("Set-Cookie"); len(got) != 0 {
		t.Errorf("Set-Cookie = %v, want none", got)
	}
	if n := emailCodeCount(t, ctx, srv, userID); n != 0 {
		t.Errorf("email OTP codes = %d, want 0", n)
	}
}

// A code row for the user, however it was created, must not let an email code
// stand in for a TOTP-only account's second factor.
func TestMFAVerify_RefusesEmailOTPForTOTPOnlyUser(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	reg := doRegister(t, ctx, ts, "totp-only-verify@example.com", "test-password-1234")
	userID := uuid.MustParse(reg.UserID)
	enrollTOTP(t, ctx, srv, userID)
	pending := pendingCookie(t, ctx, ts, "totp-only-verify@example.com", "test-password-1234")
	code := knownEmailCode(t, ctx, srv, userID)

	resp := doSessionRequest(t, ctx, ts, http.MethodPost, "/api/v1/auth/mfa/verify",
		fmt.Sprintf(`{"method":"email_otp","code":%q}`, code), []*http.Cookie{pending})
	defer resp.Body.Close() //nolint:errcheck,gosec // G104

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
	requireNoFullSession(t, db, resp, userID)
}

// A method must be both offered by the pending token and enrolled when the
// code is checked.
func TestMFAVerify_RefusesMethodNotAvailableForSignIn(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	tests := []struct {
		name    string
		offered []string // methods in the pending token
		remove  string   // method deleted after the token was issued, or ""
		method  string   // method submitted to verify
	}{
		{"email code enrolled but not offered", []string{"totp"}, "", "email_otp"},
		{"email code removed after sign-in", []string{"totp", "email_otp"}, "email_otp", "email_otp"},
		{"TOTP removed after sign-in", []string{"totp", "email_otp"}, "totp", "totp"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, ts := newMFAServer(t, db)
			user, err := db.CreateUser(ctx, fmt.Sprintf("unavailable-%s@example.com", uuid.NewString()[:8]),
				"Method User", dummyPasswordHash, 1)
			if err != nil {
				t.Fatalf("CreateUser: %v", err)
			}
			secret := enrollTOTP(t, ctx, srv, user.ID)
			enrollEmailOTP(t, ctx, srv, user.ID)
			token, err := auth.IssuePendingToken(srv.jwtSecret(), user.ID, int(user.TokenVersion),
				[]string{"mfa_challenge"}, tc.offered, nil, time.Minute)
			if err != nil {
				t.Fatalf("IssuePendingToken: %v", err)
			}
			if tc.remove != "" {
				if _, err := srv.store.DeleteMFACredential(ctx, user.ID, tc.remove); err != nil {
					t.Fatalf("DeleteMFACredential: %v", err)
				}
			}
			var code string
			if tc.method == "totp" {
				code, err = totp.GenerateCode(secret, time.Now())
				if err != nil {
					t.Fatalf("generate TOTP: %v", err)
				}
			} else {
				code = knownEmailCode(t, ctx, srv, user.ID)
			}

			resp := doSessionRequest(t, ctx, ts, http.MethodPost, "/api/v1/auth/mfa/verify",
				fmt.Sprintf(`{"method":%q,"code":%q}`, tc.method, code),
				[]*http.Cookie{requestCookie("mfa_pending_token", token)})
			defer resp.Body.Close() //nolint:errcheck,gosec // G104

			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", resp.StatusCode)
			}
			requireNoFullSession(t, db, resp, user.ID)
		})
	}
}

func TestMFA_UserWithBothMethodsCanUseEither(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	// signIn registers a user with both methods on its own server and returns
	// the server, its user ID, TOTP secret and pending cookie.
	signIn := func(t *testing.T, email string) (*Server, *httptest.Server, uuid.UUID, string, *http.Cookie) {
		t.Helper()
		srv, ts := newMFAServer(t, db)
		useSharedSMTP(t, srv)
		reg := doRegister(t, ctx, ts, email, "test-password-1234")
		userID := uuid.MustParse(reg.UserID)
		secret := enrollTOTP(t, ctx, srv, userID)
		enrollEmailOTP(t, ctx, srv, userID)
		return srv, ts, userID, secret, pendingCookie(t, ctx, ts, email, "test-password-1234")
	}

	t.Run("totp", func(t *testing.T) {
		_, ts, _, secret, pending := signIn(t, "both-totp@example.com")
		code, err := totp.GenerateCode(secret, time.Now())
		if err != nil {
			t.Fatalf("generate TOTP: %v", err)
		}
		resp := doSessionRequest(t, ctx, ts, http.MethodPost, "/api/v1/auth/mfa/verify",
			fmt.Sprintf(`{"method":"totp","code":%q}`, code), []*http.Cookie{pending})
		defer resp.Body.Close() //nolint:errcheck,gosec // G104
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("verify: status = %d, want 200", resp.StatusCode)
		}
		if cookieValue(resp, "access_token") == "" {
			t.Error("verify set no access_token cookie")
		}
	})

	t.Run("email_otp", func(t *testing.T) {
		srv, ts, userID, _, pending := signIn(t, "both-email@example.com")
		challenge := doSessionRequest(t, ctx, ts, http.MethodPost, "/api/v1/auth/mfa/challenge",
			`{"method":"email_otp"}`, []*http.Cookie{pending})
		challenge.Body.Close() //nolint:errcheck,gosec // G104
		if challenge.StatusCode != http.StatusOK {
			t.Fatalf("challenge: status = %d, want 200", challenge.StatusCode)
		}
		if n := emailCodeCount(t, ctx, srv, userID); n != 1 {
			t.Fatalf("email OTP codes after challenge = %d, want 1", n)
		}
		// The emailed code is stored only as a hash, so the test stores a newer
		// code it knows; verification checks the last code stored.
		code := knownEmailCode(t, ctx, srv, userID)

		resp := doSessionRequest(t, ctx, ts, http.MethodPost, "/api/v1/auth/mfa/verify",
			fmt.Sprintf(`{"method":"email_otp","code":%q}`, code), []*http.Cookie{pending})
		defer resp.Body.Close() //nolint:errcheck,gosec // G104
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("verify: status = %d, want 200", resp.StatusCode)
		}
		if cookieValue(resp, "access_token") == "" {
			t.Error("verify set no access_token cookie")
		}
	})
}
