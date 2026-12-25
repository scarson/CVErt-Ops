// ABOUTME: Integration tests of the hourly limit on emailed codes across enrollment and sign-in.
// ABOUTME: A code counts after it was used or ran out of tries, on both endpoints that email one.
package api

import (
	"context"
	"fmt"
	"net/http"
	"testing"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/secure"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestEmailCodeLimit_CountsCodesNoLongerUsable(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts, ew := newMFAServerWithEvents(t, db)
	srv.cfg.MFAEmailOTPMaxPerHour = 2
	const password = "test-password-1234"

	post := func(t *testing.T, path, body string, cookies []*http.Cookie, want int) http.Header {
		t.Helper()
		resp := doSessionRequest(t, ctx, ts, http.MethodPost, "/api/v1/auth/mfa/"+path, body, cookies)
		resp.Body.Close() //nolint:errcheck,gosec // G104
		if resp.StatusCode != want {
			t.Fatalf("%s: status = %d, want %d", path, resp.StatusCode, want)
		}
		return resp.Header
	}
	signIn := func(t *testing.T, email string) (uuid.UUID, []*http.Cookie) {
		t.Helper()
		reg := doRegister(t, ctx, ts, email, password)
		login := doLogin(t, ctx, ts, email, password)
		defer login.Body.Close() //nolint:errcheck,gosec // G104
		return uuid.MustParse(reg.UserID), authedCookies(t, login)
	}

	// Two codes go to enrollment, the second is used there, and the sign-in gets none.
	usedID, usedCookies := signIn(t, "code-used@example.com")
	post(t, "email-otp/setup", addMethodBody, usedCookies, http.StatusOK)
	code := knownEmailCode(t, ctx, srv, usedID)
	post(t, "email-otp/confirm", fmt.Sprintf(`{"code":%q}`, code), usedCookies, http.StatusOK)
	pending := requestCookie("mfa_pending_token", loginForPendingToken(t, ctx, ts, "code-used@example.com", password))
	refusal := post(t, "challenge", `{"method":"email_otp"}`, []*http.Cookie{pending}, http.StatusTooManyRequests)
	if got := refusal.Get("Retry-After"); got != "3600" {
		t.Errorf("challenge Retry-After = %q, want 3600", got)
	}

	// The second of two codes has had its last try, and enrollment gets no third.
	failedID, failedCookies := signIn(t, "code-failed@example.com")
	post(t, "email-otp/setup", addMethodBody, failedCookies, http.StatusOK)
	knownEmailCode(t, ctx, srv, failedID)
	for range srv.cfg.MFAChallengeMaxAttempts {
		post(t, "email-otp/confirm", `{"code":"000000"}`, failedCookies, http.StatusUnauthorized)
	}
	post(t, "email-otp/setup", addMethodBody, failedCookies, http.StatusTooManyRequests)

	refused := map[uuid.UUID]int{}
	for _, event := range flushAndQueryEvents(t, ew, db, secure.EventMFAEmailOTPRateLimited) {
		if id, ok := event["user_id"].(*uuid.UUID); ok && id != nil {
			refused[*id]++
		}
	}
	if len(refused) != 2 || refused[usedID] != 1 || refused[failedID] != 1 {
		t.Errorf("rate limit events by user = %v, want one for %s and one for %s", refused, usedID, failedID)
	}
}
