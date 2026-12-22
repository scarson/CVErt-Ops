// ABOUTME: Tests that an MFA sign-in consumes its code only together with the session it starts.
// ABOUTME: Makes the database refuse the session and requires the same code to work afterwards.
package api

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// An MFA sign-in whose session cannot be stored answers 500, leaves the browser's earlier
// session live, counts as no failed attempt, and does not use up the code: sending the same
// code again signs the user in. Not parallel: it replaces the default logger to check the
// record of the failure.
func TestMFAVerify_FailedSessionKeepsTheCode(t *testing.T) {
	const password = "test-password-1234"
	for _, method := range []string{"totp", "email_otp", "recovery"} {
		t.Run(method, func(t *testing.T) {
			logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
			db := testutil.NewTestDB(t)
			ctx := context.Background()
			srv, ts := newMFAServer(t, db)
			userA := uuid.MustParse(doRegister(t, ctx, ts, "earlier@example.com", password).UserID)
			accessA, _, sessionA := signedInSession(t, ctx, ts, db, srv.jwtSecret(), "earlier@example.com", userA)

			const email = "keeps-code@example.com"
			userB := uuid.MustParse(doRegister(t, ctx, ts, email, password).UserID)
			secret := enrollTOTP(t, ctx, srv, userB)
			enrollEmailOTP(t, ctx, srv, userB)
			var code string
			switch method {
			case "totp":
				var err error
				if code, err = totp.GenerateCode(secret, time.Now()); err != nil {
					t.Fatalf("generate TOTP: %v", err)
				}
			case "email_otp":
				code = knownEmailCode(t, ctx, srv, userB)
			case "recovery":
				codes, err := srv.store.GenerateRecoveryCodes(ctx, userB)
				if err != nil {
					t.Fatalf("GenerateRecoveryCodes: %v", err)
				}
				code = codes[0]
			}
			pending := pendingCookie(t, ctx, ts, email, password)
			verify := func() *http.Response {
				t.Helper()
				return doSessionRequest(t, ctx, ts, http.MethodPost, "/api/v1/auth/mfa/verify",
					fmt.Sprintf(`{"method":%q,"code":%q}`, method, code),
					[]*http.Cookie{pending, requestCookie("access_token", accessA)})
			}

			if _, err := db.DB().ExecContext(ctx,
				`ALTER TABLE refresh_tokens ADD CONSTRAINT test_refuse_insert CHECK (false) NOT VALID`); err != nil {
				t.Fatalf("add refusing constraint: %v", err)
			}
			resp := verify()
			defer resp.Body.Close() //nolint:errcheck // nothing is read from it
			if resp.StatusCode != http.StatusInternalServerError {
				t.Fatalf("verify whose session cannot be stored: got %d, want 500", resp.StatusCode)
			}
			requireNoAuthCookies(t, resp)
			requireSessionLive(t, ctx, db, sessionA)
			requireBrowserSessionRows(t, db, userB, 0, "after the failed verify")
			if n := failedLoginCount(t, ctx, db, email); n != 0 {
				t.Errorf("failed_login_count = %d, want 0", n)
			}
			requireOneErrorRecord(t, logRecordsWithPrefix(t, logs, "mfa-verify"), "mfa-verify: accept code", "test_refuse_insert")

			if _, err := db.DB().ExecContext(ctx, `ALTER TABLE refresh_tokens DROP CONSTRAINT test_refuse_insert`); err != nil {
				t.Fatalf("drop refusing constraint: %v", err)
			}
			again := verify()
			defer again.Body.Close() //nolint:errcheck // nothing is read from it
			if again.StatusCode != http.StatusOK || cookieValue(again, "access_token") == "" {
				t.Errorf("same code again: got %d, want 200 with an access cookie", again.StatusCode)
			}
			requireSessionEnded(t, ctx, db, sessionA, "sign_in")
			requireBrowserSessionRows(t, db, userB, 1, "after the second verify")
		})
	}
}
