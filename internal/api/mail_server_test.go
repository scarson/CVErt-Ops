// ABOUTME: Tests what the endpoints that mail something to a signed-in user answer when no mail can be sent.
// ABOUTME: Covers a server without a mail server, and one whose mail server does not answer.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// mailRequest is a request with which a signed-in or signing-in user asks for a mail: the
// cookies of the session or of the pending sign-in, and a count of the tokens or codes stored.
type mailRequest struct {
	name, path, body string
	cookies          []*http.Cookie
	stored           func(t *testing.T) int64
	sendFailure      string
}

// newMailRequests registers one user per request on a server without a mail server.
func newMailRequests(t *testing.T, ctx context.Context) (*Server, *testutil.TestDB, func(mailRequest) (status int, detail string), []mailRequest) {
	t.Helper()
	const password = "test-password-1234"
	db := testutil.NewTestDB(t)
	srv, ts := newMFAServer(t, db)
	srv.cfg.EmailVerificationTokenTTL = time.Hour

	session := func(email string) (uuid.UUID, []*http.Cookie) {
		reg := doRegister(t, ctx, ts, email, password)
		login := doLogin(t, ctx, ts, email, password)
		defer login.Body.Close() //nolint:errcheck,gosec // G104
		return uuid.MustParse(reg.UserID), authedCookies(t, login)
	}
	verifyID, verifyCookies := session("no-mail-verify@example.com")
	setupID, setupCookies := session("no-mail-setup@example.com")
	challengeID := uuid.MustParse(doRegister(t, ctx, ts, "no-mail-challenge@example.com", password).UserID)
	enrollEmailOTP(t, ctx, srv, challengeID)
	pending := requestCookie("mfa_pending_token", loginForPendingToken(t, ctx, ts, "no-mail-challenge@example.com", password))
	// Registration has stored the token of its own verification email.
	srv.cfg.EmailVerificationMaxPerHour = 5

	stored := func(count func(context.Context, uuid.UUID, time.Time) (int64, error), id uuid.UUID) func(*testing.T) int64 {
		return func(t *testing.T) int64 {
			t.Helper()
			n, err := count(ctx, id, time.Now().Add(-time.Hour))
			if err != nil {
				t.Fatalf("count what was stored: %v", err)
			}
			return n
		}
	}
	send := func(r mailRequest) (int, string) {
		resp := doSessionRequest(t, ctx, ts, http.MethodPost, "/api/v1/auth/"+r.path, r.body, r.cookies)
		defer resp.Body.Close() //nolint:errcheck,gosec // G104
		var problem struct{ Detail string }
		// The answer to an accepted code request has no body.
		if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil && !errors.Is(err, io.EOF) {
			t.Fatalf("%s: decode answer: %v", r.name, err)
		}
		return resp.StatusCode, problem.Detail
	}
	return srv, db, send, []mailRequest{
		{"verification email", "resend-verification", "", verifyCookies, stored(db.CountRecentEmailVerificationTokens, verifyID), "failed to send verification email"},
		{"code at MFA setup", "mfa/email-otp/setup", addMethodBody, setupCookies, stored(db.CountRecentEmailOTPChallenges, setupID), "The code could not be sent, and codes sent before it no longer work. Please try again."},
		{"code at sign-in", "mfa/challenge", `{"method":"email_otp"}`, []*http.Cookie{pending}, stored(db.CountRecentEmailOTPChallenges, challengeID), "The code could not be sent, and codes sent before it no longer work. Please try again."},
	}
}

// useSharedSMTP makes srv send its mail to the test binary's shared SMTP sink.
func useSharedSMTP(t *testing.T, srv *Server) {
	t.Helper()
	smtp := testutil.SharedSMTP(t)
	srv.cfg.SMTPHost, srv.cfg.SMTPPort, srv.cfg.SMTPFrom = smtp.Host, smtp.Port, "test@cvert-ops.test"
}

// useUnreachableSMTP makes srv send its mail to a port where nothing listens.
func useUnreachableSMTP(srv *Server) {
	srv.cfg.SMTPHost, srv.cfg.SMTPPort, srv.cfg.SMTPFrom = "127.0.0.1", 1, "test@cvert-ops.test"
}

// TestRequestedMail_NoMailServer: without a mail server the user is told so. Nothing is
// stored, so the refusals do not count toward the hourly limits.
func TestRequestedMail_NoMailServer(t *testing.T) {
	t.Parallel()
	_, _, send, requests := newMailRequests(t, t.Context())
	for _, r := range requests {
		t.Run(r.name, func(t *testing.T) {
			before := r.stored(t)
			const want = "This server cannot send email because no mail server is configured. Ask its administrator to set one up."
			if status, detail := send(r); status != http.StatusServiceUnavailable || detail != want {
				t.Errorf("answer = %d %q, want 503 %q", status, detail, want)
			}
			if n := r.stored(t) - before; n != 0 {
				t.Errorf("stored %d tokens or codes, want 0", n)
			}
		})
	}
}

// TestRequestedMail_SendFails: a mail that the mail server does not take is an error, not a
// code or link that never arrives.
func TestRequestedMail_SendFails(t *testing.T) {
	t.Parallel()
	srv, _, send, requests := newMailRequests(t, t.Context())
	useUnreachableSMTP(srv)
	for _, r := range requests {
		t.Run(r.name, func(t *testing.T) {
			before := r.stored(t)
			if status, detail := send(r); status != http.StatusInternalServerError || detail != r.sendFailure {
				t.Errorf("answer = %d %q, want 500 %q", status, detail, r.sendFailure)
			}
			if n := r.stored(t) - before; n != 1 {
				t.Errorf("stored %d tokens or codes, want 1, which counts toward the hourly limit", n)
			}
		})
	}
}

// TestResendVerification_VerifiedWithoutMailServer: a verified address needs no mail.
func TestResendVerification_VerifiedWithoutMailServer(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	_, db, send, requests := newMailRequests(t, ctx)
	user, err := db.GetUserByEmail(ctx, "no-mail-verify@example.com")
	if err != nil || user == nil {
		t.Fatalf("GetUserByEmail: %v, %v", user, err)
	}
	if err := db.SetEmailVerified(ctx, user.ID, user.Email); err != nil {
		t.Fatalf("SetEmailVerified: %v", err)
	}
	if status, detail := send(requests[0]); status != http.StatusOK {
		t.Errorf("answer = %d %q, want 200", status, detail)
	}
}
