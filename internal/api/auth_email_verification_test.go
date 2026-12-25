// ABOUTME: Integration tests for email verification HTTP handlers (verify-email, resend-verification).
// ABOUTME: Uses real Postgres via testutil.NewTestDB and the full srv.Handler() stack.
package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// newEmailVerificationServer creates a Server + httptest.Server for email verification tests.
// SMTP is not configured — use newEmailVerificationServerWithSMTP for tests that send email.
func newEmailVerificationServer(t *testing.T) (*testutil.TestDB, *httptest.Server) {
	t.Helper()
	db := testutil.NewTestDB(t)
	cfg := &config.Config{ //nolint:exhaustruct // test: only relevant fields set
		JWTSecret:                   "verifytest-secret-key",
		RegistrationMode:            "open",
		Argon2MaxConcurrent:         5,
		EmailVerificationTokenTTL:   24 * time.Hour,
		EmailVerificationMaxPerHour: 10,
		ExternalURL:                 "http://localhost:8080",
	}
	srv, err := NewServer(db.Store, cfg, ServerDeps{})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	t.Cleanup(srv.Close)
	return db, ts
}

// newEmailVerificationServerWithSMTP creates a Server that sends its mail to the
// test binary's shared Inbucket SMTP sink. Use for tests that verify actual email
// delivery (resend, rate limiting); each reads its own mailbox (newMailbox).
func newEmailVerificationServerWithSMTP(t *testing.T, maxPerHour int) (*testutil.TestDB, *httptest.Server) {
	t.Helper()
	db := testutil.NewTestDB(t)
	smtp := testutil.SharedSMTP(t)
	cfg := &config.Config{ //nolint:exhaustruct // test: only relevant fields set
		JWTSecret:                   "verifytest-secret-key",
		RegistrationMode:            "open",
		Argon2MaxConcurrent:         5,
		EmailVerificationTokenTTL:   24 * time.Hour,
		EmailVerificationMaxPerHour: maxPerHour,
		SMTPHost:                    smtp.Host,
		SMTPPort:                    smtp.Port,
		SMTPFrom:                    "test@cvert-ops.test",
		ExternalURL:                 "http://localhost:8080",
	}
	srv, err := NewServer(db.Store, cfg, ServerDeps{})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	t.Cleanup(srv.Close)
	return db, ts
}

func TestVerifyEmail_ValidToken(t *testing.T) {
	t.Parallel()
	db, ts := newEmailVerificationServer(t)
	ctx := context.Background()

	doRegister(t, ctx, ts, "verify-valid@example.com", "test-password-1234")
	user, err := db.GetUserByEmail(ctx, "verify-valid@example.com")
	if err != nil {
		t.Fatalf("setup: GetUserByEmail: %v", err)
	}

	// Create a verification token directly in DB.
	tokenBytes := make([]byte, 32)
	for i := range tokenBytes {
		tokenBytes[i] = byte(i)
	}
	tokenHex := hex.EncodeToString(tokenBytes)
	tokenHash := sha256.Sum256(tokenBytes)
	expiresAt := time.Now().Add(24 * time.Hour)

	if err := db.CreateEmailVerificationToken(ctx, user.ID, tokenHash[:], expiresAt, 5); err != nil {
		t.Fatalf("CreateEmailVerificationToken: %v", err)
	}

	// Verify the email.
	body := fmt.Sprintf(`{"token":%q}`, tokenHex)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/verify-email", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("verify: got %d, want 200", resp.StatusCode)
	}

	// Verify user is now marked as verified.
	u, err := db.GetUserByID(ctx, user.ID)
	if err != nil || u == nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	if !u.EmailVerified {
		t.Error("expected email_verified = true after verification")
	}
}

func TestVerifyEmail_ExpiredToken(t *testing.T) {
	t.Parallel()
	db, ts := newEmailVerificationServer(t)
	ctx := context.Background()

	doRegister(t, ctx, ts, "verify-expired@example.com", "test-password-1234")
	user, err := db.GetUserByEmail(ctx, "verify-expired@example.com")
	if err != nil {
		t.Fatalf("setup: GetUserByEmail: %v", err)
	}

	tokenBytes := []byte("expired-email-verify-token-32ch!")
	tokenHex := hex.EncodeToString(tokenBytes)
	tokenHash := sha256.Sum256(tokenBytes)
	if err := db.CreateEmailVerificationToken(ctx, user.ID, tokenHash[:], time.Now().Add(-1*time.Hour), 5); err != nil {
		t.Fatalf("CreateEmailVerificationToken: %v", err)
	}

	body := fmt.Sprintf(`{"token":%q}`, tokenHex)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/verify-email", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expired token: got %d, want 400", resp.StatusCode)
	}
}

func TestVerifyEmail_UsedToken(t *testing.T) {
	t.Parallel()
	db, ts := newEmailVerificationServer(t)
	ctx := context.Background()

	doRegister(t, ctx, ts, "verify-used@example.com", "test-password-1234")
	user, err := db.GetUserByEmail(ctx, "verify-used@example.com")
	if err != nil {
		t.Fatalf("setup: GetUserByEmail: %v", err)
	}

	tokenBytes := []byte("used-email-verify-token-32chars!")
	tokenHex := hex.EncodeToString(tokenBytes)
	tokenHash := sha256.Sum256(tokenBytes)
	if err := db.CreateEmailVerificationToken(ctx, user.ID, tokenHash[:], time.Now().Add(24*time.Hour), 5); err != nil {
		t.Fatalf("CreateEmailVerificationToken: %v", err)
	}

	// Use the token once.
	body := fmt.Sprintf(`{"token":%q}`, tokenHex)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/verify-email", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("first verify: %v", err)
	}
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first verify: got %d, want 200", resp.StatusCode)
	}

	// Try to use it again — should fail.
	req, _ = http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/verify-email", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err = ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("second verify: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("used token: got %d, want 400", resp.StatusCode)
	}
}

func TestVerifyEmail_InvalidToken(t *testing.T) {
	t.Parallel()
	_, ts := newEmailVerificationServer(t)
	ctx := context.Background()

	body := fmt.Sprintf(`{"token":%q}`, hex.EncodeToString(make([]byte, 32)))
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/verify-email", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid token: got %d, want 400", resp.StatusCode)
	}
}

func TestResendVerification_Authenticated(t *testing.T) {
	t.Parallel()
	db, ts := newEmailVerificationServerWithSMTP(t, 10)
	ctx := context.Background()
	mbx := newMailbox(t)

	doRegister(t, ctx, ts, mbx.Address, "test-password-1234")
	registered := wantMail(t, mbx, verifySubject)

	// Login to get auth cookie.
	loginResp := doLogin(t, ctx, ts, mbx.Address, "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec
	accessCookie := cookieValue(loginResp, "access_token")
	if accessCookie == "" {
		t.Fatal("expected access_token cookie")
	}

	// Request verification resend.
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/resend-verification", nil)
	req.Header.Set("Cookie", "access_token="+accessCookie)
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("resend: got %d, want 200", resp.StatusCode)
	}
	resent := wantMail(t, mbx, verifySubject, verifySubject)
	resentID := requireNewID(t, registered, resent)

	// Follow the resent email's link as the user does: the page posts its token.
	token := mailedToken(t, mbx, resentID, "http://localhost:8080/verify-email?token=")
	verifyReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/verify-email",
		bytes.NewBufferString(fmt.Sprintf(`{"token":%q}`, token)))
	verifyReq.Header.Set("Content-Type", "application/json")
	verifyResp, err := ts.Client().Do(verifyReq) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("verify request: %v", err)
	}
	defer verifyResp.Body.Close() //nolint:errcheck,gosec // G104
	if verifyResp.StatusCode != http.StatusOK {
		t.Fatalf("verify with the emailed link's token: got %d, want 200", verifyResp.StatusCode)
	}
	user, err := db.GetUserByEmail(ctx, mbx.Address)
	if err != nil || user == nil {
		t.Fatalf("GetUserByEmail: %v", err)
	}
	if !user.EmailVerified {
		t.Error("email_verified = false after following the emailed link, want true")
	}
}

// TestResendVerification_LogRecordNamesCaller: the handler authenticates its own
// access token rather than going through RequireAuthenticated, and its log records
// must still carry the caller's user_id. No mail server listens where this one sends,
// which the resend logs. It replaces the default logger, so it does not run in parallel.
func TestResendVerification_LogRecordNamesCaller(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	srv, ts := newMFAServer(t, testutil.NewTestDB(t))
	useUnreachableSMTP(srv)
	srv.cfg.EmailVerificationMaxPerHour = 10
	ctx := context.Background()

	const email = "resend-log@example.com"
	reg := doRegister(t, ctx, ts, email, "test-password-1234")
	loginResp := doLogin(t, ctx, ts, email, "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec
	accessCookie := cookieValue(loginResp, "access_token")

	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/resend-verification", nil)
	req.Header.Set("Cookie", "access_token="+accessCookie)
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("resend: got %d, want 500", resp.StatusCode)
	}

	var callerRecords int
	for line := range bytes.Lines(logs.Bytes()) {
		var record map[string]any
		if err := json.Unmarshal(line, &record); err != nil {
			t.Fatalf("parse log line %q: %v", line, err)
		}
		if record["msg"] == "resend-verification: send email" && record["user_id"] == reg.UserID {
			callerRecords++
		}
	}
	if callerRecords != 1 {
		t.Errorf("failed sends carrying user_id %s = %d, want 1; logs:\n%s", reg.UserID, callerRecords, logs.String())
	}
}

func TestResendVerification_Unauthenticated(t *testing.T) {
	t.Parallel()
	_, ts := newEmailVerificationServer(t)
	ctx := context.Background()

	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/resend-verification", nil)
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104

	// Should require authentication — 401.
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated: got %d, want 401", resp.StatusCode)
	}
}

func TestResendVerification_InvalidAccessToken(t *testing.T) {
	t.Parallel()
	_, ts := newEmailVerificationServer(t)
	ctx := context.Background()

	// Send with a garbage access_token cookie — should get 401.
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/resend-verification", nil)
	req.Header.Set("Cookie", "access_token=not-a-valid-jwt")
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104

	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("invalid token: got %d, want 401", resp.StatusCode)
	}
}

func TestResendVerification_RateLimit(t *testing.T) {
	t.Parallel()
	// EmailVerificationMaxPerHour = 4: registration (1 token) + 3 resends = 4 = limit.
	db, ts := newEmailVerificationServerWithSMTP(t, 4)
	ctx := context.Background()
	mbx := newMailbox(t)

	// Registration creates 1 implicit token and sends its verification email.
	doRegister(t, ctx, ts, mbx.Address, "test-password-1234")
	user, err := db.GetUserByEmail(ctx, mbx.Address)
	if err != nil {
		t.Fatalf("setup: GetUserByEmail: %v", err)
	}
	delivered := wantMail(t, mbx, verifySubject)

	loginResp := doLogin(t, ctx, ts, mbx.Address, "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec
	accessCookie := cookieValue(loginResp, "access_token")
	if accessCookie == "" {
		t.Fatal("expected access_token cookie")
	}

	// 3 resends should succeed (total tokens: 1 registration + 3 resends = 4 = limit).
	for i := range 3 {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/resend-verification", nil)
		req.Header.Set("Cookie", "access_token="+accessCookie)
		req.Header.Set("X-Requested-By", "CVErt-Ops")
		resp, reqErr := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
		if reqErr != nil {
			t.Fatalf("resend %d: %v", i, reqErr)
		}
		resp.Body.Close() //nolint:errcheck,gosec // G104
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("resend %d: got %d, want 200", i, resp.StatusCode)
		}
		// Each accepted resend sends one more email: registration's plus i+1.
		now := wantMail(t, mbx, slices.Repeat([]string{verifySubject}, 2+i)...)
		requireNewID(t, delivered, now)
		delivered = now
	}

	// 4th resend should be rate-limited (429).
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/resend-verification", nil)
	req.Header.Set("Cookie", "access_token="+accessCookie)
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("4th resend: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104

	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("4th resend: got %d, want 429", resp.StatusCode)
	}
	// The refused resend sends nothing: the mailbox holds the same four emails.
	requireSameIDs(t, delivered, wantMail(t, mbx, slices.Repeat([]string{verifySubject}, 4)...))

	// Verify: only 4 tokens in DB (1 from registration + 3 resends).
	count, err := db.CountRecentEmailVerificationTokens(ctx, user.ID, time.Now().Add(-1*time.Minute))
	if err != nil {
		t.Fatalf("CountRecentEmailVerificationTokens: %v", err)
	}
	if count != 4 {
		t.Errorf("token count = %d, want 4", count)
	}
}

func TestResendVerification_SMTPFailure(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	// Use an invalid SMTP port to force email sending to fail.
	cfg := &config.Config{ //nolint:exhaustruct // test: only relevant fields set
		JWTSecret:                   "verifytest-secret-key",
		RegistrationMode:            "open",
		Argon2MaxConcurrent:         5,
		EmailVerificationTokenTTL:   24 * time.Hour,
		EmailVerificationMaxPerHour: 10,
		SMTPHost:                    "localhost",
		SMTPPort:                    19999,
		SMTPFrom:                    "test@example.com",
		ExternalURL:                 "http://localhost:8080",
	}
	srv, err := NewServer(db.Store, cfg, ServerDeps{})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	t.Cleanup(srv.Close)

	// Registration will fail to send verification email (bad SMTP), but user is created.
	body := fmt.Sprintf(`{"email":%q,"password":%q}`, "smtp-fail@example.com", "test-password-1234")
	regReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/register", bytes.NewBufferString(body))
	regReq.Header.Set("Content-Type", "application/json")
	regResp, err := ts.Client().Do(regReq) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("register request: %v", err)
	}
	regResp.Body.Close() //nolint:errcheck,gosec

	// Mark email unverified (registration may have created it but not verified).
	user, err := db.GetUserByEmail(ctx, "smtp-fail@example.com")
	if err != nil {
		t.Fatalf("setup: GetUserByEmail: %v", err)
	}
	if user == nil {
		t.Fatal("user not created despite SMTP failure")
	}

	loginResp := doLogin(t, ctx, ts, "smtp-fail@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec
	accessCookie := cookieValue(loginResp, "access_token")
	if accessCookie == "" {
		t.Fatal("expected access_token cookie")
	}

	// Resend should fail because SMTP is unreachable.
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/resend-verification", nil)
	req.Header.Set("Cookie", "access_token="+accessCookie)
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104

	// Should NOT return 200 with "Verification email sent." when email failed.
	if resp.StatusCode == http.StatusOK {
		var respBody struct {
			Message string `json:"message"`
		}
		json.NewDecoder(resp.Body).Decode(&respBody) //nolint:errcheck,gosec // G104: diagnostic decode in test
		if respBody.Message == "Verification email sent." {
			t.Fatal("resend claims email sent on SMTP failure — should report error")
		}
	}
	// Accept 500 as valid — the important thing is it doesn't falsely claim success.
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("SMTP failure: got %d, want 500", resp.StatusCode)
	}
}

func TestResendVerification_AlreadyVerified(t *testing.T) {
	t.Parallel()
	db, ts := newEmailVerificationServer(t)
	ctx := context.Background()

	doRegister(t, ctx, ts, "already-verified@example.com", "test-password-1234")
	user, err := db.GetUserByEmail(ctx, "already-verified@example.com")
	if err != nil {
		t.Fatalf("setup: GetUserByEmail: %v", err)
	}

	// Mark as verified.
	if err := db.SetEmailVerified(ctx, user.ID, user.Email); err != nil {
		t.Fatalf("SetEmailVerified: %v", err)
	}

	// Login.
	loginResp := doLogin(t, ctx, ts, "already-verified@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec
	accessCookie := cookieValue(loginResp, "access_token")

	// Request resend — should return 200 but not actually send (no error).
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/resend-verification", nil)
	req.Header.Set("Cookie", "access_token="+accessCookie)
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("already verified: got %d, want 200", resp.StatusCode)
	}
}
