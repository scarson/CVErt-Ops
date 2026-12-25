// ABOUTME: Integration tests for MFA challenge, verify, and login flow handlers.
// ABOUTME: Uses real Postgres via testutil.NewTestDB and the full srv.Handler() stack.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"github.com/scarson/cvert-ops/internal/auth"
	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/crypto"
	"github.com/scarson/cvert-ops/internal/secure"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// testSSOEncryptionKey is the SSO_ENCRYPTION_KEY of the test servers: 64 hex
// characters, 32 bytes. It encrypts TOTP secrets and SSO client secrets.
const testSSOEncryptionKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// newMFAServer creates a server with MFA config and an SSO encryption key.
func newMFAServer(t *testing.T, db *testutil.TestDB) (*Server, *httptest.Server) {
	t.Helper()
	cfg := &config.Config{ //nolint:exhaustruct // test: only relevant fields set
		JWTSecret:               "mfa-test-secret-at-least-32-bytes",
		RegistrationMode:        "open",
		Argon2MaxConcurrent:     5,
		MFAEmailOTPTTL:          10 * time.Minute,
		MFAEmailOTPMaxPerHour:   5,
		MFAChallengeMaxAttempts: 3,
		MFAPendingTokenTTL:      5 * time.Minute,
		SSOEncryptionKey:        testSSOEncryptionKey,
	}
	srv, err := NewServer(db.Store, cfg, ServerDeps{})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	t.Cleanup(srv.Close)
	return srv, ts
}

// addMethodBody is the body with which a signed-in test user starts to add an MFA method.
const addMethodBody = `{"current_password":"test-password-1234"}`

// enrollTOTP creates a TOTP credential directly in the database for testing.
// Returns the plaintext TOTP secret for code generation.
func enrollTOTP(t *testing.T, ctx context.Context, srv *Server, userID uuid.UUID) string {
	t.Helper()
	secret := "JBSWY3DPEHPK3PXP" //nolint:gosec // G101: test TOTP secret
	encKey, err := srv.ssoEncryptionKey()
	if err != nil {
		t.Fatalf("enrollTOTP: encryption key: %v", err)
	}
	secretEnc, err := crypto.Encrypt(encKey, []byte(secret), userID[:])
	if err != nil {
		t.Fatalf("enrollTOTP: encrypt: %v", err)
	}
	if _, err := srv.store.CreateMFACredential(ctx, userID, "totp", secretEnc); err != nil {
		t.Fatalf("enrollTOTP: create credential: %v", err)
	}
	return secret
}

// enrollEmailOTP creates an email OTP credential directly in the database.
func enrollEmailOTP(t *testing.T, ctx context.Context, srv *Server, userID uuid.UUID) {
	t.Helper()
	if _, err := srv.store.CreateMFACredential(ctx, userID, "email_otp", nil); err != nil {
		t.Fatalf("enrollEmailOTP: create credential: %v", err)
	}
}

// loginBody is the response body shape for login.
type loginBody struct {
	UserID  string   `json:"user_id"`
	Pending []string `json:"pending"`
	Methods []string `json:"methods"`
}

// parseLoginBody reads and parses the login response body.
func parseLoginBody(t *testing.T, resp *http.Response) loginBody {
	t.Helper()
	var body loginBody
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode login body: %v", err)
	}
	return body
}

// ── Login with MFA tests ────────────────────────────────────────────────────

func TestLoginNoMFA_NoMandate(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newMFAServer(t, db)

	doRegister(t, ctx, ts, "nomfa@example.com", "test-password-1234")
	resp := doLogin(t, ctx, ts, "nomfa@example.com", "test-password-1234")
	defer resp.Body.Close() //nolint:errcheck,gosec,gosec

	body := parseLoginBody(t, resp)
	if len(body.Pending) != 0 {
		t.Errorf("expected no pending items, got %v", body.Pending)
	}
	if cookieValue(resp, "access_token") == "" {
		t.Error("access_token cookie not set")
	}
	if cookieValue(resp, "refresh_token") == "" {
		t.Error("refresh_token cookie not set")
	}
}

func TestLoginWithMFAEnrolled(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	reg := doRegister(t, ctx, ts, "mfauser@example.com", "test-password-1234")
	userID, _ := uuid.Parse(reg.UserID)
	enrollTOTP(t, ctx, srv, userID)

	resp := doLogin(t, ctx, ts, "mfauser@example.com", "test-password-1234")
	defer resp.Body.Close() //nolint:errcheck,gosec,gosec

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login: got %d, want 200", resp.StatusCode)
	}

	body := parseLoginBody(t, resp)
	if len(body.Pending) == 0 || body.Pending[0] != "mfa_challenge" {
		t.Errorf("expected pending=[mfa_challenge], got %v", body.Pending)
	}
	if len(body.Methods) == 0 || body.Methods[0] != "totp" {
		t.Errorf("expected methods=[totp], got %v", body.Methods)
	}
	if cookieValue(resp, "mfa_pending_token") == "" {
		t.Error("mfa_pending_token cookie not set")
	}
	if cookieValue(resp, "access_token") != "" {
		t.Error("access_token should NOT be set when MFA is pending")
	}
}

func TestLoginNoMFA_MFARequired(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newMFAServer(t, db)

	reg := doRegister(t, ctx, ts, "mandated@example.com", "test-password-1234")
	orgID, _ := uuid.Parse(reg.OrgID)

	// Set org-level mfa_required_all via raw SQL (no store method needed for test setup).
	if _, err := db.Pool().Exec(ctx, "UPDATE organizations SET mfa_required_all = true WHERE id = $1", orgID); err != nil {
		t.Fatalf("set mfa_required_all: %v", err)
	}

	resp := doLogin(t, ctx, ts, "mandated@example.com", "test-password-1234")
	defer resp.Body.Close() //nolint:errcheck,gosec,gosec

	body := parseLoginBody(t, resp)
	if len(body.Pending) == 0 || body.Pending[0] != "mfa_enrollment_required" {
		t.Errorf("expected pending=[mfa_enrollment_required], got %v", body.Pending)
	}
}

func TestLoginMFA_ForcePasswordReset(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	reg := doRegister(t, ctx, ts, "forcereset@example.com", "test-password-1234")
	userID, _ := uuid.Parse(reg.UserID)
	enrollTOTP(t, ctx, srv, userID)

	// Set force_password_reset.
	if _, err := db.AdminForcePasswordReset(ctx, userID); err != nil {
		t.Fatalf("force password reset: %v", err)
	}

	resp := doLogin(t, ctx, ts, "forcereset@example.com", "test-password-1234")
	defer resp.Body.Close() //nolint:errcheck,gosec,gosec

	body := parseLoginBody(t, resp)
	// Should have both mfa_challenge and password_reset.
	if len(body.Pending) < 2 {
		t.Fatalf("expected at least 2 pending items, got %v", body.Pending)
	}
	if body.Pending[0] != "mfa_challenge" {
		t.Errorf("expected pending[0]=mfa_challenge, got %s", body.Pending[0])
	}
	if body.Pending[1] != "password_reset" {
		t.Errorf("expected pending[1]=password_reset, got %s", body.Pending[1])
	}
}

// ── MFA Challenge tests ────────────────────────────────────────────────────

func TestMFAChallengeEmailOTP(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)
	useSharedSMTP(t, srv)

	reg := doRegister(t, ctx, ts, "emailotp@example.com", "test-password-1234")
	userID, _ := uuid.Parse(reg.UserID)
	enrollEmailOTP(t, ctx, srv, userID)

	// Login to get pending token.
	loginResp := doLogin(t, ctx, ts, "emailotp@example.com", "test-password-1234")
	pendingToken := cookieValue(loginResp, "mfa_pending_token")
	loginResp.Body.Close() //nolint:errcheck,gosec

	// Request email OTP challenge.
	reqBody := `{"method":"email_otp"}`
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		ts.URL+"/api/v1/auth/mfa/challenge", bytes.NewBufferString(reqBody))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(requestCookie("mfa_pending_token", pendingToken))
	resp, err := ts.Client().Do(req) //nolint:gosec
	if err != nil {
		t.Fatalf("challenge request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("challenge: got %d, want 200", resp.StatusCode)
	}
}

// TestMFAChallenge_LogRecordNamesCaller: the challenge handler validates a pending
// token, not an access token, and its records must still carry the caller's
// user_id. No mail server listens where this one sends, which the handler logs. It
// replaces the default logger, so it does not run in parallel.
func TestMFAChallenge_LogRecordNamesCaller(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)
	useUnreachableSMTP(srv)

	const email = "emailotp-log@example.com"
	reg := doRegister(t, ctx, ts, email, "test-password-1234")
	userID, _ := uuid.Parse(reg.UserID)
	enrollEmailOTP(t, ctx, srv, userID)

	loginResp := doLogin(t, ctx, ts, email, "test-password-1234")
	pendingToken := cookieValue(loginResp, "mfa_pending_token")
	loginResp.Body.Close() //nolint:errcheck,gosec

	req, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		ts.URL+"/api/v1/auth/mfa/challenge", bytes.NewBufferString(`{"method":"email_otp"}`))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(requestCookie("mfa_pending_token", pendingToken))
	resp, err := ts.Client().Do(req) //nolint:gosec
	if err != nil {
		t.Fatalf("challenge request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("challenge: got %d, want 500", resp.StatusCode)
	}

	var failures int
	for _, record := range logs.JSONRecords(t, "user_id", reg.UserID) {
		if record["msg"] == "mfa-challenge: send email" {
			failures++
		}
	}
	if failures != 1 {
		t.Errorf("failed sends carrying user_id %s = %d, want 1; logs:\n%s", reg.UserID, failures, logs.String())
	}
}

func TestMFAChallengeTOTP(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	reg := doRegister(t, ctx, ts, "totpchallenge@example.com", "test-password-1234")
	userID, _ := uuid.Parse(reg.UserID)
	enrollTOTP(t, ctx, srv, userID)

	loginResp := doLogin(t, ctx, ts, "totpchallenge@example.com", "test-password-1234")
	pendingToken := cookieValue(loginResp, "mfa_pending_token")
	loginResp.Body.Close() //nolint:errcheck,gosec

	reqBody := `{"method":"totp"}`
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		ts.URL+"/api/v1/auth/mfa/challenge", bytes.NewBufferString(reqBody))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(requestCookie("mfa_pending_token", pendingToken))
	resp, err := ts.Client().Do(req) //nolint:gosec
	if err != nil {
		t.Fatalf("challenge request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("totp challenge: got %d, want 200", resp.StatusCode)
	}
}

func TestMFAChallengeInvalidToken(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newMFAServer(t, db)

	reqBody := `{"method":"totp"}`
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		ts.URL+"/api/v1/auth/mfa/challenge", bytes.NewBufferString(reqBody))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(requestCookie("mfa_pending_token", "invalid-token"))
	resp, err := ts.Client().Do(req) //nolint:gosec
	if err != nil {
		t.Fatalf("challenge request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("invalid token challenge: got %d, want 401", resp.StatusCode)
	}
}

// ── MFA Verify tests ────────────────────────────────────────────────────────

func TestMFAVerifyTOTP(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	reg := doRegister(t, ctx, ts, "verifytotp@example.com", "test-password-1234")
	userID, _ := uuid.Parse(reg.UserID)
	secret := enrollTOTP(t, ctx, srv, userID)

	// Login to get pending token.
	loginResp := doLogin(t, ctx, ts, "verifytotp@example.com", "test-password-1234")
	pendingToken := cookieValue(loginResp, "mfa_pending_token")
	loginResp.Body.Close() //nolint:errcheck,gosec

	// Generate valid TOTP code.
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatalf("generate TOTP code: %v", err)
	}

	// Verify.
	verifyBody := fmt.Sprintf(`{"method":"totp","code":%q}`, code)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		ts.URL+"/api/v1/auth/mfa/verify", bytes.NewBufferString(verifyBody))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(requestCookie("mfa_pending_token", pendingToken))
	resp, err := ts.Client().Do(req) //nolint:gosec
	if err != nil {
		t.Fatalf("verify request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("verify TOTP: got %d, want 200", resp.StatusCode)
	}

	// Should have access_token and empty pending.
	var body struct {
		Pending []string `json:"pending"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode verify response: %v", err)
	}
	if len(body.Pending) != 0 {
		t.Errorf("expected empty pending, got %v", body.Pending)
	}
	if cookieValue(resp, "access_token") == "" {
		t.Error("access_token cookie not set after MFA verify")
	}
}

// TestMFAVerify_CreatesBrowserSession verifies that completing the MFA challenge
// signs in to a browser session that the access token's sid names and the
// refresh token belongs to.
func TestMFAVerify_CreatesBrowserSession(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	reg := doRegister(t, ctx, ts, "verify-session@example.com", "test-password-1234")
	userID := uuid.MustParse(reg.UserID)
	secret := enrollTOTP(t, ctx, srv, userID)

	loginResp := doLogin(t, ctx, ts, "verify-session@example.com", "test-password-1234")
	pendingToken := cookieValue(loginResp, "mfa_pending_token")
	loginResp.Body.Close() //nolint:errcheck,gosec // G104
	if pendingToken == "" {
		t.Fatal("login set no mfa_pending_token cookie")
	}
	if n := refreshTokenRows(t, db, userID); n != 0 {
		t.Fatalf("refresh_tokens rows before MFA completion = %d, want 0", n)
	}
	requireBrowserSessionRows(t, db, userID, 0, "before MFA completion")

	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatalf("generate TOTP code: %v", err)
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		ts.URL+"/api/v1/auth/mfa/verify", bytes.NewBufferString(fmt.Sprintf(`{"method":"totp","code":%q}`, code)))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(requestCookie("mfa_pending_token", pendingToken))
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("verify request: %v", err)
	}
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("verify TOTP: got %d, want 200", resp.StatusCode)
	}

	requireBrowserSessionRows(t, db, userID, 1, "after MFA completion")
	requireSignInSession(t, ctx, db, srv.jwtSecret(),
		cookieValue(resp, "access_token"), cookieValue(resp, "refresh_token"), userID)
}

func TestMFAVerifyEmailOTP(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	reg := doRegister(t, ctx, ts, "verifyemail@example.com", "test-password-1234")
	userID, _ := uuid.Parse(reg.UserID)
	enrollEmailOTP(t, ctx, srv, userID)

	// Login to get pending token.
	loginResp := doLogin(t, ctx, ts, "verifyemail@example.com", "test-password-1234")
	pendingToken := cookieValue(loginResp, "mfa_pending_token")
	loginResp.Body.Close() //nolint:errcheck,gosec

	// Create an email OTP challenge directly (simulating challenge endpoint).
	code := "123456"
	codeHash := sha256Hex(code)
	expiresAt := time.Now().Add(10 * time.Minute)
	if err := srv.store.CreateEmailOTPChallenge(ctx, userID, codeHash, expiresAt, 5); err != nil {
		t.Fatalf("create email OTP challenge: %v", err)
	}

	// Verify.
	verifyBody := fmt.Sprintf(`{"method":"email_otp","code":%q}`, code)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		ts.URL+"/api/v1/auth/mfa/verify", bytes.NewBufferString(verifyBody))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(requestCookie("mfa_pending_token", pendingToken))
	resp, err := ts.Client().Do(req) //nolint:gosec
	if err != nil {
		t.Fatalf("verify request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("verify email OTP: got %d, want 200", resp.StatusCode)
	}
	if cookieValue(resp, "access_token") == "" {
		t.Error("access_token cookie not set after email OTP verify")
	}
}

func TestMFAVerifyRecoveryCode(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	reg := doRegister(t, ctx, ts, "verifyrecovery@example.com", "test-password-1234")
	userID, _ := uuid.Parse(reg.UserID)
	enrollTOTP(t, ctx, srv, userID)

	// Generate recovery codes.
	codes, err := srv.store.GenerateRecoveryCodes(ctx, userID)
	if err != nil {
		t.Fatalf("generate recovery codes: %v", err)
	}

	// Login to get pending token.
	loginResp := doLogin(t, ctx, ts, "verifyrecovery@example.com", "test-password-1234")
	pendingToken := cookieValue(loginResp, "mfa_pending_token")
	loginResp.Body.Close() //nolint:errcheck,gosec

	// Verify with a recovery code.
	verifyBody := fmt.Sprintf(`{"method":"recovery","code":%q}`, codes[0])
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		ts.URL+"/api/v1/auth/mfa/verify", bytes.NewBufferString(verifyBody))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(requestCookie("mfa_pending_token", pendingToken))
	resp, err := ts.Client().Do(req) //nolint:gosec
	if err != nil {
		t.Fatalf("verify request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("verify recovery: got %d, want 200", resp.StatusCode)
	}
	if cookieValue(resp, "access_token") == "" {
		t.Error("access_token cookie not set after recovery code verify")
	}
}

func TestMFAVerifyWrongCode(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	reg := doRegister(t, ctx, ts, "wrongcode@example.com", "test-password-1234")
	userID, _ := uuid.Parse(reg.UserID)
	enrollTOTP(t, ctx, srv, userID)

	loginResp := doLogin(t, ctx, ts, "wrongcode@example.com", "test-password-1234")
	pendingToken := cookieValue(loginResp, "mfa_pending_token")
	loginResp.Body.Close() //nolint:errcheck,gosec

	// Submit wrong code.
	verifyBody := `{"method":"totp","code":"000000"}`
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		ts.URL+"/api/v1/auth/mfa/verify", bytes.NewBufferString(verifyBody))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(requestCookie("mfa_pending_token", pendingToken))
	resp, err := ts.Client().Do(req) //nolint:gosec
	if err != nil {
		t.Fatalf("verify request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong code: got %d, want 401", resp.StatusCode)
	}
}

func TestMFAVerifyTOTPReplay(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	reg := doRegister(t, ctx, ts, "replay@example.com", "test-password-1234")
	userID, _ := uuid.Parse(reg.UserID)
	secret := enrollTOTP(t, ctx, srv, userID)

	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatalf("generate TOTP: %v", err)
	}

	// First verify — should succeed.
	loginResp1 := doLogin(t, ctx, ts, "replay@example.com", "test-password-1234")
	pt1 := cookieValue(loginResp1, "mfa_pending_token")
	loginResp1.Body.Close() //nolint:errcheck,gosec

	verifyBody := fmt.Sprintf(`{"method":"totp","code":%q}`, code)
	req1, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		ts.URL+"/api/v1/auth/mfa/verify", bytes.NewBufferString(verifyBody))
	req1.Header.Set("Content-Type", "application/json")
	req1.AddCookie(requestCookie("mfa_pending_token", pt1))
	resp1, err := ts.Client().Do(req1) //nolint:gosec
	if err != nil {
		t.Fatalf("first verify: %v", err)
	}
	resp1.Body.Close() //nolint:errcheck,gosec
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("first verify: got %d, want 200", resp1.StatusCode)
	}

	// Second verify with same code — should fail (replay).
	loginResp2 := doLogin(t, ctx, ts, "replay@example.com", "test-password-1234")
	pt2 := cookieValue(loginResp2, "mfa_pending_token")
	loginResp2.Body.Close() //nolint:errcheck,gosec

	req2, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		ts.URL+"/api/v1/auth/mfa/verify", bytes.NewBufferString(verifyBody))
	req2.Header.Set("Content-Type", "application/json")
	req2.AddCookie(requestCookie("mfa_pending_token", pt2))
	resp2, err := ts.Client().Do(req2) //nolint:gosec
	if err != nil {
		t.Fatalf("second verify: %v", err)
	}
	resp2.Body.Close() //nolint:errcheck,gosec
	if resp2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replay: got %d, want 401", resp2.StatusCode)
	}
}

func TestMFAVerifyTokenVersionMismatch(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	reg := doRegister(t, ctx, ts, "tvmismatch@example.com", "test-password-1234")
	userID, _ := uuid.Parse(reg.UserID)
	secret := enrollTOTP(t, ctx, srv, userID)

	loginResp := doLogin(t, ctx, ts, "tvmismatch@example.com", "test-password-1234")
	pendingToken := cookieValue(loginResp, "mfa_pending_token")
	loginResp.Body.Close() //nolint:errcheck,gosec

	// Increment token_version (simulating admin action).
	if _, err := srv.store.IncrementTokenVersion(ctx, userID); err != nil {
		t.Fatalf("increment token version: %v", err)
	}

	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatalf("generate TOTP: %v", err)
	}

	verifyBody := fmt.Sprintf(`{"method":"totp","code":%q}`, code)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		ts.URL+"/api/v1/auth/mfa/verify", bytes.NewBufferString(verifyBody))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(requestCookie("mfa_pending_token", pendingToken))
	resp, err := ts.Client().Do(req) //nolint:gosec
	if err != nil {
		t.Fatalf("verify request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("tv mismatch: got %d, want 401", resp.StatusCode)
	}
}

func TestMFAVerifyWithRemainingPending(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	reg := doRegister(t, ctx, ts, "remaining@example.com", "test-password-1234")
	userID, _ := uuid.Parse(reg.UserID)
	secret := enrollTOTP(t, ctx, srv, userID)

	// Set force_password_reset so pending has two items.
	if _, err := db.AdminForcePasswordReset(ctx, userID); err != nil {
		t.Fatalf("force password reset: %v", err)
	}

	loginResp := doLogin(t, ctx, ts, "remaining@example.com", "test-password-1234")
	pendingToken := cookieValue(loginResp, "mfa_pending_token")
	loginResp.Body.Close() //nolint:errcheck,gosec

	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatalf("generate TOTP: %v", err)
	}

	// Verify MFA — should leave password_reset pending.
	verifyBody := fmt.Sprintf(`{"method":"totp","code":%q}`, code)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		ts.URL+"/api/v1/auth/mfa/verify", bytes.NewBufferString(verifyBody))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(requestCookie("mfa_pending_token", pendingToken))
	resp, err := ts.Client().Do(req) //nolint:gosec
	if err != nil {
		t.Fatalf("verify request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("verify remaining: got %d, want 200", resp.StatusCode)
	}

	var body struct {
		Pending []string `json:"pending"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(body.Pending) != 1 || body.Pending[0] != "password_reset" {
		t.Errorf("expected pending=[password_reset], got %v", body.Pending)
	}
	// Should NOT have access_token yet.
	if cookieValue(resp, "access_token") != "" {
		t.Error("access_token should NOT be set when password_reset is still pending")
	}
}

// ── TOTP Enrollment tests ─────────────────────────────────────────────────

// authedCookies returns an access_token cookie from a login response (no MFA).
func authedCookies(t *testing.T, resp *http.Response) []*http.Cookie {
	t.Helper()
	for _, c := range resp.Cookies() {
		if c.Name == "access_token" {
			return []*http.Cookie{c}
		}
	}
	t.Fatal("no access_token cookie in login response")
	return nil
}

// authedRequest creates an HTTP request with access token cookies and the
// X-Requested-By CSRF header (required for state-changing cookie-authed requests).
func authedRequest(t *testing.T, ctx context.Context, method, url string, body string, cookies []*http.Cookie) *http.Request {
	t.Helper()
	var req *http.Request
	if body != "" {
		req, _ = http.NewRequestWithContext(ctx, method, url, bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req, _ = http.NewRequestWithContext(ctx, method, url, nil)
	}
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	return req
}

func TestTOTPSetup(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newMFAServer(t, db)

	doRegister(t, ctx, ts, "totp-setup@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "totp-setup@example.com", "test-password-1234")
	cookies := authedCookies(t, loginResp)
	loginResp.Body.Close() //nolint:errcheck,gosec

	req := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/totp/setup", addMethodBody, cookies)
	resp, err := ts.Client().Do(req) //nolint:gosec
	if err != nil {
		t.Fatalf("setup request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("totp setup: got %d, want 200", resp.StatusCode)
	}

	var body struct {
		QRCodeURI string `json:"qr_code_uri"`
		Secret    string `json:"secret"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode setup response: %v", err)
	}
	if body.QRCodeURI == "" {
		t.Error("qr_code_uri is empty")
	}
	if body.Secret == "" {
		t.Error("secret is empty")
	}
	if cookieValue(resp, "mfa_enroll_token") == "" {
		t.Error("mfa_enroll_token cookie not set")
	}
}

func TestTOTPConfirm(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newMFAServer(t, db)

	doRegister(t, ctx, ts, "totp-confirm@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "totp-confirm@example.com", "test-password-1234")
	cookies := authedCookies(t, loginResp)
	loginResp.Body.Close() //nolint:errcheck,gosec

	// Call setup to get enrollment token.
	setupReq := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/totp/setup", addMethodBody, cookies)
	setupResp, err := ts.Client().Do(setupReq) //nolint:gosec
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	var setupBody struct {
		Secret string `json:"secret"`
	}
	if err := json.NewDecoder(setupResp.Body).Decode(&setupBody); err != nil {
		t.Fatalf("decode setup: %v", err)
	}
	enrollToken := cookieValue(setupResp, "mfa_enroll_token")
	setupResp.Body.Close() //nolint:errcheck,gosec

	// Generate valid TOTP code.
	code, err := totp.GenerateCode(setupBody.Secret, time.Now())
	if err != nil {
		t.Fatalf("generate TOTP: %v", err)
	}

	// Confirm enrollment.
	confirmBody := fmt.Sprintf(`{"code":%q}`, code)
	confirmCookies := append(cookies, requestCookie("mfa_enroll_token", enrollToken))
	confirmReq := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/totp/confirm", confirmBody, confirmCookies)
	confirmResp, err := ts.Client().Do(confirmReq) //nolint:gosec
	if err != nil {
		t.Fatalf("confirm: %v", err)
	}
	defer confirmResp.Body.Close() //nolint:errcheck,gosec

	if confirmResp.StatusCode != http.StatusOK {
		t.Fatalf("totp confirm: got %d, want 200", confirmResp.StatusCode)
	}

	var confirmOut struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	if err := json.NewDecoder(confirmResp.Body).Decode(&confirmOut); err != nil {
		t.Fatalf("decode confirm: %v", err)
	}
	if len(confirmOut.RecoveryCodes) != 10 {
		t.Errorf("expected 10 recovery codes, got %d", len(confirmOut.RecoveryCodes))
	}
}

func TestTOTPConfirmWrongCode(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newMFAServer(t, db)

	doRegister(t, ctx, ts, "totp-wrong@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "totp-wrong@example.com", "test-password-1234")
	cookies := authedCookies(t, loginResp)
	loginResp.Body.Close() //nolint:errcheck,gosec

	// Call setup.
	setupReq := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/totp/setup", addMethodBody, cookies)
	setupResp, err := ts.Client().Do(setupReq) //nolint:gosec
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	enrollToken := cookieValue(setupResp, "mfa_enroll_token")
	setupResp.Body.Close() //nolint:errcheck,gosec

	// Confirm with wrong code.
	confirmCookies := append(cookies, requestCookie("mfa_enroll_token", enrollToken))
	confirmReq := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/totp/confirm", `{"code":"000000"}`, confirmCookies)
	confirmResp, err := ts.Client().Do(confirmReq) //nolint:gosec
	if err != nil {
		t.Fatalf("confirm: %v", err)
	}
	defer confirmResp.Body.Close() //nolint:errcheck,gosec

	if confirmResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong code: got %d, want 401", confirmResp.StatusCode)
	}
}

// TestTOTPConfirmWrongLengthCode submits a code that satisfies the request
// schema's six-character limit and is shorter once surrounding space is trimmed.
func TestTOTPConfirmWrongLengthCode(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newMFAServer(t, db)

	doRegister(t, ctx, ts, "totp-short@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "totp-short@example.com", "test-password-1234")
	cookies := authedCookies(t, loginResp)
	loginResp.Body.Close() //nolint:errcheck,gosec

	setupReq := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/totp/setup", addMethodBody, cookies)
	setupResp, err := ts.Client().Do(setupReq) //nolint:gosec
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	enrollToken := cookieValue(setupResp, "mfa_enroll_token")
	setupResp.Body.Close() //nolint:errcheck,gosec

	confirmCookies := append(cookies, requestCookie("mfa_enroll_token", enrollToken))
	confirmReq := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/totp/confirm", `{"code":"12345 "}`, confirmCookies)
	confirmResp, err := ts.Client().Do(confirmReq) //nolint:gosec
	if err != nil {
		t.Fatalf("confirm: %v", err)
	}
	defer confirmResp.Body.Close() //nolint:errcheck,gosec

	if confirmResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong-length code: got %d, want 401", confirmResp.StatusCode)
	}
}

func TestTOTPConfirmWithoutSetup(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newMFAServer(t, db)

	doRegister(t, ctx, ts, "totp-nosetup@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "totp-nosetup@example.com", "test-password-1234")
	cookies := authedCookies(t, loginResp)
	loginResp.Body.Close() //nolint:errcheck,gosec

	// Confirm without enrollment cookie.
	confirmReq := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/totp/confirm", `{"code":"123456"}`, cookies)
	confirmResp, err := ts.Client().Do(confirmReq) //nolint:gosec
	if err != nil {
		t.Fatalf("confirm: %v", err)
	}
	defer confirmResp.Body.Close() //nolint:errcheck,gosec

	if confirmResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no setup: got %d, want 401", confirmResp.StatusCode)
	}
}

func TestTOTPDoubleEnrollment(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	reg := doRegister(t, ctx, ts, "totp-double@example.com", "test-password-1234")
	userID, _ := uuid.Parse(reg.UserID)
	enrollTOTP(t, ctx, srv, userID) // Already enrolled.

	loginResp := doLogin(t, ctx, ts, "totp-double@example.com", "test-password-1234")
	// This user has MFA, so login returns pending token. We need access token instead.
	loginResp.Body.Close() //nolint:errcheck,gosec

	// Use a fresh login without MFA to get access token — actually, can't.
	// The user has MFA so they get a pending token. For this test, we can
	// do the full MFA verify flow to get the access token.
	pt := cookieValue(loginResp, "mfa_pending_token")
	code, err := totp.GenerateCode("JBSWY3DPEHPK3PXP", time.Now())
	if err != nil {
		t.Fatalf("generate TOTP: %v", err)
	}
	verifyBody := fmt.Sprintf(`{"method":"totp","code":%q}`, code)
	verifyReq, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		ts.URL+"/api/v1/auth/mfa/verify", bytes.NewBufferString(verifyBody))
	verifyReq.Header.Set("Content-Type", "application/json")
	verifyReq.AddCookie(requestCookie("mfa_pending_token", pt))
	verifyResp, err := ts.Client().Do(verifyReq) //nolint:gosec
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	cookies := authedCookies(t, verifyResp)
	verifyResp.Body.Close() //nolint:errcheck,gosec

	// Now try to set up TOTP again — should get 409.
	setupReq := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/totp/setup", addMethodBody, cookies)
	setupResp, err := ts.Client().Do(setupReq) //nolint:gosec
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	defer setupResp.Body.Close() //nolint:errcheck,gosec

	if setupResp.StatusCode != http.StatusConflict {
		t.Fatalf("double enrollment: got %d, want 409", setupResp.StatusCode)
	}
}

func TestTOTPConfirmDecryptsWithPreviousKey(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	// Use the standard old key for setup.
	oldKeyHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" // 64 hex chars = 32 bytes
	srv, ts := newMFAServer(t, db)                                                  // uses oldKeyHex as SSOEncryptionKey

	doRegister(t, ctx, ts, "totp-rotate@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "totp-rotate@example.com", "test-password-1234")
	cookies := authedCookies(t, loginResp)
	loginResp.Body.Close() //nolint:errcheck,gosec

	// Call setup — enrollment token's SecretEnc is encrypted with oldKey.
	setupReq := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/totp/setup", addMethodBody, cookies)
	setupResp, err := ts.Client().Do(setupReq) //nolint:gosec
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	var setupBody struct {
		Secret string `json:"secret"`
	}
	if err := json.NewDecoder(setupResp.Body).Decode(&setupBody); err != nil {
		t.Fatalf("decode setup: %v", err)
	}
	enrollToken := cookieValue(setupResp, "mfa_enroll_token")
	setupResp.Body.Close() //nolint:errcheck,gosec

	// Rotate keys: new current key, previous = old key.
	newKeyHex := "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	srv.cfg.SSOEncryptionKey = newKeyHex
	srv.cfg.SSOEncryptionKeyPrevious = oldKeyHex

	// Generate valid TOTP code from the plaintext secret.
	code, err := totp.GenerateCode(setupBody.Secret, time.Now())
	if err != nil {
		t.Fatalf("generate TOTP: %v", err)
	}

	// Confirm enrollment — must decrypt with fallback to previous key.
	confirmBody := fmt.Sprintf(`{"code":%q}`, code)
	confirmCookies := append(cookies, requestCookie("mfa_enroll_token", enrollToken))
	confirmReq := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/totp/confirm", confirmBody, confirmCookies)
	confirmResp, err := ts.Client().Do(confirmReq) //nolint:gosec
	if err != nil {
		t.Fatalf("confirm: %v", err)
	}
	defer confirmResp.Body.Close() //nolint:errcheck,gosec

	if confirmResp.StatusCode != http.StatusOK {
		body, _ := json.Marshal(confirmResp.Status)
		t.Fatalf("totp confirm after key rotation: got %d (%s), want 200", confirmResp.StatusCode, string(body))
	}

	var confirmOut struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	if err := json.NewDecoder(confirmResp.Body).Decode(&confirmOut); err != nil {
		t.Fatalf("decode confirm: %v", err)
	}
	if len(confirmOut.RecoveryCodes) != 10 {
		t.Errorf("expected 10 recovery codes, got %d", len(confirmOut.RecoveryCodes))
	}
}

// ── Email OTP Enrollment tests ────────────────────────────────────────────

func TestEmailOTPSetup(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)
	useSharedSMTP(t, srv)

	doRegister(t, ctx, ts, "email-setup@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "email-setup@example.com", "test-password-1234")
	cookies := authedCookies(t, loginResp)
	loginResp.Body.Close() //nolint:errcheck,gosec

	req := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/email-otp/setup", addMethodBody, cookies)
	resp, err := ts.Client().Do(req) //nolint:gosec
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("email otp setup: got %d, want 200", resp.StatusCode)
	}
}

func TestEnrollmentCookie_Path(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newMFAServer(t, db)

	doRegister(t, ctx, ts, "cookie-path@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "cookie-path@example.com", "test-password-1234")
	cookies := authedCookies(t, loginResp)
	loginResp.Body.Close() //nolint:errcheck,gosec

	req := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/totp/setup", addMethodBody, cookies)
	resp, err := ts.Client().Do(req) //nolint:gosec
	if err != nil {
		t.Fatalf("setup request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("totp setup: got %d, want 200", resp.StatusCode)
	}

	// The mfa_enroll_token cookie must have path /api/v1/auth/mfa.
	var enrollCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == "mfa_enroll_token" {
			enrollCookie = c
			break
		}
	}
	if enrollCookie == nil {
		t.Fatal("mfa_enroll_token cookie not set")
	}
	if enrollCookie.Path != "/api/v1/auth/mfa" {
		t.Errorf("enrollment cookie path: got %q, want %q", enrollCookie.Path, "/api/v1/auth/mfa")
	}
}

func TestEmailOTPSetup_ReissuesPendingTokenTTL(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)
	useSharedSMTP(t, srv)

	reg := doRegister(t, ctx, ts, "email-reissue@example.com", "test-password-1234")
	userID, err := uuid.Parse(reg.UserID)
	if err != nil {
		t.Fatalf("parse user ID: %v", err)
	}

	// Create a pending token with mfa_enrollment_required.
	pendingToken, err := auth.IssuePendingToken(
		srv.jwtSecret(),
		userID,
		1,
		[]string{"mfa_enrollment_required"},
		nil,
		nil,
		5*time.Minute,
	)
	if err != nil {
		t.Fatalf("issue pending token: %v", err)
	}

	cookies := []*http.Cookie{requestCookie("mfa_pending_token", pendingToken)}
	req := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/email-otp/setup", "", cookies)
	resp, err := ts.Client().Do(req) //nolint:gosec
	if err != nil {
		t.Fatalf("setup request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("email otp setup: got %d, want 200", resp.StatusCode)
	}

	// The response should include a reissued mfa_pending_token cookie with fresh TTL.
	reissuedPT := cookieValue(resp, "mfa_pending_token")
	if reissuedPT == "" {
		t.Fatal("mfa_pending_token cookie not reissued in email OTP setup response")
	}
}

func TestEmailOTPConfirm(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)
	useSharedSMTP(t, srv)

	reg := doRegister(t, ctx, ts, "email-confirm@example.com", "test-password-1234")
	userID, _ := uuid.Parse(reg.UserID)
	loginResp := doLogin(t, ctx, ts, "email-confirm@example.com", "test-password-1234")
	cookies := authedCookies(t, loginResp)
	loginResp.Body.Close() //nolint:errcheck,gosec

	// Call setup (this creates an OTP challenge in DB).
	setupReq := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/email-otp/setup", addMethodBody, cookies)
	setupResp, err := ts.Client().Do(setupReq) //nolint:gosec
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	setupResp.Body.Close() //nolint:errcheck,gosec

	// Look up the challenge hash from DB to get the code.
	// Since we can't easily extract the code, create one directly.
	code := "654321"
	codeHash := sha256Hex(code)
	expiresAt := time.Now().Add(10 * time.Minute)
	if err := srv.store.CreateEmailOTPChallenge(ctx, userID, codeHash, expiresAt, 5); err != nil {
		t.Fatalf("create challenge: %v", err)
	}

	// Confirm.
	confirmBody := fmt.Sprintf(`{"code":%q}`, code)
	confirmReq := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/email-otp/confirm", confirmBody, cookies)
	confirmResp, err := ts.Client().Do(confirmReq) //nolint:gosec
	if err != nil {
		t.Fatalf("confirm: %v", err)
	}
	defer confirmResp.Body.Close() //nolint:errcheck,gosec

	if confirmResp.StatusCode != http.StatusOK {
		t.Fatalf("email otp confirm: got %d, want 200", confirmResp.StatusCode)
	}

	var confirmOut struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	if err := json.NewDecoder(confirmResp.Body).Decode(&confirmOut); err != nil {
		t.Fatalf("decode confirm: %v", err)
	}
	if len(confirmOut.RecoveryCodes) != 10 {
		t.Errorf("expected 10 recovery codes, got %d", len(confirmOut.RecoveryCodes))
	}
}

func TestEmailOTPAlreadyEnrolled(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	reg := doRegister(t, ctx, ts, "email-dup@example.com", "test-password-1234")
	userID, _ := uuid.Parse(reg.UserID)
	enrollEmailOTP(t, ctx, srv, userID)

	loginResp := doLogin(t, ctx, ts, "email-dup@example.com", "test-password-1234")
	// This user has MFA enrolled, so login gives pending token.
	// Verify to get access token.
	pt := cookieValue(loginResp, "mfa_pending_token")
	loginResp.Body.Close() //nolint:errcheck,gosec

	// Create a challenge and verify email OTP to get access token.
	otpCode := "111222"
	codeHash := sha256Hex(otpCode)
	if err := srv.store.CreateEmailOTPChallenge(ctx, userID, codeHash, time.Now().Add(10*time.Minute), 5); err != nil {
		t.Fatalf("create challenge: %v", err)
	}
	verifyBody := fmt.Sprintf(`{"method":"email_otp","code":%q}`, otpCode)
	verifyReq, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		ts.URL+"/api/v1/auth/mfa/verify", bytes.NewBufferString(verifyBody))
	verifyReq.Header.Set("Content-Type", "application/json")
	verifyReq.AddCookie(requestCookie("mfa_pending_token", pt))
	verifyResp, err := ts.Client().Do(verifyReq) //nolint:gosec
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	cookies := authedCookies(t, verifyResp)
	verifyResp.Body.Close() //nolint:errcheck,gosec

	// Try to set up email OTP again — should get 409.
	setupReq := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/email-otp/setup", addMethodBody, cookies)
	setupResp, err := ts.Client().Do(setupReq) //nolint:gosec
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	defer setupResp.Body.Close() //nolint:errcheck,gosec

	if setupResp.StatusCode != http.StatusConflict {
		t.Fatalf("already enrolled: got %d, want 409", setupResp.StatusCode)
	}
}

// ── MFA Management tests ─────────────────────────────────────────────────

// fullTOTPLogin does register → login → MFA verify → returns access token cookies.
func fullTOTPLogin(t *testing.T, ctx context.Context, srv *Server, ts *httptest.Server, email, password string) (uuid.UUID, []*http.Cookie) {
	t.Helper()
	reg := doRegister(t, ctx, ts, email, password)
	userID, _ := uuid.Parse(reg.UserID)
	secret := enrollTOTP(t, ctx, srv, userID)

	loginResp := doLogin(t, ctx, ts, email, password)
	pt := cookieValue(loginResp, "mfa_pending_token")
	loginResp.Body.Close() //nolint:errcheck,gosec

	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatalf("generate TOTP: %v", err)
	}
	verifyBody := fmt.Sprintf(`{"method":"totp","code":%q}`, code)
	verifyReq, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		ts.URL+"/api/v1/auth/mfa/verify", bytes.NewBufferString(verifyBody))
	verifyReq.Header.Set("Content-Type", "application/json")
	verifyReq.AddCookie(requestCookie("mfa_pending_token", pt))
	verifyResp, err := ts.Client().Do(verifyReq) //nolint:gosec
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	cookies := authedCookies(t, verifyResp)
	verifyResp.Body.Close() //nolint:errcheck,gosec
	return userID, cookies
}

func TestMFAMethodsList(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	_, cookies := fullTOTPLogin(t, ctx, srv, ts, "methods-list@example.com", "test-password-1234")

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet,
		ts.URL+"/api/v1/auth/mfa/methods", nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err := ts.Client().Do(req) //nolint:gosec
	if err != nil {
		t.Fatalf("methods list: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("methods list: got %d, want 200", resp.StatusCode)
	}

	var body struct {
		Methods                []struct{ Method string } `json:"methods"`
		RecoveryCodesRemaining int                       `json:"recovery_codes_remaining"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(body.Methods) != 1 || body.Methods[0].Method != "totp" {
		t.Errorf("expected [totp], got %v", body.Methods)
	}
}

func TestMFAMethodsListEmpty(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newMFAServer(t, db)

	doRegister(t, ctx, ts, "methods-empty@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "methods-empty@example.com", "test-password-1234")
	cookies := authedCookies(t, loginResp)
	loginResp.Body.Close() //nolint:errcheck,gosec

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet,
		ts.URL+"/api/v1/auth/mfa/methods", nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err := ts.Client().Do(req) //nolint:gosec
	if err != nil {
		t.Fatalf("methods list: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("methods list: got %d, want 200", resp.StatusCode)
	}

	var body struct {
		Methods  []struct{ Method string } `json:"methods"`
		Required bool                      `json:"required"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(body.Methods) != 0 {
		t.Errorf("expected empty methods, got %v", body.Methods)
	}
	if body.Required {
		t.Error("expected required=false")
	}
}

func TestMFAMethods_RequiredReasons_StructuredFormat(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newMFAServer(t, db)

	reg := doRegister(t, ctx, ts, "reasons@example.com", "test-password-1234")
	orgID, _ := uuid.Parse(reg.OrgID)

	// Login first (before MFA mandate) to get access token.
	loginResp := doLogin(t, ctx, ts, "reasons@example.com", "test-password-1234")
	cookies := authedCookies(t, loginResp)
	loginResp.Body.Close() //nolint:errcheck,gosec

	// Set org-level MFA mandate AFTER login so the access token is valid.
	if _, err := db.Pool().Exec(ctx, "UPDATE organizations SET mfa_required_all = true WHERE id = $1", orgID); err != nil {
		t.Fatalf("set mfa_required_all: %v", err)
	}

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet,
		ts.URL+"/api/v1/auth/mfa/methods", nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err := ts.Client().Do(req) //nolint:gosec
	if err != nil {
		t.Fatalf("methods list: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("methods list: got %d, want 200", resp.StatusCode)
	}

	var body struct {
		Required        bool `json:"required"`
		RequiredReasons []struct {
			Source  string `json:"source"`
			OrgName string `json:"org_name"`
		} `json:"required_reasons"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}

	if !body.Required {
		t.Fatal("expected required=true")
	}
	if len(body.RequiredReasons) != 1 {
		t.Fatalf("expected 1 required_reason, got %d: %v", len(body.RequiredReasons), body.RequiredReasons)
	}
	if body.RequiredReasons[0].Source != "org_policy" {
		t.Errorf("expected source=org_policy, got %q", body.RequiredReasons[0].Source)
	}
	if body.RequiredReasons[0].OrgName != "reasons's Organization" {
		t.Errorf("expected org_name=%q, got %q", "reasons's Organization", body.RequiredReasons[0].OrgName)
	}
}

func TestMFARemoveMethod(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	userID, cookies := fullTOTPLogin(t, ctx, srv, ts, "mfa-remove@example.com", "test-password-1234")
	// Also enroll email OTP so TOTP isn't the last method.
	enrollEmailOTP(t, ctx, srv, userID)

	// Remove TOTP.
	req := authedRequest(t, ctx, http.MethodDelete, ts.URL+"/api/v1/auth/mfa/methods/totp", `{"current_password":"test-password-1234"}`, cookies)
	resp, err := ts.Client().Do(req) //nolint:gosec
	if err != nil {
		t.Fatalf("remove: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("remove TOTP: got %d, want 204", resp.StatusCode)
	}
}

func TestMFARemoveLastMethodBlocked(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	reg := doRegister(t, ctx, ts, "remove-blocked@example.com", "test-password-1234")
	orgID, _ := uuid.Parse(reg.OrgID)
	// Set org-level MFA mandate.
	if _, err := db.Pool().Exec(ctx, "UPDATE organizations SET mfa_required_all = true WHERE id = $1", orgID); err != nil {
		t.Fatalf("set mfa_required_all: %v", err)
	}

	userID, _ := uuid.Parse(reg.UserID)
	secret := enrollTOTP(t, ctx, srv, userID)

	loginResp := doLogin(t, ctx, ts, "remove-blocked@example.com", "test-password-1234")
	pt := cookieValue(loginResp, "mfa_pending_token")
	loginResp.Body.Close() //nolint:errcheck,gosec

	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatalf("generate TOTP: %v", err)
	}
	verifyBody := fmt.Sprintf(`{"method":"totp","code":%q}`, code)
	verifyReq, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		ts.URL+"/api/v1/auth/mfa/verify", bytes.NewBufferString(verifyBody))
	verifyReq.Header.Set("Content-Type", "application/json")
	verifyReq.AddCookie(requestCookie("mfa_pending_token", pt))
	verifyResp, err := ts.Client().Do(verifyReq) //nolint:gosec
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	cookies := authedCookies(t, verifyResp)
	verifyResp.Body.Close() //nolint:errcheck,gosec

	// Try to remove the last (only) method — should be blocked.
	removeReq := authedRequest(t, ctx, http.MethodDelete, ts.URL+"/api/v1/auth/mfa/methods/totp", `{"current_password":"test-password-1234"}`, cookies)
	removeResp, err := ts.Client().Do(removeReq) //nolint:gosec
	if err != nil {
		t.Fatalf("remove: %v", err)
	}
	defer removeResp.Body.Close() //nolint:errcheck,gosec

	if removeResp.StatusCode != http.StatusForbidden {
		t.Fatalf("remove last method (mandated): got %d, want 403", removeResp.StatusCode)
	}
}

func TestMFARemoveWrongPassword(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	_, cookies := fullTOTPLogin(t, ctx, srv, ts, "remove-wrong-pw@example.com", "test-password-1234")

	req := authedRequest(t, ctx, http.MethodDelete, ts.URL+"/api/v1/auth/mfa/methods/totp", `{"current_password":"wrong-password"}`, cookies)
	resp, err := ts.Client().Do(req) //nolint:gosec
	if err != nil {
		t.Fatalf("remove: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong password: got %d, want 401", resp.StatusCode)
	}
}

// ── Recovery Code Regeneration tests ──────────────────────────────────────

func TestRecoveryCodeRegenerate(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	_, cookies := fullTOTPLogin(t, ctx, srv, ts, "regen@example.com", "test-password-1234")

	req := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/recovery-codes/regenerate", `{"current_password":"test-password-1234"}`, cookies)
	resp, err := ts.Client().Do(req) //nolint:gosec
	if err != nil {
		t.Fatalf("regen: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("regen: got %d, want 200", resp.StatusCode)
	}

	var body struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(body.RecoveryCodes) != 10 {
		t.Errorf("expected 10 recovery codes, got %d", len(body.RecoveryCodes))
	}
}

func TestRecoveryCodeRegenerateNoMFA(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newMFAServer(t, db)

	doRegister(t, ctx, ts, "regen-nomfa@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "regen-nomfa@example.com", "test-password-1234")
	cookies := authedCookies(t, loginResp)
	loginResp.Body.Close() //nolint:errcheck,gosec

	req := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/recovery-codes/regenerate", `{"current_password":"test-password-1234"}`, cookies)
	resp, err := ts.Client().Do(req) //nolint:gosec
	if err != nil {
		t.Fatalf("regen: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("regen no MFA: got %d, want 409", resp.StatusCode)
	}
}

func TestRecoveryCodeRegenerateWrongPassword(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	_, cookies := fullTOTPLogin(t, ctx, srv, ts, "regen-wrong@example.com", "test-password-1234")

	req := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/recovery-codes/regenerate", `{"current_password":"wrong-password"}`, cookies)
	resp, err := ts.Client().Do(req) //nolint:gosec
	if err != nil {
		t.Fatalf("regen: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("regen wrong password: got %d, want 401", resp.StatusCode)
	}
}

// ── Remember-device tests ─────────────────────────────────────────────────

func TestRememberDeviceFlow(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	email, password := "remember-dev@example.com", "test-password-1234"
	reg := doRegister(t, ctx, ts, email, password)
	userID := uuid.MustParse(reg.UserID)
	secret := enrollTOTP(t, ctx, srv, userID)

	// 1. Login → MFA challenge → verify with remember_device=true.
	loginResp := doLogin(t, ctx, ts, email, password)
	pt := cookieValue(loginResp, "mfa_pending_token")
	loginResp.Body.Close() //nolint:errcheck,gosec

	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatalf("generate TOTP: %v", err)
	}
	verifyBody := fmt.Sprintf(`{"method":"totp","code":%q,"remember_device":true}`, code)
	verifyReq, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		ts.URL+"/api/v1/auth/mfa/verify", bytes.NewBufferString(verifyBody))
	verifyReq.Header.Set("Content-Type", "application/json")
	verifyReq.AddCookie(requestCookie("mfa_pending_token", pt))
	verifyResp, err := ts.Client().Do(verifyReq) //nolint:gosec
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	defer verifyResp.Body.Close() //nolint:errcheck,gosec

	if verifyResp.StatusCode != http.StatusOK {
		t.Fatalf("verify: got %d, want 200", verifyResp.StatusCode)
	}

	// 2. Extract the mfa_device_token cookie.
	deviceToken := cookieValue(verifyResp, "mfa_device_token")
	if deviceToken == "" {
		t.Fatal("expected mfa_device_token cookie from verify with remember_device=true")
	}

	// 3. Login again with device token — expect NO MFA challenge (direct access token).
	loginBody := fmt.Sprintf(`{"email":%q,"password":%q}`, email, password)
	loginReq, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		ts.URL+"/api/v1/auth/login", bytes.NewBufferString(loginBody))
	loginReq.Header.Set("Content-Type", "application/json")
	loginReq.AddCookie(requestCookie("mfa_device_token", deviceToken))
	loginResp2, err := ts.Client().Do(loginReq) //nolint:gosec
	if err != nil {
		t.Fatalf("second login: %v", err)
	}
	defer loginResp2.Body.Close() //nolint:errcheck,gosec

	if loginResp2.StatusCode != http.StatusOK {
		t.Fatalf("second login: got %d, want 200", loginResp2.StatusCode)
	}

	// Should get access_token directly (no pending token).
	accessToken := cookieValue(loginResp2, "access_token")
	if accessToken == "" {
		t.Error("expected access_token cookie from login with valid device token (MFA bypass)")
	}
	pendingToken := cookieValue(loginResp2, "mfa_pending_token")
	if pendingToken != "" {
		t.Error("should not get mfa_pending_token when device token is valid")
	}
}

func TestRememberDeviceOrgDisallowed(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	email, password := "no-remember@example.com", "test-password-1234"
	reg := doRegister(t, ctx, ts, email, password)
	userID := uuid.MustParse(reg.UserID)
	orgID := uuid.MustParse(reg.OrgID)
	secret := enrollTOTP(t, ctx, srv, userID)

	// Disable remember-device for the org.
	if _, _, err := srv.store.UpdateOrgMFASettings(ctx, orgID, testutil.SetMFASettings(false, false, 30)); err != nil {
		t.Fatalf("update org settings: %v", err)
	}

	// Login → MFA challenge → verify with remember_device=true.
	loginResp := doLogin(t, ctx, ts, email, password)
	pt := cookieValue(loginResp, "mfa_pending_token")
	loginResp.Body.Close() //nolint:errcheck,gosec

	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatalf("generate TOTP: %v", err)
	}
	verifyBody := fmt.Sprintf(`{"method":"totp","code":%q,"remember_device":true}`, code)
	verifyReq, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		ts.URL+"/api/v1/auth/mfa/verify", bytes.NewBufferString(verifyBody))
	verifyReq.Header.Set("Content-Type", "application/json")
	verifyReq.AddCookie(requestCookie("mfa_pending_token", pt))
	verifyResp, err := ts.Client().Do(verifyReq) //nolint:gosec
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	defer verifyResp.Body.Close() //nolint:errcheck,gosec

	if verifyResp.StatusCode != http.StatusOK {
		t.Fatalf("verify: got %d, want 200", verifyResp.StatusCode)
	}

	// No device token should be issued.
	deviceToken := cookieValue(verifyResp, "mfa_device_token")
	if deviceToken != "" {
		t.Error("should not get mfa_device_token when org disallows remember-device")
	}
}

// loginWithDeviceToken signs in with a password and a remember-device cookie.
// Caller must close resp.Body.
func loginWithDeviceToken(t *testing.T, ctx context.Context, ts *httptest.Server, email, password, deviceToken string) *http.Response {
	t.Helper()
	body := fmt.Sprintf(`{"email":%q,"password":%q}`, email, password)
	req := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/login", body,
		[]*http.Cookie{requestCookie("mfa_device_token", deviceToken)})
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("login with device token: %v", err)
	}
	return resp
}

// requireMFAChallengePending fails the test unless the sign-in waits for an MFA code.
func requireMFAChallengePending(t *testing.T, resp *http.Response) {
	t.Helper()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login: got %d, want 200", resp.StatusCode)
	}
	if cookieValue(resp, "access_token") != "" {
		t.Error("login set an access_token cookie, want the MFA challenge first")
	}
	if cookieValue(resp, "mfa_pending_token") == "" {
		t.Error("login set no mfa_pending_token cookie, want the MFA challenge pending")
	}
}

// An org that stops allowing remembered devices ends the ones already remembered.
func TestRememberDevice_OrgDisallowsAfterIssue(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts, ew := newMFAServerWithEvents(t, db)

	const email, password = "remember-then-disallow@example.com", "test-password-1234"
	reg := doRegister(t, ctx, ts, email, password)
	userID, orgID := uuid.MustParse(reg.UserID), uuid.MustParse(reg.OrgID)
	enrollTOTP(t, ctx, srv, userID)
	const deviceToken = "device-token-issued-while-allowed" //nolint:gosec // G101: test token
	if err := db.CreateRememberDeviceToken(ctx, userID, 1, sha256Hex(deviceToken), time.Now().Add(30*24*time.Hour)); err != nil {
		t.Fatalf("CreateRememberDeviceToken: %v", err)
	}
	if _, _, err := db.UpdateOrgMFASettings(ctx, orgID, testutil.SetMFASettings(false, false, 30)); err != nil {
		t.Fatalf("UpdateOrgMFASettings: %v", err)
	}

	resp := loginWithDeviceToken(t, ctx, ts, email, password, deviceToken)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	requireMFAChallengePending(t, resp)
	if events := flushAndQueryEvents(t, ew, db, secure.EventMFARememberDeviceUsed); len(events) != 0 {
		t.Errorf("%s events = %v, want none", secure.EventMFARememberDeviceUsed, events)
	}
}

// A remember-device policy that cannot be read requires the MFA challenge. Not
// parallel: it replaces the default logger to check the warning the handler logs.
func TestRememberDevice_UnreadablePolicyRequiresMFA(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	const email, password = "remember-unreadable@example.com", "test-password-1234"
	reg := doRegister(t, ctx, ts, email, password)
	userID := uuid.MustParse(reg.UserID)
	enrollTOTP(t, ctx, srv, userID)
	const deviceToken = "device-token-unreadable-policy" //nolint:gosec // G101: test token
	if err := db.CreateRememberDeviceToken(ctx, userID, 1, sha256Hex(deviceToken), time.Now().Add(30*24*time.Hour)); err != nil {
		t.Fatalf("CreateRememberDeviceToken: %v", err)
	}
	if _, err := db.DB().ExecContext(ctx,
		"ALTER TABLE organizations RENAME COLUMN mfa_remember_device_days TO test_hidden_days"); err != nil {
		t.Fatalf("hide policy column: %v", err)
	}

	resp := loginWithDeviceToken(t, ctx, ts, email, password, deviceToken)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	requireMFAChallengePending(t, resp)

	records := logRecordsWithPrefix(t, logs, "sign-in: check device token")
	if len(records) != 1 || records[0]["level"] != "WARN" ||
		!strings.Contains(fmt.Sprint(records[0]["error"]), "mfa_remember_device_days") {
		t.Errorf("log records = %v, want one warning naming the unreadable policy", records)
	}
}

func TestRememberDeviceInvalidatedOnPasswordChange(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	email, password := "dev-pw-change@example.com", "test-password-1234" //nolint:gosec // G101: test credentials
	reg := doRegister(t, ctx, ts, email, password)
	userID := uuid.MustParse(reg.UserID)

	// Create a device token directly in the DB.
	tokenHash := sha256Hex("fake-device-token-123")
	if err := srv.store.CreateRememberDeviceToken(ctx, userID, 1, tokenHash, time.Now().Add(30*24*time.Hour)); err != nil {
		t.Fatalf("create device token: %v", err)
	}

	// Verify the token is valid.
	valid, err := srv.store.ValidateRememberDeviceToken(ctx, userID, tokenHash)
	if err != nil {
		t.Fatalf("validate: %v", err)
	}
	if !valid {
		t.Fatal("device token should be valid before password change")
	}

	// Change password.
	loginResp := doLogin(t, ctx, ts, email, password)
	accessToken := cookieValue(loginResp, "access_token")
	loginResp.Body.Close() //nolint:errcheck,gosec

	changePWReq := authedRequest(t, ctx, http.MethodPost,
		ts.URL+"/api/v1/auth/change-password",
		fmt.Sprintf(`{"current_password":%q,"new_password":"new-secure-password-1"}`, password),
		[]*http.Cookie{requestCookie("access_token", accessToken)})
	changePWResp, err := ts.Client().Do(changePWReq) //nolint:gosec
	if err != nil {
		t.Fatalf("change password: %v", err)
	}
	defer changePWResp.Body.Close() //nolint:errcheck,gosec
	if changePWResp.StatusCode != http.StatusOK {
		t.Fatalf("change password: got %d, want 200", changePWResp.StatusCode)
	}

	// Verify the device token is now invalid.
	valid, err = srv.store.ValidateRememberDeviceToken(ctx, userID, tokenHash)
	if err != nil {
		t.Fatalf("validate after change: %v", err)
	}
	if valid {
		t.Error("device token should be invalidated after password change")
	}
}

// The remember-device cookie's path is /api/v1/auth, which covers the sign-in
// routes under it: password sign-in and the GitHub, Google and OIDC callbacks.
func TestRememberDeviceCookie_Path(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	reg := doRegister(t, ctx, ts, "remember-path@example.com", "test-password-1234")
	user, err := db.GetUserByID(ctx, uuid.MustParse(reg.UserID))
	if err != nil || user == nil {
		t.Fatalf("GetUserByID: user=%v err=%v", user, err)
	}

	setCookie, err := srv.issueRememberDeviceToken(ctx, user)
	if err != nil {
		t.Fatalf("issueRememberDeviceToken: %v", err)
	}
	if setCookie == "" {
		t.Fatal("no mfa_device_token cookie issued; the registered user's org should allow remember-device")
	}
	cookie, err := http.ParseSetCookie(setCookie)
	if err != nil {
		t.Fatalf("parse Set-Cookie %q: %v", setCookie, err)
	}
	if cookie.Name != "mfa_device_token" {
		t.Fatalf("cookie name = %q, want mfa_device_token", cookie.Name)
	}
	if cookie.Path != "/api/v1/auth" {
		t.Errorf("mfa_device_token path = %q, want /api/v1/auth", cookie.Path)
	}
}

// ── Enrollment pending order enforcement ─────────────────────────────────────

func TestEnrollment_RejectsOutOfOrderPending(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	reg := doRegister(t, ctx, ts, "order-reject@example.com", "test-password-1234")
	userID, err := uuid.Parse(reg.UserID)
	if err != nil {
		t.Fatalf("parse user ID: %v", err)
	}

	// Create a pending token where password_reset comes BEFORE mfa_enrollment_required.
	// The enrollment endpoint should reject this because mfa_enrollment_required is not Pending[0].
	pendingToken, err := auth.IssuePendingToken(
		srv.jwtSecret(),
		userID,
		1,
		[]string{"password_reset", "mfa_enrollment_required"},
		nil,
		nil,
		5*time.Minute,
	)
	if err != nil {
		t.Fatalf("issue pending token: %v", err)
	}

	cookies := []*http.Cookie{requestCookie("mfa_pending_token", pendingToken)}
	req := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/totp/setup", "", cookies)
	resp, err := ts.Client().Do(req) //nolint:gosec
	if err != nil {
		t.Fatalf("setup request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("out-of-order pending: got %d, want 401", resp.StatusCode)
	}
}

func TestEnrollment_AcceptsCorrectOrder(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	reg := doRegister(t, ctx, ts, "order-accept@example.com", "test-password-1234")
	userID, err := uuid.Parse(reg.UserID)
	if err != nil {
		t.Fatalf("parse user ID: %v", err)
	}

	// Create a pending token where mfa_enrollment_required is the first (and only) step.
	// token_version=1 matches the DB default for a freshly registered user.
	pendingToken, err := auth.IssuePendingToken(
		srv.jwtSecret(),
		userID,
		1,
		[]string{"mfa_enrollment_required"},
		nil,
		nil,
		5*time.Minute,
	)
	if err != nil {
		t.Fatalf("issue pending token: %v", err)
	}

	cookies := []*http.Cookie{requestCookie("mfa_pending_token", pendingToken)}
	req := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/totp/setup", "", cookies)
	resp, err := ts.Client().Do(req) //nolint:gosec
	if err != nil {
		t.Fatalf("setup request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusOK {
		t.Errorf("correct order pending: got %d, want 200", resp.StatusCode)
	}
}

func TestEnrollment_RejectsStaleTokenVersion(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	reg := doRegister(t, ctx, ts, "stale-tv-enroll@example.com", "test-password-1234")
	userID, err := uuid.Parse(reg.UserID)
	if err != nil {
		t.Fatalf("parse user ID: %v", err)
	}

	// Create a pending token with token_version=1 (matching the freshly registered user).
	pendingToken, err := auth.IssuePendingToken(
		srv.jwtSecret(),
		userID,
		1,
		[]string{"mfa_enrollment_required"},
		nil,
		nil,
		5*time.Minute,
	)
	if err != nil {
		t.Fatalf("issue pending token: %v", err)
	}

	// Increment token_version (simulating admin MFA reset).
	if _, err := srv.store.IncrementTokenVersion(ctx, userID); err != nil {
		t.Fatalf("increment token version: %v", err)
	}

	// Attempt enrollment with the now-stale pending token.
	cookies := []*http.Cookie{requestCookie("mfa_pending_token", pendingToken)}
	req := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/totp/setup", "", cookies)
	resp, err := ts.Client().Do(req) //nolint:gosec
	if err != nil {
		t.Fatalf("setup request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("stale token_version: got %d, want 401", resp.StatusCode)
	}
}

// TestEnrollment_StepEndsWithTheFirstMethod begins two sign-ins that must enroll a method.
// The first enrolls one. The second then has no enrollment step left, whether it had already
// started a set-up or not: its user signs in again and answers the MFA challenge.
func TestEnrollment_StepEndsWithTheFirstMethod(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)
	useSharedSMTP(t, srv)
	const email, password = "one-enrollment@example.com", "test-password-1234"
	reg := doRegister(t, ctx, ts, email, password)
	userID := uuid.MustParse(reg.UserID)
	access := fullSessionCookies(t, ctx, ts, email, password)
	requireMFAForOrg(t, ctx, db, reg.OrgID)
	first := pendingCookie(t, ctx, ts, email, password)
	second := pendingCookie(t, ctx, ts, email, password)

	started := doSessionRequest(t, ctx, ts, http.MethodPost, "/api/v1/auth/mfa/email-otp/setup", "", []*http.Cookie{second})
	started.Body.Close() //nolint:errcheck,gosec // G104
	if started.StatusCode != http.StatusOK {
		t.Fatalf("email setup before the first method: got %d, want 200", started.StatusCode)
	}
	emailCode := knownEmailCode(t, ctx, srv, userID)
	enrolled := confirmTOTPEnrollment(t, ctx, ts, []*http.Cookie{first})
	enrolled.Body.Close() //nolint:errcheck,gosec // G104
	if enrolled.StatusCode != http.StatusOK {
		t.Fatalf("first enrollment: got %d, want 200", enrolled.StatusCode)
	}
	codesBefore := emailCodeCount(t, ctx, srv, userID)

	for _, tc := range []struct {
		name, path, body string
		cookies          []*http.Cookie
		status           int
		problemType      string
	}{
		{"confirm", "email-otp/confirm", fmt.Sprintf(`{"code":%q}`, emailCode), []*http.Cookie{second}, http.StatusUnauthorized, problemTypePendingSessionInvalid},
		{"email setup", "email-otp/setup", "", []*http.Cookie{second}, http.StatusUnauthorized, problemTypePendingSessionInvalid},
		{"TOTP setup", "totp/setup", "", []*http.Cookie{second}, http.StatusUnauthorized, problemTypePendingSessionInvalid},
		{"setup beside a session", "email-otp/setup", "", append([]*http.Cookie{second}, access...), http.StatusUnprocessableEntity, ""},
	} {
		resp := doSessionRequest(t, ctx, ts, http.MethodPost, "/api/v1/auth/mfa/"+tc.path, tc.body, tc.cookies)
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close() //nolint:errcheck,gosec // G104
		if err != nil {
			t.Fatalf("%s: read body: %v", tc.name, err)
		}
		if resp.StatusCode != tc.status {
			t.Errorf("%s: got %d %s, want %d", tc.name, resp.StatusCode, body, tc.status)
			continue
		}
		if got, _, _ := problemOf(t, body); got != tc.problemType {
			t.Errorf("%s: problem type = %q, want %q", tc.name, got, tc.problemType)
		}
		requireNoAuthCookies(t, resp)
	}
	if n := emailCodeCount(t, ctx, srv, userID); n != codesBefore {
		t.Errorf("email codes stored = %d, want %d", n, codesBefore)
	}
	if creds, err := db.GetMFACredentialsByUserID(ctx, userID); err != nil || len(creds) != 1 {
		t.Errorf("enrolled methods = %d (%v), want 1", len(creds), err)
	}
}

// confirmTOTPEnrollment runs TOTP setup and confirm with the given cookies and
// returns the confirm response. The caller closes the response body.
func confirmTOTPEnrollment(t *testing.T, ctx context.Context, ts *httptest.Server, cookies []*http.Cookie) *http.Response {
	t.Helper()
	setupResp, err := ts.Client().Do(authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/totp/setup", addMethodBody, cookies)) //nolint:gosec
	if err != nil {
		t.Fatalf("setup request: %v", err)
	}
	var setupOut struct {
		Secret string `json:"secret"`
	}
	if err := json.NewDecoder(setupResp.Body).Decode(&setupOut); err != nil {
		t.Fatalf("decode setup: %v", err)
	}
	setupResp.Body.Close() //nolint:errcheck,gosec
	enrollToken := cookieValue(setupResp, "mfa_enroll_token")
	if setupResp.StatusCode != http.StatusOK || setupOut.Secret == "" || enrollToken == "" {
		t.Fatalf("setup: status %d, secret or enrollment token missing", setupResp.StatusCode)
	}

	code, err := totp.GenerateCode(setupOut.Secret, time.Now())
	if err != nil {
		t.Fatalf("generate TOTP: %v", err)
	}
	confirmCookies := append(append([]*http.Cookie{}, cookies...), requestCookie("mfa_enroll_token", enrollToken))
	confirmResp, err := ts.Client().Do(authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/totp/confirm", //nolint:gosec
		fmt.Sprintf(`{"code":%q}`, code), confirmCookies))
	if err != nil {
		t.Fatalf("confirm request: %v", err)
	}
	return confirmResp
}

// TestEnrollment_RefusesAccessAndPendingTokensOfDifferentUsers verifies that
// TOTP confirm and email OTP setup and confirm refuse a request whose access
// token and mandated-enrollment pending token name different users, with the
// typed 401 that tells the client to sign in again. Neither account gains a
// credential, an email code or a token. The browser that holds the pending
// sign-in of one user can still send another user's access cookie, for
// example when Chrome renews a device-bound session, and enrolling either
// account from that request would be wrong.
//
// The refusal expires the pending cookie, so the pending sign-in it belongs to
// cannot block the signed-in user: the same request without it succeeds.
//
// TestTOTPSetup_RefusesAnotherUsersPendingToken covers TOTP setup.
func TestEnrollment_RefusesAccessAndPendingTokensOfDifferentUsers(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		// repeat is whether the test sends the request again with A's access
		// cookie only and expects A to enroll. Email OTP setup is not repeated:
		// it would mail a code, which these servers have no SMTP server for.
		repeat bool
		// send sends the enrollment request with cookies (A's access cookie,
		// and B's pending cookie on the first send), after any step that A
		// may do alone, and returns the response; the caller closes its body.
		send func(t *testing.T, ctx context.Context, e mixedEnrollment, cookies []*http.Cookie) *http.Response
	}{
		{"totp confirm", true, func(t *testing.T, ctx context.Context, e mixedEnrollment, cookies []*http.Cookie) *http.Response {
			t.Helper()
			// A's own setup, with A's access cookie only, gives a valid
			// enrollment token and code, so only the pending cookie can refuse.
			setupResp := doSessionRequest(t, ctx, e.ts, http.MethodPost, "/api/v1/auth/mfa/totp/setup", addMethodBody, e.accessA)
			var setup struct {
				Secret string `json:"secret"`
			}
			if err := json.NewDecoder(setupResp.Body).Decode(&setup); err != nil {
				t.Fatalf("decode TOTP setup: %v", err)
			}
			setupResp.Body.Close() //nolint:errcheck,gosec // G104
			enrollToken := cookieValue(setupResp, "mfa_enroll_token")
			if setupResp.StatusCode != http.StatusOK || enrollToken == "" {
				t.Fatalf("A's TOTP setup: got %d (enroll cookie %q), want 200 with an enrollment cookie", setupResp.StatusCode, enrollToken)
			}
			code, err := totp.GenerateCode(setup.Secret, time.Now())
			if err != nil {
				t.Fatalf("generate TOTP code: %v", err)
			}
			return doSessionRequest(t, ctx, e.ts, http.MethodPost, "/api/v1/auth/mfa/totp/confirm", fmt.Sprintf(`{"code":%q}`, code),
				append(cookies, requestCookie("mfa_enroll_token", enrollToken)))
		}},
		{"email otp setup", false, func(t *testing.T, ctx context.Context, e mixedEnrollment, cookies []*http.Cookie) *http.Response {
			t.Helper()
			return doSessionRequest(t, ctx, e.ts, http.MethodPost, "/api/v1/auth/mfa/email-otp/setup", "", cookies)
		}},
		{"email otp confirm", true, func(t *testing.T, ctx context.Context, e mixedEnrollment, cookies []*http.Cookie) *http.Response {
			t.Helper()
			// A's challenge is stored directly so the code is valid for A.
			code := "654321"
			if err := e.db.CreateEmailOTPChallenge(ctx, e.userA, sha256Hex(code), time.Now().Add(10*time.Minute), 5); err != nil {
				t.Fatalf("create email OTP challenge: %v", err)
			}
			return doSessionRequest(t, ctx, e.ts, http.MethodPost, "/api/v1/auth/mfa/email-otp/confirm", fmt.Sprintf(`{"code":%q}`, code), cookies)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			db := testutil.NewTestDB(t)
			ctx := context.Background()
			_, ts := newMFAServer(t, db)

			// B registers first: only the first registration returns an org to mandate MFA on.
			regB := doRegister(t, ctx, ts, "enroll-mixed-b@example.com", testPassword)
			userB := uuid.MustParse(regB.UserID)
			requireMFAForOrg(t, ctx, db, regB.OrgID)
			userA := uuid.MustParse(doRegister(t, ctx, ts, "enroll-mixed-a@example.com", testPassword).UserID)
			loginA := doLogin(t, ctx, ts, "enroll-mixed-a@example.com", testPassword)
			accessA := authedCookies(t, loginA)
			loginA.Body.Close() //nolint:errcheck,gosec // G104

			loginB := doLogin(t, ctx, ts, "enroll-mixed-b@example.com", testPassword)
			bodyB := parseLoginBody(t, loginB)
			pendingB := cookieValue(loginB, "mfa_pending_token")
			loginB.Body.Close() //nolint:errcheck,gosec // G104
			if len(bodyB.Pending) != 1 || bodyB.Pending[0] != "mfa_enrollment_required" || pendingB == "" {
				t.Fatalf("B's login: pending = %v (pending cookie %q), want [mfa_enrollment_required] with a pending cookie", bodyB.Pending, pendingB)
			}

			cookies := append(append([]*http.Cookie{}, accessA...), requestCookie("mfa_pending_token", pendingB))
			resp := tc.send(t, ctx, mixedEnrollment{ts: ts, db: db, userA: userA, accessA: accessA}, cookies)
			defer resp.Body.Close() //nolint:errcheck,gosec // G104

			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("%s with A's access cookie and B's pending cookie: got %d, want 401", tc.name, resp.StatusCode)
			}
			if got := problemTypeOf(t, resp); got != problemTypePendingSessionInvalid {
				t.Errorf("problem type = %q, want %q", got, problemTypePendingSessionInvalid)
			}
			for _, name := range []string{"access_token", "refresh_token", "mfa_pending_token", "mfa_enroll_token"} {
				if v := liveCookieValue(resp, name); v != "" {
					t.Errorf("refused request set cookie %s", name)
				}
			}
			if !cookieExpired(resp, "mfa_pending_token", "/api/v1/auth") {
				t.Error("refused request did not expire the pending cookie at path /api/v1/auth")
			}
			for _, u := range []struct {
				name string
				id   uuid.UUID
			}{{"A", userA}, {"B", userB}} {
				creds, err := db.GetMFACredentialsByUserID(ctx, u.id)
				if err != nil {
					t.Fatalf("get %s credentials: %v", u.name, err)
				}
				if len(creds) != 0 {
					t.Errorf("%s has %d MFA credentials after the refused request, want 0", u.name, len(creds))
				}
			}
			if tc.name == "email otp setup" {
				for _, u := range []struct {
					name string
					id   uuid.UUID
				}{{"A", userA}, {"B", userB}} {
					n, err := db.CountRecentEmailOTPChallenges(ctx, u.id, time.Now().Add(-time.Hour))
					if err != nil {
						t.Fatalf("count %s email OTP challenges: %v", u.name, err)
					}
					if n != 0 {
						t.Errorf("%s has %d email OTP challenges after the refused setup, want 0", u.name, n)
					}
				}
			}

			if !tc.repeat {
				return
			}
			again := tc.send(t, ctx, mixedEnrollment{ts: ts, db: db, userA: userA, accessA: accessA}, append([]*http.Cookie{}, accessA...))
			again.Body.Close() //nolint:errcheck,gosec // G104
			if again.StatusCode != http.StatusOK {
				t.Fatalf("%s repeated without the pending cookie: got %d, want 200", tc.name, again.StatusCode)
			}
			for _, u := range []struct {
				name string
				id   uuid.UUID
				want int
			}{{"A", userA, 1}, {"B", userB, 0}} {
				creds, err := db.GetMFACredentialsByUserID(ctx, u.id)
				if err != nil {
					t.Fatalf("get %s credentials: %v", u.name, err)
				}
				if len(creds) != u.want {
					t.Errorf("%s has %d MFA credentials after the repeated request, want %d", u.name, len(creds), u.want)
				}
			}
		})
	}
}

// mixedEnrollment is the state an enrollment request of
// TestEnrollment_RefusesAccessAndPendingTokensOfDifferentUsers starts from: user
// A is signed in (accessA), and user B holds a mandated-enrollment pending sign-in.
type mixedEnrollment struct {
	ts      *httptest.Server
	db      *testutil.TestDB
	userA   uuid.UUID
	accessA []*http.Cookie
}

// TestEnrollmentConfirm_IgnoresOutOfOrderPendingToken verifies that a pending
// token whose first step is not mfa_enrollment_required is left unchanged when
// the user enrolls with an access token.
func TestEnrollmentConfirm_IgnoresOutOfOrderPendingToken(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	reg := doRegister(t, ctx, ts, "enroll-order@example.com", "test-password-1234")
	userID, _ := uuid.Parse(reg.UserID)
	login := doLogin(t, ctx, ts, "enroll-order@example.com", "test-password-1234")
	access := authedCookies(t, login)
	login.Body.Close() //nolint:errcheck,gosec

	pendingToken, err := auth.IssuePendingToken(
		srv.jwtSecret(), userID, 1,
		[]string{"password_reset", "mfa_enrollment_required"},
		nil, nil, 5*time.Minute,
	)
	if err != nil {
		t.Fatalf("issue pending token: %v", err)
	}

	cookies := append(access, requestCookie("mfa_pending_token", pendingToken))
	resp := confirmTOTPEnrollment(t, ctx, ts, cookies)
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("confirm: got %d, want 200", resp.StatusCode)
	}
	if cookieValue(resp, "mfa_pending_token") != "" {
		t.Error("confirm cleared mfa_enrollment_required although password_reset comes first")
	}
}

// TestEmailOTPSetup_IgnoresOtherUsersPendingToken verifies that email OTP setup
// with one account's access token does not extend another account's pending token.
func TestEmailOTPSetup_IgnoresOtherUsersPendingToken(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)
	useSharedSMTP(t, srv)

	doRegister(t, ctx, ts, "otp-setup-owner@example.com", "test-password-1234")
	login := doLogin(t, ctx, ts, "otp-setup-owner@example.com", "test-password-1234")
	access := authedCookies(t, login)
	login.Body.Close() //nolint:errcheck,gosec

	regB := doRegister(t, ctx, ts, "otp-setup-other@example.com", "test-password-1234")
	userB, _ := uuid.Parse(regB.UserID)
	pendingB, err := auth.IssuePendingToken(
		srv.jwtSecret(), userB, 1,
		[]string{"mfa_challenge", "password_reset"},
		[]string{"totp"}, nil, 5*time.Minute,
	)
	if err != nil {
		t.Fatalf("issue pending token: %v", err)
	}

	cookies := append(access, requestCookie("mfa_pending_token", pendingB))
	resp, err := ts.Client().Do(authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/email-otp/setup", addMethodBody, cookies)) //nolint:gosec
	if err != nil {
		t.Fatalf("email OTP setup: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		t.Fatalf("email OTP setup: got %d, want 2xx", resp.StatusCode)
	}
	if cookieValue(resp, "mfa_pending_token") != "" {
		t.Error("email OTP setup reissued another user's pending token")
	}
}

func TestEnrollment_IssuesFullTokensOnCompletion(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	reg := doRegister(t, ctx, ts, "enroll-tokens@example.com", "test-password-1234")
	userID, err := uuid.Parse(reg.UserID)
	if err != nil {
		t.Fatalf("parse user ID: %v", err)
	}

	// Create a pending token with mfa_enrollment_required as the only step.
	pendingToken, err := auth.IssuePendingToken(
		srv.jwtSecret(),
		userID,
		1,
		[]string{"mfa_enrollment_required"},
		nil,
		nil,
		5*time.Minute,
	)
	if err != nil {
		t.Fatalf("issue pending token: %v", err)
	}

	// Setup TOTP using the pending token.
	setupCookies := []*http.Cookie{requestCookie("mfa_pending_token", pendingToken)}
	setupReq := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/totp/setup", "", setupCookies)
	setupResp, err := ts.Client().Do(setupReq) //nolint:gosec
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	if setupResp.StatusCode != http.StatusOK {
		t.Fatalf("setup: got %d, want 200", setupResp.StatusCode)
	}
	var setupBody struct {
		Secret string `json:"secret"`
	}
	if err := json.NewDecoder(setupResp.Body).Decode(&setupBody); err != nil {
		t.Fatalf("decode setup: %v", err)
	}
	enrollToken := cookieValue(setupResp, "mfa_enroll_token")
	setupResp.Body.Close() //nolint:errcheck,gosec

	// Generate valid TOTP code.
	code, err := totp.GenerateCode(setupBody.Secret, time.Now())
	if err != nil {
		t.Fatalf("generate TOTP: %v", err)
	}

	// Confirm enrollment with both the enroll token and the pending token.
	confirmBody := fmt.Sprintf(`{"code":%q}`, code)
	confirmCookies := []*http.Cookie{
		requestCookie("mfa_enroll_token", enrollToken),
		requestCookie("mfa_pending_token", pendingToken),
	}
	confirmReq := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/totp/confirm", confirmBody, confirmCookies)
	confirmResp, err := ts.Client().Do(confirmReq) //nolint:gosec
	if err != nil {
		t.Fatalf("confirm: %v", err)
	}
	defer confirmResp.Body.Close() //nolint:errcheck,gosec

	if confirmResp.StatusCode != http.StatusOK {
		t.Fatalf("confirm: got %d, want 200", confirmResp.StatusCode)
	}

	// Assert access_token and refresh_token cookies are set.
	accessToken := cookieValue(confirmResp, "access_token")
	refreshToken := cookieValue(confirmResp, "refresh_token")
	if accessToken == "" {
		t.Error("expected access_token cookie after enrollment completion, got empty")
	}
	if refreshToken == "" {
		t.Error("expected refresh_token cookie after enrollment completion, got empty")
	}

	// Assert the pending token cookie is cleared.
	var pendingCleared bool
	for _, c := range confirmResp.Cookies() {
		if c.Name == "mfa_pending_token" && c.MaxAge < 0 {
			pendingCleared = true
			break
		}
	}
	if !pendingCleared {
		t.Error("expected mfa_pending_token cookie to be cleared (MaxAge < 0)")
	}
}

func TestTOTP_ReplayPrevention_SkewWindow(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	reg := doRegister(t, ctx, ts, "skew-replay@example.com", "test-password-1234")
	userID, _ := uuid.Parse(reg.UserID)
	secret := enrollTOTP(t, ctx, srv, userID)

	now := time.Now()
	code, err := totp.GenerateCode(secret, now)
	if err != nil {
		t.Fatalf("generate TOTP: %v", err)
	}

	// First verify — should succeed.
	loginResp1 := doLogin(t, ctx, ts, "skew-replay@example.com", "test-password-1234")
	pt1 := cookieValue(loginResp1, "mfa_pending_token")
	loginResp1.Body.Close() //nolint:errcheck,gosec

	verifyBody := fmt.Sprintf(`{"method":"totp","code":%q}`, code)
	req1, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		ts.URL+"/api/v1/auth/mfa/verify", bytes.NewBufferString(verifyBody))
	req1.Header.Set("Content-Type", "application/json")
	req1.AddCookie(requestCookie("mfa_pending_token", pt1))
	resp1, err := ts.Client().Do(req1) //nolint:gosec
	if err != nil {
		t.Fatalf("first verify: %v", err)
	}
	resp1.Body.Close() //nolint:errcheck,gosec
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("first verify: got %d, want 200", resp1.StatusCode)
	}

	// Verify that lastUsedStep is the step the code belongs to, which stays fixed
	// for as long as the code is valid.
	cred, err := srv.store.GetMFACredentialByUserAndMethod(ctx, userID, "totp")
	if err != nil {
		t.Fatalf("get credential: %v", err)
	}
	if !cred.LastUsedStep.Valid {
		t.Fatal("expected last_used_step to be set after verify")
	}
	codeStep := now.Unix() / totpPeriodSeconds
	if cred.LastUsedStep.Int64 != codeStep {
		t.Errorf("last_used_step = %d, want %d (the code's step)", cred.LastUsedStep.Int64, codeStep)
	}

	// Second verify with same code — should fail (replay of a recorded step).
	loginResp2 := doLogin(t, ctx, ts, "skew-replay@example.com", "test-password-1234")
	pt2 := cookieValue(loginResp2, "mfa_pending_token")
	loginResp2.Body.Close() //nolint:errcheck,gosec

	req2, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		ts.URL+"/api/v1/auth/mfa/verify", bytes.NewBufferString(verifyBody))
	req2.Header.Set("Content-Type", "application/json")
	req2.AddCookie(requestCookie("mfa_pending_token", pt2))
	resp2, err := ts.Client().Do(req2) //nolint:gosec
	if err != nil {
		t.Fatalf("second verify: %v", err)
	}
	resp2.Body.Close() //nolint:errcheck,gosec
	if resp2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replay with skew window: got %d, want 401", resp2.StatusCode)
	}
}

func TestMatchingTOTPStep(t *testing.T) {
	t.Parallel()
	const secret = "JBSWY3DPEHPK3PXP" //nolint:gosec // G101: test TOTP secret
	const step = int64(60_000_000)
	// Steps 60202684 and 60202685 of this secret both produce the code 010312.
	const collidingStep = int64(60_202_684)

	codeFor := func(t *testing.T, s int64) string {
		t.Helper()
		code, err := totp.GenerateCode(secret, time.Unix(s*30, 0))
		if err != nil {
			t.Fatalf("generate TOTP: %v", err)
		}
		return code
	}
	clockAt := func(s int64) time.Time { return time.Unix(s*30+10, 0) }

	tests := []struct {
		name      string
		codeStep  int64
		clockStep int64
		wantStep  int64
		wantMatch bool
	}{
		{name: "code one step ahead of the clock", codeStep: step, clockStep: step - 1, wantStep: step, wantMatch: true},
		{name: "code at the clock's step", codeStep: step, clockStep: step, wantStep: step, wantMatch: true},
		{name: "code one step behind the clock", codeStep: step, clockStep: step + 1, wantStep: step, wantMatch: true},
		{name: "code two steps ahead of the clock", codeStep: step, clockStep: step - 2, wantMatch: false},
		{name: "code two steps behind the clock", codeStep: step, clockStep: step + 2, wantMatch: false},
		{name: "value valid for two steps resolves to the later", codeStep: collidingStep, clockStep: collidingStep, wantStep: collidingStep + 1, wantMatch: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, matched, err := matchingTOTPStep(codeFor(t, tt.codeStep), secret, clockAt(tt.clockStep))
			if err != nil {
				t.Fatalf("matchingTOTPStep: %v", err)
			}
			if matched != tt.wantMatch || got != tt.wantStep {
				t.Errorf("matchingTOTPStep = (%d, %v), want (%d, %v)", got, matched, tt.wantStep, tt.wantMatch)
			}
		})
	}

	t.Run("colliding steps share one code", func(t *testing.T) {
		t.Parallel()
		if first, second := codeFor(t, collidingStep), codeFor(t, collidingStep+1); first != second {
			t.Fatalf("codes differ (%s, %s); the collision case above no longer tests a collision", first, second)
		}
	})

	t.Run("wrong code does not match", func(t *testing.T) {
		t.Parallel()
		_, matched, err := matchingTOTPStep("000000", secret, clockAt(step))
		if err != nil {
			t.Fatalf("matchingTOTPStep: %v", err)
		}
		if matched {
			t.Error("matched a code from no step in the window")
		}
	})

	for _, code := range []string{"12345", "1234567", "12345 ", "é23456"} {
		t.Run("wrong-length code "+code+" does not match", func(t *testing.T) {
			t.Parallel()
			_, matched, err := matchingTOTPStep(code, secret, clockAt(step))
			if err != nil {
				t.Fatalf("matchingTOTPStep: %v", err)
			}
			if matched {
				t.Error("matched a code of the wrong length")
			}
		})
	}

	t.Run("undecodable secret is an error", func(t *testing.T) {
		t.Parallel()
		_, _, err := matchingTOTPStep("123456", "not base32!", clockAt(step))
		if !errors.Is(err, otp.ErrValidateSecretInvalidBase32) {
			t.Errorf("matchingTOTPStep error = %v, want %v", err, otp.ErrValidateSecretInvalidBase32)
		}
	})
}

// TestTOTPConfirm_CodeCannotBeReplayedAtLogin shows that the code that confirms
// enrollment is spent: it cannot also pass the first login's MFA check.
func TestTOTPConfirm_CodeCannotBeReplayedAtLogin(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newMFAServer(t, db)

	const email = "confirm-replay@example.com"
	const password = "test-password-1234" //nolint:gosec // G101: test password
	doRegister(t, ctx, ts, email, password)
	loginResp := doLogin(t, ctx, ts, email, password)
	cookies := authedCookies(t, loginResp)
	loginResp.Body.Close() //nolint:errcheck,gosec

	setupReq := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/totp/setup", addMethodBody, cookies)
	setupResp, err := ts.Client().Do(setupReq) //nolint:gosec
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	var setupBody struct {
		Secret string `json:"secret"`
	}
	if err := json.NewDecoder(setupResp.Body).Decode(&setupBody); err != nil {
		t.Fatalf("decode setup: %v", err)
	}
	enrollToken := cookieValue(setupResp, "mfa_enroll_token")
	setupResp.Body.Close() //nolint:errcheck,gosec

	now := time.Now()
	code, err := totp.GenerateCode(setupBody.Secret, now)
	if err != nil {
		t.Fatalf("generate TOTP: %v", err)
	}
	confirmCookies := append(cookies, requestCookie("mfa_enroll_token", enrollToken))
	confirmReq := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/totp/confirm",
		fmt.Sprintf(`{"code":%q}`, code), confirmCookies)
	confirmResp, err := ts.Client().Do(confirmReq) //nolint:gosec
	if err != nil {
		t.Fatalf("confirm: %v", err)
	}
	confirmResp.Body.Close() //nolint:errcheck,gosec
	if confirmResp.StatusCode != http.StatusOK {
		t.Fatalf("confirm: got %d, want 200", confirmResp.StatusCode)
	}

	verify := func(code string) int {
		t.Helper()
		mfaLogin := doLogin(t, ctx, ts, email, password)
		pendingToken := cookieValue(mfaLogin, "mfa_pending_token")
		mfaLogin.Body.Close() //nolint:errcheck,gosec
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/verify",
			bytes.NewBufferString(fmt.Sprintf(`{"method":"totp","code":%q}`, code)))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(requestCookie("mfa_pending_token", pendingToken))
		resp, err := ts.Client().Do(req) //nolint:gosec
		if err != nil {
			t.Fatalf("verify: %v", err)
		}
		resp.Body.Close() //nolint:errcheck,gosec
		return resp.StatusCode
	}

	if status := verify(code); status != http.StatusUnauthorized {
		t.Errorf("login with the enrollment code: got %d, want 401", status)
	}

	nextCode, err := totp.GenerateCode(setupBody.Secret, now.Add(30*time.Second))
	if err != nil {
		t.Fatalf("generate next TOTP: %v", err)
	}
	if status := verify(nextCode); status != http.StatusOK {
		t.Errorf("login with the next code: got %d, want 200", status)
	}
}

// TestTOTP_ReplayAcrossStepBoundaries verifies codes at fixed times, so the
// step boundaries it exercises do not depend on when the test happens to run.
func TestTOTP_ReplayAcrossStepBoundaries(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	const baseStep = int64(60_000_000)

	// Offsets are in 30-second steps from baseStep. codeStep is the step the
	// submitted code belongs to; clockStep is the server's step at verification.
	type attempt struct {
		name      string
		codeStep  int64
		clockStep int64
		want      bool
	}
	scenarios := []struct {
		name     string
		attempts []attempt
	}{
		{
			name: "code from a synchronized client",
			attempts: []attempt{
				{name: "first use", codeStep: 0, clockStep: 0, want: true},
				{name: "replay in the same step", codeStep: 0, clockStep: 0, want: false},
				{name: "replay after the next boundary", codeStep: 0, clockStep: 1, want: false},
				{name: "next code", codeStep: 1, clockStep: 1, want: true},
				{name: "replay of next code after its boundary", codeStep: 1, clockStep: 2, want: false},
				{name: "earlier unused-step code after a later step was used", codeStep: 0, clockStep: 1, want: false},
			},
		},
		{
			name: "code from a client clock running ahead",
			attempts: []attempt{
				{name: "first use", codeStep: 1, clockStep: 0, want: true},
				{name: "replay one boundary later", codeStep: 1, clockStep: 1, want: false},
				{name: "replay two boundaries later", codeStep: 1, clockStep: 2, want: false},
				{name: "next code", codeStep: 2, clockStep: 2, want: true},
			},
		},
		{
			name: "code from a client clock running behind",
			attempts: []attempt{
				{name: "first use", codeStep: -1, clockStep: 0, want: true},
				{name: "replay in the same step", codeStep: -1, clockStep: 0, want: false},
				{name: "next code in the same server step", codeStep: 0, clockStep: 0, want: true},
				{name: "code after that", codeStep: 1, clockStep: 1, want: true},
			},
		},
	}

	for i, scenario := range scenarios {
		t.Run(scenario.name, func(t *testing.T) {
			reg := doRegister(t, ctx, ts, fmt.Sprintf("step-boundary-%d@example.com", i), "test-password-1234")
			userID, _ := uuid.Parse(reg.UserID)
			secret := enrollTOTP(t, ctx, srv, userID)

			for _, a := range scenario.attempts {
				code, err := totp.GenerateCode(secret, time.Unix((baseStep+a.codeStep)*30, 0))
				if err != nil {
					t.Fatalf("%s: generate TOTP: %v", a.name, err)
				}
				step, err := srv.matchTOTP(ctx, userID, code, time.Unix((baseStep+a.clockStep)*30+10, 0))
				if err != nil || step == nil {
					t.Fatalf("%s: matchTOTP = %v, %v, want the code's step", a.name, step, err)
				}
				got, err := srv.store.AcceptMFACode(ctx, userID, step, nil)
				if err != nil {
					t.Fatalf("%s: AcceptMFACode: %v", a.name, err)
				}
				if got.Accepted != a.want {
					t.Errorf("%s: accepted = %v, want %v", a.name, got.Accepted, a.want)
				}
			}
		})
	}
}

func TestTOTP_ConcurrentReplay(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	reg := doRegister(t, ctx, ts, "concurrent-replay@example.com", "test-password-1234")
	userID, _ := uuid.Parse(reg.UserID)
	secret := enrollTOTP(t, ctx, srv, userID)

	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatalf("generate TOTP: %v", err)
	}

	// Get two pending tokens for two concurrent login attempts.
	loginResp1 := doLogin(t, ctx, ts, "concurrent-replay@example.com", "test-password-1234")
	pt1 := cookieValue(loginResp1, "mfa_pending_token")
	loginResp1.Body.Close() //nolint:errcheck,gosec

	loginResp2 := doLogin(t, ctx, ts, "concurrent-replay@example.com", "test-password-1234")
	pt2 := cookieValue(loginResp2, "mfa_pending_token")
	loginResp2.Body.Close() //nolint:errcheck,gosec

	verifyBody := fmt.Sprintf(`{"method":"totp","code":%q}`, code)

	// Barrier pattern: both goroutines block until ready is closed.
	ready := make(chan struct{})
	var wg sync.WaitGroup
	results := make([]int, 2)

	for i, pt := range []string{pt1, pt2} {
		wg.Add(1)
		go func(idx int, pendingToken string) {
			defer wg.Done()
			<-ready // block until barrier opens
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost,
				ts.URL+"/api/v1/auth/mfa/verify", bytes.NewBufferString(verifyBody))
			req.Header.Set("Content-Type", "application/json")
			req.AddCookie(requestCookie("mfa_pending_token", pendingToken))
			resp, reqErr := ts.Client().Do(req) //nolint:gosec
			if reqErr != nil {
				t.Errorf("goroutine %d: request error: %v", idx, reqErr)
				return
			}
			resp.Body.Close() //nolint:errcheck,gosec
			results[idx] = resp.StatusCode
		}(i, pt)
	}

	close(ready) // release both goroutines simultaneously
	wg.Wait()

	// Exactly one should succeed (200), one should fail (401).
	successes := 0
	failures := 0
	for _, status := range results {
		switch status {
		case http.StatusOK:
			successes++
		case http.StatusUnauthorized:
			failures++
		default:
			t.Errorf("unexpected status code: %d", status)
		}
	}
	if successes != 1 || failures != 1 {
		t.Errorf("concurrent replay: got %d successes and %d failures, want 1 and 1 (statuses: %v)",
			successes, failures, results)
	}
}

// TestTOTP_AcceptedStepIsUsedUp tests the atomic store method directly.
func TestTOTP_AcceptedStepIsUsedUp(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	reg := doRegister(t, ctx, ts, "store-step@example.com", "test-password-1234")
	userID, _ := uuid.Parse(reg.UserID)
	enrollTOTP(t, ctx, srv, userID)

	// First call with step 100 — should succeed.
	res, err := srv.store.AcceptMFACode(ctx, userID, store.TOTPStep(100), nil)
	if err != nil {
		t.Fatalf("first AcceptMFACode: %v", err)
	}
	if !res.Accepted {
		t.Fatal("expected first AcceptMFACode to accept the step")
	}

	// Same step — should fail (replay).
	res, err = srv.store.AcceptMFACode(ctx, userID, store.TOTPStep(100), nil)
	if err != nil {
		t.Fatalf("replay AcceptMFACode: %v", err)
	}
	if res.Accepted {
		t.Fatal("expected replay AcceptMFACode to refuse the step")
	}

	// Lower step — should also fail.
	res, err = srv.store.AcceptMFACode(ctx, userID, store.TOTPStep(99), nil)
	if err != nil {
		t.Fatalf("lower step AcceptMFACode: %v", err)
	}
	if res.Accepted {
		t.Fatal("expected lower step AcceptMFACode to refuse the step")
	}

	// Higher step — should succeed.
	res, err = srv.store.AcceptMFACode(ctx, userID, store.TOTPStep(101), nil)
	if err != nil {
		t.Fatalf("higher step AcceptMFACode: %v", err)
	}
	if !res.Accepted {
		t.Fatal("expected higher step AcceptMFACode to accept the step")
	}
}

// ── Event Writer Test Infrastructure ─────────────────────────────────────────

// newMFAServerWithEvents creates a test server with a real EventWriter backed
// by the test DB. After test actions, call ew.Stop() to wait for async writes,
// then query the security_events table to verify event emission.
func newMFAServerWithEvents(t *testing.T, db *testutil.TestDB) (*Server, *httptest.Server, *secure.EventWriter) {
	t.Helper()
	cfg := &config.Config{ //nolint:exhaustruct // test: only relevant fields set
		JWTSecret:               "mfa-test-secret-at-least-32-bytes",
		RegistrationMode:        "open",
		Argon2MaxConcurrent:     5,
		MFAEmailOTPTTL:          10 * time.Minute,
		MFAEmailOTPMaxPerHour:   5,
		MFAChallengeMaxAttempts: 3,
		MFAPendingTokenTTL:      5 * time.Minute,
		SSOEncryptionKey:        testSSOEncryptionKey,
	}
	ew := secure.NewEventWriter(db.Store)
	srv, err := NewServer(db.Store, cfg, ServerDeps{EventWriter: ew})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	t.Cleanup(srv.Close)
	return srv, ts, ew
}

// flushAndQueryEvents waits for all async event writes to complete, then
// queries the security_events table for events matching the given type.
func flushAndQueryEvents(t *testing.T, ew *secure.EventWriter, db *testutil.TestDB, eventType string) []map[string]any {
	t.Helper()
	ew.Stop() // waits for all pending goroutines (safe to call multiple times via sync.Once)
	rows, err := db.Pool().Query(context.Background(),
		"SELECT event_type, severity, actor_ip, actor_email, user_id, org_id, details FROM security_events WHERE event_type = $1 ORDER BY created_at",
		eventType)
	if err != nil {
		t.Fatalf("query security_events: %v", err)
	}
	defer rows.Close()
	var events []map[string]any
	for rows.Next() {
		var evType, severity string
		var actorIP, actorEmail *string
		var userID, orgID *uuid.UUID
		var details map[string]any
		if err := rows.Scan(&evType, &severity, &actorIP, &actorEmail, &userID, &orgID, &details); err != nil {
			t.Fatalf("scan security_event: %v", err)
		}
		events = append(events, map[string]any{
			"event_type":  evType,
			"severity":    severity,
			"actor_ip":    actorIP,
			"actor_email": actorEmail,
			"user_id":     userID,
			"org_id":      orgID,
			"details":     details,
		})
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows iteration: %v", err)
	}
	return events
}

func TestEventWriterInfrastructure_SmokeTest(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts, ew := newMFAServerWithEvents(t, db)

	// Register user and enroll TOTP.
	reg := doRegister(t, ctx, ts, "event-smoke@example.com", "test-password-1234")
	userID, _ := uuid.Parse(reg.UserID)
	secret := enrollTOTP(t, ctx, srv, userID)

	// Login to get pending token.
	loginResp := doLogin(t, ctx, ts, "event-smoke@example.com", "test-password-1234")
	pendingToken := cookieValue(loginResp, "mfa_pending_token")
	loginResp.Body.Close() //nolint:errcheck,gosec

	// Submit correct TOTP code via POST /auth/mfa/verify.
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatalf("generate TOTP: %v", err)
	}
	verifyBody := fmt.Sprintf(`{"method":"totp","code":%q}`, code)
	verifyReq, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		ts.URL+"/api/v1/auth/mfa/verify", bytes.NewBufferString(verifyBody))
	verifyReq.Header.Set("Content-Type", "application/json")
	verifyReq.AddCookie(requestCookie("mfa_pending_token", pendingToken))
	verifyResp, err := ts.Client().Do(verifyReq) //nolint:gosec
	if err != nil {
		t.Fatalf("verify request: %v", err)
	}
	defer verifyResp.Body.Close() //nolint:errcheck,gosec

	if verifyResp.StatusCode != http.StatusOK {
		t.Fatalf("verify: got %d, want 200", verifyResp.StatusCode)
	}

	// Flush events and verify EventMFAVerifySuccess was recorded.
	events := flushAndQueryEvents(t, ew, db, secure.EventMFAVerifySuccess)
	if len(events) == 0 {
		t.Fatal("expected at least 1 EventMFAVerifySuccess event, got 0")
	}
	ev := events[0]
	if ev["event_type"] != secure.EventMFAVerifySuccess {
		t.Errorf("event_type = %q, want %q", ev["event_type"], secure.EventMFAVerifySuccess)
	}
	evUserID, ok := ev["user_id"].(*uuid.UUID)
	if !ok || evUserID == nil {
		t.Error("event user_id should be non-nil")
	} else if *evUserID != userID {
		t.Errorf("event user_id = %v, want %v", *evUserID, userID)
	}
}

// ── P11 Task 5: Auth MFA Tests — Security-Critical ──────────────────────────

// SC4: mfaEmailOTPConfirmHandler error branches.
func TestEmailOTPConfirm_WrongCode(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)
	useSharedSMTP(t, srv)

	doRegister(t, ctx, ts, "eotpwrong@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "eotpwrong@example.com", "test-password-1234")
	cookies := authedCookies(t, loginResp)
	loginResp.Body.Close() //nolint:errcheck,gosec

	// Start email OTP setup to create a challenge.
	setupReq := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/email-otp/setup", addMethodBody, cookies)
	setupResp, err := ts.Client().Do(setupReq) //nolint:gosec
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	enrollToken := cookieValue(setupResp, "mfa_enroll_token")
	setupResp.Body.Close() //nolint:errcheck,gosec

	// Submit wrong code.
	confirmCookies := append(cookies, requestCookie("mfa_enroll_token", enrollToken))
	confirmReq := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/email-otp/confirm", `{"code":"000000"}`, confirmCookies)
	confirmResp, err := ts.Client().Do(confirmReq) //nolint:gosec
	if err != nil {
		t.Fatalf("confirm: %v", err)
	}
	defer confirmResp.Body.Close() //nolint:errcheck,gosec

	if confirmResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong code: got %d, want 401", confirmResp.StatusCode)
	}
	// No access_token should be issued on failure.
	if cookieValue(confirmResp, "access_token") != "" {
		t.Error("access_token should NOT be set on failed confirm")
	}
}

func TestEmailOTPConfirm_AlreadyEnrolled(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	reg := doRegister(t, ctx, ts, "eotpdupe@example.com", "test-password-1234")
	userID, _ := uuid.Parse(reg.UserID)
	loginResp := doLogin(t, ctx, ts, "eotpdupe@example.com", "test-password-1234")
	cookies := authedCookies(t, loginResp)
	loginResp.Body.Close() //nolint:errcheck,gosec

	// Enroll email_otp directly in DB.
	enrollEmailOTP(t, ctx, srv, userID)

	// Attempt confirm without a valid challenge — should get 409 (already enrolled).
	confirmReq := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/email-otp/confirm", `{"code":"123456"}`, cookies)
	confirmResp, err := ts.Client().Do(confirmReq) //nolint:gosec
	if err != nil {
		t.Fatalf("confirm: %v", err)
	}
	defer confirmResp.Body.Close() //nolint:errcheck,gosec

	if confirmResp.StatusCode != http.StatusConflict && confirmResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("already enrolled: got %d, want 409 or 401", confirmResp.StatusCode)
	}
}

func TestEmailOTPConfirm_NoAuth(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newMFAServer(t, db)

	// Send request with no cookies at all.
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		ts.URL+"/api/v1/auth/mfa/email-otp/confirm", bytes.NewBufferString(`{"code":"123456"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	resp, err := ts.Client().Do(req) //nolint:gosec
	if err != nil {
		t.Fatalf("confirm no auth: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no auth: got %d, want 401", resp.StatusCode)
	}
}

// SC5: Pending token rejected as access token.
// ParseAccessToken rejects tokens with token_type != "access".
func TestPendingToken_RejectedAsAccessToken(t *testing.T) {

	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	reg := doRegister(t, ctx, ts, "pendingswap@example.com", "test-password-1234")
	userID, _ := uuid.Parse(reg.UserID)
	enrollTOTP(t, ctx, srv, userID)

	// Login → get pending token.
	loginResp := doLogin(t, ctx, ts, "pendingswap@example.com", "test-password-1234")
	pendingToken := cookieValue(loginResp, "mfa_pending_token")
	loginResp.Body.Close() //nolint:errcheck,gosec

	if pendingToken == "" {
		t.Fatal("expected mfa_pending_token from login")
	}

	// Use the pending token as an access_token on a protected endpoint.
	req := authedRequest(t, ctx, http.MethodGet, ts.URL+"/api/v1/auth/mfa/methods", "",
		[]*http.Cookie{requestCookie("access_token", pendingToken)})
	resp, err := ts.Client().Do(req) //nolint:gosec
	if err != nil {
		t.Fatalf("methods request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("pending as access: got %d, want 401", resp.StatusCode)
	}
}

// SC12: Cross-user enrollment attack.
func TestTOTPConfirm_CrossUserEnrollment_Rejected(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newMFAServer(t, db)

	// Register User A, login, start TOTP setup.
	doRegister(t, ctx, ts, "crossenroll-A@example.com", "test-password-1234")
	loginRespA := doLogin(t, ctx, ts, "crossenroll-A@example.com", "test-password-1234")
	cookiesA := authedCookies(t, loginRespA)
	loginRespA.Body.Close() //nolint:errcheck,gosec

	setupReqA := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/totp/setup", addMethodBody, cookiesA)
	setupRespA, err := ts.Client().Do(setupReqA) //nolint:gosec
	if err != nil {
		t.Fatalf("setup A: %v", err)
	}
	var setupBodyA struct {
		Secret string `json:"secret"`
	}
	if err := json.NewDecoder(setupRespA.Body).Decode(&setupBodyA); err != nil {
		t.Fatalf("decode setup A: %v", err)
	}
	enrollTokenA := cookieValue(setupRespA, "mfa_enroll_token")
	setupRespA.Body.Close() //nolint:errcheck,gosec

	// Register User B, login.
	doRegister(t, ctx, ts, "crossenroll-B@example.com", "test-password-1234")
	loginRespB := doLogin(t, ctx, ts, "crossenroll-B@example.com", "test-password-1234")
	cookiesB := authedCookies(t, loginRespB)
	loginRespB.Body.Close() //nolint:errcheck,gosec

	// User B tries to confirm with User A's enrollment token.
	code, err := totp.GenerateCode(setupBodyA.Secret, time.Now())
	if err != nil {
		t.Fatalf("generate TOTP: %v", err)
	}
	confirmBody := fmt.Sprintf(`{"code":%q}`, code)
	confirmCookies := append(cookiesB, requestCookie("mfa_enroll_token", enrollTokenA))
	confirmReq := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/totp/confirm", confirmBody, confirmCookies)
	confirmResp, err := ts.Client().Do(confirmReq) //nolint:gosec
	if err != nil {
		t.Fatalf("confirm: %v", err)
	}
	defer confirmResp.Body.Close() //nolint:errcheck,gosec

	if confirmResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("cross-user enrollment: got %d, want 401", confirmResp.StatusCode)
	}
}

// A4: Wrong code should not have auth cookies.
func TestMFAVerify_WrongCode_NoAuthCookies(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	reg := doRegister(t, ctx, ts, "wrongcode-noauth@example.com", "test-password-1234")
	userID, _ := uuid.Parse(reg.UserID)
	enrollTOTP(t, ctx, srv, userID)

	loginResp := doLogin(t, ctx, ts, "wrongcode-noauth@example.com", "test-password-1234")
	pendingToken := cookieValue(loginResp, "mfa_pending_token")
	loginResp.Body.Close() //nolint:errcheck,gosec

	verifyBody := `{"method":"totp","code":"000000"}`
	verifyReq, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		ts.URL+"/api/v1/auth/mfa/verify", bytes.NewBufferString(verifyBody))
	verifyReq.Header.Set("Content-Type", "application/json")
	verifyReq.AddCookie(requestCookie("mfa_pending_token", pendingToken))
	verifyResp, err := ts.Client().Do(verifyReq) //nolint:gosec
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	defer verifyResp.Body.Close() //nolint:errcheck,gosec

	if verifyResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong code: got %d, want 401", verifyResp.StatusCode)
	}
	if cookieValue(verifyResp, "access_token") != "" {
		t.Error("access_token should NOT be set on wrong code")
	}
	if cookieValue(verifyResp, "refresh_token") != "" {
		t.Error("refresh_token should NOT be set on wrong code")
	}
}

// A5: Well-formed JWT with wrong key as challenge input.
func TestMFAChallenge_WellFormedWrongKey(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	reg := doRegister(t, ctx, ts, "wrongkey-challenge@example.com", "test-password-1234")
	userID, _ := uuid.Parse(reg.UserID)
	enrollTOTP(t, ctx, srv, userID)

	// Create a well-formed pending token signed with the wrong secret.
	wrongSecret := []byte("wrong-secret-32-bytes-minimum-bb")
	fakeToken, err := auth.IssuePendingToken(wrongSecret, userID, 1, []string{"mfa_challenge"}, []string{"totp"}, nil, 5*time.Minute)
	if err != nil {
		t.Fatalf("issue fake token: %v", err)
	}

	reqBody := `{"method":"totp"}`
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		ts.URL+"/api/v1/auth/mfa/challenge", bytes.NewBufferString(reqBody))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(requestCookie("mfa_pending_token", fakeToken))
	resp, err := ts.Client().Do(req) //nolint:gosec
	if err != nil {
		t.Fatalf("challenge: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong key: got %d, want 401", resp.StatusCode)
	}
}

func TestMFAChallenge_ExpiredPendingToken(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	reg := doRegister(t, ctx, ts, "expired-challenge@example.com", "test-password-1234")
	userID, _ := uuid.Parse(reg.UserID)
	enrollTOTP(t, ctx, srv, userID)

	expiredToken, err := auth.IssuePendingToken(srv.jwtSecret(), userID, 1, []string{"mfa_challenge"}, []string{"totp"}, nil, -1*time.Second)
	if err != nil {
		t.Fatalf("issue expired token: %v", err)
	}

	reqBody := `{"method":"totp"}`
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		ts.URL+"/api/v1/auth/mfa/challenge", bytes.NewBufferString(reqBody))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(requestCookie("mfa_pending_token", expiredToken))
	resp, err := ts.Client().Do(req) //nolint:gosec
	if err != nil {
		t.Fatalf("challenge: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expired token: got %d, want 401", resp.StatusCode)
	}
}

// SC1: Event assertions for MFA verify.
func TestMFAVerify_TOTP_EmitsSuccessEvent(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts, ew := newMFAServerWithEvents(t, db)

	reg := doRegister(t, ctx, ts, "verify-event-ok@example.com", "test-password-1234")
	userID, _ := uuid.Parse(reg.UserID)
	secret := enrollTOTP(t, ctx, srv, userID)

	loginResp := doLogin(t, ctx, ts, "verify-event-ok@example.com", "test-password-1234")
	pendingToken := cookieValue(loginResp, "mfa_pending_token")
	loginResp.Body.Close() //nolint:errcheck,gosec

	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatalf("generate TOTP: %v", err)
	}
	verifyBody := fmt.Sprintf(`{"method":"totp","code":%q}`, code)
	verifyReq, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		ts.URL+"/api/v1/auth/mfa/verify", bytes.NewBufferString(verifyBody))
	verifyReq.Header.Set("Content-Type", "application/json")
	verifyReq.AddCookie(requestCookie("mfa_pending_token", pendingToken))
	verifyResp, err := ts.Client().Do(verifyReq) //nolint:gosec
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	defer verifyResp.Body.Close() //nolint:errcheck,gosec

	if verifyResp.StatusCode != http.StatusOK {
		t.Fatalf("verify: got %d, want 200", verifyResp.StatusCode)
	}

	events := flushAndQueryEvents(t, ew, db, secure.EventMFAVerifySuccess)
	if len(events) == 0 {
		t.Error("expected EventMFAVerifySuccess event")
	}
}

func TestMFAVerify_TOTP_EmitsFailedEvent(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts, ew := newMFAServerWithEvents(t, db)

	reg := doRegister(t, ctx, ts, "verify-event-fail@example.com", "test-password-1234")
	userID, _ := uuid.Parse(reg.UserID)
	enrollTOTP(t, ctx, srv, userID)

	loginResp := doLogin(t, ctx, ts, "verify-event-fail@example.com", "test-password-1234")
	pendingToken := cookieValue(loginResp, "mfa_pending_token")
	loginResp.Body.Close() //nolint:errcheck,gosec

	verifyBody := `{"method":"totp","code":"000000"}`
	verifyReq, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		ts.URL+"/api/v1/auth/mfa/verify", bytes.NewBufferString(verifyBody))
	verifyReq.Header.Set("Content-Type", "application/json")
	verifyReq.AddCookie(requestCookie("mfa_pending_token", pendingToken))
	verifyResp, err := ts.Client().Do(verifyReq) //nolint:gosec
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	defer verifyResp.Body.Close() //nolint:errcheck,gosec

	if verifyResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong code: got %d, want 401", verifyResp.StatusCode)
	}

	events := flushAndQueryEvents(t, ew, db, secure.EventMFAVerifyFailed)
	if len(events) == 0 {
		t.Error("expected EventMFAVerifyFailed event")
	}
}

// ── P11 Task 6: Auth Handler MFA Paths ──────────────────────────────────────

// C3: buildMFARequiredReasons multi-org — reasons embedded in pending token.
func TestMFAMethods_RequiredReasons_MultiOrg(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	reg := doRegister(t, ctx, ts, "reasons-multi@example.com", "test-password-1234")
	userID, _ := uuid.Parse(reg.UserID)
	orgAID, _ := uuid.Parse(reg.OrgID)

	// Set org A mfa_required_all=true.
	_, _, err := srv.store.UpdateOrgMFASettings(ctx, orgAID, testutil.SetMFASettings(true, true, 30))
	if err != nil {
		t.Fatalf("UpdateOrgMFASettings A: %v", err)
	}

	// Create org B and add user, then add per-member requirement.
	orgB, err := srv.store.CreateOrg(ctx, "ReasonOrgB")
	if err != nil {
		t.Fatalf("CreateOrg B: %v", err)
	}
	if err := srv.store.CreateOrgMember(ctx, orgB.ID, userID, "member"); err != nil {
		t.Fatalf("CreateOrgMember B: %v", err)
	}
	adminUser, err := srv.store.CreateUser(ctx, "reasons-admin@example.com", "Admin", "$argon2id$stub", 2)
	if err != nil {
		t.Fatalf("CreateUser admin: %v", err)
	}
	if err := srv.store.CreateMFARequirement(ctx, orgB.ID, userID, adminUser.ID); err != nil {
		t.Fatalf("CreateMFARequirement: %v", err)
	}

	// Login — user has no MFA enrolled but it's required, so login returns
	// a pending token with mfa_enrollment_required + reasons in the claims.
	loginResp := doLogin(t, ctx, ts, "reasons-multi@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec

	pendingToken := cookieValue(loginResp, "mfa_pending_token")
	if pendingToken == "" {
		t.Fatal("expected mfa_pending_token cookie")
	}

	// Parse the pending token to extract reasons.
	claims, err := auth.ParsePendingToken(pendingToken, []byte(srv.cfg.JWTSecret), nil)
	if err != nil {
		t.Fatalf("parse pending token: %v", err)
	}

	if len(claims.Reasons) < 2 {
		t.Fatalf("expected at least 2 reasons in pending token, got %d: %v", len(claims.Reasons), claims.Reasons)
	}

	var hasOrgPolicy, hasPerMember bool
	for _, r := range claims.Reasons {
		if r.Source == "org_policy" {
			hasOrgPolicy = true
		}
		if r.Source == "per_member" {
			hasPerMember = true
		}
	}
	if !hasOrgPolicy {
		t.Error("expected a reason with source=org_policy")
	}
	if !hasPerMember {
		t.Error("expected a reason with source=per_member")
	}
}

// C3: Site admin required reasons — reasons embedded in pending token.
func TestMFAMethods_RequiredReasons_SiteAdmin(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	// Create a server with MFARequiredSiteAdmins=true.
	cfg := &config.Config{ //nolint:exhaustruct // test: only relevant fields set
		JWTSecret:               "mfa-test-secret-at-least-32-bytes",
		RegistrationMode:        "open",
		Argon2MaxConcurrent:     5,
		MFAEmailOTPTTL:          10 * time.Minute,
		MFAEmailOTPMaxPerHour:   5,
		MFAChallengeMaxAttempts: 3,
		MFAPendingTokenTTL:      5 * time.Minute,
		SSOEncryptionKey:        testSSOEncryptionKey,
		MFARequiredSiteAdmins:   true,
	}
	srv, err := NewServer(db.Store, cfg, ServerDeps{})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	t.Cleanup(srv.Close)

	reg := doRegister(t, ctx, ts, "sa-reasons@example.com", "test-password-1234")
	userID, _ := uuid.Parse(reg.UserID)

	// Mark as site admin.
	_, err = db.Pool().Exec(ctx, "UPDATE users SET is_site_admin = true WHERE id = $1", userID)
	if err != nil {
		t.Fatalf("set site admin: %v", err)
	}

	// Login — site admin with no MFA enrolled gets a pending token with reasons.
	loginResp := doLogin(t, ctx, ts, "sa-reasons@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec

	pendingToken := cookieValue(loginResp, "mfa_pending_token")
	if pendingToken == "" {
		t.Fatal("expected mfa_pending_token cookie")
	}

	claims, err := auth.ParsePendingToken(pendingToken, []byte(srv.cfg.JWTSecret), nil)
	if err != nil {
		t.Fatalf("parse pending token: %v", err)
	}

	if len(claims.Reasons) == 0 {
		t.Fatal("expected at least 1 reason in pending token")
	}
	var hasSiteAdmin bool
	for _, r := range claims.Reasons {
		if r.Source == "site_admin" {
			hasSiteAdmin = true
		}
	}
	if !hasSiteAdmin {
		t.Errorf("expected a reason with source=site_admin, got %v", claims.Reasons)
	}
}

// C4: clearEnrollmentPending issues full tokens.
func TestEnrollment_CompletionIssuesFullTokens(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newMFAServer(t, db)

	reg := doRegister(t, ctx, ts, "enroll-complete@example.com", "test-password-1234")
	orgID, _ := uuid.Parse(reg.OrgID)

	// Set org mfa_required_all=true to mandate enrollment.
	_, err := db.Pool().Exec(ctx, "UPDATE organizations SET mfa_required_all = true WHERE id = $1", orgID)
	if err != nil {
		t.Fatalf("set mfa_required_all: %v", err)
	}

	// Login → pending token with mfa_enrollment_required.
	loginResp := doLogin(t, ctx, ts, "enroll-complete@example.com", "test-password-1234")
	pendingToken := cookieValue(loginResp, "mfa_pending_token")
	loginResp.Body.Close() //nolint:errcheck,gosec

	if pendingToken == "" {
		t.Fatal("expected mfa_pending_token from login")
	}

	// Start TOTP setup.
	cookies := []*http.Cookie{requestCookie("mfa_pending_token", pendingToken)}
	setupReq := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/totp/setup", "", cookies)
	setupResp, err := ts.Client().Do(setupReq) //nolint:gosec
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	var setupBody struct {
		Secret string `json:"secret"`
	}
	if err := json.NewDecoder(setupResp.Body).Decode(&setupBody); err != nil {
		t.Fatalf("decode setup: %v", err)
	}
	enrollToken := cookieValue(setupResp, "mfa_enroll_token")
	setupResp.Body.Close() //nolint:errcheck,gosec

	// Confirm TOTP enrollment.
	code, err := totp.GenerateCode(setupBody.Secret, time.Now())
	if err != nil {
		t.Fatalf("generate TOTP: %v", err)
	}
	confirmBody := fmt.Sprintf(`{"code":%q}`, code)
	confirmCookies := []*http.Cookie{
		requestCookie("mfa_pending_token", pendingToken),
		requestCookie("mfa_enroll_token", enrollToken),
	}
	confirmReq := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/totp/confirm", confirmBody, confirmCookies)
	confirmResp, err := ts.Client().Do(confirmReq) //nolint:gosec
	if err != nil {
		t.Fatalf("confirm: %v", err)
	}
	defer confirmResp.Body.Close() //nolint:errcheck,gosec

	if confirmResp.StatusCode != http.StatusOK {
		t.Fatalf("confirm: got %d, want 200", confirmResp.StatusCode)
	}

	// Assert: full auth tokens issued.
	if cookieValue(confirmResp, "access_token") == "" {
		t.Error("access_token should be set after enrollment completion")
	}
	if cookieValue(confirmResp, "refresh_token") == "" {
		t.Error("refresh_token should be set after enrollment completion")
	}
}

// N3: resolveAccessTokenUserID with invalid/expired token.
func TestMFAMethods_InvalidAccessToken(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newMFAServer(t, db)

	req := authedRequest(t, ctx, http.MethodGet, ts.URL+"/api/v1/auth/mfa/methods", "",
		[]*http.Cookie{requestCookie("access_token", "garbage-not-a-jwt")})
	resp, err := ts.Client().Do(req) //nolint:gosec
	if err != nil {
		t.Fatalf("methods: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("invalid token: got %d, want 401", resp.StatusCode)
	}
}

func TestMFAMethods_ExpiredAccessToken(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newMFAServer(t, db)

	// Register a user to get a real user ID.
	reg := doRegister(t, ctx, ts, "expired-access@example.com", "test-password-1234")
	userID, _ := uuid.Parse(reg.UserID)

	secret := []byte("mfa-test-secret-at-least-32-bytes")
	expiredToken, err := auth.IssueAccessToken(secret, userID, 1, uuid.Nil, -1*time.Second)
	if err != nil {
		t.Fatalf("issue expired token: %v", err)
	}

	req := authedRequest(t, ctx, http.MethodGet, ts.URL+"/api/v1/auth/mfa/methods", "",
		[]*http.Cookie{requestCookie("access_token", expiredToken)})
	resp, err := ts.Client().Do(req) //nolint:gosec
	if err != nil {
		t.Fatalf("methods: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec

	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expired token: got %d, want 401", resp.StatusCode)
	}
}

// N5: Remove non-existent method.
func TestMFARemoveMethod_NotEnrolled(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	reg := doRegister(t, ctx, ts, "remove-notenrolled@example.com", "test-password-1234")
	userID, _ := uuid.Parse(reg.UserID)
	enrollTOTP(t, ctx, srv, userID) // Enroll TOTP only.

	// Login and complete MFA to get access token.
	loginResp := doLogin(t, ctx, ts, "remove-notenrolled@example.com", "test-password-1234")
	pt := cookieValue(loginResp, "mfa_pending_token")
	loginResp.Body.Close() //nolint:errcheck,gosec

	code, err := totp.GenerateCode("JBSWY3DPEHPK3PXP", time.Now())
	if err != nil {
		t.Fatalf("generate TOTP: %v", err)
	}
	verifyBody := fmt.Sprintf(`{"method":"totp","code":%q}`, code)
	verifyReq, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		ts.URL+"/api/v1/auth/mfa/verify", bytes.NewBufferString(verifyBody))
	verifyReq.Header.Set("Content-Type", "application/json")
	verifyReq.AddCookie(requestCookie("mfa_pending_token", pt))
	verifyResp, err := ts.Client().Do(verifyReq) //nolint:gosec
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	cookies := authedCookies(t, verifyResp)
	verifyResp.Body.Close() //nolint:errcheck,gosec

	// Try to remove email_otp (not enrolled).
	rmReq := authedRequest(t, ctx, http.MethodDelete, ts.URL+"/api/v1/auth/mfa/methods/email_otp",
		`{"current_password":"test-password-1234"}`, cookies)
	rmResp, err := ts.Client().Do(rmReq) //nolint:gosec
	if err != nil {
		t.Fatalf("remove: %v", err)
	}
	defer rmResp.Body.Close() //nolint:errcheck,gosec

	if rmResp.StatusCode != http.StatusNotFound {
		t.Fatalf("remove non-enrolled: got %d, want 404", rmResp.StatusCode)
	}
}

// N6: Second enrollment skips recovery code generation.
func TestTOTPConfirm_SecondEnrollment_NoRecoveryCodes(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)
	useSharedSMTP(t, srv)

	reg := doRegister(t, ctx, ts, "secondenroll@example.com", "test-password-1234")
	userID, _ := uuid.Parse(reg.UserID)

	// Enroll email_otp directly in DB (simulating first enrollment already done).
	enrollEmailOTP(t, ctx, srv, userID)
	// Also generate recovery codes (as if first enrollment already issued them).
	_, err := srv.store.GenerateRecoveryCodes(ctx, userID)
	if err != nil {
		t.Fatalf("GenerateRecoveryCodes: %v", err)
	}

	// The user has email_otp enrolled, so sign-in leaves an MFA challenge
	// pending. Complete it with an email code to get an access token.
	pending := pendingCookie(t, ctx, ts, "secondenroll@example.com", "test-password-1234")
	challengeResp := doSessionRequest(t, ctx, ts, http.MethodPost, "/api/v1/auth/mfa/challenge",
		`{"method":"email_otp"}`, []*http.Cookie{pending})
	challengeResp.Body.Close() //nolint:errcheck,gosec
	if challengeResp.StatusCode != http.StatusOK {
		t.Fatalf("challenge: got %d, want 200", challengeResp.StatusCode)
	}
	// The emailed code is stored only as a hash, so the test stores a newer
	// code it knows; verification checks the newest active code.
	emailCode := knownEmailCode(t, ctx, srv, userID)
	verifyResp := doSessionRequest(t, ctx, ts, http.MethodPost, "/api/v1/auth/mfa/verify",
		fmt.Sprintf(`{"method":"email_otp","code":%q}`, emailCode), []*http.Cookie{pending})
	verifyResp.Body.Close() //nolint:errcheck,gosec
	if verifyResp.StatusCode != http.StatusOK {
		t.Fatalf("verify: got %d, want 200", verifyResp.StatusCode)
	}
	accessCookies := authedCookies(t, verifyResp)

	// Start TOTP setup.
	setupReq := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/totp/setup", addMethodBody, accessCookies)
	setupResp, err := ts.Client().Do(setupReq) //nolint:gosec
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	var setupBody struct {
		Secret string `json:"secret"`
	}
	if err := json.NewDecoder(setupResp.Body).Decode(&setupBody); err != nil {
		t.Fatalf("decode setup: %v", err)
	}
	enrollToken := cookieValue(setupResp, "mfa_enroll_token")
	setupResp.Body.Close() //nolint:errcheck,gosec

	// Confirm TOTP.
	code, err := totp.GenerateCode(setupBody.Secret, time.Now())
	if err != nil {
		t.Fatalf("generate TOTP: %v", err)
	}
	confirmBody := fmt.Sprintf(`{"code":%q}`, code)
	confirmCookies := append(accessCookies, requestCookie("mfa_enroll_token", enrollToken))
	confirmReq := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/totp/confirm", confirmBody, confirmCookies)
	confirmResp, err := ts.Client().Do(confirmReq) //nolint:gosec
	if err != nil {
		t.Fatalf("confirm: %v", err)
	}
	defer confirmResp.Body.Close() //nolint:errcheck,gosec

	if confirmResp.StatusCode != http.StatusOK {
		t.Fatalf("confirm second enrollment: got %d, want 200", confirmResp.StatusCode)
	}

	var confirmOut struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	if err := json.NewDecoder(confirmResp.Body).Decode(&confirmOut); err != nil {
		t.Fatalf("decode confirm: %v", err)
	}
	// Second enrollment should NOT return recovery codes.
	if len(confirmOut.RecoveryCodes) != 0 {
		t.Errorf("expected 0 recovery codes on second enrollment, got %d", len(confirmOut.RecoveryCodes))
	}
}

// N7: Email OTP setup rate limit.
func TestEmailOTPSetup_RateLimit(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	// Create server with low rate limit.
	cfg := &config.Config{ //nolint:exhaustruct // test: only relevant fields set
		JWTSecret:               "mfa-test-secret-at-least-32-bytes",
		RegistrationMode:        "open",
		Argon2MaxConcurrent:     5,
		MFAEmailOTPTTL:          10 * time.Minute,
		MFAEmailOTPMaxPerHour:   2,
		MFAChallengeMaxAttempts: 3,
		MFAPendingTokenTTL:      5 * time.Minute,
		SSOEncryptionKey:        testSSOEncryptionKey,
	}
	srv, err := NewServer(db.Store, cfg, ServerDeps{})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	t.Cleanup(srv.Close)

	useSharedSMTP(t, srv)
	doRegister(t, ctx, ts, "emailrl@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "emailrl@example.com", "test-password-1234")
	cookies := authedCookies(t, loginResp)
	loginResp.Body.Close() //nolint:errcheck,gosec

	// First two calls should succeed.
	for i := 0; i < 2; i++ {
		req := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/email-otp/setup", addMethodBody, cookies)
		resp, err := ts.Client().Do(req) //nolint:gosec
		if err != nil {
			t.Fatalf("setup %d: %v", i+1, err)
		}
		resp.Body.Close() //nolint:errcheck,gosec
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("setup %d: got %d, want 200", i+1, resp.StatusCode)
		}
	}

	// Third call should hit rate limit.
	req := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/email-otp/setup", addMethodBody, cookies)
	resp, err := ts.Client().Do(req) //nolint:gosec
	if err != nil {
		t.Fatalf("setup 3: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("rate limit: got %d, want 429", resp.StatusCode)
	}
}

// SC1: Event assertions for enrollment/removal.
func TestTOTPConfirm_EmitsEnrollmentEvent(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts, ew := newMFAServerWithEvents(t, db)

	doRegister(t, ctx, ts, "enrollevent@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "enrollevent@example.com", "test-password-1234")
	cookies := authedCookies(t, loginResp)
	loginResp.Body.Close() //nolint:errcheck,gosec

	// Setup TOTP.
	setupReq := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/totp/setup", addMethodBody, cookies)
	setupResp, err := ts.Client().Do(setupReq) //nolint:gosec
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	var setupBody struct {
		Secret string `json:"secret"`
	}
	if err := json.NewDecoder(setupResp.Body).Decode(&setupBody); err != nil {
		t.Fatalf("decode setup: %v", err)
	}
	enrollToken := cookieValue(setupResp, "mfa_enroll_token")
	setupResp.Body.Close() //nolint:errcheck,gosec

	// Confirm.
	code, err := totp.GenerateCode(setupBody.Secret, time.Now())
	if err != nil {
		t.Fatalf("generate TOTP: %v", err)
	}
	confirmCookies := append(cookies, requestCookie("mfa_enroll_token", enrollToken))
	confirmReq := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/totp/confirm",
		fmt.Sprintf(`{"code":%q}`, code), confirmCookies)
	confirmResp, err := ts.Client().Do(confirmReq) //nolint:gosec
	if err != nil {
		t.Fatalf("confirm: %v", err)
	}
	defer confirmResp.Body.Close() //nolint:errcheck,gosec

	if confirmResp.StatusCode != http.StatusOK {
		t.Fatalf("confirm: got %d, want 200", confirmResp.StatusCode)
	}

	events := flushAndQueryEvents(t, ew, db, secure.EventMFAMethodEnrolled)
	if len(events) == 0 {
		t.Error("expected EventMFAMethodEnrolled event")
	}
	if len(events) > 0 {
		details, _ := events[0]["details"].(map[string]any)
		if details["method"] != "totp" {
			t.Errorf("event method = %v, want totp", details["method"])
		}
	}
}

func TestRecoveryCodeRegen_EmitsEvent(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts, ew := newMFAServerWithEvents(t, db)

	reg := doRegister(t, ctx, ts, "recoveryregen@example.com", "test-password-1234")
	userID, _ := uuid.Parse(reg.UserID)
	enrollTOTP(t, ctx, srv, userID)

	// Login and complete MFA to get access token.
	loginResp := doLogin(t, ctx, ts, "recoveryregen@example.com", "test-password-1234")
	pt := cookieValue(loginResp, "mfa_pending_token")
	loginResp.Body.Close() //nolint:errcheck,gosec

	code, err := totp.GenerateCode("JBSWY3DPEHPK3PXP", time.Now())
	if err != nil {
		t.Fatalf("generate TOTP: %v", err)
	}
	verifyBody := fmt.Sprintf(`{"method":"totp","code":%q}`, code)
	verifyReq, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		ts.URL+"/api/v1/auth/mfa/verify", bytes.NewBufferString(verifyBody))
	verifyReq.Header.Set("Content-Type", "application/json")
	verifyReq.AddCookie(requestCookie("mfa_pending_token", pt))
	verifyResp, err := ts.Client().Do(verifyReq) //nolint:gosec
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	cookies := authedCookies(t, verifyResp)
	verifyResp.Body.Close() //nolint:errcheck,gosec

	// Regenerate recovery codes.
	regenReq := authedRequest(t, ctx, http.MethodPost, ts.URL+"/api/v1/auth/mfa/recovery-codes/regenerate",
		`{"current_password":"test-password-1234"}`, cookies)
	regenResp, err := ts.Client().Do(regenReq) //nolint:gosec
	if err != nil {
		t.Fatalf("regen: %v", err)
	}
	defer regenResp.Body.Close() //nolint:errcheck,gosec

	if regenResp.StatusCode != http.StatusOK {
		t.Fatalf("regen: got %d, want 200", regenResp.StatusCode)
	}

	events := flushAndQueryEvents(t, ew, db, secure.EventMFARecoveryCodesGenerated)
	if len(events) == 0 {
		t.Error("expected EventMFARecoveryCodesGenerated event")
	}
}

// ── Disabled accounts in a pending sign-in ──────────────────────────────────

// Disabling an account does not change its token_version, so a pending token
// issued before the account was disabled must be refused by its own check.
func TestMFAVerify_RefusesUserDisabledAfterSignIn(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	reg := doRegister(t, ctx, ts, "verify-disabled@example.com", "test-password-1234")
	userID := uuid.MustParse(reg.UserID)
	secret := enrollTOTP(t, ctx, srv, userID)
	pending := pendingCookie(t, ctx, ts, "verify-disabled@example.com", "test-password-1234")
	if _, err := db.AdminDisableUser(ctx, userID); err != nil {
		t.Fatalf("AdminDisableUser: %v", err)
	}

	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatalf("generate TOTP: %v", err)
	}
	resp := doSessionRequest(t, ctx, ts, http.MethodPost, "/api/v1/auth/mfa/verify",
		fmt.Sprintf(`{"method":"totp","code":%q}`, code), []*http.Cookie{pending})
	defer resp.Body.Close() //nolint:errcheck,gosec // G104

	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.StatusCode)
	}
	if got := problemTypeOf(t, resp); got != problemTypePendingSessionInvalid {
		t.Errorf("problem type = %q, want %q", got, problemTypePendingSessionInvalid)
	}
	for _, name := range []string{"access_token", "refresh_token"} {
		if v := cookieValue(resp, name); v != "" {
			t.Errorf("disabled user got a %s cookie", name)
		}
	}
	if n := refreshTokenRows(t, db, userID); n != 0 {
		t.Errorf("refresh_tokens rows = %d, want 0", n)
	}
}

func TestEnrollment_RefusesDisabledUser(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	user, err := db.CreateUser(ctx, "enroll-disabled@example.com", "Enroll Disabled", dummyPasswordHash, 1)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	token, err := auth.IssuePendingToken(srv.jwtSecret(), user.ID, int(user.TokenVersion),
		[]string{"mfa_enrollment_required"}, nil, nil, time.Minute)
	if err != nil {
		t.Fatalf("IssuePendingToken: %v", err)
	}
	cookies := []*http.Cookie{requestCookie("mfa_pending_token", token)}

	// The token is accepted while the account is enabled.
	before := doSessionRequest(t, ctx, ts, http.MethodPost, "/api/v1/auth/mfa/totp/setup", "", cookies)
	before.Body.Close() //nolint:errcheck,gosec // G104
	if before.StatusCode != http.StatusOK {
		t.Fatalf("setup before disabling: status = %d, want 200", before.StatusCode)
	}

	if _, err := db.AdminDisableUser(ctx, user.ID); err != nil {
		t.Fatalf("AdminDisableUser: %v", err)
	}
	resp := doSessionRequest(t, ctx, ts, http.MethodPost, "/api/v1/auth/mfa/totp/setup", "", cookies)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104

	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("setup after disabling: status = %d, want 401", resp.StatusCode)
	}
	if got := problemTypeOf(t, resp); got != problemTypePendingSessionInvalid {
		t.Errorf("problem type = %q, want %q", got, problemTypePendingSessionInvalid)
	}
}

// The enrollment endpoints read the access token themselves, so they must
// refuse it for a disabled account or a token_version that has moved on, as
// they would refuse no token at all.
func TestEnrollment_RefusesAccessTokenOfDisabledOrStaleAccount(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	changes := []struct {
		name   string
		change func(t *testing.T, srv *Server, userID uuid.UUID)
	}{
		{"disabled user", func(t *testing.T, _ *Server, userID uuid.UUID) {
			if _, err := db.AdminDisableUser(ctx, userID); err != nil {
				t.Fatalf("AdminDisableUser: %v", err)
			}
		}},
		{"token version incremented", func(t *testing.T, srv *Server, userID uuid.UUID) {
			if _, err := srv.store.IncrementTokenVersion(ctx, userID); err != nil {
				t.Fatalf("IncrementTokenVersion: %v", err)
			}
		}},
	}
	for _, tc := range changes {
		t.Run(tc.name, func(t *testing.T) {
			srv, ts := newMFAServer(t, db)
			hash, err := auth.HashPassword("test-password-1234")
			if err != nil {
				t.Fatalf("HashPassword: %v", err)
			}
			user, err := db.CreateUser(ctx, fmt.Sprintf("enroll-access-%s@example.com", uuid.NewString()[:8]),
				"Enroll Access", hash, 1)
			if err != nil {
				t.Fatalf("CreateUser: %v", err)
			}
			access, err := auth.IssueAccessToken(srv.jwtSecret(), user.ID, int(user.TokenVersion), uuid.Nil, 15*time.Minute)
			if err != nil {
				t.Fatalf("IssueAccessToken: %v", err)
			}
			cookies := []*http.Cookie{requestCookie("access_token", access)}

			// The token is accepted before the change.
			before := doSessionRequest(t, ctx, ts, http.MethodPost, "/api/v1/auth/mfa/totp/setup", addMethodBody, cookies)
			before.Body.Close() //nolint:errcheck,gosec // G104
			if before.StatusCode != http.StatusOK {
				t.Fatalf("setup before the change: status = %d, want 200", before.StatusCode)
			}

			tc.change(t, srv, user.ID)
			resp := doSessionRequest(t, ctx, ts, http.MethodPost, "/api/v1/auth/mfa/totp/setup", addMethodBody, cookies)
			defer resp.Body.Close() //nolint:errcheck,gosec // G104

			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("setup after the change: status = %d, want 401", resp.StatusCode)
			}
			if cookieValue(resp, "mfa_enroll_token") != "" {
				t.Error("refused setup issued an enrollment token")
			}
			if n, err := srv.store.CountMFACredentialsByUser(ctx, user.ID); err != nil || n != 0 {
				t.Errorf("MFA credentials = %d (err %v), want 0", n, err)
			}
		})
	}
}

// The MFA management endpoints read the access token themselves, so they must
// refuse it for a disabled account or a token_version that has moved on, as
// they refuse an invalid token, and leave the account's MFA state unchanged.
func TestMFAManagement_RefusesAccessTokenOfDisabledOrStaleAccount(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	hash, err := auth.HashPassword("test-password-1234")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}

	changes := []struct {
		name   string
		change func(t *testing.T, srv *Server, userID uuid.UUID)
	}{
		{"disabled user", func(t *testing.T, _ *Server, userID uuid.UUID) {
			if _, err := db.AdminDisableUser(ctx, userID); err != nil {
				t.Fatalf("AdminDisableUser: %v", err)
			}
		}},
		{"token version incremented", func(t *testing.T, srv *Server, userID uuid.UUID) {
			if _, err := srv.store.IncrementTokenVersion(ctx, userID); err != nil {
				t.Fatalf("IncrementTokenVersion: %v", err)
			}
		}},
	}
	for _, tc := range changes {
		t.Run(tc.name, func(t *testing.T) {
			srv, ts := newMFAServer(t, db)
			user, err := db.CreateUser(ctx, fmt.Sprintf("manage-access-%s@example.com", uuid.NewString()[:8]),
				"Manage Access", hash, 1)
			if err != nil {
				t.Fatalf("CreateUser: %v", err)
			}
			enrollTOTP(t, ctx, srv, user.ID)
			enrollEmailOTP(t, ctx, srv, user.ID)
			codes, err := srv.store.GenerateRecoveryCodes(ctx, user.ID)
			if err != nil {
				t.Fatalf("GenerateRecoveryCodes: %v", err)
			}
			access, err := auth.IssueAccessToken(srv.jwtSecret(), user.ID, int(user.TokenVersion), uuid.Nil, 15*time.Minute)
			if err != nil {
				t.Fatalf("IssueAccessToken: %v", err)
			}
			cookies := []*http.Cookie{requestCookie("access_token", access)}

			// The token is accepted before the change.
			before := doSessionRequest(t, ctx, ts, http.MethodGet, "/api/v1/auth/mfa/methods", "", cookies)
			before.Body.Close() //nolint:errcheck,gosec // G104
			if before.StatusCode != http.StatusOK {
				t.Fatalf("methods before the change: status = %d, want 200", before.StatusCode)
			}

			tc.change(t, srv, user.ID)

			requests := []struct{ method, path, body string }{
				{http.MethodGet, "/api/v1/auth/mfa/methods", ""},
				{http.MethodPost, "/api/v1/auth/mfa/recovery-codes/regenerate", `{"current_password":"test-password-1234"}`},
				{http.MethodDelete, "/api/v1/auth/mfa/methods/email_otp", `{"current_password":"test-password-1234"}`},
			}
			for _, r := range requests {
				resp := doSessionRequest(t, ctx, ts, r.method, r.path, r.body, cookies)
				resp.Body.Close() //nolint:errcheck,gosec // G104
				if resp.StatusCode != http.StatusUnauthorized {
					t.Errorf("%s %s: status = %d, want 401", r.method, r.path, resp.StatusCode)
				}
			}

			if n, err := srv.store.CountMFACredentialsByUser(ctx, user.ID); err != nil || n != 2 {
				t.Errorf("MFA credentials = %d (err %v), want 2", n, err)
			}
			// Regeneration replaces every code, so an original code that still
			// verifies shows the codes were not regenerated.
			res, err := srv.store.AcceptMFACode(ctx, user.ID, store.RecoveryCode(codes[0]), nil)
			if err != nil {
				t.Fatalf("AcceptMFACode: %v", err)
			}
			if !res.Accepted {
				t.Error("the original recovery codes were replaced")
			}
		})
	}
}

// change-password reads the access token itself, so it must refuse the token
// of a disabled account even when the current password is right.
func TestChangePassword_RefusesAccessTokenOfDisabledUser(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	hash, err := auth.HashPassword("test-password-1234")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	user, err := db.CreateUser(ctx, "change-disabled@example.com", "Change Disabled", hash, 1)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	access, err := auth.IssueAccessToken(srv.jwtSecret(), user.ID, int(user.TokenVersion), uuid.Nil, 15*time.Minute)
	if err != nil {
		t.Fatalf("IssueAccessToken: %v", err)
	}
	if _, err := db.AdminDisableUser(ctx, user.ID); err != nil {
		t.Fatalf("AdminDisableUser: %v", err)
	}

	resp := doSessionRequest(t, ctx, ts, http.MethodPost, "/api/v1/auth/change-password",
		`{"current_password":"test-password-1234","new_password":"a-brand-new-password-1234"}`,
		[]*http.Cookie{requestCookie("access_token", access)})
	defer resp.Body.Close() //nolint:errcheck,gosec // G104

	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.StatusCode)
	}
	after, err := srv.store.GetUserByID(ctx, user.ID)
	if err != nil || after == nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	if after.PasswordHash.String != hash {
		t.Error("the password changed for a disabled user")
	}
}

// A forced password reset left as the last pending step must not let a user
// disabled after sign-in set a password and receive full tokens.
func TestChangePassword_PendingResetRefusesDisabledUser(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	user, err := db.CreateUser(ctx, "reset-disabled@example.com", "Reset Disabled", dummyPasswordHash, 1)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if _, err := db.AdminForcePasswordReset(ctx, user.ID); err != nil {
		t.Fatalf("AdminForcePasswordReset: %v", err)
	}
	forced, err := srv.store.GetUserByID(ctx, user.ID)
	if err != nil || forced == nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	token, err := auth.IssuePendingToken(srv.jwtSecret(), user.ID, int(forced.TokenVersion),
		[]string{"password_reset"}, nil, nil, time.Minute)
	if err != nil {
		t.Fatalf("IssuePendingToken: %v", err)
	}
	if _, err := db.AdminDisableUser(ctx, user.ID); err != nil {
		t.Fatalf("AdminDisableUser: %v", err)
	}

	resp := doSessionRequest(t, ctx, ts, http.MethodPost, "/api/v1/auth/change-password",
		`{"new_password":"a-brand-new-password-1234"}`, []*http.Cookie{requestCookie("mfa_pending_token", token)})
	defer resp.Body.Close() //nolint:errcheck,gosec // G104

	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.StatusCode)
	}
	if got := problemTypeOf(t, resp); got != problemTypePendingSessionInvalid {
		t.Errorf("problem type = %q, want %q", got, problemTypePendingSessionInvalid)
	}
	for _, name := range []string{"access_token", "refresh_token"} {
		if v := cookieValue(resp, name); v != "" {
			t.Errorf("disabled user got a %s cookie", name)
		}
	}
	if n := refreshTokenRows(t, db, user.ID); n != 0 {
		t.Errorf("refresh_tokens rows = %d, want 0", n)
	}
	after, err := srv.store.GetUserByID(ctx, user.ID)
	if err != nil || after == nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	if after.PasswordHash.String != dummyPasswordHash {
		t.Error("the password changed for a disabled user")
	}
}

// An MFA challenge for a pending session that is stale or belongs to a
// disabled account is refused for both methods: no pending token is
// reissued and no email code is created.
func TestMFAChallenge_RefusesInvalidatedPendingSession(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	changes := []struct {
		name   string
		change func(t *testing.T, srv *Server, userID uuid.UUID)
	}{
		{"disabled user", func(t *testing.T, _ *Server, userID uuid.UUID) {
			if _, err := db.AdminDisableUser(ctx, userID); err != nil {
				t.Fatalf("AdminDisableUser: %v", err)
			}
		}},
		{"token version incremented", func(t *testing.T, srv *Server, userID uuid.UUID) {
			if _, err := srv.store.IncrementTokenVersion(ctx, userID); err != nil {
				t.Fatalf("IncrementTokenVersion: %v", err)
			}
		}},
	}
	for _, change := range changes {
		for _, method := range []string{"totp", "email_otp"} {
			t.Run(change.name+"/"+method, func(t *testing.T) {
				srv, ts := newMFAServer(t, db)
				email := fmt.Sprintf("challenge-%s-%s@example.com", method, uuid.NewString()[:8])
				user, err := db.CreateUser(ctx, email, "Challenge User", dummyPasswordHash, 1)
				if err != nil {
					t.Fatalf("CreateUser: %v", err)
				}
				enrollTOTP(t, ctx, srv, user.ID)
				enrollEmailOTP(t, ctx, srv, user.ID)
				token, err := auth.IssuePendingToken(srv.jwtSecret(), user.ID, int(user.TokenVersion),
					[]string{"mfa_challenge"}, []string{"totp", "email_otp"}, nil, time.Minute)
				if err != nil {
					t.Fatalf("IssuePendingToken: %v", err)
				}
				change.change(t, srv, user.ID)

				resp := doSessionRequest(t, ctx, ts, http.MethodPost, "/api/v1/auth/mfa/challenge",
					fmt.Sprintf(`{"method":%q}`, method), []*http.Cookie{requestCookie("mfa_pending_token", token)})
				defer resp.Body.Close() //nolint:errcheck,gosec // G104

				if resp.StatusCode != http.StatusUnauthorized {
					t.Fatalf("status = %d, want 401", resp.StatusCode)
				}
				if got := problemTypeOf(t, resp); got != problemTypePendingSessionInvalid {
					t.Errorf("problem type = %q, want %q", got, problemTypePendingSessionInvalid)
				}
				if got := resp.Header.Values("Set-Cookie"); len(got) != 0 {
					t.Errorf("Set-Cookie = %v, want none", got)
				}
				n, err := srv.store.CountRecentEmailOTPChallenges(ctx, user.ID, time.Now().Add(-time.Hour))
				if err != nil {
					t.Fatalf("CountRecentEmailOTPChallenges: %v", err)
				}
				if n != 0 {
					t.Errorf("email OTP challenges = %d, want 0", n)
				}
			})
		}
	}
}
