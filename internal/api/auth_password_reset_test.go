// ABOUTME: Integration tests for password reset HTTP handlers (forgot-password, reset-password).
// ABOUTME: Uses real Postgres via testutil.NewTestDB and the full srv.Handler() stack.
package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// newPasswordResetServer creates a Server + httptest.Server for password reset
// tests. It sends its mail to the test binary's shared SMTP sink; each test reads
// its own mailbox (newMailbox).
func newPasswordResetServer(t *testing.T) (*testutil.TestDB, *httptest.Server) {
	t.Helper()
	db, _, ts := newPasswordResetServerWithBackground(t)
	return db, ts
}

// newPasswordResetServerWithBackground is newPasswordResetServer for a test that waits, with
// finishBackground, for the work a request leaves running.
func newPasswordResetServerWithBackground(t *testing.T) (*testutil.TestDB, *Server, *httptest.Server) {
	t.Helper()
	db := testutil.NewTestDB(t)
	smtp := testutil.SharedSMTP(t)
	cfg := &config.Config{ //nolint:exhaustruct // test: only relevant fields set
		JWTSecret:               "resettest-secret-key",
		RegistrationMode:        "open",
		Argon2MaxConcurrent:     5,
		PasswordResetTokenTTL:   1 * time.Hour,
		PasswordResetMaxPerHour: 3,
		SMTPHost:                smtp.Host,
		SMTPPort:                smtp.Port,
		SMTPFrom:                "test@example.com",
		ExternalURL:             "http://localhost:8080",
	}
	srv, err := NewServer(db.Store, cfg, ServerDeps{})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	t.Cleanup(srv.Close)
	return db, srv, ts
}

// finishBackground waits for the work that requests left running. The server refuses such
// work from then on.
func finishBackground(t *testing.T, srv *Server) {
	t.Helper()
	if !srv.background.stop(30 * time.Second) {
		t.Fatal("background work did not finish")
	}
}

func TestForgotPassword_ExistingUser(t *testing.T) {
	t.Parallel()
	db, ts := newPasswordResetServer(t)
	ctx := context.Background()

	mbx := newMailbox(t)

	// Register a user.
	doRegister(t, ctx, ts, mbx.Address, "test-password-1234")
	registered := wantMail(t, mbx, verifySubject)

	// Request password reset.
	body := fmt.Sprintf(`{"email":%q}`, mbx.Address)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/forgot-password", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("got %d, want 200", resp.StatusCode)
	}

	// The token is stored and the reset email sent in the background; wait for them.
	resetID := requireNewID(t, registered, wantMail(t, mbx, verifySubject, resetSubject))

	// Verify token was created in DB.
	user, err := db.GetUserByEmail(ctx, mbx.Address)
	if err != nil || user == nil {
		t.Fatalf("GetUserByEmail: %v", err)
	}
	count, err := db.CountRecentPasswordResetTokens(ctx, user.ID, time.Now().Add(-1*time.Minute))
	if err != nil {
		t.Fatalf("CountRecentPasswordResetTokens: %v", err)
	}
	if count != 1 {
		t.Errorf("token count = %d, want 1", count)
	}

	// Follow the emailed link as the user does: the reset page posts its token.
	token := mailedToken(t, mbx, resetID, "http://localhost:8080/reset-password?token=")
	resetResp := doResetPassword(t, ctx, ts, token, "mailed-link-password-123")
	defer resetResp.Body.Close() //nolint:errcheck,gosec // G104
	if resetResp.StatusCode != http.StatusOK {
		t.Fatalf("reset with the emailed link's token: got %d, want 200", resetResp.StatusCode)
	}
	loginResp := doLogin(t, ctx, ts, mbx.Address, "mailed-link-password-123")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("login with the password set through the emailed link: got %d, want 200", loginResp.StatusCode)
	}
}

// TestForgotPassword_EmailIsBackgroundWork sends the reset email to a mail server that
// accepts the connection and says nothing, and expects the send to be work that Close waits
// for.
func TestForgotPassword_EmailIsBackgroundWork(t *testing.T) { // not parallel: it replaces the default logger
	db := testutil.NewTestDB(t)
	smtp, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { smtp.Close() })              //nolint:errcheck,gosec // test
	srv, err := NewServer(db.Store, &config.Config{ //nolint:exhaustruct // test: only relevant fields set
		JWTSecret:               "resettest-secret-key",
		PasswordResetTokenTTL:   time.Hour,
		PasswordResetMaxPerHour: 3,
		SMTPHost:                "127.0.0.1",
		SMTPPort:                smtp.Addr().(*net.TCPAddr).Port,
		SMTPFrom:                "test@example.com",
	}, ServerDeps{}) //nolint:exhaustruct // test
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(srv.Close)
	const address = "background-reset@example.com"
	db.MustCreateUser(t, t.Context(), address, "Reset", "fakehash", 1)
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)

	input := &forgotPasswordInput{} //nolint:exhaustruct // test
	input.Body.Email = address
	if _, err := srv.forgotPasswordHandler(t.Context(), input); err != nil {
		t.Fatalf("forgot password: %v", err)
	}
	conn, err := smtp.Accept()
	if err != nil {
		t.Fatalf("accept the send: %v", err)
	}
	if srv.background.stop(time.Second) {
		t.Error("the server has no work in flight while the reset email is being sent")
	}
	if err := conn.Close(); err != nil {
		t.Errorf("close the mail connection: %v", err)
	}
	if !srv.background.stop(30 * time.Second) {
		t.Fatal("the send did not end after its connection closed")
	}
	if records := logs.JSONRecords(t, "msg", "forgot-password: send email failed"); len(records) != 1 {
		t.Errorf("%d records of the failed send, want 1: %s", len(records), logs)
	}
}

func TestForgotPassword_NonexistentUser(t *testing.T) {
	t.Parallel()
	_, ts := newPasswordResetServer(t)
	ctx := context.Background()
	mbx := newMailbox(t) // an address with no user

	// Request reset for nonexistent email — should still return 200.
	body := fmt.Sprintf(`{"email":%q}`, mbx.Address)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/forgot-password", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("got %d, want 200 (no enumeration)", resp.StatusCode)
	}
	// An unknown address gets no email: the handler returns before sending.
	wantMail(t, mbx)
}

func TestForgotPassword_RateLimit(t *testing.T) {
	t.Parallel()
	db, srv, ts := newPasswordResetServerWithBackground(t)
	ctx := context.Background()

	mbx := newMailbox(t)
	doRegister(t, ctx, ts, mbx.Address, "test-password-1234")
	user, err := db.GetUserByEmail(ctx, mbx.Address)
	if err != nil {
		t.Fatalf("setup: GetUserByEmail: %v", err)
	}
	wantMail(t, mbx, verifySubject)

	// Send 3 requests (max per hour).
	for i := range 3 {
		body := fmt.Sprintf(`{"email":%q}`, mbx.Address)
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/forgot-password", bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		resp.Body.Close() //nolint:errcheck,gosec // G104
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("request %d: got %d, want 200", i, resp.StatusCode)
		}
	}
	// The three accepted requests each send a reset email in the background.
	delivered := wantMail(t, mbx, verifySubject, resetSubject, resetSubject, resetSubject)

	// 4th request: still returns 200 (anti-enumeration), but no new token is created.
	body := fmt.Sprintf(`{"email":%q}`, mbx.Address)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/forgot-password", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("4th request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("4th request: got %d, want 200 (silent rate limit)", resp.StatusCode)
	}

	finishBackground(t, srv)

	// Verify: only 3 tokens created, not 4.
	count, err := db.CountRecentPasswordResetTokens(ctx, user.ID, time.Now().Add(-1*time.Minute))
	if err != nil {
		t.Fatalf("CountRecentPasswordResetTokens: %v", err)
	}
	if count != 3 {
		t.Errorf("token count = %d, want 3 (4th request should be silently dropped)", count)
	}
	// The dropped request sends nothing: a snapshot still holds the same four.
	requireSameIDs(t, delivered, mbx.ListMessages(t))
}

// TestForgotPassword_AnswersEveryAddressAlike requires the same status, headers and body for
// an address that gets a mail, one over the hourly limit, a disabled account's and an unknown
// one. The limit is no failure, so it leaves no error in the log.
func TestForgotPassword_AnswersEveryAddressAlike(t *testing.T) { // not parallel: it replaces the default logger
	db, srv, ts := newPasswordResetServerWithBackground(t)
	ctx := t.Context()
	mbx := newMailbox(t)
	user := db.MustCreateUser(t, ctx, mbx.Address, "Reset", "fakehash", 1)
	disabled := createDisabledUser(t, ctx, db, "disabled-"+uuid.NewString()+"@example.com")
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)

	ask := func(address string) string {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/forgot-password",
			bytes.NewBufferString(fmt.Sprintf(`{"email":%q}`, address)))
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		defer resp.Body.Close() //nolint:errcheck,gosec // G104
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		for _, perRequest := range []string{"Date", "X-Request-Id"} {
			resp.Header.Del(perRequest)
		}
		return fmt.Sprintf("%d %v %s", resp.StatusCode, resp.Header, body)
	}

	unknown := ask("unknown-" + uuid.NewString() + "@example.com")
	if !strings.Contains(unknown, forgotPasswordResponse) {
		t.Errorf("unknown address: answer = %s, want the message %q", unknown, forgotPasswordResponse)
	}
	for i := range 3 {
		if got := ask(mbx.Address); got != unknown {
			t.Errorf("mail %d: answer = %s, want %s", i+1, got, unknown)
		}
	}
	if got := ask(mbx.Address); got != unknown {
		t.Errorf("over the limit: answer = %s, want %s", got, unknown)
	}
	if got := ask(disabled.Email); got != unknown {
		t.Errorf("disabled account: answer = %s, want %s", got, unknown)
	}

	finishBackground(t, srv)
	wantMail(t, mbx, resetSubject, resetSubject, resetSubject)
	if count, err := db.CountRecentPasswordResetTokens(ctx, user.ID, time.Now().Add(-time.Minute)); err != nil || count != 3 {
		t.Errorf("reset tokens = %d (%v), want 3", count, err)
	}
	if records := logs.JSONRecords(t, "level", "ERROR"); len(records) != 0 {
		t.Errorf("errors logged: %s", logs)
	}
}

// TestForgotPassword_AnswersBeforeTheTokenIsStored holds the lock on the user's row, which
// storing a token waits for. The answer does not wait, so its time does not tell an address
// with an account from an unknown one.
func TestForgotPassword_AnswersBeforeTheTokenIsStored(t *testing.T) {
	t.Parallel()
	db, srv, _ := newPasswordResetServerWithBackground(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	mbx := newMailbox(t)
	user := db.MustCreateUser(t, ctx, mbx.Address, "Reset", "fakehash", 1)

	tx, err := db.DB().BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	if _, err := tx.ExecContext(ctx, `SELECT 1 FROM users WHERE id = $1 FOR NO KEY UPDATE`, user.ID); err != nil {
		t.Fatalf("lock user: %v", err)
	}
	input := &forgotPasswordInput{} //nolint:exhaustruct // test
	input.Body.Email = mbx.Address
	if _, err := srv.forgotPasswordHandler(ctx, input); err != nil {
		t.Fatalf("forgot password: %v", err)
	}
	if err := ctx.Err(); err != nil {
		t.Fatalf("the answer waited for the lock on the user's row: %v", err)
	}
	db.WaitForLockWait(t, t.Context(), "name: LockUserForCredentialChange", nil)
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
	wantMail(t, mbx, resetSubject)
}

func TestResetPassword_ValidToken(t *testing.T) {
	t.Parallel()
	db, ts := newPasswordResetServer(t)
	ctx := context.Background()

	mbx := newMailbox(t)
	doRegister(t, ctx, ts, mbx.Address, "test-password-1234")
	wantMail(t, mbx, verifySubject)

	// Request password reset.
	forgotBody := fmt.Sprintf(`{"email":%q}`, mbx.Address)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/forgot-password", bytes.NewBufferString(forgotBody))
	req.Header.Set("Content-Type", "application/json")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("forgot request: %v", err)
	}
	resp.Body.Close() //nolint:errcheck,gosec // G104
	// The reset email is sent in the background; wait for it.
	wantMail(t, mbx, verifySubject, resetSubject)

	// Extract the token from DB (in a real scenario, user gets it via email).
	user, err := db.GetUserByEmail(ctx, mbx.Address)
	if err != nil {
		t.Fatalf("setup: GetUserByEmail: %v", err)
	}
	// We need to find the token. Since we can't easily extract the raw token from the handler,
	// we'll create one directly and test the reset endpoint.
	tokenBytes := make([]byte, 32)
	for i := range tokenBytes {
		tokenBytes[i] = byte(i)
	}
	tokenHex := hex.EncodeToString(tokenBytes)
	tokenHash := sha256.Sum256(tokenBytes)
	expiresAt := time.Now().Add(1 * time.Hour)

	if err := db.CreatePasswordResetToken(ctx, user.ID, tokenHash[:], expiresAt, 5); err != nil {
		t.Fatalf("CreatePasswordResetToken: %v", err)
	}

	// Reset the password.
	resetBody := fmt.Sprintf(`{"token":%q,"new_password":"brand-new-password-123"}`, tokenHex)
	req, _ = http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/reset-password", bytes.NewBufferString(resetBody))
	req.Header.Set("Content-Type", "application/json")
	resp, err = ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("reset request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104

	if resp.StatusCode != http.StatusOK {
		var errBody json.RawMessage
		json.NewDecoder(resp.Body).Decode(&errBody) //nolint:errcheck,gosec // G104: diagnostic decode in test
		t.Fatalf("reset: got %d, want 200. body: %s", resp.StatusCode, errBody)
	}

	// Verify: login with old password should fail, new password should succeed.
	loginResp := doLogin(t, ctx, ts, mbx.Address, "brand-new-password-123")
	defer loginResp.Body.Close() //nolint:errcheck,gosec
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("login with new password: got %d, want 200", loginResp.StatusCode)
	}
}

func TestResetPassword_ExpiredToken(t *testing.T) {
	t.Parallel()
	db, ts := newPasswordResetServer(t)
	ctx := context.Background()

	mbx := newMailbox(t)
	doRegister(t, ctx, ts, mbx.Address, "test-password-1234")
	wantMail(t, mbx, verifySubject)

	user, err := db.GetUserByEmail(ctx, mbx.Address)
	if err != nil {
		t.Fatalf("setup: GetUserByEmail: %v", err)
	}

	// Create an expired token directly in DB.
	tokenBytes := []byte("expired-reset-token-bytes-32char")
	tokenHex := hex.EncodeToString(tokenBytes)
	tokenHash := sha256.Sum256(tokenBytes)
	if err := db.CreatePasswordResetToken(ctx, user.ID, tokenHash[:], time.Now().Add(-1*time.Hour), 5); err != nil {
		t.Fatalf("CreatePasswordResetToken: %v", err)
	}

	resetBody := fmt.Sprintf(`{"token":%q,"new_password":"brand-new-password-123"}`, tokenHex)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/reset-password", bytes.NewBufferString(resetBody))
	req.Header.Set("Content-Type", "application/json")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("reset request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expired token: got %d, want 400", resp.StatusCode)
	}
}

func TestResetPassword_UsedToken(t *testing.T) {
	t.Parallel()
	db, ts := newPasswordResetServer(t)
	ctx := context.Background()

	mbx := newMailbox(t)
	doRegister(t, ctx, ts, mbx.Address, "test-password-1234")
	wantMail(t, mbx, verifySubject)
	user, err := db.GetUserByEmail(ctx, mbx.Address)
	if err != nil {
		t.Fatalf("setup: GetUserByEmail: %v", err)
	}

	tokenBytes := []byte("used-reset-token-bytes-32-chars!")
	tokenHex := hex.EncodeToString(tokenBytes)
	tokenHash := sha256.Sum256(tokenBytes)
	if err := db.CreatePasswordResetToken(ctx, user.ID, tokenHash[:], time.Now().Add(1*time.Hour), 5); err != nil {
		t.Fatalf("CreatePasswordResetToken: %v", err)
	}

	// Use the token once.
	resetBody := fmt.Sprintf(`{"token":%q,"new_password":"first-new-password-123"}`, tokenHex)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/reset-password", bytes.NewBufferString(resetBody))
	req.Header.Set("Content-Type", "application/json")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("first reset: %v", err)
	}
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first reset: got %d, want 200", resp.StatusCode)
	}

	// Try to use it again — should fail.
	resetBody2 := fmt.Sprintf(`{"token":%q,"new_password":"second-new-password-12"}`, tokenHex)
	req, _ = http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/reset-password", bytes.NewBufferString(resetBody2))
	req.Header.Set("Content-Type", "application/json")
	resp, err = ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("second reset: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("used token: got %d, want 400", resp.StatusCode)
	}
}

func TestResetPassword_InvalidToken(t *testing.T) {
	t.Parallel()
	_, ts := newPasswordResetServer(t)
	ctx := context.Background()

	resetBody := fmt.Sprintf(`{"token":%q,"new_password":"brand-new-password-123"}`, hex.EncodeToString(make([]byte, 32)))
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/reset-password", bytes.NewBufferString(resetBody))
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

func TestResetPassword_WeakPassword(t *testing.T) {
	t.Parallel()
	db, ts := newPasswordResetServer(t)
	ctx := context.Background()

	mbx := newMailbox(t)
	doRegister(t, ctx, ts, mbx.Address, "test-password-1234")
	wantMail(t, mbx, verifySubject)
	user, err := db.GetUserByEmail(ctx, mbx.Address)
	if err != nil {
		t.Fatalf("setup: GetUserByEmail: %v", err)
	}

	tokenBytes := []byte("weak-password-token-bytes-32chr!")
	tokenHex := hex.EncodeToString(tokenBytes)
	tokenHash := sha256.Sum256(tokenBytes)
	if err := db.CreatePasswordResetToken(ctx, user.ID, tokenHash[:], time.Now().Add(1*time.Hour), 5); err != nil {
		t.Fatalf("CreatePasswordResetToken: %v", err)
	}

	// Try to reset with a too-short password (< 16 chars).
	resetBody := fmt.Sprintf(`{"token":%q,"new_password":"short"}`, tokenHex)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/reset-password", bytes.NewBufferString(resetBody))
	req.Header.Set("Content-Type", "application/json")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104

	// huma validates minLength:"16" and returns 422.
	if resp.StatusCode != http.StatusUnprocessableEntity && resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("weak password: got %d, want 422 or 400", resp.StatusCode)
	}
}

func TestResetPassword_ConcurrentUse(t *testing.T) {
	t.Parallel()
	db, ts := newPasswordResetServer(t)
	ctx := context.Background()

	// Register a user.
	mbx := newMailbox(t)
	doRegister(t, ctx, ts, mbx.Address, "test-password-1234")
	wantMail(t, mbx, verifySubject)
	user, err := db.GetUserByEmail(ctx, mbx.Address)
	if err != nil || user == nil {
		t.Fatalf("GetUserByEmail: %v", err)
	}

	// Insert a known token directly in DB.
	tokenBytes := []byte("concurrent-test-token-32-bytes!!")
	tokenHex := hex.EncodeToString(tokenBytes)
	tokenHash := sha256.Sum256(tokenBytes)
	expiresAt := time.Now().Add(1 * time.Hour)
	if err := db.CreatePasswordResetToken(ctx, user.ID, tokenHash[:], expiresAt, 5); err != nil {
		t.Fatalf("CreatePasswordResetToken: %v", err)
	}

	// Race two reset requests using a barrier for reliable concurrency.
	ready := make(chan struct{})
	var wg sync.WaitGroup
	results := make([]int, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-ready // wait for barrier
			resetBody := fmt.Sprintf(`{"token":%q,"new_password":"concurrent-password-%d!"}`, tokenHex, idx)
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/reset-password", bytes.NewBufferString(resetBody))
			req.Header.Set("Content-Type", "application/json")
			resp, reqErr := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
			if reqErr != nil {
				t.Errorf("request %d: %v", idx, reqErr)
				return
			}
			defer resp.Body.Close() //nolint:errcheck,gosec // G104
			results[idx] = resp.StatusCode
		}(i)
	}
	close(ready) // release both goroutines simultaneously
	wg.Wait()

	// Exactly one should succeed (200), one should fail (400).
	successes := 0
	for _, code := range results {
		if code == http.StatusOK {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("expected exactly 1 success, got %d (status codes: %v)", successes, results)
	}
}

// newPasswordResetMFAServer creates a Server + httptest.Server with MFA config
// for testing MFA gating in the password reset flow. It sends its mail to the
// test binary's shared SMTP sink.
func newPasswordResetMFAServer(t *testing.T) (*testutil.TestDB, *Server, *httptest.Server) {
	t.Helper()
	db := testutil.NewTestDB(t)
	smtp := testutil.SharedSMTP(t)
	cfg := &config.Config{ //nolint:exhaustruct,gosec // test: only relevant fields; G101 false positive on test secret
		JWTSecret:               "resetmfa-test-secret-32-bytes!!",
		RegistrationMode:        "open",
		Argon2MaxConcurrent:     5,
		PasswordResetTokenTTL:   1 * time.Hour,
		PasswordResetMaxPerHour: 3,
		SMTPHost:                smtp.Host,
		SMTPPort:                smtp.Port,
		SMTPFrom:                "test@example.com",
		ExternalURL:             "http://localhost:8080",
		MFAPendingTokenTTL:      5 * time.Minute,
		SSOEncryptionKey:        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", // 64 hex chars = 32 bytes
	}
	srv, err := NewServer(db.Store, cfg, ServerDeps{})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	t.Cleanup(srv.Close)
	return db, srv, ts
}

// createResetToken inserts a password reset token directly in the DB and returns
// the hex-encoded plaintext token for use in the reset endpoint.
func createResetToken(t *testing.T, ctx context.Context, db *testutil.TestDB, userID uuid.UUID) string {
	t.Helper()
	tokenBytes := make([]byte, 32)
	for i := range tokenBytes {
		tokenBytes[i] = byte(i + 1) // non-zero deterministic bytes
	}
	tokenHex := hex.EncodeToString(tokenBytes)
	tokenHash := sha256.Sum256(tokenBytes)
	expiresAt := time.Now().Add(1 * time.Hour)
	if err := db.CreatePasswordResetToken(ctx, userID, tokenHash[:], expiresAt, 5); err != nil {
		t.Fatalf("CreatePasswordResetToken: %v", err)
	}
	return tokenHex
}

// doResetPassword calls POST /api/v1/auth/reset-password and returns the response.
// Caller must close resp.Body.
func doResetPassword(t *testing.T, ctx context.Context, ts *httptest.Server, tokenHex, newPassword string) *http.Response {
	t.Helper()
	body := fmt.Sprintf(`{"token":%q,"new_password":%q}`, tokenHex, newPassword)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/reset-password", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("reset request: %v", err)
	}
	return resp
}

func TestResetPassword_WithMFAEnrolled_ReturnsPendingToken(t *testing.T) {
	t.Parallel()
	db, srv, ts := newPasswordResetMFAServer(t)
	ctx := context.Background()

	// Register user and enroll TOTP.
	mbx := newMailbox(t)
	reg := doRegister(t, ctx, ts, mbx.Address, "test-password-1234")
	wantMail(t, mbx, verifySubject)
	userID, err := uuid.Parse(reg.UserID)
	if err != nil {
		t.Fatalf("parse user ID: %v", err)
	}
	enrollTOTP(t, ctx, srv, userID)

	// Create a reset token and complete password reset.
	tokenHex := createResetToken(t, ctx, db, userID)
	resp := doResetPassword(t, ctx, ts, tokenHex, "brand-new-password-123")
	defer resp.Body.Close() //nolint:errcheck,gosec // G104

	if resp.StatusCode != http.StatusOK {
		var errBody json.RawMessage
		json.NewDecoder(resp.Body).Decode(&errBody) //nolint:errcheck,gosec // diagnostic decode
		t.Fatalf("reset: got %d, want 200. body: %s", resp.StatusCode, errBody)
	}

	// Parse response body — must have pending=["mfa_challenge"] and methods=["totp"].
	var body struct {
		Pending []string `json:"pending"`
		Methods []string `json:"methods"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if len(body.Pending) != 1 || body.Pending[0] != "mfa_challenge" {
		t.Errorf("pending = %v, want [mfa_challenge]", body.Pending)
	}
	if len(body.Methods) != 1 || body.Methods[0] != "totp" {
		t.Errorf("methods = %v, want [totp]", body.Methods)
	}

	// Must have mfa_pending_token cookie.
	if cookieValue(resp, "mfa_pending_token") == "" {
		t.Error("mfa_pending_token cookie not set")
	}
	// Must NOT have access/refresh tokens.
	if cookieValue(resp, "access_token") != "" {
		t.Error("access_token cookie should not be set during MFA gating")
	}
	if cookieValue(resp, "refresh_token") != "" {
		t.Error("refresh_token cookie should not be set during MFA gating")
	}
}

func TestResetPassword_NoMFA_Mandated_ReturnsPendingToken(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	// Create server with site-wide MFA mandate for site admins. It sends its
	// mail to the test binary's shared SMTP sink.
	smtp := testutil.SharedSMTP(t)
	cfg := &config.Config{ //nolint:exhaustruct // test: only relevant fields set
		JWTSecret:               "resetmfa-mandate-secret-32bytes",
		RegistrationMode:        "open",
		Argon2MaxConcurrent:     5,
		PasswordResetTokenTTL:   1 * time.Hour,
		PasswordResetMaxPerHour: 3,
		SMTPHost:                smtp.Host,
		SMTPPort:                smtp.Port,
		SMTPFrom:                "test@example.com",
		ExternalURL:             "http://localhost:8080",
		MFAPendingTokenTTL:      5 * time.Minute,
		MFARequiredSiteAdmins:   true,
		SSOEncryptionKey:        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	}
	srv, err := NewServer(db.Store, cfg, ServerDeps{})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	t.Cleanup(srv.Close)

	// Register user — first user becomes site admin.
	mbx := newMailbox(t)
	reg := doRegister(t, ctx, ts, mbx.Address, "test-password-1234")
	wantMail(t, mbx, verifySubject)
	userID, err := uuid.Parse(reg.UserID)
	if err != nil {
		t.Fatalf("parse user ID: %v", err)
	}
	// Mark user as site admin via raw SQL.
	if _, saErr := db.Pool().Exec(ctx, "UPDATE users SET is_site_admin = true WHERE id = $1", userID); saErr != nil {
		t.Fatalf("set site admin: %v", saErr)
	}

	// Create reset token and complete password reset.
	tokenHex := createResetToken(t, ctx, db, userID)
	resp := doResetPassword(t, ctx, ts, tokenHex, "brand-new-password-123")
	defer resp.Body.Close() //nolint:errcheck,gosec // G104

	if resp.StatusCode != http.StatusOK {
		var errBody json.RawMessage
		json.NewDecoder(resp.Body).Decode(&errBody) //nolint:errcheck,gosec
		t.Fatalf("reset: got %d, want 200. body: %s", resp.StatusCode, errBody)
	}

	var body struct {
		Pending []string `json:"pending"`
		Methods []string `json:"methods"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if len(body.Pending) != 1 || body.Pending[0] != "mfa_enrollment_required" {
		t.Errorf("pending = %v, want [mfa_enrollment_required]", body.Pending)
	}

	// Must have mfa_pending_token cookie.
	if cookieValue(resp, "mfa_pending_token") == "" {
		t.Error("mfa_pending_token cookie not set")
	}
}

func TestResetPassword_NoMFA_NotRequired_ReturnsEmpty(t *testing.T) {
	t.Parallel()
	db, _, ts := newPasswordResetMFAServer(t)
	ctx := context.Background()

	// Register user (no MFA enrolled, no mandate).
	mbx := newMailbox(t)
	reg := doRegister(t, ctx, ts, mbx.Address, "test-password-1234")
	wantMail(t, mbx, verifySubject)
	userID, err := uuid.Parse(reg.UserID)
	if err != nil {
		t.Fatalf("parse user ID: %v", err)
	}

	// Create reset token and complete password reset.
	tokenHex := createResetToken(t, ctx, db, userID)
	resp := doResetPassword(t, ctx, ts, tokenHex, "brand-new-password-123")
	defer resp.Body.Close() //nolint:errcheck,gosec // G104

	if resp.StatusCode != http.StatusOK {
		var errBody json.RawMessage
		json.NewDecoder(resp.Body).Decode(&errBody) //nolint:errcheck,gosec
		t.Fatalf("reset: got %d, want 200. body: %s", resp.StatusCode, errBody)
	}

	var body struct {
		Pending []string `json:"pending"`
		Methods []string `json:"methods"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if len(body.Pending) != 0 {
		t.Errorf("pending = %v, want empty (no MFA required)", body.Pending)
	}

	// Must NOT have mfa_pending_token cookie.
	if cookieValue(resp, "mfa_pending_token") != "" {
		t.Error("mfa_pending_token cookie should not be set when no MFA required")
	}
	// Must NOT have access/refresh tokens (password reset doesn't start a session).
	if cookieValue(resp, "access_token") != "" {
		t.Error("access_token cookie should not be set from password reset")
	}
}

// A password reset forgets the user's remembered devices, as a password change
// does: the reset's own sign-in and the ones after it need the MFA challenge.
func TestResetPassword_ForgetsRememberedDevices(t *testing.T) {
	t.Parallel()
	db, srv, ts := newPasswordResetMFAServer(t)
	ctx := context.Background()

	mbx := newMailbox(t)
	reg := doRegister(t, ctx, ts, mbx.Address, "test-password-1234")
	wantMail(t, mbx, verifySubject)
	userID := uuid.MustParse(reg.UserID)
	enrollTOTP(t, ctx, srv, userID)
	const deviceToken = "device-token-before-reset" //nolint:gosec // G101: test token
	if err := db.CreateRememberDeviceToken(ctx, userID, 1, sha256Hex(deviceToken), time.Now().Add(30*24*time.Hour)); err != nil {
		t.Fatalf("CreateRememberDeviceToken: %v", err)
	}

	const newPassword = "brand-new-password-123" //nolint:gosec // G101: test credentials
	resp := doResetPassword(t, ctx, ts, createResetToken(t, ctx, db, userID), newPassword)
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("reset: got %d, want 200", resp.StatusCode)
	}

	loginResp := loginWithDeviceToken(t, ctx, ts, mbx.Address, newPassword, deviceToken)
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	requireMFAChallengePending(t, loginResp)
}

// Setting a new password invalidates every other outstanding reset link of the user,
// whether the password was set through a link or by change-password.
func TestPasswordChange_InvalidatesOtherResetLinks(t *testing.T) {
	t.Parallel()
	const password, newPassword = "test-password-1234", "brand-new-password-123"
	for _, tc := range []struct {
		name string
		set  func(t *testing.T, ctx context.Context, db *testutil.TestDB, ts *httptest.Server, email string, userID uuid.UUID) int
	}{
		{"reset-password", func(t *testing.T, ctx context.Context, db *testutil.TestDB, ts *httptest.Server, _ string, userID uuid.UUID) int {
			resp := doResetPassword(t, ctx, ts, createResetToken(t, ctx, db, userID), newPassword)
			defer resp.Body.Close() //nolint:errcheck,gosec // G104
			return resp.StatusCode
		}},
		{"change-password", func(t *testing.T, ctx context.Context, _ *testutil.TestDB, ts *httptest.Server, email string, _ uuid.UUID) int {
			loginResp := doLogin(t, ctx, ts, email, password)
			loginResp.Body.Close() //nolint:errcheck,gosec // G104
			status, _ := sendWithCookies(t, ctx, ts, http.MethodPost, "/api/v1/auth/change-password",
				fmt.Sprintf(`{"current_password":%q,"new_password":%q}`, password, newPassword), authedCookies(t, loginResp))
			return status
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			db, ts := newPasswordResetServer(t)
			ctx := context.Background()
			mbx := newMailbox(t)
			userID := uuid.MustParse(doRegister(t, ctx, ts, mbx.Address, password).UserID)
			wantMail(t, mbx, verifySubject)
			linkToken := []byte("link-mailed-before-the-change-32")
			link, linkHash := hex.EncodeToString(linkToken), sha256.Sum256(linkToken)
			if err := db.CreatePasswordResetToken(ctx, userID, linkHash[:], time.Now().Add(time.Hour), 5); err != nil {
				t.Fatalf("CreatePasswordResetToken: %v", err)
			}

			if status := tc.set(t, ctx, db, ts, mbx.Address, userID); status != http.StatusOK {
				t.Fatalf("set password: got %d, want 200", status)
			}
			resp := doResetPassword(t, ctx, ts, link, "password-from-the-old-link")
			resp.Body.Close() //nolint:errcheck,gosec // G104
			if resp.StatusCode != http.StatusBadRequest {
				t.Errorf("reset with the other link: got %d, want 400", resp.StatusCode)
			}
			loginResp := doLogin(t, ctx, ts, mbx.Address, newPassword)
			loginResp.Body.Close() //nolint:errcheck,gosec // G104
			if loginResp.StatusCode != http.StatusOK {
				t.Errorf("login with the new password: got %d, want 200", loginResp.StatusCode)
			}
		})
	}
}

// A reset refused because every password-hashing slot is busy leaves the link usable:
// the 503 asks the user to retry. A token that is not valid is refused before the
// slot is taken, so it costs no password hash.
func TestResetPassword_BusyKeepsLink(t *testing.T) {
	t.Parallel()
	db, srv, ts := newPasswordResetMFAServer(t)
	ctx := context.Background()
	mbx := newMailbox(t)
	userID := uuid.MustParse(doRegister(t, ctx, ts, mbx.Address, "test-password-1234").UserID)
	wantMail(t, mbx, verifySubject)
	link := createResetToken(t, ctx, db, userID)
	const newPassword = "brand-new-password-123"

	taken := 0
	for srv.acquireArgon2() {
		taken++
	}
	busyResp := doResetPassword(t, ctx, ts, link, newPassword)
	busyResp.Body.Close() //nolint:errcheck,gosec // G104
	unknownResp := doResetPassword(t, ctx, ts, strings.Repeat("ab", 32), newPassword)
	unknownResp.Body.Close() //nolint:errcheck,gosec // G104
	for range taken {
		srv.releaseArgon2()
	}
	if busyResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("reset with every slot busy: got %d, want 503", busyResp.StatusCode)
	}
	if unknownResp.StatusCode != http.StatusBadRequest {
		t.Errorf("unknown token with every slot busy: got %d, want 400", unknownResp.StatusCode)
	}

	resp := doResetPassword(t, ctx, ts, link, newPassword)
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("retry with the same link: got %d, want 200", resp.StatusCode)
	}
	loginResp := doLogin(t, ctx, ts, mbx.Address, newPassword)
	loginResp.Body.Close() //nolint:errcheck,gosec // G104
	if loginResp.StatusCode != http.StatusOK {
		t.Errorf("login with the new password: got %d, want 200", loginResp.StatusCode)
	}
}
