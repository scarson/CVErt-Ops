// ABOUTME: Integration tests for auth HTTP handlers (register, login, refresh, logout, me).
// ABOUTME: Uses real Postgres via testutil.NewTestDB and the full srv.Handler() stack.
package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/time/rate"

	"github.com/scarson/cvert-ops/internal/auth"
	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/secure"
	"github.com/scarson/cvert-ops/internal/store"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// cookieValue extracts the value of a named cookie from an HTTP response.
// Returns "" if not found.
func cookieValue(resp *http.Response, name string) string {
	for _, c := range resp.Cookies() {
		if c.Name == name {
			return c.Value
		}
	}
	return ""
}

// doRegister registers a user and returns the parsed response body.
// Fails the test if the response status is not 201.
func doRegister(t *testing.T, ctx context.Context, ts *httptest.Server, email, password string) struct {
	UserID string `json:"user_id"`
	OrgID  string `json:"org_id"`
} {
	t.Helper()
	body := fmt.Sprintf(`{"email":%q,"password":%q}`, email, password)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/register", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("register request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("register: got %d, want 201", resp.StatusCode)
	}
	var out struct {
		UserID string `json:"user_id"`
		OrgID  string `json:"org_id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("register decode: %v", err)
	}
	return out
}

// doLogin logs in and returns the response (caller must close Body).
func doLogin(t *testing.T, ctx context.Context, ts *httptest.Server, email, password string) *http.Response {
	t.Helper()
	body := fmt.Sprintf(`{"email":%q,"password":%q}`, email, password)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/login", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("login request: %v", err)
	}
	return resp
}

// testJWTSecret is the JWT signing secret of the servers these tests start.
const testJWTSecret = "regtestsecret"

// newRegisterServer creates a full Server + httptest.Server for auth handler tests.
func newRegisterServer(t *testing.T, db *testutil.TestDB, regMode string) (*Server, *httptest.Server) {
	t.Helper()
	return newRegisterServerWithSecrets(t, db, regMode, testJWTSecret, "")
}

// newRegisterServerWithSecrets creates a full Server + httptest.Server for auth
// handler tests that signs with jwtSecret and also accepts tokens signed with
// jwtSecretPrevious ("" for none), as during a signing-key rotation.
func newRegisterServerWithSecrets(t *testing.T, db *testutil.TestDB, regMode, jwtSecret, jwtSecretPrevious string) (*Server, *httptest.Server) {
	t.Helper()
	return newRegisterServerWithDeps(t, db, regMode, jwtSecret, jwtSecretPrevious, ServerDeps{})
}

// newRegisterServerWithEvents creates a full Server + httptest.Server for auth
// handler tests in open registration mode, signing with testJWTSecret, with a real
// EventWriter backed by the test DB. Read its events with flushAndQueryEvents.
func newRegisterServerWithEvents(t *testing.T, db *testutil.TestDB) (*Server, *httptest.Server, *secure.EventWriter) {
	t.Helper()
	ew := secure.NewEventWriter(db.Store)
	srv, ts := newRegisterServerWithDeps(t, db, "open", testJWTSecret, "", ServerDeps{EventWriter: ew})
	return srv, ts, ew
}

// newRegisterServerWithDeps works as newRegisterServerWithSecrets, with deps
// passed to NewServer. The org rate limiter's clock is heldOrgRateLimitClock unless
// deps sets one.
func newRegisterServerWithDeps(t *testing.T, db *testutil.TestDB, regMode, jwtSecret, jwtSecretPrevious string, deps ServerDeps) (*Server, *httptest.Server) {
	t.Helper()
	cfg := &config.Config{ //nolint:exhaustruct // test: only relevant fields set
		JWTSecret:           jwtSecret,
		JWTSecretPrevious:   jwtSecretPrevious,
		RegistrationMode:    regMode,
		Argon2MaxConcurrent: 5,
		MFAPendingTokenTTL:  5 * time.Minute,
		SSOEncryptionKey:    channelEncryptionKeyHex,
	}
	if deps.OrgRateLimitClock == nil {
		deps.OrgRateLimitClock = heldOrgRateLimitClock
	}
	srv, err := NewServer(db.Store, cfg, deps)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	t.Cleanup(srv.Close)
	return srv, ts
}

func TestRegisterFirstUser(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	_, ts := newRegisterServer(t, db, "open")

	body := `{"email":"first@example.com","password":"test-password-1234","display_name":"First User"}`
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/register", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104: body close in test

	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("first registration: got %d, want 201", resp.StatusCode)
	}

	var respBody struct {
		UserID string `json:"user_id"`
		OrgID  string `json:"org_id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&respBody); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if respBody.UserID == "" {
		t.Error("user_id missing from response")
	}
	if respBody.OrgID == "" {
		t.Error("org_id missing from response (first user should get a default org)")
	}

	// Verify DB state.
	userID, err := uuid.Parse(respBody.UserID)
	if err != nil {
		t.Fatalf("parse user_id: %v", err)
	}
	orgID, err := uuid.Parse(respBody.OrgID)
	if err != nil {
		t.Fatalf("parse org_id: %v", err)
	}

	user, err := db.GetUserByID(ctx, userID)
	if err != nil || user == nil {
		t.Fatalf("user not found in DB: %v", err)
	}
	if user.Email != "first@example.com" {
		t.Errorf("user email = %q, want %q", user.Email, "first@example.com")
	}

	roleStr, err := db.GetOrgMemberRole(ctx, orgID, userID)
	if err != nil || roleStr == nil {
		t.Fatalf("org member role not found: %v", err)
	}
	if *roleStr != "owner" {
		t.Errorf("org member role = %q, want %q", *roleStr, "owner")
	}
}

func TestRegisterDuplicateEmail(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	_, ts := newRegisterServer(t, db, "open")

	body := `{"email":"dup@example.com","password":"test-password-1234"}`

	// First registration — should succeed.
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/register", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("first request: %v", err)
	}
	resp.Body.Close() //nolint:errcheck,gosec // G104: body close in test
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("first registration: got %d, want 201", resp.StatusCode)
	}

	// Second registration with same email — should return 409.
	req2, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/register", bytes.NewBufferString(body))
	req2.Header.Set("Content-Type", "application/json")
	resp2, err := ts.Client().Do(req2) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("second request: %v", err)
	}
	defer resp2.Body.Close() //nolint:errcheck,gosec // G104: body close in test
	if resp2.StatusCode != http.StatusConflict {
		t.Errorf("duplicate email: got %d, want 409", resp2.StatusCode)
	}
}

// ── Rate limiting on auth endpoints ──────────────────────────────────────────

func TestLoginRateLimited(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	srv, ts := newRegisterServer(t, db, "open")
	doRegister(t, ctx, ts, "ratelimit@example.com", "test-password-1234")

	// Replace the rate limiter with a tight burst of 2 AFTER registration.
	// rate.Every(time.Hour) ensures tokens don't replenish between requests
	// (each login includes argon2 hashing, so three logins can take >1s).
	srv.rateLimiter.Stop()
	srv.rateLimiter = newIPRateLimiter(rate.Every(time.Hour), 2, time.Minute)

	// First 2 logins: allowed (burst=2).
	for i := 1; i <= 2; i++ {
		resp := doLogin(t, ctx, ts, "ratelimit@example.com", "test-password-1234")
		resp.Body.Close() //nolint:errcheck,gosec // G104
		if resp.StatusCode == http.StatusTooManyRequests {
			t.Fatalf("login %d: got 429 too early (burst should allow 2)", i)
		}
	}

	// 3rd login: rate limited.
	resp := doLogin(t, ctx, ts, "ratelimit@example.com", "test-password-1234")
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("login 3: got %d, want 429", resp.StatusCode)
	}
}

func TestRegisterRateLimited(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	srv, ts := newRegisterServer(t, db, "open")

	// Replace the rate limiter with burst=1 and near-zero replenishment rate.
	// rate.Every(time.Hour) ensures tokens don't replenish between requests
	// (the first request includes argon2 hashing which can take >1s in CI).
	srv.rateLimiter.Stop()
	srv.rateLimiter = newIPRateLimiter(rate.Every(time.Hour), 1, time.Minute)

	// First registration: allowed.
	body := `{"email":"rl1@example.com","password":"test-password-1234"}`
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/register", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("first register: %v", err)
	}
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode == http.StatusTooManyRequests {
		t.Fatal("first register should not be rate limited")
	}

	// Second registration: rate limited.
	body2 := `{"email":"rl2@example.com","password":"test-password-1234"}`
	req2, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/register", bytes.NewBufferString(body2))
	req2.Header.Set("Content-Type", "application/json")
	resp2, err := ts.Client().Do(req2) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("second register: %v", err)
	}
	defer resp2.Body.Close() //nolint:errcheck,gosec // G104
	if resp2.StatusCode != http.StatusTooManyRequests {
		t.Errorf("second register: got %d, want 429", resp2.StatusCode)
	}
}

// ── Task 26: Login ────────────────────────────────────────────────────────────

func TestLoginSuccess(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	doRegister(t, ctx, ts, "loginok@example.com", "test-password-1234")

	resp := doLogin(t, ctx, ts, "loginok@example.com", "test-password-1234")
	defer resp.Body.Close() //nolint:errcheck,gosec // G104

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login: got %d, want 200", resp.StatusCode)
	}
	if cookieValue(resp, "access_token") == "" {
		t.Error("access_token cookie not set")
	}
	if cookieValue(resp, "refresh_token") == "" {
		t.Error("refresh_token cookie not set")
	}
}

// requireSignInSession checks that accessToken names, in its sid claim, a live
// browser_sessions row of userID at the token's token_version, renewable for
// sessionIdleTTL, and that the refresh_tokens row of refreshToken belongs to that
// session. Both tokens are verified with secret. It returns the session ID.
func requireSignInSession(t *testing.T, ctx context.Context, db *testutil.TestDB, secret []byte, accessToken, refreshToken string, userID uuid.UUID) uuid.UUID {
	t.Helper()
	access, err := auth.ParseAccessToken(accessToken, secret, nil)
	if err != nil {
		t.Fatalf("parse access token: %v", err)
	}
	if access.SessionID == uuid.Nil {
		t.Fatal("access token has no sid")
	}
	var (
		sessionUser   uuid.UUID
		tokenVersion  int32
		lastRenewedAt time.Time
		idleExpiresAt time.Time
		ended         bool
	)
	err = db.DB().QueryRowContext(ctx,
		`SELECT user_id, token_version, last_renewed_at, idle_expires_at, ended_at IS NOT NULL
		   FROM browser_sessions WHERE id = $1`, access.SessionID).
		Scan(&sessionUser, &tokenVersion, &lastRenewedAt, &idleExpiresAt, &ended)
	if err != nil {
		t.Fatalf("read browser session %s named by sid: %v", access.SessionID, err)
	}
	if sessionUser != userID {
		t.Errorf("browser session user = %s, want %s", sessionUser, userID)
	}
	if int(tokenVersion) != access.TokenVersion {
		t.Errorf("browser session token_version = %d, want the access token's %d", tokenVersion, access.TokenVersion)
	}
	if ended {
		t.Error("browser session is ended, want live")
	}
	if got := idleExpiresAt.Sub(lastRenewedAt); got != sessionIdleTTL {
		t.Errorf("browser session idle_expires_at - last_renewed_at = %v, want %v", got, sessionIdleTTL)
	}
	refresh, err := auth.ParseRefreshToken(refreshToken, secret, nil)
	if err != nil {
		t.Fatalf("parse refresh token: %v", err)
	}
	row, err := db.GetRefreshToken(ctx, refresh.JTI)
	if err != nil || row == nil {
		t.Fatalf("get refresh token %s: row=%v err=%v", refresh.JTI, row, err)
	}
	if row.SessionID != access.SessionID {
		t.Errorf("refresh token session_id = %s, want the sid %s", row.SessionID, access.SessionID)
	}
	// The JWT's exp has whole-second precision, the row's expires_at microseconds.
	if refresh.ExpiresAt == nil || !refresh.ExpiresAt.Equal(row.ExpiresAt.Truncate(time.Second)) {
		t.Errorf("refresh JWT exp = %v, want the row's expires_at %v to the second", refresh.ExpiresAt, row.ExpiresAt)
	}
	return access.SessionID
}

func TestLogin_CreatesBrowserSession(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	reg := doRegister(t, ctx, ts, "login-session@example.com", "test-password-1234")
	resp := doLogin(t, ctx, ts, "login-session@example.com", "test-password-1234")
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login: got %d, want 200", resp.StatusCode)
	}

	userID := uuid.MustParse(reg.UserID)
	requireBrowserSessionRows(t, db, userID, 1, "after the login")
	requireSignInSession(t, ctx, db, []byte(testJWTSecret),
		cookieValue(resp, "access_token"), cookieValue(resp, "refresh_token"), userID)
}

// TestLogin_EachSignInCreatesItsOwnSession verifies that two sign-ins of one
// user get two sessions, so the session ID is not derived from the user.
func TestLogin_EachSignInCreatesItsOwnSession(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	reg := doRegister(t, ctx, ts, "two-sessions@example.com", "test-password-1234")
	userID := uuid.MustParse(reg.UserID)
	sessions := map[uuid.UUID]bool{}
	for range 2 {
		resp := doLogin(t, ctx, ts, "two-sessions@example.com", "test-password-1234")
		resp.Body.Close() //nolint:errcheck,gosec // G104
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("login: got %d, want 200", resp.StatusCode)
		}
		sessions[requireSignInSession(t, ctx, db, []byte(testJWTSecret),
			cookieValue(resp, "access_token"), cookieValue(resp, "refresh_token"), userID)] = true
	}
	if len(sessions) != 2 {
		t.Errorf("two sign-ins produced %d distinct sessions, want 2", len(sessions))
	}
	requireBrowserSessionRows(t, db, userID, 2, "after two logins")
}

// TestLogin_CreateBrowserSessionFails_NoCookies verifies that a sign-in whose
// browser session cannot be stored answers 500 with no auth cookies and logs the
// failure once. Not parallel: it replaces the default logger to check the record.
func TestLogin_CreateBrowserSessionFails_NoCookies(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)

	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	reg := doRegister(t, ctx, ts, "session-store-fails@example.com", "test-password-1234")
	userID := uuid.MustParse(reg.UserID)
	if _, err := db.DB().ExecContext(ctx,
		`ALTER TABLE browser_sessions ADD CONSTRAINT test_refuse_insert CHECK (false) NOT VALID`); err != nil {
		t.Fatalf("add refusing constraint: %v", err)
	}

	resp := doLogin(t, ctx, ts, "session-store-fails@example.com", "test-password-1234")
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("login whose session insert fails: got %d, want 500", resp.StatusCode)
	}
	for _, c := range resp.Cookies() {
		if c.Name == "access_token" || c.Name == "refresh_token" {
			t.Errorf("a 500 login set cookie %s=%q, want no auth cookies", c.Name, c.Value)
		}
	}
	requireBrowserSessionRows(t, db, userID, 0, "after the failed login")
	if n := refreshTokenRows(t, db, userID); n != 0 {
		t.Errorf("refresh_tokens rows after the failed login = %d, want 0", n)
	}

	// Only sign-in code logs messages starting with "sign-in"; records from other
	// tests' goroutines are ignored.
	signInRecords := logRecordsWithPrefix(t, logs, "sign-in")
	if len(signInRecords) != 1 || signInRecords[0]["level"] != "ERROR" ||
		signInRecords[0]["msg"] != "sign-in: create browser session" ||
		!strings.Contains(fmt.Sprint(signInRecords[0]["error"]), "test_refuse_insert") {
		t.Errorf("sign-in log records = %v, want one ERROR \"sign-in: create browser session\" naming test_refuse_insert", signInRecords)
	}
}

// TestRefresh_KeepsBrowserSession verifies that a refresh rotation stays in the
// signed-in session: the rotated access token names the same session, and the
// replacement refresh token row belongs to it.
func TestRefresh_KeepsBrowserSession(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	reg := doRegister(t, ctx, ts, "refresh-session@example.com", "test-password-1234")
	userID := uuid.MustParse(reg.UserID)
	loginResp := doLogin(t, ctx, ts, "refresh-session@example.com", "test-password-1234")
	loginResp.Body.Close() //nolint:errcheck,gosec // G104
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("login: got %d, want 200", loginResp.StatusCode)
	}
	sessionID := requireSignInSession(t, ctx, db, []byte(testJWTSecret),
		cookieValue(loginResp, "access_token"), cookieValue(loginResp, "refresh_token"), userID)

	res, err := postRefresh(ctx, ts.Client(), ts.URL, cookieValue(loginResp, "refresh_token"))
	if err != nil {
		t.Fatalf("refresh request: %v", err)
	}
	if res.status != http.StatusOK {
		t.Fatalf("refresh: got %d, want 200", res.status)
	}
	if got := requireSignInSession(t, ctx, db, []byte(testJWTSecret), res.accessToken, res.refreshToken, userID); got != sessionID {
		t.Errorf("rotated tokens name session %s, want the sign-in's %s", got, sessionID)
	}
}

// TestLoginUnknownFieldRefused verifies that a huma-registered operation refuses
// a body member its schema does not define, with the same 422 problem that
// decodeJSON writes for chi handlers, and accepts the read-only "$schema"
// member its published schema declares.
func TestLoginUnknownFieldRefused(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	doRegister(t, ctx, ts, "loginextra@example.com", "test-password-1234")

	postLogin := func(body string) *http.Response {
		t.Helper()
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/login", bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
		if err != nil {
			t.Fatalf("login request: %v", err)
		}
		return resp
	}

	resp := postLogin(`{"email":"loginextra@example.com","password":"test-password-1234","remember_me":true}`)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("unknown field: got %d, want 422", resp.StatusCode)
	}
	var problem huma.ErrorModel
	if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
		t.Fatalf("decode problem: %v", err)
	}
	if problem.Detail != "validation failed" {
		t.Errorf("detail = %q, want %q", problem.Detail, "validation failed")
	}
	found := false
	for _, e := range problem.Errors {
		if e.Location == "body.remember_me" && e.Message == "unexpected property" {
			found = true
		}
	}
	if !found {
		t.Errorf("errors = %q, want unexpected property at body.remember_me", problemErrorSummary(problem))
	}

	schemaResp := postLogin(`{"$schema":"https://example.com/schemas/LoginInputBody.json","email":"loginextra@example.com","password":"test-password-1234"}`)
	defer schemaResp.Body.Close() //nolint:errcheck,gosec // G104
	if schemaResp.StatusCode != http.StatusOK {
		t.Errorf("login with $schema: got %d, want 200", schemaResp.StatusCode)
	}
}

// TestLoginMalformedBodyRefused verifies that a huma-registered operation
// decodes its body with encoding/json/v2's defaults, as decodeJSON does for chi
// handlers: a duplicate member name or invalid UTF-8 is a 400 at "body", not a
// body decoded by picking the last duplicate or replacing the invalid byte.
// Bodies are sent byte for byte. Response bodies are not logged, because huma
// echoes the request body, password included, in the problem's errors[0].value.
func TestLoginMalformedBodyRefused(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	const email = "loginmalformed@example.com"
	const password = "test-password-1234"
	doRegister(t, ctx, ts, email, password)

	postLogin := func(t *testing.T, contentType string, body []byte) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/login", bytes.NewReader(body))
		if err != nil {
			t.Fatalf("build login request: %v", err)
		}
		req.Header.Set("Content-Type", contentType)
		resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
		if err != nil {
			t.Fatalf("login request: %v", err)
		}
		return resp
	}

	duplicateName := []byte(`{"email":"other@example.com","email":"` + email + `","password":"` + password + `"}`)
	tests := []struct {
		name        string
		contentType string
		body        []byte
	}{
		{
			name:        "duplicate name",
			contentType: "application/json",
			body:        duplicateName,
		},
		{
			// huma selects the format for a "+json" media type by its "json" suffix.
			name:        "duplicate name with json suffix media type",
			contentType: "application/merge-patch+json",
			body:        duplicateName,
		},
		{
			name:        "invalid UTF-8",
			contentType: "application/json; charset=utf-8",
			body:        []byte("{\"email\":\"" + email + "\",\"password\":\"" + password + "\xff\"}"),
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp := postLogin(t, tc.contentType, tc.body)
			defer resp.Body.Close() //nolint:errcheck,gosec // G104
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", resp.StatusCode)
			}
			if cookies := resp.Cookies(); len(cookies) != 0 {
				t.Errorf("response set %d cookies, want none", len(cookies))
			}
			var problem huma.ErrorModel
			if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
				t.Fatalf("decode problem: %v", err)
			}
			if problem.Status != http.StatusBadRequest {
				t.Errorf("problem status = %d, want 400", problem.Status)
			}
			if len(problem.Errors) != 1 {
				t.Fatalf("problem has %d errors, want 1", len(problem.Errors))
			}
			if problem.Errors[0].Location != "body" {
				t.Errorf("errors[0].location = %q, want %q", problem.Errors[0].Location, "body")
			}
		})
	}

	t.Run("valid body", func(t *testing.T) {
		resp := postLogin(t, "application/json", []byte(`{"email":"`+email+`","password":"`+password+`"}`))
		defer resp.Body.Close() //nolint:errcheck,gosec // G104
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
		if cookieValue(resp, "access_token") == "" {
			t.Error("access_token cookie not set")
		}
		if cookieValue(resp, "refresh_token") == "" {
			t.Error("refresh_token cookie not set")
		}
	})
}

// TestRegisterCaseVariantMemberRefused verifies that register refuses a body
// whose password member differs from the schema's name only in case. The
// decoder matches names exactly, so if validation accepted the case variant the
// account would be created with an empty password.
func TestRegisterCaseVariantMemberRefused(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	const email = "casevariant@example.com"
	body := `{"email":"` + email + `","Password":"test-password-1234"}`
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/register", bytes.NewBufferString(body))
	if err != nil {
		t.Fatalf("build register request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("register request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want 422", resp.StatusCode)
	}
	var problem huma.ErrorModel
	if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
		t.Fatalf("decode problem: %v", err)
	}
	found := false
	for _, e := range problem.Errors {
		if e.Location == "body.Password" && e.Message == "unexpected property" {
			found = true
		}
	}
	if !found {
		t.Errorf("errors = %q, want unexpected property at body.Password", problemErrorSummary(problem))
	}

	user, err := db.GetUserByEmail(ctx, email)
	if err != nil {
		t.Fatalf("look up user: %v", err)
	}
	if user != nil {
		t.Errorf("user %s was created from a refused body", user.ID)
	}
}

// TestLoginCaseVariantSiblingRefused verifies that login refuses a body holding
// a valid password member and a sibling whose name differs from it only in
// case, at the sibling's location, without signing the user in.
func TestLoginCaseVariantSiblingRefused(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	const email = "casesibling@example.com"
	const password = "test-password-1234"
	doRegister(t, ctx, ts, email, password)

	body := `{"email":"` + email + `","password":"` + password + `","PASSWORD":"x"}`
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/login", bytes.NewBufferString(body))
	if err != nil {
		t.Fatalf("build login request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("login request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want 422", resp.StatusCode)
	}
	if cookies := resp.Cookies(); len(cookies) != 0 {
		t.Errorf("response set %d cookies, want none", len(cookies))
	}
	var problem huma.ErrorModel
	if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
		t.Fatalf("decode problem: %v", err)
	}
	found := false
	for _, e := range problem.Errors {
		if e.Location == "body.PASSWORD" && e.Message == "unexpected property" {
			found = true
		}
	}
	if !found {
		t.Errorf("errors = %q, want unexpected property at body.PASSWORD", problemErrorSummary(problem))
	}
}

func TestLoginWrongPassword(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	doRegister(t, ctx, ts, "wrongpw@example.com", "test-password-1234")

	resp := doLogin(t, ctx, ts, "wrongpw@example.com", "test-wrong-password")
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("wrong password: got %d, want 401", resp.StatusCode)
	}
}

func TestLoginNonexistentUser(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	resp := doLogin(t, ctx, ts, "nobody@example.com", "test-password-1234")
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("nonexistent user: got %d, want 401", resp.StatusCode)
	}
}

func TestLoginOAuthOnlyAccount(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	// Create an OAuth-only user directly in DB (no password hash).
	_, err := db.CreateUser(ctx, "oauth-login@example.com", "OAuth User", "", 0)
	if err != nil {
		t.Fatalf("create oauth user: %v", err)
	}

	// Attempt login with password — should get 401 (same as wrong password, no enumeration).
	resp := doLogin(t, ctx, ts, "oauth-login@example.com", "test-password-1234")
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("login on OAuth-only account: got %d, want 401", resp.StatusCode)
	}
}

func TestLoginDisabledUser(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	reg := doRegister(t, ctx, ts, "disabled@example.com", "test-password-1234")

	// Disable the user via admin store method.
	userID, err := uuid.Parse(reg.UserID)
	if err != nil {
		t.Fatalf("parse user_id: %v", err)
	}
	if _, err := db.AdminDisableUser(ctx, userID); err != nil {
		t.Fatalf("AdminDisableUser: %v", err)
	}

	// Login with correct credentials should return 401 (same as nonexistent user).
	resp := doLogin(t, ctx, ts, "disabled@example.com", "test-password-1234")
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("disabled user login: got %d, want 401", resp.StatusCode)
	}

	// Verify the error message matches the nonexistent-user response.
	var errBody struct {
		Detail string `json:"detail"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&errBody); err != nil {
		t.Fatalf("decode error body: %v", err)
	}
	if errBody.Detail != "invalid credentials" {
		t.Errorf("error detail = %q, want %q", errBody.Detail, "invalid credentials")
	}

	// Verify no auth cookies were set.
	if cookieValue(resp, "access_token") != "" {
		t.Error("access_token cookie should not be set for disabled user")
	}
	if cookieValue(resp, "refresh_token") != "" {
		t.Error("refresh_token cookie should not be set for disabled user")
	}
}

func TestLoginDisabledUser_RecordsLockoutFailure(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newRegisterServer(t, db, "open")

	reg := doRegister(t, ctx, ts, "disabled-lockout@example.com", "test-password-1234")

	userID, err := uuid.Parse(reg.UserID)
	if err != nil {
		t.Fatalf("parse user_id: %v", err)
	}
	if _, err := db.AdminDisableUser(ctx, userID); err != nil {
		t.Fatalf("AdminDisableUser: %v", err)
	}

	// Multiple login attempts on a disabled account should trigger lockout.
	for i := 0; i < 6; i++ {
		resp := doLogin(t, ctx, ts, "disabled-lockout@example.com", "test-password-1234")
		resp.Body.Close() //nolint:errcheck,gosec // G104
	}

	// Verify lockout was recorded (the lockout manager should have failures).
	allowed, _ := srv.lockout.Check(ctx, "disabled-lockout@example.com")
	if allowed {
		t.Error("expected lockout after repeated disabled-user login attempts")
	}
}

// ── Task 27: Refresh + Logout ─────────────────────────────────────────────────

func TestRefreshRotates(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	doRegister(t, ctx, ts, "refresh@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "refresh@example.com", "test-password-1234")
	loginResp.Body.Close() //nolint:errcheck,gosec // G104
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("login: got %d", loginResp.StatusCode)
	}
	oldRefreshToken := cookieValue(loginResp, "refresh_token")
	if oldRefreshToken == "" {
		t.Fatal("no refresh_token cookie after login")
	}

	// Refresh: should issue new tokens and mark old JTI used.
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/refresh", nil)
	req.AddCookie(requestCookie("refresh_token", oldRefreshToken))
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("refresh request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("refresh: got %d, want 200", resp.StatusCode)
	}
	newAccessToken := cookieValue(resp, "access_token")
	newRefreshToken := cookieValue(resp, "refresh_token")
	if newAccessToken == "" {
		t.Error("new access_token cookie not set after refresh")
	}
	if newRefreshToken == "" || newRefreshToken == oldRefreshToken {
		t.Error("new refresh_token should differ from old")
	}

	// Verify old JTI is marked used in DB.
	oldClaims, err := auth.ParseRefreshToken(oldRefreshToken, []byte(testJWTSecret), nil)
	if err != nil {
		t.Fatalf("parse old refresh token: %v", err)
	}
	stored, err := db.GetRefreshToken(ctx, oldClaims.JTI)
	if err != nil || stored == nil {
		t.Fatalf("get stored token: %v", err)
	}
	if !stored.UsedAt.Valid {
		t.Error("old refresh token should be marked used")
	}
}

func TestRefreshGraceWindow(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	doRegister(t, ctx, ts, "grace@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "grace@example.com", "test-password-1234")
	loginResp.Body.Close() //nolint:errcheck,gosec // G104
	firstRefreshToken := cookieValue(loginResp, "refresh_token")

	// First refresh: consumes the token, returns new tokens.
	req1, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/refresh", nil)
	req1.AddCookie(requestCookie("refresh_token", firstRefreshToken))
	resp1, err := ts.Client().Do(req1) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("first refresh: %v", err)
	}
	resp1.Body.Close() //nolint:errcheck,gosec // G104
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("first refresh: got %d", resp1.StatusCode)
	}

	// Second refresh with the SAME (now-used) token — within grace window → 200.
	req2, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/refresh", nil)
	req2.AddCookie(requestCookie("refresh_token", firstRefreshToken))
	resp2, err := ts.Client().Do(req2) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("grace refresh: %v", err)
	}
	defer resp2.Body.Close() //nolint:errcheck,gosec // G104
	if resp2.StatusCode != http.StatusOK {
		t.Errorf("grace window refresh: got %d, want 200", resp2.StatusCode)
	}
}

// TestRefreshGraceWindow_ResignsReplacement covers a used token presented inside the
// grace window while its replacement is unused: the refresh re-signs the replacement
// without consuming it or storing a row, so two tabs sharing one cookie jar hold
// the same live token whichever response the browser keeps. The replacement then
// refreshes along the normal path.
func TestRefreshGraceWindow_ResignsReplacement(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	userID, tokenA, jtiA, version := loginForRefresh(t, ctx, db, ts, "grace-resign@example.com")
	first, err := postRefresh(ctx, ts.Client(), ts.URL, tokenA)
	if err != nil || first.status != http.StatusOK {
		t.Fatalf("first refresh: status=%d err=%v", first.status, err)
	}
	jtiB := refreshTokenJTI(t, first.refreshToken)
	rowA := mustGetRefreshToken(t, ctx, db, jtiA)
	if !rowA.UsedAt.Valid || rowA.ReplacedByJti.UUID != jtiB {
		t.Fatalf("token A used=%v replaced_by_jti=%v, want used by B %s", rowA.UsedAt.Valid, rowA.ReplacedByJti, jtiB)
	}
	rowB := mustGetRefreshToken(t, ctx, db, jtiB)
	before := userRefreshJTIs(t, ctx, db, userID)

	// Each grace refresh re-signs B and leaves A, B and the set of rows as they were.
	var grace refreshResult
	for i := range 3 {
		grace, err = postRefresh(ctx, ts.Client(), ts.URL, tokenA)
		if err != nil || grace.status != http.StatusOK {
			t.Fatalf("grace refresh %d: status=%d err=%v", i+1, grace.status, err)
		}
		assertRefreshCookieFor(t, ctx, db, grace, jtiB)
		assertRefreshTokenRow(t, ctx, db, rowA)
		assertRefreshTokenRow(t, ctx, db, rowB)
		if after := userRefreshJTIs(t, ctx, db, userID); !maps.Equal(after, before) {
			t.Errorf("after grace refresh %d: refresh token rows = %v, want %v (the grace refresh stores nothing)", i+1, after, before)
		}
	}
	assertRefreshTokenUnused(t, ctx, db, jtiB)

	next, err := postRefresh(ctx, ts.Client(), ts.URL, grace.refreshToken)
	if err != nil || next.status != http.StatusOK {
		t.Fatalf("refresh with the re-signed replacement: status=%d err=%v", next.status, err)
	}
	jtiC := refreshTokenJTI(t, next.refreshToken)
	if consumedB := mustGetRefreshToken(t, ctx, db, jtiB); !consumedB.UsedAt.Valid || consumedB.ReplacedByJti.UUID != jtiC {
		t.Errorf("token B used=%v replaced_by_jti=%v, want used by C %s", consumedB.UsedAt.Valid, consumedB.ReplacedByJti, jtiC)
	}
	assertRefreshTokenUnused(t, ctx, db, jtiC)
	if v := userTokenVersion(t, ctx, db, userID); v != version {
		t.Errorf("token_version = %d, want %d (unchanged)", v, version)
	}
}

// TestRefreshGraceWindow_Boundary covers the length of the grace window: a used
// token presented 25 seconds after its use re-signs its replacement, and one
// presented 35 seconds after its use takes the theft branch and revokes every
// session of the user.
func TestRefreshGraceWindow_Boundary(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name        string
		usedAgo     string
		wantStatus  int
		wantRevoked bool
	}{
		{name: "inside", usedAgo: "25 seconds", wantStatus: http.StatusOK},
		{name: "outside", usedAgo: "35 seconds", wantStatus: http.StatusUnauthorized, wantRevoked: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			db := testutil.NewTestDB(t)
			ctx := context.Background()
			_, ts := newRegisterServer(t, db, "open")

			userID, tokenA, jtiA, version := loginForRefresh(t, ctx, db, ts, "grace-boundary-"+tc.name+"@example.com")
			first, err := postRefresh(ctx, ts.Client(), ts.URL, tokenA)
			if err != nil || first.status != http.StatusOK {
				t.Fatalf("first refresh: status=%d err=%v", first.status, err)
			}
			jtiB := refreshTokenJTI(t, first.refreshToken)
			if _, err := db.DB().ExecContext(ctx,
				"UPDATE refresh_tokens SET used_at = now() - $1::interval WHERE jti = $2",
				tc.usedAgo, jtiA); err != nil {
				t.Fatalf("backdate used_at: %v", err)
			}

			res, err := postRefresh(ctx, ts.Client(), ts.URL, tokenA)
			if err != nil {
				t.Fatalf("refresh with token A used %s ago: %v", tc.usedAgo, err)
			}
			if res.status != tc.wantStatus {
				t.Fatalf("refresh with token A used %s ago: status=%d, want %d", tc.usedAgo, res.status, tc.wantStatus)
			}
			if tc.wantStatus == http.StatusOK {
				assertRefreshCookieFor(t, ctx, db, res, jtiB)
			}
			wantVersion := version
			if tc.wantRevoked {
				wantVersion = version + 1
			}
			if v := userTokenVersion(t, ctx, db, userID); v != wantVersion {
				t.Errorf("token_version = %d, want %d", v, wantVersion)
			}
		})
	}
}

// TestRefreshGraceWindow_VersionMismatch covers a used token presented inside the
// grace window after the user's token_version changed (for example by a password
// change): the replacement no longer matches the user's version, so the refresh
// answers 401 and does not sign an access token at the new version.
func TestRefreshGraceWindow_VersionMismatch(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	userID, tokenA, _, version := loginForRefresh(t, ctx, db, ts, "grace-version@example.com")
	toB, err := postRefresh(ctx, ts.Client(), ts.URL, tokenA)
	if err != nil || toB.status != http.StatusOK {
		t.Fatalf("refresh A: status=%d err=%v", toB.status, err)
	}
	jtiB := refreshTokenJTI(t, toB.refreshToken)
	if _, err := db.IncrementTokenVersion(ctx, userID); err != nil {
		t.Fatalf("increment token version: %v", err)
	}
	before := userRefreshJTIs(t, ctx, db, userID)

	res, err := postRefresh(ctx, ts.Client(), ts.URL, tokenA)
	if err != nil {
		t.Fatalf("grace refresh: %v", err)
	}
	if res.status != http.StatusUnauthorized || len(res.setCookies) != 0 {
		t.Errorf("grace refresh after a version change: status=%d cookies=%q, want 401 with no cookies", res.status, res.setCookies)
	}
	assertRefreshTokenUnused(t, ctx, db, jtiB)
	if after := userRefreshJTIs(t, ctx, db, userID); !maps.Equal(after, before) {
		t.Errorf("refresh token rows = %v, want %v (nothing stored)", after, before)
	}
	if v := userTokenVersion(t, ctx, db, userID); v != version+1 {
		t.Errorf("token_version = %d, want %d (incremented once, by the test)", v, version+1)
	}
}

// TestRefreshGraceWindow_AcrossKeyRotation covers a grace refresh during a
// signing-key rotation: A and B were signed with the previous secret, and the
// server, now signing with a new secret, accepts A and re-signs B with the new
// secret.
func TestRefreshGraceWindow_AcrossKeyRotation(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, oldTS := newRegisterServer(t, db, "open")

	userID, tokenA, _, _ := loginForRefresh(t, ctx, db, oldTS, "grace-rotation@example.com")
	toB, err := postRefresh(ctx, oldTS.Client(), oldTS.URL, tokenA)
	if err != nil || toB.status != http.StatusOK {
		t.Fatalf("refresh A before the rotation: status=%d err=%v", toB.status, err)
	}
	jtiB := refreshTokenJTI(t, toB.refreshToken)
	before := userRefreshJTIs(t, ctx, db, userID)

	const rotatedSecret = "regtestsecret-rotated"
	_, rotatedTS := newRegisterServerWithSecrets(t, db, "open", rotatedSecret, testJWTSecret)
	grace, err := postRefresh(ctx, rotatedTS.Client(), rotatedTS.URL, tokenA)
	if err != nil || grace.status != http.StatusOK {
		t.Fatalf("grace refresh after the rotation: status=%d err=%v", grace.status, err)
	}
	assertRefreshCookieSignedFor(t, ctx, db, grace, jtiB, rotatedSecret)
	assertRefreshTokenUnused(t, ctx, db, jtiB)
	if after := userRefreshJTIs(t, ctx, db, userID); !maps.Equal(after, before) {
		t.Errorf("refresh token rows = %v, want %v (the grace refresh stores nothing)", after, before)
	}
}

// TestRefreshGraceWindow_ReplacementAlreadyConsumed covers the end state of a grace
// refresh racing a normal refresh of the replacement B: B was consumed into C. The
// original token A, presented inside the window, has no usable replacement and gets
// 401 without revoking sessions; B, which the grace refresh may have handed out just
// before B was consumed, is itself inside its window and gets C re-signed.
func TestRefreshGraceWindow_ReplacementAlreadyConsumed(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	userID, tokenA, _, version := loginForRefresh(t, ctx, db, ts, "grace-consumed@example.com")
	toB, err := postRefresh(ctx, ts.Client(), ts.URL, tokenA)
	if err != nil || toB.status != http.StatusOK {
		t.Fatalf("refresh A: status=%d err=%v", toB.status, err)
	}
	toC, err := postRefresh(ctx, ts.Client(), ts.URL, toB.refreshToken)
	if err != nil || toC.status != http.StatusOK {
		t.Fatalf("refresh B: status=%d err=%v", toC.status, err)
	}
	jtiC := refreshTokenJTI(t, toC.refreshToken)
	before := userRefreshJTIs(t, ctx, db, userID)

	withA, err := postRefresh(ctx, ts.Client(), ts.URL, tokenA)
	if err != nil {
		t.Fatalf("refresh A again: %v", err)
	}
	if withA.status != http.StatusUnauthorized || len(withA.setCookies) != 0 {
		t.Errorf("refresh A again: status=%d cookies=%q, want 401 with no cookies", withA.status, withA.setCookies)
	}

	withB, err := postRefresh(ctx, ts.Client(), ts.URL, toB.refreshToken)
	if err != nil || withB.status != http.StatusOK {
		t.Fatalf("refresh B again: status=%d err=%v", withB.status, err)
	}
	assertRefreshCookieFor(t, ctx, db, withB, jtiC)
	assertRefreshTokenUnused(t, ctx, db, jtiC)
	if after := userRefreshJTIs(t, ctx, db, userID); !maps.Equal(after, before) {
		t.Errorf("refresh token rows = %v, want %v (neither refresh stores a row)", after, before)
	}
	if v := userTokenVersion(t, ctx, db, userID); v != version {
		t.Errorf("token_version = %d, want %d (unchanged)", v, version)
	}
}

// refreshRaceTimeout bounds each refresh request of the refresh race tests and the
// waits for their outcomes.
const refreshRaceTimeout = 10 * time.Second

// loginForRefresh registers and logs in email, and returns the user, the refresh
// token from the login, that token's JTI and the user's token_version.
func loginForRefresh(t *testing.T, ctx context.Context, db *testutil.TestDB, ts *httptest.Server, email string) (userID uuid.UUID, refreshToken string, jti uuid.UUID, tokenVersion int32) {
	t.Helper()
	regOut := doRegister(t, ctx, ts, email, "test-password-1234")
	userID = uuid.MustParse(regOut.UserID)
	loginResp := doLogin(t, ctx, ts, email, "test-password-1234")
	loginResp.Body.Close() //nolint:errcheck,gosec // G104
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("login: got %d, want 200", loginResp.StatusCode)
	}
	refreshToken = cookieValue(loginResp, "refresh_token")
	return userID, refreshToken, refreshTokenJTI(t, refreshToken), userTokenVersion(t, ctx, db, userID)
}

// openPoolConnections makes the pool of db open n connections, by holding n at once,
// and returns them all to the pool idle. Every acquired connection is released on
// every path, so a failed acquire cannot leave the pool's Close waiting for one.
func openPoolConnections(t *testing.T, ctx context.Context, db *testutil.TestDB, n int) {
	t.Helper()
	acquireCtx, cancel := context.WithTimeout(ctx, refreshRaceTimeout)
	defer cancel()
	conns := make([]*pgxpool.Conn, 0, n)
	defer func() {
		for _, conn := range conns {
			conn.Release()
		}
	}()
	for range n {
		conn, err := db.Pool().Acquire(acquireCtx)
		if err != nil {
			t.Fatalf("open database connection: %v", err)
		}
		conns = append(conns, conn)
	}
}

// withJTIs returns a copy of jtis with extra added.
func withJTIs(jtis map[uuid.UUID]bool, extra ...uuid.UUID) map[uuid.UUID]bool {
	out := maps.Clone(jtis)
	for _, jti := range extra {
		out[jti] = true
	}
	return out
}

// receiveRefreshResult returns the outcome sent on results, failing the test if none
// arrives within refreshRaceTimeout.
func receiveRefreshResult(t *testing.T, results <-chan refreshResult) refreshResult {
	t.Helper()
	select {
	case res := <-results:
		return res
	case <-time.After(refreshRaceTimeout):
		t.Fatalf("no refresh outcome within %v", refreshRaceTimeout)
		return refreshResult{}
	}
}

// refreshResult is the outcome of one POST /api/v1/auth/refresh.
type refreshResult struct {
	status       int
	refreshToken string   // refresh_token cookie value, "" if none was set
	accessToken  string   // access_token cookie value, "" if none was set
	setCookies   []string // every Set-Cookie header of the response
	detail       string   // the problem detail of an error response, "" for a success
}

// assertRefreshCookieFor checks that res carries a refresh token for the stored row
// jti, with the row's expiry to the second and token_version, and a fresh access
// token for the row's user and browser session at the user's current
// token_version, both verifiable with the test JWT secret alone.
func assertRefreshCookieFor(t *testing.T, ctx context.Context, db *testutil.TestDB, res refreshResult, jti uuid.UUID) {
	t.Helper()
	assertRefreshCookieSignedFor(t, ctx, db, res, jti, testJWTSecret)
}

// assertRefreshCookieSignedFor works as assertRefreshCookieFor, with both tokens
// verified with secret alone.
func assertRefreshCookieSignedFor(t *testing.T, ctx context.Context, db *testutil.TestDB, res refreshResult, jti uuid.UUID, secret string) {
	t.Helper()
	row := mustGetRefreshToken(t, ctx, db, jti)
	claims, err := auth.ParseRefreshToken(res.refreshToken, []byte(secret), nil)
	if err != nil {
		t.Fatalf("parse refresh cookie: %v", err)
	}
	if claims.JTI != jti {
		t.Errorf("refresh cookie JTI = %s, want %s", claims.JTI, jti)
	}
	if want := row.ExpiresAt.Truncate(time.Second); claims.ExpiresAt == nil || !claims.ExpiresAt.Equal(want) {
		t.Errorf("refresh cookie exp = %v, want the row's expires_at %v", claims.ExpiresAt, want)
	}
	if claims.UserID != row.UserID || claims.TokenVersion != int(row.TokenVersion) {
		t.Errorf("refresh cookie user=%s tv=%d, want user=%s tv=%d", claims.UserID, claims.TokenVersion, row.UserID, row.TokenVersion)
	}
	access, err := auth.ParseAccessToken(res.accessToken, []byte(secret), nil)
	if err != nil {
		t.Fatalf("parse access cookie: %v", err)
	}
	if access.UserID != row.UserID {
		t.Errorf("access cookie user = %s, want %s", access.UserID, row.UserID)
	}
	if access.SessionID != row.SessionID {
		t.Errorf("access cookie sid = %s, want the row's session %s", access.SessionID, row.SessionID)
	}
	if userVersion := userTokenVersion(t, ctx, db, row.UserID); access.TokenVersion != int(row.TokenVersion) || access.TokenVersion != int(userVersion) {
		t.Errorf("access cookie tv = %d, want the row's %d and the user's %d", access.TokenVersion, row.TokenVersion, userVersion)
	}
	if access.IssuedAt == nil || access.ExpiresAt == nil || access.ExpiresAt.Sub(access.IssuedAt.Time) != accessTokenTTL {
		t.Errorf("access cookie iat=%v exp=%v, want exp - iat = %v", access.IssuedAt, access.ExpiresAt, accessTokenTTL)
	}
}

// assertRefreshTokenRow checks that the stored row with want's JTI still has every
// column of want.
func assertRefreshTokenRow(t *testing.T, ctx context.Context, db *testutil.TestDB, want *generated.RefreshToken) {
	t.Helper()
	got := mustGetRefreshToken(t, ctx, db, want.Jti)
	if got.UserID != want.UserID || got.TokenVersion != want.TokenVersion ||
		!got.ExpiresAt.Equal(want.ExpiresAt) || !got.CreatedAt.Equal(want.CreatedAt) ||
		got.UsedAt.Valid != want.UsedAt.Valid || !got.UsedAt.Time.Equal(want.UsedAt.Time) ||
		got.ReplacedByJti != want.ReplacedByJti || got.SessionID != want.SessionID {
		t.Errorf("refresh token %s = %+v, want unchanged %+v", want.Jti, got, want)
	}
}

// assertRefreshTokenUnused checks that the stored row jti is neither used nor replaced.
func assertRefreshTokenUnused(t *testing.T, ctx context.Context, db *testutil.TestDB, jti uuid.UUID) {
	t.Helper()
	if row := mustGetRefreshToken(t, ctx, db, jti); row.UsedAt.Valid || row.ReplacedByJti.Valid {
		t.Errorf("refresh token %s used=%v replaced_by_jti=%v, want unused and not replaced", jti, row.UsedAt.Valid, row.ReplacedByJti)
	}
}

// postRefresh presents refreshToken to POST /api/v1/auth/refresh of the server at baseURL.
func postRefresh(ctx context.Context, client *http.Client, baseURL, refreshToken string) (refreshResult, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/v1/auth/refresh", nil)
	if err != nil {
		return refreshResult{}, err
	}
	req.AddCookie(requestCookie("refresh_token", refreshToken))
	resp, err := client.Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		return refreshResult{}, err
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	res := refreshResult{
		status:       resp.StatusCode,
		refreshToken: cookieValue(resp, "refresh_token"),
		accessToken:  cookieValue(resp, "access_token"),
		setCookies:   resp.Header.Values("Set-Cookie"),
	}
	if resp.StatusCode >= http.StatusBadRequest {
		var problem struct {
			Detail string `json:"detail"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
			return refreshResult{}, fmt.Errorf("decode problem body of a %d refresh: %w", resp.StatusCode, err)
		}
		res.detail = problem.Detail
	}
	return res, nil
}

// refreshTokenJTI returns the JTI of a refresh token signed with the test JWT secret.
func refreshTokenJTI(t *testing.T, refreshToken string) uuid.UUID {
	t.Helper()
	claims, err := auth.ParseRefreshToken(refreshToken, []byte(testJWTSecret), nil)
	if err != nil {
		t.Fatalf("parse refresh token: %v", err)
	}
	return claims.JTI
}

// userRefreshJTIs returns the JTIs of every refresh_tokens row of userID.
func userRefreshJTIs(t *testing.T, ctx context.Context, db *testutil.TestDB, userID uuid.UUID) map[uuid.UUID]bool {
	t.Helper()
	rows, err := db.DB().QueryContext(ctx, "SELECT jti FROM refresh_tokens WHERE user_id = $1", userID)
	if err != nil {
		t.Fatalf("query refresh token rows: %v", err)
	}
	defer rows.Close() //nolint:errcheck
	jtis := map[uuid.UUID]bool{}
	for rows.Next() {
		var jti uuid.UUID
		if err := rows.Scan(&jti); err != nil {
			t.Fatalf("scan refresh token row: %v", err)
		}
		jtis[jti] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read refresh token rows: %v", err)
	}
	return jtis
}

// userTokenVersion returns the token_version of userID.
func userTokenVersion(t *testing.T, ctx context.Context, db *testutil.TestDB, userID uuid.UUID) int32 {
	t.Helper()
	user, err := db.GetUserByID(ctx, userID)
	if err != nil || user == nil {
		t.Fatalf("get user: %v", err)
	}
	return user.TokenVersion
}

// mustGetRefreshToken returns the stored refresh token row for jti, failing the test if absent.
func mustGetRefreshToken(t *testing.T, ctx context.Context, db *testutil.TestDB, jti uuid.UUID) *generated.RefreshToken {
	t.Helper()
	row, err := db.GetRefreshToken(ctx, jti)
	if err != nil || row == nil {
		t.Fatalf("get refresh token %s: row=%v err=%v", jti, row, err)
	}
	return row
}

// refreshBehindSessionLock presents refreshToken to the refresh endpoint while the
// test holds the row lock of the browser session sessionID, and returns once the
// request's lock of that session is waiting on it. The request has read its token
// by then, before taking the lock. The caller changes rows through tx, commits it,
// and then receives the request's outcome from the returned channel. If the test
// ends first, cleanup rolls tx back and waits for the request to finish.
func refreshBehindSessionLock(t *testing.T, ctx context.Context, db *testutil.TestDB, ts *httptest.Server, refreshToken string, sessionID uuid.UUID) (*sql.Tx, <-chan refreshResult) {
	t.Helper()
	return refreshBehindLock(t, ctx, db, ts, refreshToken,
		"SELECT 1 FROM browser_sessions WHERE id = $1 FOR UPDATE", sessionID, "-- name: LockBrowserSession")
}

// refreshBehindLock presents refreshToken to the refresh endpoint while the test holds
// the lock that lockQuery takes with lockArg, and returns once a request statement
// whose text holds waitingQuery is waiting for a lock. Otherwise it works as
// refreshBehindSessionLock.
func refreshBehindLock(t *testing.T, ctx context.Context, db *testutil.TestDB, ts *httptest.Server, refreshToken, lockQuery string, lockArg uuid.UUID, waitingQuery string) (*sql.Tx, <-chan refreshResult) {
	t.Helper()
	tx, err := db.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin lock transaction: %v", err)
	}
	// finished is closed when the request goroutine exits; it stays nil if the test
	// fails before starting it.
	var finished chan struct{}
	t.Cleanup(func() {
		_ = tx.Rollback()
		if finished == nil {
			return
		}
		select {
		case <-finished:
		case <-time.After(refreshRaceTimeout):
			t.Errorf("refresh request still running %v after the test ended", refreshRaceTimeout)
		}
	})
	if _, err := tx.ExecContext(ctx, lockQuery, lockArg); err != nil {
		t.Fatalf("take test lock: %v", err)
	}

	results := make(chan refreshResult, 1)
	finished = make(chan struct{})
	go func() {
		defer close(finished)
		reqCtx, cancel := context.WithTimeout(ctx, refreshRaceTimeout)
		defer cancel()
		res, err := postRefresh(reqCtx, ts.Client(), ts.URL, refreshToken)
		if err != nil {
			t.Errorf("refresh request: %v", err)
		}
		results <- res
	}()
	db.WaitForLockWait(t, ctx, waitingQuery, finished)
	return tx, results
}

// insertUsedChainLink inserts refresh token row next for userID, in prev's browser
// session, and marks prev used by it, through tx.
func insertUsedChainLink(t *testing.T, ctx context.Context, tx *sql.Tx, userID uuid.UUID, tokenVersion int32, prev, next uuid.UUID) {
	t.Helper()
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO refresh_tokens (jti, user_id, token_version, expires_at, session_id)
		 VALUES ($1, $2, $3, now() + interval '1 day', (SELECT session_id FROM refresh_tokens WHERE jti = $4))`,
		next, userID, tokenVersion, prev); err != nil {
		t.Fatalf("insert refresh token %s: %v", next, err)
	}
	if _, err := tx.ExecContext(ctx,
		"UPDATE refresh_tokens SET used_at = now(), replaced_by_jti = $2 WHERE jti = $1",
		prev, next); err != nil {
		t.Fatalf("mark refresh token %s used: %v", prev, err)
	}
}

// TestRefreshConcurrentSameToken covers two refreshes presenting one unused token at
// once: one consumes it into B, the other takes the grace path and re-signs B, so
// both answers name the same live token and the session stays on one chain.
func TestRefreshConcurrentSameToken(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	userID, tokenA, jtiA, versionBefore := loginForRefresh(t, ctx, db, ts, "concurrent-refresh@example.com")
	before := userRefreshJTIs(t, ctx, db, userID)

	// Each request gets its own client whose connection is open before the barrier,
	// so neither request spends the race dialing.
	clients := make([]*http.Client, 2)
	for i := range clients {
		transport, ok := ts.Client().Transport.(*http.Transport)
		if !ok {
			t.Fatalf("test server transport is %T, want *http.Transport", ts.Client().Transport)
		}
		clients[i] = &http.Client{Transport: transport.Clone()}
		t.Cleanup(clients[i].CloseIdleConnections)
		warmReq, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/auth/providers", nil)
		if err != nil {
			t.Fatalf("build connection request: %v", err)
		}
		warmResp, err := clients[i].Do(warmReq) //nolint:gosec // G704 false positive
		if err != nil {
			t.Fatalf("open client connection: %v", err)
		}
		// The body is read to the end so the connection returns to the idle pool.
		_, _ = io.Copy(io.Discard, warmResp.Body)
		warmResp.Body.Close() //nolint:errcheck,gosec // G104
	}
	// The pool opens database connections on demand, which takes longer than a whole
	// refresh: holding several at once leaves them open and idle for both requests.
	openPoolConnections(t, ctx, db, 4)

	// The deadline bounds requests.Wait below: each request returns by then.
	reqCtx, cancel := context.WithTimeout(ctx, refreshRaceTimeout)
	defer cancel()
	var ready, requests sync.WaitGroup
	ready.Add(2)
	start := make(chan struct{})
	results := make([]refreshResult, len(clients))
	for i, client := range clients {
		requests.Go(func() {
			ready.Done()
			<-start
			res, err := postRefresh(reqCtx, client, ts.URL, tokenA)
			if err != nil {
				t.Errorf("refresh request: %v", err)
			}
			results[i] = res
		})
	}
	ready.Wait()
	close(start)
	requests.Wait()

	for _, res := range results {
		if res.status != http.StatusOK {
			t.Fatalf("concurrent refresh: got %d, want 200", res.status)
		}
	}
	rowA := mustGetRefreshToken(t, ctx, db, jtiA)
	if !rowA.ReplacedByJti.Valid {
		t.Fatalf("token A replaced_by_jti = %v, want its replacement", rowA.ReplacedByJti)
	}
	jtiB := rowA.ReplacedByJti.UUID
	// Both responses name B, so whichever cookie the browser keeps is live.
	for _, res := range results {
		assertRefreshCookieFor(t, ctx, db, res, jtiB)
	}
	assertRefreshTokenUnused(t, ctx, db, jtiB)
	if after, want := userRefreshJTIs(t, ctx, db, userID), withJTIs(before, jtiB); !maps.Equal(after, want) {
		t.Errorf("refresh token rows = %v, want %v (the earlier rows plus B only)", after, want)
	}
	if v := userTokenVersion(t, ctx, db, userID); v != versionBefore {
		t.Errorf("token_version = %d, want %d (unchanged)", v, versionBefore)
	}
}

// TestRefreshLosesConsumeRace_TakesGracePath covers a refresh that read its token
// as unused and then found it consumed by another request: it takes the grace path
// and re-signs that request's replacement without consuming it.
func TestRefreshLosesConsumeRace_TakesGracePath(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	userID, tokenA, jtiA, version := loginForRefresh(t, ctx, db, ts, "race-grace@example.com")
	before := userRefreshJTIs(t, ctx, db, userID)

	tx, results := refreshBehindSessionLock(t, ctx, db, ts, tokenA, mustGetRefreshToken(t, ctx, db, jtiA).SessionID)
	jtiX := uuid.New()
	insertUsedChainLink(t, ctx, tx, userID, version, jtiA, jtiX)
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}

	res := receiveRefreshResult(t, results)
	if res.status != http.StatusOK {
		t.Fatalf("refresh after losing the race: got %d, want 200", res.status)
	}
	assertRefreshCookieFor(t, ctx, db, res, jtiX)
	if rowA := mustGetRefreshToken(t, ctx, db, jtiA); rowA.ReplacedByJti.UUID != jtiX {
		t.Errorf("token A replaced_by_jti = %v, want %s (the race winner's replacement)", rowA.ReplacedByJti, jtiX)
	}
	assertRefreshTokenUnused(t, ctx, db, jtiX)
	if after, want := userRefreshJTIs(t, ctx, db, userID), withJTIs(before, jtiX); !maps.Equal(after, want) {
		t.Errorf("refresh token rows = %v, want %v (the earlier rows plus X only)", after, want)
	}
	if v := userTokenVersion(t, ctx, db, userID); v != version {
		t.Errorf("token_version = %d, want %d (unchanged)", v, version)
	}
}

// TestRefreshLosesConsumeRace_ReplacementUsed covers a refresh that read its token as
// unused and then found it consumed by another request whose replacement is already
// used: it answers 401 without revoking sessions.
func TestRefreshLosesConsumeRace_ReplacementUsed(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	userID, tokenA, jtiA, version := loginForRefresh(t, ctx, db, ts, "race-used@example.com")
	before := userRefreshJTIs(t, ctx, db, userID)

	tx, results := refreshBehindSessionLock(t, ctx, db, ts, tokenA, mustGetRefreshToken(t, ctx, db, jtiA).SessionID)
	jtiX := uuid.New()
	insertUsedChainLink(t, ctx, tx, userID, version, jtiA, jtiX)
	if _, err := tx.ExecContext(ctx,
		"UPDATE refresh_tokens SET used_at = now(), replaced_by_jti = jti WHERE jti = $1", jtiX); err != nil {
		t.Fatalf("mark token X used: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}

	res := receiveRefreshResult(t, results)
	if res.status != http.StatusUnauthorized {
		t.Fatalf("refresh after losing the race: got %d, want 401", res.status)
	}
	if len(res.setCookies) != 0 {
		t.Errorf("a 401 refresh set cookies %q, want none", res.setCookies)
	}
	if rowA := mustGetRefreshToken(t, ctx, db, jtiA); rowA.ReplacedByJti.UUID != jtiX {
		t.Errorf("token A replaced_by_jti = %v, want %s (the race winner's replacement)", rowA.ReplacedByJti, jtiX)
	}
	if after, want := userRefreshJTIs(t, ctx, db, userID), withJTIs(before, jtiX); !maps.Equal(after, want) {
		t.Errorf("refresh token rows = %v, want %v (the earlier rows plus X; the request stores nothing)", after, want)
	}
	if v := userTokenVersion(t, ctx, db, userID); v != version {
		t.Errorf("token_version = %d, want %d (unchanged)", v, version)
	}
}

// TestRefreshConsumeFails_NoCookies covers a refresh whose replacement token cannot
// be stored: the refresh answers 500, sets no cookies and changes no refresh token,
// so a token whose consume was not committed is never handed out. Not parallel: it
// replaces the default logger to check the error the handler logs.
func TestRefreshConsumeFails_NoCookies(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)

	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	userID, tokenA, jtiA, _ := loginForRefresh(t, ctx, db, ts, "consume-fails@example.com")
	before := userRefreshJTIs(t, ctx, db, userID)
	if _, err := db.DB().ExecContext(ctx,
		`ALTER TABLE refresh_tokens ADD CONSTRAINT test_refuse_insert CHECK (false) NOT VALID`); err != nil {
		t.Fatalf("add refusing constraint: %v", err)
	}

	res, err := postRefresh(ctx, ts.Client(), ts.URL, tokenA)
	if err != nil {
		t.Fatalf("refresh request: %v", err)
	}
	if res.status != http.StatusInternalServerError {
		t.Fatalf("refresh whose consume failed: got %d, want 500", res.status)
	}
	if len(res.setCookies) != 0 {
		t.Errorf("a 500 refresh set cookies %q, want none", res.setCookies)
	}
	if after := userRefreshJTIs(t, ctx, db, userID); !maps.Equal(after, before) {
		t.Errorf("refresh token rows = %v, want %v (nothing stored)", after, before)
	}
	assertRefreshTokenUnused(t, ctx, db, jtiA)

	records := refreshLogRecords(t, logs)
	if len(records) != 1 || records[0]["level"] != "ERROR" ||
		records[0]["msg"] != "refresh: refresh browser session" ||
		!strings.Contains(fmt.Sprint(records[0]["error"]), "test_refuse_insert") {
		t.Errorf("refresh log records = %v, want one ERROR \"refresh: refresh browser session\" naming test_refuse_insert", records)
	}
	// The refresh token established who is calling, so the record names them.
	if len(records) == 1 && records[0]["user_id"] != userID.String() {
		t.Errorf("refresh error record user_id = %v, want %s", records[0]["user_id"], userID)
	}
}

// refreshLogRecords returns the JSON records in logs whose message starts with
// "refresh". Only the refresh handler logs such messages, so records that other
// tests' goroutines write are ignored.
func refreshLogRecords(t *testing.T, logs *testutil.CapturedLog) []map[string]any {
	t.Helper()
	return logRecordsWithPrefix(t, logs, "refresh")
}

func TestRefreshTheftDetection(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	regOut := doRegister(t, ctx, ts, "theft@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "theft@example.com", "test-password-1234")
	loginResp.Body.Close() //nolint:errcheck,gosec // G104
	firstRefreshToken := cookieValue(loginResp, "refresh_token")

	// Refresh normally (token A consumed, replaced by B).
	req1, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/refresh", nil)
	req1.AddCookie(requestCookie("refresh_token", firstRefreshToken))
	resp1, _ := ts.Client().Do(req1) //nolint:gosec // G704 false positive
	resp1.Body.Close()               //nolint:errcheck,gosec // G104

	// Backdate used_at to simulate grace window expiry.
	oldClaims, err := auth.ParseRefreshToken(firstRefreshToken, []byte(testJWTSecret), nil)
	if err != nil {
		t.Fatalf("parse refresh token: %v", err)
	}
	if _, err := db.DB().ExecContext(ctx,
		"UPDATE refresh_tokens SET used_at = now() - interval '2 minutes' WHERE jti = $1",
		oldClaims.JTI); err != nil {
		t.Fatalf("backdate used_at: %v", err)
	}

	// Re-use the same token after grace window — theft detected → 401.
	req2, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/refresh", nil)
	req2.AddCookie(requestCookie("refresh_token", firstRefreshToken))
	resp2, err := ts.Client().Do(req2) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("theft re-use: %v", err)
	}
	defer resp2.Body.Close() //nolint:errcheck,gosec // G104
	if resp2.StatusCode != http.StatusUnauthorized {
		t.Errorf("theft detection: got %d, want 401", resp2.StatusCode)
	}

	// Verify token_version was incremented (further refresh with old tokens also fails).
	userID := uuid.MustParse(regOut.UserID)
	user, err := db.GetUserByID(ctx, userID)
	if err != nil || user == nil {
		t.Fatalf("get user: %v", err)
	}
	if user.TokenVersion <= 1 {
		t.Errorf("token_version should have been incremented, got %d", user.TokenVersion)
	}
}

// testP256PublicJWK returns the public JWK of a new P-256 key, as a DBSC
// registration proof's jwk header carries it.
func testP256PublicJWK(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-256 key: %v", err)
	}
	point, err := key.PublicKey.Bytes() // 0x04 || x || y
	if err != nil {
		t.Fatalf("encode P-256 public key: %v", err)
	}
	jwk, err := json.Marshal(map[string]string{
		"kty": "EC",
		"crv": "P-256",
		"x":   base64.RawURLEncoding.EncodeToString(point[1:33]),
		"y":   base64.RawURLEncoding.EncodeToString(point[33:]),
	})
	if err != nil {
		t.Fatalf("marshal JWK: %v", err)
	}
	return jwk
}

// confirmSessionThroughStore registers a DBSC key for the browser session sessionID
// and confirms the session with its first DBSC renewal, through the store methods
// the DBSC endpoints call. The confirmation retires the session's refresh tokens.
func confirmSessionThroughStore(t *testing.T, ctx context.Context, db *testutil.TestDB, sessionID uuid.UUID) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Microsecond)
	registration := uuid.NewString()
	offered, err := db.OfferDBSCRegistration(ctx, sessionID, registration, now,
		dbscRegistrationChallengeTTL, dbscOfferInterval, dbscRegistrationLapse)
	if err != nil || !offered {
		t.Fatalf("OfferDBSCRegistration = %v, %v; want an offer", offered, err)
	}
	var refreshJTI uuid.UUID
	if err := db.DB().QueryRowContext(ctx,
		`SELECT jti FROM refresh_tokens WHERE session_id = $1 AND used_at IS NULL`, sessionID).Scan(&refreshJTI); err != nil {
		t.Fatalf("read the session's unused refresh token: %v", err)
	}
	firstRefresh := uuid.NewString()
	reg, err := db.RegisterDBSCKey(ctx, store.RegisterDBSCKeyParams{
		Challenge:     registration,
		RefreshJTI:    refreshJTI,
		RefreshGrace:  gracePeriod,
		PublicKeyJWK:  testP256PublicJWK(t),
		Alg:           "ES256",
		Now:           now,
		Lapse:         dbscRegistrationLapse,
		NextChallenge: firstRefresh,
		NextTTL:       dbscRefreshChallengeTTL,
	})
	if err != nil || reg.Refused != store.DBSCAccepted {
		t.Fatalf("RegisterDBSCKey = %+v, %v; want DBSCAccepted", reg, err)
	}
	key, err := db.LoadDBSCKey(ctx, sessionID, now)
	if err != nil || key == nil || !key.Registered {
		t.Fatalf("LoadDBSCKey = %+v, %v; want a registered session", key, err)
	}
	renewal, err := db.RenewDBSCSession(ctx, store.RenewDBSCParams{
		SessionID:       sessionID,
		Challenge:       firstRefresh,
		KeyRegisteredAt: key.RegisteredAt,
		Now:             now,
		IdleTTL:         sessionIdleTTL,
		NextChallenge:   uuid.NewString(),
		NextTTL:         dbscRefreshChallengeTTL,
	})
	if err != nil || renewal.Refused != store.DBSCAccepted || !renewal.ConfirmedNow {
		t.Fatalf("RenewDBSCSession = %+v, %v; want DBSCAccepted confirming the session", renewal, err)
	}
}

// browserSessionRow returns the session's browser_sessions row as JSON, to compare
// before and after a call that must not change it.
func browserSessionRow(t *testing.T, ctx context.Context, db *testutil.TestDB, sessionID uuid.UUID) string {
	t.Helper()
	var row string
	if err := db.DB().QueryRowContext(ctx,
		`SELECT row_to_json(s)::text FROM browser_sessions s WHERE s.id = $1`, sessionID).Scan(&row); err != nil {
		t.Fatalf("read browser session %s: %v", sessionID, err)
	}
	return row
}

// requireClosedSessionRefreshEvent fails the test unless exactly one
// auth.closed_session_refresh event was stored, a warning for userID naming
// sessionID, with confirmed as given.
func requireClosedSessionRefreshEvent(t *testing.T, ew *secure.EventWriter, db *testutil.TestDB, userID, sessionID uuid.UUID, confirmed bool) {
	t.Helper()
	events := flushAndQueryEvents(t, ew, db, secure.EventAuthClosedSessionRefresh)
	if len(events) != 1 {
		t.Fatalf("%s events = %v, want exactly one", secure.EventAuthClosedSessionRefresh, events)
	}
	ev := events[0]
	if ev["severity"] != secure.SeverityWarning {
		t.Errorf("event severity = %v, want %s", ev["severity"], secure.SeverityWarning)
	}
	if uid, _ := ev["user_id"].(*uuid.UUID); uid == nil || *uid != userID {
		t.Errorf("event user_id = %v, want %s", ev["user_id"], userID)
	}
	details, _ := ev["details"].(map[string]any)
	if details["session_id"] != sessionID.String() || details["confirmed"] != confirmed {
		t.Errorf("event details = %v, want session_id %s and confirmed %v", details, sessionID, confirmed)
	}
}

// TestRefresh_ConfirmedSession_401WithEventNoRevocation covers a refresh token of a
// session that DBSC confirmed, which renews only through DBSC from then on: the
// refresh answers 401 and records the attempt, but revokes nothing, so the user's
// other session still refreshes.
func TestRefresh_ConfirmedSession_401WithEventNoRevocation(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts, ew := newRegisterServerWithEvents(t, db)

	userID, tokenA, jtiA, version := loginForRefresh(t, ctx, db, ts, "confirmed-refresh@example.com")
	sessionID := mustGetRefreshToken(t, ctx, db, jtiA).SessionID
	otherLogin := doLogin(t, ctx, ts, "confirmed-refresh@example.com", "test-password-1234")
	otherLogin.Body.Close() //nolint:errcheck,gosec // G104
	if otherLogin.StatusCode != http.StatusOK {
		t.Fatalf("second login: got %d, want 200", otherLogin.StatusCode)
	}
	otherToken := cookieValue(otherLogin, "refresh_token")
	otherSessionID := mustGetRefreshToken(t, ctx, db, refreshTokenJTI(t, otherToken)).SessionID
	if otherSessionID == sessionID {
		t.Fatalf("both sign-ins are in session %s, want two sessions", sessionID)
	}
	confirmSessionThroughStore(t, ctx, db, sessionID)
	before := userRefreshJTIs(t, ctx, db, userID)
	sessionBefore := browserSessionRow(t, ctx, db, sessionID)

	res, err := postRefresh(ctx, ts.Client(), ts.URL, tokenA)
	if err != nil {
		t.Fatalf("refresh of the confirmed session: %v", err)
	}
	if res.status != http.StatusUnauthorized || res.detail != "session invalidated" || len(res.setCookies) != 0 {
		t.Errorf("refresh of the confirmed session: status=%d detail=%q cookies=%q, want 401 \"session invalidated\" with no cookies",
			res.status, res.detail, res.setCookies)
	}
	if after := browserSessionRow(t, ctx, db, sessionID); after != sessionBefore {
		t.Errorf("session row = %s, want %s (unchanged)", after, sessionBefore)
	}
	if after := userRefreshJTIs(t, ctx, db, userID); !maps.Equal(after, before) {
		t.Errorf("refresh token rows = %v, want %v (nothing stored)", after, before)
	}
	if v := userTokenVersion(t, ctx, db, userID); v != version {
		t.Errorf("token_version = %d, want %d (unchanged)", v, version)
	}

	other, err := postRefresh(ctx, ts.Client(), ts.URL, otherToken)
	if err != nil || other.status != http.StatusOK {
		t.Fatalf("refresh of the other session: status=%d err=%v, want 200", other.status, err)
	}
	assertRefreshCookieFor(t, ctx, db, other, refreshTokenJTI(t, other.refreshToken))
	if got := mustGetRefreshToken(t, ctx, db, refreshTokenJTI(t, other.refreshToken)).SessionID; got != otherSessionID {
		t.Errorf("other session's replacement is in session %s, want %s", got, otherSessionID)
	}

	requireClosedSessionRefreshEvent(t, ew, db, userID, sessionID, true)
}

// TestRefresh_EndedSession_401WithEvent covers a refresh token of an ended session:
// the refresh answers 401 and records the attempt without revoking anything.
func TestRefresh_EndedSession_401WithEvent(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts, ew := newRegisterServerWithEvents(t, db)

	userID, tokenA, jtiA, version := loginForRefresh(t, ctx, db, ts, "ended-refresh@example.com")
	sessionID := mustGetRefreshToken(t, ctx, db, jtiA).SessionID
	if err := db.EndBrowserSession(ctx, sessionID, "logout", time.Now()); err != nil {
		t.Fatalf("EndBrowserSession: %v", err)
	}
	before := userRefreshJTIs(t, ctx, db, userID)
	sessionBefore := browserSessionRow(t, ctx, db, sessionID)

	res, err := postRefresh(ctx, ts.Client(), ts.URL, tokenA)
	if err != nil {
		t.Fatalf("refresh of the ended session: %v", err)
	}
	if res.status != http.StatusUnauthorized || res.detail != "session invalidated" || len(res.setCookies) != 0 {
		t.Errorf("refresh of the ended session: status=%d detail=%q cookies=%q, want 401 \"session invalidated\" with no cookies",
			res.status, res.detail, res.setCookies)
	}
	if after := browserSessionRow(t, ctx, db, sessionID); after != sessionBefore {
		t.Errorf("session row = %s, want %s (unchanged)", after, sessionBefore)
	}
	if after := userRefreshJTIs(t, ctx, db, userID); !maps.Equal(after, before) {
		t.Errorf("refresh token rows = %v, want %v (nothing stored)", after, before)
	}
	if v := userTokenVersion(t, ctx, db, userID); v != version {
		t.Errorf("token_version = %d, want %d (unchanged)", v, version)
	}
	requireClosedSessionRefreshEvent(t, ew, db, userID, sessionID, false)
}

// TestRefresh_IdleExpiredSession_401WithEvent covers an unused, unexpired refresh
// token of a session past its idle expiry: the refresh answers 401 and records the
// attempt without renewing the session or revoking anything.
func TestRefresh_IdleExpiredSession_401WithEvent(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts, ew := newRegisterServerWithEvents(t, db)

	userID, tokenA, jtiA, version := loginForRefresh(t, ctx, db, ts, "idle-refresh@example.com")
	sessionID := mustGetRefreshToken(t, ctx, db, jtiA).SessionID
	if _, err := db.DB().ExecContext(ctx,
		`UPDATE browser_sessions SET idle_expires_at = now() - interval '1 minute' WHERE id = $1`, sessionID); err != nil {
		t.Fatalf("expire session: %v", err)
	}
	before := userRefreshJTIs(t, ctx, db, userID)
	sessionBefore := browserSessionRow(t, ctx, db, sessionID)

	res, err := postRefresh(ctx, ts.Client(), ts.URL, tokenA)
	if err != nil {
		t.Fatalf("refresh of the idle-expired session: %v", err)
	}
	if res.status != http.StatusUnauthorized || res.detail != "session invalidated" || len(res.setCookies) != 0 {
		t.Errorf("refresh of the idle-expired session: status=%d detail=%q cookies=%q, want 401 \"session invalidated\" with no cookies",
			res.status, res.detail, res.setCookies)
	}
	if after := browserSessionRow(t, ctx, db, sessionID); after != sessionBefore {
		t.Errorf("session row = %s, want %s (unchanged)", after, sessionBefore)
	}
	if after := userRefreshJTIs(t, ctx, db, userID); !maps.Equal(after, before) {
		t.Errorf("refresh token rows = %v, want %v (nothing stored)", after, before)
	}
	if v := userTokenVersion(t, ctx, db, userID); v != version {
		t.Errorf("token_version = %d, want %d (unchanged)", v, version)
	}
	requireClosedSessionRefreshEvent(t, ew, db, userID, sessionID, false)
}

// TestRefresh_ReuseRevokesOnce covers a used token presented twice after the grace
// window. The first presentation revokes the user's sessions; the second must leave
// the session the user started since alone. Neither answer carries a Set-Cookie: all
// tabs share one cookie jar, so an answer to a request sent before a newer sign-in
// can be processed after it and would remove that sign-in's cookies.
func TestRefresh_ReuseRevokesOnce(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts, ew := newRegisterServerWithEvents(t, db)

	const email = "reuse-revokes-once@example.com"
	userID, tokenA, jtiA, version := loginForRefresh(t, ctx, db, ts, email)
	if first, err := postRefresh(ctx, ts.Client(), ts.URL, tokenA); err != nil || first.status != http.StatusOK {
		t.Fatalf("first refresh: status=%d err=%v", first.status, err)
	}
	if _, err := db.DB().ExecContext(ctx,
		"UPDATE refresh_tokens SET used_at = used_at - interval '2 minutes' WHERE jti = $1", jtiA); err != nil {
		t.Fatalf("backdate used_at: %v", err)
	}

	presentUsedToken := func(when string) {
		t.Helper()
		res, err := postRefresh(ctx, ts.Client(), ts.URL, tokenA)
		if err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		if res.status != http.StatusUnauthorized || len(res.setCookies) != 0 {
			t.Errorf("%s: status=%d cookies=%q, want 401 with no cookies", when, res.status, res.setCookies)
		}
		if v := userTokenVersion(t, ctx, db, userID); v != version+1 {
			t.Errorf("%s: token_version = %d, want %d", when, v, version+1)
		}
	}
	presentUsedToken("reuse")

	loginResp := doLogin(t, ctx, ts, email, "test-password-1234")
	loginResp.Body.Close() //nolint:errcheck,gosec // G104
	laterToken := cookieValue(loginResp, "refresh_token")

	presentUsedToken("second presentation")

	if res, err := postRefresh(ctx, ts.Client(), ts.URL, laterToken); err != nil || res.status != http.StatusOK {
		t.Errorf("refresh of the session started after the reuse: status=%d err=%v, want 200", res.status, err)
	}
	if events := flushAndQueryEvents(t, ew, db, secure.EventAuthTokenReuseDetected); len(events) != 1 {
		t.Errorf("%s events = %v, want 1", secure.EventAuthTokenReuseDetected, events)
	}
}

// TestRefresh_ReuseIncrementFails_500 covers a used token presented after the grace
// window when the revocation of the user's sessions fails: the refresh answers 500
// and records no reuse event, because the revocation did not happen. Not parallel:
// it replaces the default logger to check the error the handler logs.
func TestRefresh_ReuseIncrementFails_500(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)

	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts, ew := newRegisterServerWithEvents(t, db)

	userID, tokenA, jtiA, version := loginForRefresh(t, ctx, db, ts, "reuse-incr-fails@example.com")
	if first, err := postRefresh(ctx, ts.Client(), ts.URL, tokenA); err != nil || first.status != http.StatusOK {
		t.Fatalf("first refresh: status=%d err=%v", first.status, err)
	}
	if _, err := db.DB().ExecContext(ctx,
		"UPDATE refresh_tokens SET used_at = used_at - interval '2 minutes' WHERE jti = $1", jtiA); err != nil {
		t.Fatalf("backdate used_at: %v", err)
	}
	if _, err := db.DB().ExecContext(ctx, fmt.Sprintf(
		`ALTER TABLE users ADD CONSTRAINT test_refuse_tv CHECK (token_version < %d) NOT VALID`, version+1)); err != nil {
		t.Fatalf("add refusing constraint: %v", err)
	}

	res, err := postRefresh(ctx, ts.Client(), ts.URL, tokenA)
	if err != nil {
		t.Fatalf("reuse refresh: %v", err)
	}
	if res.status != http.StatusInternalServerError || len(res.setCookies) != 0 {
		t.Errorf("reuse refresh whose revocation failed: status=%d cookies=%q, want 500 with no cookies", res.status, res.setCookies)
	}
	if v := userTokenVersion(t, ctx, db, userID); v != version {
		t.Errorf("token_version = %d, want %d (unchanged)", v, version)
	}
	if events := flushAndQueryEvents(t, ew, db, secure.EventAuthTokenReuseDetected); len(events) != 0 {
		t.Errorf("%s events = %v, want none", secure.EventAuthTokenReuseDetected, events)
	}

	records := refreshLogRecords(t, logs)
	if len(records) != 1 || records[0]["level"] != "ERROR" ||
		records[0]["msg"] != "refresh: refresh browser session" ||
		!strings.Contains(fmt.Sprint(records[0]["error"]), "test_refuse_tv") {
		t.Errorf("refresh log records = %v, want one ERROR \"refresh: refresh browser session\" naming test_refuse_tv", records)
	}
}

// TestRefresh_GraceVersionMismatchDetail covers a used token presented inside the
// grace window after the user's token_version changed: the refresh answers 401
// "session invalidated", the answer of every refresh after a token_version
// change, such as a password change.
func TestRefresh_GraceVersionMismatchDetail(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	userID, tokenA, _, _ := loginForRefresh(t, ctx, db, ts, "grace-version-detail@example.com")
	if toB, err := postRefresh(ctx, ts.Client(), ts.URL, tokenA); err != nil || toB.status != http.StatusOK {
		t.Fatalf("refresh A: status=%d err=%v", toB.status, err)
	}
	if _, err := db.IncrementTokenVersion(ctx, userID); err != nil {
		t.Fatalf("increment token version: %v", err)
	}

	res, err := postRefresh(ctx, ts.Client(), ts.URL, tokenA)
	if err != nil {
		t.Fatalf("grace refresh: %v", err)
	}
	if res.status != http.StatusUnauthorized || res.detail != "session invalidated" || len(res.setCookies) != 0 {
		t.Errorf("grace refresh after a version change: status=%d detail=%q cookies=%q, want 401 \"session invalidated\" with no cookies",
			res.status, res.detail, res.setCookies)
	}
}

func TestLogoutClearsCookies(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	doRegister(t, ctx, ts, "logout@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "logout@example.com", "test-password-1234")
	loginResp.Body.Close() //nolint:errcheck,gosec // G104
	refreshToken := cookieValue(loginResp, "refresh_token")

	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/logout", nil)
	req.AddCookie(requestCookie("refresh_token", refreshToken))
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("logout: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		t.Errorf("logout: got %d, want 200", resp.StatusCode)
	}

	// Cookies should be cleared (MaxAge=0 or negative in Set-Cookie response).
	for _, c := range resp.Cookies() {
		if (c.Name == "access_token" || c.Name == "refresh_token") && c.MaxAge >= 0 && c.Value != "" {
			t.Errorf("cookie %q not cleared after logout (MaxAge=%d, Value=%q)", c.Name, c.MaxAge, c.Value)
		}
	}
}

// ── Task 28: /auth/me ─────────────────────────────────────────────────────────

func TestGetMe(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	regOut := doRegister(t, ctx, ts, "me@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "me@example.com", "test-password-1234")
	loginResp.Body.Close() //nolint:errcheck,gosec // G104
	accessToken := cookieValue(loginResp, "access_token")

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/auth/me", nil)
	req.AddCookie(requestCookie("access_token", accessToken))
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("get me: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get me: got %d, want 200", resp.StatusCode)
	}

	var body struct {
		UserID      string `json:"user_id"`
		Email       string `json:"email"`
		DisplayName string `json:"display_name"`
		Orgs        []struct {
			OrgID string `json:"org_id"`
			Name  string `json:"name"`
			Role  string `json:"role"`
		} `json:"orgs"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode me response: %v", err)
	}
	if body.UserID != regOut.UserID {
		t.Errorf("user_id = %q, want %q", body.UserID, regOut.UserID)
	}
	if body.Email != "me@example.com" {
		t.Errorf("email = %q, want %q", body.Email, "me@example.com")
	}
	if len(body.Orgs) != 1 {
		t.Errorf("orgs count = %d, want 1 (first user gets a default org)", len(body.Orgs))
	}
	if len(body.Orgs) > 0 && body.Orgs[0].Role != "owner" {
		t.Errorf("org role = %q, want %q", body.Orgs[0].Role, "owner")
	}
}

// TestGetMe_LeavesOutDeactivatedMembership lists only orgs the user can open: every
// org route refuses a deactivated membership.
func TestGetMe_LeavesOutDeactivatedMembership(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	regOut := doRegister(t, ctx, ts, "me-left@example.com", "test-password-1234")
	userID, err := uuid.Parse(regOut.UserID)
	if err != nil {
		t.Fatalf("parse user id: %v", err)
	}
	left, err := db.CreateOrg(ctx, "Left Org")
	if err != nil {
		t.Fatalf("create org: %v", err)
	}
	if err := db.CreateOrgMember(ctx, left.ID, userID, "member"); err != nil {
		t.Fatalf("add member: %v", err)
	}
	if err := db.DeactivateOrgMember(ctx, left.ID, userID); err != nil {
		t.Fatalf("deactivate: %v", err)
	}

	loginResp := doLogin(t, ctx, ts, "me-left@example.com", "test-password-1234")
	loginResp.Body.Close() //nolint:errcheck,gosec // G104
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/auth/me", nil)
	req.AddCookie(requestCookie("access_token", cookieValue(loginResp, "access_token")))
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("get me: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	var body struct {
		Orgs []struct {
			OrgID string `json:"org_id"`
		} `json:"orgs"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode me response: %v", err)
	}
	if len(body.Orgs) != 1 || body.Orgs[0].OrgID != regOut.OrgID {
		t.Errorf("orgs = %+v, want only the registration org %s", body.Orgs, regOut.OrgID)
	}
}

// ── Task 29: Change password ──────────────────────────────────────────────────

func TestChangePassword_Success(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	doRegister(t, ctx, ts, "changepw@example.com", "test-old-password-1")
	loginResp := doLogin(t, ctx, ts, "changepw@example.com", "test-old-password-1")
	loginResp.Body.Close() //nolint:errcheck,gosec // G104
	accessToken := cookieValue(loginResp, "access_token")

	body := `{"current_password":"test-old-password-1","new_password":"test-new-password-1"}`
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/change-password",
		bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	req.AddCookie(requestCookie("access_token", accessToken))
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("change-password: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("change-password: got %d, want 200", resp.StatusCode)
	}

	// Old password login should now fail.
	oldLoginResp := doLogin(t, ctx, ts, "changepw@example.com", "test-old-password-1")
	oldLoginResp.Body.Close() //nolint:errcheck,gosec // G104
	if oldLoginResp.StatusCode != http.StatusUnauthorized {
		t.Errorf("old password login after change: got %d, want 401", oldLoginResp.StatusCode)
	}

	// New password login should succeed.
	newLoginResp := doLogin(t, ctx, ts, "changepw@example.com", "test-new-password-1")
	newLoginResp.Body.Close() //nolint:errcheck,gosec // G104
	if newLoginResp.StatusCode != http.StatusOK {
		t.Errorf("new password login after change: got %d, want 200", newLoginResp.StatusCode)
	}
}

func TestChangePassword_WrongCurrentPassword(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	doRegister(t, ctx, ts, "wrongcurrent@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "wrongcurrent@example.com", "test-password-1234")
	loginResp.Body.Close() //nolint:errcheck,gosec // G104
	accessToken := cookieValue(loginResp, "access_token")

	body := `{"current_password":"wrongcurrent","new_password":"test-new-password-1"}`
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/change-password",
		bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	req.AddCookie(requestCookie("access_token", accessToken))
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("change-password: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("wrong current password: got %d, want 401", resp.StatusCode)
	}
}

func TestChangePassword_InvalidatesRefreshTokens(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	doRegister(t, ctx, ts, "revoke@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "revoke@example.com", "test-password-1234")
	loginResp.Body.Close() //nolint:errcheck,gosec // G104
	accessToken := cookieValue(loginResp, "access_token")
	refreshToken := cookieValue(loginResp, "refresh_token")

	// Change password — increments token_version.
	body := `{"current_password":"test-password-1234","new_password":"test-new-password-1"}`
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/change-password",
		bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	req.AddCookie(requestCookie("access_token", accessToken))
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("change-password: %v", err)
	}
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("change-password: got %d", resp.StatusCode)
	}

	// Old refresh token should now be rejected (token_version mismatch).
	req2, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/refresh", nil)
	req2.AddCookie(requestCookie("refresh_token", refreshToken))
	resp2, err := ts.Client().Do(req2) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("refresh after change-password: %v", err)
	}
	defer resp2.Body.Close() //nolint:errcheck,gosec // G104
	if resp2.StatusCode != http.StatusUnauthorized {
		t.Errorf("old refresh after change-password: got %d, want 401", resp2.StatusCode)
	}
}

// ── Registration mode ─────────────────────────────────────────────────────────

func TestRegisterInviteOnlyMode(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	_, ts := newRegisterServer(t, db, "invite-only")

	// Bootstrap first user (allowed even in invite-only mode).
	doRegister(t, ctx, ts, "bootstrap@example.com", "test-password-1234")

	// Second user registration should be blocked.
	body := `{"email":"blocked@example.com","password":"test-password-1234"}`
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/register", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("invite-only register: got %d, want 403", resp.StatusCode)
	}
}

// ── Refresh edge cases ────────────────────────────────────────────────────────

func TestRefreshMissingCookie(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	// Refresh with no cookie at all.
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/refresh", nil)
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("refresh without cookie: got %d, want 401", resp.StatusCode)
	}
}

func TestRefreshInvalidToken(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	// Refresh with garbage token.
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/refresh", nil)
	req.AddCookie(requestCookie("refresh_token", "totally-invalid-jwt"))
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("refresh with invalid token: got %d, want 401", resp.StatusCode)
	}
}

func TestRefreshRevokedTokenVersion(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	regOut := doRegister(t, ctx, ts, "tvrev@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "tvrev@example.com", "test-password-1234")
	loginResp.Body.Close() //nolint:errcheck,gosec // G104
	refreshToken := cookieValue(loginResp, "refresh_token")

	// Manually increment token_version to simulate a password change or an admin's forced password reset.
	userID := uuid.MustParse(regOut.UserID)
	if _, err := db.IncrementTokenVersion(ctx, userID); err != nil {
		t.Fatalf("increment token version: %v", err)
	}

	// The refresh token's token_version no longer matches → 401.
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/refresh", nil)
	req.AddCookie(requestCookie("refresh_token", refreshToken))
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("refresh with revoked token_version: got %d, want 401", resp.StatusCode)
	}
}

// ── /auth/me edge cases ───────────────────────────────────────────────────────

func TestGetMe_NoCookie(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/auth/me", nil)
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("get me: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("me without cookie: got %d, want 401", resp.StatusCode)
	}
}

func TestGetMe_InvalidToken(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/auth/me", nil)
	req.AddCookie(requestCookie("access_token", "garbage-token"))
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("get me: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("me with invalid token: got %d, want 401", resp.StatusCode)
	}
}

// ── Change password edge cases ────────────────────────────────────────────────

func TestChangePassword_NoCookie(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	body := `{"current_password":"anything","new_password":"test-new-password-1"}`
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/change-password",
		bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("change-password: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("change-password without auth: got %d, want 401", resp.StatusCode)
	}
}

func TestChangePassword_OAuthOnlyAccount(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	// Create an OAuth-only user (no password hash).
	oauthUser, err := db.CreateUser(ctx, "oauthonly@example.com", "OAuth User", "", 0)
	if err != nil {
		t.Fatalf("create oauth user: %v", err)
	}

	// Issue a valid access token for this user, at its token_version as
	// sign-in would.
	accessToken, err := auth.IssueAccessToken([]byte(testJWTSecret), oauthUser.ID, int(oauthUser.TokenVersion), uuid.Nil, accessTokenTTL)
	if err != nil {
		t.Fatalf("issue access token: %v", err)
	}

	body := `{"current_password":"something","new_password":"test-new-password-1"}`
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/change-password",
		bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	req.AddCookie(requestCookie("access_token", accessToken))
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("change-password: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("change-password on OAuth-only account: got %d, want 400", resp.StatusCode)
	}
}

// ── Invitation edge cases ─────────────────────────────────────────────────────

func TestGetInvitation_Expired(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	aliceReg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	aliceToken := cookieValue(loginResp, "access_token")

	// Create invitation.
	createResp := doCreateInvitation(t, ctx, ts, aliceToken, aliceReg.OrgID, "bob@example.com", "viewer")
	defer createResp.Body.Close() //nolint:errcheck,gosec // G104
	if createResp.StatusCode != http.StatusAccepted {
		t.Fatalf("create invitation: got %d, want 202", createResp.StatusCode)
	}

	// Backdate the expiry to simulate expired invitation.
	orgID, _ := uuid.Parse(aliceReg.OrgID)
	invitations, err := db.ListOrgInvitations(ctx, orgID)
	if err != nil || len(invitations) != 1 {
		t.Fatalf("list invitations: err=%v, len=%d", err, len(invitations))
	}
	token := invitations[0].Token
	if _, err := db.DB().ExecContext(ctx,
		"UPDATE org_invitations SET expires_at = now() - interval '1 hour' WHERE token = $1",
		token); err != nil {
		t.Fatalf("backdate expires_at: %v", err)
	}

	resp := doGetInvitation(t, ctx, ts, token)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusGone {
		t.Errorf("expired invitation: got %d, want 410", resp.StatusCode)
	}
}

func TestAcceptInvitation_Expired(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	aliceReg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	doRegister(t, ctx, ts, "bob@example.com", "test-password-1234")

	// Alice creates invitation for bob.
	aliceLoginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer aliceLoginResp.Body.Close() //nolint:errcheck,gosec // G104
	aliceToken := cookieValue(aliceLoginResp, "access_token")

	createResp := doCreateInvitation(t, ctx, ts, aliceToken, aliceReg.OrgID, "bob@example.com", "member")
	defer createResp.Body.Close() //nolint:errcheck,gosec // G104

	orgID, _ := uuid.Parse(aliceReg.OrgID)
	invitations, err := db.ListOrgInvitations(ctx, orgID)
	if err != nil || len(invitations) != 1 {
		t.Fatalf("list invitations: err=%v, len=%d", err, len(invitations))
	}
	invToken := invitations[0].Token

	// Backdate the expiry.
	if _, err := db.DB().ExecContext(ctx,
		"UPDATE org_invitations SET expires_at = now() - interval '1 hour' WHERE token = $1",
		invToken); err != nil {
		t.Fatalf("backdate expires_at: %v", err)
	}

	bobLoginResp := doLogin(t, ctx, ts, "bob@example.com", "test-password-1234")
	defer bobLoginResp.Body.Close() //nolint:errcheck,gosec // G104
	bobToken := cookieValue(bobLoginResp, "access_token")

	resp := doAcceptInvitation(t, ctx, ts, bobToken, invToken)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusGone {
		t.Errorf("accept expired invitation: got %d, want 410", resp.StatusCode)
	}
}

func TestAcceptInvitation_NoCookie(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	req, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		ts.URL+"/api/v1/auth/invitations/sometoken/accept", nil)
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("accept without auth: got %d, want 401", resp.StatusCode)
	}
}

// ── Auth providers endpoint tests ─────────────────────────────────────────────

func TestAuthProvidersNoOAuth(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	_, ts := newRegisterServer(t, db, "open")

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/auth/providers", nil)
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104: body close in test

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("got %d, want 200", resp.StatusCode)
	}

	var body struct {
		GitHub           bool   `json:"github"`
		Google           bool   `json:"google"`
		RegistrationMode string `json:"registration_mode"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}

	if body.GitHub {
		t.Error("github should be false when not configured")
	}
	if body.Google {
		t.Error("google should be false when not configured")
	}
	if body.RegistrationMode != "open" {
		t.Errorf("registration_mode: got %q, want %q", body.RegistrationMode, "open")
	}
}

func TestAuthProvidersInviteOnly(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	_, ts := newRegisterServer(t, db, "invite-only")

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/auth/providers", nil)
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104: body close in test

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("got %d, want 200", resp.StatusCode)
	}

	var body struct {
		RegistrationMode string `json:"registration_mode"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}

	if body.RegistrationMode != "invite-only" {
		t.Errorf("registration_mode: got %q, want %q", body.RegistrationMode, "invite-only")
	}
}

func TestRegister_InviteOnlyBootstrap(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	_, ts := newRegisterServer(t, db, "invite-only")
	ctx := context.Background()

	// First registration in invite-only mode should succeed (bootstrap).
	body := `{"email":"first@example.com","password":"super-secret-pass-16ch"}`
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/register", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("first register in invite-only: got %d, want 201", resp.StatusCode)
	}

	var out struct {
		UserID string `json:"user_id"`
		OrgID  string `json:"org_id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.UserID == "" {
		t.Fatal("expected user_id in response")
	}
	if out.OrgID == "" {
		t.Fatal("expected org_id in bootstrap response")
	}
}

func TestRegister_InviteOnlyAfterBootstrap(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	_, ts := newRegisterServer(t, db, "invite-only")
	ctx := context.Background()

	// Bootstrap first user.
	body := `{"email":"first@example.com","password":"super-secret-pass-16ch"}`
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/register", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("bootstrap register: %v", err)
	}
	resp.Body.Close() //nolint:errcheck,gosec
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("bootstrap: got %d, want 201", resp.StatusCode)
	}

	// Second registration should be blocked.
	body2 := `{"email":"second@example.com","password":"super-secret-pass-16ch"}`
	req2, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/register", bytes.NewBufferString(body2))
	req2.Header.Set("Content-Type", "application/json")
	resp2, err := ts.Client().Do(req2) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("second register: %v", err)
	}
	defer resp2.Body.Close() //nolint:errcheck,gosec
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("second register in invite-only: got %d, want 403", resp2.StatusCode)
	}
}

// ── Bootstrap race condition (B1, B4, B9) ─────────────────────────────────────

func TestRegister_InviteOnly_ConcurrentBootstrap(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	_, ts := newRegisterServer(t, db, "invite-only")
	ctx := context.Background()

	// Two concurrent registrations on a fresh DB in invite-only mode
	// should result in exactly one registered user (the bootstrap user).
	ready := make(chan struct{})
	var wg sync.WaitGroup
	results := make([]int, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-ready
			email := fmt.Sprintf("bootstrap%d@example.com", idx)
			body := fmt.Sprintf(`{"email":%q,"password":"super-secret-pass-16ch"}`, email)
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost,
				ts.URL+"/api/v1/auth/register", bytes.NewBufferString(body))
			req.Header.Set("Content-Type", "application/json")
			resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
			if err != nil {
				t.Errorf("register request %d: %v", idx, err)
				return
			}
			defer resp.Body.Close() //nolint:errcheck,gosec // G104
			results[idx] = resp.StatusCode
		}(i)
	}
	close(ready)
	wg.Wait()

	// Exactly one should succeed (201), one should be rejected (403).
	successes := 0
	for _, code := range results {
		if code == http.StatusCreated {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("expected exactly 1 success, got %d (results: %v)", successes, results)
	}
}

// TestAcceptInvitation_ConcurrentAccept verifies that two simultaneous accepts
// both return 200 instead of one returning 500 (B2).
func TestAcceptInvitation_ConcurrentAccept(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	aliceReg := doRegister(t, ctx, ts, "alice@example.com", "test-password-1234")
	doRegister(t, ctx, ts, "bob@example.com", "test-password-1234")

	// Alice creates invitation for bob.
	aliceLoginResp := doLogin(t, ctx, ts, "alice@example.com", "test-password-1234")
	defer aliceLoginResp.Body.Close() //nolint:errcheck,gosec // G104
	aliceToken := cookieValue(aliceLoginResp, "access_token")

	createResp := doCreateInvitation(t, ctx, ts, aliceToken, aliceReg.OrgID, "bob@example.com", "member")
	defer createResp.Body.Close() //nolint:errcheck,gosec // G104
	if createResp.StatusCode != http.StatusAccepted {
		t.Fatalf("create invitation: got %d, want 202", createResp.StatusCode)
	}

	orgID, _ := uuid.Parse(aliceReg.OrgID)
	invitations, err := db.ListOrgInvitations(ctx, orgID)
	if err != nil || len(invitations) != 1 {
		t.Fatalf("list invitations: err=%v, len=%d", err, len(invitations))
	}
	invToken := invitations[0].Token

	bobLoginResp := doLogin(t, ctx, ts, "bob@example.com", "test-password-1234")
	defer bobLoginResp.Body.Close() //nolint:errcheck,gosec // G104
	bobToken := cookieValue(bobLoginResp, "access_token")

	// Two concurrent accepts using a barrier. The workers send with sendAuthed and
	// return request errors, because t.Fatalf must run on the test goroutine.
	ready := make(chan struct{})
	var wg sync.WaitGroup
	results := make([]int, 2)
	errs := make([]error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-ready
			resp, err := sendAuthed(ctx, ts, bobToken, http.MethodPost, "/api/v1/auth/invitations/"+invToken+"/accept", "")
			if err != nil {
				errs[idx] = err
				return
			}
			defer resp.Body.Close() //nolint:errcheck,gosec // G104
			results[idx] = resp.StatusCode
		}(i)
	}
	close(ready)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("accept[%d]: %v", i, err)
		}
	}

	// Both should return 200 (idempotent).
	for i, code := range results {
		if code != http.StatusOK {
			t.Errorf("accept[%d]: got %d, want 200", i, code)
		}
	}
}

// ── force_password_reset handler tests ────────────────────────────────────────

func TestChangePassword_ClearsForcePasswordReset(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	doRegister(t, ctx, ts, "forcereset-clear@example.com", "test-old-password-1")

	// Set force_password_reset flag via admin store method.
	user, err := db.GetUserByEmail(ctx, "forcereset-clear@example.com")
	if err != nil {
		t.Fatalf("get user: %v", err)
	}
	if _, err := db.AdminForcePasswordReset(ctx, user.ID); err != nil {
		t.Fatalf("set force_password_reset: %v", err)
	}

	// Verify flag is set.
	status, err := db.GetUserAuthStatus(ctx, user.ID)
	if err != nil {
		t.Fatalf("get auth status: %v", err)
	}
	if !status.ForcePasswordReset {
		t.Fatal("force_password_reset should be true before password change")
	}

	// Login — with force_password_reset, login returns a pending token.
	loginResp := doLogin(t, ctx, ts, "forcereset-clear@example.com", "test-old-password-1")
	loginResp.Body.Close() //nolint:errcheck,gosec // G104
	pendingToken := cookieValue(loginResp, "mfa_pending_token")
	if pendingToken == "" {
		t.Fatal("expected mfa_pending_token cookie from login with force_password_reset")
	}

	// Change password using restricted session (pending token, no current_password).
	body := `{"new_password":"test-new-password-1"}`
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/change-password",
		bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	req.AddCookie(requestCookie("mfa_pending_token", pendingToken))
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("change-password: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("change-password: got %d, want 200", resp.StatusCode)
	}

	// Verify flag is cleared.
	status, err = db.GetUserAuthStatus(ctx, user.ID)
	if err != nil {
		t.Fatalf("get auth status after change: %v", err)
	}
	if status.ForcePasswordReset {
		t.Error("force_password_reset should be false after password change")
	}
}

// TestChangePassword_RestrictedSession_RejectsStaleTokenVersion verifies that a
// pending token issued before the user's token_version changed (for example by
// an admin MFA reset) can no longer change the password.
func TestChangePassword_RestrictedSession_RejectsStaleTokenVersion(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	doRegister(t, ctx, ts, "forcereset-stale@example.com", "test-old-password-1")
	user, err := db.GetUserByEmail(ctx, "forcereset-stale@example.com")
	if err != nil {
		t.Fatalf("get user: %v", err)
	}
	if _, err := db.AdminForcePasswordReset(ctx, user.ID); err != nil {
		t.Fatalf("set force_password_reset: %v", err)
	}

	loginResp := doLogin(t, ctx, ts, "forcereset-stale@example.com", "test-old-password-1")
	loginResp.Body.Close() //nolint:errcheck,gosec // G104
	pendingToken := cookieValue(loginResp, "mfa_pending_token")
	if pendingToken == "" {
		t.Fatal("expected mfa_pending_token cookie from login with force_password_reset")
	}

	if _, err := db.IncrementTokenVersion(ctx, user.ID); err != nil {
		t.Fatalf("increment token version: %v", err)
	}

	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/change-password",
		bytes.NewBufferString(`{"new_password":"test-new-password-1"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	req.AddCookie(requestCookie("mfa_pending_token", pendingToken))
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("change-password: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("change-password with stale pending token: got %d, want 401", resp.StatusCode)
	}

	after, err := db.GetUserByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("get user after: %v", err)
	}
	if after.PasswordHash.String != user.PasswordHash.String {
		t.Error("password hash changed with a stale pending token")
	}
}

func TestLogin_IncludesForcePasswordReset(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	doRegister(t, ctx, ts, "forcereset-me@example.com", "test-password-1234")

	// Set force_password_reset flag.
	user, err := db.GetUserByEmail(ctx, "forcereset-me@example.com")
	if err != nil {
		t.Fatalf("get user: %v", err)
	}
	if _, err := db.AdminForcePasswordReset(ctx, user.ID); err != nil {
		t.Fatalf("set force_password_reset: %v", err)
	}

	// Login returns a pending token with "password_reset" in pending array.
	loginResp := doLogin(t, ctx, ts, "forcereset-me@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104

	body := parseLoginBody(t, loginResp)
	if len(body.Pending) == 0 {
		t.Fatal("expected non-empty pending array for force_password_reset user")
	}
	found := false
	for _, p := range body.Pending {
		if p == "password_reset" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected 'password_reset' in pending, got %v", body.Pending)
	}

	// Should issue pending token (not access token).
	if cookieValue(loginResp, "mfa_pending_token") == "" {
		t.Error("expected mfa_pending_token cookie for force_password_reset user")
	}
	if cookieValue(loginResp, "access_token") != "" {
		t.Error("should NOT issue access_token when force_password_reset is set")
	}
}

func TestChangePassword_RestrictedSession_PendingTokenHasFreshTokenVersion(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	// Use MFA-aware config with site-admin MFA required so the first user
	// (who becomes site admin) gets mfa_enrollment_required in pending.
	cfg := &config.Config{ //nolint:exhaustruct // test: only relevant fields set
		JWTSecret:             "tvfresh-secret-at-least-32-bytes",
		RegistrationMode:      "open",
		Argon2MaxConcurrent:   5,
		MFAPendingTokenTTL:    5 * time.Minute,
		MFARequiredSiteAdmins: true,
		SSOEncryptionKey:      "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	}
	srv, err := NewServer(db.Store, cfg, ServerDeps{})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	t.Cleanup(srv.Close)

	doRegister(t, ctx, ts, "tvfresh@example.com", "test-old-password-1")

	// Set force_password_reset so login produces pending=["password_reset","mfa_enrollment_required"].
	user, err := db.GetUserByEmail(ctx, "tvfresh@example.com")
	if err != nil {
		t.Fatalf("get user: %v", err)
	}
	if _, err := db.AdminForcePasswordReset(ctx, user.ID); err != nil {
		t.Fatalf("set force_password_reset: %v", err)
	}
	originalTV := user.TokenVersion

	// Login — should get pending token with both password_reset and mfa_enrollment_required.
	loginResp := doLogin(t, ctx, ts, "tvfresh@example.com", "test-old-password-1")
	loginResp.Body.Close() //nolint:errcheck,gosec // G104
	pendingToken := cookieValue(loginResp, "mfa_pending_token")
	if pendingToken == "" {
		t.Fatal("expected mfa_pending_token cookie from login")
	}

	// Change password using restricted session — removes "password_reset" from pending,
	// but "mfa_enrollment_required" remains, so the handler reissues a pending token.
	body := `{"new_password":"test-new-password-1"}`
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/change-password",
		bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	req.AddCookie(requestCookie("mfa_pending_token", pendingToken))
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("change-password: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		respBody, _ := json.Marshal(resp.Body) //nolint:errcheck // diagnostic
		t.Fatalf("change-password: got %d, want 200; body=%s", resp.StatusCode, respBody)
	}

	// Extract the reissued pending token from the response.
	reissuedToken := cookieValue(resp, "mfa_pending_token")
	if reissuedToken == "" {
		t.Fatal("expected reissued mfa_pending_token cookie after change-password")
	}

	// Decode the reissued pending token and check token_version.
	reissuedClaims, parseErr := auth.ParsePendingToken(reissuedToken, []byte(cfg.JWTSecret), nil)
	if parseErr != nil {
		t.Fatalf("parse reissued pending token: %v", parseErr)
	}

	// Re-read user from DB to get post-increment token_version.
	freshUser, err := db.GetUserByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("re-read user: %v", err)
	}
	expectedTV := int(freshUser.TokenVersion)
	if expectedTV <= int(originalTV) {
		t.Fatalf("token_version should have been incremented: original=%d, current=%d", originalTV, expectedTV)
	}
	if reissuedClaims.TokenVersion != expectedTV {
		t.Errorf("reissued pending token tv=%d, want %d (fresh from DB after password change)", reissuedClaims.TokenVersion, expectedTV)
	}
}

// Suppress unused import warning for time (used in tests above).
var _ = time.Now

// ── P11 Task 7: Refresh token reuse event emission ─────────────────────────

func TestRefresh_TokenReuse_EmitsSecurityEvent(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	cfg := &config.Config{ //nolint:exhaustruct // test: only relevant fields set
		JWTSecret:           testJWTSecret,
		RegistrationMode:    "open",
		Argon2MaxConcurrent: 5,
		MFAPendingTokenTTL:  5 * time.Minute,
	}
	ew := secure.NewEventWriter(db.Store)
	srv, err := NewServer(db.Store, cfg, ServerDeps{EventWriter: ew})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	t.Cleanup(srv.Close)

	doRegister(t, ctx, ts, "reusevent@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "reusevent@example.com", "test-password-1234")
	loginResp.Body.Close() //nolint:errcheck,gosec
	firstRefreshToken := cookieValue(loginResp, "refresh_token")

	// First refresh: consumes the token.
	req1, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/refresh", nil)
	req1.AddCookie(requestCookie("refresh_token", firstRefreshToken))
	resp1, err := ts.Client().Do(req1) //nolint:gosec
	if err != nil {
		t.Fatalf("first refresh: %v", err)
	}
	resp1.Body.Close() //nolint:errcheck,gosec

	// Backdate used_at to simulate grace window expiry.
	oldClaims, err := auth.ParseRefreshToken(firstRefreshToken, []byte(testJWTSecret), nil)
	if err != nil {
		t.Fatalf("parse refresh token: %v", err)
	}
	if _, err := db.DB().ExecContext(ctx,
		"UPDATE refresh_tokens SET used_at = now() - interval '2 minutes' WHERE jti = $1",
		oldClaims.JTI); err != nil {
		t.Fatalf("backdate used_at: %v", err)
	}

	// Re-use the token after grace window — theft detected → 401.
	req2, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/refresh", nil)
	req2.AddCookie(requestCookie("refresh_token", firstRefreshToken))
	resp2, err := ts.Client().Do(req2) //nolint:gosec
	if err != nil {
		t.Fatalf("theft re-use: %v", err)
	}
	defer resp2.Body.Close() //nolint:errcheck,gosec
	if resp2.StatusCode != http.StatusUnauthorized {
		t.Errorf("theft detection: got %d, want 401", resp2.StatusCode)
	}

	// Verify EventAuthTokenReuseDetected was emitted.
	events := flushAndQueryEvents(t, ew, db, secure.EventAuthTokenReuseDetected)
	if len(events) == 0 {
		t.Error("expected EventAuthTokenReuseDetected event")
	}
	if len(events) > 0 && events[0]["severity"] != "critical" {
		t.Errorf("event severity = %q, want critical", events[0]["severity"])
	}
}
