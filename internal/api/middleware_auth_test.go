// ABOUTME: Tests for RequireAuthenticated middleware (JWT cookie + API key Bearer).
// ABOUTME: Uses package api to access unexported context keys and Server fields.
package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/auth"
	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// assertRFC9457Response checks that the response has Content-Type application/problem+json
// and a valid JSON body with status, title, and detail fields per RFC 9457.
func assertRFC9457Response(t *testing.T, resp *http.Response, wantStatus int) {
	t.Helper()
	ct := resp.Header.Get("Content-Type")
	if ct != "application/problem+json" {
		t.Errorf("Content-Type = %q, want %q", ct, "application/problem+json")
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	var problem struct {
		Status int    `json:"status"`
		Title  string `json:"title"`
		Detail string `json:"detail"`
	}
	if err := json.Unmarshal(body, &problem); err != nil {
		t.Fatalf("decode problem+json: %v (body: %s)", err, string(body))
	}
	if problem.Status != wantStatus {
		t.Errorf("problem.status = %d, want %d", problem.Status, wantStatus)
	}
	if problem.Title == "" {
		t.Error("problem.title is empty")
	}
	if problem.Detail == "" {
		t.Error("problem.detail is empty")
	}
}

// newAuthTestServer builds a minimal Server with the given JWTSecret and optional store.
func newAuthTestServer(t *testing.T, jwtSecret string, db *testutil.TestDB) *Server {
	t.Helper()
	cfg := &config.Config{JWTSecret: jwtSecret} //nolint:exhaustruct // test: only JWT secret needed
	var (
		srv *Server
		err error
	)
	if db != nil {
		srv, err = NewServer(db.Store, cfg, ServerDeps{})
	} else {
		srv, err = NewServer(nil, cfg, ServerDeps{})
	}
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(srv.Close)
	return srv
}

func TestRequireAuthenticated_NoCredentials_401(t *testing.T) {
	t.Parallel()
	srv := newAuthTestServer(t, "testsecret", nil)
	handler := srv.RequireAuthenticated()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)

	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL, nil)
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server, not user input
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("no credentials: got %d, want 401", resp.StatusCode)
	}
	assertRFC9457Response(t, resp, http.StatusUnauthorized)
}

func TestRequireAuthenticated_JWT_Valid(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	user, err := db.CreateUser(ctx, "jwtvalid@example.com", "JWTValid", "fakehash", 1)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	secret := []byte("testsecret")
	token, err := auth.IssueAccessToken(secret, user.ID, 1, uuid.Nil, 15*time.Minute)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}

	srv := newAuthTestServer(t, "testsecret", db)
	var gotUserID uuid.UUID
	handler := srv.RequireAuthenticated()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUserID, _ = r.Context().Value(ctxUserID).(uuid.UUID)
		w.WriteHeader(http.StatusOK)
	}))
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL, nil)
	req.AddCookie(requestCookie("access_token", token))
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusOK {
		t.Errorf("valid JWT: got %d, want 200", resp.StatusCode)
	}
	if gotUserID != user.ID {
		t.Errorf("ctxUserID = %v, want %v", gotUserID, user.ID)
	}
}

func TestRequireAuthenticated_JWT_Expired_401(t *testing.T) {
	t.Parallel()
	secret := []byte("testsecret")
	userID := uuid.New()
	// Issue token with TTL in the past — already expired when parsed.
	token, _ := auth.IssueAccessToken(secret, userID, 1, uuid.Nil, -1*time.Minute)

	srv := newAuthTestServer(t, "testsecret", nil)
	handler := srv.RequireAuthenticated()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)

	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL, nil)
	req.AddCookie(requestCookie("access_token", token))
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("expired JWT: got %d, want 401", resp.StatusCode)
	}
}

func TestRequireAuthenticated_APIKey_Valid(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	org, err := db.CreateOrg(ctx, "APIKeyAuthOrg")
	if err != nil {
		t.Fatalf("create org: %v", err)
	}
	user, err := db.CreateUser(ctx, "apikeyauth@example.com", "APIKeyAuthUser", "", 0)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := db.CreateOrgMember(ctx, org.ID, user.ID, "member"); err != nil {
		t.Fatalf("create org member: %v", err)
	}
	rawKey, keyHash, err := auth.GenerateAPIKey()
	if err != nil {
		t.Fatalf("generate api key: %v", err)
	}
	key, err := db.CreateAPIKey(ctx, org.ID, user.ID, keyHash, "test-key", "member", "full", sql.NullTime{})
	if err != nil {
		t.Fatalf("create api key: %v", err)
	}
	// readLastUsed reads the key's last_used_at under readCtx, failing at once on an
	// error or a missing row; a read that readCtx ends fails with ended.
	readLastUsed := func(readCtx context.Context, ended string) sql.NullTime {
		t.Helper()
		got, err := db.GetOrgAPIKey(readCtx, org.ID, key.ID)
		if err != nil {
			if readCtx.Err() != nil {
				t.Fatalf("%s (%v)", ended, err)
			}
			t.Fatalf("get api key: %v", err)
		}
		if got == nil {
			t.Fatalf("api key %s not found", key.ID)
		}
		return got.LastUsedAt
	}
	preCtx, cancelPre := context.WithTimeout(ctx, 5*time.Second)
	defer cancelPre()
	if lastUsed := readLastUsed(preCtx, "reading the key before the request took over 5s"); lastUsed.Valid {
		t.Fatalf("last_used_at = %v before any request, want NULL", lastUsed.Time)
	}

	srv := newAuthTestServer(t, "testsecret", db)
	var gotUserID uuid.UUID
	var gotAPIKeyRole string
	handler := srv.RequireAuthenticated()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUserID, _ = r.Context().Value(ctxUserID).(uuid.UUID)
		gotAPIKeyRole, _ = r.Context().Value(ctxAPIKeyRole).(string)
		w.WriteHeader(http.StatusOK)
	}))
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL, nil)
	req.Header.Set("Authorization", "Bearer "+rawKey)
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusOK {
		t.Errorf("valid API key: got %d, want 200", resp.StatusCode)
	}
	if gotUserID != user.ID {
		t.Errorf("ctxUserID = %v, want %v", gotUserID, user.ID)
	}
	if gotAPIKeyRole != "member" {
		t.Errorf("ctxAPIKeyRole = %q, want %q", gotAPIKeyRole, "member")
	}

	// RequireAuthenticated records last_used_at in a goroutine that nothing waits for.
	// The change from NULL shows this request caused the update, and waiting for it
	// keeps the write inside the test, before the database is closed. One 5s context
	// bounds the whole wait: every read and every pause between reads.
	const stillNull = "last_used_at still NULL 5s after an authenticated request"
	pollCtx, cancelPoll := context.WithTimeout(ctx, 5*time.Second)
	defer cancelPoll()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for !readLastUsed(pollCtx, stillNull).Valid {
		select {
		case <-pollCtx.Done():
			t.Fatal(stillNull)
		case <-ticker.C:
		}
	}
}

func TestRequireAuthenticated_APIKey_Invalid_401(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)

	srv := newAuthTestServer(t, "testsecret", db)
	handler := srv.RequireAuthenticated()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)

	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL, nil)
	req.Header.Set("Authorization", "Bearer cvo_invalid_key_that_does_not_exist")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("invalid API key: got %d, want 401", resp.StatusCode)
	}
}

// TestRequireAuthenticated_AuthHeaderNoBearerPrefix verifies that an
// Authorization header without the "Bearer " prefix falls through to the
// cookie path: it returns 401 when no cookie is present, and authenticates
// the cookie's user when a valid access_token cookie is present.
func TestRequireAuthenticated_AuthHeaderNoBearerPrefix(t *testing.T) {
	t.Parallel()

	t.Run("no_cookie", func(t *testing.T) {
		srv := newAuthTestServer(t, "testsecret", nil)
		handler := srv.RequireAuthenticated()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		ts := httptest.NewServer(handler)
		t.Cleanup(ts.Close)

		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL, nil)
		req.Header.Set("Authorization", "Basic dXNlcjpwYXNz")
		resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server, not user input
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		defer resp.Body.Close() //nolint:errcheck
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("non-Bearer auth header without cookie: got %d, want 401", resp.StatusCode)
		}
	})

	// An immediate refusal of any non-Bearer header would also answer the no_cookie
	// case with 401; only a valid cookie behind the same header shows the fallthrough.
	t.Run("valid_cookie", func(t *testing.T) {
		db := testutil.NewTestDB(t)
		ctx := context.Background()
		user, err := db.CreateUser(ctx, "nobearer@example.com", "NoBearer", "fakehash", 1)
		if err != nil {
			t.Fatalf("create user: %v", err)
		}
		token, err := auth.IssueAccessToken([]byte("testsecret"), user.ID, 1, uuid.Nil, 15*time.Minute)
		if err != nil {
			t.Fatalf("issue token: %v", err)
		}

		srv := newAuthTestServer(t, "testsecret", db)
		var (
			handlerRan bool
			gotUserID  uuid.UUID
		)
		handler := srv.RequireAuthenticated()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			handlerRan = true
			gotUserID, _ = r.Context().Value(ctxUserID).(uuid.UUID)
			w.WriteHeader(http.StatusOK)
		}))

		// Served synchronously, so the handler's variables are read on the goroutine
		// that wrote them.
		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		req.Header.Set("Authorization", "Basic dXNlcjpwYXNz")
		req.AddCookie(requestCookie("access_token", token))
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Errorf("non-Bearer auth header with a valid cookie: got %d, want 200 (body %s)", rec.Code, rec.Body.String())
		}
		if !handlerRan {
			t.Error("the wrapped handler did not run")
		}
		if gotUserID != user.ID {
			t.Errorf("ctxUserID = %v, want %v", gotUserID, user.ID)
		}
	})
}

// TestRequireAuthenticated_MalformedJWT_401 verifies that a malformed JWT
// cookie value (not a valid JWT at all) returns 401.
func TestRequireAuthenticated_MalformedJWT_401(t *testing.T) {
	t.Parallel()
	srv := newAuthTestServer(t, "testsecret", nil)
	handler := srv.RequireAuthenticated()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)

	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL, nil)
	req.AddCookie(requestCookie("access_token", "not-a-valid-jwt"))
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server, not user input
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("malformed JWT cookie: got %d, want 401", resp.StatusCode)
	}
}

// TestRequireAuthenticated_JWT_WrongSecret_401 verifies that a JWT signed
// with a different secret is rejected.
func TestRequireAuthenticated_JWT_WrongSecret_401(t *testing.T) {
	t.Parallel()
	userID := uuid.New()
	// Sign with a different secret than the server uses.
	token, err := auth.IssueAccessToken([]byte("wrong-secret"), userID, 1, uuid.Nil, 15*time.Minute)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}

	srv := newAuthTestServer(t, "testsecret", nil)
	handler := srv.RequireAuthenticated()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)

	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL, nil)
	req.AddCookie(requestCookie("access_token", token))
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server, not user input
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("JWT signed with wrong secret: got %d, want 401", resp.StatusCode)
	}
}

// TestRequireAuthenticated_APIKey_ContextValues verifies that a valid API key
// request sets ctxUserID, ctxAPIKeyRole, and ctxAPIKeyOrgID correctly in the context.
func TestRequireAuthenticated_APIKey_ContextValues(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	org, err := db.CreateOrg(ctx, "APIKeyCtxOrg")
	if err != nil {
		t.Fatalf("create org: %v", err)
	}
	user, err := db.CreateUser(ctx, "apikeyctx@example.com", "APIKeyCtxUser", "", 0)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := db.CreateOrgMember(ctx, org.ID, user.ID, "admin"); err != nil {
		t.Fatalf("create org member: %v", err)
	}
	rawKey, keyHash, err := auth.GenerateAPIKey()
	if err != nil {
		t.Fatalf("generate api key: %v", err)
	}
	if _, err := db.CreateAPIKey(ctx, org.ID, user.ID, keyHash, "ctx-key", "admin", "full", sql.NullTime{}); err != nil {
		t.Fatalf("create api key: %v", err)
	}

	srv := newAuthTestServer(t, "testsecret", db)
	var gotUserID uuid.UUID
	var gotAPIKeyRole string
	var gotAPIKeyOrgID uuid.UUID
	handler := srv.RequireAuthenticated()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUserID, _ = r.Context().Value(ctxUserID).(uuid.UUID)
		gotAPIKeyRole, _ = r.Context().Value(ctxAPIKeyRole).(string)
		gotAPIKeyOrgID, _ = r.Context().Value(ctxAPIKeyOrgID).(uuid.UUID)
		w.WriteHeader(http.StatusOK)
	}))
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL, nil)
	req.Header.Set("Authorization", "Bearer "+rawKey)
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server, not user input
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid API key: got %d, want 200", resp.StatusCode)
	}
	if gotUserID != user.ID {
		t.Errorf("ctxUserID = %v, want %v", gotUserID, user.ID)
	}
	if gotAPIKeyRole != "admin" {
		t.Errorf("ctxAPIKeyRole = %q, want %q", gotAPIKeyRole, "admin")
	}
	if gotAPIKeyOrgID != org.ID {
		t.Errorf("ctxAPIKeyOrgID = %v, want %v", gotAPIKeyOrgID, org.ID)
	}
}

// TestRequireAuthenticated_ForcePasswordReset_BlocksNonAuthEndpoints verifies that
// a user with force_password_reset=true gets 403 on non-auth endpoints.
func TestRequireAuthenticated_ForcePasswordReset_BlocksNonAuthEndpoints(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	user, err := db.CreateUser(ctx, "forcereset-block@example.com", "ForceResetBlock", "fakehash", 1)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if _, err := db.AdminForcePasswordReset(ctx, user.ID); err != nil {
		t.Fatalf("set force_password_reset: %v", err)
	}

	secret := []byte("testsecret")
	token, err := auth.IssueAccessToken(secret, user.ID, 1, uuid.Nil, 15*time.Minute)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}

	srv := newAuthTestServer(t, "testsecret", db)
	handler := srv.RequireAuthenticated()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Use httptest.NewRecorder to control the request URL path.
	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/orgs/some-org/cves", nil)
	req.AddCookie(requestCookie("access_token", token))
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Errorf("force_password_reset on non-auth endpoint: got %d, want 403", rec.Code)
	}

	// Verify RFC 9457 response format.
	if ct := rec.Header().Get("Content-Type"); ct != "application/problem+json" {
		t.Errorf("Content-Type = %q, want %q", ct, "application/problem+json")
	}
	var body struct {
		Type   string `json:"type"`
		Status int    `json:"status"`
		Detail string `json:"detail"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body.Type != "password_change_required" {
		t.Errorf("error type = %q, want %q", body.Type, "password_change_required")
	}
	if body.Status != http.StatusForbidden {
		t.Errorf("error status = %d, want %d", body.Status, http.StatusForbidden)
	}
}

// TestRequireAuthenticated_ForcePasswordReset_AllowsChangePassword verifies that
// a user with force_password_reset=true can still access /auth/change-password.
func TestRequireAuthenticated_ForcePasswordReset_AllowsChangePassword(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	user, err := db.CreateUser(ctx, "forcereset-cp@example.com", "ForceResetCP", "fakehash", 1)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if _, err := db.AdminForcePasswordReset(ctx, user.ID); err != nil {
		t.Fatalf("set force_password_reset: %v", err)
	}

	secret := []byte("testsecret")
	token, err := auth.IssueAccessToken(secret, user.ID, 1, uuid.Nil, 15*time.Minute)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}

	srv := newAuthTestServer(t, "testsecret", db)
	var reached bool
	handler := srv.RequireAuthenticated()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	}))

	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/auth/change-password", nil)
	req.AddCookie(requestCookie("access_token", token))
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("force_password_reset on /auth/change-password: got %d, want 200", rec.Code)
	}
	if !reached {
		t.Error("handler was not reached — middleware blocked /auth/change-password")
	}
}

// TestRequireAuthenticated_ForcePasswordReset_AllowsMe verifies that
// a user with force_password_reset=true can still access /auth/me.
func TestRequireAuthenticated_ForcePasswordReset_AllowsMe(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	user, err := db.CreateUser(ctx, "forcereset-me@example.com", "ForceResetMe", "fakehash", 1)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if _, err := db.AdminForcePasswordReset(ctx, user.ID); err != nil {
		t.Fatalf("set force_password_reset: %v", err)
	}

	secret := []byte("testsecret")
	token, err := auth.IssueAccessToken(secret, user.ID, 1, uuid.Nil, 15*time.Minute)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}

	srv := newAuthTestServer(t, "testsecret", db)
	var reached bool
	handler := srv.RequireAuthenticated()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	}))

	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/auth/me", nil)
	req.AddCookie(requestCookie("access_token", token))
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("force_password_reset on /auth/me: got %d, want 200", rec.Code)
	}
	if !reached {
		t.Error("handler was not reached — middleware blocked /auth/me")
	}
}

// TestRequireAuthenticated_ForcePasswordReset_AllowsMFARoutes verifies that
// a user with force_password_reset=true can access /auth/mfa/* routes.
func TestRequireAuthenticated_ForcePasswordReset_AllowsMFARoutes(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	user, err := db.CreateUser(ctx, "forcereset-mfa@example.com", "ForceResetMFA", "fakehash", 1)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if _, err := db.AdminForcePasswordReset(ctx, user.ID); err != nil {
		t.Fatalf("set force_password_reset: %v", err)
	}

	secret := []byte("testsecret")
	token, err := auth.IssueAccessToken(secret, user.ID, 1, uuid.Nil, 15*time.Minute)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}

	srv := newAuthTestServer(t, "testsecret", db)
	var reached bool
	handler := srv.RequireAuthenticated()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	}))

	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/auth/mfa/methods", nil)
	req.AddCookie(requestCookie("access_token", token))
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("force_password_reset on /auth/mfa/methods: got %d, want 200", rec.Code)
	}
	if !reached {
		t.Error("handler was not reached — middleware blocked /auth/mfa/methods")
	}
}

// TestTryAPIKeyAuth_RevokedKey_401 verifies that a revoked API key returns 401.
func TestTryAPIKeyAuth_RevokedKey_401(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	org, err := db.CreateOrg(ctx, "RevokedKeyOrg")
	if err != nil {
		t.Fatalf("create org: %v", err)
	}
	user, err := db.CreateUser(ctx, "revokedkey@example.com", "RevokedKey", "", 0)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := db.CreateOrgMember(ctx, org.ID, user.ID, "member"); err != nil {
		t.Fatalf("create org member: %v", err)
	}
	rawKey, keyHash, err := auth.GenerateAPIKey()
	if err != nil {
		t.Fatalf("generate api key: %v", err)
	}
	apiKey, err := db.CreateAPIKey(ctx, org.ID, user.ID, keyHash, "revoke-me", "member", "full", sql.NullTime{})
	if err != nil {
		t.Fatalf("create api key: %v", err)
	}

	// Revoke the key.
	if err := db.RevokeAPIKey(ctx, org.ID, apiKey.ID); err != nil {
		t.Fatalf("revoke api key: %v", err)
	}

	srv := newAuthTestServer(t, "testsecret", db)
	handler := srv.RequireAuthenticated()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL, nil)
	req.Header.Set("Authorization", "Bearer "+rawKey)
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("revoked API key: got %d, want 401", resp.StatusCode)
	}
}

// TestTryAPIKeyAuth_DisabledUser_401 verifies that an API key owned by a
// disabled user returns 401.
func TestTryAPIKeyAuth_DisabledUser_401(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	org, err := db.CreateOrg(ctx, "DisabledUserKeyOrg")
	if err != nil {
		t.Fatalf("create org: %v", err)
	}
	user, err := db.CreateUser(ctx, "disabledkeyuser@example.com", "DisabledKeyUser", "", 0)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := db.CreateOrgMember(ctx, org.ID, user.ID, "member"); err != nil {
		t.Fatalf("create org member: %v", err)
	}
	rawKey, keyHash, err := auth.GenerateAPIKey()
	if err != nil {
		t.Fatalf("generate api key: %v", err)
	}
	if _, err := db.CreateAPIKey(ctx, org.ID, user.ID, keyHash, "disabled-user-key", "member", "full", sql.NullTime{}); err != nil {
		t.Fatalf("create api key: %v", err)
	}

	// Disable the user.
	if _, err := db.AdminDisableUser(ctx, user.ID); err != nil {
		t.Fatalf("disable user: %v", err)
	}

	srv := newAuthTestServer(t, "testsecret", db)
	handler := srv.RequireAuthenticated()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL, nil)
	req.Header.Set("Authorization", "Bearer "+rawKey)
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("disabled user API key: got %d, want 401", resp.StatusCode)
	}
}

// TestRequireAuthenticated_DisabledUser_JWT_401 verifies that a JWT for a
// disabled user returns 401.
func TestRequireAuthenticated_DisabledUser_JWT_401(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	user, err := db.CreateUser(ctx, "disabled-jwt@example.com", "DisabledJWT", "fakehash", 1)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	secret := []byte("testsecret")
	token, err := auth.IssueAccessToken(secret, user.ID, 1, uuid.Nil, 15*time.Minute)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}

	// Disable the user after token was issued.
	if _, err := db.AdminDisableUser(ctx, user.ID); err != nil {
		t.Fatalf("disable user: %v", err)
	}

	srv := newAuthTestServer(t, "testsecret", db)
	handler := srv.RequireAuthenticated()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL, nil)
	req.AddCookie(requestCookie("access_token", token))
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("disabled user JWT: got %d, want 401", resp.StatusCode)
	}
}

// TestRequireAuthenticated_PendingToken_RejectedAsAccess verifies that a
// pending/restricted JWT token is rejected when presented as an access token
// on a normal (non-pending) endpoint. Pending tokens should only be accepted
// by the pending-step handlers (MFA challenge, password reset), not by
// RequireAuthenticated.
func TestRequireAuthenticated_PendingToken_RejectedAsAccess(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	user, err := db.CreateUser(ctx, "pending-reject@example.com", "PendingReject", "fakehash", 1)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	secret := []byte("testsecret")
	// Issue a pending token (not a full access token).
	pendingToken, err := auth.IssuePendingToken(secret, user.ID, 1, []string{"mfa_challenge"}, []string{"totp"}, nil, 15*time.Minute)
	if err != nil {
		t.Fatalf("issue pending token: %v", err)
	}

	srv := newAuthTestServer(t, "testsecret", db)
	var reached bool
	handler := srv.RequireAuthenticated()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	}))

	// Present the pending token on a normal protected endpoint.
	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/orgs/some-org/cves", nil)
	req.AddCookie(requestCookie("access_token", pendingToken))
	handler.ServeHTTP(rec, req)

	// The pending token must NOT grant access to normal endpoints.
	// ParseAccessToken rejects tokens with token_type != "access".
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("pending token on normal endpoint: got %d, want 401", rec.Code)
	}
	if reached {
		t.Error("handler was reached with a pending token — MFA bypass")
	}
}

// TestRequireAuthenticated_ReadsFromConfigHolder verifies that JWT parsing reads
// from the hot-reloadable configHolder, not from the static startup config.
func TestRequireAuthenticated_ReadsFromConfigHolder(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	user, err := db.CreateUser(ctx, "hotreload@example.com", "HotReload", "fakehash", 1)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	// Server starts with JWTSecret="original-secret-at-startup".
	originalSecret := "original-secret-at-startup!!!!!"
	newSecret := "rotated-secret-after-reload!!!!!"

	// Seed the configHolder with the original secret.
	holder := config.NewHolder(&config.ReloadableConfig{
		JWTSecret: []byte(originalSecret),
	})
	cfg := &config.Config{JWTSecret: originalSecret} //nolint:exhaustruct // test: only JWT secret needed
	srv, err := NewServer(db.Store, cfg, ServerDeps{ConfigHolder: holder})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(srv.Close)

	handler := srv.RequireAuthenticated()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Issue a token with the NEW secret (not yet known to the server).
	token, err := auth.IssueAccessToken([]byte(newSecret), user.ID, 1, uuid.Nil, 15*time.Minute)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}

	// Request with the new-secret token BEFORE reload → should fail.
	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/test", nil)
	req.AddCookie(requestCookie("access_token", token))
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("before reload: got %d, want 401", rec.Code)
	}

	// Hot-reload: update configHolder with the new secret.
	holder.Store(&config.ReloadableConfig{
		JWTSecret: []byte(newSecret),
	})

	// Same token AFTER reload → should succeed.
	rec = httptest.NewRecorder()
	req = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/test", nil)
	req.AddCookie(requestCookie("access_token", token))
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("after reload: got %d, want 200", rec.Code)
	}
}

// TestRequireAuthenticated_RejectsRemovedPreviousSecret ends a JWT secret rotation as the
// secret rotation runbook does: it removes JWT_SECRET_PREVIOUS from the secrets file and
// reloads. A token signed with the removed secret stops working, whether that secret came
// from the file or from the environment the process started with.
func TestRequireAuthenticated_RejectsRemovedPreviousSecret(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	user := db.MustCreateUser(t, t.Context(), "rotation@example.com", "Rotation", "fakehash", 1)

	const (
		previousSecret = "previous-secret-of-at-least-32-bytes"
		currentSecret  = "current-secret-of-at-least-32-bytes!"
	)
	cfg := &config.Config{JWTSecret: currentSecret, JWTSecretPrevious: previousSecret} //nolint:exhaustruct // test: only the JWT secrets
	holder := config.NewHolder(config.LoadFromConfig(cfg))
	srv, err := NewServer(db.Store, cfg, ServerDeps{ConfigHolder: holder}) //nolint:exhaustruct // test: only the holder
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(srv.Close)
	handler := srv.RequireAuthenticated()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	token, err := auth.IssueAccessToken([]byte(previousSecret), user.ID, 1, uuid.Nil, 15*time.Minute)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	statusAfterReload := func(secretsFile string) int {
		t.Helper()
		path := filepath.Join(t.TempDir(), "secrets.env")
		if err := os.WriteFile(path, []byte(secretsFile), 0o600); err != nil {
			t.Fatalf("write secrets file: %v", err)
		}
		config.ReloadConfig(holder, path, nil)
		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/test", nil)
		req.AddCookie(requestCookie("access_token", token))
		handler.ServeHTTP(rec, req)
		return rec.Code
	}

	if got := statusAfterReload("JWT_SECRET=" + currentSecret + "\nJWT_SECRET_PREVIOUS=" + previousSecret); got != http.StatusOK {
		t.Fatalf("previous secret in the file: status = %d, want 200", got)
	}
	if got := statusAfterReload("JWT_SECRET=" + currentSecret); got != http.StatusUnauthorized {
		t.Errorf("previous secret removed from the file: status = %d, want 401", got)
	}
}

// TestParsePendingToken_ValidThroughoutReload parses a token while reloads swap its secret
// between current and previous, as a rotation and its rollback do. The token is valid
// under every one of those configs, so no parse may mix two of them and refuse it.
func TestParsePendingToken_ValidThroughoutReload(t *testing.T) {
	t.Parallel()
	secret, other := []byte("a-secret-of-at-least-32-bytes-first"), []byte("another-secret-of-at-least-32-bytes")
	rotated := &config.ReloadableConfig{JWTSecret: other, JWTSecretPrevious: secret} //nolint:exhaustruct // test: only the JWT secrets
	rolledBack := &config.ReloadableConfig{JWTSecret: secret}                        //nolint:exhaustruct // test: only the JWT secrets
	srv := &Server{cfg: &config.Config{}, configHolder: config.NewHolder(rotated)}   //nolint:exhaustruct // test: only what the parse reads
	token, err := auth.IssuePendingToken(secret, uuid.New(), 1, []string{"mfa_challenge"}, nil, nil, time.Hour)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}

	done := make(chan struct{})
	var reloads sync.WaitGroup
	reloads.Go(func() {
		for {
			select {
			case <-done:
				return
			default:
				srv.configHolder.Store(rolledBack)
				srv.configHolder.Store(rotated)
			}
		}
	})
	defer reloads.Wait()
	defer close(done)
	for i := range 20_000 {
		if _, err := srv.parsePendingToken(token); err != nil {
			t.Fatalf("parse %d: %v", i, err)
		}
	}
}
