// ABOUTME: Integration tests for the Google OIDC login flow.
// ABOUTME: Uses testutil.NewMockGoogle, a mock OIDC server whose ID tokens are signed with the shared test key.
package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/secure"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// newGoogleTestServerAt creates an API server with Google OIDC configured against
// the mock issuer at issuerURL. Like newMFAServer it can issue pending tokens and
// verify TOTP codes, and it records security events through a real writer
// (srv.eventWriter).
func newGoogleTestServerAt(t *testing.T, db *testutil.TestDB, issuerURL string) (*Server, *httptest.Server) {
	t.Helper()
	cfg := &config.Config{ //nolint:exhaustruct,gosec // test: only relevant fields set; G101 false positive
		JWTSecret:           "ggtest-secret-32-bytes-minimum-aa",
		Argon2MaxConcurrent: 5,
		ExternalURL:         "http://localhost",
		RegistrationMode:    "open",
		FrontendURL:         "http://localhost:5173",
		MFAPendingTokenTTL:  5 * time.Minute,
		SSOEncryptionKey:    testSSOEncryptionKey,
	}
	srv, err := NewServer(db.Store, cfg, ServerDeps{EventWriter: secure.NewEventWriter(db.Store)})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	// Create a real oidc.Provider pointing to the mock server (no real Google call).
	ctx := context.Background()
	provider, err := oidc.NewProvider(ctx, issuerURL)
	if err != nil {
		t.Fatalf("oidc.NewProvider (mock): %v", err)
	}
	srv.googleOIDC = provider
	srv.googleOAuth = &oauth2.Config{
		ClientID:     "test-google-client-id",
		ClientSecret: "test-google-secret",
		RedirectURL:  "http://localhost/api/v1/auth/oauth/google/callback",
		Endpoint:     provider.Endpoint(),
		Scopes:       []string{oidc.ScopeOpenID, "email", "profile"},
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	t.Cleanup(srv.Close)
	return srv, ts
}

func TestGoogleInit_NotConfigured(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	cfg := &config.Config{ //nolint:exhaustruct,gosec // test: only relevant fields set; G101 false positive
		JWTSecret:           "ggtest-secret-32-bytes-minimum-aa",
		Argon2MaxConcurrent: 5,
	}
	srv, err := NewServer(db.Store, cfg, ServerDeps{})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	t.Cleanup(srv.Close)

	client := ts.Client()
	client.CheckRedirect = noRedirect
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+"/api/v1/auth/oauth/google", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := client.Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("GET /auth/oauth/google: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusNotImplemented {
		t.Errorf("status = %d, want 501", resp.StatusCode)
	}
}

func TestGoogleInit_Configured(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	googleMock := testutil.NewMockGoogle(t)
	_, ts := newGoogleTestServerAt(t, db, googleMock.Server.URL)

	client := ts.Client()
	client.CheckRedirect = noRedirect
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+"/api/v1/auth/oauth/google", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := client.Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("GET /auth/oauth/google: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusFound {
		t.Errorf("status = %d, want 302", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	if loc == "" {
		t.Fatal("expected Location header")
	}
	var stateCookie, nonceCookie *http.Cookie
	for _, c := range resp.Cookies() {
		switch c.Name {
		case "oauth_state":
			stateCookie = c
		case "oidc_nonce":
			nonceCookie = c
		}
	}
	if stateCookie == nil {
		t.Fatal("expected oauth_state cookie, not found")
	}
	if !stateCookie.HttpOnly {
		t.Error("oauth_state cookie must be HttpOnly")
	}
	if nonceCookie == nil {
		t.Fatal("expected oidc_nonce cookie, not found")
	}
	if !nonceCookie.HttpOnly {
		t.Error("oidc_nonce cookie must be HttpOnly")
	}
}

func TestGoogleCallback_NewUser(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	googleMock := testutil.NewMockGoogle(t)
	_, ts := newGoogleTestServerAt(t, db, googleMock.Server.URL)

	// Step 1: Init to capture state + nonce cookies.
	client := ts.Client()
	client.CheckRedirect = noRedirect
	initReq, err := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+"/api/v1/auth/oauth/google", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	initResp, err := client.Do(initReq) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("init: %v", err)
	}
	defer initResp.Body.Close() //nolint:errcheck

	var stateCookie, nonceCookie *http.Cookie
	for _, c := range initResp.Cookies() {
		switch c.Name {
		case "oauth_state":
			stateCookie = c
		case "oidc_nonce":
			nonceCookie = c
		}
	}
	if stateCookie == nil {
		t.Fatal("no oauth_state cookie from init")
	}
	if nonceCookie == nil {
		t.Fatal("no oidc_nonce cookie from init")
	}

	// Step 2: Tell mock server what nonce to embed in the ID token.
	googleMock.SetNonce(nonceCookie.Value)

	// Step 3: Call callback with state + nonce cookies.
	callbackURL := ts.URL + "/api/v1/auth/oauth/google/callback?code=fake-code&state=" + stateCookie.Value
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, callbackURL, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.AddCookie(stateCookie)
	req.AddCookie(nonceCookie)
	resp, err := client.Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusFound {
		t.Errorf("status = %d, want 302", resp.StatusCode)
	}
	if got := resp.Header.Get("Location"); got != "http://localhost:5173/" {
		t.Errorf("Location = %q, want %q", got, "http://localhost:5173/")
	}

	// Verify auth cookies are set.
	var accessCookie, refreshCookie *http.Cookie
	for _, c := range resp.Cookies() {
		switch c.Name {
		case "access_token":
			accessCookie = c
		case "refresh_token":
			refreshCookie = c
		}
	}
	if accessCookie == nil {
		t.Error("expected access_token cookie")
	}
	if refreshCookie == nil {
		t.Error("expected refresh_token cookie")
	}

	// Verify user was created with Google sub.
	user, err := db.GetUserByProviderID(t.Context(), "google", "google-sub-12345")
	if err != nil {
		t.Fatalf("GetUserByProviderID: %v", err)
	}
	if user == nil {
		t.Fatal("expected user to be created")
	}
	if user.Email != "guser@example.com" {
		t.Errorf("user.Email = %q, want %q", user.Email, "guser@example.com")
	}
}

func TestGoogleCallback_ExistingUser(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	googleMock := testutil.NewMockGoogle(t)
	_, ts := newGoogleTestServerAt(t, db, googleMock.Server.URL)

	// Pre-create user linked to Google sub.
	ctx := t.Context()
	existingUser, err := db.CreateUser(ctx, "old@example.com", "Old Name", "", 0)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if err := db.UpsertUserIdentity(ctx, existingUser.ID, "google", "google-sub-12345", "old@example.com"); err != nil {
		t.Fatalf("UpsertUserIdentity: %v", err)
	}

	client := ts.Client()
	client.CheckRedirect = noRedirect

	initReq, err := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+"/api/v1/auth/oauth/google", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	initResp, err := client.Do(initReq) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("init: %v", err)
	}
	defer initResp.Body.Close() //nolint:errcheck

	var stateCookie, nonceCookie *http.Cookie
	for _, c := range initResp.Cookies() {
		switch c.Name {
		case "oauth_state":
			stateCookie = c
		case "oidc_nonce":
			nonceCookie = c
		}
	}

	googleMock.SetNonce(nonceCookie.Value)

	callbackURL := ts.URL + "/api/v1/auth/oauth/google/callback?code=fake-code&state=" + stateCookie.Value
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, callbackURL, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.AddCookie(stateCookie)
	req.AddCookie(nonceCookie)
	resp, err := client.Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusFound {
		t.Errorf("status = %d, want 302", resp.StatusCode)
	}
	if got := resp.Header.Get("Location"); got != "http://localhost:5173/" {
		t.Errorf("Location = %q, want %q", got, "http://localhost:5173/")
	}

	// Verify the same user was returned (looked up by provider sub, not email).
	user, err := db.GetUserByProviderID(t.Context(), "google", "google-sub-12345")
	if err != nil {
		t.Fatalf("GetUserByProviderID: %v", err)
	}
	if user == nil {
		t.Fatal("expected user to exist")
	}
	if user.ID != existingUser.ID {
		t.Errorf("user.ID = %v, want %v (should match existing user by provider sub)", user.ID, existingUser.ID)
	}
}

func TestGoogleCallback_InviteOnlyRejectsNewUser(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	googleMock := testutil.NewMockGoogle(t)

	// Create test server with invite-only registration mode.
	cfg := &config.Config{ //nolint:exhaustruct,gosec // test: only relevant fields set; G101 false positive
		JWTSecret:           "ggtest-secret-32-bytes-minimum-aa",
		Argon2MaxConcurrent: 5,
		ExternalURL:         "http://localhost",
		RegistrationMode:    "invite-only",
		MFAPendingTokenTTL:  5 * time.Minute,
		SSOEncryptionKey:    testSSOEncryptionKey,
	}
	srv, err := NewServer(db.Store, cfg, ServerDeps{EventWriter: secure.NewEventWriter(db.Store)})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ctx := context.Background()
	provider, err := oidc.NewProvider(ctx, googleMock.Server.URL)
	if err != nil {
		t.Fatalf("oidc.NewProvider (mock): %v", err)
	}
	srv.googleOIDC = provider
	srv.googleOAuth = &oauth2.Config{
		ClientID:     "test-google-client-id",
		ClientSecret: "test-google-secret",
		RedirectURL:  "http://localhost/api/v1/auth/oauth/google/callback",
		Endpoint:     provider.Endpoint(),
		Scopes:       []string{oidc.ScopeOpenID, "email", "profile"},
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	t.Cleanup(srv.Close)

	// Step 1: Init to capture state + nonce cookies.
	client := ts.Client()
	client.CheckRedirect = noRedirect
	initReq, err := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+"/api/v1/auth/oauth/google", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	initResp, err := client.Do(initReq) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("init: %v", err)
	}
	defer initResp.Body.Close() //nolint:errcheck

	var stateCookie, nonceCookie *http.Cookie
	for _, c := range initResp.Cookies() {
		switch c.Name {
		case "oauth_state":
			stateCookie = c
		case "oidc_nonce":
			nonceCookie = c
		}
	}
	if stateCookie == nil {
		t.Fatal("no oauth_state cookie from init")
	}
	if nonceCookie == nil {
		t.Fatal("no oidc_nonce cookie from init")
	}

	// Step 2: Tell mock server what nonce to embed in the ID token.
	googleMock.SetNonce(nonceCookie.Value)

	// Step 3: Call callback — no user exists, registration mode is invite-only.
	callbackURL := ts.URL + "/api/v1/auth/oauth/google/callback?code=fake-code&state=" + stateCookie.Value
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, callbackURL, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.AddCookie(stateCookie)
	req.AddCookie(nonceCookie)
	resp, err := client.Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("status = %d, want 403", resp.StatusCode)
	}

	// Verify no user was created.
	user, err := db.GetUserByProviderID(t.Context(), "google", "google-sub-12345")
	if err != nil {
		t.Fatalf("GetUserByProviderID: %v", err)
	}
	if user != nil {
		t.Error("expected no user to be created in invite-only mode")
	}
}

func TestGoogleCallback_EmailCollisionReturns409(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	googleMock := testutil.NewMockGoogle(t)
	_, ts := newGoogleTestServerAt(t, db, googleMock.Server.URL)

	// Pre-create a user with the same email via native registration (no Google identity linked).
	ctx := t.Context()
	_, err := db.CreateUser(ctx, "guser@example.com", "Native User", "somehash", 1)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	// Step 1: Init to capture state + nonce cookies.
	client := ts.Client()
	client.CheckRedirect = noRedirect
	initReq, err := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+"/api/v1/auth/oauth/google", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	initResp, err := client.Do(initReq) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("init: %v", err)
	}
	defer initResp.Body.Close() //nolint:errcheck

	var stateCookie, nonceCookie *http.Cookie
	for _, c := range initResp.Cookies() {
		switch c.Name {
		case "oauth_state":
			stateCookie = c
		case "oidc_nonce":
			nonceCookie = c
		}
	}
	if stateCookie == nil {
		t.Fatal("no oauth_state cookie from init")
	}
	if nonceCookie == nil {
		t.Fatal("no oidc_nonce cookie from init")
	}

	googleMock.SetNonce(nonceCookie.Value)

	// Step 2: Callback — CreateUser should fail with unique violation on email.
	callbackURL := ts.URL + "/api/v1/auth/oauth/google/callback?code=fake-code&state=" + stateCookie.Value
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, callbackURL, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.AddCookie(stateCookie)
	req.AddCookie(nonceCookie)
	resp, err := client.Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusConflict {
		t.Errorf("status = %d, want 409", resp.StatusCode)
	}
}

func TestGoogleCallback_UpdatesLastLogin(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	googleMock := testutil.NewMockGoogle(t)
	_, ts := newGoogleTestServerAt(t, db, googleMock.Server.URL)

	// Pre-create user with Google identity linked.
	ctx := t.Context()
	existingUser, err := db.CreateUser(ctx, "old@example.com", "Old Name", "", 0)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if err := db.UpsertUserIdentity(ctx, existingUser.ID, "google", "google-sub-12345", "old@example.com"); err != nil {
		t.Fatalf("UpsertUserIdentity: %v", err)
	}

	// Verify last_login_at is initially null.
	userBefore, err := db.GetUserByID(ctx, existingUser.ID)
	if err != nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	if userBefore.LastLoginAt.Valid {
		t.Fatal("expected last_login_at to be null before login")
	}

	// Do OAuth callback.
	client := ts.Client()
	client.CheckRedirect = noRedirect

	initReq, err := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+"/api/v1/auth/oauth/google", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	initResp, err := client.Do(initReq) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("init: %v", err)
	}
	defer initResp.Body.Close() //nolint:errcheck

	var stateCookie, nonceCookie *http.Cookie
	for _, c := range initResp.Cookies() {
		switch c.Name {
		case "oauth_state":
			stateCookie = c
		case "oidc_nonce":
			nonceCookie = c
		}
	}

	googleMock.SetNonce(nonceCookie.Value)

	callbackURL := ts.URL + "/api/v1/auth/oauth/google/callback?code=fake-code&state=" + stateCookie.Value
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, callbackURL, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.AddCookie(stateCookie)
	req.AddCookie(nonceCookie)
	resp, err := client.Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want 302 (redirect to frontend)", resp.StatusCode)
	}

	// Verify last_login_at is now set.
	userAfter, err := db.GetUserByID(ctx, existingUser.ID)
	if err != nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	if !userAfter.LastLoginAt.Valid {
		t.Error("expected last_login_at to be set after OAuth login")
	}
}

func TestGoogleCallback_InvalidState(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	googleMock := testutil.NewMockGoogle(t)
	_, ts := newGoogleTestServerAt(t, db, googleMock.Server.URL)

	client := ts.Client()
	client.CheckRedirect = noRedirect

	// Call callback without a state cookie — missing cookie = invalid state.
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet,
		ts.URL+"/api/v1/auth/oauth/google/callback?code=fake-code&state=wrong-state", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := client.Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", resp.StatusCode)
	}
}

func TestGoogleCallback_NonceMismatch(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	googleMock := testutil.NewMockGoogle(t)
	_, ts := newGoogleTestServerAt(t, db, googleMock.Server.URL)

	// Init to get valid state + nonce cookies.
	client := ts.Client()
	client.CheckRedirect = noRedirect
	initReq, err := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+"/api/v1/auth/oauth/google", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	initResp, err := client.Do(initReq) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("init: %v", err)
	}
	defer initResp.Body.Close() //nolint:errcheck

	var stateCookie, nonceCookie *http.Cookie
	for _, c := range initResp.Cookies() {
		switch c.Name {
		case "oauth_state":
			stateCookie = c
		case "oidc_nonce":
			nonceCookie = c
		}
	}

	// Mock returns ID token with a DIFFERENT nonce than what's in the cookie.
	googleMock.SetNonce("tampered-nonce-value")

	callbackURL := ts.URL + "/api/v1/auth/oauth/google/callback?code=fake-code&state=" + stateCookie.Value
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, callbackURL, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.AddCookie(stateCookie)
	req.AddCookie(nonceCookie)
	resp, err := client.Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", resp.StatusCode)
	}
}

func TestGoogleCallback_MissingNonceCookie(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	googleMock := testutil.NewMockGoogle(t)
	_, ts := newGoogleTestServerAt(t, db, googleMock.Server.URL)

	client := ts.Client()
	client.CheckRedirect = noRedirect

	// Init to get state and nonce cookies.
	initReq, err := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+"/api/v1/auth/oauth/google", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	initResp, err := client.Do(initReq) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("init: %v", err)
	}
	defer initResp.Body.Close() //nolint:errcheck

	var stateCookie, nonceCookie *http.Cookie
	for _, c := range initResp.Cookies() {
		switch c.Name {
		case "oauth_state":
			stateCookie = c
		case "oidc_nonce":
			nonceCookie = c
		}
	}
	if stateCookie == nil || nonceCookie == nil {
		t.Fatal("missing cookies from init")
	}

	// Tell mock to embed the correct nonce so ID token passes verification.
	googleMock.SetNonce(nonceCookie.Value)

	// Call callback WITH state cookie but WITHOUT nonce cookie.
	callbackURL := ts.URL + "/api/v1/auth/oauth/google/callback?code=fake-code&state=" + stateCookie.Value
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, callbackURL, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.AddCookie(stateCookie)  // only state cookie, no nonce cookie
	resp, err := client.Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("missing nonce cookie: status = %d, want 400", resp.StatusCode)
	}
}

func TestGoogleCallback_MismatchedStateCookie(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	googleMock := testutil.NewMockGoogle(t)
	_, ts := newGoogleTestServerAt(t, db, googleMock.Server.URL)

	client := ts.Client()
	client.CheckRedirect = noRedirect

	// Init to get valid cookies.
	initReq, err := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+"/api/v1/auth/oauth/google", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	initResp, err := client.Do(initReq) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("init: %v", err)
	}
	defer initResp.Body.Close() //nolint:errcheck

	var stateCookie *http.Cookie
	for _, c := range initResp.Cookies() {
		if c.Name == "oauth_state" {
			stateCookie = c
		}
	}
	if stateCookie == nil {
		t.Fatal("no state cookie from init")
	}

	// Callback with state cookie present but a DIFFERENT state in the URL query.
	callbackURL := ts.URL + "/api/v1/auth/oauth/google/callback?code=fake-code&state=tampered-state"
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, callbackURL, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.AddCookie(stateCookie)
	resp, err := client.Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("mismatched state: status = %d, want 400", resp.StatusCode)
	}
}

func TestGoogleCallback_IdentityLinking(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	googleMock := testutil.NewMockGoogle(t)
	_, ts := newGoogleTestServerAt(t, db, googleMock.Server.URL)

	// Pre-create a user with a DIFFERENT email and link to the same Google sub.
	// On next OAuth login, the existing user should be found by provider sub
	// (not email), and the identity upserted with the current email.
	ctx := t.Context()
	existingUser, err := db.CreateUser(ctx, "old-google@example.com", "Old Google User", "", 0)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if err := db.UpsertUserIdentity(ctx, existingUser.ID, "google", "google-sub-12345", "old-google@example.com"); err != nil {
		t.Fatalf("UpsertUserIdentity: %v", err)
	}

	client := ts.Client()
	client.CheckRedirect = noRedirect

	initReq, err := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+"/api/v1/auth/oauth/google", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	initResp, err := client.Do(initReq) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("init: %v", err)
	}
	defer initResp.Body.Close() //nolint:errcheck

	var stateCookie, nonceCookie *http.Cookie
	for _, c := range initResp.Cookies() {
		switch c.Name {
		case "oauth_state":
			stateCookie = c
		case "oidc_nonce":
			nonceCookie = c
		}
	}
	if stateCookie == nil || nonceCookie == nil {
		t.Fatal("missing cookies from init")
	}

	googleMock.SetNonce(nonceCookie.Value)

	callbackURL := ts.URL + "/api/v1/auth/oauth/google/callback?code=fake-code&state=" + stateCookie.Value
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, callbackURL, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.AddCookie(stateCookie)
	req.AddCookie(nonceCookie)
	resp, err := client.Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusFound {
		t.Errorf("status = %d, want 302", resp.StatusCode)
	}
	if got := resp.Header.Get("Location"); got != "http://localhost:5173/" {
		t.Errorf("Location = %q, want %q", got, "http://localhost:5173/")
	}

	// Verify the same user was returned (looked up by provider sub, not email).
	user, err := db.GetUserByProviderID(t.Context(), "google", "google-sub-12345")
	if err != nil {
		t.Fatalf("GetUserByProviderID: %v", err)
	}
	if user == nil {
		t.Fatal("expected user to exist")
	}
	if user.ID != existingUser.ID {
		t.Errorf("user.ID = %v, want %v (should match existing user by provider sub)", user.ID, existingUser.ID)
	}
}

// TestGoogleCallback_TokenFromAnotherIssuerIsRefused verifies that the Google
// callback refuses an ID token another provider issued. Every test mock signs with
// one shared key, so that token's signature verifies against the configured
// provider's key set, and only the ID token's iss check refuses it. Each case
// builds its own server, because the server reads discovery when it is built.
// Not parallel: it replaces the default logger to check the record.
func TestGoogleCallback_TokenFromAnotherIssuerIsRefused(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)

	// signIn builds a server configured against issuer, with a user linked to the
	// account both mocks sign in as, runs a sign-in, tells tokenMock the start's
	// nonce, and returns the callback's status and headers.
	signIn := func(t *testing.T, issuer, tokenMock *testutil.MockOIDC) (int, http.Header) {
		t.Helper()
		ctx := context.Background()
		db := testutil.NewTestDB(t)
		_, ts := newGoogleTestServerAt(t, db, issuer.Server.URL)
		user := db.MustCreateUser(t, ctx, issuer.Email, "Linked User", "", 0)
		if err := db.UpsertUserIdentity(ctx, user.ID, "google", issuer.Sub, issuer.Email); err != nil {
			t.Fatalf("UpsertUserIdentity: %v", err)
		}
		client := ts.Client()
		client.CheckRedirect = noRedirect
		initReq, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/auth/oauth/google", nil)
		if err != nil {
			t.Fatalf("new init request: %v", err)
		}
		initResp, err := client.Do(initReq) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
		if err != nil {
			t.Fatalf("init: %v", err)
		}
		initResp.Body.Close() //nolint:errcheck,gosec // G104
		var stateCookie, nonceCookie *http.Cookie
		for _, c := range initResp.Cookies() {
			switch c.Name {
			case "oauth_state":
				stateCookie = c
			case "oidc_nonce":
				nonceCookie = c
			}
		}
		if stateCookie == nil || nonceCookie == nil {
			t.Fatal("init set no oauth_state or oidc_nonce cookie")
		}
		tokenMock.SetNonce(nonceCookie.Value)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet,
			ts.URL+"/api/v1/auth/oauth/google/callback?code=fake-code&state="+stateCookie.Value, nil)
		if err != nil {
			t.Fatalf("new callback request: %v", err)
		}
		req.AddCookie(stateCookie)
		req.AddCookie(nonceCookie)
		resp, err := client.Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
		if err != nil {
			t.Fatalf("callback: %v", err)
		}
		resp.Body.Close() //nolint:errcheck,gosec // G104
		return resp.StatusCode, resp.Header
	}

	// The control: with two Google mocks running, the configured provider's own
	// token signs in, so the nonce flow is not what refuses the other mock's token.
	t.Run("own_issuer_signs_in", func(t *testing.T) {
		logs.Reset()
		issuer, _ := testutil.NewMockGoogle(t), testutil.NewMockGoogle(t)
		status, header := signIn(t, issuer, issuer)
		if status != http.StatusFound {
			t.Fatalf("callback with the provider's own token: got %d, want 302", status)
		}
		if cookieValue(&http.Response{Header: header}, "access_token") == "" {
			t.Error("callback with the provider's own token set no access_token cookie")
		}
		if records := logRecordsWithPrefix(t, logs, "google oidc"); len(records) != 0 {
			t.Errorf("google oidc log records = %v, want none", records)
		}
	})

	t.Run("token_from_other_issuer_is_refused", func(t *testing.T) {
		logs.Reset()
		issuer, other := testutil.NewMockGoogle(t), testutil.NewMockGoogle(t)
		// The configured provider's discovery names the other mock's token endpoint,
		// so the code exchange returns an ID token whose iss is the other mock.
		issuer.SetTokenEndpoint(other.Server.URL + "/token")
		status, header := signIn(t, issuer, other)
		if status != http.StatusBadRequest {
			t.Errorf("callback with another issuer's token: got %d, want 400", status)
		}
		requireNoAuthCookies(t, &http.Response{Header: header})
		requireOneErrorRecord(t, logRecordsWithPrefix(t, logs, "google oidc"), "google oidc: verify id token",
			fmt.Sprintf("id token issued by a different provider, expected %q got %q", issuer.Server.URL, other.Server.URL))
	})
}
