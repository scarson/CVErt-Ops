// ABOUTME: Integration tests for the generic OIDC SSO login and identity linking flows.
// ABOUTME: Uses a mock OIDC IdP with RSA-signed ID tokens to test init, callback, and error paths.
package api

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/audit"
	"github.com/scarson/cvert-ops/internal/auth"
	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/secure"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// newOIDCTestServer creates a server wired for OIDC SSO testing. FRONTEND_URL
// is unset, so sign-in redirects go to the API's own origin. Like newMFAServer
// it can issue pending tokens and verify TOTP codes, and it records security
// events through a real writer (srv.eventWriter).
//
// The mock identity provider serves plain HTTP on 127.0.0.1, so the server lists
// it as an SSO private destination, as an operator would list an identity
// provider on a LAN: host 127.0.0.1, network 127.0.0.0/8 and the mock's port.
// With a nil mock the server lists no SSO private destination. The ports of any
// further mocks are listed too, for a test that sends the server to a second
// provider.
func newOIDCTestServer(t *testing.T, db *testutil.TestDB, mock *testutil.MockOIDC, more ...*testutil.MockOIDC) (*Server, *httptest.Server) {
	t.Helper()
	cfg := &config.Config{ //nolint:exhaustruct,gosec // test: only relevant fields set
		JWTSecret:           "oidc-test-secret-32-bytes-aaaaaaa",
		Argon2MaxConcurrent: 5,
		ExternalURL:         "http://localhost",
		RegistrationMode:    "open",
		MFAPendingTokenTTL:  5 * time.Minute,
		SSOEncryptionKey:    testSSOEncryptionKey,
	}
	if mock != nil {
		mockURL, err := url.Parse(mock.Server.URL)
		if err != nil {
			t.Fatalf("parse mock IdP URL: %v", err)
		}
		cfg.SSOPrivateHosts = mockURL.Hostname()
		cfg.SSOPrivateCIDRs = "127.0.0.0/8"
		cfg.SSOPrivatePorts = mockURL.Port()
		for _, m := range more {
			cfg.SSOPrivatePorts += "," + mustURLPort(t, m.Server.URL)
		}
	}
	srv, err := NewServer(db.Store, cfg, ServerDeps{EventWriter: secure.NewEventWriter(db.Store)})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	t.Cleanup(srv.Close)
	return srv, ts
}

// setupOIDCConnection creates an org with enterprise tier, an SSO connection pointing
// at the mock IdP, and sets email domains. Returns orgID and connectionID.
func setupOIDCConnection(t *testing.T, db *testutil.TestDB, srv *Server, ts *httptest.Server,
	mock *testutil.MockOIDC, email string, domains []string, enabled bool,
) (orgID, connectionID string) {
	t.Helper()
	ctx := context.Background()
	reg := doRegister(t, ctx, ts, email, "test-password-1234")
	loginResp := doLogin(t, ctx, ts, email, "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(loginResp, "access_token")
	orgID = reg.OrgID

	// BootstrapFirstUserOrg only creates an org for the first user on the server.
	// Subsequent users need an org created explicitly.
	if orgID == "" {
		userID := mustParseUUID(t, reg.UserID)
		org, err := db.CreateOrg(ctx, email+"'s Org")
		if err != nil {
			t.Fatalf("create org: %v", err)
		}
		if err := db.CreateOrgMember(ctx, org.ID, userID, "owner"); err != nil {
			t.Fatalf("create org member: %v", err)
		}
		orgID = org.ID.String()
		// Re-login to get token with org membership.
		loginResp2 := doLogin(t, ctx, ts, email, "test-password-1234")
		defer loginResp2.Body.Close() //nolint:errcheck,gosec // G104
		token = cookieValue(loginResp2, "access_token")
	}

	oid := mustParseUUID(t, orgID)
	if err := db.UpdateOrgTier(ctx, oid, "enterprise"); err != nil {
		t.Fatalf("update tier: %v", err)
	}
	srv.tierCache.Invalidate(oid)

	enabledStr := "false"
	if enabled {
		enabledStr = "true"
	}
	createBody := `{"display_name":"Mock IdP","issuer_url":"` + mock.Server.URL + `","client_id":"` + mock.ClientID + `","client_secret":"mock-secret","enabled":` + enabledStr + `}`
	resp := doCreateSSO(t, ctx, ts, token, orgID, createBody)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create SSO: got %d", resp.StatusCode)
	}
	var created map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		t.Fatalf("decode: %v", err)
	}
	connectionID = created["id"].(string)

	if len(domains) > 0 {
		domainsJSON, _ := json.Marshal(domains)
		domBody := `{"domains":` + string(domainsJSON) + `}`
		resp2 := doPutSSODomains(t, ctx, ts, token, orgID, domBody)
		defer resp2.Body.Close() //nolint:errcheck,gosec // G104
		if resp2.StatusCode != http.StatusOK {
			t.Fatalf("put domains: got %d", resp2.StatusCode)
		}
	}
	return orgID, connectionID
}

func TestOIDCFlow_Success(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	mock := testutil.NewMockOIDC(t, testutil.WithSharedKey())
	srv, ts := newOIDCTestServer(t, db, mock)

	_, connID := setupOIDCConnection(t, db, srv, ts, mock, "oidc-owner@example.com", []string{"corp.com"}, true)

	// Pre-create a user with linked SSO identity.
	user, err := db.CreateUser(ctx, "alice@corp.com", "Alice", "", 0)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	providerKey := "oidc:" + connID
	if err := db.UpsertUserIdentity(ctx, user.ID, providerKey, mock.Sub, "alice@corp.com"); err != nil {
		t.Fatalf("UpsertUserIdentity: %v", err)
	}

	// Step 1: Init — should redirect to IdP.
	client := ts.Client()
	client.CheckRedirect = noRedirect
	initReq, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/auth/oidc/"+connID+"/login", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	initResp, err := client.Do(initReq) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("init: %v", err)
	}
	defer initResp.Body.Close() //nolint:errcheck,gosec // G104
	if initResp.StatusCode != http.StatusFound {
		t.Fatalf("init: got %d, want 302", initResp.StatusCode)
	}

	// Extract state and nonce cookies.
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
		t.Fatal("missing oauth_state cookie")
	}
	if nonceCookie == nil {
		t.Fatal("missing oidc_nonce cookie")
	}

	// Verify redirect URL points to mock IdP.
	loc := initResp.Header.Get("Location")
	locURL, err := url.Parse(loc)
	if err != nil {
		t.Fatalf("parse Location: %v", err)
	}
	if locURL.Host != mock.Server.Listener.Addr().String() {
		t.Errorf("redirect host = %s, want mock IdP", locURL.Host)
	}

	// Step 2: Tell mock what nonce to put in the ID token.
	mock.SetNonce(nonceCookie.Value)

	// Step 3: Call callback with code + state + cookies.
	// State encodes connection_id — extract it from the redirect state param.
	callbackURL := ts.URL + "/api/v1/auth/oidc/callback?code=mock-code&state=" + stateCookie.Value
	cbReq, err := http.NewRequestWithContext(ctx, http.MethodGet, callbackURL, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	cbReq.AddCookie(stateCookie)
	cbReq.AddCookie(nonceCookie)
	cbResp, err := client.Do(cbReq) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	defer cbResp.Body.Close() //nolint:errcheck,gosec // G104
	if cbResp.StatusCode != http.StatusFound {
		t.Fatalf("callback: got %d, want 302", cbResp.StatusCode)
	}
	// FRONTEND_URL is unset in this fixture, so the SPA root is "/".
	if got := cbResp.Header.Get("Location"); got != "/" {
		t.Errorf("Location = %q, want %q", got, "/")
	}

	// Verify the access token cookie is set for the linked user.
	accessToken := cookieValue(cbResp, "access_token")
	if accessToken == "" {
		t.Fatal("expected access_token cookie")
	}
	claims, err := auth.ParseAccessToken(accessToken, srv.jwtSecret(), nil)
	if err != nil {
		t.Fatalf("ParseAccessToken: %v", err)
	}
	if claims.UserID != user.ID {
		t.Errorf("access token user = %v, want %v", claims.UserID, user.ID)
	}
}

func TestOIDCFlow_NoIdentity(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	mock := testutil.NewMockOIDC(t, testutil.WithSharedKey())
	srv, ts := newOIDCTestServer(t, db, mock)

	_, connID := setupOIDCConnection(t, db, srv, ts, mock, "oidc-nolink@example.com", []string{"nolink.com"}, true)

	// No user identity linked — callback should fail.
	client := ts.Client()
	client.CheckRedirect = noRedirect
	initReq, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/auth/oidc/"+connID+"/login", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	initResp, err := client.Do(initReq) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("init: %v", err)
	}
	defer initResp.Body.Close() //nolint:errcheck,gosec // G104

	if initResp.StatusCode != http.StatusFound {
		t.Fatalf("init: got %d, want 302", initResp.StatusCode)
	}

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
		t.Fatal("missing oauth_state cookie")
	}
	if nonceCookie == nil {
		t.Fatal("missing oidc_nonce cookie")
	}
	mock.SetNonce(nonceCookie.Value)

	callbackURL := ts.URL + "/api/v1/auth/oidc/callback?code=mock-code&state=" + stateCookie.Value
	cbReq, err := http.NewRequestWithContext(ctx, http.MethodGet, callbackURL, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	cbReq.AddCookie(stateCookie)
	cbReq.AddCookie(nonceCookie)
	cbResp, err := client.Do(cbReq) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	defer cbResp.Body.Close() //nolint:errcheck,gosec // G104

	// No linked identity → should return 403 with helpful message.
	if cbResp.StatusCode != http.StatusForbidden {
		t.Errorf("callback: got %d, want 403 (no linked identity)", cbResp.StatusCode)
	}
}

func TestOIDCFlow_CSRFMismatch(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	mock := testutil.NewMockOIDC(t, testutil.WithSharedKey())
	srv, ts := newOIDCTestServer(t, db, mock)

	_, connID := setupOIDCConnection(t, db, srv, ts, mock, "oidc-csrf@example.com", nil, true)

	client := ts.Client()
	client.CheckRedirect = noRedirect

	// Call callback with a tampered state (no matching cookie).
	callbackURL := ts.URL + "/api/v1/auth/oidc/callback?code=mock-code&state=tampered_" + connID
	cbReq, err := http.NewRequestWithContext(ctx, http.MethodGet, callbackURL, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	cbResp, err := client.Do(cbReq) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	defer cbResp.Body.Close() //nolint:errcheck,gosec // G104
	if cbResp.StatusCode != http.StatusBadRequest {
		t.Errorf("callback: got %d, want 400 (CSRF mismatch)", cbResp.StatusCode)
	}
}

func TestOIDCFlow_DisabledConnection(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	mock := testutil.NewMockOIDC(t, testutil.WithSharedKey())
	srv, ts := newOIDCTestServer(t, db, mock)

	// Create disabled connection.
	_, connID := setupOIDCConnection(t, db, srv, ts, mock, "oidc-disabled@example.com", nil, false)

	client := ts.Client()
	client.CheckRedirect = noRedirect
	initReq, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/auth/oidc/"+connID+"/login", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	initResp, err := client.Do(initReq) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("init: %v", err)
	}
	defer initResp.Body.Close() //nolint:errcheck,gosec // G104
	if initResp.StatusCode != http.StatusForbidden {
		t.Errorf("init disabled: got %d, want 403", initResp.StatusCode)
	}
}

func TestOIDCFlow_CrossOrgIsolation(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	mock := testutil.NewMockOIDC(t, testutil.WithSharedKey())
	srv, ts := newOIDCTestServer(t, db, mock)

	// Create two orgs with SSO connections pointing at the same mock IdP.
	_, connID1 := setupOIDCConnection(t, db, srv, ts, mock, "cross-org1@example.com", nil, true)
	_, connID2 := setupOIDCConnection(t, db, srv, ts, mock, "cross-org2@example.com", nil, true)

	// Link identity to connection 1 only (same sub, same IdP).
	user, err := db.CreateUser(ctx, "cross-user@corp.com", "CrossUser", "", 0)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	providerKey := "oidc:" + connID1
	if err := db.UpsertUserIdentity(ctx, user.ID, providerKey, mock.Sub, "cross-user@corp.com"); err != nil {
		t.Fatalf("UpsertUserIdentity: %v", err)
	}

	// Attempt login via connection 2 (identity not linked there) → should 403.
	client := ts.Client()
	client.CheckRedirect = noRedirect
	initReq, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/auth/oidc/"+connID2+"/login", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	initResp, err := client.Do(initReq) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("init: %v", err)
	}
	defer initResp.Body.Close() //nolint:errcheck,gosec // G104
	if initResp.StatusCode != http.StatusFound {
		t.Fatalf("init: got %d, want 302", initResp.StatusCode)
	}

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
		t.Fatal("missing oauth_state cookie")
	}
	if nonceCookie == nil {
		t.Fatal("missing oidc_nonce cookie")
	}
	mock.SetNonce(nonceCookie.Value)

	callbackURL := ts.URL + "/api/v1/auth/oidc/callback?code=mock-code&state=" + stateCookie.Value
	cbReq, err := http.NewRequestWithContext(ctx, http.MethodGet, callbackURL, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	cbReq.AddCookie(stateCookie)
	cbReq.AddCookie(nonceCookie)
	cbResp, err := client.Do(cbReq) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	defer cbResp.Body.Close() //nolint:errcheck,gosec // G104

	// Same sub, different connection → must get 403 (no linked identity for conn2).
	if cbResp.StatusCode != http.StatusForbidden {
		t.Errorf("cross-org callback: got %d, want 403 (identity linked to conn1, not conn2)", cbResp.StatusCode)
	}
}

// ── Identity linking helpers ────────────────────────────────────────────────

// doLinkInit starts the SSO identity link flow and returns state + nonce cookies.
func doLinkInit(t *testing.T, ctx context.Context, ts *httptest.Server, orgID, accessToken string) (stateCookie, nonceCookie *http.Cookie) {
	t.Helper()
	client := ts.Client()
	client.CheckRedirect = noRedirect
	initReq, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/orgs/"+orgID+"/sso/link", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	initReq.AddCookie(requestCookie("access_token", accessToken))
	initResp, err := client.Do(initReq) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("link init: %v", err)
	}
	defer initResp.Body.Close() //nolint:errcheck,gosec // G104
	if initResp.StatusCode != http.StatusFound {
		t.Fatalf("link init: got %d, want 302", initResp.StatusCode)
	}
	for _, c := range initResp.Cookies() {
		switch c.Name {
		case "oauth_state":
			stateCookie = c
		case "oidc_nonce":
			nonceCookie = c
		}
	}
	if stateCookie == nil {
		t.Fatal("missing oauth_state cookie")
	}
	if nonceCookie == nil {
		t.Fatal("missing oidc_nonce cookie")
	}
	return stateCookie, nonceCookie
}

// ── Identity linking tests ──────────────────────────────────────────────────

func TestIdentityLinking_Success(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	mock := testutil.NewMockOIDC(t, testutil.WithSharedKey())
	srv, ts := newOIDCTestServer(t, db, mock)

	orgID, connID := setupOIDCConnection(t, db, srv, ts, mock, "link-owner@example.com", nil, true)

	// Login to get access token for authenticated requests.
	loginResp := doLogin(t, ctx, ts, "link-owner@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	accessToken := cookieValue(loginResp, "access_token")

	// Step 1: Init link — should redirect to IdP.
	client := ts.Client()
	client.CheckRedirect = noRedirect
	initReq, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/orgs/"+orgID+"/sso/link", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	initReq.AddCookie(requestCookie("access_token", accessToken))
	initResp, err := client.Do(initReq) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("init: %v", err)
	}
	defer initResp.Body.Close() //nolint:errcheck,gosec // G104
	if initResp.StatusCode != http.StatusFound {
		t.Fatalf("init link: got %d, want 302", initResp.StatusCode)
	}

	// Extract state and nonce cookies.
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
		t.Fatal("missing oauth_state cookie")
	}
	if nonceCookie == nil {
		t.Fatal("missing oidc_nonce cookie")
	}
	mock.SetNonce(nonceCookie.Value)

	// Step 2: Call link callback with code + state + nonce + access_token cookies.
	callbackURL := ts.URL + "/api/v1/auth/oidc/link-callback?code=mock-code&state=" + stateCookie.Value
	cbReq, err := http.NewRequestWithContext(ctx, http.MethodGet, callbackURL, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	cbReq.AddCookie(stateCookie)
	cbReq.AddCookie(nonceCookie)
	cbReq.AddCookie(requestCookie("access_token", accessToken))
	cbResp, err := client.Do(cbReq) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	defer cbResp.Body.Close() //nolint:errcheck,gosec // G104
	if cbResp.StatusCode != http.StatusOK {
		var body json.RawMessage
		json.NewDecoder(cbResp.Body).Decode(&body) //nolint:errcheck,gosec // diagnostic
		t.Fatalf("link callback: got %d, want 200. Body: %s", cbResp.StatusCode, body)
	}

	// Verify identity was created.
	providerKey := "oidc:" + connID
	user, err := db.GetUserByProviderID(ctx, providerKey, mock.Sub)
	if err != nil {
		t.Fatalf("GetUserByProviderID: %v", err)
	}
	if user == nil {
		t.Fatal("identity not created — GetUserByProviderID returned nil")
	}
}

func TestIdentityLinking_AlreadyLinked(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	mock := testutil.NewMockOIDC(t, testutil.WithSharedKey())
	srv, ts := newOIDCTestServer(t, db, mock)

	orgID, connID := setupOIDCConnection(t, db, srv, ts, mock, "link-dupe@example.com", nil, true)

	// Pre-create a DIFFERENT user with the same provider identity linked.
	otherUser, err := db.CreateUser(ctx, "other@example.com", "Other", "", 0)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	providerKey := "oidc:" + connID
	if err := db.UpsertUserIdentity(ctx, otherUser.ID, providerKey, mock.Sub, "other@example.com"); err != nil {
		t.Fatalf("UpsertUserIdentity: %v", err)
	}

	// Login as org owner.
	loginResp := doLogin(t, ctx, ts, "link-dupe@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	accessToken := cookieValue(loginResp, "access_token")

	// Init link flow.
	client := ts.Client()
	client.CheckRedirect = noRedirect
	initReq, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/orgs/"+orgID+"/sso/link", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	initReq.AddCookie(requestCookie("access_token", accessToken))
	initResp, err := client.Do(initReq) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("init: %v", err)
	}
	defer initResp.Body.Close() //nolint:errcheck,gosec // G104
	if initResp.StatusCode != http.StatusFound {
		t.Fatalf("init link: got %d, want 302", initResp.StatusCode)
	}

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
		t.Fatal("missing oauth_state cookie")
	}
	if nonceCookie == nil {
		t.Fatal("missing oidc_nonce cookie")
	}
	mock.SetNonce(nonceCookie.Value)

	// Call link callback — identity already linked to different user → 409.
	callbackURL := ts.URL + "/api/v1/auth/oidc/link-callback?code=mock-code&state=" + stateCookie.Value
	cbReq, err := http.NewRequestWithContext(ctx, http.MethodGet, callbackURL, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	cbReq.AddCookie(stateCookie)
	cbReq.AddCookie(nonceCookie)
	cbReq.AddCookie(requestCookie("access_token", accessToken))
	cbResp, err := client.Do(cbReq) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	defer cbResp.Body.Close() //nolint:errcheck,gosec // G104

	// Should get 409 Conflict — identity already linked to different user.
	if cbResp.StatusCode != http.StatusConflict {
		var body json.RawMessage
		json.NewDecoder(cbResp.Body).Decode(&body) //nolint:errcheck,gosec // diagnostic
		t.Errorf("link callback: got %d, want 409 (identity already linked to different user). Body: %s", cbResp.StatusCode, body)
	}
}

func TestIdentityLinking_NoAuthCookie(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	mock := testutil.NewMockOIDC(t, testutil.WithSharedKey())
	srv, ts := newOIDCTestServer(t, db, mock)

	orgID, _ := setupOIDCConnection(t, db, srv, ts, mock, "link-noauth@example.com", nil, true)

	loginResp := doLogin(t, ctx, ts, "link-noauth@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	accessToken := cookieValue(loginResp, "access_token")

	stateCookie, nonceCookie := doLinkInit(t, ctx, ts, orgID, accessToken)
	mock.SetNonce(nonceCookie.Value)

	// Call link callback WITHOUT access_token cookie → must be 401.
	client := ts.Client()
	client.CheckRedirect = noRedirect
	callbackURL := ts.URL + "/api/v1/auth/oidc/link-callback?code=mock-code&state=" + stateCookie.Value
	cbReq, err := http.NewRequestWithContext(ctx, http.MethodGet, callbackURL, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	cbReq.AddCookie(stateCookie)
	cbReq.AddCookie(nonceCookie)
	// Deliberately omitting access_token cookie.
	cbResp, err := client.Do(cbReq) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	defer cbResp.Body.Close() //nolint:errcheck,gosec // G104

	if cbResp.StatusCode != http.StatusUnauthorized {
		t.Errorf("link callback without auth cookie: got %d, want 401", cbResp.StatusCode)
	}
}

func TestIdentityLinking_InvalidJWT(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	mock := testutil.NewMockOIDC(t, testutil.WithSharedKey())
	srv, ts := newOIDCTestServer(t, db, mock)

	orgID, _ := setupOIDCConnection(t, db, srv, ts, mock, "link-badjwt@example.com", nil, true)

	loginResp := doLogin(t, ctx, ts, "link-badjwt@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	accessToken := cookieValue(loginResp, "access_token")

	stateCookie, nonceCookie := doLinkInit(t, ctx, ts, orgID, accessToken)
	mock.SetNonce(nonceCookie.Value)

	// Call link callback with invalid JWT → must be 401.
	client := ts.Client()
	client.CheckRedirect = noRedirect
	callbackURL := ts.URL + "/api/v1/auth/oidc/link-callback?code=mock-code&state=" + stateCookie.Value
	cbReq, err := http.NewRequestWithContext(ctx, http.MethodGet, callbackURL, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	cbReq.AddCookie(stateCookie)
	cbReq.AddCookie(nonceCookie)
	cbReq.AddCookie(requestCookie("access_token", "not-a-valid-jwt"))
	cbResp, err := client.Do(cbReq) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	defer cbResp.Body.Close() //nolint:errcheck,gosec // G104

	if cbResp.StatusCode != http.StatusUnauthorized {
		t.Errorf("link callback with invalid JWT: got %d, want 401", cbResp.StatusCode)
	}
}

func TestIdentityLinking_NoSSOConnection(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newOIDCTestServer(t, db, nil)

	// Create user + org but NO SSO connection.
	reg := doRegister(t, ctx, ts, "link-nosso@example.com", "test-password-1234")
	loginResp := doLogin(t, ctx, ts, "link-nosso@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	accessToken := cookieValue(loginResp, "access_token")

	// Hit link endpoint — should get 404 (no SSO connection for this org).
	client := ts.Client()
	client.CheckRedirect = noRedirect
	initReq, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/orgs/"+reg.OrgID+"/sso/link", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	initReq.AddCookie(requestCookie("access_token", accessToken))
	initResp, err := client.Do(initReq) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("link init: %v", err)
	}
	defer initResp.Body.Close() //nolint:errcheck,gosec // G104

	if initResp.StatusCode != http.StatusNotFound {
		t.Errorf("link init without SSO connection: got %d, want 404", initResp.StatusCode)
	}
}

func TestIdentityLinking_DisabledSSO(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	mock := testutil.NewMockOIDC(t, testutil.WithSharedKey())
	srv, ts := newOIDCTestServer(t, db, mock)

	// Create SSO connection with enabled=false.
	orgID, _ := setupOIDCConnection(t, db, srv, ts, mock, "link-disabled@example.com", nil, false)

	loginResp := doLogin(t, ctx, ts, "link-disabled@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	accessToken := cookieValue(loginResp, "access_token")

	// Hit link endpoint — should get 403 (SSO disabled).
	client := ts.Client()
	client.CheckRedirect = noRedirect
	initReq, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/orgs/"+orgID+"/sso/link", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	initReq.AddCookie(requestCookie("access_token", accessToken))
	initResp, err := client.Do(initReq) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("link init: %v", err)
	}
	defer initResp.Body.Close() //nolint:errcheck,gosec // G104

	if initResp.StatusCode != http.StatusForbidden {
		t.Errorf("link init with disabled SSO: got %d, want 403", initResp.StatusCode)
	}
}

func TestIdentityLinking_Idempotent(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	mock := testutil.NewMockOIDC(t, testutil.WithSharedKey())
	srv, ts := newOIDCTestServer(t, db, mock)

	orgID, connID := setupOIDCConnection(t, db, srv, ts, mock, "link-idem@example.com", nil, true)

	loginResp := doLogin(t, ctx, ts, "link-idem@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	accessToken := cookieValue(loginResp, "access_token")
	authCookie := requestCookie("access_token", accessToken)

	client := ts.Client()
	client.CheckRedirect = noRedirect

	// First link cycle.
	state1, nonce1 := doLinkInit(t, ctx, ts, orgID, accessToken)
	mock.SetNonce(nonce1.Value)
	cbURL1 := ts.URL + "/api/v1/auth/oidc/link-callback?code=mock-code&state=" + state1.Value
	cbReq1, err := http.NewRequestWithContext(ctx, http.MethodGet, cbURL1, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	cbReq1.AddCookie(state1)
	cbReq1.AddCookie(nonce1)
	cbReq1.AddCookie(authCookie)
	cbResp1, err := client.Do(cbReq1) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("callback 1: %v", err)
	}
	defer cbResp1.Body.Close() //nolint:errcheck,gosec // G104
	if cbResp1.StatusCode != http.StatusOK {
		t.Fatalf("first link: got %d, want 200", cbResp1.StatusCode)
	}

	// Second link cycle (same user, same identity) — must be idempotent.
	state2, nonce2 := doLinkInit(t, ctx, ts, orgID, accessToken)
	mock.SetNonce(nonce2.Value)
	cbURL2 := ts.URL + "/api/v1/auth/oidc/link-callback?code=mock-code&state=" + state2.Value
	cbReq2, err := http.NewRequestWithContext(ctx, http.MethodGet, cbURL2, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	cbReq2.AddCookie(state2)
	cbReq2.AddCookie(nonce2)
	cbReq2.AddCookie(authCookie)
	cbResp2, err := client.Do(cbReq2) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("callback 2: %v", err)
	}
	defer cbResp2.Body.Close() //nolint:errcheck,gosec // G104
	if cbResp2.StatusCode != http.StatusOK {
		t.Fatalf("second link (idempotent): got %d, want 200", cbResp2.StatusCode)
	}

	// Verify identity still exists.
	providerKey := "oidc:" + connID
	user, err := db.GetUserByProviderID(ctx, providerKey, mock.Sub)
	if err != nil {
		t.Fatalf("GetUserByProviderID: %v", err)
	}
	if user == nil {
		t.Fatal("identity not found after re-link")
	}
}

// ── Audit integration ───────────────────────────────────────────────────────

func newAuditOIDCTestServer(t *testing.T, db *testutil.TestDB, mock *testutil.MockOIDC) (*Server, *httptest.Server, *audit.Writer) {
	t.Helper()
	srv, ts := newOIDCTestServer(t, db, mock)
	w := audit.NewWriter(db.Store, slog.Default())
	srv.auditWriter = w
	return srv, ts, w
}

func TestAudit_IdentityLinking(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	mock := testutil.NewMockOIDC(t, testutil.WithSharedKey())
	srv, ts, aw := newAuditOIDCTestServer(t, db, mock)

	orgID, _ := setupOIDCConnection(t, db, srv, ts, mock, "audit-link@example.com", nil, true)
	oid := mustParseUUID(t, orgID)

	// Login to get access token.
	loginResp := doLogin(t, ctx, ts, "audit-link@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	accessToken := cookieValue(loginResp, "access_token")

	// Init link.
	client := ts.Client()
	client.CheckRedirect = noRedirect
	initReq, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/orgs/"+orgID+"/sso/link", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	initReq.AddCookie(requestCookie("access_token", accessToken))
	initResp, err := client.Do(initReq) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("init: %v", err)
	}
	defer initResp.Body.Close() //nolint:errcheck,gosec // G104
	if initResp.StatusCode != http.StatusFound {
		t.Fatalf("init link: got %d, want 302", initResp.StatusCode)
	}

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
		t.Fatal("missing oauth_state cookie")
	}
	if nonceCookie == nil {
		t.Fatal("missing oidc_nonce cookie")
	}
	mock.SetNonce(nonceCookie.Value)

	// Call link callback.
	callbackURL := ts.URL + "/api/v1/auth/oidc/link-callback?code=mock-code&state=" + stateCookie.Value
	cbReq, err := http.NewRequestWithContext(ctx, http.MethodGet, callbackURL, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	cbReq.AddCookie(stateCookie)
	cbReq.AddCookie(nonceCookie)
	cbReq.AddCookie(requestCookie("access_token", accessToken))
	cbResp, err := client.Do(cbReq) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	defer cbResp.Body.Close() //nolint:errcheck,gosec // G104
	if cbResp.StatusCode != http.StatusOK {
		var body json.RawMessage
		json.NewDecoder(cbResp.Body).Decode(&body) //nolint:errcheck,gosec // diagnostic
		t.Fatalf("link callback: got %d, want 200. Body: %s", cbResp.StatusCode, body)
	}

	aw.Flush()

	entry := findAuditEntry(t, db, oid, "sso_identity", "create")
	if entry == nil {
		t.Fatal("no audit entry for identity linking")
	}
	if !entry.Success {
		t.Error("expected success=true")
	}
}

// ── OIDC login edge cases ───────────────────────────────────────────────────

func TestOIDCLogin_InvalidConnectionID(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newOIDCTestServer(t, db, nil)

	client := ts.Client()
	client.CheckRedirect = noRedirect

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/auth/oidc/not-a-uuid/login", nil)
	resp, err := client.Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("invalid connection_id: got %d, want 400", resp.StatusCode)
	}
}

func TestOIDCLogin_NonexistentConnectionID(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newOIDCTestServer(t, db, nil)

	client := ts.Client()
	client.CheckRedirect = noRedirect

	fakeID := "00000000-0000-0000-0000-000000000000"
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/auth/oidc/"+fakeID+"/login", nil)
	resp, err := client.Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("nonexistent connection_id: got %d, want 404", resp.StatusCode)
	}
}
