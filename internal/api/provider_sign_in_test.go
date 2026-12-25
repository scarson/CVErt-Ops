// ABOUTME: Integration tests of the GitHub, Google and OIDC callbacks against simulated providers.
// ABOUTME: Covers the sign-in steps after provider sign-in: MFA, mandates, remembered devices, forced reset, disabled accounts.
package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"

	"github.com/scarson/cvert-ops/internal/auth"
	"github.com/scarson/cvert-ops/internal/secure"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// providerSignIn is a test server with one simulated sign-in provider: GitHub,
// Google, or an OIDC connection.
type providerSignIn struct {
	srv *Server
	ts  *httptest.Server
	db  *testutil.TestDB

	// orgID is the org of the OIDC connection, "" for GitHub and Google.
	orgID string
	// initPath starts the provider flow; callbackPath is the provider's callback.
	initPath, callbackPath string
	// providerKey and providerUserID identify the account the simulated
	// provider signs in as, in user_identities.
	providerKey, providerUserID string
	// setNonce tells the simulated provider which nonce to put in the ID
	// token; nil for GitHub, which issues no ID token.
	setNonce func(nonce string)
	// authorizeURL is the simulated provider's authorization endpoint, where a
	// start redirects, without its query.
	authorizeURL string

	// The exact Location of each callback redirect, built from the fixture's FRONTEND_URL.
	rootLocation, continueLocation, disabledLocation string
}

// providerSignInFixtures lists the providers every test in this file runs against.
var providerSignInFixtures = []struct {
	name  string
	setup func(t *testing.T) *providerSignIn
}{
	{"github", newGitHubSignIn},
	{"google", newGoogleSignIn},
	{"oidc", newOIDCSignIn},
}

func newGitHubSignIn(t *testing.T) *providerSignIn {
	t.Helper()
	db := testutil.NewTestDB(t)
	srv, ts := newGitHubTestServer(t, db, newGitHubMockServer(t))
	return &providerSignIn{
		srv: srv, ts: ts, db: db,
		initPath:         "/api/v1/auth/oauth/github",
		callbackPath:     "/api/v1/auth/oauth/github/callback",
		providerKey:      "github",
		providerUserID:   "12345",
		authorizeURL:     srv.ghOAuth.Endpoint.AuthURL,
		rootLocation:     "http://localhost:5173/",
		continueLocation: "http://localhost:5173/login?continue=1",
		disabledLocation: "http://localhost:5173/login?error=account_disabled",
	}
}

func newGoogleSignIn(t *testing.T) *providerSignIn {
	t.Helper()
	db := testutil.NewTestDB(t)
	mock := testutil.NewMockGoogle(t)
	srv, ts := newGoogleTestServerAt(t, db, mock.Server.URL)
	return &providerSignIn{
		srv: srv, ts: ts, db: db,
		initPath:         "/api/v1/auth/oauth/google",
		callbackPath:     "/api/v1/auth/oauth/google/callback",
		providerKey:      "google",
		providerUserID:   "google-sub-12345",
		setNonce:         mock.SetNonce,
		authorizeURL:     mock.Server.URL + "/auth",
		rootLocation:     "http://localhost:5173/",
		continueLocation: "http://localhost:5173/login?continue=1",
		disabledLocation: "http://localhost:5173/login?error=account_disabled",
	}
}

// newOIDCSignIn sets up an enabled SSO connection owned by another user's
// org. The OIDC fixture leaves FRONTEND_URL unset, so redirects stay on the
// API's origin.
func newOIDCSignIn(t *testing.T) *providerSignIn {
	t.Helper()
	db := testutil.NewTestDB(t)
	mock := testutil.NewMockOIDC(t, testutil.WithSharedKey())
	srv, ts := newOIDCTestServer(t, db, mock)
	orgID, connID := setupOIDCConnection(t, db, srv, ts, mock, "sso-owner@example.com", nil, true)
	return &providerSignIn{
		srv: srv, ts: ts, db: db, orgID: orgID,
		initPath:         "/api/v1/auth/oidc/" + connID + "/login",
		callbackPath:     signInCallbackPath(orgID),
		providerKey:      "oidc:" + connID,
		providerUserID:   mock.Sub,
		setNonce:         mock.SetNonce,
		authorizeURL:     mock.Server.URL + "/authorize",
		rootLocation:     "/",
		continueLocation: "/login?continue=1",
		disabledLocation: "/login?error=account_disabled",
	}
}

// newLinkedUser creates a user whose identity at the provider is the account
// the simulated provider signs in as, a member of the OIDC connection's org.
// passwordHash may be "".
func (p *providerSignIn) newLinkedUser(t *testing.T, email, passwordHash string) *generated.User {
	t.Helper()
	ctx := context.Background()
	hashVersion := 0
	if passwordHash != "" {
		hashVersion = 1
	}
	user, err := p.db.CreateUser(ctx, email, "Provider User", passwordHash, hashVersion)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if p.orgID != "" {
		p.db.MustCreateOrgMember(t, ctx, mustParseUUID(t, p.orgID), user.ID, "member")
	}
	if err := p.db.UpsertUserIdentity(ctx, user.ID, p.providerKey, p.providerUserID, email); err != nil {
		t.Fatalf("UpsertUserIdentity: %v", err)
	}
	return user
}

// newSignInClient returns a client that keeps cookies, as a browser does, and
// does not follow redirects.
func newSignInClient(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar.New: %v", err)
	}
	return &http.Client{Jar: jar, CheckRedirect: noRedirect}
}

// signIn runs the provider flow as runFlow does and fails the test unless the
// callback redirects; the caller closes the body.
func (p *providerSignIn) signIn(t *testing.T, client *http.Client, extra ...*http.Cookie) *http.Response {
	t.Helper()
	resp := p.runFlow(t, client, extra...)
	if resp.StatusCode != http.StatusFound {
		resp.Body.Close() //nolint:errcheck,gosec // G104
		t.Fatalf("callback: status = %d, want 302", resp.StatusCode)
	}
	return resp
}

// runFlow starts the provider flow with client, then calls the callback as the
// provider's redirect would, with extra added to the callback request. It
// returns the callback's response, whose body the caller closes.
func (p *providerSignIn) runFlow(t *testing.T, client *http.Client, extra ...*http.Cookie) *http.Response {
	t.Helper()
	resp, err := client.Do(p.callbackRequest(t, client, extra...)) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	return resp
}

// callbackRequest starts the provider flow with client and returns the request
// that the provider's redirect would send to the callback, with extra added.
// client must send it: its jar carries the state and nonce cookies from the
// init response.
func (p *providerSignIn) callbackRequest(t *testing.T, client *http.Client, extra ...*http.Cookie) *http.Request {
	t.Helper()
	ctx := context.Background()
	initReq, err := http.NewRequestWithContext(ctx, http.MethodGet, p.ts.URL+p.initPath, nil)
	if err != nil {
		t.Fatalf("new init request: %v", err)
	}
	initResp, err := client.Do(initReq) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("init: %v", err)
	}
	initResp.Body.Close() //nolint:errcheck,gosec // G104
	state := p.requireProviderRedirect(t, initResp)
	if p.setNonce != nil {
		nonce := cookieValue(initResp, "oidc_nonce")
		if nonce == "" {
			t.Fatal("init set no oidc_nonce cookie")
		}
		p.setNonce(nonce)
	}

	callbackURL := p.ts.URL + p.callbackPath + "?" + url.Values{"code": {"fake-code"}, "state": {state}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, callbackURL, nil)
	if err != nil {
		t.Fatalf("new callback request: %v", err)
	}
	for _, c := range extra {
		req.AddCookie(c)
	}
	return req
}

// requireProviderRedirect fails the test unless resp, the response to a start,
// redirects to the simulated provider's authorization endpoint with a state and
// sets the oauth_state cookie to that state. It returns the state.
func (p *providerSignIn) requireProviderRedirect(t *testing.T, resp *http.Response) string {
	t.Helper()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("start: status = %d, want 302", resp.StatusCode)
	}
	authorizeURL, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatalf("parse authorize URL: %v", err)
	}
	if got := authorizeURL.Scheme + "://" + authorizeURL.Host + authorizeURL.Path; got != p.authorizeURL {
		t.Fatalf("start redirects to %q, want the provider's authorization endpoint %q", got, p.authorizeURL)
	}
	state := authorizeURL.Query().Get("state")
	if state == "" {
		t.Fatal("authorize URL has no state")
	}
	if got := liveCookieValue(resp, "oauth_state"); got != state {
		t.Fatalf("oauth_state cookie = %q, want the authorize URL's state %q", got, state)
	}
	return state
}

// liveCookieValue returns the value of the named cookie if resp sets it with
// a value and a future expiry, and "" otherwise.
func liveCookieValue(resp *http.Response, name string) string {
	for _, c := range resp.Cookies() {
		if c.Name == name && c.Value != "" && c.MaxAge > 0 {
			return c.Value
		}
	}
	return ""
}

// requirePendingSession checks a callback response that leaves steps pending:
// a redirect to the SPA's continue address, a pending token whose steps are
// want and whose MFA methods are wantMethods, expiring cookies for any full
// session at the paths clearAuthCookies uses, and no refresh-token row.
func (p *providerSignIn) requirePendingSession(t *testing.T, resp *http.Response, userID uuid.UUID, want, wantMethods []string) {
	t.Helper()
	if got := resp.Header.Get("Location"); got != p.continueLocation {
		t.Errorf("Location = %q, want %q", got, p.continueLocation)
	}
	token := liveCookieValue(resp, "mfa_pending_token")
	if token == "" {
		t.Fatal("no mfa_pending_token cookie")
	}
	claims, err := auth.ParsePendingToken(token, p.srv.jwtSecret(), nil)
	if err != nil {
		t.Fatalf("ParsePendingToken: %v", err)
	}
	if claims.UserID != userID {
		t.Errorf("pending token user = %v, want %v", claims.UserID, userID)
	}
	if !slices.Equal(claims.Pending, want) {
		t.Errorf("pending = %v, want %v", claims.Pending, want)
	}
	if !slices.Equal(claims.Methods, wantMethods) {
		t.Errorf("methods = %v, want %v", claims.Methods, wantMethods)
	}
	if !cookieExpired(resp, "access_token", "/") {
		t.Error("access_token is not expired at path /")
	}
	if !cookieExpired(resp, "refresh_token", "/api/v1/auth") {
		t.Error("refresh_token is not expired at path /api/v1/auth")
	}
	if v := liveCookieValue(resp, "access_token"); v != "" {
		t.Error("a pending sign-in must not issue an access token")
	}
	if v := liveCookieValue(resp, "refresh_token"); v != "" {
		t.Error("a pending sign-in must not issue a refresh token")
	}
	if n := refreshTokenRows(t, p.db, userID); n != 0 {
		t.Errorf("refresh_tokens rows = %d, want 0", n)
	}
}

// requireFullSession checks a callback response that issues full tokens: a
// redirect to the SPA root, live access and refresh tokens for the user, and
// an expired pending token.
func (p *providerSignIn) requireFullSession(t *testing.T, resp *http.Response, userID uuid.UUID) {
	t.Helper()
	if got := resp.Header.Get("Location"); got != p.rootLocation {
		t.Errorf("Location = %q, want %q", got, p.rootLocation)
	}
	access := liveCookieValue(resp, "access_token")
	if access == "" {
		t.Fatal("no access_token cookie")
	}
	claims, err := auth.ParseAccessToken(access, p.srv.jwtSecret(), nil)
	if err != nil {
		t.Fatalf("ParseAccessToken: %v", err)
	}
	if claims.UserID != userID {
		t.Errorf("access token user = %v, want %v", claims.UserID, userID)
	}
	if liveCookieValue(resp, "refresh_token") == "" {
		t.Error("no refresh_token cookie")
	}
	if liveCookieValue(resp, "mfa_pending_token") != "" {
		t.Error("full sign-in must not issue a pending token")
	}
	if !cookieExpired(resp, "mfa_pending_token", "/api/v1/auth") {
		t.Error("full sign-in must expire any mfa_pending_token cookie")
	}
}

// userSecurityEvents waits for the server's pending event writes, then returns
// the events of eventType recorded for userID.
func (p *providerSignIn) userSecurityEvents(t *testing.T, eventType string, userID uuid.UUID) []map[string]any {
	t.Helper()
	var events []map[string]any
	for _, e := range flushAndQueryEvents(t, p.srv.eventWriter, p.db, eventType) {
		if id, ok := e["user_id"].(*uuid.UUID); ok && id != nil && *id == userID {
			events = append(events, e)
		}
	}
	return events
}

// requireEventActor checks that a security event, as flushAndQueryEvents
// returns it, names user's email as its actor and the test client's address
// as its actor IP.
func requireEventActor(t *testing.T, e map[string]any, user *generated.User) {
	t.Helper()
	if email, _ := e["actor_email"].(*string); email == nil || *email != user.Email {
		t.Errorf("actor_email = %v, want %q", e["actor_email"], user.Email)
	}
	if ip, _ := e["actor_ip"].(*string); ip == nil || *ip != "127.0.0.1" {
		t.Errorf("actor_ip = %v, want 127.0.0.1", e["actor_ip"])
	}
}

// requireOneLoginSuccess checks that the user has exactly one login-success
// event, with pending as its "pending" details (nil when no steps remain).
func (p *providerSignIn) requireOneLoginSuccess(t *testing.T, user *generated.User, pending []string) {
	t.Helper()
	events := p.userSecurityEvents(t, secure.EventAuthLoginSuccess, user.ID)
	if len(events) != 1 {
		t.Fatalf("got %d %s events for the user, want 1", len(events), secure.EventAuthLoginSuccess)
	}
	e := events[0]
	requireEventActor(t, e, user)
	details, _ := e["details"].(map[string]any)
	got, hasPending := details["pending"]
	if pending == nil {
		if hasPending {
			t.Errorf("details.pending = %v, want none", got)
		}
		return
	}
	gotList, _ := got.([]any)
	var gotSteps []string
	for _, s := range gotList {
		step, _ := s.(string)
		gotSteps = append(gotSteps, step)
	}
	if !slices.Equal(gotSteps, pending) {
		t.Errorf("details.pending = %v, want %v", got, pending)
	}
}

// refreshTokenRows counts the user's rows in refresh_tokens.
func refreshTokenRows(t *testing.T, db *testutil.TestDB, userID uuid.UUID) int {
	t.Helper()
	var n int
	if err := db.Pool().QueryRow(context.Background(),
		"SELECT count(*) FROM refresh_tokens WHERE user_id = $1", userID).Scan(&n); err != nil {
		t.Fatalf("count refresh_tokens: %v", err)
	}
	return n
}

// requireBrowserSessionRows fails the test unless the user has want rows in
// browser_sessions; when names the step being checked.
func requireBrowserSessionRows(t *testing.T, db *testutil.TestDB, userID uuid.UUID, want int, when string) {
	t.Helper()
	var n int
	if err := db.Pool().QueryRow(context.Background(),
		"SELECT count(*) FROM browser_sessions WHERE user_id = $1", userID).Scan(&n); err != nil {
		t.Fatalf("count browser_sessions: %v", err)
	}
	if n != want {
		t.Errorf("browser_sessions rows %s = %d, want %d", when, n, want)
	}
}

func TestProviderSignIn_TOTPUserGetsPendingSession(t *testing.T) {
	t.Parallel()
	for _, fx := range providerSignInFixtures {
		t.Run(fx.name, func(t *testing.T) {
			t.Parallel()
			p := fx.setup(t)
			user := p.newLinkedUser(t, "totp-provider@example.com", "")
			enrollTOTP(t, context.Background(), p.srv, user.ID)

			resp := p.signIn(t, newSignInClient(t))
			defer resp.Body.Close() //nolint:errcheck,gosec // G104

			p.requirePendingSession(t, resp, user.ID, []string{"mfa_challenge"}, []string{"totp"})
			p.requireOneLoginSuccess(t, user, []string{"mfa_challenge"})
		})
	}
}

func TestProviderSignIn_NoStepsIssuesFullSession(t *testing.T) {
	t.Parallel()
	for _, fx := range providerSignInFixtures {
		t.Run(fx.name, func(t *testing.T) {
			t.Parallel()
			p := fx.setup(t)
			user := p.newLinkedUser(t, "plain-provider@example.com", "")

			resp := p.signIn(t, newSignInClient(t))
			defer resp.Body.Close() //nolint:errcheck,gosec // G104

			p.requireFullSession(t, resp, user.ID)
			if n := refreshTokenRows(t, p.db, user.ID); n != 1 {
				t.Errorf("refresh_tokens rows = %d, want 1", n)
			}
			requireBrowserSessionRows(t, p.db, user.ID, 1, "after the provider sign-in")
			requireSignInSession(t, context.Background(), p.db, p.srv.jwtSecret(),
				liveCookieValue(resp, "access_token"), liveCookieValue(resp, "refresh_token"), user.ID)
			p.requireOneLoginSuccess(t, user, nil)
		})
	}
}

// TestProviderSignIn_SignUpVerifiesEmail: GitHub and Google name only an address they have
// verified, so an account created through them needs no verification email. Single sign-on
// creates no account.
func TestProviderSignIn_SignUpVerifiesEmail(t *testing.T) {
	t.Parallel()
	for name, setup := range map[string]func(t *testing.T) *providerSignIn{"github": newGitHubSignIn, "google": newGoogleSignIn} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := setup(t)
			resp := p.signIn(t, newSignInClient(t))
			defer resp.Body.Close() //nolint:errcheck,gosec // G104
			session := []*http.Cookie{requestCookie("access_token", liveCookieValue(resp, "access_token"))}
			if !readEmailVerified(t, context.Background(), p.ts, session) {
				t.Error("email_verified = false after the sign-up, want true")
			}
		})
	}
}

func TestProviderSignIn_MFAMandateRequiresEnrollment(t *testing.T) {
	t.Parallel()
	for _, fx := range providerSignInFixtures {
		t.Run(fx.name, func(t *testing.T) {
			t.Parallel()
			p := fx.setup(t)
			ctx := context.Background()
			user := p.newLinkedUser(t, "mandated-provider@example.com", "")
			org, err := p.db.CreateOrg(ctx, "Mandated Org")
			if err != nil {
				t.Fatalf("CreateOrg: %v", err)
			}
			if err := p.db.CreateOrgMember(ctx, org.ID, user.ID, "member"); err != nil {
				t.Fatalf("CreateOrgMember: %v", err)
			}
			requireMFAForOrg(t, ctx, p.db, org.ID.String())

			resp := p.signIn(t, newSignInClient(t))
			defer resp.Body.Close() //nolint:errcheck,gosec // G104

			p.requirePendingSession(t, resp, user.ID, []string{"mfa_enrollment_required"}, nil)
			p.requireOneLoginSuccess(t, user, []string{"mfa_enrollment_required"})
		})
	}
}

func TestProviderSignIn_RememberedDeviceSkipsChallenge(t *testing.T) {
	t.Parallel()
	for _, fx := range providerSignInFixtures {
		t.Run(fx.name, func(t *testing.T) {
			t.Parallel()
			p := fx.setup(t)
			ctx := context.Background()
			user := p.newLinkedUser(t, "remembered-provider@example.com", "")
			enrollTOTP(t, ctx, p.srv, user.ID)
			setCookie, err := p.srv.issueRememberDeviceToken(ctx, user)
			if err != nil {
				t.Fatalf("issueRememberDeviceToken: %v", err)
			}
			deviceCookie, err := http.ParseSetCookie(setCookie)
			if err != nil {
				t.Fatalf("parse Set-Cookie %q: %v", setCookie, err)
			}

			resp := p.signIn(t, newSignInClient(t), requestCookie(deviceCookie.Name, deviceCookie.Value))
			defer resp.Body.Close() //nolint:errcheck,gosec // G104

			p.requireFullSession(t, resp, user.ID)
			p.requireOneLoginSuccess(t, user, nil)
			if n := len(p.userSecurityEvents(t, secure.EventMFARememberDeviceUsed, user.ID)); n != 1 {
				t.Errorf("got %d %s events for the user, want 1", n, secure.EventMFARememberDeviceUsed)
			}
		})
	}
}

// A browser that chose "remember this device" when it passed an MFA challenge
// after password sign-in sends the remember-device cookie to the provider
// callbacks too, because the cookie's path covers them. The cookie here comes
// from the server's response and is kept by a cookie jar, as a browser keeps
// it; the test never sets it.
func TestProviderSignIn_RememberDeviceCookieReachesCallback(t *testing.T) {
	t.Parallel()
	p := newGitHubSignIn(t)
	ctx := context.Background()

	email, password := "jar-remember@example.com", "test-password-1234"
	reg := doRegister(t, ctx, p.ts, email, password)
	userID := uuid.MustParse(reg.UserID)
	secret := enrollTOTP(t, ctx, p.srv, userID)
	if err := p.db.UpsertUserIdentity(ctx, userID, p.providerKey, p.providerUserID, email); err != nil {
		t.Fatalf("UpsertUserIdentity: %v", err)
	}
	browser := newSignInClient(t)

	// Password sign-in: the jar keeps the pending token.
	loginReq := authedRequest(t, ctx, http.MethodPost, p.ts.URL+"/api/v1/auth/login",
		fmt.Sprintf(`{"email":%q,"password":%q}`, email, password), nil)
	loginResp, err := browser.Do(loginReq) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	loginResp.Body.Close() //nolint:errcheck,gosec // G104
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("login: status = %d, want 200", loginResp.StatusCode)
	}

	// MFA verification with remember_device: the jar keeps mfa_device_token.
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatalf("generate TOTP: %v", err)
	}
	verifyReq := authedRequest(t, ctx, http.MethodPost, p.ts.URL+"/api/v1/auth/mfa/verify",
		fmt.Sprintf(`{"method":"totp","code":%q,"remember_device":true}`, code), nil)
	verifyResp, err := browser.Do(verifyReq) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	verifyResp.Body.Close() //nolint:errcheck,gosec // G104
	if verifyResp.StatusCode != http.StatusOK {
		t.Fatalf("verify: status = %d, want 200", verifyResp.StatusCode)
	}
	if liveCookieValue(verifyResp, "mfa_device_token") == "" {
		t.Fatal("verify with remember_device issued no mfa_device_token cookie")
	}

	// GitHub sign-in in the same browser: the callback receives the cookie
	// and skips the MFA challenge.
	resp := p.signIn(t, browser)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104

	p.requireFullSession(t, resp, userID)
	if n := len(p.userSecurityEvents(t, secure.EventMFARememberDeviceUsed, userID)); n != 1 {
		t.Errorf("got %d %s events for the user, want 1", n, secure.EventMFARememberDeviceUsed)
	}
}

func TestProviderSignIn_ForcedPasswordReset(t *testing.T) {
	t.Parallel()
	for _, fx := range providerSignInFixtures {
		t.Run(fx.name, func(t *testing.T) {
			t.Parallel()
			p := fx.setup(t)
			user := p.newLinkedUser(t, "reset-provider@example.com", dummyPasswordHash)
			if _, err := p.db.AdminForcePasswordReset(context.Background(), user.ID); err != nil {
				t.Fatalf("AdminForcePasswordReset: %v", err)
			}

			resp := p.signIn(t, newSignInClient(t))
			defer resp.Body.Close() //nolint:errcheck,gosec // G104

			p.requirePendingSession(t, resp, user.ID, []string{"password_reset"}, nil)
			p.requireOneLoginSuccess(t, user, []string{"password_reset"})
		})
	}
}

func TestProviderSignIn_DisabledAccountRefused(t *testing.T) {
	t.Parallel()
	for _, fx := range providerSignInFixtures {
		t.Run(fx.name, func(t *testing.T) {
			t.Parallel()
			p := fx.setup(t)
			user := p.newLinkedUser(t, "disabled-provider@example.com", "")
			if _, err := p.db.AdminDisableUser(context.Background(), user.ID); err != nil {
				t.Fatalf("AdminDisableUser: %v", err)
			}

			resp := p.signIn(t, newSignInClient(t))
			defer resp.Body.Close() //nolint:errcheck,gosec // G104

			if got := resp.Header.Get("Location"); got != p.disabledLocation {
				t.Errorf("Location = %q, want %q", got, p.disabledLocation)
			}
			for _, name := range []string{"access_token", "refresh_token", "mfa_pending_token"} {
				if liveCookieValue(resp, name) != "" {
					t.Errorf("disabled account got a live %s cookie", name)
				}
			}
			// A pending or enrollment cookie from an earlier sign-in in this
			// browser must not survive the refusal.
			if !cookieExpired(resp, "mfa_pending_token", "/api/v1/auth") {
				t.Error("refusal must expire mfa_pending_token at path /api/v1/auth")
			}
			if !cookieExpired(resp, "mfa_enroll_token", "/api/v1/auth/mfa") {
				t.Error("refusal must expire mfa_enroll_token at path /api/v1/auth/mfa")
			}
			if n := refreshTokenRows(t, p.db, user.ID); n != 0 {
				t.Errorf("refresh_tokens rows = %d, want 0", n)
			}

			failed := p.userSecurityEvents(t, secure.EventAuthLoginFailed, user.ID)
			if len(failed) != 1 {
				t.Fatalf("got %d %s events for the user, want 1", len(failed), secure.EventAuthLoginFailed)
			}
			e := failed[0]
			if e["severity"] != secure.SeverityWarning {
				t.Errorf("severity = %v, want %s", e["severity"], secure.SeverityWarning)
			}
			requireEventActor(t, e, user)
			details, _ := e["details"].(map[string]any)
			if details["reason"] != "account disabled" {
				t.Errorf("details.reason = %v, want %q", details["reason"], "account disabled")
			}
			if n := len(p.userSecurityEvents(t, secure.EventAuthLoginSuccess, user.ID)); n != 0 {
				t.Errorf("got %d %s events for the user, want 0", n, secure.EventAuthLoginSuccess)
			}
		})
	}
}
