// ABOUTME: Tests for linking a signed-in member's account to an identity at their org's SSO provider.
// ABOUTME: Covers how a link starts, the confirmation it asks for, and which callbacks the server accepts.
package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"golang.org/x/time/rate"

	"github.com/scarson/cvert-ops/internal/auth"
	"github.com/scarson/cvert-ops/internal/testutil"
)

const linkTestPassword = "test-password-1234" //nolint:gosec // G101: test account

// linkFixture is an org with an SSO connection and a member who has a password and a session.
type linkFixture struct {
	db       *testutil.TestDB
	srv      *Server
	ts       *httptest.Server
	mock     *testutil.MockOIDC
	orgID    string
	connID   string
	memberID uuid.UUID
	member   *http.Cookie // the member's access token
}

const linkMemberEmail = "link-member@example.com"

func newLinkFixture(t *testing.T) *linkFixture {
	t.Helper()
	ctx := context.Background()
	db := testutil.NewTestDB(t)
	mock := testutil.NewMockOIDC(t, testutil.WithSharedKey())
	srv, ts := newOIDCTestServer(t, db, mock)
	// One test sends more password and callback requests than the limit per address allows.
	srv.rateLimiter = newIPRateLimiter(rate.Inf, 1, time.Minute)
	orgID, connID := setupOIDCConnection(t, db, srv, ts, mock, "link-owner@example.com", nil, true)
	reg := doRegister(t, ctx, ts, linkMemberEmail, linkTestPassword)
	memberID := mustParseUUID(t, reg.UserID)
	if err := db.CreateOrgMember(ctx, mustParseUUID(t, orgID), memberID, "member"); err != nil {
		t.Fatalf("CreateOrgMember: %v", err)
	}
	f := &linkFixture{db: db, srv: srv, ts: ts, mock: mock, orgID: orgID, connID: connID, memberID: memberID}
	f.member = f.signIn(t, linkMemberEmail)
	return f
}

// signIn signs the user in with the password and returns the access token cookie.
func (f *linkFixture) signIn(t *testing.T, email string) *http.Cookie {
	t.Helper()
	resp := doLogin(t, context.Background(), f.ts, email, linkTestPassword)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	token := cookieValue(resp, "access_token")
	if token == "" {
		t.Fatalf("sign in as %s = %d without an access token", email, resp.StatusCode)
	}
	return requestCookie("access_token", token)
}

// startBody is the request body of a link start for the connection's issuer.
func (f *linkFixture) startBody(password string) string {
	if password == "" {
		return fmt.Sprintf(`{"issuer_url":%q}`, f.mock.Server.URL)
	}
	return fmt.Sprintf(`{"issuer_url":%q,"current_password":%q}`, f.mock.Server.URL, password)
}

// start starts a link as the member and has the provider issue its nonce.
func (f *linkFixture) start(t *testing.T) linkFlow {
	t.Helper()
	flow := doLinkInit(t, context.Background(), f.ts, f.orgID, f.member.Value)
	f.mock.SetNonce(flow.nonce)
	return flow
}

// requireNoLink checks that no identity of the connection is linked to anyone.
func (f *linkFixture) requireNoLink(t *testing.T) {
	t.Helper()
	if links := identityLinks(t, context.Background(), f.db, "oidc:"+f.connID); len(links) != 0 {
		t.Errorf("links of the connection = %v, want none", links)
	}
}

// requireNotStarted checks a refused link start: the status, the problem type, and that the
// answer names no provider address and sets no flow cookie.
func requireNotStarted(t *testing.T, answer linkAnswer, wantStatus int, wantType string) {
	t.Helper()
	if answer.status != wantStatus {
		t.Errorf("link start = %d %s, want %d", answer.status, answer.body, wantStatus)
	}
	if problemType, _, _ := problemOf(t, answer.body); problemType != wantType {
		t.Errorf("problem type = %q, want %q", problemType, wantType)
	}
	if strings.Contains(string(answer.body), "authorization_url") || answer.cookie("sso_link_flow") != "" {
		t.Errorf("a refused link start began a link: %s", answer.body)
	}
}

// TestSSOLink_OpeningAnAddressStartsNothing sends what a link or a form on another site makes
// the member's browser send: the access cookie without the CSRF header. The GET only describes
// the connection, and the POST is refused.
func TestSSOLink_OpeningAnAddressStartsNothing(t *testing.T) {
	t.Parallel()
	f := newLinkFixture(t)
	f.ts.Client().CheckRedirect = noRedirect
	path := f.ts.URL + "/api/v1/orgs/" + f.orgID + "/sso/link"
	for _, tc := range []struct {
		method, contentType string
		want                int
	}{
		{http.MethodGet, "", http.StatusOK},
		{http.MethodPost, "application/json", http.StatusForbidden},
		{http.MethodPost, "text/plain", http.StatusForbidden},
		{http.MethodPost, "application/x-www-form-urlencoded", http.StatusForbidden},
	} {
		var body io.Reader
		if tc.method == http.MethodPost {
			body = strings.NewReader(f.startBody(linkTestPassword))
		}
		req, err := http.NewRequestWithContext(t.Context(), tc.method, path, body)
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		req.Header.Set("Content-Type", tc.contentType)
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		req.AddCookie(f.member)
		resp, err := f.ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
		if err != nil {
			t.Fatalf("%s: %v", tc.method, err)
		}
		resp.Body.Close() //nolint:errcheck,gosec // G104
		if resp.StatusCode != tc.want {
			t.Errorf("%s %s = %d, want %d", tc.method, tc.contentType, resp.StatusCode, tc.want)
		}
		if location, set := resp.Header.Get("Location"), resp.Header.Values("Set-Cookie"); location != "" || len(set) != 0 {
			t.Errorf("%s %s redirects to %q and sets %v, want neither", tc.method, tc.contentType, location, set)
		}
	}
}

// TestSSOLink_PageData covers what the member is shown: the org, the connection, its issuer
// and the member's own links to it, and nobody else's.
func TestSSOLink_PageData(t *testing.T) {
	t.Parallel()
	f := newLinkFixture(t)
	ctx := context.Background()
	other := f.db.MustCreateUser(t, ctx, "someone-else@example.com", "Else", "", 0)
	if err := f.db.UpsertUserIdentity(ctx, other.ID, "oidc:"+f.connID, "else-subject", "else@idp.example.com"); err != nil {
		t.Fatalf("UpsertUserIdentity: %v", err)
	}
	type pageData struct {
		OrgName     string `json:"org_name"`
		DisplayName string `json:"display_name"`
		IssuerURL   string `json:"issuer_url"`
		Enabled     bool   `json:"enabled"`
		Links       []struct {
			Email    string    `json:"email"`
			LinkedAt time.Time `json:"linked_at"`
		} `json:"links"`
	}
	read := func() pageData {
		t.Helper()
		resp := doSessionRequest(t, ctx, f.ts, http.MethodGet, "/api/v1/orgs/"+f.orgID+"/sso/link", "", []*http.Cookie{f.member})
		defer resp.Body.Close() //nolint:errcheck,gosec // G104
		var data pageData
		if err := json.NewDecoder(resp.Body).Decode(&data); err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("page data = %d (%v), want 200", resp.StatusCode, err)
		}
		return data
	}
	before := read()
	if before.OrgName != "link-owner's Organization" || before.DisplayName != "Mock IdP" || before.IssuerURL != f.mock.Server.URL || !before.Enabled {
		t.Errorf("page data = %+v", before)
	}
	if before.Links == nil || len(before.Links) != 0 {
		t.Errorf("links before linking = %v, want an empty list", before.Links)
	}

	flow := f.start(t)
	resp := doLinkCallback(t, ctx, f.ts, f.orgID, flow.state, flow.cookie, f.member)
	requireLinkOutcome(t, resp, f.orgID, "linked")
	if links := identityLinks(t, ctx, f.db, "oidc:"+f.connID); links[f.mock.Sub] != f.memberID {
		t.Errorf("links = %v, want %s for the member", links, f.mock.Sub)
	}
	after := read()
	if len(after.Links) != 1 || after.Links[0].Email != f.mock.Email || time.Since(after.Links[0].LinkedAt) > time.Hour {
		t.Errorf("links after linking = %+v, want the member's own", after.Links)
	}
}

// TestSSOLink_StartAsksForThePassword covers an account that has a password. A wrong one
// counts as a failed sign-in, as everywhere else.
func TestSSOLink_StartAsksForThePassword(t *testing.T) {
	t.Parallel()
	f := newLinkFixture(t)
	ctx := context.Background()
	start := func(body string) linkAnswer { return postLinkStart(t, ctx, f.ts, f.orgID, body, f.member) }

	requireNotStarted(t, start(f.startBody("")), http.StatusUnprocessableEntity, "")
	requireNotStarted(t, start(fmt.Sprintf(`{"issuer_url":%q,"current_password":""}`, f.mock.Server.URL)), http.StatusUnprocessableEntity, "")
	requireNotStarted(t, start(f.startBody(strings.Repeat("p", 1025))), http.StatusUnprocessableEntity, "")
	requireNotStarted(t, start(f.startBody("not-the-password")), http.StatusUnauthorized, problemTypeInvalidPassword)
	if n := failedLoginCount(t, ctx, f.db, linkMemberEmail); n != 1 {
		t.Errorf("failed_login_count = %d, want 1", n)
	}
	limiter := f.srv.rateLimiter
	f.srv.rateLimiter = newIPRateLimiter(rate.Every(time.Hour), 0, time.Minute)
	limited := start(f.startBody(linkTestPassword))
	requireNotStarted(t, limited, http.StatusTooManyRequests, "")
	if got := limited.header.Get("Retry-After"); got != "60" {
		t.Errorf("Retry-After = %q, want 60", got)
	}
	f.srv.rateLimiter = limiter

	resp := start(f.startBody(linkTestPassword))
	linkFlowOf(t, resp)
	for _, c := range resp.cookies() {
		if c.Name == "sso_link_flow" && (!c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.MaxAge != 300 || c.Path != linkCallbackPath(f.orgID)) {
			t.Errorf("flow cookie = %+v, want HttpOnly, SameSite=Lax, 5 minutes, sent to the callback only", c)
		}
	}
}

// TestSSOLink_StartWithoutPasswordNeedsRecentSignIn covers both sides of the 10 minutes for an
// account that has no password.
func TestSSOLink_StartWithoutPasswordNeedsRecentSignIn(t *testing.T) {
	t.Parallel()
	f := newLinkFixture(t)
	ctx := context.Background()
	user, sessionID, cookies := signedInWithoutPassword(t, ctx, f.srv, f.db, "no-password@example.com")
	if err := f.db.CreateOrgMember(ctx, mustParseUUID(t, f.orgID), user.ID, "member"); err != nil {
		t.Fatalf("CreateOrgMember: %v", err)
	}
	setSessionAge(t, ctx, f.db, sessionID, 10*time.Minute+time.Second)
	for _, password := range []string{"", linkTestPassword} {
		requireNotStarted(t, postLinkStart(t, ctx, f.ts, f.orgID, f.startBody(password), cookies...), http.StatusForbidden, problemTypeRecentSignInRequired)
	}
	setSessionAge(t, ctx, f.db, sessionID, 9*time.Minute)
	resp := postLinkStart(t, ctx, f.ts, f.orgID, f.startBody(""), cookies...)
	flow := linkFlowOf(t, resp)
	f.mock.SetNonce(flow.nonce)
	done := doLinkCallback(t, ctx, f.ts, f.orgID, flow.state, append(cookies, flow.cookie)...)
	requireLinkOutcome(t, done, f.orgID, "linked")
}

// TestSSOLink_StartNeedsTheIssuerShown refuses a start that names no issuer or another one than
// the connection has, such as one the owner has changed since the member read the page.
func TestSSOLink_StartNeedsTheIssuerShown(t *testing.T) {
	t.Parallel()
	f := newLinkFixture(t)
	ctx := context.Background()
	for body, want := range map[string]int{
		`{"current_password":"` + linkTestPassword + `"}`:                                           http.StatusUnprocessableEntity,
		`{"issuer_url":"https://idp.example.com","current_password":"` + linkTestPassword + `"}`:    http.StatusConflict,
		`{"issuer_url":"` + f.mock.Server.URL + `/","current_password":"` + linkTestPassword + `"}`: http.StatusConflict,
	} {
		requireNotStarted(t, postLinkStart(t, ctx, f.ts, f.orgID, body, f.member), want, "")
	}
}

// TestSSOLink_RefusesAPIKeys gives the org's owner, who has a password, a key of each role.
func TestSSOLink_RefusesAPIKeys(t *testing.T) {
	t.Parallel()
	f := newLinkFixture(t)
	ctx := context.Background()
	for _, role := range []string{"member", "admin", "owner"} {
		raw, hash, err := auth.GenerateAPIKey()
		if err != nil {
			t.Fatalf("GenerateAPIKey: %v", err)
		}
		if _, err := f.db.CreateAPIKey(ctx, mustParseUUID(t, f.orgID), f.memberID, hash, role, role, "full", sql.NullTime{}); err != nil {
			t.Fatalf("CreateAPIKey: %v", err)
		}
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			req := authedRequest(t, ctx, method, f.ts.URL+"/api/v1/orgs/"+f.orgID+"/sso/link", f.startBody(linkTestPassword), nil)
			req.Header.Set("Authorization", "Bearer "+raw)
			resp, err := f.ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
			if err != nil {
				t.Fatalf("%s: %v", method, err)
			}
			requireNotStarted(t, readLinkAnswer(t, resp), http.StatusForbidden, "")
			resp.Body.Close() //nolint:errcheck,gosec // G104
		}
	}
}

// TestSSOLink_NeedsAMemberOfTheOrg has a viewer, a deactivated member and the owner of another
// org read the page data and start a link. The refusals tell them nothing about the connection.
func TestSSOLink_NeedsAMemberOfTheOrg(t *testing.T) {
	t.Parallel()
	f := newLinkFixture(t)
	ctx := context.Background()
	orgID := mustParseUUID(t, f.orgID)
	newUser := func(email string) uuid.UUID {
		t.Helper()
		return mustParseUUID(t, doRegister(t, ctx, f.ts, email, linkTestPassword).UserID)
	}
	if err := f.db.CreateOrgMember(ctx, orgID, newUser("viewer@example.com"), "viewer"); err != nil {
		t.Fatalf("CreateOrgMember: %v", err)
	}
	deactivated := newUser("deactivated@example.com")
	if err := f.db.CreateOrgMember(ctx, orgID, deactivated, "member"); err != nil {
		t.Fatalf("CreateOrgMember: %v", err)
	}
	if err := f.db.DeactivateOrgMember(ctx, orgID, deactivated); err != nil {
		t.Fatalf("DeactivateOrgMember: %v", err)
	}
	if _, err := f.db.CreateOrgWithOwner(ctx, "Another Org", newUser("stranger@example.com")); err != nil {
		t.Fatalf("CreateOrgWithOwner: %v", err)
	}
	for _, email := range []string{"viewer@example.com", "deactivated@example.com", "stranger@example.com"} {
		session := f.signIn(t, email)
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			resp := doSessionRequest(t, ctx, f.ts, method, "/api/v1/orgs/"+f.orgID+"/sso/link", f.startBody(linkTestPassword), []*http.Cookie{session})
			answer := readLinkAnswer(t, resp)
			resp.Body.Close() //nolint:errcheck,gosec // G104
			requireNotStarted(t, answer, http.StatusForbidden, "")
			for _, secret := range []string{f.mock.Server.URL, "Mock IdP", "Organization"} {
				if strings.Contains(string(answer.body), secret) {
					t.Errorf("%s as %s tells %q: %s", method, email, secret, answer.body)
				}
			}
		}
	}
}

// TestSSOLink_CallbackNeedsAFlowOfThisSession covers callbacks that no link of the caller's
// own session leads to. Each has a valid code and ID token, and none links anything.
func TestSSOLink_CallbackNeedsAFlowOfThisSession(t *testing.T) {
	t.Parallel()
	f := newLinkFixture(t)
	ctx := context.Background()
	owner := f.signIn(t, "link-owner@example.com")
	otherSession := f.signIn(t, linkMemberEmail)

	t.Run("no flow", func(t *testing.T) {
		flow := f.start(t)
		resp := doLinkCallback(t, ctx, f.ts, f.orgID, flow.state, f.member)
		requireBrowserErrorPage(t, f.srv, resp.status, resp.header, string(resp.body), http.StatusBadRequest,
			"no link was started in this browser, or it ran out: open the link page and start again", "/settings/account")
	})
	t.Run("a sign-in's state", func(t *testing.T) {
		login, err := http.NewRequestWithContext(ctx, http.MethodGet, f.ts.URL+"/api/v1/auth/oidc/"+f.connID+"/login", nil)
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		f.ts.Client().CheckRedirect = noRedirect
		started, err := f.ts.Client().Do(login) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
		if err != nil {
			t.Fatalf("sign-in start: %v", err)
		}
		defer started.Body.Close() //nolint:errcheck,gosec // G104
		state, nonce := cookieValue(started, "oauth_state"), cookieValue(started, "oidc_nonce")
		if state == "" || nonce == "" {
			t.Fatalf("sign-in start = %d without state and nonce", started.StatusCode)
		}
		f.mock.SetNonce(nonce)
		resp := doLinkCallback(t, ctx, f.ts, f.orgID, state, requestCookie("oauth_state", state), requestCookie("oidc_nonce", nonce), f.member)
		if resp.status != http.StatusBadRequest {
			t.Errorf("callback = %d, want 400", resp.status)
		}
	})
	t.Run("another flow's state", func(t *testing.T) {
		first, second := f.start(t), f.start(t)
		resp := doLinkCallback(t, ctx, f.ts, f.orgID, first.state, second.cookie, f.member)
		if resp.status != http.StatusBadRequest {
			t.Errorf("callback = %d, want 400", resp.status)
		}
	})
	t.Run("no state", func(t *testing.T) {
		flow := f.start(t)
		resp := doLinkCallback(t, ctx, f.ts, f.orgID, "", flow.cookie, f.member)
		if resp.status != http.StatusBadRequest {
			t.Errorf("callback = %d, want 400", resp.status)
		}
	})
	t.Run("another flow's nonce", func(t *testing.T) {
		flow := f.start(t)
		f.mock.SetNonce("another-nonce")
		resp := doLinkCallback(t, ctx, f.ts, f.orgID, flow.state, flow.cookie, f.member)
		if resp.status != http.StatusBadRequest {
			t.Errorf("callback = %d, want 400", resp.status)
		}
	})
	t.Run("another user", func(t *testing.T) {
		flow := f.start(t)
		resp := doLinkCallback(t, ctx, f.ts, f.orgID, flow.state, flow.cookie, owner)
		requireLinkOutcome(t, resp, f.orgID, "session")
	})
	t.Run("another user, with tokens that name no session", func(t *testing.T) {
		tokenOf := func(id uuid.UUID) string {
			user, err := f.db.GetUserByID(ctx, id)
			if err != nil || user == nil {
				t.Fatalf("GetUserByID: %v", err)
			}
			return currentAccessToken(t, f.srv, user)
		}
		orgOwner, err := f.db.GetUserByEmail(ctx, "link-owner@example.com")
		if err != nil || orgOwner == nil {
			t.Fatalf("GetUserByEmail: %v", err)
		}
		flow := doLinkInit(t, ctx, f.ts, f.orgID, tokenOf(f.memberID))
		f.mock.SetNonce(flow.nonce)
		resp := doLinkCallback(t, ctx, f.ts, f.orgID, flow.state, flow.cookie, requestCookie("access_token", tokenOf(orgOwner.ID)))
		requireLinkOutcome(t, resp, f.orgID, "session")
	})
	t.Run("another session of the user", func(t *testing.T) {
		flow := f.start(t)
		resp := doLinkCallback(t, ctx, f.ts, f.orgID, flow.state, flow.cookie, otherSession)
		requireLinkOutcome(t, resp, f.orgID, "session")
	})
	t.Run("a flow that ran out", func(t *testing.T) {
		flow := f.start(t)
		claims := jwt.MapClaims{}
		key := func(*jwt.Token) (any, error) { return f.srv.jwtSecret(), nil }
		if _, err := jwt.ParseWithClaims(flow.cookie.Value, claims, key, jwt.WithValidMethods([]string{"HS256"})); err != nil {
			t.Fatalf("parse the flow: %v", err)
		}
		expiry, err := claims.GetExpirationTime()
		if err != nil || time.Until(expiry.Time) > 5*time.Minute {
			t.Fatalf("the flow ends at %v (%v), want within 5 minutes", expiry, err)
		}
		signed := func(expiresIn time.Duration) *http.Cookie {
			claims["exp"] = time.Now().Add(expiresIn).Unix()
			token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(f.srv.jwtSecret())
			if err != nil {
				t.Fatalf("sign the flow: %v", err)
			}
			return requestCookie("sso_link_flow", token)
		}
		resp := doLinkCallback(t, ctx, f.ts, f.orgID, flow.state, signed(-2*time.Second), f.member)
		if resp.status != http.StatusBadRequest {
			t.Errorf("callback = %d, want 400", resp.status)
		}
	})
	t.Run("an access token as the flow", func(t *testing.T) {
		resp := doLinkCallback(t, ctx, f.ts, f.orgID, "", requestCookie("sso_link_flow", f.member.Value), f.member)
		if resp.status != http.StatusBadRequest {
			t.Errorf("callback = %d, want 400", resp.status)
		}
	})
	t.Run("the sign-in callback", func(t *testing.T) {
		flow := f.start(t)
		req := authedRequest(t, ctx, http.MethodGet, f.ts.URL+signInCallbackPath(f.orgID)+"?code=mock-code&state="+url.QueryEscape(flow.state), "",
			[]*http.Cookie{flow.cookie, f.member})
		resp, err := f.ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
		if err != nil {
			t.Fatalf("sign-in callback: %v", err)
		}
		defer resp.Body.Close() //nolint:errcheck,gosec // G104
		if resp.StatusCode != http.StatusBadRequest || cookieValue(resp, "access_token") != "" {
			t.Errorf("sign-in callback = %d, want 400 and no session", resp.StatusCode)
		}
	})
	t.Run("a session that a password change ended", func(t *testing.T) {
		flow := f.start(t)
		if _, err := f.db.DB().ExecContext(ctx, `UPDATE users SET token_version = token_version + 1 WHERE id = $1`, f.memberID); err != nil {
			t.Fatalf("raise the token version: %v", err)
		}
		resp := doLinkCallback(t, ctx, f.ts, f.orgID, flow.state, flow.cookie, f.member)
		requireLinkOutcome(t, resp, f.orgID, "session")
	})
	f.requireNoLink(t)
}

// TestSSOLink_CallbackEndsTheFlow has a browser follow a link through and then open the same
// callback address again. The first callback, whether it links or not, takes the flow away.
func TestSSOLink_CallbackEndsTheFlow(t *testing.T) {
	t.Parallel()
	for _, outcome := range []string{"linked", "refused"} {
		t.Run(outcome, func(t *testing.T) {
			t.Parallel()
			f := newLinkFixture(t)
			jar, err := cookiejar.New(nil)
			if err != nil {
				t.Fatalf("cookie jar: %v", err)
			}
			site, err := url.Parse(f.ts.URL)
			if err != nil {
				t.Fatalf("parse server URL: %v", err)
			}
			jar.SetCookies(site, []*http.Cookie{requestCookie("access_token", f.member.Value)})
			browser := &http.Client{Transport: f.ts.Client().Transport, Jar: jar, CheckRedirect: noRedirect}
			send := func(method, path, body string) linkAnswer {
				t.Helper()
				resp, err := browser.Do(authedRequest(t, context.Background(), method, f.ts.URL+path, body, nil)) //nolint:gosec // G704: httptest URL
				if err != nil {
					t.Fatalf("%s %s: %v", method, path, err)
				}
				defer resp.Body.Close() //nolint:errcheck // read in full
				return readLinkAnswer(t, resp)
			}
			flow := linkFlowOf(t, send(http.MethodPost, "/api/v1/orgs/"+f.orgID+"/sso/link", f.startBody(linkTestPassword)))
			f.mock.SetNonce(flow.nonce)
			callback := linkCallbackPath(f.orgID) + "?code=mock-code&state=" + url.QueryEscape(flow.state)
			if outcome == "linked" {
				requireLinkOutcome(t, send(http.MethodGet, callback, ""), f.orgID, "linked")
			} else if resp := send(http.MethodGet, callback+"0", ""); resp.status != http.StatusBadRequest {
				t.Fatalf("callback with another state = %d, want 400", resp.status)
			}
			if _, err := f.db.DB().ExecContext(context.Background(), `DELETE FROM user_identities`); err != nil {
				t.Fatalf("remove the link: %v", err)
			}
			if resp := send(http.MethodGet, callback, ""); resp.status != http.StatusBadRequest {
				t.Errorf("second callback = %d, want 400", resp.status)
			}
			f.requireNoLink(t)
		})
	}
}

// TestOIDCCallbacks_NoCode has the provider send the browser back without a code, as it does
// when the person cancels there. The mock's token endpoint would give an ID token all the same.
func TestOIDCCallbacks_NoCode(t *testing.T) {
	t.Parallel()
	f := newLinkFixture(t)
	ctx := context.Background()
	const message = "the identity provider sent no confirmation: the request was cancelled or refused there"
	callback := func(address string, cookies ...*http.Cookie) linkAnswer {
		t.Helper()
		f.ts.Client().CheckRedirect = noRedirect
		resp, err := f.ts.Client().Do(authedRequest(t, ctx, http.MethodGet, f.ts.URL+address, "", cookies)) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
		if err != nil {
			t.Fatalf("GET %s: %v", address, err)
		}
		defer resp.Body.Close() //nolint:errcheck // read in full
		return readLinkAnswer(t, resp)
	}

	flow := f.start(t)
	link := callback(linkCallbackPath(f.orgID)+"?error=access_denied&state="+url.QueryEscape(flow.state), flow.cookie, f.member)
	requireBrowserErrorPage(t, f.srv, link.status, link.header, string(link.body), http.StatusBadRequest, message, "/settings/account")

	started := callback("/api/v1/auth/oidc/" + f.connID + "/login")
	state := started.cookie("oauth_state")
	f.mock.SetNonce(started.cookie("oidc_nonce"))
	signIn := callback(signInCallbackPath(f.orgID)+"?error=access_denied&state="+url.QueryEscape(state),
		requestCookie("oauth_state", state), requestCookie("oidc_nonce", started.cookie("oidc_nonce")))
	requireBrowserErrorPage(t, f.srv, signIn.status, signIn.header, string(signIn.body), http.StatusBadRequest, message, "/login")

	f.requireNoLink(t)
}

// TestSSOLink_ConnectionChangedSinceTheStart changes the connection between the start and the
// callback. The member agreed to the issuer the page named, so no other one is asked.
func TestSSOLink_ConnectionChangedSinceTheStart(t *testing.T) {
	t.Parallel()
	f := newLinkFixture(t)
	ctx := context.Background()
	owner := f.signIn(t, "link-owner@example.com")
	patch := func(body string) {
		t.Helper()
		resp := doPatchSSO(t, ctx, f.ts, owner.Value, f.orgID, body)
		defer resp.Body.Close() //nolint:errcheck,gosec // G104
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("PATCH %s = %d, want 200", body, resp.StatusCode)
		}
	}

	flow := f.start(t)
	patch(`{"enabled":false}`)
	disabled := doLinkCallback(t, ctx, f.ts, f.orgID, flow.state, flow.cookie, f.member)
	if disabled.status != http.StatusForbidden {
		t.Errorf("callback of a disabled connection = %d, want 403", disabled.status)
	}

	patch(`{"enabled":true}`)
	flow = f.start(t)
	asked := make(chan string, 10)
	elsewhere := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { asked <- r.URL.Path }))
	t.Cleanup(elsewhere.Close)
	if _, err := f.db.DB().ExecContext(ctx, `UPDATE sso_connections SET issuer_url = $1`, elsewhere.URL); err != nil {
		t.Fatalf("change the issuer: %v", err)
	}
	changed := doLinkCallback(t, ctx, f.ts, f.orgID, flow.state, flow.cookie, f.member)
	requireLinkOutcome(t, changed, f.orgID, "changed")
	if len(asked) != 0 {
		t.Errorf("the other issuer was asked for %s", <-asked)
	}
	f.requireNoLink(t)
}

// TestSSOLink_MembershipChangedSinceTheStart changes what the org lets the member do while the
// member is at the provider. Whoever could not start the link then does not finish it either.
func TestSSOLink_MembershipChangedSinceTheStart(t *testing.T) {
	t.Parallel()
	f := newLinkFixture(t)
	ctx := context.Background()
	orgID := mustParseUUID(t, f.orgID)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := f.db.DB().ExecContext(ctx, query, args...); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
	}
	for _, tc := range []struct{ name, change, undo string }{
		{"deactivated", `UPDATE org_members SET deactivated_at = now() WHERE org_id = $1 AND user_id = $2`,
			`UPDATE org_members SET deactivated_at = NULL WHERE org_id = $1 AND user_id = $2`},
		{"viewer", `UPDATE org_members SET role = 'viewer' WHERE org_id = $1 AND user_id = $2`,
			`UPDATE org_members SET role = 'member' WHERE org_id = $1 AND user_id = $2`},
		{"org suspended", `UPDATE organizations SET suspended_at = now() WHERE id = $1 AND $2::uuid IS NOT NULL`,
			`UPDATE organizations SET suspended_at = NULL WHERE id = $1 AND $2::uuid IS NOT NULL`},
		{"removed", `DELETE FROM org_members WHERE org_id = $1 AND user_id = $2`,
			`INSERT INTO org_members (org_id, user_id, role) VALUES ($1, $2, 'member')`},
	} {
		flow := f.start(t)
		exec(tc.change, orgID, f.memberID)
		resp := doLinkCallback(t, ctx, f.ts, f.orgID, flow.state, flow.cookie, f.member)
		requireBrowserErrorPage(t, f.srv, resp.status, resp.header, string(resp.body), http.StatusForbidden,
			"your membership in this organization no longer lets you link an identity", "/settings/account")
		f.requireNoLink(t)
		exec(tc.undo, orgID, f.memberID)
	}

	flow := f.start(t)
	requireLinkOutcome(t, doLinkCallback(t, ctx, f.ts, f.orgID, flow.state, flow.cookie, f.member), f.orgID, "linked")
}

// TestSSOLink_ConnectionMadeAgain deletes the connection while the member is at the provider and
// creates one with the same settings. The link was agreed for the deleted one.
func TestSSOLink_ConnectionMadeAgain(t *testing.T) {
	t.Parallel()
	f := newLinkFixture(t)
	ctx := context.Background()
	orgID := mustParseUUID(t, f.orgID)
	flow := f.start(t)
	conn, err := f.db.GetSSOConnection(ctx, orgID)
	if err != nil || conn == nil {
		t.Fatalf("GetSSOConnection = %v (%v)", conn, err)
	}
	if _, err := f.db.DeleteSSOConnection(ctx, orgID); err != nil {
		t.Fatalf("DeleteSSOConnection: %v", err)
	}
	again, err := f.db.CreateSSOConnection(ctx, orgID, conn.DisplayName, conn.IssuerUrl, conn.ClientID, conn.ClientSecretEnc, conn.Scopes, true)
	if err != nil {
		t.Fatalf("CreateSSOConnection: %v", err)
	}
	if resp := doLinkCallback(t, ctx, f.ts, f.orgID, flow.state, flow.cookie, f.member); resp.status != http.StatusNotFound {
		t.Errorf("callback = %d %s, want 404", resp.status, resp.body)
	}
	f.requireNoLink(t)
	if links := identityLinks(t, ctx, f.db, "oidc:"+again.ID.String()); len(links) != 0 {
		t.Errorf("links of the connection made again = %v, want none", links)
	}
}

// TestSSOLink_AuthorizationURLIsAWebAddress has the provider name an authorization endpoint
// that is a script. The web app sends the member to the address it is given, so the server
// gives none.
func TestSSOLink_AuthorizationURLIsAWebAddress(t *testing.T) {
	t.Parallel()
	f := newLinkFixture(t)
	ctx := context.Background()
	var issuer string
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"issuer": issuer, "authorization_endpoint": "javascript:alert(1)//", "token_endpoint": issuer + "/token",
			"jwks_uri": issuer + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"},
		})
	}))
	t.Cleanup(provider.Close)
	issuer = provider.URL
	srv, ts := newOIDCTestServer(t, f.db, f.mock, &testutil.MockOIDC{Server: provider})
	srv.cfg.JWTSecret = f.srv.cfg.JWTSecret
	if _, err := f.db.DB().ExecContext(ctx, `UPDATE sso_connections SET issuer_url = $1`, issuer); err != nil {
		t.Fatalf("change the issuer: %v", err)
	}
	resp := postLinkStart(t, ctx, ts, f.orgID, fmt.Sprintf(`{"issuer_url":%q,"current_password":%q}`, issuer, linkTestPassword), f.member)
	requireNotStarted(t, resp, http.StatusInternalServerError, "")
}
