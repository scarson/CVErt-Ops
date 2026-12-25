// ABOUTME: Tests of what an org's SSO callbacks accept: its own flows, its provider's answers and its active members.
// ABOUTME: Also covers which sign-in each provider's callback finishes, and starts side by side in one browser.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"golang.org/x/time/rate"

	"github.com/scarson/cvert-ops/internal/testutil"
)

const (
	gitHubCallback = "/api/v1/auth/oauth/github/callback"
	googleCallback = "/api/v1/auth/oauth/google/callback"
)

// callbackOrg is an org with an SSO connection and a provider of its own.
type callbackOrg struct {
	id, connID string
	mock       *testutil.MockOIDC
	tokenCalls *tokenCalls
}

// tokenCalls counts the requests to a provider's token endpoint and keeps the redirect_uri of the
// last one, which RFC 6749 §4.1.3 has a provider compare with that of the authorization request.
type tokenCalls struct {
	atomic.Int32
	redirectURI atomic.Value
}

// callbackFixture is a server with GitHub and Google sign-in and two orgs with an SSO connection
// each. One user, member, is linked at every provider and a member of both orgs.
type callbackFixture struct {
	db     *testutil.TestDB
	srv    *Server
	ts     *httptest.Server
	google *testutil.MockOIDC
	orgs   [2]callbackOrg
	member uuid.UUID
}

const callbackMemberEmail = "callback-member@example.com"

// countTokenCalls puts a proxy that records requests in front of the mock's token endpoint.
func countTokenCalls(t *testing.T, mock *testutil.MockOIDC) (proxy *testutil.MockOIDC, calls *tokenCalls) {
	t.Helper()
	target, err := url.Parse(mock.Server.URL)
	if err != nil {
		t.Fatalf("parse provider URL: %v", err)
	}
	calls = &tokenCalls{} //nolint:exhaustruct // zero values
	toMock := &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) { r.SetURL(target) }}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		form, _ := url.ParseQuery(string(body))
		calls.redirectURI.Store(form.Get("redirect_uri"))
		toMock.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	mock.SetTokenEndpoint(server.URL + "/token")
	return &testutil.MockOIDC{Server: server}, calls
}

// newCallbackFixture sets the fixture up. opts apply to the provider of the first org.
func newCallbackFixture(t *testing.T, opts ...testutil.MockOIDCOption) *callbackFixture {
	t.Helper()
	ctx := context.Background()
	f := &callbackFixture{db: testutil.NewTestDB(t), google: testutil.NewMockGoogle(t)}
	listed := make([]*testutil.MockOIDC, 0, 4)
	for i := range f.orgs {
		mockOpts := []testutil.MockOIDCOption{testutil.WithSharedKey()}
		if i == 0 {
			mockOpts = append(mockOpts, opts...)
		}
		mock := testutil.NewMockOIDC(t, mockOpts...)
		proxy, calls := countTokenCalls(t, mock)
		f.orgs[i].mock, f.orgs[i].tokenCalls = mock, calls
		listed = append(listed, mock, proxy)
	}
	f.srv, f.ts = newOIDCTestServer(t, f.db, listed[0], listed[1:]...)
	f.srv.rateLimiter = newIPRateLimiter(rate.Inf, 1, time.Minute)
	f.ts.Client().CheckRedirect = noRedirect

	gitHub, _ := newGitHubTestServer(t, f.db, newGitHubMockServer(t))
	f.srv.ghOAuth, f.srv.ghAPIBaseURL = gitHub.ghOAuth, gitHub.ghAPIBaseURL
	google, _ := newGoogleTestServerAt(t, f.db, f.google.Server.URL)
	f.srv.googleOAuth, f.srv.googleOIDC = google.googleOAuth, google.googleOIDC

	for i, owner := range []string{"callback-owner-1@example.com", "callback-owner-2@example.com"} {
		f.orgs[i].id, f.orgs[i].connID = setupOIDCConnection(t, f.db, f.srv, f.ts, f.orgs[i].mock, owner, nil, true)
	}
	f.member = mustParseUUID(t, doRegister(t, ctx, f.ts, callbackMemberEmail, linkTestPassword).UserID)
	f.identify(t, "github", "12345")
	f.identify(t, "google", f.google.Sub)
	for _, org := range f.orgs {
		f.db.MustCreateOrgMember(t, ctx, mustParseUUID(t, org.id), f.member, "member")
		f.identify(t, "oidc:"+org.connID, org.mock.Sub)
	}
	return f
}

// identify links the fixture's user to subject at the provider.
func (f *callbackFixture) identify(t *testing.T, provider, subject string) {
	t.Helper()
	if err := f.db.UpsertUserIdentity(context.Background(), f.member, provider, subject, callbackMemberEmail); err != nil {
		t.Fatalf("UpsertUserIdentity(%s): %v", provider, err)
	}
}

// get sends a GET with the cookies and nothing else, and returns the answer.
func (f *callbackFixture) get(t *testing.T, address string, cookies ...*http.Cookie) linkAnswer {
	t.Helper()
	return getWith(t, f.ts.Client(), f.ts.URL+address, cookies...)
}

func getWith(t *testing.T, client *http.Client, address string, cookies ...*http.Cookie) linkAnswer {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, address, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err := client.Do(req) //nolint:gosec // G704 false positive: the address is an httptest.Server's
	if err != nil {
		t.Fatalf("GET %s: %v", address, err)
	}
	defer resp.Body.Close() //nolint:errcheck // read in full
	return readLinkAnswer(t, resp)
}

// startedFlow is a sign-in or a link that a browser has started: what the provider was sent and
// the cookies that the start set.
type startedFlow struct {
	state, redirectURI string
	cookies            []*http.Cookie
}

// flowOf reads a start's answer: the provider's address and the cookies.
func flowOf(t *testing.T, provider string, cookies []*http.Cookie) startedFlow {
	t.Helper()
	address, err := url.Parse(provider)
	if err != nil || address.Query().Get("state") == "" {
		t.Fatalf("start leads to %q (%v), want an address with a state", provider, err)
	}
	flow := startedFlow{state: address.Query().Get("state"), redirectURI: address.Query().Get("redirect_uri")}
	for _, c := range cookies {
		if c.MaxAge > 0 {
			flow.cookies = append(flow.cookies, c)
		}
	}
	return flow
}

// signIn starts the sign-in at address and has the provider, if it issues ID tokens, use its nonce.
func (f *callbackFixture) signIn(t *testing.T, address string, mock *testutil.MockOIDC) startedFlow {
	t.Helper()
	answer := f.get(t, address)
	if answer.status != http.StatusFound {
		t.Fatalf("start %s = %d %s, want 302", address, answer.status, answer.body)
	}
	if mock != nil {
		mock.SetNonce(answer.cookie("oidc_nonce"))
	}
	return flowOf(t, answer.header.Get("Location"), answer.cookies())
}

func (f *callbackFixture) signInAt(t *testing.T, org callbackOrg) startedFlow {
	t.Helper()
	return f.signIn(t, "/api/v1/auth/oidc/"+org.connID+"/login", org.mock)
}

// linkAt starts a link at the org as the fixture's user. The flow's cookies hold the session.
func (f *callbackFixture) linkAt(t *testing.T, org callbackOrg) startedFlow {
	t.Helper()
	login := doLogin(t, context.Background(), f.ts, callbackMemberEmail, linkTestPassword)
	defer login.Body.Close() //nolint:errcheck,gosec // G104
	session := requestCookie("access_token", cookieValue(login, "access_token"))
	body := `{"issuer_url":"` + org.mock.Server.URL + `","current_password":"` + linkTestPassword + `"}`
	answer := postLinkStart(t, context.Background(), f.ts, org.id, body, session)
	org.mock.SetNonce(linkFlowOf(t, answer).nonce)
	var started startSSOLinkResponse
	if err := json.Unmarshal(answer.body, &started); err != nil {
		t.Fatalf("decode link start: %v", err)
	}
	flow := flowOf(t, started.AuthorizationURL, answer.cookies())
	flow.cookies = append(flow.cookies, session)
	return flow
}

// callbackQuery is what a provider adds to the callback address: a code, the state, and extra.
func callbackQuery(state string, extra url.Values) string {
	query := url.Values{"code": {"mock-code"}, "state": {state}}
	for name, values := range extra {
		query[name] = values
	}
	return "?" + query.Encode()
}

// requireSignedIn checks that the answer signs a user in.
func requireSignedIn(t *testing.T, answer linkAnswer) {
	t.Helper()
	if answer.status != http.StatusFound || answer.cookie("access_token") == "" {
		t.Errorf("callback = %d %s, want a sign-in", answer.status, answer.body)
	}
}

// requireNotSignedIn checks that the answer has the status and issues no token.
func requireNotSignedIn(t *testing.T, answer linkAnswer, status int) {
	t.Helper()
	if answer.status != status {
		t.Errorf("callback = %d %s, want %d", answer.status, answer.body, status)
	}
	for _, c := range answer.cookies() {
		if c.MaxAge >= 0 {
			t.Errorf("the refused callback set the cookie %s", c.Name)
		}
	}
}

// TestCallbacks_FinishOnlyTheirOwnFlows starts each kind of sign-in and a link, and opens every
// callback with its answer and all its cookies, whatever their path. Only the callback that the
// provider was given finishes the flow, and the others ask no provider for anything.
func TestCallbacks_FinishOnlyTheirOwnFlows(t *testing.T) {
	t.Parallel()
	f := newCallbackFixture(t)
	first, second := f.orgs[0], f.orgs[1]
	starts := []struct {
		name, own string
		start     func(t *testing.T) startedFlow
	}{
		{"github", gitHubCallback, func(t *testing.T) startedFlow { return f.signIn(t, "/api/v1/auth/oauth/github", nil) }},
		{"google", googleCallback, func(t *testing.T) startedFlow { return f.signIn(t, "/api/v1/auth/oauth/google", f.google) }},
		{"first org", signInCallbackPath(first.id), func(t *testing.T) startedFlow { return f.signInAt(t, first) }},
		{"second org", signInCallbackPath(second.id), func(t *testing.T) startedFlow { return f.signInAt(t, second) }},
		{"link in the first org", linkCallbackPath(first.id), func(t *testing.T) startedFlow { return f.linkAt(t, first) }},
	}
	callbacks := []string{gitHubCallback, googleCallback, signInCallbackPath(first.id), signInCallbackPath(second.id),
		linkCallbackPath(first.id), linkCallbackPath(second.id)}
	for _, s := range starts {
		for _, callback := range callbacks {
			t.Run(s.name+" at "+callback, func(t *testing.T) {
				flow := s.start(t)
				if want := "http://localhost" + s.own; flow.redirectURI != want {
					t.Errorf("redirect_uri = %q, want %q", flow.redirectURI, want)
				}
				// The state is also sent as the sign-in cookie, which a link start does not set.
				cookies := append(slices.Clone(flow.cookies), requestCookie("oauth_state", flow.state), requestCookie("oidc_nonce", "nonce"))
				before := first.tokenCalls.Load() + second.tokenCalls.Load()
				answer := f.get(t, callback+callbackQuery(flow.state, nil), cookies...)
				if callback == s.own {
					if s.own == linkCallbackPath(first.id) {
						requireLinkOutcome(t, answer, first.id, "linked")
					} else {
						requireSignedIn(t, answer)
					}
					for _, org := range f.orgs {
						if s.own != signInCallbackPath(org.id) && s.own != linkCallbackPath(org.id) {
							continue
						}
						if sent := org.tokenCalls.redirectURI.Load(); sent != flow.redirectURI {
							t.Errorf("the code exchange sent the redirect_uri %q, want the one of the start, %q", sent, flow.redirectURI)
						}
					}
					return
				}
				want := http.StatusBadRequest
				if s.own == linkCallbackPath(first.id) && callback == linkCallbackPath(second.id) {
					want = http.StatusNotFound // the link names a connection that the second org does not have
				}
				requireNotSignedIn(t, answer, want)
				if after := first.tokenCalls.Load() + second.tokenCalls.Load(); after != before {
					t.Errorf("the refused callback asked a provider for tokens")
				}
			})
		}
	}
}

// TestOIDCCallbacks_OrgInTheAddress covers addresses that no connection has.
func TestOIDCCallbacks_OrgInTheAddress(t *testing.T) {
	t.Parallel()
	f := newCallbackFixture(t)
	flow, link := f.signInAt(t, f.orgs[0]), f.linkAt(t, f.orgs[0])
	for address, want := range map[string]int{
		signInCallbackPath(uuid.NewString()): http.StatusBadRequest,
		signInCallbackPath("no-org"):         http.StatusBadRequest,
		"/api/v1/auth/oidc/callback":         http.StatusNotFound,
	} {
		requireNotSignedIn(t, f.get(t, address+callbackQuery(flow.state, nil), flow.cookies...), want)
	}
	for address, want := range map[string]int{
		linkCallbackPath(uuid.NewString()): http.StatusNotFound,
		linkCallbackPath("no-org"):         http.StatusBadRequest,
		"/api/v1/auth/oidc/link-callback":  http.StatusNotFound,
	} {
		requireNotSignedIn(t, f.get(t, address+callbackQuery(link.state, nil), link.cookies...), want)
	}
}

// TestOIDCCallback_SaysNothingAboutTheOrg opens the callbacks of orgs with a connection, a disabled
// one, none, and of no org, without a sign-in that was started there. The answers are the same.
func TestOIDCCallback_SaysNothingAboutTheOrg(t *testing.T) {
	t.Parallel()
	f := newCallbackFixture(t)
	ctx := context.Background()
	if _, err := f.db.DB().ExecContext(ctx, `UPDATE sso_connections SET enabled = false WHERE id = $1`, f.orgs[1].connID); err != nil {
		t.Fatalf("disable the connection: %v", err)
	}
	orgs := map[string]string{
		"with a connection":          f.orgs[0].id,
		"with a disabled connection": f.orgs[1].id,
		"without a connection":       f.db.MustCreateOrg(t, ctx, "No Connection").ID.String(),
		"no org":                     uuid.NewString(),
	}
	for name, flow := range map[string]struct {
		query  string
		cookie string
	}{
		"nothing sent":              {"", ""},
		"a state and no cookie":     {callbackQuery("state", nil), ""},
		"a state without a purpose": {callbackQuery("state", nil), "state"},
		"a state with an empty one": {callbackQuery("state_", nil), "state_"},
		"a state of another kind":   {callbackQuery("state_github", nil), "state_github"},
		"another connection's":      {callbackQuery("state_"+uuid.NewString(), nil), "state_" + uuid.NewString()},
		"empty":                     {callbackQuery("", nil), ""},
	} {
		t.Run(name, func(t *testing.T) {
			answers := map[string]string{}
			for org, id := range orgs {
				cookies := []*http.Cookie{requestCookie("oidc_nonce", "nonce")}
				if flow.cookie != "" {
					cookies = append(cookies, requestCookie("oauth_state", flow.cookie))
				}
				answer := f.get(t, signInCallbackPath(id)+flow.query, cookies...)
				requireNotSignedIn(t, answer, http.StatusBadRequest)
				set := strings.Join(answer.header.Values("Set-Cookie"), "\n")
				answers[org] = strings.ReplaceAll(fmt.Sprintf("%d %s\n%s", answer.status, set, answer.body), id, "ORG")
			}
			for org, answer := range answers {
				if want := answers["no org"]; answer != want {
					t.Errorf("%s: %s\nwant the answer for no org: %s", org, answer, want)
				}
			}
		})
	}

	// The browser that started the sign-in is told that the connection is disabled since.
	if _, err := f.db.DB().ExecContext(ctx, `UPDATE sso_connections SET enabled = true WHERE id = $1`, f.orgs[1].connID); err != nil {
		t.Fatalf("enable the connection: %v", err)
	}
	started := f.signInAt(t, f.orgs[1])
	if _, err := f.db.DB().ExecContext(ctx, `UPDATE sso_connections SET enabled = false WHERE id = $1`, f.orgs[1].connID); err != nil {
		t.Fatalf("disable the connection: %v", err)
	}
	answer := f.get(t, signInCallbackPath(f.orgs[1].id)+callbackQuery(started.state, nil), started.cookies...)
	requireNotSignedIn(t, answer, http.StatusForbidden)
	if !strings.Contains(string(answer.body), "SSO connection is disabled") || f.orgs[1].tokenCalls.Load() != 0 {
		t.Errorf("answer = %s after %d token requests, want that the connection is disabled and no request", answer.body, f.orgs[1].tokenCalls.Load())
	}
}

// TestSignIns_SideBySideInOneBrowser starts a sign-in with every provider in tabs of one browser
// before any is finished, and one of them twice. Each provider's callback finishes its last start.
func TestSignIns_SideBySideInOneBrowser(t *testing.T) {
	t.Parallel()
	f := newCallbackFixture(t)
	browser := newSignInClient(t)
	browser.Transport = f.ts.Client().Transport
	start := func(address, callback string, mock *testutil.MockOIDC) string {
		t.Helper()
		answer := getWith(t, browser, f.ts.URL+address)
		for _, name := range []string{"oauth_state", "oidc_nonce"} {
			for _, c := range answer.cookies() {
				if c.Name == name && (!c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.MaxAge != 300 || c.Path != callback) {
					t.Errorf("%s = %+v, want HttpOnly, SameSite=Lax, 5 minutes, sent to %s only", name, c, callback)
				}
			}
		}
		if mock != nil {
			mock.SetNonce(answer.cookie("oidc_nonce"))
		}
		return callback + callbackQuery(flowOf(t, answer.header.Get("Location"), answer.cookies()).state, nil)
	}
	startAt := func(org callbackOrg) string {
		t.Helper()
		return start("/api/v1/auth/oidc/"+org.connID+"/login", signInCallbackPath(org.id), org.mock)
	}
	earlier := startAt(f.orgs[0])
	answers := []string{
		startAt(f.orgs[0]),
		startAt(f.orgs[1]),
		start("/api/v1/auth/oauth/github", gitHubCallback, nil),
		start("/api/v1/auth/oauth/google", googleCallback, f.google),
	}
	requireNotSignedIn(t, getWith(t, browser, f.ts.URL+earlier), http.StatusBadRequest)
	for _, answer := range answers {
		requireSignedIn(t, getWith(t, browser, f.ts.URL+answer))
		requireNotSignedIn(t, getWith(t, browser, f.ts.URL+answer), http.StatusBadRequest)
	}
}

// TestOIDCCallbacks_ResponseIssuer covers the iss parameter of a provider's answer (RFC 9207), for
// a provider that announces it in its metadata and one that does not.
func TestOIDCCallbacks_ResponseIssuer(t *testing.T) {
	t.Parallel()
	const announced = "authorization_response_iss_parameter_supported"
	for name, metadata := range map[string]map[string]any{
		"announced":     {announced: true},
		"not announced": {announced: false},
		"not mentioned": nil,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newCallbackFixture(t, testutil.WithMetadata(metadata))
			org := f.orgs[0]
			issuer := org.mock.Server.URL
			required := metadata[announced] == true
			for _, c := range []struct {
				name, query string
				accepted    bool
			}{
				{"absent", "", !required},
				{"the issuer", "&iss=" + url.QueryEscape(issuer), true},
				{"the issuer twice", "&iss=" + url.QueryEscape(issuer) + "&iss=" + url.QueryEscape(issuer), true},
				{"another issuer", "&iss=" + url.QueryEscape(f.orgs[1].mock.Server.URL), false},
				{"another issuer second", "&iss=" + url.QueryEscape(issuer) + "&iss=" + url.QueryEscape(f.orgs[1].mock.Server.URL), false},
				{"a trailing slash", "&iss=" + url.QueryEscape(issuer+"/"), false},
				{"other letter case", "&iss=" + url.QueryEscape(strings.Replace(issuer, "http", "HTTP", 1)), false},
				{"a space", "&iss=" + url.QueryEscape(issuer+" "), false},
				{"empty", "&iss=", false},
				{"another name", "&ISS=" + url.QueryEscape(issuer), !required},
			} {
				t.Run(c.name, func(t *testing.T) {
					before := org.tokenCalls.Load()
					flow := f.signInAt(t, org)
					signIn := f.get(t, signInCallbackPath(org.id)+callbackQuery(flow.state, nil)+c.query, flow.cookies...)
					linkFlow := f.linkAt(t, org)
					link := f.get(t, linkCallbackPath(org.id)+callbackQuery(linkFlow.state, nil)+c.query, linkFlow.cookies...)
					if c.accepted {
						requireSignedIn(t, signIn)
						requireLinkOutcome(t, link, org.id, "linked")
						return
					}
					const message = "the answer does not come from the organization's identity provider: start again"
					requireBrowserErrorPage(t, f.srv, signIn.status, signIn.header, string(signIn.body), http.StatusBadRequest, message, "/login")
					requireNotSignedIn(t, signIn, http.StatusBadRequest)
					requireBrowserErrorPage(t, f.srv, link.status, link.header, string(link.body), http.StatusBadRequest, message, "/settings/account")
					if after := org.tokenCalls.Load(); after != before {
						t.Errorf("a refused answer led to %d token requests, want none", after-before)
					}
				})
			}
		})
	}
}

// TestOIDCCallback_IssuerOfARefusal covers an answer without a code: one that names another
// issuer is not reported as the provider's refusal, and the log names both issuers. Not parallel:
// it replaces the default logger to check the record.
func TestOIDCCallback_IssuerOfARefusal(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	f := newCallbackFixture(t)
	org := f.orgs[0]
	for iss, message := range map[string]string{
		org.mock.Server.URL:       "the identity provider sent no confirmation: the request was cancelled or refused there",
		f.orgs[1].mock.Server.URL: "the answer does not come from the organization&#39;s identity provider: start again",
	} {
		flow := f.signInAt(t, org)
		query := "?" + url.Values{"error": {"access_denied"}, "state": {flow.state}, "iss": {iss}}.Encode()
		answer := f.get(t, signInCallbackPath(org.id)+query, flow.cookies...)
		requireNotSignedIn(t, answer, http.StatusBadRequest)
		if !strings.Contains(string(answer.body), message) {
			t.Errorf("answer = %s, want %q", answer.body, message)
		}
	}
	const undecodable = "&iss=%zz"
	flow := f.signInAt(t, org)
	requireNotSignedIn(t, f.get(t, signInCallbackPath(org.id)+callbackQuery(flow.state, nil)+undecodable, flow.cookies...), http.StatusBadRequest)
	if n := org.tokenCalls.Load(); n != 0 {
		t.Errorf("token requests = %d, want none", n)
	}

	records := logs.JSONRecords(t, "msg", "oidc callback: issuer of the answer")
	want := fmt.Sprintf("iss is %q, want %q", f.orgs[1].mock.Server.URL, org.mock.Server.URL)
	if len(records) != 1 || records[0]["error"] != want || records[0]["org_id"] != org.id {
		t.Errorf("log records = %v, want one with the error %q and the org", records, want)
	}
}

// TestOIDCCallback_IssuerSupportUnreadable covers metadata that does not say whether the provider
// names itself in its answers: the sign-in stops before the code is used. Not parallel: it
// replaces the default logger to check the record.
func TestOIDCCallback_IssuerSupportUnreadable(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	f := newCallbackFixture(t, testutil.WithMetadata(map[string]any{"authorization_response_iss_parameter_supported": "yes"}))
	org := f.orgs[0]
	flow := f.signInAt(t, org)
	requireNotSignedIn(t, f.get(t, signInCallbackPath(org.id)+callbackQuery(flow.state, nil), flow.cookies...), http.StatusInternalServerError)
	if n := org.tokenCalls.Load(); n != 0 {
		t.Errorf("token requests = %d, want none", n)
	}
	requireFailureLogged(t, logs, "oidc callback: read provider metadata", "authorization_response_iss_parameter_supported")
}

// TestOIDCSignIn_NeedsAnActiveMember changes what the linked user is in the connection's org. Only
// an active member of an org that is not deleted signs in through it.
func TestOIDCSignIn_NeedsAnActiveMember(t *testing.T) {
	t.Parallel()
	f := newCallbackFixture(t)
	org := f.orgs[0]
	exec := func(query string) {
		t.Helper()
		if _, err := f.db.DB().ExecContext(context.Background(), query+` AND $2::uuid IS NOT NULL`, mustParseUUID(t, org.id), f.member); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
	}
	const ofMember = ` WHERE org_id = $1 AND user_id = $2`
	for _, c := range []struct {
		name, change, undo string
		signsIn            bool
	}{
		{"viewer", `UPDATE org_members SET role = 'viewer'` + ofMember, `UPDATE org_members SET role = 'member'` + ofMember, true},
		{"deactivated", `UPDATE org_members SET deactivated_at = now()` + ofMember, `UPDATE org_members SET deactivated_at = NULL` + ofMember, false},
		{"active again", `UPDATE org_members SET updated_at = now()` + ofMember, `UPDATE org_members SET updated_at = now()` + ofMember, true},
		{"org suspended", `UPDATE organizations SET suspended_at = now() WHERE id = $1`, `UPDATE organizations SET suspended_at = NULL WHERE id = $1`, true},
		{"org deleted", `UPDATE organizations SET deleted_at = now() WHERE id = $1`, `UPDATE organizations SET deleted_at = NULL WHERE id = $1`, false},
		{"not a member", `DELETE FROM org_members` + ofMember, `UPDATE organizations SET deleted_at = NULL WHERE id = $1`, false},
	} {
		exec(c.change)
		flow := f.signInAt(t, org)
		answer := f.get(t, signInCallbackPath(org.id)+callbackQuery(flow.state, nil), flow.cookies...)
		t.Logf("%s: %d", c.name, answer.status)
		if c.signsIn {
			requireSignedIn(t, answer)
		} else {
			requireBrowserErrorPage(t, f.srv, answer.status, answer.header, string(answer.body), http.StatusForbidden,
				"no active member of this organization is linked to this identity: sign in another way and link your account, or ask your admin", "/login")
			requireNotSignedIn(t, answer, http.StatusForbidden)
		}
		exec(c.undo)
	}
	if links := identityLinks(t, context.Background(), f.db, "oidc:"+org.connID); links[org.mock.Sub] != f.member {
		t.Errorf("links = %v, want the member's kept", links)
	}
	// The other org's connection is not affected.
	flow := f.signInAt(t, f.orgs[1])
	requireSignedIn(t, f.get(t, signInCallbackPath(f.orgs[1].id)+callbackQuery(flow.state, nil), flow.cookies...))
}

// TestOIDCSignIn_ConnectionMadeAgain deletes the org's connection and creates one with the same
// settings. The addresses to register stay the same. A sign-in that started before does not
// finish, and the member links again.
func TestOIDCSignIn_ConnectionMadeAgain(t *testing.T) {
	t.Parallel()
	f := newCallbackFixture(t)
	ctx := context.Background()
	org := f.orgs[0]
	orgID := mustParseUUID(t, org.id)
	before := f.signInAt(t, org)
	conn, err := f.db.GetSSOConnection(ctx, orgID)
	if err != nil || conn == nil {
		t.Fatalf("GetSSOConnection = %v (%v)", conn, err)
	}
	if removed, err := f.db.DeleteSSOConnection(ctx, orgID); err != nil || removed != 1 {
		t.Fatalf("DeleteSSOConnection = %d (%v), want 1 link removed", removed, err)
	}
	requireNotSignedIn(t, f.get(t, signInCallbackPath(org.id)+callbackQuery(before.state, nil), before.cookies...), http.StatusBadRequest)
	again, err := f.db.CreateSSOConnection(ctx, orgID, conn.DisplayName, conn.IssuerUrl, conn.ClientID, conn.ClientSecretEnc, conn.Scopes, true)
	if err != nil {
		t.Fatalf("CreateSSOConnection: %v", err)
	}
	org.connID = again.ID.String()
	requireNotSignedIn(t, f.get(t, signInCallbackPath(org.id)+callbackQuery(before.state, nil), before.cookies...), http.StatusBadRequest)

	after := f.signInAt(t, org)
	if after.redirectURI != before.redirectURI {
		t.Errorf("redirect_uri = %q, want the same as before, %q", after.redirectURI, before.redirectURI)
	}
	requireNotSignedIn(t, f.get(t, signInCallbackPath(org.id)+callbackQuery(after.state, nil), after.cookies...), http.StatusForbidden)
	link := f.linkAt(t, org)
	requireLinkOutcome(t, f.get(t, linkCallbackPath(org.id)+callbackQuery(link.state, nil), link.cookies...), org.id, "linked")
	last := f.signInAt(t, org)
	requireSignedIn(t, f.get(t, signInCallbackPath(org.id)+callbackQuery(last.state, nil), last.cookies...))
}

// TestOIDCSignIn_IssuerChangedSinceTheStart changes the connection's issuer while the person is at
// the provider. The answer is not taken to the other issuer.
func TestOIDCSignIn_IssuerChangedSinceTheStart(t *testing.T) {
	t.Parallel()
	f := newCallbackFixture(t)
	org, other := f.orgs[0], f.orgs[1]
	flow := f.signInAt(t, org)
	if _, err := f.db.DB().ExecContext(context.Background(), `UPDATE sso_connections SET issuer_url = $1 WHERE id = $2`, other.mock.Server.URL, org.connID); err != nil {
		t.Fatalf("change the issuer: %v", err)
	}
	requireNotSignedIn(t, f.get(t, signInCallbackPath(org.id)+callbackQuery(flow.state, nil), flow.cookies...), http.StatusBadRequest)
	if n := org.tokenCalls.Load() + other.tokenCalls.Load(); n != 0 {
		t.Errorf("token requests = %d, want none", n)
	}
}

// TestSSOLinks_RemovedWithTheMembership removes a member over the API. Their links to the org's
// connection go with the membership, and stay gone when they join again.
func TestSSOLinks_RemovedWithTheMembership(t *testing.T) {
	t.Parallel()
	f := newCallbackFixture(t)
	ctx := context.Background()
	org, other := f.orgs[0], f.orgs[1]
	f.identify(t, "oidc:"+org.connID, "second-subject")
	f.identify(t, "scim:"+org.connID, "external-id")
	owner := doLogin(t, ctx, f.ts, "callback-owner-1@example.com", "test-password-1234")
	defer owner.Body.Close() //nolint:errcheck,gosec // G104
	resp := doSessionRequest(t, ctx, f.ts, http.MethodDelete, "/api/v1/orgs/"+org.id+"/members/"+f.member.String(), "",
		[]*http.Cookie{requestCookie("access_token", cookieValue(owner, "access_token"))})
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("remove the member = %d, want 204", resp.StatusCode)
	}
	f.db.MustCreateOrgMember(t, ctx, mustParseUUID(t, org.id), f.member, "member")
	for provider, want := range map[string]int{
		"oidc:" + org.connID: 0, "oidc:" + other.connID: 1, "scim:" + org.connID: 1, "google": 1, "github": 1,
	} {
		if links := identityLinks(t, ctx, f.db, provider); len(links) != want {
			t.Errorf("links of %s = %v, want %d", provider, links, want)
		}
	}
	flow := f.signInAt(t, org)
	requireNotSignedIn(t, f.get(t, signInCallbackPath(org.id)+callbackQuery(flow.state, nil), flow.cookies...), http.StatusForbidden)
}
