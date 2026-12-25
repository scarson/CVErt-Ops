// ABOUTME: Integration tests of the ID token claims the Google and SSO callbacks take as a person's identity.
// ABOUTME: Mock providers sign the tokens; also covers the names a provider gives and callbacks that are not configured.
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// invalidSubs are the sub claims that identify no one.
var invalidSubs = map[string]string{
	"empty":               "",
	"spaces":              "   ",
	"over 255 characters": strings.Repeat("7", 256),
	"NUL":                 "google\x00sub",
}

// tooLongEmail has one character more than an address can have.
var tooLongEmail = strings.Repeat("a", 243) + "@example.com"

const invalidSubMessage = "missing or invalid sub in ID token"

// newGoogleSignInWith is newGoogleSignIn for a provider that sends claims besides the ones
// every ID token has; edit changes the mock before the server reads its discovery document.
func newGoogleSignInWith(t *testing.T, claims map[string]any, edit func(mock *testutil.MockOIDC)) *providerSignIn {
	t.Helper()
	mock := testutil.NewMockOIDC(t, testutil.WithSharedKey(), testutil.WithClaims(claims))
	mock.Sub, mock.Email, mock.ClientID = "google-sub-12345", "guser@example.com", "test-google-client-id"
	if edit != nil {
		edit(mock)
	}
	db := testutil.NewTestDB(t)
	srv, ts := newGoogleTestServerAt(t, db, mock.Server.URL)
	return &providerSignIn{
		srv: srv, ts: ts, db: db,
		initPath:       "/api/v1/auth/oauth/google",
		callbackPath:   "/api/v1/auth/oauth/google/callback",
		providerKey:    "google",
		providerUserID: mock.Sub,
		setNonce:       mock.SetNonce,
		authorizeURL:   mock.Server.URL + "/authorize",
		rootLocation:   "http://localhost:5173/",
	}
}

func TestGoogleCallback_ClaimsWithoutIdentity(t *testing.T) {
	t.Parallel()
	verified := map[string]any{"email_verified": true}
	const unverified, noEmail = "email not verified on Google account", "no email address on Google account"
	type refusal struct {
		claims  map[string]any
		edit    func(mock *testutil.MockOIDC)
		message string
	}
	cases := map[string]refusal{
		"email_verified missing": {nil, nil, unverified},
		"email_verified null":    {map[string]any{"email_verified": nil}, nil, unverified},
		"email_verified false":   {map[string]any{"email_verified": false}, nil, unverified},
		"email missing":          {verified, func(mock *testutil.MockOIDC) { mock.Email = "" }, noEmail},
		"email of spaces":        {verified, func(mock *testutil.MockOIDC) { mock.Email = "  " }, noEmail},
		"email too long":         {verified, func(mock *testutil.MockOIDC) { mock.Email = tooLongEmail }, noEmail},
		"email with NUL":         {verified, func(mock *testutil.MockOIDC) { mock.Email = "a\x00@example.com" }, noEmail},
		"token for another app":  {verified, func(mock *testutil.MockOIDC) { mock.ClientID = "another-client" }, "authentication failed"},
	}
	for name, sub := range invalidSubs {
		cases["sub "+name] = refusal{verified, func(mock *testutil.MockOIDC) { mock.Sub = sub }, invalidSubMessage}
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			newGoogleSignInWith(t, c.claims, c.edit).requireRefused(t, http.StatusBadRequest, c.message)
		})
	}
}

// TestIDTokenCallbacks_OtherClaimNames covers a token with claims whose names differ from sub
// and email_verified only in letter case, as Unicode folds it (\u017f is a long s): they are other
// claims, which neither name the person nor vouch for the address.
func TestIDTokenCallbacks_OtherClaimNames(t *testing.T) {
	t.Parallel()
	t.Run("google, sub", func(t *testing.T) {
		t.Parallel()
		p := newGoogleSignInWith(t, map[string]any{"email_verified": true, "\u017fub": "another-sub"}, nil)
		user := p.newLinkedUser(t, "guser@example.com", "")
		resp := p.signIn(t, newSignInClient(t))
		resp.Body.Close() //nolint:errcheck,gosec // G104
		p.requireFullSession(t, resp, user.ID)
	})
	t.Run("google, email_verified", func(t *testing.T) {
		t.Parallel()
		newGoogleSignInWith(t, map[string]any{"Email_Verified": true}, nil).
			requireRefused(t, http.StatusBadRequest, "email not verified on Google account")
	})
	t.Run("sso, sub", func(t *testing.T) {
		t.Parallel()
		p, _ := newSSOSignInWith(t, nil, testutil.WithClaims(map[string]any{"\u017fub": "another-sub"}))
		user := p.newLinkedUser(t, "member@example.com", "")
		resp := p.signIn(t, newSignInClient(t))
		resp.Body.Close() //nolint:errcheck,gosec // G104
		p.requireFullSession(t, resp, user.ID)
	})
}

// TestProviderSignUp_AddressTaken covers a person without a linked account whose address, in
// other letters, belongs to an account with a password: they do not get into that account, and
// it is not linked to the provider.
func TestProviderSignUp_AddressTaken(t *testing.T) {
	t.Parallel()
	const message = "email already registered via another method"
	for name, newIn := range map[string]func(t *testing.T) *providerSignIn{
		"github": func(t *testing.T) *providerSignIn {
			return gitHubAPI{emails: answer(http.StatusOK, `[{"email":"Owner@Example.COM","primary":true,"verified":true}]`)}.newSignIn(t)
		},
		"google": func(t *testing.T) *providerSignIn {
			return newGoogleSignInWith(t, map[string]any{"email_verified": true}, func(mock *testutil.MockOIDC) { mock.Email = "Owner@Example.COM" })
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := newIn(t)
			if _, err := p.db.CreateUser(t.Context(), "owner@example.com", "Owner", "somehash", 1); err != nil {
				t.Fatalf("CreateUser: %v", err)
			}
			p.requireRefused(t, http.StatusConflict, message)
		})
	}
}

// TestSSOCallback_ClaimsWithoutIdentity covers the SSO sign-in. The user is linked to the
// empty subject by a row written past the store, so a sign-in that looked it up would succeed.
func TestSSOCallback_ClaimsWithoutIdentity(t *testing.T) {
	t.Parallel()
	for name, sub := range invalidSubs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p, _ := newSSOSignInWith(t, func(mock *testutil.MockOIDC) { mock.Sub = sub })
			if _, err := p.db.Pool().Exec(t.Context(),
				"INSERT INTO user_identities (user_id, provider, provider_user_id, email) SELECT id, $1, '', email FROM users", p.providerKey); err != nil {
				t.Fatalf("insert identity: %v", err)
			}
			p.requireRefused(t, http.StatusBadRequest, invalidSubMessage)
		})
	}
}

// newSSOSignInWith is newOIDCSignIn with edit applied to the mock before a sign-in. It also
// returns the ID of the org that has the SSO connection.
func newSSOSignInWith(t *testing.T, edit func(mock *testutil.MockOIDC), opts ...testutil.MockOIDCOption) (p *providerSignIn, orgID string) {
	t.Helper()
	db := testutil.NewTestDB(t)
	mock := testutil.NewMockOIDC(t, append(opts, testutil.WithSharedKey())...)
	srv, ts := newOIDCTestServer(t, db, mock)
	orgID, connID := setupOIDCConnection(t, db, srv, ts, mock, "sso-owner@example.com", nil, true)
	if edit != nil {
		edit(mock)
	}
	return &providerSignIn{
		srv: srv, ts: ts, db: db,
		initPath:       "/api/v1/auth/oidc/" + connID + "/login",
		callbackPath:   "/api/v1/auth/oidc/callback",
		providerKey:    "oidc:" + connID,
		providerUserID: mock.Sub,
		setNonce:       mock.SetNonce,
		authorizeURL:   mock.Server.URL + "/authorize",
		rootLocation:   "/",
	}, orgID
}

// TestSSOLink_ClaimsWithoutIdentity covers a member linking an account whose token names no
// one: nothing is linked.
func TestSSOLink_ClaimsWithoutIdentity(t *testing.T) {
	t.Parallel()
	for name, sub := range invalidSubs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p, orgID := newSSOSignInWith(t, func(mock *testutil.MockOIDC) { mock.Sub = sub })
			p.initPath = "/api/v1/orgs/" + orgID + "/sso/link"
			p.callbackPath = "/api/v1/auth/oidc/link-callback"
			client := newSignInClient(t)
			resp := sendJSON(t, client, p.ts.URL+"/api/v1/auth/login", `{"email":"sso-owner@example.com","password":"test-password-1234"}`)
			if resp != http.StatusOK {
				t.Fatalf("login = %d, want 200", resp)
			}
			link := p.runFlow(t, client)
			body := strings.TrimSpace(string(readAll(t, link)))
			if link.StatusCode != http.StatusBadRequest || body != invalidSubMessage {
				t.Errorf("link callback = %d %q, want 400 %q", link.StatusCode, body, invalidSubMessage)
			}
			if n := p.rows(t).identities; n != 0 {
				t.Errorf("identities = %d, want 0", n)
			}
		})
	}
}

// TestSSOLink_AddressNotStorable covers a member linking an account whose email claim cannot be
// an address: the account is linked, without it.
func TestSSOLink_AddressNotStorable(t *testing.T) {
	t.Parallel()
	for name, email := range map[string]string{"too long": tooLongEmail, "NUL": "a\x00@example.com"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p, orgID := newSSOSignInWith(t, func(mock *testutil.MockOIDC) { mock.Email = email })
			p.initPath = "/api/v1/orgs/" + orgID + "/sso/link"
			p.callbackPath = "/api/v1/auth/oidc/link-callback"
			client := newSignInClient(t)
			if status := sendJSON(t, client, p.ts.URL+"/api/v1/auth/login", `{"email":"sso-owner@example.com","password":"test-password-1234"}`); status != http.StatusOK {
				t.Fatalf("login = %d, want 200", status)
			}
			link := p.runFlow(t, client)
			if body := readAll(t, link); link.StatusCode != http.StatusOK {
				t.Fatalf("link callback = %d %s, want 200", link.StatusCode, body)
			}
			var stored string
			if err := p.db.Pool().QueryRow(t.Context(), "SELECT email FROM user_identities WHERE provider = $1", p.providerKey).Scan(&stored); err != nil {
				t.Fatalf("read identity: %v", err)
			}
			if stored != "" {
				t.Errorf("identity has an email of %d bytes, want none", len(stored))
			}
		})
	}
}

// sendJSON posts body with client and returns the status.
func sendJSON(t *testing.T, client *http.Client, url, body string) int {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	resp, err := client.Do(req) //nolint:gosec // G704 false positive: url is an httptest.Server's
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	resp.Body.Close() //nolint:errcheck,gosec // G104
	return resp.StatusCode
}

// TestIDTokenCallbacks_LongestSub signs in through Google and SSO with a sub of 255 characters,
// the longest OpenID Connect allows.
func TestIDTokenCallbacks_LongestSub(t *testing.T) {
	t.Parallel()
	longest := strings.Repeat("7", 255)
	edit := func(mock *testutil.MockOIDC) { mock.Sub = longest }
	google := newGoogleSignInWith(t, map[string]any{"email_verified": true}, edit)
	sso, _ := newSSOSignInWith(t, edit)
	for _, p := range []*providerSignIn{google, sso} {
		user := p.newLinkedUser(t, "longest@example.com", "")
		resp := p.signIn(t, newSignInClient(t))
		resp.Body.Close() //nolint:errcheck,gosec // G104
		p.requireFullSession(t, resp, user.ID)
	}
}

// TestIDTokenCallbacks_ProviderFails covers a token endpoint or key set that answers an error,
// with a body that would be valid under status 200. The callback signs no one in, and the log
// says what failed without the body. Not parallel: it replaces the default logger.
func TestIDTokenCallbacks_ProviderFails(t *testing.T) {
	const secretInBody = "secret_in_the_answer"
	failing := httptest.NewServer(answer(http.StatusInternalServerError, `{"access_token":"`+secretInBody+`","id_token":"`+secretInBody+`","keys":[]}`))
	t.Cleanup(failing.Close)
	endpoints := map[string]struct {
		edit func(mock *testutil.MockOIDC)
		want string
	}{
		"token endpoint": {func(mock *testutil.MockOIDC) { mock.SetTokenEndpoint(failing.URL) }, "exchange code"},
		"key set":        {func(mock *testutil.MockOIDC) { mock.SetJWKSURI(failing.URL) }, "verify id token"},
	}
	for endpoint, c := range endpoints {
		t.Run("google, "+endpoint, func(t *testing.T) {
			logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
			p := newGoogleSignInWith(t, map[string]any{"email_verified": true}, c.edit)
			p.requireRefused(t, http.StatusBadRequest, "authentication failed")
			requireFailureLogged(t, logs, "google oidc: "+c.want, "500")
			if c.want == "exchange code" && strings.Contains(logs.String(), secretInBody) {
				t.Errorf("the log holds the token endpoint's answer:\n%s", logs.String())
			}
		})
	}
	t.Run("sso, token endpoint", func(t *testing.T) {
		logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
		db := testutil.NewTestDB(t)
		mock := testutil.NewMockOIDC(t, testutil.WithSharedKey())
		mock.SetTokenEndpoint(failing.URL)
		srv, ts := newOIDCTestServer(t, db, mock, &testutil.MockOIDC{Server: failing})
		_, connID := setupOIDCConnection(t, db, srv, ts, mock, "sso-owner@example.com", nil, true)
		p := &providerSignIn{
			srv: srv, ts: ts, db: db,
			initPath:     "/api/v1/auth/oidc/" + connID + "/login",
			callbackPath: "/api/v1/auth/oidc/callback",
			setNonce:     mock.SetNonce,
			authorizeURL: mock.Server.URL + "/authorize",
		}
		p.requireRefused(t, http.StatusBadRequest, "authentication failed")
		requireFailureLogged(t, logs, "oidc callback: exchange code", "500")
		if strings.Contains(logs.String(), secretInBody) {
			t.Errorf("the log holds the token endpoint's answer:\n%s", logs.String())
		}
	})
}

// TestProviderFailureLog_AnswerCut covers a provider whose discovery document or key set is a
// long error answer, which go-oidc puts into its error: the log holds only its start. Not
// parallel: it replaces the default logger.
func TestProviderFailureLog_AnswerCut(t *testing.T) {
	failing := httptest.NewServer(answer(http.StatusInternalServerError, strings.Repeat("x", 100_000)))
	t.Cleanup(failing.Close)
	requireShortLog := func(t *testing.T, logs *testutil.CapturedLog) {
		t.Helper()
		if n := len(logs.String()); n > 5000 {
			t.Errorf("the log has %d bytes, want the start of the answer only", n)
		}
	}
	setKeySet := func(mock *testutil.MockOIDC) { mock.SetJWKSURI(failing.URL) }
	t.Run("google, key set", func(t *testing.T) {
		logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
		newGoogleSignInWith(t, map[string]any{"email_verified": true}, setKeySet).
			requireRefused(t, http.StatusBadRequest, "authentication failed")
		requireFailureLogged(t, logs, "google oidc: verify id token", "500 Internal Server Error x")
		requireShortLog(t, logs)
	})
	newSSO := func(t *testing.T, edit func(mock *testutil.MockOIDC)) *providerSignIn {
		t.Helper()
		db := testutil.NewTestDB(t)
		mock := testutil.NewMockOIDC(t, testutil.WithSharedKey())
		edit(mock)
		srv, ts := newOIDCTestServer(t, db, mock, &testutil.MockOIDC{Server: failing})
		_, connID := setupOIDCConnection(t, db, srv, ts, mock, "sso-owner@example.com", nil, true)
		return &providerSignIn{
			srv: srv, ts: ts, db: db,
			initPath:     "/api/v1/auth/oidc/" + connID + "/login",
			callbackPath: "/api/v1/auth/oidc/callback",
			setNonce:     mock.SetNonce,
			authorizeURL: mock.Server.URL + "/authorize",
		}
	}
	t.Run("sso, key set", func(t *testing.T) {
		logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
		p := newSSO(t, setKeySet)
		p.requireRefused(t, http.StatusBadRequest, "authentication failed")
		requireFailureLogged(t, logs, "oidc callback: verify id token", "500 Internal Server Error x")
		requireShortLog(t, logs)
	})
	t.Run("sso, discovery", func(t *testing.T) {
		logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
		p := newSSO(t, func(mock *testutil.MockOIDC) { mock.Server = failing })
		resp, err := newSignInClient(t).Get(p.ts.URL + p.initPath) //nolint:noctx // test request to an httptest server
		if err != nil {
			t.Fatalf("start: %v", err)
		}
		defer resp.Body.Close() //nolint:errcheck
		p.requireSignInErrorPage(t, resp, http.StatusInternalServerError, "SSO configuration error")
		requireFailureLogged(t, logs, "oidc init: build config", "500 Internal Server Error: x")
		requireShortLog(t, logs)
	})
}

// requireFailureLogged fails the test unless the only ERROR record has the message msg and an
// error that holds want.
func requireFailureLogged(t *testing.T, logs *testutil.CapturedLog, msg, want string) {
	t.Helper()
	records := logs.JSONRecords(t, "level", "ERROR")
	if len(records) != 1 || records[0]["msg"] != msg || !strings.Contains(fmt.Sprint(records[0]["error"]), want) {
		t.Errorf("ERROR log records = %v, want one %q with an error that holds %q", records, msg, want)
	}
}

// TestGoogleCallback_TokenRedirectNotFollowed covers a redirect of the code exchange, whose
// request carries the client secret.
func TestGoogleCallback_TokenRedirectNotFollowed(t *testing.T) {
	t.Parallel()
	var reached atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Add(1) }))
	t.Cleanup(other.Close)
	redirecting := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusTemporaryRedirect))
	t.Cleanup(redirecting.Close)
	p := newGoogleSignInWith(t, map[string]any{"email_verified": true}, func(mock *testutil.MockOIDC) { mock.SetTokenEndpoint(redirecting.URL) })
	p.requireRefused(t, http.StatusBadRequest, "authentication failed")
	if n := reached.Load(); n != 0 {
		t.Errorf("the redirect's target got %d requests, want none", n)
	}
}

// TestProviderSignUp_DisplayName covers the display name of an account created through GitHub
// or Google: the name the provider gives, cut to 255 characters, or what stands in for one.
func TestProviderSignUp_DisplayName(t *testing.T) {
	t.Parallel()
	const login, googleEmail = "testghuser", "guser@example.com"
	for name, c := range map[string]struct{ sent, gitHub, google string }{
		"at the limit": {strings.Repeat("é", 255), strings.Repeat("é", 255), strings.Repeat("é", 255)},
		"too long":     {strings.Repeat("🙂", 3000), strings.Repeat("🙂", 255), strings.Repeat("🙂", 255)},
		"of spaces":    {"  ", login, googleEmail},
		"padded":       {" Ann ", "Ann", "Ann"},
		"with NUL":     {"An\x00n\n", "Ann", "Ann"},
		"only NUL":     {"\x00", login, googleEmail},
	} {
		for provider, setup := range map[string]struct {
			want  string
			newIn func(t *testing.T) *providerSignIn
		}{
			"github": {c.gitHub, func(t *testing.T) *providerSignIn {
				account, err := json.Marshal(map[string]any{"id": 12345, "login": login, "name": c.sent})
				if err != nil {
					t.Fatalf("marshal account: %v", err)
				}
				return gitHubAPI{user: answer(http.StatusOK, string(account))}.newSignIn(t)
			}},
			"google": {c.google, func(t *testing.T) *providerSignIn {
				return newGoogleSignInWith(t, map[string]any{"email_verified": true, "name": c.sent}, nil)
			}},
		} {
			t.Run(provider+", "+name, func(t *testing.T) {
				t.Parallel()
				p := setup.newIn(t)
				p.signIn(t, newSignInClient(t)).Body.Close() //nolint:errcheck,gosec // G104
				user, err := p.db.GetUserByProviderID(t.Context(), p.providerKey, p.providerUserID)
				if err != nil || user == nil {
					t.Fatalf("GetUserByProviderID = %v, %v; want the user", user, err)
				}
				if user.DisplayName != setup.want {
					t.Errorf("display name = %.60q of %d bytes, want %.60q of %d", user.DisplayName, len(user.DisplayName), setup.want, len(setup.want))
				}
			})
		}
	}
}

// TestProviderCallback_NotConfigured covers a callback of a provider the installation has no
// credentials for, with a state that matches its cookie.
func TestProviderCallback_NotConfigured(t *testing.T) {
	t.Parallel()
	srv, ts := newOIDCTestServer(t, testutil.NewTestDB(t), nil)
	for provider, notConfigured := range map[string]string{"github": "GitHub OAuth not configured", "google": "Google OIDC not configured"} {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet,
			ts.URL+"/api/v1/auth/oauth/"+provider+"/callback?code=c&state=s", nil)
		if err != nil {
			t.Fatalf("build request: %v", err)
		}
		req.AddCookie(&http.Cookie{Name: "oauth_state", Value: "s"}) //nolint:gosec // G124: a request cookie has no attributes
		resp, err := ts.Client().Do(req)                             //nolint:gosec // G704 false positive: ts.URL is httptest.Server
		if err != nil {
			t.Fatalf("%s callback: %v", provider, err)
		}
		defer resp.Body.Close() //nolint:errcheck
		(&providerSignIn{srv: srv}).requireSignInErrorPage(t, resp, http.StatusNotImplemented, notConfigured)
	}
}
