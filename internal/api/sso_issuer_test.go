// ABOUTME: Tests that an SSO connection's issuer URL cannot make the server reach private addresses.
// ABOUTME: Covers issuer validation, the guarded client on discovery, token and key requests, and the provider cache bound.
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/coreos/go-oidc/v3/oidc"

	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/crypto"
	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestValidateIssuerURL(t *testing.T) {
	t.Parallel()
	listed, err := notify.ParseSSOPrivateDestinations("127.0.0.1,192.168.7.7,idp.lan.example.test", "127.0.0.0/8,10.0.0.0/8", "8443")
	if err != nil {
		t.Fatalf("ParseSSOPrivateDestinations: %v", err)
	}
	cases := []struct {
		name, url, wantErr string // wantErr "" means accepted
	}{
		{"https public host", "https://idp.example.com", ""},
		{"https public host with path", "https://login.example.com/tenant/v2.0", ""},
		{"https public IP", "https://1.1.1.1", ""},
		{"port 80 over https", "https://idp.example.com:80", ""},
		{"listed IP over http", "http://127.0.0.1:8443", ""},
		{"listed IP over https", "https://127.0.0.1", ""},
		{"listed host name over http", "http://IdP.LAN.example.test", ""},
		{"listed host name on a listed port", "https://idp.lan.example.test:8443/realms/corp", ""},

		{"http on a public host", "http://idp.example.com", "issuer_url must use https"},
		{"other scheme", "ftp://idp.example.com", "issuer_url must use https"},
		{"relative URL", "/realms/corp", "issuer_url must be an absolute URL"},
		{"no scheme", "idp.example.com", "issuer_url must be an absolute URL"},
		{"no host", "https:///realms/corp", "issuer_url must have a host"},
		{"opaque URL", "https:idp.example.com", "issuer_url must have a host"},
		{"unparseable", "https://idp.example.com:port", "issuer_url is not a valid URL"},
		{"user information", "https://admin:secret@idp.example.com", "issuer_url must not contain user information"},
		{"fragment", "https://idp.example.com/#corp", "issuer_url must not contain a fragment"},
		{"empty fragment", "https://idp.example.com/#", "issuer_url must not contain a fragment"},
		{"localhost", "https://localhost", "issuer_url must not target private or internal addresses"},
		{".local host", "https://idp.local", "issuer_url must not target private or internal addresses"},
		{".internal host", "https://metadata.google.internal", "issuer_url must not target private or internal addresses"},
		{"unlisted loopback IP", "https://127.0.0.2", "issuer_url must not target private or internal addresses"},
		{"unlisted private IP", "https://10.0.0.5", "issuer_url must not target private or internal addresses"},
		{"link-local IP", "https://169.254.169.254", "issuer_url must not target private or internal addresses"},
		{"unspecified IP", "https://0.0.0.0", "issuer_url must not target private or internal addresses"},
		{"IPv6 loopback", "https://[::1]", "issuer_url must not target private or internal addresses"},
		{"IPv4-mapped loopback", "https://[::ffff:127.0.0.2]", "issuer_url must not target private or internal addresses"},
		{"unlisted private IP over http", "http://10.0.0.5", "issuer_url must use https"},
		{"port listed for another host", "https://idp.example.com:8443", "issuer_url cannot be used: port 8443 is not allowed for this host; ports 80 and 443 are"},
		{"listed host on another port", "https://idp.lan.example.test:9000", "issuer_url cannot be used: port 9000 is not allowed for this host; ports 80 and 443 are"},
		{"listed IP outside the listed networks", "https://192.168.7.7", "issuer_url cannot be used: the address 192.168.7.7 is not one this server sends to"},
		{"shared address space", "https://100.64.0.1", "issuer_url cannot be used: the address 100.64.0.1 is not one this server sends to"},
		{"public IPv6 address", "https://[2606:4700:4700::1111]", "issuer_url cannot be used: IPv6 addresses are not supported"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := validateIssuerURL(tc.url, listed)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Errorf("validateIssuerURL(%q) = %q, want accepted", tc.url, err)
			case tc.wantErr != "" && err == nil:
				t.Errorf("validateIssuerURL(%q) accepted, want %q", tc.url, tc.wantErr)
			case tc.wantErr != "" && err.Error() != tc.wantErr:
				t.Errorf("validateIssuerURL(%q) = %q, want %q", tc.url, err, tc.wantErr)
			}
		})
	}
}

// TestValidateIssuerURL_NothingListed verifies that without SSO private
// destinations every loopback or private issuer is refused, and plain http too.
func TestValidateIssuerURL_NothingListed(t *testing.T) {
	t.Parallel()
	for _, rawURL := range []string{"http://127.0.0.1:8443", "https://127.0.0.1", "https://localhost", "https://10.0.0.5"} {
		if err := validateIssuerURL(rawURL, notify.PrivateDestinations{}); err == nil {
			t.Errorf("validateIssuerURL(%q) with nothing listed: accepted, want refused", rawURL)
		}
	}
}

// enterpriseOwner registers the first user of ts, which owns the org that
// registration creates, and moves that org to the enterprise tier. It returns
// the user's access token and the org ID.
func enterpriseOwner(t *testing.T, ctx context.Context, db *testutil.TestDB, srv *Server, ts *httptest.Server, email string) (token, orgID string) {
	t.Helper()
	reg := doRegister(t, ctx, ts, email, "test-password-1234")
	if reg.OrgID == "" {
		t.Fatalf("register %s: no org created", email)
	}
	loginResp := doLogin(t, ctx, ts, email, "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	oid := mustParseUUID(t, reg.OrgID)
	if err := db.UpdateOrgTier(ctx, oid, "enterprise"); err != nil {
		t.Fatalf("update tier: %v", err)
	}
	srv.tierCache.Invalidate(oid)
	return cookieValue(loginResp, "access_token"), reg.OrgID
}

// requireIssuerURLProblem fails the test unless resp is a 422 whose first
// field error is on body.issuer_url.
func requireIssuerURLProblem(t *testing.T, resp *http.Response, issuerURL string) {
	t.Helper()
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("issuer_url %q: got %d, want 422", issuerURL, resp.StatusCode)
		return
	}
	var problem struct {
		Errors []struct {
			Message  string `json:"message"`
			Location string `json:"location"`
		} `json:"errors"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
		t.Fatalf("issuer_url %q: decode problem: %v", issuerURL, err)
	}
	if len(problem.Errors) == 0 || problem.Errors[0].Location != "body.issuer_url" ||
		!strings.HasPrefix(problem.Errors[0].Message, "issuer_url ") {
		t.Errorf("issuer_url %q: errors = %+v, want one on body.issuer_url", issuerURL, problem.Errors)
	}
}

// unsafeIssuerURLs are issuer URLs that a server listing only 127.0.0.1 as an
// SSO private host refuses.
var unsafeIssuerURLs = []string{
	"http://idp.example.com",
	"https://localhost",
	"https://idp.internal",
	"https://10.0.0.5",
	"https://169.254.169.254",
	"https://[::1]",
	"https://127.0.0.2",
	"https://100.64.0.1",
	"https://idp.example.com:8443",
	"https://admin:secret@idp.example.com",
	"https://idp.example.com/#frag",
	"/realms/corp",
}

func TestCreateSSO_RefusesUnsafeIssuer(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	mock := testutil.NewMockOIDC(t, testutil.WithSharedKey())
	srv, ts := newOIDCTestServer(t, db, mock)
	token, orgID := enterpriseOwner(t, ctx, db, srv, ts, "issuer-create@example.com")

	for _, issuerURL := range unsafeIssuerURLs {
		body := `{"display_name":"IdP","issuer_url":"` + issuerURL + `","client_id":"c","client_secret":"s"}`
		resp := doCreateSSO(t, ctx, ts, token, orgID, body)
		requireIssuerURLProblem(t, resp, issuerURL)
		resp.Body.Close() //nolint:errcheck,gosec // G104
	}

	getResp := doGetSSO(t, ctx, ts, token, orgID)
	defer getResp.Body.Close() //nolint:errcheck,gosec // G104
	if getResp.StatusCode != http.StatusNotFound {
		t.Errorf("GET after refused creates: got %d, want 404 (no connection stored)", getResp.StatusCode)
	}
}

// TestCreateSSO_RefusesLoopbackIssuerWhenNotListed verifies that a server with
// no SSO private destinations refuses the loopback issuers a listing would allow.
func TestCreateSSO_RefusesLoopbackIssuerWhenNotListed(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	mock := testutil.NewMockOIDC(t, testutil.WithSharedKey())
	srv, ts := newOIDCTestServer(t, db, nil)
	token, orgID := enterpriseOwner(t, ctx, db, srv, ts, "issuer-unlisted@example.com")

	for _, issuerURL := range []string{mock.Server.URL, "https://127.0.0.1", "https://localhost"} {
		body := `{"display_name":"IdP","issuer_url":"` + issuerURL + `","client_id":"c","client_secret":"s"}`
		resp := doCreateSSO(t, ctx, ts, token, orgID, body)
		requireIssuerURLProblem(t, resp, issuerURL)
		resp.Body.Close() //nolint:errcheck,gosec // G104
	}
}

func TestCreateSSO_AcceptsOperatorListedPrivateIssuer(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	mock := testutil.NewMockOIDC(t, testutil.WithSharedKey())
	srv, ts := newOIDCTestServer(t, db, mock)
	token, orgID := enterpriseOwner(t, ctx, db, srv, ts, "issuer-listed@example.com")

	body := `{"display_name":"LAN IdP","issuer_url":"` + mock.Server.URL + `","client_id":"c","client_secret":"s"}`
	resp := doCreateSSO(t, ctx, ts, token, orgID, body)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create with listed issuer %s: got %d, want 201", mock.Server.URL, resp.StatusCode)
	}
	var created ssoResponse
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if created.IssuerURL != mock.Server.URL {
		t.Errorf("issuer_url = %q, want %q", created.IssuerURL, mock.Server.URL)
	}
}

func TestPatchSSO_RefusesUnsafeIssuer(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	mock := testutil.NewMockOIDC(t, testutil.WithSharedKey())
	srv, ts := newOIDCTestServer(t, db, mock)
	token, orgID := enterpriseOwner(t, ctx, db, srv, ts, "issuer-patch@example.com")

	const stored = "https://idp.example.com"
	createResp := doCreateSSO(t, ctx, ts, token, orgID,
		`{"display_name":"IdP","issuer_url":"`+stored+`","client_id":"c","client_secret":"s"}`)
	createResp.Body.Close() //nolint:errcheck,gosec // G104
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("create: got %d, want 201", createResp.StatusCode)
	}

	for _, issuerURL := range unsafeIssuerURLs {
		resp := doPatchSSO(t, ctx, ts, token, orgID, `{"issuer_url":"`+issuerURL+`"}`)
		requireIssuerURLProblem(t, resp, issuerURL)
		resp.Body.Close() //nolint:errcheck,gosec // G104
	}

	row, err := db.GetSSOConnection(ctx, mustParseUUID(t, orgID))
	if err != nil || row == nil {
		t.Fatalf("GetSSOConnection: %v", err)
	}
	if row.IssuerUrl != stored {
		t.Errorf("stored issuer_url = %q after refused updates, want %q", row.IssuerUrl, stored)
	}
}

// countingListener starts an HTTP server on 127.0.0.1 that answers 200 to every
// request and counts them, so a test can prove that no request reached it.
func countingListener(t *testing.T) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	listener := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(listener.Close)
	return listener, &hits
}

// TestOIDCStart_UnlistedPrivateIssuerIsNotFetched verifies that a stored
// connection whose issuer is a private address the operator did not list (a row
// written directly through the store, which does not validate the issuer)
// cannot make the server fetch it.
// Not parallel: it replaces the default logger to check the record.
func TestOIDCStart_UnlistedPrivateIssuerIsNotFetched(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)

	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newOIDCTestServer(t, db, nil)
	listener, hits := countingListener(t)

	org := db.MustCreateOrg(t, ctx, "Unvalidated Issuer Org")
	key, err := config.DecodeEncryptionKey(testSSOEncryptionKey, "SSO_ENCRYPTION_KEY")
	if err != nil {
		t.Fatalf("decode key: %v", err)
	}
	secretEnc, err := crypto.Encrypt(key, []byte("secret"), org.ID[:])
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	conn, err := db.CreateSSOConnection(ctx, org.ID, "Unvalidated IdP", listener.URL, "client", secretEnc, nil, true)
	if err != nil {
		t.Fatalf("CreateSSOConnection: %v", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/auth/oidc/"+conn.ID.String()+"/login", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := newSignInClient(t).Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusInternalServerError {
		t.Errorf("start with unlisted private issuer: got %d, want 500", resp.StatusCode)
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("unlisted private issuer received %d requests, want 0", n)
	}
	port := mustURLPort(t, listener.URL)
	requireOneErrorRecord(t, logRecordsWithPrefix(t, logs, "oidc "), "oidc init: build config",
		fmt.Sprintf("port: %s not found in allowlist", port))
}

// TestOIDCCallback_TokenEndpointOnUnlistedHostIsRefused verifies that a listed
// issuer cannot send the code exchange to a host the operator did not list.
// Not parallel: it replaces the default logger to check the record.
func TestOIDCCallback_TokenEndpointOnUnlistedHostIsRefused(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)

	db := testutil.NewTestDB(t)
	mock := testutil.NewMockOIDC(t, testutil.WithSharedKey())
	srv, ts := newOIDCTestServer(t, db, mock)
	orgID, connID := setupOIDCConnection(t, db, srv, ts, mock, "token-endpoint-owner@example.com", nil, true)
	listener, hits := countingListener(t)
	mock.SetTokenEndpoint("http://localhost:" + mustURLPort(t, listener.URL) + "/token")

	status := runOIDCCallback(t, ts, mock, orgID, connID)
	if status != http.StatusBadRequest {
		t.Errorf("callback with token endpoint on an unlisted host: got %d, want 400", status)
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("unlisted token endpoint received %d requests, want 0", n)
	}
	records := logRecordsWithPrefix(t, logs, "oidc ")
	if len(records) != 1 || records[0]["level"] != "ERROR" || records[0]["msg"] != "oidc callback: exchange code" ||
		!isGuardedClientRefusal(fmt.Sprint(records[0]["error"])) {
		t.Errorf("log records = %v, want one ERROR \"oidc callback: exchange code\" refused by the guarded client", records)
	}
}

// TestOIDCCallback_KeysOnUnlistedPortAreRefused verifies that a listed issuer
// cannot send the key fetch to a port the operator did not list, so the ID
// token's keys come only through the guarded client.
// Not parallel: it replaces the default logger to check the record.
func TestOIDCCallback_KeysOnUnlistedPortAreRefused(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)

	db := testutil.NewTestDB(t)
	mock := testutil.NewMockOIDC(t, testutil.WithSharedKey())
	srv, ts := newOIDCTestServer(t, db, mock)
	orgID, connID := setupOIDCConnection(t, db, srv, ts, mock, "jwks-owner@example.com", nil, true)
	listener, hits := countingListener(t)
	port := mustURLPort(t, listener.URL)
	mock.SetJWKSURI("http://127.0.0.1:" + port + "/keys")

	status := runOIDCCallback(t, ts, mock, orgID, connID)
	if status != http.StatusBadRequest {
		t.Errorf("callback with keys on an unlisted port: got %d, want 400", status)
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("unlisted key endpoint received %d requests, want 0", n)
	}
	requireOneErrorRecord(t, logRecordsWithPrefix(t, logs, "oidc "), "oidc callback: verify id token",
		fmt.Sprintf("port: %s not found in allowlist", port))
}

// TestOIDCCallback_TokenFromAnotherIssuerIsRefused verifies that the callback
// refuses an ID token another provider issued. Every test mock signs with one
// shared key, so that token's signature verifies against the connection's key
// set, and only the ID token's iss check refuses it. Each case builds its own
// server, so no provider discovery is cached between them; both list both
// mocks' ports.
// Not parallel: it replaces the default logger to check the record.
func TestOIDCCallback_TokenFromAnotherIssuerIsRefused(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)

	// newTwoIssuers returns the connection's provider, the other provider, and a
	// server with an enabled connection to the first that lists both. A user is
	// linked to the account both providers sign in as, so the two cases differ
	// only in which provider issues the token.
	newTwoIssuers := func(t *testing.T, owner string) (issuer, other *testutil.MockOIDC, ts *httptest.Server, orgID, connID string) {
		t.Helper()
		ctx := context.Background()
		db := testutil.NewTestDB(t)
		issuer = testutil.NewMockOIDC(t, testutil.WithSharedKey())
		other = testutil.NewMockOIDC(t, testutil.WithSharedKey())
		srv, ts := newOIDCTestServer(t, db, issuer, other)
		orgID, connID = setupOIDCConnection(t, db, srv, ts, issuer, owner, nil, true)
		user := db.MustCreateUser(t, ctx, issuer.Email, "Linked User", "", 0)
		db.MustCreateOrgMember(t, ctx, mustParseUUID(t, orgID), user.ID, "member")
		if err := db.UpsertUserIdentity(ctx, user.ID, "oidc:"+connID, issuer.Sub, issuer.Email); err != nil {
			t.Fatalf("UpsertUserIdentity: %v", err)
		}
		return issuer, other, ts, orgID, connID
	}

	// The control: the same two-provider setup signs in when the connection's own
	// provider issues the token, so the allowlist and the nonce flow are not what
	// refuses the other provider's token below.
	t.Run("own_issuer_signs_in", func(t *testing.T) {
		logs.Reset()
		issuer, _, ts, orgID, connID := newTwoIssuers(t, "own-issuer-owner@example.com")
		status, header := runOIDCCallbackAnswer(t, ts, issuer, orgID, connID)
		if status != http.StatusFound {
			t.Fatalf("callback with the connection's own token: got %d, want 302", status)
		}
		if cookieValue(&http.Response{Header: header}, "access_token") == "" {
			t.Error("callback with the connection's own token set no access_token cookie")
		}
		if records := logRecordsWithPrefix(t, logs, "oidc "); len(records) != 0 {
			t.Errorf("oidc log records = %v, want none", records)
		}
	})

	t.Run("token_from_other_issuer_is_refused", func(t *testing.T) {
		logs.Reset()
		issuer, other, ts, orgID, connID := newTwoIssuers(t, "other-issuer-owner@example.com")
		// The connection's discovery names the other provider's token endpoint, so the
		// code exchange returns an ID token whose iss is the other provider.
		issuer.SetTokenEndpoint(other.Server.URL + "/token")
		status, header := runOIDCCallbackAnswer(t, ts, other, orgID, connID)
		if status != http.StatusBadRequest {
			t.Errorf("callback with another issuer's token: got %d, want 400", status)
		}
		requireNoAuthCookies(t, &http.Response{Header: header})
		requireOneErrorRecord(t, logRecordsWithPrefix(t, logs, "oidc "), "oidc callback: verify id token",
			fmt.Sprintf("id token issued by a different provider, expected %q got %q", issuer.Server.URL, other.Server.URL))
	})
}

// runOIDCCallback starts a sign-in through connID, then calls the org's callback with
// the start's state and nonce, and returns the callback's status.
func runOIDCCallback(t *testing.T, ts *httptest.Server, mock *testutil.MockOIDC, orgID, connID string) int {
	t.Helper()
	status, _ := runOIDCCallbackAnswer(t, ts, mock, orgID, connID)
	return status
}

// runOIDCCallbackAnswer starts a sign-in through connID, tells mock the start's
// nonce, then calls the org's callback with the start's state and nonce, and returns
// the callback's status and headers.
func runOIDCCallbackAnswer(t *testing.T, ts *httptest.Server, mock *testutil.MockOIDC, orgID, connID string) (int, http.Header) {
	t.Helper()
	ctx := context.Background()
	client := &http.Client{CheckRedirect: noRedirect} // no jar: the callback carries the start's cookies explicitly
	startReq, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/auth/oidc/"+connID+"/login", nil)
	if err != nil {
		t.Fatalf("new start request: %v", err)
	}
	startResp, err := client.Do(startReq) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	startResp.Body.Close() //nolint:errcheck,gosec // G104
	if startResp.StatusCode != http.StatusFound {
		t.Fatalf("start: got %d, want 302", startResp.StatusCode)
	}
	var stateCookie, nonceCookie *http.Cookie
	for _, c := range startResp.Cookies() {
		switch c.Name {
		case "oauth_state":
			stateCookie = c
		case "oidc_nonce":
			nonceCookie = c
		}
	}
	if stateCookie == nil || nonceCookie == nil {
		t.Fatal("start set no oauth_state or oidc_nonce cookie")
	}
	mock.SetNonce(nonceCookie.Value)

	cbReq, err := http.NewRequestWithContext(ctx, http.MethodGet,
		ts.URL+signInCallbackPath(orgID)+"?code=mock-code&state="+url.QueryEscape(stateCookie.Value), nil)
	if err != nil {
		t.Fatalf("new callback request: %v", err)
	}
	cbReq.AddCookie(stateCookie)
	cbReq.AddCookie(nonceCookie)
	cbResp, err := client.Do(cbReq) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	cbResp.Body.Close() //nolint:errcheck,gosec // G104
	return cbResp.StatusCode, cbResp.Header
}

// isGuardedClientRefusal reports whether errText is a refusal by the safeurl
// dialer: a port or address outside the allowlist, or an IPv6 address, which it
// does not dial.
func isGuardedClientRefusal(errText string) bool {
	return strings.Contains(errText, "not found in allowlist") || strings.Contains(errText, "ipv6 blocked")
}

// TestOIDCDiscovery_ResponseSizeCapped verifies that discovery reads at most
// ssoMaxResponseBytes of a provider's response: an oversized document fails
// discovery with an error naming the limit, and a normal one is accepted.
func TestOIDCDiscovery_ResponseSizeCapped(t *testing.T) {
	t.Parallel()
	mock := testutil.NewMockOIDC(t, testutil.WithSharedKey())
	var oversized *httptest.Server
	oversized = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"issuer":%q,"padding":%q}`, oversized.URL, strings.Repeat("x", ssoMaxResponseBytes))
	}))
	t.Cleanup(oversized.Close)

	cfg := &config.Config{ //nolint:exhaustruct // test: only the SSO destination settings are read
		SSOPrivateHosts: "127.0.0.1",
		SSOPrivateCIDRs: "127.0.0.0/8",
		SSOPrivatePorts: mustURLPort(t, mock.Server.URL) + "," + mustURLPort(t, oversized.URL),
	}
	srv, err := NewServer(nil, cfg, ServerDeps{})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(srv.Close)
	ctx := context.Background()

	if _, err := srv.getOIDCProvider(ctx, mock.Server.URL); err != nil {
		t.Errorf("discovery of a normal document: %v", err)
	}
	_, err = srv.getOIDCProvider(ctx, oversized.URL)
	want := fmt.Sprintf("response body exceeds the size limit of %d bytes", ssoMaxResponseBytes)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("discovery of an oversized document: error = %v, want one containing %q", err, want)
	}
}

// TestOIDCProviderCache_Bounded verifies that the provider cache never holds
// more than maxCachedOIDCProviders entries: adding to a full cache evicts one
// entry and caches the newest provider.
func TestOIDCProviderCache_Bounded(t *testing.T) {
	t.Parallel()
	var cache oidcProviderCache
	first := &oidc.Provider{}
	cache.add("https://idp0.example.com", first)
	for i := 1; i < maxCachedOIDCProviders; i++ {
		cache.add(fmt.Sprintf("https://idp%d.example.com", i), &oidc.Provider{})
	}

	if got := cache.add("https://idp0.example.com", &oidc.Provider{}); got != first {
		t.Error("add of a cached issuer did not return the cached provider")
	}
	for i := range 3 {
		issuer := fmt.Sprintf("https://newer%d.example.com", i)
		newest := &oidc.Provider{}
		if got := cache.add(issuer, newest); got != newest {
			t.Errorf("add of %s to a full cache did not return the given provider", issuer)
		}
		if got, cached := cache.get(issuer); !cached || got != newest {
			t.Errorf("add of %s to a full cache did not cache it", issuer)
		}
		if n := len(cache.providers); n != maxCachedOIDCProviders {
			t.Errorf("cache holds %d providers after adding %s, want %d", n, issuer, maxCachedOIDCProviders)
		}
	}
}

func mustURLPort(t *testing.T, rawURL string) string {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse %q: %v", rawURL, err)
	}
	return u.Port()
}
