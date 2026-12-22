// ABOUTME: Test helpers for DBSC (Device Bound Session Credentials): a TLS test server and dbscBrowser, which
// ABOUTME: plays Chrome's side of DBSC with a software key, signing dbsc+jwt proofs as Chrome does (results Q2, Q10).
package api

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"golang.org/x/time/rate"

	"github.com/scarson/cvert-ops/internal/auth"
	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/secure"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// dbscServerOptions changes the defaults of newDBSCServer.
type dbscServerOptions struct {
	insecureCookies bool          // COOKIE_SECURE false, which keeps DBSC inactive
	dbscDisabled    bool          // DBSC_ENABLED false, which stops new registration offers
	deadline        time.Duration // replaces dbscRequestDeadline when not zero
	events          bool          // record security events with a real writer, srv.eventWriter
	// externalURLSuffix is appended to the EXTERNAL_URL that the server's configuration
	// is loaded from, for example "/" to test one written with a trailing slash. A test
	// that sets it cannot be parallel.
	externalURLSuffix string
	// frozenIPLimit gives the DBSC per-IP limiter its production burst and a
	// refill of one request per hour, so a test that drains it is not undone by
	// the production refill of five requests per second.
	frozenIPLimit bool
	// trustedProxies sets TRUSTED_PROXIES, so that requests from the test
	// client (127.0.0.1) can name their client address in X-Forwarded-For.
	trustedProxies string
}

// newDBSCServer starts a TLS test server in open registration mode, with
// COOKIE_SECURE and DBSC_ENABLED on unless opts says otherwise, so that DBSC is
// active and Secure cookies flow as in a browser. Config literals get no
// envDefault values, so both switches are set here. EXTERNAL_URL is the server's own URL. Every
// request goes through the production router, srv.Handler(), so routing, CSRF
// and the global middleware apply to the DBSC endpoints as in production. With
// opts.events, security events go to the test database through a real
// secure.EventWriter; read them with flushAndQueryEvents(t, srv.eventWriter,
// db, eventType).
func newDBSCServer(t *testing.T, db *testutil.TestDB, opts dbscServerOptions) (*Server, *httptest.Server) {
	t.Helper()
	cfg := &config.Config{ //nolint:exhaustruct // test: only relevant fields set
		JWTSecret:           testJWTSecret,
		RegistrationMode:    "open",
		Argon2MaxConcurrent: 5,
		MFAPendingTokenTTL:  5 * time.Minute,
		SSOEncryptionKey:    channelEncryptionKeyHex,
		CookieSecure:        !opts.insecureCookies,
		DBSCEnabled:         !opts.dbscDisabled,
		TrustedProxies:      opts.trustedProxies,
	}
	var deps ServerDeps
	if opts.events {
		deps.EventWriter = secure.NewEventWriter(db.Store)
	}
	srv, err := NewServer(db.Store, cfg, deps)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if opts.deadline != 0 {
		srv.dbscDeadline = opts.deadline
	}
	if opts.frozenIPLimit {
		srv.dbscIPLimiter.Stop()
		srv.dbscIPLimiter = newIPRateLimiter(rate.Every(time.Hour), dbscIPBurst, time.Hour)
	}
	ts := httptest.NewUnstartedServer(srv.Handler())
	// The listener exists before the server starts, so the configuration is
	// complete before any request reads it.
	cfg.ExternalURL = "https://" + ts.Listener.Addr().String()
	if opts.externalURLSuffix != "" {
		t.Setenv("DATABASE_URL", "postgres://test:test@localhost/test")
		t.Setenv("JWT_SECRET", testJWTSecret)
		t.Setenv("EXTERNAL_URL", cfg.ExternalURL+opts.externalURLSuffix)
		loaded, err := config.Load()
		if err != nil {
			t.Fatalf("load configuration: %v", err)
		}
		cfg.ExternalURL = loaded.ExternalURL
	}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	t.Cleanup(srv.Close)
	return srv, ts
}

// dbscBrowser plays Chrome's side of DBSC with a software key. Every request it
// sends carries the headers Chrome sends (results Q10): Origin of the test
// server, Sec-Fetch-Site: same-origin, Sec-Fetch-Mode: no-cors,
// Sec-Fetch-Dest: empty, an empty body, and no X-Requested-By.
type dbscBrowser struct {
	key       crypto.Signer // *ecdsa.PrivateKey or *rsa.PrivateKey
	alg       string
	sessionID string
	challenge string // last Secure-Session-Challenge seen
	cookies   http.CookieJar

	ts     *httptest.Server
	client *http.Client // sends cookies from and stores cookies in the jar

	// signAudience adds the aud claim Chrome adds with
	// DeviceBoundSessionsIncludeAudienceClaim: the URL the proof is sent to.
	signAudience bool
	// audience, when not "", is the aud claim of every proof instead.
	audience string
	// jwkExtra holds members added to the jwk header of registration proofs
	// beside the key's own.
	jwkExtra map[string]any
}

// newDBSCBrowser returns a browser with an empty cookie jar and a fresh key for
// alg ("ES256" or "RS256").
func newDBSCBrowser(t *testing.T, ts *httptest.Server, alg string) *dbscBrowser {
	t.Helper()
	var key crypto.Signer
	var err error
	switch alg {
	case "ES256":
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "RS256":
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	default:
		t.Fatalf("newDBSCBrowser: unsupported alg %q", alg)
	}
	if err != nil {
		t.Fatalf("generate %s key: %v", alg, err)
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookie jar: %v", err)
	}
	return &dbscBrowser{
		key:     key,
		alg:     alg,
		cookies: jar,
		ts:      ts,
		client:  &http.Client{Transport: ts.Client().Transport, Jar: jar},
	}
}

// useServer points the browser at ts, keeping its key, session, challenge and
// cookie jar. Cookies do not depend on the port, so the jar's cookies for
// another test server on the same host go to ts too.
func (b *dbscBrowser) useServer(ts *httptest.Server) {
	b.ts = ts
	b.client = &http.Client{Transport: ts.Client().Transport, Jar: b.cookies}
}

// publicJWK returns the browser key's public JWK as Chrome sends it.
func (b *dbscBrowser) publicJWK(t *testing.T) map[string]any {
	t.Helper()
	b64 := base64.RawURLEncoding.EncodeToString
	switch k := b.key.(type) {
	case *ecdsa.PrivateKey:
		raw, err := k.PublicKey.Bytes()
		if err != nil {
			t.Fatalf("ecdsa public key bytes: %v", err)
		}
		return map[string]any{"kty": "EC", "crv": "P-256", "x": b64(raw[1:33]), "y": b64(raw[33:65])}
	case *rsa.PrivateKey:
		return map[string]any{"kty": "RSA", "n": b64(k.N.Bytes()), "e": b64(big.NewInt(int64(k.E)).Bytes())}
	}
	t.Fatalf("publicJWK: unsupported key %T", b.key)
	return nil
}

// proof signs a dbsc+jwt proof for the challenge jti with the browser's key. A
// registration proof carries the public key, with b.jwkExtra, in its jwk
// header; a refresh proof does not. With b.signAudience or b.audience the proof
// carries an aud claim.
func (b *dbscBrowser) proof(t *testing.T, jti string, registration bool) string {
	t.Helper()
	claims := jwt.MapClaims{"jti": jti}
	switch {
	case b.audience != "":
		claims["aud"] = b.audience
	case b.signAudience && registration:
		claims["aud"] = b.ts.URL + dbscRegisterPath
	case b.signAudience:
		claims["aud"] = b.ts.URL + dbscRefreshPath
	}
	tok := jwt.NewWithClaims(jwt.GetSigningMethod(b.alg), claims)
	tok.Header["typ"] = "dbsc+jwt"
	if registration {
		jwk := b.publicJWK(t)
		for name, value := range b.jwkExtra {
			jwk[name] = value
		}
		tok.Header["jwk"] = jwk
	}
	s, err := tok.SignedString(b.key)
	if err != nil {
		t.Fatalf("sign DBSC proof: %v", err)
	}
	return s
}

// spaRequest sends a request the way the SPA does (JSON body, X-Requested-By),
// with the jar's cookies. The caller closes the body.
func (b *dbscBrowser) spaRequest(t *testing.T, ctx context.Context, method, path, body string) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, method, b.ts.URL+path, bytes.NewBufferString(body))
	if err != nil {
		t.Fatalf("build %s %s: %v", method, path, err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	resp, err := b.client.Do(req) //nolint:gosec // G704 false positive: b.ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	return resp
}

// signIn signs in with a password and fails the test unless the sign-in started
// a full session; the jar keeps its cookies. It returns the session's ID.
func (b *dbscBrowser) signIn(t *testing.T, ctx context.Context, email string) uuid.UUID {
	t.Helper()
	resp := b.spaRequest(t, ctx, http.MethodPost, "/api/v1/auth/login", fmt.Sprintf(`{"email":%q,"password":%q}`, email, testPassword))
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login of %s: got %d, want 200", email, resp.StatusCode)
	}
	return b.accessClaims(t).SessionID
}

// me sends GET /auth/me as the SPA does. The caller closes the body.
func (b *dbscBrowser) me(t *testing.T, ctx context.Context) *http.Response {
	t.Helper()
	return b.spaRequest(t, ctx, http.MethodGet, "/api/v1/auth/me", "")
}

// accessToken returns the access_token cookie the jar holds for the server.
func (b *dbscBrowser) accessToken(t *testing.T) string {
	t.Helper()
	u, err := url.Parse(b.ts.URL + "/")
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}
	for _, c := range b.cookies.Cookies(u) {
		if c.Name == "access_token" {
			return c.Value
		}
	}
	t.Fatal("cookie jar has no access_token")
	return ""
}

// setAccessToken replaces the access_token cookie the jar holds for the server.
func (b *dbscBrowser) setAccessToken(t *testing.T, token string) {
	t.Helper()
	u, err := url.Parse(b.ts.URL + "/")
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}
	b.cookies.SetCookies(u, []*http.Cookie{{Name: "access_token", Value: token, Path: "/", Secure: true, HttpOnly: true}}) //nolint:gosec // G124: test cookie jar entry, set as the server sets it
}

// accessClaims parses the jar's access token.
func (b *dbscBrowser) accessClaims(t *testing.T) *auth.AccessClaims {
	t.Helper()
	claims, err := auth.ParseAccessToken(b.accessToken(t), []byte(testJWTSecret), nil)
	if err != nil {
		t.Fatalf("parse access token: %v", err)
	}
	return claims
}

// registrationOfferPattern matches the Secure-Session-Registration header of an
// offer and captures its challenge.
var registrationOfferPattern = regexp.MustCompile(`^\(ES256 RS256\);path="/api/v1/auth/dbsc/register";challenge="([A-Za-z0-9_-]{43})"$`)

// offeredChallenge returns the challenge of the registration offer on resp,
// failing the test when there is none.
func offeredChallenge(t *testing.T, resp *http.Response) string {
	t.Helper()
	m := registrationOfferPattern.FindStringSubmatch(resp.Header.Get("Secure-Session-Registration"))
	if m == nil {
		t.Fatalf("Secure-Session-Registration = %q, want an offer matching %s",
			resp.Header.Get("Secure-Session-Registration"), registrationOfferPattern)
	}
	return m[1]
}

// offer sends GET /auth/me and returns the registration challenge it offers.
func (b *dbscBrowser) offer(t *testing.T, ctx context.Context) string {
	t.Helper()
	resp := b.me(t, ctx)
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("me: got %d, want 200", resp.StatusCode)
	}
	return offeredChallenge(t, resp)
}

// dbscRequest sends an empty POST to path with the headers Chrome puts on its
// DBSC requests, plus headers (a value of "" removes a header), and the jar's
// cookies. The caller closes the body.
func (b *dbscBrowser) dbscRequest(t *testing.T, ctx context.Context, path string, headers map[string]string) *http.Response {
	t.Helper()
	req, err := b.newDBSCRequest(ctx, path, headers)
	if err != nil {
		t.Fatalf("build DBSC request: %v", err)
	}
	resp, err := b.client.Do(req) //nolint:gosec // G704 false positive: b.ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	b.recordChallenge(resp.Header)
	return resp
}

// newDBSCRequest builds the request dbscRequest sends, without sending it, so a
// goroutine that must not call t.Fatalf can send it.
func (b *dbscBrowser) newDBSCRequest(ctx context.Context, path string, headers map[string]string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.ts.URL+path, http.NoBody)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Origin", b.ts.URL)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Sec-Fetch-Mode", "no-cors")
	req.Header.Set("Sec-Fetch-Dest", "empty")
	for name, value := range headers {
		if value == "" {
			req.Header.Del(name)
		} else {
			req.Header.Set(name, value)
		}
	}
	return req, nil
}

// refreshHeaders returns the headers of a DBSC refresh request for the
// browser's session, carrying proof when it is not "", with headers added or
// removed as dbscRequest describes.
func (b *dbscBrowser) refreshHeaders(proof string, headers map[string]string) map[string]string {
	all := map[string]string{"Sec-Secure-Session-Id": b.sessionID}
	if proof != "" {
		all["Secure-Session-Response"] = proof
	}
	for name, value := range headers {
		all[name] = value
	}
	return all
}

// dbscReply is a response of a DBSC endpoint with its body read and closed.
type dbscReply struct {
	StatusCode int
	Header     http.Header
	Body       []byte
	cookies    []*http.Cookie
}

// Cookies returns the cookies the response sets.
func (r dbscReply) Cookies() []*http.Cookie { return r.cookies }

// readDBSCReply reads resp's body; the caller closes it.
func readDBSCReply(resp *http.Response) (dbscReply, error) {
	body, err := io.ReadAll(resp.Body)
	return dbscReply{StatusCode: resp.StatusCode, Header: resp.Header, Body: body, cookies: resp.Cookies()}, err
}

// refresh sends a DBSC refresh request for the browser's session, as Chrome
// does: without proof first, then signed for the challenge it holds.
func (b *dbscBrowser) refresh(t *testing.T, ctx context.Context, proof string, headers map[string]string) dbscReply {
	t.Helper()
	resp := b.dbscRequest(t, ctx, dbscRefreshPath, b.refreshHeaders(proof, headers))
	defer resp.Body.Close() //nolint:errcheck // read-only body
	reply, err := readDBSCReply(resp)
	if err != nil {
		t.Fatalf("read refresh response: %v", err)
	}
	return reply
}

// signedRefresh sends a DBSC refresh request signed for the challenge the
// browser holds.
func (b *dbscBrowser) signedRefresh(t *testing.T, ctx context.Context) dbscReply {
	t.Helper()
	return b.refresh(t, ctx, b.proof(t, b.challenge, false), nil)
}

// refreshToken returns the refresh_token cookie the jar holds for the auth
// endpoints, or "" when it holds none.
func (b *dbscBrowser) refreshToken(t *testing.T) string {
	t.Helper()
	u, err := url.Parse(b.ts.URL + "/api/v1/auth/refresh")
	if err != nil {
		t.Fatalf("parse refresh URL: %v", err)
	}
	for _, c := range b.cookies.Cookies(u) {
		if c.Name == "refresh_token" {
			return c.Value
		}
	}
	return ""
}

// setRefreshToken replaces the refresh_token cookie the jar holds for the auth
// endpoints with token, as the server sets it; "" removes it.
func (b *dbscBrowser) setRefreshToken(t *testing.T, token string) {
	t.Helper()
	u, err := url.Parse(b.ts.URL + "/api/v1/auth/refresh")
	if err != nil {
		t.Fatalf("parse refresh URL: %v", err)
	}
	c := &http.Cookie{Name: "refresh_token", Value: token, Path: "/api/v1/auth", Secure: true, HttpOnly: true} //nolint:gosec // G124: test cookie jar entry, set as the server sets it
	if token == "" {
		c.MaxAge = -1
	}
	b.cookies.SetCookies(u, []*http.Cookie{c})
}

// sessionChallengePattern matches a Secure-Session-Challenge header and captures
// the challenge and the session identifier.
var sessionChallengePattern = regexp.MustCompile(`^"([A-Za-z0-9_-]{43})";id="([^"]+)"$`)

// recordChallenge keeps the challenge of a Secure-Session-Challenge header in
// the response header h, as Chrome does: Chrome files a challenge under the
// session it names and ignores one naming a session it does not hold. The
// browser holds at most one session, so it keeps a challenge naming that
// session, or, while it holds none (a registration response), takes the session
// the challenge names. A challenge naming another session is ignored.
func (b *dbscBrowser) recordChallenge(h http.Header) {
	m := sessionChallengePattern.FindStringSubmatch(h.Get("Secure-Session-Challenge"))
	if m == nil || (b.sessionID != "" && m[2] != b.sessionID) {
		return
	}
	b.challenge, b.sessionID = m[1], m[2]
}

// register sends a registration request signed for challenge, with headers
// added or removed as dbscRequest describes. The caller closes the body.
func (b *dbscBrowser) register(t *testing.T, ctx context.Context, challenge string, headers map[string]string) *http.Response {
	t.Helper()
	all := map[string]string{"Secure-Session-Response": b.proof(t, challenge, true)}
	for name, value := range headers {
		all[name] = value
	}
	return b.dbscRequest(t, ctx, dbscRegisterPath, all)
}
