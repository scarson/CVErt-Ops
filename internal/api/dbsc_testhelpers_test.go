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

	"github.com/scarson/cvert-ops/internal/auth"
	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// dbscServerOptions changes the defaults of newDBSCServer.
type dbscServerOptions struct {
	insecureCookies bool          // COOKIE_SECURE false, which keeps DBSC inactive
	deadline        time.Duration // replaces dbscRequestDeadline when not zero
}

// newDBSCServer starts a TLS test server in open registration mode, with
// COOKIE_SECURE on unless opts says otherwise, so that DBSC is active and Secure
// cookies flow as in a browser. EXTERNAL_URL is the server's own URL. The
// registration endpoint is mounted next to srv.Handler(), behind the client IP
// middleware its rate limit reads.
func newDBSCServer(t *testing.T, db *testutil.TestDB, opts dbscServerOptions) (*Server, *httptest.Server) {
	t.Helper()
	cfg := &config.Config{ //nolint:exhaustruct // test: only relevant fields set
		JWTSecret:           testJWTSecret,
		RegistrationMode:    "open",
		Argon2MaxConcurrent: 5,
		MFAPendingTokenTTL:  5 * time.Minute,
		SSOEncryptionKey:    channelEncryptionKeyHex,
		CookieSecure:        !opts.insecureCookies,
	}
	srv, err := NewServer(db.Store, cfg, ServerDeps{})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if opts.deadline != 0 {
		srv.dbscDeadline = opts.deadline
	}
	mux := http.NewServeMux()
	mux.Handle("POST "+dbscRegisterPath, clientIPMiddleware(srv.trustedProxies)(http.HandlerFunc(srv.dbscRegisterHandler)))
	mux.Handle("/", srv.Handler())
	ts := httptest.NewUnstartedServer(mux)
	// The listener exists before the server starts, so the configuration is
	// complete before any request reads it.
	cfg.ExternalURL = "https://" + ts.Listener.Addr().String()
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
// registration proof carries the public key in its jwk header; a refresh proof
// does not.
func (b *dbscBrowser) proof(t *testing.T, jti string, registration bool) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.GetSigningMethod(b.alg), jwt.MapClaims{"jti": jti})
	tok.Header["typ"] = "dbsc+jwt"
	if registration {
		tok.Header["jwk"] = b.publicJWK(t)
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
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.ts.URL+path, http.NoBody)
	if err != nil {
		t.Fatalf("build DBSC request: %v", err)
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
	resp, err := b.client.Do(req) //nolint:gosec // G704 false positive: b.ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	b.recordChallenge(resp)
	return resp
}

// sessionChallengePattern matches a Secure-Session-Challenge header and captures
// the challenge and the session identifier.
var sessionChallengePattern = regexp.MustCompile(`^"([A-Za-z0-9_-]{43})";id="([^"]+)"$`)

// recordChallenge keeps the challenge and session identifier of a
// Secure-Session-Challenge header on resp, as Chrome does.
func (b *dbscBrowser) recordChallenge(resp *http.Response) {
	if m := sessionChallengePattern.FindStringSubmatch(resp.Header.Get("Secure-Session-Challenge")); m != nil {
		b.challenge, b.sessionID = m[1], m[2]
	}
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
