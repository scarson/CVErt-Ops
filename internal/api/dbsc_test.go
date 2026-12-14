// ABOUTME: Tests of DBSC (Device Bound Session Credentials): the registration offer on /auth/me, the
// ABOUTME: registration endpoint and the refresh endpoint, driven by dbscBrowser over a TLS test server.
package api

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/auth"
	"github.com/scarson/cvert-ops/internal/secure"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// dbscKeyState is a browser session's DBSC key columns.
type dbscKeyState struct {
	publicKey  []byte // nil when no key is stored
	alg        string
	registered bool // dbsc_registered_at set
	confirmed  bool // dbsc_confirmed_at set
}

// readDBSCKeyState reads the session's DBSC key columns.
func readDBSCKeyState(t *testing.T, ctx context.Context, db *testutil.TestDB, sessionID uuid.UUID) dbscKeyState {
	t.Helper()
	var s dbscKeyState
	err := db.DB().QueryRowContext(ctx,
		`SELECT dbsc_public_key, COALESCE(dbsc_alg, ''), dbsc_registered_at IS NOT NULL, dbsc_confirmed_at IS NOT NULL
		   FROM browser_sessions WHERE id = $1`, sessionID).Scan(&s.publicKey, &s.alg, &s.registered, &s.confirmed)
	if err != nil {
		t.Fatalf("read DBSC key of session %s: %v", sessionID, err)
	}
	return s
}

// requireNoDBSCKey fails the test if the session has a DBSC key.
func requireNoDBSCKey(t *testing.T, ctx context.Context, db *testutil.TestDB, sessionID uuid.UUID) {
	t.Helper()
	if s := readDBSCKeyState(t, ctx, db, sessionID); s.publicKey != nil || s.alg != "" || s.registered {
		t.Errorf("session %s: key=%s alg=%q registered=%v, want no DBSC key", sessionID, s.publicKey, s.alg, s.registered)
	}
}

// challengeUse reports whether a challenge row exists for the plain challenge,
// and whether it is used and for which purpose.
func challengeUse(t *testing.T, ctx context.Context, db *testutil.TestDB, challenge string) (exists, used bool, purpose string) {
	t.Helper()
	hash := sha256.Sum256([]byte(challenge))
	err := db.DB().QueryRowContext(ctx,
		`SELECT used_at IS NOT NULL, purpose FROM dbsc_challenges WHERE challenge_hash = $1`, hash[:]).Scan(&used, &purpose)
	if err == sql.ErrNoRows {
		return false, false, ""
	}
	if err != nil {
		t.Fatalf("read challenge: %v", err)
	}
	return true, used, purpose
}

// requireJSONEqual fails the test unless got and want decode to the same JSON value.
func requireJSONEqual(t *testing.T, got []byte, want string) {
	t.Helper()
	var g, w any
	if err := json.Unmarshal(got, &g); err != nil {
		t.Fatalf("decode body %q: %v", got, err)
	}
	if err := json.Unmarshal([]byte(want), &w); err != nil {
		t.Fatalf("decode expected JSON: %v", err)
	}
	if !reflect.DeepEqual(g, w) {
		t.Errorf("body = %s, want %s", got, want)
	}
}

// requireJWKEqual fails the test unless the stored key is the browser's public JWK.
func requireJWKEqual(t *testing.T, b *dbscBrowser, stored []byte) {
	t.Helper()
	want, err := json.Marshal(b.publicJWK(t))
	if err != nil {
		t.Fatalf("encode JWK: %v", err)
	}
	requireJSONEqual(t, stored, string(want))
}

// signedInDBSCBrowser registers email, signs it in with b and returns the
// user's ID and the session the sign-in started.
func signedInDBSCBrowser(t *testing.T, ctx context.Context, b *dbscBrowser, email string) (uuid.UUID, uuid.UUID) {
	t.Helper()
	reg := doRegister(t, ctx, b.ts, email, testPassword)
	return uuid.MustParse(reg.UserID), b.signIn(t, ctx, email)
}

// ── Wire formats ─────────────────────────────────────────────────────────────

// TestDBSCWireFormats pins the header values and JSON Chrome 158 accepted in the
// prototype (results Q2 and Q7), and the challenge format: 32 random bytes,
// base64url without padding.
func TestDBSCWireFormats(t *testing.T) {
	t.Parallel()
	sessionID := uuid.MustParse("0b4e7f52-9a3c-4d1e-8f60-2c5a7b9d1e34")
	if got, want := registrationHeader("abc"), `(ES256 RS256);path="/api/v1/auth/dbsc/register";challenge="abc"`; got != want {
		t.Errorf("registrationHeader = %q, want %q", got, want)
	}
	if got, want := challengeHeader("abc", sessionID), `"abc";id="0b4e7f52-9a3c-4d1e-8f60-2c5a7b9d1e34"`; got != want {
		t.Errorf("challengeHeader = %q, want %q", got, want)
	}
	termination, err := json.Marshal(terminationInstructions("some-id"))
	if err != nil {
		t.Fatalf("encode termination: %v", err)
	}
	requireJSONEqual(t, termination, `{"session_identifier": "some-id", "continue": false}`)
	insecure, err := json.Marshal(sessionInstructions(sessionID, false))
	if err != nil {
		t.Fatalf("encode instructions: %v", err)
	}
	requireJSONEqual(t, insecure, `{
		"session_identifier": "0b4e7f52-9a3c-4d1e-8f60-2c5a7b9d1e34",
		"refresh_url": "/api/v1/auth/dbsc/refresh",
		"scope": {"include_site": false, "scope_specification": [{"type": "exclude", "path": "/assets/"}]},
		"credentials": [{"type": "cookie", "name": "access_token", "attributes": "Path=/; HttpOnly; SameSite=Lax"}]
	}`)

	seen := map[string]bool{}
	for range 10 {
		c, err := newDBSCChallenge()
		if err != nil {
			t.Fatalf("newDBSCChallenge: %v", err)
		}
		raw, err := base64.RawURLEncoding.DecodeString(c)
		if len(c) != 43 || err != nil || len(raw) != 32 {
			t.Errorf("challenge %q: length %d, decode error %v, %d bytes; want 43 characters of unpadded base64url for 32 bytes", c, len(c), err, len(raw))
		}
		if seen[c] {
			t.Errorf("challenge %q repeated", c)
		}
		seen[c] = true
	}
}

// ── Registration offer on /auth/me ───────────────────────────────────────────

// TestMe_OffersRegistration verifies that /auth/me offers DBSC registration for a
// session when cookies are Secure, ES256 first, and does not offer it again within
// the offer interval, so repeated calls do not spend Chrome's signing quota.
func TestMe_OffersRegistration(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	b := newDBSCBrowser(t, ts, "ES256")
	_, sessionID := signedInDBSCBrowser(t, ctx, b, "dbsc-offer@example.com")

	challenge := b.offer(t, ctx)
	if exists, used, purpose := challengeUse(t, ctx, db, challenge); !exists || used || purpose != "registration" {
		t.Errorf("offered challenge: exists=%v used=%v purpose=%q, want an unused registration challenge", exists, used, purpose)
	}
	var owner uuid.UUID
	hash := sha256.Sum256([]byte(challenge))
	if err := db.DB().QueryRowContext(ctx, `SELECT session_id FROM dbsc_challenges WHERE challenge_hash = $1`, hash[:]).Scan(&owner); err != nil {
		t.Fatalf("read challenge session: %v", err)
	}
	if owner != sessionID {
		t.Errorf("challenge stored for session %s, want %s", owner, sessionID)
	}

	resp := b.me(t, ctx)
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("second me: got %d, want 200", resp.StatusCode)
	}
	if got := resp.Header.Values("Secure-Session-Registration"); len(got) != 0 {
		t.Errorf("second me within the offer interval: Secure-Session-Registration = %q, want none", got)
	}
}

// requireNoOffer sends /auth/me and fails the test unless it answers 200 without
// a registration offer, and no registration challenge was stored.
func requireNoOffer(t *testing.T, ctx context.Context, db *testutil.TestDB, b *dbscBrowser) {
	t.Helper()
	resp := b.me(t, ctx)
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("me: got %d, want 200", resp.StatusCode)
	}
	if got := resp.Header.Values("Secure-Session-Registration"); len(got) != 0 {
		t.Errorf("Secure-Session-Registration = %q, want none", got)
	}
	var n int
	if err := db.DB().QueryRowContext(ctx, `SELECT count(*) FROM dbsc_challenges`).Scan(&n); err != nil {
		t.Fatalf("count challenges: %v", err)
	}
	if n != 0 {
		t.Errorf("%d challenges stored, want none", n)
	}
}

// TestMe_NoOfferWhenCookiesNotSecure verifies that DBSC stays inactive when
// COOKIE_SECURE is off: Chrome processes DBSC only over TLS.
func TestMe_NoOfferWhenCookiesNotSecure(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{insecureCookies: true})
	b := newDBSCBrowser(t, ts, "ES256")
	signedInDBSCBrowser(t, ctx, b, "dbsc-insecure@example.com")

	requireNoOffer(t, ctx, db, b)
}

// TestMe_NoOfferForTokenWithoutSession verifies that an access token issued
// outside a browser session (no sid) is not offered registration.
func TestMe_NoOfferForTokenWithoutSession(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	b := newDBSCBrowser(t, ts, "ES256")
	reg := doRegister(t, ctx, ts, "dbsc-nosid@example.com", testPassword)
	user, err := db.GetUserByID(ctx, uuid.MustParse(reg.UserID))
	if err != nil || user == nil {
		t.Fatalf("get user: %v", err)
	}
	token, err := auth.IssueAccessToken([]byte(testJWTSecret), user.ID, int(user.TokenVersion), uuid.Nil, accessTokenTTL)
	if err != nil {
		t.Fatalf("issue access token: %v", err)
	}
	b.setAccessToken(t, token)

	requireNoOffer(t, ctx, db, b)
}

// TestMe_OfferStoreErrorStillAnswers200 verifies that a store error while
// offering registration is logged as a warning and /auth/me still answers with
// the user's profile, without an offer: /auth/me must not fail because of DBSC.
func TestMe_OfferStoreErrorStillAnswers200(t *testing.T) {
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	b := newDBSCBrowser(t, ts, "ES256")
	userID, _ := signedInDBSCBrowser(t, ctx, b, "dbsc-offer-error@example.com")
	if _, err := db.DB().ExecContext(ctx,
		`ALTER TABLE dbsc_challenges ADD CONSTRAINT test_refuse_insert CHECK (false) NOT VALID`); err != nil {
		t.Fatalf("add refusing constraint: %v", err)
	}
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)

	resp := b.me(t, ctx)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("me: got %d, want 200", resp.StatusCode)
	}
	if got := resp.Header.Values("Secure-Session-Registration"); len(got) != 0 {
		t.Errorf("Secure-Session-Registration = %q, want none after a store error", got)
	}
	var body struct {
		UserID string `json:"user_id"`
		Email  string `json:"email"`
		Orgs   []any  `json:"orgs"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode me: %v", err)
	}
	if body.UserID != userID.String() || body.Email != "dbsc-offer-error@example.com" || len(body.Orgs) != 1 {
		t.Errorf("me body = %+v, want the user's profile with its one org", body)
	}

	records := logs.JSONRecords(t, "user_id", userID.String())
	if len(records) != 1 || records[0]["level"] != "WARN" || records[0]["msg"] != "me: offer dbsc registration" ||
		!strings.Contains(fmt.Sprint(records[0]["error"]), "test_refuse_insert") {
		t.Errorf("log records = %v, want one WARN \"me: offer dbsc registration\" naming test_refuse_insert", records)
	}
}

// ── Registration endpoint ────────────────────────────────────────────────────

// testDBSCRegister registers a signed-in session with a key for alg and checks
// the whole success response and the stored state.
func testDBSCRegister(t *testing.T, alg string) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	b := newDBSCBrowser(t, ts, alg)
	userID, sessionID := signedInDBSCBrowser(t, ctx, b, "dbsc-register-"+strings.ToLower(alg)+"@example.com")
	challenge := b.offer(t, ctx)

	resp := b.register(t, ctx, challenge, nil)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("register: got %d (%s), want 200", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}
	requireJSONEqual(t, body, `{
		"session_identifier": "`+sessionID.String()+`",
		"refresh_url": "/api/v1/auth/dbsc/refresh",
		"scope": {"include_site": false, "scope_specification": [{"type": "exclude", "path": "/assets/"}]},
		"credentials": [{"type": "cookie", "name": "access_token", "attributes": "Path=/; HttpOnly; SameSite=Lax; Secure"}]
	}`)

	// The access cookie: bound lifetime, signed for the session and the user's token_version.
	var access *http.Cookie
	for _, c := range resp.Cookies() {
		switch c.Name {
		case "access_token":
			access = c
		case "refresh_token":
			t.Errorf("registration sets refresh_token=%q (Max-Age %d), want the refresh cookie untouched", c.Value, c.MaxAge)
		}
	}
	if access == nil {
		t.Fatal("registration response sets no access_token")
	}
	if access.MaxAge != 600 || !access.Secure || !access.HttpOnly || access.Path != "/" {
		t.Errorf("access cookie Max-Age=%d secure=%v httponly=%v path=%q, want 600, Secure, HttpOnly, /",
			access.MaxAge, access.Secure, access.HttpOnly, access.Path)
	}
	claims, err := auth.ParseAccessToken(access.Value, []byte(testJWTSecret), nil)
	if err != nil {
		t.Fatalf("parse registration access token: %v", err)
	}
	user, err := db.GetUserByID(ctx, userID)
	if err != nil || user == nil {
		t.Fatalf("get user: %v", err)
	}
	if claims.SessionID != sessionID || claims.UserID != userID || claims.TokenVersion != int(user.TokenVersion) {
		t.Errorf("access token sid=%s user=%s token_version=%d, want %s, %s, %d",
			claims.SessionID, claims.UserID, claims.TokenVersion, sessionID, userID, user.TokenVersion)
	}
	if ttl := claims.ExpiresAt.Sub(claims.IssuedAt.Time); ttl != boundAccessTokenTTL {
		t.Errorf("access token lifetime = %v, want %v", ttl, boundAccessTokenTTL)
	}

	// The advance refresh challenge names the session and is stored for it.
	if b.sessionID != sessionID.String() || b.challenge == "" {
		t.Fatalf("Secure-Session-Challenge = %q, want a challenge naming session %s", resp.Header.Get("Secure-Session-Challenge"), sessionID)
	}
	if exists, used, purpose := challengeUse(t, ctx, db, b.challenge); !exists || used || purpose != "refresh" {
		t.Errorf("advance challenge: exists=%v used=%v purpose=%q, want an unused refresh challenge", exists, used, purpose)
	}
	if _, used, _ := challengeUse(t, ctx, db, challenge); !used {
		t.Error("registration challenge is not used after the registration")
	}

	state := readDBSCKeyState(t, ctx, db, sessionID)
	if state.alg != alg || !state.registered || state.confirmed {
		t.Errorf("session alg=%q registered=%v confirmed=%v, want %s, registered, unconfirmed", state.alg, state.registered, state.confirmed, alg)
	}
	requireJWKEqual(t, b, state.publicKey)
	requireSessionLive(t, ctx, db, sessionID)
}

func TestDBSCRegister_ES256(t *testing.T) { testDBSCRegister(t, "ES256") }

func TestDBSCRegister_RS256(t *testing.T) { testDBSCRegister(t, "RS256") }

// requireRegistrationRefused fails the test unless resp is a 400 that sets no cookie
// and sends no challenge.
func requireRegistrationRefused(t *testing.T, resp *http.Response) {
	t.Helper()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("register: got %d, want 400", resp.StatusCode)
	}
	if got := resp.Header.Values("Set-Cookie"); len(got) != 0 {
		t.Errorf("refused registration sets cookies %q, want none", got)
	}
	if got := resp.Header.Get("Secure-Session-Challenge"); got != "" {
		t.Errorf("refused registration sends Secure-Session-Challenge %q, want none", got)
	}
}

// TestDBSCRegister_RefusesCrossSite verifies that a registration whose
// Sec-Fetch-Site is not same-origin, or absent, is refused before anything is
// stored, and the challenge stays usable.
func TestDBSCRegister_RefusesCrossSite(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	b := newDBSCBrowser(t, ts, "ES256")
	_, sessionID := signedInDBSCBrowser(t, ctx, b, "dbsc-cross-site@example.com")
	challenge := b.offer(t, ctx)

	for _, site := range []string{"cross-site", "same-site", "none", ""} {
		resp := b.register(t, ctx, challenge, map[string]string{"Sec-Fetch-Site": site})
		resp.Body.Close() //nolint:errcheck,gosec // G104
		requireRegistrationRefused(t, resp)
	}
	requireNoDBSCKey(t, ctx, db, sessionID)
	if _, used, _ := challengeUse(t, ctx, db, challenge); used {
		t.Error("a refused cross-site registration used the challenge")
	}
}

// TestDBSCRegister_ReusedChallenge verifies that a registration challenge works
// once: a second registration with it, even with another key, is refused and the
// first key stays.
func TestDBSCRegister_ReusedChallenge(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	b := newDBSCBrowser(t, ts, "ES256")
	_, sessionID := signedInDBSCBrowser(t, ctx, b, "dbsc-reused@example.com")
	challenge := b.offer(t, ctx)

	first := b.register(t, ctx, challenge, nil)
	first.Body.Close() //nolint:errcheck,gosec // G104
	if first.StatusCode != http.StatusOK {
		t.Fatalf("first registration: got %d, want 200", first.StatusCode)
	}

	other := newDBSCBrowser(t, ts, "ES256")
	other.setAccessToken(t, b.accessToken(t))
	resp := other.register(t, ctx, challenge, nil)
	resp.Body.Close() //nolint:errcheck,gosec // G104
	requireRegistrationRefused(t, resp)
	requireJWKEqual(t, b, readDBSCKeyState(t, ctx, db, sessionID).publicKey)
}

// TestDBSCRegister_BadProof verifies that a proof whose signature does not match
// its jwk header is refused with 400, logged as a warning that names the
// verification error and not the proof, and stores nothing.
func TestDBSCRegister_BadProof(t *testing.T) {
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	b := newDBSCBrowser(t, ts, "ES256")
	_, sessionID := signedInDBSCBrowser(t, ctx, b, "dbsc-bad-proof@example.com")
	challenge := b.offer(t, ctx)

	// b's header and payload with another key's signature.
	own := strings.SplitN(b.proof(t, challenge, true), ".", 3)
	foreign := strings.SplitN(newDBSCBrowser(t, ts, "ES256").proof(t, challenge, true), ".", 3)
	forged := own[0] + "." + own[1] + "." + foreign[2]
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)

	resp := b.dbscRequest(t, ctx, dbscRegisterPath, map[string]string{"Secure-Session-Response": forged})
	resp.Body.Close() //nolint:errcheck,gosec // G104
	requireRegistrationRefused(t, resp)
	requireNoDBSCKey(t, ctx, db, sessionID)
	if _, used, _ := challengeUse(t, ctx, db, challenge); used {
		t.Error("a refused proof used the challenge")
	}

	records := logRecordsWithPrefix(t, logs, "dbsc register")
	if len(records) != 1 || records[0]["level"] != "WARN" || records[0]["msg"] != "dbsc register: proof refused" ||
		!strings.Contains(fmt.Sprint(records[0]["error"]), "signature") {
		t.Errorf("log records = %v, want one WARN \"dbsc register: proof refused\" naming the signature error", records)
	}
	if out := logs.String(); strings.Contains(out, forged) || strings.Contains(out, challenge) || strings.Contains(out, b.accessToken(t)) {
		t.Error("log output contains the proof, the challenge or the access cookie")
	}
}

// TestDBSCRegister_EndedSession verifies that a registration for a session that
// ended after the offer is refused and stores no key.
func TestDBSCRegister_EndedSession(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	b := newDBSCBrowser(t, ts, "ES256")
	_, sessionID := signedInDBSCBrowser(t, ctx, b, "dbsc-ended@example.com")
	challenge := b.offer(t, ctx)
	if err := db.EndBrowserSession(ctx, sessionID, "logout", time.Now()); err != nil {
		t.Fatalf("end session: %v", err)
	}

	resp := b.register(t, ctx, challenge, nil)
	resp.Body.Close() //nolint:errcheck,gosec // G104
	requireRegistrationRefused(t, resp)
	requireNoDBSCKey(t, ctx, db, sessionID)
}

// TestDBSCRegister_DeadlineExceeded verifies that the registration endpoint
// answers 503 when its work outlasts srv.dbscDeadline, here while a test
// transaction holds the session row's lock: Chrome holds the user's request
// while it waits, so the endpoint must answer well before Chrome gives up.
func TestDBSCRegister_DeadlineExceeded(t *testing.T) {
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{deadline: 200 * time.Millisecond})
	b := newDBSCBrowser(t, ts, "ES256")
	_, sessionID := signedInDBSCBrowser(t, ctx, b, "dbsc-deadline@example.com")
	challenge := b.offer(t, ctx)

	tx, err := db.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback() //nolint:errcheck // releases the lock; the transaction writes nothing
	if _, err := tx.ExecContext(ctx, "SELECT 1 FROM browser_sessions WHERE id = $1 FOR UPDATE", sessionID); err != nil {
		t.Fatalf("lock session: %v", err)
	}
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)

	clientCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	resp := b.register(t, clientCtx, challenge, nil)
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("register behind the session lock: got %d, want 503", resp.StatusCode)
	}
	if clientCtx.Err() != nil {
		t.Fatal("the 503 arrived after the client context expired")
	}
	if got := resp.Header.Values("Set-Cookie"); len(got) != 0 {
		t.Errorf("503 sets cookies %q, want none", got)
	}

	records := logRecordsWithPrefix(t, logs, "dbsc register")
	if len(records) != 1 || records[0]["level"] != "ERROR" || records[0]["msg"] != "dbsc register: store" {
		t.Errorf("log records = %v, want one ERROR \"dbsc register: store\"", records)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	requireNoDBSCKey(t, ctx, db, sessionID)
}

// TestDBSCRegister_RateLimited429 verifies that a registration over the per-IP
// rate limit answers 429 with Retry-After, which Chrome treats as temporary.
func TestDBSCRegister_RateLimited429(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newDBSCServer(t, db, dbscServerOptions{})
	b := newDBSCBrowser(t, ts, "ES256")
	_, sessionID := signedInDBSCBrowser(t, ctx, b, "dbsc-rate@example.com")
	challenge := b.offer(t, ctx)
	// Spend the client's remaining burst; the limiter refills one token per 6 s.
	for srv.rateLimiter.Allow("127.0.0.1") {
	}

	resp := b.register(t, ctx, challenge, nil)
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") != "60" {
		t.Errorf("register over the rate limit: got %d with Retry-After %q, want 429 with 60",
			resp.StatusCode, resp.Header.Get("Retry-After"))
	}
	requireNoDBSCKey(t, ctx, db, sessionID)
}

// TestDBSCRegister_IgnoresAccessCookie verifies that a registration finds its
// session from the challenge its proof signs, not from the access cookie the
// request carries: a proof for session S sent with session T's cookie registers
// S and leaves T alone (results Q9, the overwrite race).
func TestDBSCRegister_IgnoresAccessCookie(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	b := newDBSCBrowser(t, ts, "ES256")
	_, sessionS := signedInDBSCBrowser(t, ctx, b, "dbsc-cookie-s@example.com")
	challenge := b.offer(t, ctx)

	other := newDBSCBrowser(t, ts, "ES256")
	_, sessionT := signedInDBSCBrowser(t, ctx, other, "dbsc-cookie-t@example.com")
	b.setAccessToken(t, other.accessToken(t))

	resp := b.register(t, ctx, challenge, nil)
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("register with another session's cookie: got %d, want 200", resp.StatusCode)
	}
	if b.sessionID != sessionS.String() {
		t.Errorf("Secure-Session-Challenge names session %q, want %s", b.sessionID, sessionS)
	}
	if sid := b.accessClaims(t).SessionID; sid != sessionS {
		t.Errorf("registration access cookie names session %s, want %s", sid, sessionS)
	}
	requireJWKEqual(t, b, readDBSCKeyState(t, ctx, db, sessionS).publicKey)
	requireNoDBSCKey(t, ctx, db, sessionT)
	requireSessionLive(t, ctx, db, sessionT)
}

// ── Refresh endpoint ─────────────────────────────────────────────────────────

// registerDBSCSession registers b's signed-in session sessionID with b's key and
// fails the test unless the registration succeeds; b then holds the advance
// refresh challenge.
func registerDBSCSession(t *testing.T, ctx context.Context, b *dbscBrowser, sessionID uuid.UUID) {
	t.Helper()
	resp := b.register(t, ctx, b.offer(t, ctx), nil)
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("register: got %d, want 200", resp.StatusCode)
	}
	if b.sessionID != sessionID.String() || b.challenge == "" {
		t.Fatalf("after registration the browser holds session %q and challenge %q, want session %s and a challenge", b.sessionID, b.challenge, sessionID)
	}
}

// registeredDBSCBrowser registers email, signs it in with b and registers the
// session with b's key. It returns the user's ID and the session's ID. It spends
// three requests of the per-IP auth rate limit (burst 10): user registration,
// sign-in and DBSC registration.
func registeredDBSCBrowser(t *testing.T, ctx context.Context, b *dbscBrowser, email string) (uuid.UUID, uuid.UUID) {
	t.Helper()
	userID, sessionID := signedInDBSCBrowser(t, ctx, b, email)
	registerDBSCSession(t, ctx, b, sessionID)
	return userID, sessionID
}

// requireTermination fails the test unless resp ends the browser's DBSC session
// sessionIdentifier: 200, application/json, a body of exactly the two members
// session_identifier and continue (false), no cookie and no challenge. An empty
// 200 would count as a successful refresh in Chrome (results Q8).
func requireTermination(t *testing.T, resp dbscReply, sessionIdentifier string) {
	t.Helper()
	body := resp.Body
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("refresh: got %d (%s), want 200 with termination instructions", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("termination Content-Type = %q, want application/json", ct)
	}
	want, err := json.Marshal(map[string]any{"session_identifier": sessionIdentifier, "continue": false})
	if err != nil {
		t.Fatalf("encode expected termination: %v", err)
	}
	requireJSONEqual(t, body, string(want))
	if got := resp.Header.Values("Set-Cookie"); len(got) != 0 {
		t.Errorf("termination sets cookies %q, want none", got)
	}
	if got := resp.Header.Get("Secure-Session-Challenge"); got != "" {
		t.Errorf("termination sends Secure-Session-Challenge %q, want none", got)
	}
}

// requireRefreshChallenge fails the test unless resp asks for a proof: 403 with an
// empty body, a Secure-Session-Challenge naming sessionID, and no cookie. It
// returns the challenge.
func requireRefreshChallenge(t *testing.T, resp dbscReply, sessionID uuid.UUID) string {
	t.Helper()
	body := resp.Body
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("refresh: got %d (%s), want 403 with a challenge", resp.StatusCode, body)
	}
	if len(body) != 0 {
		t.Errorf("403 body = %q, want empty", body)
	}
	m := sessionChallengePattern.FindStringSubmatch(resp.Header.Get("Secure-Session-Challenge"))
	if m == nil || m[2] != sessionID.String() {
		t.Fatalf("Secure-Session-Challenge = %q, want a challenge naming session %s", resp.Header.Get("Secure-Session-Challenge"), sessionID)
	}
	if got := resp.Header.Values("Set-Cookie"); len(got) != 0 {
		t.Errorf("403 sets cookies %q, want none", got)
	}
	return m[1]
}

// requireRenewal fails the test unless resp renews the session: 200 with an
// empty body, an access cookie with the bound lifetime signed for the session,
// the user and the user's current token_version, and a next challenge naming the
// session, stored unused for it. It returns the refresh_token cookie the response
// sets, or nil.
func requireRenewal(t *testing.T, ctx context.Context, db *testutil.TestDB, resp dbscReply, userID, sessionID uuid.UUID) *http.Cookie {
	t.Helper()
	body := resp.Body
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("refresh: got %d (%s), want 200", resp.StatusCode, body)
	}
	if len(body) != 0 {
		t.Errorf("renewal body = %q, want empty", body)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}
	var access, refresh *http.Cookie
	for _, c := range resp.Cookies() {
		switch c.Name {
		case "access_token":
			access = c
		case "refresh_token":
			refresh = c
		}
	}
	if access == nil {
		t.Fatal("renewal sets no access_token")
	}
	if access.MaxAge != 600 || !access.Secure || !access.HttpOnly || access.Path != "/" {
		t.Errorf("access cookie Max-Age=%d secure=%v httponly=%v path=%q, want 600, Secure, HttpOnly, /",
			access.MaxAge, access.Secure, access.HttpOnly, access.Path)
	}
	claims, err := auth.ParseAccessToken(access.Value, []byte(testJWTSecret), nil)
	if err != nil {
		t.Fatalf("parse renewal access token: %v", err)
	}
	if tv := userTokenVersion(t, ctx, db, userID); claims.SessionID != sessionID || claims.UserID != userID || claims.TokenVersion != int(tv) {
		t.Errorf("access token sid=%s user=%s token_version=%d, want %s, %s, %d",
			claims.SessionID, claims.UserID, claims.TokenVersion, sessionID, userID, tv)
	}
	if ttl := claims.ExpiresAt.Sub(claims.IssuedAt.Time); ttl != boundAccessTokenTTL {
		t.Errorf("access token lifetime = %v, want %v", ttl, boundAccessTokenTTL)
	}
	m := sessionChallengePattern.FindStringSubmatch(resp.Header.Get("Secure-Session-Challenge"))
	if m == nil || m[2] != sessionID.String() {
		t.Fatalf("Secure-Session-Challenge = %q, want a next challenge naming session %s", resp.Header.Get("Secure-Session-Challenge"), sessionID)
	}
	if exists, used, purpose := challengeUse(t, ctx, db, m[1]); !exists || used || purpose != "refresh" {
		t.Errorf("next challenge: exists=%v used=%v purpose=%q, want an unused refresh challenge", exists, used, purpose)
	}
	return refresh
}

// requireUnconfirmed fails the test if the session's DBSC registration is confirmed.
func requireUnconfirmed(t *testing.T, ctx context.Context, db *testutil.TestDB, sessionID uuid.UUID) {
	t.Helper()
	if readDBSCKeyState(t, ctx, db, sessionID).confirmed {
		t.Errorf("session %s is confirmed, want unconfirmed", sessionID)
	}
}

// requireChallengeUnused fails the test unless the challenge is stored and unused.
func requireChallengeUnused(t *testing.T, ctx context.Context, db *testutil.TestDB, challenge string) {
	t.Helper()
	if exists, used, _ := challengeUse(t, ctx, db, challenge); !exists || used {
		t.Errorf("challenge exists=%v used=%v, want stored and unused", exists, used)
	}
}

// TestDBSCRefresh_ChallengeThenRenewal verifies the exchange Chrome starts with:
// a request without proof gets 403 and a new challenge naming the session; the
// signed proof gets 200 with an empty body, a bound access cookie and the next
// challenge. The first renewal confirms the session and clears the refresh
// cookie; a later one does not touch the refresh cookie.
func TestDBSCRefresh_ChallengeThenRenewal(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	b := newDBSCBrowser(t, ts, "ES256")
	userID, sessionID := registeredDBSCBrowser(t, ctx, b, "dbsc-refresh@example.com")
	advance := b.challenge

	challenge := requireRefreshChallenge(t, b.refresh(t, ctx, "", nil), sessionID)
	if challenge == advance {
		t.Error("403 sent the advance challenge again, want a new one")
	}
	requireChallengeUnused(t, ctx, db, challenge)
	requireUnconfirmed(t, ctx, db, sessionID)

	resp := b.signedRefresh(t, ctx)
	refresh := requireRenewal(t, ctx, db, resp, userID, sessionID)
	if refresh == nil || refresh.Value != "" || refresh.MaxAge >= 0 || refresh.Path != "/api/v1/auth" {
		t.Errorf("first renewal refresh cookie = %+v, want refresh_token expired at /api/v1/auth", refresh)
	}
	var cleared bool
	for _, v := range resp.Header.Values("Set-Cookie") {
		cleared = cleared || strings.HasPrefix(v, "refresh_token=; Path=/api/v1/auth; Max-Age=0")
	}
	if !cleared {
		t.Errorf("Set-Cookie = %q, want one starting refresh_token=; Path=/api/v1/auth; Max-Age=0", resp.Header.Values("Set-Cookie"))
	}
	if got := b.refreshToken(t); got != "" {
		t.Error("the browser still holds a refresh cookie after the confirming renewal")
	}
	if _, used, _ := challengeUse(t, ctx, db, challenge); !used {
		t.Error("the signed challenge is not used after the renewal")
	}
	if !readDBSCKeyState(t, ctx, db, sessionID).confirmed {
		t.Error("the first renewal did not confirm the session")
	}
	if reason, unused := browserSessionState(t, ctx, db, sessionID); reason != "" || unused != 0 {
		t.Errorf("session end_reason=%q unused tokens=%d, want live with its refresh tokens retired", reason, unused)
	}

	if refresh := requireRenewal(t, ctx, db, b.signedRefresh(t, ctx), userID, sessionID); refresh != nil {
		t.Errorf("second renewal sets refresh cookie %+v, want none", refresh)
	}
}

// TestDBSCRefresh_AdvanceChallengeOneRoundTrip verifies that the challenge sent
// with the registration response signs the first refresh directly: one request,
// 200.
func TestDBSCRefresh_AdvanceChallengeOneRoundTrip(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	b := newDBSCBrowser(t, ts, "ES256")
	userID, sessionID := registeredDBSCBrowser(t, ctx, b, "dbsc-advance@example.com")
	advance := b.challenge

	requireRenewal(t, ctx, db, b.signedRefresh(t, ctx), userID, sessionID)
	if _, used, _ := challengeUse(t, ctx, db, advance); !used {
		t.Error("the advance challenge is not used after the renewal")
	}
	if !readDBSCKeyState(t, ctx, db, sessionID).confirmed {
		t.Error("the renewal did not confirm the session")
	}
}

// TestDBSCRefresh_ReplayedProof403 verifies that a proof for a challenge already
// used, which Chrome resends when it holds no newer challenge (results Q5), gets
// 403 with a new challenge: never accepted, never a termination, and the session
// row is unchanged.
func TestDBSCRefresh_ReplayedProof403(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	b := newDBSCBrowser(t, ts, "ES256")
	userID, sessionID := registeredDBSCBrowser(t, ctx, b, "dbsc-replay@example.com")

	proof := b.proof(t, b.challenge, false)
	requireRenewal(t, ctx, db, b.refresh(t, ctx, proof, nil), userID, sessionID)
	next := b.challenge
	before := browserSessionRow(t, ctx, db, sessionID)

	fresh := requireRefreshChallenge(t, b.refresh(t, ctx, proof, nil), sessionID)
	if fresh == next {
		t.Error("the 403 for a replayed proof sent the advance challenge again, want a new one")
	}
	requireChallengeUnused(t, ctx, db, fresh)
	requireChallengeUnused(t, ctx, db, next)
	if after := browserSessionRow(t, ctx, db, sessionID); after != before {
		t.Errorf("a replayed proof changed the session row:\n before %s\n after  %s", before, after)
	}
}

// TestDBSCRefresh_RS256 verifies the challenge and renewal exchange with an RS256
// key, which the prototype never refreshed with.
func TestDBSCRefresh_RS256(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	b := newDBSCBrowser(t, ts, "RS256")
	userID, sessionID := registeredDBSCBrowser(t, ctx, b, "dbsc-refresh-rs256@example.com")

	requireRefreshChallenge(t, b.refresh(t, ctx, "", nil), sessionID)
	requireRenewal(t, ctx, db, b.signedRefresh(t, ctx), userID, sessionID)
	if !readDBSCKeyState(t, ctx, db, sessionID).confirmed {
		t.Error("the RS256 renewal did not confirm the session")
	}
}

// TestDBSCRefresh_UnknownSession verifies that a session identifier that is not
// a UUID, or names no session, gets termination instructions echoing it, so
// Chrome deletes the session.
func TestDBSCRefresh_UnknownSession(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	b := newDBSCBrowser(t, ts, "ES256")

	for _, sid := range []string{"not-a-uuid", uuid.NewString()} {
		b.sessionID = sid
		requireTermination(t, b.refresh(t, ctx, "", nil), sid)
	}
}

// TestDBSCRefresh_EmptySessionID400 verifies that a refresh without
// Sec-Secure-Session-Id answers 400, sets no cookie and sends no challenge.
func TestDBSCRefresh_EmptySessionID400(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	b := newDBSCBrowser(t, ts, "ES256")

	resp := b.refresh(t, ctx, "", map[string]string{"Sec-Secure-Session-Id": ""})
	body := resp.Body
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("refresh without a session identifier: got %d (%s), want 400", resp.StatusCode, body)
	}
	if got := resp.Header.Values("Set-Cookie"); len(got) != 0 {
		t.Errorf("400 sets cookies %q, want none", got)
	}
	if got := resp.Header.Get("Secure-Session-Challenge"); got != "" {
		t.Errorf("400 sends Secure-Session-Challenge %q, want none", got)
	}
}

// TestDBSCRefresh_EndedSession verifies that a refresh of an ended session, with
// or without proof, gets termination instructions and leaves the row as it was
// ended.
func TestDBSCRefresh_EndedSession(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	b := newDBSCBrowser(t, ts, "ES256")
	_, sessionID := registeredDBSCBrowser(t, ctx, b, "dbsc-refresh-ended@example.com")
	challenge := b.challenge
	if err := db.EndBrowserSession(ctx, sessionID, "logout", time.Now()); err != nil {
		t.Fatalf("end session: %v", err)
	}

	requireTermination(t, b.refresh(t, ctx, "", nil), sessionID.String())
	requireTermination(t, b.refresh(t, ctx, b.proof(t, challenge, false), nil), sessionID.String())
	requireSessionEnded(t, ctx, db, sessionID, "logout")
	requireUnconfirmed(t, ctx, db, sessionID)
	requireChallengeUnused(t, ctx, db, challenge)
}

// TestDBSCRefresh_UnregisteredSession verifies that a refresh of a live session
// with no stored key gets termination instructions without ending the session:
// its refresh token keeps working.
func TestDBSCRefresh_UnregisteredSession(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	b := newDBSCBrowser(t, ts, "ES256")
	_, sessionID := signedInDBSCBrowser(t, ctx, b, "dbsc-refresh-unregistered@example.com")
	b.sessionID = sessionID.String()

	requireTermination(t, b.refresh(t, ctx, "", nil), sessionID.String())
	requireSessionLive(t, ctx, db, sessionID)
	requireNoDBSCKey(t, ctx, db, sessionID)

	res, err := postRefresh(ctx, ts.Client(), ts.URL, b.refreshToken(t))
	if err != nil {
		t.Fatalf("refresh token: %v", err)
	}
	if res.status != http.StatusOK || res.refreshToken == "" || res.accessToken == "" {
		t.Errorf("/auth/refresh after the termination: got %d with refresh cookie %t and access cookie %t, want 200 with both",
			res.status, res.refreshToken != "", res.accessToken != "")
	}
}

// TestDBSCRefresh_InvalidSignatureTerminates verifies that a proof that fails
// verification against the stored key ends the session (reason invalid_proof),
// records one auth.dbsc_proof_invalid warning, logs a warning without the proof,
// and gets termination instructions: such a proof can never become valid.
func TestDBSCRefresh_InvalidSignatureTerminates(t *testing.T) {
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newDBSCServer(t, db, dbscServerOptions{events: true})
	b := newDBSCBrowser(t, ts, "ES256")
	_, sessionID := registeredDBSCBrowser(t, ctx, b, "dbsc-refresh-forged@example.com")
	challenge := b.challenge
	forged := newDBSCBrowser(t, ts, "ES256").proof(t, challenge, false)
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)

	requireTermination(t, b.refresh(t, ctx, forged, nil), sessionID.String())
	requireSessionEnded(t, ctx, db, sessionID, "invalid_proof")
	requireUnconfirmed(t, ctx, db, sessionID)
	requireChallengeUnused(t, ctx, db, challenge)

	events := flushAndQueryEvents(t, srv.eventWriter, db, secure.EventAuthDBSCProofInvalid)
	if len(events) != 1 {
		t.Fatalf("%s events = %v, want exactly one", secure.EventAuthDBSCProofInvalid, events)
	}
	if events[0]["severity"] != secure.SeverityWarning {
		t.Errorf("event severity = %v, want %s", events[0]["severity"], secure.SeverityWarning)
	}
	if details, _ := events[0]["details"].(map[string]any); len(details) != 1 || details["session_id"] != sessionID.String() {
		t.Errorf("event details = %v, want only session_id %s", events[0]["details"], sessionID)
	}

	records := logRecordsWithPrefix(t, logs, "dbsc refresh")
	if len(records) != 1 || records[0]["level"] != "WARN" || records[0]["msg"] != "dbsc refresh: proof refused" ||
		records[0]["session_id"] != sessionID.String() || !strings.Contains(fmt.Sprint(records[0]["error"]), "signature") {
		t.Errorf("log records = %v, want one WARN \"dbsc refresh: proof refused\" naming the session and the signature error", records)
	}
	if strings.Contains(logs.String(), forged) {
		t.Error("log output contains the proof")
	}
}

// testDBSCRefreshUserState registers a session, applies change to its user, and
// verifies that a signed refresh ends the session with reason user_state and
// gets termination instructions.
func testDBSCRefreshUserState(t *testing.T, email string, change func(ctx context.Context, db *testutil.TestDB, userID uuid.UUID) error) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	b := newDBSCBrowser(t, ts, "ES256")
	userID, sessionID := registeredDBSCBrowser(t, ctx, b, email)
	challenge := b.challenge
	if err := change(ctx, db, userID); err != nil {
		t.Fatalf("change user: %v", err)
	}

	requireTermination(t, b.signedRefresh(t, ctx), sessionID.String())
	requireSessionEnded(t, ctx, db, sessionID, "user_state")
	requireUnconfirmed(t, ctx, db, sessionID)
	requireChallengeUnused(t, ctx, db, challenge)
}

func TestDBSCRefresh_DisabledUser(t *testing.T) {
	testDBSCRefreshUserState(t, "dbsc-refresh-disabled@example.com", func(ctx context.Context, db *testutil.TestDB, userID uuid.UUID) error {
		_, err := db.AdminDisableUser(ctx, userID)
		return err
	})
}

func TestDBSCRefresh_TokenVersionChanged(t *testing.T) {
	testDBSCRefreshUserState(t, "dbsc-refresh-version@example.com", func(ctx context.Context, db *testutil.TestDB, userID uuid.UUID) error {
		_, err := db.IncrementTokenVersion(ctx, userID)
		return err
	})
}

// TestDBSCRefresh_NewerSessionCookieEndsRefreshingSession verifies the
// newer-session rule (results Q9): a refresh carrying a live access cookie of a
// newer session ends the refreshing session (reason sign_in) and terminates it,
// so its late response cannot overwrite the newer sign-in's cookie. The rule
// applies only to an older refreshing session: the newer session refreshing with
// the older one's cookie gets a normal challenge.
func TestDBSCRefresh_NewerSessionCookieEndsRefreshingSession(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	const email = "dbsc-refresh-newer@example.com"
	older := newDBSCBrowser(t, ts, "ES256")
	_, olderID := registeredDBSCBrowser(t, ctx, older, email)
	newer := newDBSCBrowser(t, ts, "ES256")
	newerID := newer.signIn(t, ctx, email)
	registerDBSCSession(t, ctx, newer, newerID)
	olderAccess, newerAccess := older.accessToken(t), newer.accessToken(t)

	newer.setAccessToken(t, olderAccess)
	requireRefreshChallenge(t, newer.refresh(t, ctx, "", nil), newerID)
	requireSessionLive(t, ctx, db, olderID)
	requireSessionLive(t, ctx, db, newerID)

	older.setAccessToken(t, newerAccess)
	requireTermination(t, older.refresh(t, ctx, "", nil), olderID.String())
	requireSessionEnded(t, ctx, db, olderID, "sign_in")
	requireSessionLive(t, ctx, db, newerID)
}

// TestDBSCRefresh_NewerSessionRuleNeedsLiveCookieAndSession verifies that the
// newer-session rule ends nothing when the newer session's access cookie has
// expired, or when the newer session has ended: the older session gets a normal
// challenge.
func TestDBSCRefresh_NewerSessionRuleNeedsLiveCookieAndSession(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	const email = "dbsc-refresh-newer-rule@example.com"
	older := newDBSCBrowser(t, ts, "ES256")
	userID, olderID := registeredDBSCBrowser(t, ctx, older, email)
	newer := newDBSCBrowser(t, ts, "ES256")
	newerID := newer.signIn(t, ctx, email)

	expired, err := auth.IssueAccessToken([]byte(testJWTSecret), userID, int(userTokenVersion(t, ctx, db, userID)), newerID, -time.Minute)
	if err != nil {
		t.Fatalf("issue expired access token: %v", err)
	}
	older.setAccessToken(t, expired)
	requireRefreshChallenge(t, older.refresh(t, ctx, "", nil), olderID)
	requireSessionLive(t, ctx, db, olderID)

	if err := db.EndBrowserSession(ctx, newerID, "logout", time.Now()); err != nil {
		t.Fatalf("end newer session: %v", err)
	}
	older.setAccessToken(t, newer.accessToken(t))
	requireRefreshChallenge(t, older.refresh(t, ctx, "", nil), olderID)
	requireSessionLive(t, ctx, db, olderID)
}

// TestDBSCRefresh_DeadlineAnswers503 verifies that the refresh endpoint answers
// 503 when its work outlasts srv.dbscDeadline, here while a test transaction
// holds the session row's lock. The deadline is 1 s and the client waits 3 s, less
// than the 5 s production constant, so an implementation that ignores the field
// fails. Chrome treats 503 as temporary (results Q8).
func TestDBSCRefresh_DeadlineAnswers503(t *testing.T) {
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{deadline: time.Second})
	b := newDBSCBrowser(t, ts, "ES256")
	_, sessionID := registeredDBSCBrowser(t, ctx, b, "dbsc-refresh-deadline@example.com")
	challenge := b.challenge

	tx, err := db.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback() //nolint:errcheck // releases the lock; the transaction writes nothing
	if _, err := tx.ExecContext(ctx, "SELECT 1 FROM browser_sessions WHERE id = $1 FOR UPDATE", sessionID); err != nil {
		t.Fatalf("lock session: %v", err)
	}
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)

	clientCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	resp := b.signedRefresh(t, clientCtx)
	body := resp.Body
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("refresh behind the session lock: got %d (%s), want 503", resp.StatusCode, body)
	}
	if clientCtx.Err() != nil {
		t.Fatal("the 503 arrived after the client context expired")
	}
	if got := resp.Header.Values("Set-Cookie"); len(got) != 0 {
		t.Errorf("503 sets cookies %q, want none", got)
	}

	records := logRecordsWithPrefix(t, logs, "dbsc refresh")
	if len(records) != 1 || records[0]["level"] != "ERROR" || records[0]["msg"] != "dbsc refresh: renew session" {
		t.Errorf("log records = %v, want one ERROR \"dbsc refresh: renew session\"", records)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	requireUnconfirmed(t, ctx, db, sessionID)
	requireChallengeUnused(t, ctx, db, challenge)
}

// TestDBSCRefresh_StoreErrorAnswers503 verifies that a store error answers 503,
// which Chrome treats as temporary, both when issuing a challenge and when
// renewing; the failed renewal commits nothing.
func TestDBSCRefresh_StoreErrorAnswers503(t *testing.T) {
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	b := newDBSCBrowser(t, ts, "ES256")
	_, sessionID := registeredDBSCBrowser(t, ctx, b, "dbsc-refresh-store-error@example.com")
	challenge := b.challenge
	if _, err := db.DB().ExecContext(ctx,
		`ALTER TABLE dbsc_challenges ADD CONSTRAINT test_refuse_insert CHECK (false) NOT VALID`); err != nil {
		t.Fatalf("add refusing constraint: %v", err)
	}
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)

	for _, proof := range []string{"", b.proof(t, challenge, false)} {
		resp := b.refresh(t, ctx, proof, nil)
		body := resp.Body
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Errorf("refresh (proof %t) with challenge inserts refused: got %d (%s), want 503", proof != "", resp.StatusCode, body)
		}
		if got := resp.Header.Values("Set-Cookie"); len(got) != 0 {
			t.Errorf("503 sets cookies %q, want none", got)
		}
		if got := resp.Header.Get("Secure-Session-Challenge"); got != "" {
			t.Errorf("503 sends Secure-Session-Challenge %q, want none", got)
		}
	}
	requireUnconfirmed(t, ctx, db, sessionID)
	requireChallengeUnused(t, ctx, db, challenge)
	requireSessionLive(t, ctx, db, sessionID)

	records := logRecordsWithPrefix(t, logs, "dbsc refresh")
	if len(records) != 2 {
		t.Fatalf("log records = %v, want two ERROR records", records)
	}
	for i, msg := range []string{"dbsc refresh: issue challenge", "dbsc refresh: renew session"} {
		if records[i]["level"] != "ERROR" || records[i]["msg"] != msg || !strings.Contains(fmt.Sprint(records[i]["error"]), "test_refuse_insert") {
			t.Errorf("log record %d = %v, want ERROR %q naming test_refuse_insert", i, records[i], msg)
		}
	}
}

// TestDBSCRefresh_RateLimited429 verifies that a refresh over the per-IP rate
// limit answers 429 with Retry-After, which Chrome treats as temporary, and
// consumes nothing.
func TestDBSCRefresh_RateLimited429(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newDBSCServer(t, db, dbscServerOptions{})
	b := newDBSCBrowser(t, ts, "ES256")
	_, sessionID := registeredDBSCBrowser(t, ctx, b, "dbsc-refresh-rate@example.com")
	challenge := b.challenge
	// Spend the client's remaining burst; the limiter refills one token per 6 s.
	for srv.rateLimiter.Allow("127.0.0.1") {
	}

	resp := b.signedRefresh(t, ctx)
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") != "60" {
		t.Errorf("refresh over the rate limit: got %d with Retry-After %q, want 429 with 60",
			resp.StatusCode, resp.Header.Get("Retry-After"))
	}
	requireUnconfirmed(t, ctx, db, sessionID)
	requireChallengeUnused(t, ctx, db, challenge)
}

// TestDBSCRefresh_CrossSite400 verifies that a refresh whose Sec-Fetch-Site is
// not same-origin, or absent, is refused with 400 before anything is read or
// consumed, even with a valid proof.
func TestDBSCRefresh_CrossSite400(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	b := newDBSCBrowser(t, ts, "ES256")
	_, sessionID := registeredDBSCBrowser(t, ctx, b, "dbsc-refresh-cross-site@example.com")
	challenge := b.challenge
	proof := b.proof(t, challenge, false)

	for _, site := range []string{"cross-site", "same-site", "none", ""} {
		resp := b.refresh(t, ctx, proof, map[string]string{"Sec-Fetch-Site": site})
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("refresh with Sec-Fetch-Site %q: got %d, want 400", site, resp.StatusCode)
		}
		if got := resp.Header.Values("Set-Cookie"); len(got) != 0 {
			t.Errorf("Sec-Fetch-Site %q: 400 sets cookies %q, want none", site, got)
		}
	}
	requireUnconfirmed(t, ctx, db, sessionID)
	requireChallengeUnused(t, ctx, db, challenge)
}

// TestDBSCRefresh_ConfirmedThenRefreshToken401 verifies that once a DBSC refresh
// confirmed the session, the refresh cookie issued before the confirmation gets
// 401 at /auth/refresh with an auth.closed_session_refresh event (confirmed true)
// and revokes nothing.
func TestDBSCRefresh_ConfirmedThenRefreshToken401(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newDBSCServer(t, db, dbscServerOptions{events: true})
	b := newDBSCBrowser(t, ts, "ES256")
	userID, sessionID := registeredDBSCBrowser(t, ctx, b, "dbsc-refresh-confirmed@example.com")
	preConfirmation := b.refreshToken(t)
	if preConfirmation == "" {
		t.Fatal("the browser holds no refresh cookie before confirmation")
	}
	versionBefore := userTokenVersion(t, ctx, db, userID)

	requireRenewal(t, ctx, db, b.signedRefresh(t, ctx), userID, sessionID)

	res, err := postRefresh(ctx, ts.Client(), ts.URL, preConfirmation)
	if err != nil {
		t.Fatalf("refresh token: %v", err)
	}
	if res.status != http.StatusUnauthorized || res.accessToken != "" || res.refreshToken != "" {
		t.Errorf("/auth/refresh after confirmation: got %d with cookies %q, want 401 without auth cookies", res.status, res.setCookies)
	}
	requireClosedSessionRefreshEvent(t, srv.eventWriter, db, userID, sessionID, true)
	if v := userTokenVersion(t, ctx, db, userID); v != versionBefore {
		t.Errorf("token_version = %d, want %d unchanged", v, versionBefore)
	}
}

// TestDBSCRefresh_GraceWindowBeforeConfirmation verifies that a registered,
// unconfirmed session still rotates its refresh token through /auth/refresh, and
// the grace window answers a second presentation of the rotated token; after a
// DBSC refresh confirms the session, both tokens stop working.
func TestDBSCRefresh_GraceWindowBeforeConfirmation(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	b := newDBSCBrowser(t, ts, "ES256")
	userID, sessionID := registeredDBSCBrowser(t, ctx, b, "dbsc-refresh-grace@example.com")
	first := b.refreshToken(t)

	rotated, err := postRefresh(ctx, ts.Client(), ts.URL, first)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if rotated.status != http.StatusOK || rotated.refreshToken == "" {
		t.Fatalf("rotation of a registered, unconfirmed session: got %d (%s), want 200 with a refresh cookie", rotated.status, rotated.detail)
	}
	grace, err := postRefresh(ctx, ts.Client(), ts.URL, first)
	if err != nil {
		t.Fatalf("grace: %v", err)
	}
	if grace.status != http.StatusOK || grace.refreshToken == "" {
		t.Fatalf("second presentation inside the grace window: got %d (%s), want 200 with a refresh cookie", grace.status, grace.detail)
	}
	if refreshTokenJTI(t, grace.refreshToken) != refreshTokenJTI(t, rotated.refreshToken) {
		t.Error("the grace answer names another refresh token than the rotation")
	}

	requireRenewal(t, ctx, db, b.signedRefresh(t, ctx), userID, sessionID)

	for name, token := range map[string]string{"rotated": rotated.refreshToken, "first": first} {
		res, err := postRefresh(ctx, ts.Client(), ts.URL, token)
		if err != nil {
			t.Fatalf("refresh with %s token: %v", name, err)
		}
		if res.status != http.StatusUnauthorized || res.accessToken != "" || res.refreshToken != "" {
			t.Errorf("%s refresh token after confirmation: got %d with cookies %q, want 401 without auth cookies", name, res.status, res.setCookies)
		}
	}
}

// TestDBSCRefresh_SignInDuringConfirmation verifies that a signed confirmation
// waiting on the session row's lock while a sign-in ends the session decides on
// the ended session: termination, no confirmation, and the session's refresh
// tokens retired by the end (results Q9: the race the prototype could not delay).
func TestDBSCRefresh_SignInDuringConfirmation(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	b := newDBSCBrowser(t, ts, "ES256")
	_, sessionID := registeredDBSCBrowser(t, ctx, b, "dbsc-refresh-race@example.com")
	challenge := b.challenge

	reqCtx, cancel := context.WithTimeout(ctx, refreshRaceTimeout)
	defer cancel()
	req, err := b.newDBSCRequest(reqCtx, dbscRefreshPath, b.refreshHeaders(b.proof(t, challenge, false), nil))
	if err != nil {
		t.Fatalf("build refresh: %v", err)
	}
	tx, err := db.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin lock transaction: %v", err)
	}
	// finished is closed when the request goroutine exits; it stays nil if the test
	// fails before starting it. Rolling back is a no-op once tx committed.
	var finished chan struct{}
	t.Cleanup(func() {
		_ = tx.Rollback()
		if finished == nil {
			return
		}
		select {
		case <-finished:
		case <-time.After(refreshRaceTimeout):
			t.Errorf("refresh request still running %v after the test ended", refreshRaceTimeout)
		}
	})
	if _, err := tx.ExecContext(ctx, "SELECT 1 FROM browser_sessions WHERE id = $1 FOR UPDATE", sessionID); err != nil {
		t.Fatalf("lock session: %v", err)
	}

	type result struct {
		reply dbscReply
		err   error
	}
	results := make(chan result, 1)
	finished = make(chan struct{})
	go func() {
		defer close(finished)
		resp, err := b.client.Do(req) //nolint:gosec // G704 false positive: b.ts.URL is httptest.Server
		if err != nil {
			results <- result{err: err}
			return
		}
		defer resp.Body.Close() //nolint:errcheck // read-only body
		reply, err := readDBSCReply(resp)
		results <- result{reply, err}
	}()
	db.WaitForLockWait(t, ctx, "-- name: LockBrowserSession", finished)

	// End the session as a sign-in does, at a time no later renewal could write.
	endedAt := time.Now().Add(-time.Minute).UTC().Truncate(time.Microsecond)
	if _, err := tx.ExecContext(ctx,
		`UPDATE browser_sessions SET ended_at = $2, end_reason = 'sign_in' WHERE id = $1`, sessionID, endedAt); err != nil {
		t.Fatalf("end session: %v", err)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE refresh_tokens SET used_at = $2, replaced_by_jti = jti WHERE session_id = $1 AND used_at IS NULL`, sessionID, endedAt); err != nil {
		t.Fatalf("retire refresh tokens: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}

	res := <-results
	if res.err != nil {
		t.Fatalf("refresh request: %v", res.err)
	}
	requireTermination(t, res.reply, sessionID.String())
	requireSessionEnded(t, ctx, db, sessionID, "sign_in")
	requireUnconfirmed(t, ctx, db, sessionID)
	requireChallengeUnused(t, ctx, db, challenge)
	var tokens, retiredByEnd int
	if err := db.DB().QueryRowContext(ctx,
		`SELECT count(*), count(*) FILTER (WHERE used_at = $2 AND replaced_by_jti = jti)
		   FROM refresh_tokens WHERE session_id = $1`, sessionID, endedAt).Scan(&tokens, &retiredByEnd); err != nil {
		t.Fatalf("read refresh tokens: %v", err)
	}
	if tokens == 0 || retiredByEnd != tokens {
		t.Errorf("session has %d refresh tokens, %d retired by the end, want all retired by the end", tokens, retiredByEnd)
	}
}

// TestDBSCRefresh_LogsNoSecrets verifies that neither an accepted nor a refused
// refresh logs a proof, a challenge or a cookie value (testing pitfalls §11).
func TestDBSCRefresh_LogsNoSecrets(t *testing.T) {
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	b := newDBSCBrowser(t, ts, "ES256")
	userID, sessionID := registeredDBSCBrowser(t, ctx, b, "dbsc-refresh-secrets@example.com")

	secrets := []string{b.accessToken(t), b.refreshToken(t), b.challenge}
	accepted := b.proof(t, b.challenge, false)
	requireRenewal(t, ctx, db, b.refresh(t, ctx, accepted, nil), userID, sessionID)
	forged := newDBSCBrowser(t, ts, "ES256").proof(t, b.challenge, false)
	secrets = append(secrets, accepted, b.challenge, b.accessToken(t), forged)
	requireTermination(t, b.refresh(t, ctx, forged, nil), sessionID.String())

	out := logs.String()
	for i, s := range secrets {
		if s == "" {
			t.Fatalf("secret %d is empty", i)
		}
		if strings.Contains(out, s) {
			t.Errorf("log output contains secret %d (a proof, challenge or cookie value)", i)
		}
	}
	if records := logRecordsWithPrefix(t, logs, "dbsc refresh"); len(records) != 1 || records[0]["msg"] != "dbsc refresh: proof refused" {
		t.Errorf("log records = %v, want only the WARN \"dbsc refresh: proof refused\"", records)
	}
}
