// ABOUTME: Tests of DBSC (Device Bound Session Credentials) registration: the offer on /auth/me
// ABOUTME: and the registration endpoint, driven by dbscBrowser over a TLS test server.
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
