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
	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"
	"golang.org/x/time/rate"

	"github.com/scarson/cvert-ops/internal/auth"
	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/metrics"
	"github.com/scarson/cvert-ops/internal/secure"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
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

// backdateSession moves the session's created_at an hour back, so that a session
// signed in after it is newer by the stored times, whatever the clock readings
// of the two sign-ins (testing pitfalls §16: clock readings are not ordered).
func backdateSession(t *testing.T, ctx context.Context, db *testutil.TestDB, sessionID uuid.UUID) {
	t.Helper()
	res, err := db.DB().ExecContext(ctx,
		`UPDATE browser_sessions SET created_at = created_at - interval '1 hour' WHERE id = $1`, sessionID)
	if err != nil {
		t.Fatalf("backdate session %s: %v", sessionID, err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		t.Fatalf("backdate session %s: %d rows (%v), want 1", sessionID, n, err)
	}
}

// dbscLogRecords returns the captured JSON records whose attribute key has value
// and whose message starts with prefix: the test's own records, selected by the
// session_id they name, or by the request_id of the request that logged them
// (the X-Request-Id response header) when they name no session.
func dbscLogRecords(t *testing.T, logs *testutil.CapturedLog, key, value, prefix string) []map[string]any {
	t.Helper()
	if value == "" {
		t.Fatalf("select log records: empty %s", key)
	}
	var records []map[string]any
	for _, r := range logs.JSONRecords(t, key, value) {
		if msg, _ := r["msg"].(string); strings.HasPrefix(msg, prefix) {
			records = append(records, r)
		}
	}
	return records
}

// requireOneDeadlineRecord fails the test unless records holds exactly one ERROR
// record with message msg whose error is the context deadline.
func requireOneDeadlineRecord(t *testing.T, records []map[string]any, msg string) {
	t.Helper()
	if len(records) != 1 || records[0]["level"] != "ERROR" || records[0]["msg"] != msg ||
		!strings.Contains(fmt.Sprint(records[0]["error"]), "context deadline exceeded") {
		t.Errorf("log records = %v, want one ERROR %q with error context deadline exceeded", records, msg)
	}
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

// TestDBSCBrowser_RecordChallenge pins how the test browser files a
// Secure-Session-Challenge, as Chrome does: under the session it names when the
// browser holds that session, or as the browser's session when it holds none. A
// challenge naming another session is ignored, so it cannot silently move the
// browser to that session.
func TestDBSCBrowser_RecordChallenge(t *testing.T) {
	t.Parallel()
	own, other := uuid.New(), uuid.New()
	withChallenge := func(challenge string, sessionID uuid.UUID) http.Header {
		return http.Header{"Secure-Session-Challenge": {challengeHeader(challenge, sessionID)}}
	}
	first, foreign, next := strings.Repeat("a", 43), strings.Repeat("b", 43), strings.Repeat("c", 43)
	b := &dbscBrowser{}

	b.recordChallenge(withChallenge(first, own))
	if b.sessionID != own.String() || b.challenge != first {
		t.Fatalf("browser without a session: holds session %q and challenge %q, want %s and %q", b.sessionID, b.challenge, own, first)
	}
	b.recordChallenge(withChallenge(foreign, other))
	if b.sessionID != own.String() || b.challenge != first {
		t.Errorf("challenge naming another session: holds session %q and challenge %q, want %s and %q unchanged", b.sessionID, b.challenge, own, first)
	}
	b.recordChallenge(withChallenge(next, own))
	if b.sessionID != own.String() || b.challenge != next {
		t.Errorf("challenge naming the browser's session: holds session %q and challenge %q, want %s and %q", b.sessionID, b.challenge, own, next)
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
	var stored int
	if err := db.DB().QueryRowContext(ctx, `SELECT count(*) FROM dbsc_challenges WHERE session_id = $1`, sessionID).Scan(&stored); err != nil {
		t.Fatalf("count challenges: %v", err)
	}
	if stored != 1 {
		t.Errorf("%d challenges stored for the session after the second me, want only the first offer's", stored)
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

// TestMe_OfferRequiresBothSwitches verifies that /auth/me offers registration
// only when COOKIE_SECURE and DBSC_ENABLED are both true, with each switch
// tested off while the other is on, and that DBSC_ENABLED=false does not stop a
// session registered earlier from renewing through the refresh endpoint.
func TestMe_OfferRequiresBothSwitches(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		opts  dbscServerOptions
		offer bool
	}{
		{"secure and enabled", dbscServerOptions{}, true},
		{"secure and disabled", dbscServerOptions{dbscDisabled: true}, false},
		{"insecure and enabled", dbscServerOptions{insecureCookies: true}, false},
		{"insecure and disabled", dbscServerOptions{insecureCookies: true, dbscDisabled: true}, false},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			db := testutil.NewTestDB(t)
			ctx := context.Background()
			_, ts := newDBSCServer(t, db, tc.opts)
			b := newDBSCBrowser(t, ts, "ES256")
			signedInDBSCBrowser(t, ctx, b, fmt.Sprintf("dbsc-switches-%d@example.com", i))
			if tc.offer {
				b.offer(t, ctx)
			} else {
				requireNoOffer(t, ctx, db, b)
			}
		})
	}

	t.Run("disabled keeps renewing registered sessions", func(t *testing.T) {
		t.Parallel()
		db := testutil.NewTestDB(t)
		ctx := context.Background()
		_, enabled := newDBSCServer(t, db, dbscServerOptions{})
		_, disabled := newDBSCServer(t, db, dbscServerOptions{dbscDisabled: true})
		b := newDBSCBrowser(t, enabled, "ES256")
		userID, sessionID := registeredDBSCBrowser(t, ctx, b, "dbsc-switches-renew@example.com")

		b.useServer(disabled)
		requireRefreshChallenge(t, b.refresh(t, ctx, "", nil), sessionID)
		requireRenewal(t, ctx, db, b.signedRefresh(t, ctx), userID, sessionID)
		if !readDBSCKeyState(t, ctx, db, sessionID).confirmed {
			t.Error("renewal on the disabled server did not confirm the session")
		}
	})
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

// TestDBSCRegister_RefusesScriptRequest verifies that page script cannot register
// a key it made. Script can read the offered challenge from /auth/me, and its
// request carries the session's cookies, but fetch and XMLHttpRequest send
// Secure-Session-Response only in a cors or same-origin request. A registration
// whose Sec-Fetch-Mode is not no-cors, the mode Chrome's own request has, is
// refused before anything is stored, with a warning that does not name the proof,
// the challenge or a cookie, and the challenge then registers the browser's key.
func TestDBSCRegister_RefusesScriptRequest(t *testing.T) {
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	b := newDBSCBrowser(t, ts, "ES256")
	_, sessionID := signedInDBSCBrowser(t, ctx, b, "dbsc-script@example.com")
	challenge := b.offer(t, ctx)
	proof := b.proof(t, challenge, true)
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)

	for _, mode := range []string{"cors", "same-origin", "navigate", ""} {
		t.Run("mode="+mode, func(t *testing.T) {
			resp := b.dbscRequest(t, ctx, dbscRegisterPath, map[string]string{"Secure-Session-Response": proof, "Sec-Fetch-Mode": mode})
			resp.Body.Close() //nolint:errcheck,gosec // G104
			requireRegistrationRefused(t, resp)

			records := dbscLogRecords(t, logs, "request_id", resp.Header.Get("X-Request-Id"), "dbsc register")
			if len(records) != 1 || records[0]["level"] != "WARN" || records[0]["msg"] != "dbsc register: Sec-Fetch-Mode is not no-cors" {
				t.Errorf("log records = %v, want one WARN \"dbsc register: Sec-Fetch-Mode is not no-cors\"", records)
			}
		})
	}
	for name, secret := range map[string]string{"proof": proof, "challenge": challenge, "access cookie": b.accessToken(t), "refresh cookie": b.refreshToken(t)} {
		if strings.Contains(logs.String(), secret) {
			t.Errorf("log output contains the %s", name)
		}
	}
	requireNoDBSCKey(t, ctx, db, sessionID)
	requireChallengeUnused(t, ctx, db, challenge)

	resp := b.register(t, ctx, challenge, nil)
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("register with the browser's own request: got %d, want 200", resp.StatusCode)
	}
}

// TestDBSCRegister_ReusedChallenge verifies that a registration challenge works
// once: a second registration with it, even with another key, is refused and the
// first key stays. The first registration is moved back past the registration
// lapse and the second request carries the session's cookies, so the used
// challenge is the only reason left to refuse it; a fresh challenge then
// registers the other key.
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
	requireUnconfirmed(t, ctx, db, sessionID)
	// The handler compares with Go's clock, so the lapsed time is read from it too.
	if _, err := db.DB().ExecContext(ctx, `UPDATE browser_sessions SET dbsc_registered_at = $2 WHERE id = $1`,
		sessionID, time.Now().Add(-dbscRegistrationLapse-time.Minute)); err != nil {
		t.Fatalf("lapse the registration: %v", err)
	}

	other := newDBSCBrowser(t, ts, "ES256")
	other.setAccessToken(t, b.accessToken(t))
	other.setRefreshToken(t, b.refreshToken(t))
	resp := other.register(t, ctx, challenge, nil)
	resp.Body.Close() //nolint:errcheck,gosec // G104
	requireRegistrationRefused(t, resp)
	requireJWKEqual(t, b, readDBSCKeyState(t, ctx, db, sessionID).publicKey)

	fresh, err := newDBSCChallenge()
	if err != nil {
		t.Fatalf("challenge: %v", err)
	}
	offered, err := db.OfferDBSCRegistration(ctx, sessionID, fresh, time.Now(), dbscRegistrationChallengeTTL, 0, dbscRegistrationLapse)
	if err != nil || !offered {
		t.Fatalf("offer a fresh challenge: offered %v, error %v; want offered", offered, err)
	}
	resp = other.register(t, ctx, fresh, nil)
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("registration with a fresh challenge and the same cookies: got %d, want 200", resp.StatusCode)
	}
	requireJWKEqual(t, other, readDBSCKeyState(t, ctx, db, sessionID).publicKey)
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

	records := dbscLogRecords(t, logs, "request_id", resp.Header.Get("X-Request-Id"), "dbsc register")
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
	srv, ts := newDBSCServer(t, db, dbscServerOptions{deadline: 200 * time.Millisecond})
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
	sent := time.Now()
	resp := b.register(t, clientCtx, challenge, nil)
	elapsed := time.Since(sent)
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("register behind the session lock: got %d, want 503", resp.StatusCode)
	}
	if clientCtx.Err() != nil {
		t.Fatal("the 503 arrived after the client context expired")
	}
	if elapsed < srv.dbscDeadline {
		t.Errorf("the 503 arrived after %v, before the %v deadline", elapsed, srv.dbscDeadline)
	}
	if got := resp.Header.Values("Set-Cookie"); len(got) != 0 {
		t.Errorf("503 sets cookies %q, want none", got)
	}

	requireOneDeadlineRecord(t, dbscLogRecords(t, logs, "request_id", resp.Header.Get("X-Request-Id"), "dbsc register"), "dbsc register: store")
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
	srv, ts := newDBSCServer(t, db, dbscServerOptions{frozenIPLimit: true})
	b := newDBSCBrowser(t, ts, "ES256")
	_, sessionID := signedInDBSCBrowser(t, ctx, b, "dbsc-rate@example.com")
	challenge := b.offer(t, ctx)
	// Spend the client's DBSC burst; the frozen limiter refills one token per hour.
	for srv.dbscIPLimiter.Allow("127.0.0.1") {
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
// request carries: a proof for session S sent with the cookie of T, an older
// session, registers S and leaves T alone (results Q9, the overwrite race).
func TestDBSCRegister_IgnoresAccessCookie(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	other := newDBSCBrowser(t, ts, "ES256")
	_, sessionT := signedInDBSCBrowser(t, ctx, other, "dbsc-cookie-t@example.com")
	backdateSession(t, ctx, db, sessionT)

	b := newDBSCBrowser(t, ts, "ES256")
	_, sessionS := signedInDBSCBrowser(t, ctx, b, "dbsc-cookie-s@example.com")
	challenge := b.offer(t, ctx)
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

// TestDBSCRegister_RequiresRefreshCookie verifies that a registration without
// the session's refresh cookie, or with one that does not parse, is refused with
// 400 before any store work: no key is stored, the challenge stays unused and
// the session keeps its refresh token.
func TestDBSCRegister_RequiresRefreshCookie(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	b := newDBSCBrowser(t, ts, "ES256")
	_, sessionID := signedInDBSCBrowser(t, ctx, b, "dbsc-register-no-refresh@example.com")
	challenge := b.offer(t, ctx)
	refreshToken := b.refreshToken(t)
	if refreshToken == "" {
		t.Fatal("the browser holds no refresh cookie after sign-in")
	}

	for name, value := range map[string]string{"no refresh cookie": "", "unparseable refresh cookie": "not-a-jwt"} {
		b.setRefreshToken(t, value)
		resp := b.register(t, ctx, challenge, nil)
		resp.Body.Close() //nolint:errcheck,gosec // G104
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: got %d, want 400", name, resp.StatusCode)
		}
		requireRegistrationRefused(t, resp)
	}
	requireNoDBSCKey(t, ctx, db, sessionID)
	requireChallengeUnused(t, ctx, db, challenge)
	requireSessionLive(t, ctx, db, sessionID)

	b.setRefreshToken(t, refreshToken)
	resp := b.register(t, ctx, challenge, nil)
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("register with the refresh cookie restored: got %d, want 200", resp.StatusCode)
	}
}

// TestDBSCRegister_AccessCookieAloneCannotRegister verifies that a client holding
// only a victim's access cookie, which reads the offered challenge from
// /auth/me, cannot register a key of its own for the victim's session, either
// without a refresh cookie or with the refresh cookie of its own session. The
// victim's session keeps no key and its refresh token stays unused.
func TestDBSCRegister_AccessCookieAloneCannotRegister(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	victim := newDBSCBrowser(t, ts, "ES256")
	_, victimSession := signedInDBSCBrowser(t, ctx, victim, "dbsc-victim@example.com")

	bare := newDBSCBrowser(t, ts, "ES256")
	bare.setAccessToken(t, victim.accessToken(t))
	challenge := bare.offer(t, ctx)
	resp := bare.register(t, ctx, challenge, nil)
	resp.Body.Close() //nolint:errcheck,gosec // G104
	requireRegistrationRefused(t, resp)

	withOwnRefresh := newDBSCBrowser(t, ts, "ES256")
	signedInDBSCBrowser(t, ctx, withOwnRefresh, "dbsc-thief@example.com")
	withOwnRefresh.setAccessToken(t, victim.accessToken(t))
	resp = withOwnRefresh.register(t, ctx, challenge, nil)
	resp.Body.Close() //nolint:errcheck,gosec // G104
	requireRegistrationRefused(t, resp)

	requireNoDBSCKey(t, ctx, db, victimSession)
	requireChallengeUnused(t, ctx, db, challenge)
	requireSessionLive(t, ctx, db, victimSession)
}

// TestDBSCRegister_NewerSessionCookieRefused verifies that a registration whose
// request carries the unexpired access cookie of another live session, created
// after the registering one, is refused with 400 and registers nothing: a sign-in
// replaced the registering session in this browser, and the registration's
// response would set the old session's cookie over the new one.
func TestDBSCRegister_NewerSessionCookieRefused(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	const email = "dbsc-register-newer@example.com"
	b := newDBSCBrowser(t, ts, "ES256")
	_, olderID := signedInDBSCBrowser(t, ctx, b, email)
	backdateSession(t, ctx, db, olderID)
	challenge := b.offer(t, ctx)
	newer := newDBSCBrowser(t, ts, "ES256")
	newerID := newer.signIn(t, ctx, email)
	b.setAccessToken(t, newer.accessToken(t))

	resp := b.register(t, ctx, challenge, nil)
	resp.Body.Close() //nolint:errcheck,gosec // G104
	requireRegistrationRefused(t, resp)
	requireNoDBSCKey(t, ctx, db, olderID)
	requireNoDBSCKey(t, ctx, db, newerID)
	requireChallengeUnused(t, ctx, db, challenge)
	requireSessionLive(t, ctx, db, olderID)
	requireSessionLive(t, ctx, db, newerID)
}

// TestDBSCRegister_StoresCanonicalJWK verifies that a registration whose jwk
// header carries members besides the key's own stores only the canonical key
// (kty, crv, x, y), and that refresh proofs verify against it.
func TestDBSCRegister_StoresCanonicalJWK(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	b := newDBSCBrowser(t, ts, "ES256")
	b.jwkExtra = map[string]any{"kid": "browser-key", "alg": "ES256", "use": "sig", "key_ops": []string{"verify"}}
	userID, sessionID := registeredDBSCBrowser(t, ctx, b, "dbsc-register-canonical@example.com")

	requireJWKEqual(t, b, readDBSCKeyState(t, ctx, db, sessionID).publicKey)
	requireRenewal(t, ctx, db, b.signedRefresh(t, ctx), userID, sessionID)
}

// TestDBSCRegister_AudienceMismatch503 verifies that a validly signed
// registration proof whose aud is another URL than EXTERNAL_URL's registration
// endpoint answers 503: the browser signs the URL it used, so EXTERNAL_URL is
// misconfigured, which no retry of the browser's can fix. The log is a WARN, not
// an ERROR: a registration proof is signed with a key of the sender's choosing,
// so any account holder can send one. Nothing is stored and the challenge stays
// unused.
func TestDBSCRegister_AudienceMismatch503(t *testing.T) {
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	b := newDBSCBrowser(t, ts, "ES256")
	_, sessionID := signedInDBSCBrowser(t, ctx, b, "dbsc-register-aud@example.com")
	challenge := b.offer(t, ctx)
	b.audience = "https://elsewhere.example" + dbscRegisterPath
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)

	resp := b.register(t, ctx, challenge, nil)
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("register with another aud: got %d, want 503", resp.StatusCode)
	}
	if got := resp.Header.Values("Set-Cookie"); len(got) != 0 {
		t.Errorf("503 sets cookies %q, want none", got)
	}
	requireNoDBSCKey(t, ctx, db, sessionID)
	requireChallengeUnused(t, ctx, db, challenge)

	records := dbscLogRecords(t, logs, "request_id", resp.Header.Get("X-Request-Id"), "dbsc register")
	if len(records) != 1 || records[0]["level"] != "WARN" || records[0]["msg"] != "dbsc register: proof aud is not EXTERNAL_URL" ||
		!strings.Contains(fmt.Sprint(records[0]["error"]), "elsewhere.example") {
		t.Errorf("log records = %v, want one WARN \"dbsc register: proof aud is not EXTERNAL_URL\" naming the aud", records)
	}
}

// TestDBSC_TrailingSlashExternalURL verifies that an EXTERNAL_URL written with a
// trailing slash still matches the aud Chrome signs, the endpoint's URL without
// a doubled slash, for both registration and refresh.
func TestDBSC_TrailingSlashExternalURL(t *testing.T) {
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{externalURLSuffix: "/"})
	b := newDBSCBrowser(t, ts, "ES256")
	b.signAudience = true
	userID, sessionID := registeredDBSCBrowser(t, ctx, b, "dbsc-trailing-slash@example.com")

	requireRenewal(t, ctx, db, b.signedRefresh(t, ctx), userID, sessionID)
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
// two requests of the per-IP auth rate limit (burst 10), user registration and
// sign-in, and one of the per-IP DBSC limit.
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
// cookie. Every later renewal clears it too: a browser that lost the confirming
// response, or stored a late /auth/refresh response, still holds a retired
// refresh cookie, which the SPA would otherwise present on every refresh.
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

	retired := b.refreshToken(t)
	resp := b.signedRefresh(t, ctx)
	requireRefreshCookieCleared(t, b, resp, requireRenewal(t, ctx, db, resp, userID, sessionID), "first renewal")
	if _, used, _ := challengeUse(t, ctx, db, challenge); !used {
		t.Error("the signed challenge is not used after the renewal")
	}
	if !readDBSCKeyState(t, ctx, db, sessionID).confirmed {
		t.Error("the first renewal did not confirm the session")
	}
	if reason, unused := browserSessionState(t, ctx, db, sessionID); reason != "" || unused != 0 {
		t.Errorf("session end_reason=%q unused tokens=%d, want live with its refresh tokens retired", reason, unused)
	}

	// The confirming response was lost: the browser still holds the retired cookie.
	b.setRefreshToken(t, retired)
	resp = b.signedRefresh(t, ctx)
	requireRefreshCookieCleared(t, b, resp, requireRenewal(t, ctx, db, resp, userID, sessionID), "second renewal")
}

// requireRefreshCookieCleared fails the test unless resp, the renewal named by
// what, set refresh, a refresh_token cookie expired at /api/v1/auth, with a
// Set-Cookie header starting refresh_token=; Path=/api/v1/auth; Max-Age=0, and
// the browser no longer holds a refresh cookie.
func requireRefreshCookieCleared(t *testing.T, b *dbscBrowser, resp dbscReply, refresh *http.Cookie, what string) {
	t.Helper()
	if refresh == nil || refresh.Value != "" || refresh.MaxAge >= 0 || refresh.Path != "/api/v1/auth" {
		t.Errorf("%s refresh cookie = %+v, want refresh_token expired at /api/v1/auth", what, refresh)
	}
	var cleared bool
	for _, v := range resp.Header.Values("Set-Cookie") {
		cleared = cleared || strings.HasPrefix(v, "refresh_token=; Path=/api/v1/auth; Max-Age=0")
	}
	if !cleared {
		t.Errorf("%s Set-Cookie = %q, want one starting refresh_token=; Path=/api/v1/auth; Max-Age=0", what, resp.Header.Values("Set-Cookie"))
	}
	if got := b.refreshToken(t); got != "" {
		t.Errorf("the browser still holds a refresh cookie after the %s", what)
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

// TestDBSCRefresh_AfterLogout verifies that a confirmed DBSC session ended by
// POST /auth/logout, sent as the SPA sends it with the bound access cookie, gets
// termination instructions at its next DBSC refresh, so Chrome deletes it.
func TestDBSCRefresh_AfterLogout(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	b := newDBSCBrowser(t, ts, "ES256")
	userID, sessionID := registeredDBSCBrowser(t, ctx, b, "dbsc-refresh-logout@example.com")
	requireRenewal(t, ctx, db, b.signedRefresh(t, ctx), userID, sessionID)
	if !readDBSCKeyState(t, ctx, db, sessionID).confirmed {
		t.Fatal("session is not confirmed after its first renewal")
	}

	resp := b.spaRequest(t, ctx, http.MethodPost, "/api/v1/auth/logout", "")
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("logout: got %d, want 200", resp.StatusCode)
	}
	requireSessionEnded(t, ctx, db, sessionID, "logout")

	requireTermination(t, b.signedRefresh(t, ctx), sessionID.String())
	requireSessionEnded(t, ctx, db, sessionID, "logout")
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
// verification against the stored key gets termination instructions, records one
// auth.dbsc_proof_invalid warning and logs a warning without the proof, but leaves
// the server session as it was: anyone who knows the session identifier can send
// such a proof, so it must not end the session.
func TestDBSCRefresh_InvalidSignatureTerminates(t *testing.T) {
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newDBSCServer(t, db, dbscServerOptions{events: true})
	b := newDBSCBrowser(t, ts, "ES256")
	_, sessionID := registeredDBSCBrowser(t, ctx, b, "dbsc-refresh-forged@example.com")
	challenge := b.challenge
	forged := newDBSCBrowser(t, ts, "ES256").proof(t, challenge, false)
	before := browserSessionRow(t, ctx, db, sessionID)
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)

	requireTermination(t, b.refresh(t, ctx, forged, nil), sessionID.String())
	if after := browserSessionRow(t, ctx, db, sessionID); after != before {
		t.Errorf("an invalid proof changed the session row:\n before %s\n after  %s", before, after)
	}
	requireSessionLive(t, ctx, db, sessionID)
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

	records := dbscLogRecords(t, logs, "session_id", sessionID.String(), "dbsc refresh")
	if len(records) != 1 || records[0]["level"] != "WARN" || records[0]["msg"] != "dbsc refresh: proof refused" || !strings.Contains(fmt.Sprint(records[0]["error"]), "signature") {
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
// newer-session rule (results Q9): a signed refresh carrying a live access
// cookie of a newer session ends the refreshing session (reason sign_in) and
// terminates it, so its late response cannot overwrite the newer sign-in's
// cookie. The rule runs only after the proof verified, so a request without a
// valid proof cannot end a session through it: the unsigned refresh gets a
// normal challenge. It applies only to an older refreshing session: the newer
// session refreshing with the older one's cookie renews normally.
func TestDBSCRefresh_NewerSessionCookieEndsRefreshingSession(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	const email = "dbsc-refresh-newer@example.com"
	older := newDBSCBrowser(t, ts, "ES256")
	userID, olderID := registeredDBSCBrowser(t, ctx, older, email)
	backdateSession(t, ctx, db, olderID)
	newer := newDBSCBrowser(t, ts, "ES256")
	newerID := newer.signIn(t, ctx, email)
	registerDBSCSession(t, ctx, newer, newerID)
	olderAccess, newerAccess := older.accessToken(t), newer.accessToken(t)

	newer.setAccessToken(t, olderAccess)
	requireRefreshChallenge(t, newer.refresh(t, ctx, "", nil), newerID)
	requireRenewal(t, ctx, db, newer.signedRefresh(t, ctx), userID, newerID)
	requireSessionLive(t, ctx, db, olderID)

	older.setAccessToken(t, newerAccess)
	requireRefreshChallenge(t, older.refresh(t, ctx, "", nil), olderID)
	requireSessionLive(t, ctx, db, olderID)

	challenge := older.challenge
	requireTermination(t, older.signedRefresh(t, ctx), olderID.String())
	requireSessionEnded(t, ctx, db, olderID, "sign_in")
	if _, used, _ := challengeUse(t, ctx, db, challenge); !used {
		t.Error("the signed challenge is unused, want it used by the request that ended the session")
	}
	requireUnconfirmed(t, ctx, db, olderID)
	if reason, _ := browserSessionState(t, ctx, db, newerID); reason != "" {
		t.Errorf("newer session end_reason = %q, want live", reason)
	}
}

// TestDBSCRefresh_ReplayedProofWithNewerCookieEndsNothing verifies that the
// newer-session rule applies only to a proof for an unused challenge: a captured
// proof that was already accepted, replayed with a newer session's access cookie
// (which its sender may hold for a session of their own), gets 403 with a fresh
// challenge and ends nothing.
func TestDBSCRefresh_ReplayedProofWithNewerCookieEndsNothing(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	const email = "dbsc-refresh-replay-newer@example.com"
	older := newDBSCBrowser(t, ts, "ES256")
	userID, olderID := registeredDBSCBrowser(t, ctx, older, email)
	backdateSession(t, ctx, db, olderID)
	replayed := older.proof(t, older.challenge, false)
	requireRenewal(t, ctx, db, older.refresh(t, ctx, replayed, nil), userID, olderID)
	newer := newDBSCBrowser(t, ts, "ES256")
	newer.signIn(t, ctx, email)
	before := browserSessionRow(t, ctx, db, olderID)

	older.setAccessToken(t, newer.accessToken(t))
	fresh := requireRefreshChallenge(t, older.refresh(t, ctx, replayed, nil), olderID)
	requireChallengeUnused(t, ctx, db, fresh)
	if after := browserSessionRow(t, ctx, db, olderID); after != before {
		t.Errorf("a replayed proof with a newer cookie changed the session row:\n before %s\n after  %s", before, after)
	}
}

// TestDBSCRefresh_NewerSessionRuleNeedsLiveCookieAndSession verifies that the
// newer-session rule ends nothing when the newer session's access cookie has
// expired, or when the newer session has ended: the older session's signed
// refresh renews it.
func TestDBSCRefresh_NewerSessionRuleNeedsLiveCookieAndSession(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	const email = "dbsc-refresh-newer-rule@example.com"
	older := newDBSCBrowser(t, ts, "ES256")
	userID, olderID := registeredDBSCBrowser(t, ctx, older, email)
	backdateSession(t, ctx, db, olderID)
	newer := newDBSCBrowser(t, ts, "ES256")
	newerID := newer.signIn(t, ctx, email)

	expired, err := auth.IssueAccessToken([]byte(testJWTSecret), userID, int(userTokenVersion(t, ctx, db, userID)), newerID, -time.Minute)
	if err != nil {
		t.Fatalf("issue expired access token: %v", err)
	}
	older.setAccessToken(t, expired)
	requireRenewal(t, ctx, db, older.signedRefresh(t, ctx), userID, olderID)
	if reason, _ := browserSessionState(t, ctx, db, olderID); reason != "" {
		t.Errorf("with an expired newer cookie: older session end_reason = %q, want live", reason)
	}

	if err := db.EndBrowserSession(ctx, newerID, "logout", time.Now()); err != nil {
		t.Fatalf("end newer session: %v", err)
	}
	older.setAccessToken(t, newer.accessToken(t))
	requireRenewal(t, ctx, db, older.signedRefresh(t, ctx), userID, olderID)
	if reason, _ := browserSessionState(t, ctx, db, olderID); reason != "" {
		t.Errorf("with an ended newer session's cookie: older session end_reason = %q, want live", reason)
	}
}

// TestDBSCRefresh_DeadlineAnswers503 verifies that the refresh endpoint answers
// 503 when its work outlasts srv.dbscDeadline, here while a test transaction
// holds the session row's lock. The deadline is 1 s and the client waits 3 s, less
// than the 5 s production constant, so an implementation that ignores the field
// fails. Chrome treats 503 as temporary (results Q8).
func TestDBSCRefresh_DeadlineAnswers503(t *testing.T) {
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newDBSCServer(t, db, dbscServerOptions{deadline: time.Second})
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
	sent := time.Now()
	resp := b.signedRefresh(t, clientCtx)
	elapsed := time.Since(sent)
	body := resp.Body
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("refresh behind the session lock: got %d (%s), want 503", resp.StatusCode, body)
	}
	if clientCtx.Err() != nil {
		t.Fatal("the 503 arrived after the client context expired")
	}
	if elapsed < srv.dbscDeadline {
		t.Errorf("the 503 arrived after %v, before the %v deadline", elapsed, srv.dbscDeadline)
	}
	if got := resp.Header.Values("Set-Cookie"); len(got) != 0 {
		t.Errorf("503 sets cookies %q, want none", got)
	}

	requireOneDeadlineRecord(t, dbscLogRecords(t, logs, "session_id", sessionID.String(), "dbsc refresh"), "dbsc refresh: renew session")
	if err := tx.Rollback(); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	requireUnconfirmed(t, ctx, db, sessionID)
	requireChallengeUnused(t, ctx, db, challenge)
}

// TestDBSCRefresh_StoreErrorAnswers503 verifies that a store error answers 503,
// which Chrome treats as temporary, both when issuing a challenge and when
// renewing, and that the failed renewal commits nothing. The test constraint
// refuses only new unused refresh challenges: consuming the presented challenge
// passes, so the signed renewal fails at its last step, storing the next
// challenge, after it confirmed the session and retired its refresh tokens, and
// all of that must roll back.
func TestDBSCRefresh_StoreErrorAnswers503(t *testing.T) {
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	b := newDBSCBrowser(t, ts, "ES256")
	_, sessionID := registeredDBSCBrowser(t, ctx, b, "dbsc-refresh-store-error@example.com")
	challenge := b.challenge
	if _, err := db.DB().ExecContext(ctx,
		`ALTER TABLE dbsc_challenges ADD CONSTRAINT test_refuse_unused_refresh CHECK (purpose <> 'refresh' OR used_at IS NOT NULL) NOT VALID`); err != nil {
		t.Fatalf("add refusing constraint: %v", err)
	}
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)

	for _, proof := range []string{"", b.proof(t, challenge, false)} {
		resp := b.refresh(t, ctx, proof, nil)
		body := resp.Body
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Errorf("refresh (proof %t) with new refresh challenges refused: got %d (%s), want 503", proof != "", resp.StatusCode, body)
		}
		if got := resp.Header.Values("Set-Cookie"); len(got) != 0 {
			t.Errorf("503 sets cookies %q, want none", got)
		}
		if got := resp.Header.Get("Secure-Session-Challenge"); got != "" {
			t.Errorf("503 sends Secure-Session-Challenge %q, want none", got)
		}
	}
	// The renewal's confirmation, token retirement and challenge use rolled back:
	// unconfirmed, the presented challenge unused, one unused refresh token.
	requireUnconfirmed(t, ctx, db, sessionID)
	requireChallengeUnused(t, ctx, db, challenge)
	requireSessionLive(t, ctx, db, sessionID)

	records := dbscLogRecords(t, logs, "session_id", sessionID.String(), "dbsc refresh")
	if len(records) != 2 {
		t.Fatalf("log records = %v, want two ERROR records", records)
	}
	for i, msg := range []string{"dbsc refresh: issue challenge", "dbsc refresh: renew session"} {
		if records[i]["level"] != "ERROR" || records[i]["msg"] != msg || !strings.Contains(fmt.Sprint(records[i]["error"]), "test_refuse_unused_refresh") {
			t.Errorf("log record %d = %v, want ERROR %q naming test_refuse_unused_refresh", i, records[i], msg)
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
	srv, ts := newDBSCServer(t, db, dbscServerOptions{frozenIPLimit: true})
	b := newDBSCBrowser(t, ts, "ES256")
	_, sessionID := registeredDBSCBrowser(t, ctx, b, "dbsc-refresh-rate@example.com")
	challenge := b.challenge
	// Spend the client's DBSC burst; the frozen limiter refills one token per hour.
	for srv.dbscIPLimiter.Allow("127.0.0.1") {
	}

	resp := b.signedRefresh(t, ctx)
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") != "60" {
		t.Errorf("refresh over the rate limit: got %d with Retry-After %q, want 429 with 60",
			resp.StatusCode, resp.Header.Get("Retry-After"))
	}
	requireUnconfirmed(t, ctx, db, sessionID)
	requireChallengeUnused(t, ctx, db, challenge)
}

// TestDBSCRefresh_SessionRateLimited429 verifies the per-session limit: once a
// session's refresh budget is spent, its next refresh, even signed, answers 429
// with Retry-After and consumes nothing, while another session refreshing from
// the same address is not limited.
func TestDBSCRefresh_SessionRateLimited429(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newDBSCServer(t, db, dbscServerOptions{})
	b := newDBSCBrowser(t, ts, "ES256")
	_, sessionID := registeredDBSCBrowser(t, ctx, b, "dbsc-refresh-session-rate@example.com")
	other := newDBSCBrowser(t, ts, "ES256")
	otherUserID, otherSessionID := registeredDBSCBrowser(t, ctx, other, "dbsc-refresh-session-rate-other@example.com")
	challenge := b.challenge
	before := browserSessionRow(t, ctx, db, sessionID)
	// Spend the session's burst from this address; the limiter refills one token per 10 s.
	for srv.dbscSessionLimiter.Allow(dbscSessionLimitKey(sessionID, "127.0.0.1")) {
	}

	resp := b.signedRefresh(t, ctx)
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") != "60" {
		t.Errorf("refresh over the session's limit: got %d with Retry-After %q, want 429 with 60",
			resp.StatusCode, resp.Header.Get("Retry-After"))
	}
	if got := resp.Header.Values("Set-Cookie"); len(got) != 0 {
		t.Errorf("429 sets cookies %q, want none", got)
	}
	requireChallengeUnused(t, ctx, db, challenge)
	if after := browserSessionRow(t, ctx, db, sessionID); after != before {
		t.Errorf("a rate-limited refresh changed the session row:\n before %s\n after  %s", before, after)
	}

	requireRenewal(t, ctx, db, other.signedRefresh(t, ctx), otherUserID, otherSessionID)
}

// TestDBSCRefresh_SessionLimitIsPerAddress verifies that the per-session limit
// counts each client address separately: a sender who knows a session
// identifier and spends its budget from one address does not hold the
// session's own browser, at another address, at 429.
func TestDBSCRefresh_SessionLimitIsPerAddress(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{trustedProxies: "127.0.0.1/32"})
	b := newDBSCBrowser(t, ts, "ES256")
	userID, sessionID := registeredDBSCBrowser(t, ctx, b, "dbsc-refresh-session-address@example.com")
	other := map[string]string{"X-Forwarded-For": "203.0.113.7"}

	allowed := 0
	for {
		resp := b.refresh(t, ctx, "", other)
		if resp.StatusCode == http.StatusTooManyRequests {
			break
		}
		requireRefreshChallenge(t, resp, sessionID)
		if allowed++; allowed > dbscSessionBurst {
			t.Fatalf("%d refreshes from one address allowed, want the limit to stop them at %d", allowed, dbscSessionBurst)
		}
	}
	if allowed != dbscSessionBurst {
		t.Errorf("refreshes allowed from one address = %d, want %d", allowed, dbscSessionBurst)
	}

	own := map[string]string{"X-Forwarded-For": "198.51.100.9"}
	requireRenewal(t, ctx, db, b.refresh(t, ctx, b.proof(t, b.challenge, false), own), userID, sessionID)
}

// TestDBSC_RequestsDoNotSpendLoginBudget verifies that the DBSC endpoints have
// their own per-IP limiter: more DBSC requests than the sign-in burst leave
// sign-in's budget untouched, so a browser renewing bound sessions cannot lock
// its address out of signing in.
func TestDBSC_RequestsDoNotSpendLoginBudget(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	const email = "dbsc-login-budget@example.com"
	b := newDBSCBrowser(t, ts, "ES256")
	signedInDBSCBrowser(t, ctx, b, email)

	stranger := newDBSCBrowser(t, ts, "ES256")
	for i := range 12 {
		unknown := uuid.NewString()
		if resp := stranger.refresh(t, ctx, "", map[string]string{"Sec-Secure-Session-Id": unknown}); resp.StatusCode != http.StatusOK {
			t.Fatalf("refresh %d of an unknown session: got %d, want 200 with termination instructions", i, resp.StatusCode)
		}
		resp := stranger.register(t, ctx, "unoffered", nil)
		resp.Body.Close() //nolint:errcheck,gosec // G104
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("registration %d without a refresh cookie: got %d, want 400", i, resp.StatusCode)
		}
	}

	b.signIn(t, ctx, email)
}

// TestDBSCRateLimiters pins the DBSC limiters NewServer builds: per IP, shared by
// both endpoints, 300 requests a minute with a burst of 100; per session, for
// the refresh endpoint, one request every 10 s with a burst of 10.
func TestDBSCRateLimiters(t *testing.T) {
	t.Parallel()
	srv, err := NewServer(nil, &config.Config{Argon2MaxConcurrent: 1}, ServerDeps{}) //nolint:exhaustruct // test: only limiter construction is read
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(srv.Close)
	if srv.dbscIPLimiter == srv.rateLimiter || srv.dbscSessionLimiter == srv.rateLimiter {
		t.Fatal("a DBSC limiter is the sign-in limiter")
	}
	if got := srv.dbscIPLimiter; got.r != rate.Limit(300.0/60) || got.burst != 100 {
		t.Errorf("per-IP DBSC limiter: rate %v burst %d, want %v burst 100", got.r, got.burst, rate.Limit(300.0/60))
	}
	if got := srv.dbscSessionLimiter; got.r != rate.Every(10*time.Second) || got.burst != 10 {
		t.Errorf("per-session DBSC limiter: rate %v burst %d, want %v burst 10", got.r, got.burst, rate.Every(10*time.Second))
	}
}

// TestDBSCRefresh_AudienceMismatch503 verifies that a refresh proof signed by the
// session's key whose aud is another URL than EXTERNAL_URL's refresh endpoint
// answers 503 with an ERROR log, and neither ends nor terminates anything: the
// proof is the browser's own, and EXTERNAL_URL is misconfigured. No security
// event is written.
func TestDBSCRefresh_AudienceMismatch503(t *testing.T) {
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newDBSCServer(t, db, dbscServerOptions{events: true})
	b := newDBSCBrowser(t, ts, "ES256")
	_, sessionID := registeredDBSCBrowser(t, ctx, b, "dbsc-refresh-aud@example.com")
	challenge := b.challenge
	before := browserSessionRow(t, ctx, db, sessionID)
	b.audience = "https://elsewhere.example" + dbscRefreshPath
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)

	resp := b.signedRefresh(t, ctx)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("refresh with another aud: got %d (%s), want 503", resp.StatusCode, resp.Body)
	}
	if got := resp.Header.Values("Set-Cookie"); len(got) != 0 {
		t.Errorf("503 sets cookies %q, want none", got)
	}
	if after := browserSessionRow(t, ctx, db, sessionID); after != before {
		t.Errorf("an aud mismatch changed the session row:\n before %s\n after  %s", before, after)
	}
	requireSessionLive(t, ctx, db, sessionID)
	requireChallengeUnused(t, ctx, db, challenge)
	if events := flushAndQueryEvents(t, srv.eventWriter, db, secure.EventAuthDBSCProofInvalid); len(events) != 0 {
		t.Errorf("%s events = %v, want none", secure.EventAuthDBSCProofInvalid, events)
	}

	records := dbscLogRecords(t, logs, "session_id", sessionID.String(), "dbsc refresh")
	if len(records) != 1 || records[0]["level"] != "ERROR" || records[0]["msg"] != "dbsc refresh: proof aud is not EXTERNAL_URL" || !strings.Contains(fmt.Sprint(records[0]["error"]), "elsewhere.example") {
		t.Errorf("log records = %v, want one ERROR \"dbsc refresh: proof aud is not EXTERNAL_URL\" naming the session and the aud", records)
	}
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
	tx, results := signedRefreshBehindSessionLock(t, ctx, db, b, challenge, sessionID)

	// End the session as a sign-in does, with the production queries, at a time no
	// later renewal could write.
	endedAt := time.Now().Add(-time.Minute).UTC().Truncate(time.Microsecond)
	q := generated.New(tx)
	if err := q.EndBrowserSession(ctx, generated.EndBrowserSessionParams{Now: endedAt, EndReason: "sign_in", ID: sessionID}); err != nil {
		t.Fatalf("end session: %v", err)
	}
	if _, err := q.RetireSessionRefreshTokens(ctx, generated.RetireSessionRefreshTokensParams{Now: endedAt, SessionID: sessionID}); err != nil {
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

// dbscResult is the outcome of a DBSC request sent from a goroutine.
type dbscResult struct {
	reply dbscReply
	err   error
}

// signedRefreshBehindSessionLock sends b's refresh signed for challenge while the
// test holds the row lock of session sessionID, and returns once the request's
// LockBrowserSession is waiting on it: by then the request has loaded the
// session's key and verified the proof. The caller changes rows through tx,
// commits it, and then receives the response from the returned channel. If the
// test ends first, cleanup rolls tx back and waits for the request to finish.
func signedRefreshBehindSessionLock(t *testing.T, ctx context.Context, db *testutil.TestDB, b *dbscBrowser, challenge string, sessionID uuid.UUID) (*sql.Tx, <-chan dbscResult) {
	t.Helper()
	headers := b.refreshHeaders(b.proof(t, challenge, false), nil)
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

	results := make(chan dbscResult, 1)
	finished = make(chan struct{})
	go func() {
		defer close(finished)
		reqCtx, cancel := context.WithTimeout(ctx, refreshRaceTimeout)
		defer cancel()
		req, err := b.newDBSCRequest(reqCtx, dbscRefreshPath, headers)
		if err != nil {
			results <- dbscResult{err: err}
			return
		}
		resp, err := b.client.Do(req) //nolint:gosec // G704 false positive: b.ts.URL is httptest.Server
		if err != nil {
			results <- dbscResult{err: err}
			return
		}
		defer resp.Body.Close() //nolint:errcheck // read-only body
		reply, err := readDBSCReply(resp)
		results <- dbscResult{reply, err}
	}()
	db.WaitForLockWait(t, ctx, "-- name: LockBrowserSession", finished)
	return tx, results
}

// TestDBSCRefresh_KeyChangedAsksForFreshChallenge verifies that a signed refresh
// whose session registered its key again after the refresh loaded the key, while
// it waited for the session row's lock, gets 403 with a fresh challenge and is
// never terminated: the session stays live and unconfirmed and the signed
// challenge unused. A browser holding a replaced key fails at its next proof; this
// one holds the key now registered, and renews with the fresh challenge.
func TestDBSCRefresh_KeyChangedAsksForFreshChallenge(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	b := newDBSCBrowser(t, ts, "ES256")
	userID, sessionID := registeredDBSCBrowser(t, ctx, b, "dbsc-refresh-key-changed@example.com")
	challenge := b.challenge
	tx, results := signedRefreshBehindSessionLock(t, ctx, db, b, challenge, sessionID)

	// Register the key again, as a registration after the lapse does.
	if _, err := tx.ExecContext(ctx,
		`UPDATE browser_sessions SET dbsc_registered_at = dbsc_registered_at - interval '1 second' WHERE id = $1`, sessionID); err != nil {
		t.Fatalf("change registration time: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}

	res := <-results
	if res.err != nil {
		t.Fatalf("refresh request: %v", res.err)
	}
	fresh := requireRefreshChallenge(t, res.reply, sessionID)
	if fresh == challenge {
		t.Error("the 403 for a changed key sent the signed challenge again, want a fresh one")
	}
	requireChallengeUnused(t, ctx, db, fresh)
	requireChallengeUnused(t, ctx, db, challenge)
	requireSessionLive(t, ctx, db, sessionID)
	requireUnconfirmed(t, ctx, db, sessionID)

	b.challenge = fresh
	requireRenewal(t, ctx, db, b.signedRefresh(t, ctx), userID, sessionID)
}

// TestDBSCRefresh_IdleExpiredSession verifies that a refresh of a registered
// session past its idle expiry, with or without proof, gets termination
// instructions and changes nothing: the session row stays as it was and the
// signed challenge unused.
func TestDBSCRefresh_IdleExpiredSession(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	b := newDBSCBrowser(t, ts, "ES256")
	_, sessionID := registeredDBSCBrowser(t, ctx, b, "dbsc-refresh-idle@example.com")
	challenge := b.challenge
	if _, err := db.DB().ExecContext(ctx,
		`UPDATE browser_sessions SET idle_expires_at = now() - interval '1 hour' WHERE id = $1`, sessionID); err != nil {
		t.Fatalf("expire session: %v", err)
	}
	before := browserSessionRow(t, ctx, db, sessionID)

	requireTermination(t, b.refresh(t, ctx, "", nil), sessionID.String())
	requireTermination(t, b.refresh(t, ctx, b.proof(t, challenge, false), nil), sessionID.String())
	if after := browserSessionRow(t, ctx, db, sessionID); after != before {
		t.Errorf("a refresh of an idle-expired session changed the session row:\n before %s\n after  %s", before, after)
	}
	requireChallengeUnused(t, ctx, db, challenge)
}

// TestDBSC_CrossSiteRefusedBeforeRateLimit verifies that both endpoints check
// Sec-Fetch-Site before the per-IP rate limit: with the limit spent, a
// cross-site request still answers 400, which ends the attempt, while a
// same-origin request answers 429.
func TestDBSC_CrossSiteRefusedBeforeRateLimit(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newDBSCServer(t, db, dbscServerOptions{frozenIPLimit: true})
	b := newDBSCBrowser(t, ts, "ES256")
	_, sessionID := registeredDBSCBrowser(t, ctx, b, "dbsc-cross-site-limit@example.com")
	challenge := b.challenge
	proof := b.proof(t, challenge, false)
	// Spend the client's DBSC burst; the frozen limiter refills one token per hour.
	for srv.dbscIPLimiter.Allow("127.0.0.1") {
	}

	for _, tc := range []struct {
		site string
		want int
	}{{"cross-site", http.StatusBadRequest}, {"same-origin", http.StatusTooManyRequests}} {
		headers := map[string]string{"Sec-Fetch-Site": tc.site}
		if resp := b.refresh(t, ctx, proof, headers); resp.StatusCode != tc.want {
			t.Errorf("refresh with Sec-Fetch-Site %s over the rate limit: got %d, want %d", tc.site, resp.StatusCode, tc.want)
		}
		resp := b.register(t, ctx, "unoffered", headers)
		resp.Body.Close() //nolint:errcheck,gosec // G104
		if resp.StatusCode != tc.want {
			t.Errorf("register with Sec-Fetch-Site %s over the rate limit: got %d, want %d", tc.site, resp.StatusCode, tc.want)
		}
	}
	requireUnconfirmed(t, ctx, db, sessionID)
	requireChallengeUnused(t, ctx, db, challenge)
}

// requireDBSCUnavailable fails the test unless resp is a 503, which Chrome treats
// as temporary, that sets no cookie and sends no challenge.
func requireDBSCUnavailable(t *testing.T, resp dbscReply) {
	t.Helper()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("refresh: got %d (%s), want 503", resp.StatusCode, resp.Body)
	}
	if got := resp.Header.Values("Set-Cookie"); len(got) != 0 {
		t.Errorf("503 sets cookies %q, want none", got)
	}
	if got := resp.Header.Get("Secure-Session-Challenge"); got != "" {
		t.Errorf("503 sends Secure-Session-Challenge %q, want none", got)
	}
}

// TestDBSCRefresh_EndOlderSessionStoreError503 verifies that a store error while
// the newer-session rule ends the refreshing session, inside the renewal's
// transaction, answers 503 and logs one ERROR record for the renewal: the older
// session stays live and unconfirmed, and its signed challenge's use rolls back.
func TestDBSCRefresh_EndOlderSessionStoreError503(t *testing.T) {
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	const email = "dbsc-refresh-end-older-error@example.com"
	older := newDBSCBrowser(t, ts, "ES256")
	_, olderID := registeredDBSCBrowser(t, ctx, older, email)
	backdateSession(t, ctx, db, olderID)
	newer := newDBSCBrowser(t, ts, "ES256")
	newerID := newer.signIn(t, ctx, email)
	older.setAccessToken(t, newer.accessToken(t))
	challenge := older.challenge
	refuseSessionEnds(t, ctx, db)
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)

	requireDBSCUnavailable(t, older.signedRefresh(t, ctx))
	requireSessionLive(t, ctx, db, olderID)
	requireUnconfirmed(t, ctx, db, olderID)
	requireChallengeUnused(t, ctx, db, challenge)
	requireSessionLive(t, ctx, db, newerID)
	requireOneErrorRecord(t, dbscLogRecords(t, logs, "session_id", olderID.String(), "dbsc refresh"),
		"dbsc refresh: renew session", "test_refuse_end")
}

// TestDBSCRefresh_UserStateEndStoreError503 verifies that a store error while a
// renewal ends the session of a disabled user answers 503 and logs one ERROR
// record: the session stays live and unconfirmed, and the signed challenge unused.
func TestDBSCRefresh_UserStateEndStoreError503(t *testing.T) {
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	b := newDBSCBrowser(t, ts, "ES256")
	userID, sessionID := registeredDBSCBrowser(t, ctx, b, "dbsc-refresh-user-state-error@example.com")
	challenge := b.challenge
	if _, err := db.AdminDisableUser(ctx, userID); err != nil {
		t.Fatalf("disable user: %v", err)
	}
	refuseSessionEnds(t, ctx, db)
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)

	requireDBSCUnavailable(t, b.signedRefresh(t, ctx))
	requireSessionLive(t, ctx, db, sessionID)
	requireUnconfirmed(t, ctx, db, sessionID)
	requireChallengeUnused(t, ctx, db, challenge)
	requireOneErrorRecord(t, dbscLogRecords(t, logs, "session_id", sessionID.String(), "dbsc refresh"),
		"dbsc refresh: renew session", "test_refuse_end")
}

// TestDBSCRefresh_LogsNoSecrets verifies that neither the registration nor an
// accepted or a refused refresh logs a proof, a challenge or a cookie value
// (testing pitfalls §11): the offered registration challenge, the registration
// proof, the refresh cookie, the access cookies, the refresh challenges and the
// refresh proofs.
func TestDBSCRefresh_LogsNoSecrets(t *testing.T) {
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newDBSCServer(t, db, dbscServerOptions{})
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	b := newDBSCBrowser(t, ts, "ES256")
	userID, sessionID := signedInDBSCBrowser(t, ctx, b, "dbsc-refresh-secrets@example.com")
	offered := b.offer(t, ctx)
	registrationProof := b.proof(t, offered, true)
	resp := b.dbscRequest(t, ctx, dbscRegisterPath, map[string]string{"Secure-Session-Response": registrationProof})
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("register: got %d, want 200", resp.StatusCode)
	}

	secrets := []string{offered, registrationProof, b.accessToken(t), b.refreshToken(t), b.challenge}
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
	if records := dbscLogRecords(t, logs, "session_id", sessionID.String(), "dbsc refresh"); len(records) != 1 || records[0]["msg"] != "dbsc refresh: proof refused" {
		t.Errorf("log records = %v, want only the WARN \"dbsc refresh: proof refused\"", records)
	}
}

// ── Metrics ──────────────────────────────────────────────────────────────────

// dbscRequestCounts reads DBSCRequestsTotal for every endpoint and outcome, keyed
// "endpoint/outcome".
func dbscRequestCounts() map[string]float64 {
	counts := map[string]float64{}
	for _, endpoint := range []string{"register", "refresh"} {
		for _, outcome := range []string{"accepted", "challenge", "terminated", "refused", "temporary"} {
			counts[endpoint+"/"+outcome] = promtestutil.ToFloat64(metrics.DBSCRequestsTotal.WithLabelValues(endpoint, outcome))
		}
	}
	return counts
}

// requireCountedOnce runs send and fails the test unless it raised exactly one
// DBSCRequestsTotal series, want ("endpoint/outcome"), and by exactly one, so a
// response path that counts nothing, counts twice or counts the wrong outcome
// fails. The counter is process-wide: callers must not run in parallel.
func requireCountedOnce(t *testing.T, want string, send func()) {
	t.Helper()
	before := dbscRequestCounts()
	send()
	after := dbscRequestCounts()
	if _, ok := before[want]; !ok {
		t.Fatalf("unknown series %q", want)
	}
	for key, b := range before {
		var wantDelta float64
		if key == want {
			wantDelta = 1
		}
		if d := after[key] - b; d != wantDelta {
			t.Errorf("request counted as %s: %s changed by %v, want %v", want, key, d, wantDelta)
		}
	}
}

// TestDBSCRequestsTotal_CountsEachResponseOnce drives each outcome of both DBSC
// endpoints through the production router and verifies that every response
// raises exactly its own endpoint and outcome by one. It does not run in
// parallel: the counter is shared by every test in the binary.
func TestDBSCRequestsTotal_CountsEachResponseOnce(t *testing.T) {
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newDBSCServer(t, db, dbscServerOptions{frozenIPLimit: true})
	b := newDBSCBrowser(t, ts, "ES256")
	userID, sessionID := signedInDBSCBrowser(t, ctx, b, "dbsc-metrics@example.com")
	challenge := b.offer(t, ctx)

	requireCountedOnce(t, "register/refused", func() {
		resp := b.register(t, ctx, challenge, map[string]string{"Sec-Fetch-Site": "cross-site"})
		resp.Body.Close() //nolint:errcheck,gosec // G104
		requireRegistrationRefused(t, resp)
	})
	requireCountedOnce(t, "register/accepted", func() {
		resp := b.register(t, ctx, challenge, nil)
		resp.Body.Close() //nolint:errcheck,gosec // G104
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("register: got %d, want 200", resp.StatusCode)
		}
	})
	requireCountedOnce(t, "register/refused", func() {
		resp := newDBSCBrowser(t, ts, "ES256").register(t, ctx, challenge, nil)
		resp.Body.Close() //nolint:errcheck,gosec // G104
		requireRegistrationRefused(t, resp)
	})
	requireCountedOnce(t, "refresh/challenge", func() {
		requireRefreshChallenge(t, b.refresh(t, ctx, "", nil), sessionID)
	})
	requireCountedOnce(t, "refresh/accepted", func() {
		requireRenewal(t, ctx, db, b.signedRefresh(t, ctx), userID, sessionID)
	})
	requireCountedOnce(t, "refresh/terminated", func() {
		unknown := uuid.NewString()
		requireTermination(t, b.refresh(t, ctx, "", map[string]string{"Sec-Secure-Session-Id": unknown}), unknown)
	})
	requireCountedOnce(t, "refresh/refused", func() {
		if resp := b.refresh(t, ctx, "", map[string]string{"Sec-Secure-Session-Id": ""}); resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("refresh without a session identifier: got %d, want 400", resp.StatusCode)
		}
	})

	// Spend the client's DBSC burst; the frozen limiter refills one token per hour.
	for srv.dbscIPLimiter.Allow("127.0.0.1") {
	}
	requireCountedOnce(t, "refresh/temporary", func() {
		if resp := b.refresh(t, ctx, "", nil); resp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("refresh over the rate limit: got %d, want 429", resp.StatusCode)
		}
	})
	requireCountedOnce(t, "register/temporary", func() {
		resp := b.register(t, ctx, challenge, nil)
		resp.Body.Close() //nolint:errcheck,gosec // G104
		if resp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("register over the rate limit: got %d, want 429", resp.StatusCode)
		}
	})
}

// TestDBSCOutcome pins the outcome each kind of DBSC response counts as, by what
// Chrome does with it, including the 5xx answers the integration test does not
// drive.
func TestDBSCOutcome(t *testing.T) {
	t.Parallel()
	withCookie := http.Header{"Set-Cookie": {"access_token=x; Path=/"}}
	cases := []struct {
		status int
		header http.Header
		want   string
	}{
		{http.StatusOK, withCookie, "accepted"},
		{http.StatusOK, http.Header{"Content-Type": {"application/json"}}, "terminated"},
		{http.StatusForbidden, http.Header{}, "challenge"},
		{http.StatusBadRequest, http.Header{}, "refused"},
		{http.StatusTooManyRequests, http.Header{}, "temporary"},
		{http.StatusServiceUnavailable, http.Header{}, "temporary"},
		{http.StatusInternalServerError, withCookie, "temporary"},
	}
	for _, tc := range cases {
		if got := dbscOutcome(tc.status, tc.header); got != tc.want {
			t.Errorf("dbscOutcome(%d, %v) = %q, want %q", tc.status, tc.header, got, tc.want)
		}
	}
}
