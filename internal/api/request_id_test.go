// ABOUTME: Tests that a caller-supplied X-Request-Id holding a credential is replaced before the server
// ABOUTME: adopts it, that ordinary IDs are kept whole, and that outer and inner MCP requests share one ID.
package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/auth"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// The tests in this file that capture the process-wide default logger do not run in parallel
// (dev/testing-pitfalls.md, the default slog logger).

// ridCallerKey has the shape of an issued API key: the prefix and 64 lowercase hex digits.
const ridCallerKey = "cvo_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// ridHex64 is a bare 64-digit hex string, the shape of an invitation token, an OAuth state
// and a SHA-256 digest.
const ridHex64 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"

// ridHeader returns a header holding the given name and value pairs, added in order.
func ridHeader(pairs ...string) http.Header {
	h := http.Header{}
	for i := 0; i+1 < len(pairs); i += 2 {
		h.Add(pairs[i], pairs[i+1])
	}
	return h
}

// ridCookieLine returns one Cookie header line holding name=value for each value.
func ridCookieLine(name string, values ...string) string {
	parts := make([]string, len(values))
	for i, v := range values {
		parts[i] = name + "=" + v
	}
	return strings.Join(parts, "; ")
}

// ridDistinctValues returns n distinct cookie values.
func ridDistinctValues(n int) []string {
	values := make([]string, n)
	for i := range values {
		values[i] = fmt.Sprintf("presented-value-%02d", i)
	}
	return values
}

// TestRequestIDCredentialDetection checks the detector over each credential it recognises,
// whole and embedded in an ordinary ID, and over ordinary IDs it must keep.
func TestRequestIDCredentialDetection(t *testing.T) {
	t.Parallel()
	secret := []byte("request-id-test-secret-of-32-byte")
	issue := func(token string, err error) string {
		t.Helper()
		if err != nil {
			t.Fatalf("issue token: %v", err)
		}
		return token
	}
	jwts := map[string]string{
		"an access token":     issue(auth.IssueAccessToken(secret, uuid.New(), 1, uuid.New(), time.Minute)),
		"a refresh token":     issue(auth.IssueRefreshToken(secret, uuid.New(), 1, uuid.New(), time.Hour)),
		"a pending token":     issue(auth.IssuePendingToken(secret, uuid.New(), 1, []string{"mfa_challenge"}, []string{"totp"}, nil, time.Minute)),
		"an enrollment token": issue(auth.IssueEnrollmentToken(secret, uuid.New(), []byte("sealed totp secret"), time.Minute)),
	}
	otherKey, _, err := auth.GenerateAPIKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	scimToken, _, _, err := auth.GenerateSCIMToken()
	if err != nil {
		t.Fatalf("generate SCIM token: %v", err)
	}
	accessToken := jwts["an access token"]
	jwtHeader, jwtRest, _ := strings.Cut(accessToken, ".")
	jwtPayload, _, _ := strings.Cut(jwtRest, ".")

	type detectionCase struct {
		name   string
		method string
		target string
		header http.Header
		id     string
		want   bool
		// unparsed marks a case whose Cookie headers Go's cookie parser must return no cookie of.
		unparsed bool
	}
	cases := []detectionCase{
		// Issued credentials, recognised by shape with nothing presented, or presented as the bearer.
		{name: "the caller's own key, as the bearer", header: ridHeader("Authorization", "Bearer "+ridCallerKey), id: ridCallerKey, want: true},
		{name: "the caller's own key embedded", header: ridHeader("Authorization", "Bearer "+ridCallerKey), id: "trace-" + ridCallerKey + "-attempt2", want: true},
		{name: "an issued key with no credential presented", id: ridCallerKey, want: true},
		{name: "a different issued key", header: ridHeader("Authorization", "Bearer "+ridCallerKey), id: otherKey, want: true},
		{name: "a different issued key embedded", id: "trace" + otherKey + "attempt2", want: true},
		{name: "a SCIM token", id: scimToken, want: true},
		{name: "a SCIM token embedded", id: "scim-sync-" + scimToken + "-7", want: true},
		{name: "a three-part dotted name", id: "billing.worker.run-7", want: false},
		{name: "the issued JWT header and payload without a signature", id: jwtHeader + "." + jwtPayload + ".", want: false},
		{name: "the issued JWT header and payload, two segments", id: "trace-" + jwtHeader + "." + jwtPayload, want: false},
		{name: "a JWT with another JOSE header", id: "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl", want: false},
		{name: "an opaque bearer", header: ridHeader("Authorization", "Bearer opaque-credential-7f3a91"), id: "opaque-credential-7f3a91", want: true},
		{name: "an opaque bearer embedded", header: ridHeader("Authorization", "Bearer opaque-credential-7f3a91"), id: "req-opaque-credential-7f3a91-1", want: true},
		{name: "the same ID without that bearer", id: "req-opaque-credential-7f3a91-1", want: false},
		{name: "another scheme's credential is not a bearer", header: ridHeader("Authorization", "Basic opaque-credential-7f3a91"), id: "req-opaque-credential-7f3a91-1", want: false},

		// Cookies.
		{name: "a value of an unrelated cookie", header: ridHeader("Cookie", "theme=dark-mode-1"), id: "req-dark-mode-1", want: false},
		{name: "a repeated cookie name whose second occurrence is in the ID",
			header: ridHeader("Cookie", ridCookieLine("access_token", "first-session-value", "second-session-value")), id: "req-second-session-value", want: true},
		{name: "a repeated cookie name across two Cookie lines",
			header: ridHeader("Cookie", "access_token=first-session-value", "Cookie", "access_token=second-session-value"), id: "req-second-session-value", want: true},
		{name: "a bare 64-digit hex ID equal to a presented cookie", header: ridHeader("Cookie", "oauth_state="+ridHex64), id: ridHex64, want: true},

		// The DBSC proof.
		{name: "a Secure-Session-Response proof", header: ridHeader("Secure-Session-Response", "eyJ0eXAiOiJkYnNjK2p3dCJ9.eyJqdGkiOiJ4In0.cHJvb2Y"),
			id: "eyJ0eXAiOiJkYnNjK2p3dCJ9.eyJqdGkiOiJ4In0.cHJvb2Y", want: true},
		{name: "a Secure-Session-Response proof embedded", header: ridHeader("Secure-Session-Response", "eyJ0eXAiOiJkYnNjK2p3dCJ9.eyJqdGkiOiJ4In0.cHJvb2Y"),
			id: "dbsc-eyJ0eXAiOiJkYnNjK2p3dCJ9.eyJqdGkiOiJ4In0.cHJvb2Y-retry", want: true},

		// Callback and invitation values, on their own routes only.
		{name: "a decoded callback code", target: "/api/v1/auth/oauth/github/callback?code=auth%2Fcode-91&state=state-x9", id: "req-auth/code-91", want: true},
		{name: "a callback code on an unrelated route", target: "/api/v1/cves?code=authcode-123&state=state-456", id: "authcode-123", want: false},
		{name: "a code on the start of an SSO sign-in", target: "/api/v1/auth/oidc/" + uuid.NewString() + "/login?code=authcode-123", id: "authcode-123", want: false},
		{name: "a callback state on an unrelated route", target: "/api/v1/cves?code=authcode-123&state=state-456", id: "req-state-456-1", want: false},
		{name: "an invitation token on an unrelated route", target: "/api/v1/cves/" + ridHex64, id: ridHex64, want: false},
		{name: "a bare 64-digit hex ID with nothing presented", id: ridHex64, want: false},
		{name: "an invitation token that is not the one in the path", method: http.MethodPost,
			target: "/api/v1/auth/invitations/" + strings.Repeat("0", 64) + "/accept", id: ridHex64, want: false},

		// Cookie headers of which Go's parser returns no cookie: every value holds a backslash,
		// which a cookie value may not hold. TestRequestIDCookieLimit covers the count limit.
		{name: "unparseable cookies holding an authentication cookie name",
			header: ridHeader("Cookie", `pad=bad\value; access_token=session\value`), id: "req-ordinary-1", want: true, unparsed: true},
		{name: "unparseable cookies with the authentication cookie in a second line",
			header: ridHeader("Cookie", `pad=bad\value`, "Cookie", ` refresh_token =session\value`), id: "req-ordinary-1", want: true, unparsed: true},
		{name: "unparseable cookies holding only unrelated cookies",
			header: ridHeader("Cookie", `pad=bad\value; theme=dark\mode`), id: "req-ordinary-1", want: false, unparsed: true},
		{name: "unparseable cookies naming an authentication cookie only in values",
			header: ridHeader("Cookie", `pad=access_token\x; theme=refresh_token\y`), id: "req-ordinary-1", want: false, unparsed: true},

		// Ordinary IDs with no credential presented.
		{name: "no credentials", id: "req-1", want: false},
		{name: "a UUID", id: "3f1c2a8e-5b7d-4e9a-8c6f-1d2e3f4a5b6c", want: false},
		{name: "a W3C trace parent", id: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", want: false},
		{name: "a SHA-1 digest", id: "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3", want: false},
		{name: "a key prefix with 63 hex digits", id: "cvo_" + ridCallerKey[5:], want: false},
		{name: "a key prefix with uppercase hex digits", id: "cvo_" + strings.ToUpper(ridCallerKey[4:]), want: false},
		{name: "a key prefix and a word", id: "cvo_trace-1", want: false},
		{name: "a SCIM prefix with 63 hex digits", id: auth.SCIMTokenPrefix + ridHex64[1:], want: false},
		{name: "a chi-generated ID", id: "build-host.example/AbCdEfGhIj-000042", want: false},
		{name: "a long credential-free ID", id: "trace-" + strings.Repeat("0123456789abcdef-", 300), want: false},
		{name: "a session UUID beside a session cookie", header: ridHeader("Cookie", "access_token="+accessToken), id: uuid.NewString(), want: false},

		// Empty presented values match nothing.
		{name: "an empty bearer", header: ridHeader("Authorization", "Bearer "), id: "req-empty-1", want: false},
		{name: "an empty authentication cookie", header: ridHeader("Cookie", "access_token=; refresh_token="), id: "req-empty-1", want: false},
		{name: "an empty proof", header: ridHeader("Secure-Session-Response", ""), id: "req-empty-1", want: false},
		{name: "empty callback values", target: signInCallbackPath(uuid.NewString()) + "?code=&state=", id: "req-empty-1", want: false},
	}
	for form, token := range jwts {
		cases = append(cases,
			detectionCase{name: form, id: token, want: true},
			detectionCase{name: form + " embedded between letters and hyphens", id: "trace-abc" + token + "def-attempt2", want: true},
		)
	}
	for _, name := range []string{"access_token", "refresh_token", "mfa_pending_token", "mfa_enroll_token", "mfa_device_token", "sso_link_flow", "oauth_state", "oidc_nonce"} {
		value := name + "-presented-value"
		cases = append(cases,
			detectionCase{name: "a " + name + " cookie", header: ridHeader("Cookie", "theme=dark; "+name+"="+value), id: value, want: true},
			detectionCase{name: "a " + name + " cookie embedded", header: ridHeader("Cookie", name+"="+value), id: "req-" + value + "-2", want: true},
		)
	}
	for _, path := range []string{"/api/v1/auth/oauth/github/callback", "/api/v1/auth/oauth/google/callback", signInCallbackPath(uuid.NewString()), linkCallbackPath(uuid.NewString())} {
		target := path + "?code=authcode-123&state=state-456"
		cases = append(cases,
			detectionCase{name: "the code on " + path, target: target, id: "authcode-123", want: true},
			detectionCase{name: "the code embedded on " + path, target: target, id: "req-authcode-123-1", want: true},
			detectionCase{name: "the state on " + path, target: target, id: "state-456", want: true},
			detectionCase{name: "the state embedded on " + path, target: target, id: "req-state-456-1", want: true},
		)
	}
	for _, inv := range []struct{ method, target string }{
		{http.MethodGet, "/api/v1/auth/invitations/" + ridHex64},
		{http.MethodPost, "/api/v1/auth/invitations/" + ridHex64 + "/accept"},
	} {
		cases = append(cases,
			detectionCase{name: "the invitation token on " + inv.method + " " + inv.target, method: inv.method, target: inv.target, id: ridHex64, want: true},
			detectionCase{name: "the invitation token embedded on " + inv.method + " " + inv.target, method: inv.method, target: inv.target, id: "invite-" + ridHex64 + "-1", want: true},
		)
	}

	for _, tc := range cases {
		r := ridRequest(t, tc.method, tc.target, tc.header)
		if tc.unparsed && len(r.Cookies()) != 0 {
			t.Fatalf("%s: Go parsed %d cookies; the case needs a collection it refuses", tc.name, len(r.Cookies()))
		}
		if got := requestIDHoldsCredential(r, tc.id); got != tc.want {
			t.Errorf("%s: requestIDHoldsCredential = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// ridRequest returns a request with the given method (GET when empty), target
// (/api/v1/whoami when empty) and header values.
func ridRequest(t *testing.T, method, target string, header http.Header) *http.Request {
	t.Helper()
	if method == "" {
		method = http.MethodGet
	}
	if target == "" {
		target = "/api/v1/whoami"
	}
	r := httptest.NewRequestWithContext(t.Context(), method, target, nil)
	for name, values := range header {
		r.Header[name] = values
	}
	return r
}

// TestRequestIDCookieLimit checks the cases that depend on how many cookies Go parses: the
// unparseable-cookie rule at Go's cookie-count limit, and the bound on distinct presented values.
// It sets the limit to its default of 3,000 so that a GODEBUG of the process cannot move it:
// net/http reads httpcookiemaxnum on each call, and the runtime applies a GODEBUG set with
// os.Setenv at once. It changes the environment, so it does not run in parallel.
func TestRequestIDCookieLimit(t *testing.T) {
	godebug := "httpcookiemaxnum=3000"
	if prior := os.Getenv("GODEBUG"); prior != "" {
		// The last setting of a name wins.
		godebug = prior + "," + godebug
	}
	t.Setenv("GODEBUG", godebug)

	const ordinaryID = "req-ordinary-1"
	for _, tc := range []struct {
		name    string
		header  http.Header
		id      string
		want    bool
		cookies int // how many cookies Go must parse
	}{
		{"3,000 cookies, parsed, the authentication cookie's value not in the ID",
			ridHeader("Cookie", strings.Repeat("pad=1; ", 2999)+"access_token=session-value"), ordinaryID, false, 3000},
		{"over the limit, holding an authentication cookie name",
			ridHeader("Cookie", strings.Repeat("pad=1; ", 3000)+"access_token=session-value"), ordinaryID, true, 0},
		{"over the limit, the authentication cookie in a second line",
			ridHeader("Cookie", strings.Repeat("pad=1; ", 3000)+"pad=1", "Cookie", " refresh_token =session-value"), ordinaryID, true, 0},
		{"over the limit, only unrelated cookies",
			ridHeader("Cookie", strings.Repeat("pad=1; ", 3001)), ordinaryID, false, 0},
		{"over the limit, an authentication cookie name only in values",
			ridHeader("Cookie", strings.Repeat("pad=access_token; ", 3001)), ordinaryID, false, 0},

		// The bound on distinct presented values.
		{"17 distinct presented values",
			ridHeader("Cookie", ridCookieLine("access_token", ridDistinctValues(17)...)), ordinaryID, true, 17},
		{"exactly 16 distinct presented values",
			ridHeader("Cookie", ridCookieLine("access_token", ridDistinctValues(16)...)), ordinaryID, false, 16},
		{"the 16th of 16 distinct presented values in the ID",
			ridHeader("Cookie", ridCookieLine("access_token", ridDistinctValues(16)...)), "req-" + ridDistinctValues(16)[15], true, 16},
		{"20 occurrences of 3 distinct presented values",
			ridHeader("Cookie", ridCookieLine("access_token", slices.Repeat(ridDistinctValues(3), 7)[:20]...)), ordinaryID, false, 20},
		{"16 distinct cookie values and a distinct bearer",
			ridHeader("Authorization", "Bearer bearer-value-17", "Cookie", ridCookieLine("access_token", ridDistinctValues(16)...)), ordinaryID, true, 16},
	} {
		r := ridRequest(t, "", "", tc.header)
		if n := len(r.Cookies()); n != tc.cookies {
			t.Fatalf("%s: Go parsed %d cookies, want %d", tc.name, n, tc.cookies)
		}
		if got := requestIDHoldsCredential(r, tc.id); got != tc.want {
			t.Errorf("%s: requestIDHoldsCredential = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestHoldsSubstring checks the linear-time substring search the filter compares presented
// values with.
func TestHoldsSubstring(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		text, pattern string
		want          bool
	}{
		{"abcdef", "abc", true},
		{"abcdef", "cde", true},
		{"abcdef", "def", true},
		{"abcdef", "abcdef", true},
		{"aaab", "aab", true},
		{"abababca", "ababca", true},
		{"aabaabaaab", "aabaaab", true},
		{"abcdef", "abd", false},
		{"aaaa", "aab", false},
		{"ab", "abc", false},
		{"", "a", false},
		{"abc", "", false},
		{"", "", false},
		{strings.Repeat("a", 10000), strings.Repeat("a", 5000) + "b", false},
		{strings.Repeat("a", 10000) + "b", strings.Repeat("a", 5000) + "b", true},
	} {
		if got := holdsSubstring(tc.text, tc.pattern); got != tc.want {
			t.Errorf("holdsSubstring(%.20q, %.20q) = %v, want %v", tc.text, tc.pattern, got, tc.want)
		}
	}
}

// requestIDTestChain puts h behind the server's request ID middleware, in the order Handler
// registers them: the filter, chi's RequestID, the response echo and the contextual logger.
func requestIDTestChain(h http.Handler) http.Handler {
	return filterRequestID(middleware.RequestID(echoRequestID(contextLoggerMiddleware(h))))
}

// assertReplacedRequestID checks that rec carries a request ID other than supplied, holding
// none of secret, and returns it.
func assertReplacedRequestID(t *testing.T, rec *httptest.ResponseRecorder, supplied, secret string) string {
	t.Helper()
	got := rec.Header().Get(middleware.RequestIDHeader)
	if got == "" || got == supplied || strings.Contains(got, secret) {
		t.Errorf("X-Request-Id = %q, want a generated ID in place of %q", got, supplied)
	}
	return got
}

// assertNoSecret checks that neither the captured log nor rec's headers and body hold secret.
func assertNoSecret(t *testing.T, logs *testutil.CapturedLog, rec *httptest.ResponseRecorder, secret string) {
	t.Helper()
	if strings.Contains(logs.String(), secret) {
		t.Errorf("the log holds the credential: %s", logs.String())
	}
	for name, values := range rec.Header() {
		for _, v := range values {
			if strings.Contains(v, secret) {
				t.Errorf("response header %s holds the credential: %q", name, v)
			}
		}
	}
	if strings.Contains(rec.Body.String(), secret) {
		t.Errorf("the response body holds the credential: %s", rec.Body.String())
	}
}

// TestRequestIDCorrelation checks which supplied request ID the server adopts, at the
// filter's boundary and through the production router.
func TestRequestIDCorrelation(t *testing.T) {
	credentialID := "trace-" + ridCallerKey + "-attempt2"

	t.Run("the filter leaves chi one supplied value at most", func(t *testing.T) {
		type seen struct {
			values []string
			id     string
		}
		var got seen
		chain := filterRequestID(middleware.RequestID(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			got = seen{values: slices.Clone(r.Header.Values(middleware.RequestIDHeader)), id: middleware.GetReqID(r.Context())}
		})))
		serve := func(values ...string) seen {
			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/healthz", nil)
			r.Header[middleware.RequestIDHeader] = values
			got = seen{}
			chain.ServeHTTP(httptest.NewRecorder(), r)
			return got
		}

		if s := serve("req-first", credentialID); !slices.Equal(s.values, []string{"req-first"}) || s.id != "req-first" {
			t.Errorf("an ordinary first value and a credential second: header %q, ID %q; want req-first alone", s.values, s.id)
		}
		if s := serve(credentialID, "req-second"); len(s.values) != 0 || s.id == "" || s.id == "req-second" || strings.Contains(s.id, ridCallerKey) {
			t.Errorf("a credential first value: header %q, ID %q; want no supplied header and a generated ID", s.values, s.id)
		}
		if s := serve("", "req-later"); !slices.Equal(s.values, []string{""}) || s.id == "" || s.id == "req-later" {
			t.Errorf("an empty first value: header %q, ID %q; want the empty value alone and a generated ID", s.values, s.id)
		}
	})

	t.Run("a benign ID is kept", func(t *testing.T) {
		logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
		probeErr := errors.New("request id probe: benign")
		h := probeServer(t, "/test-only/rid-benign", probeErr)
		const id = "req-benign-41"
		rec := serveWithRequestID(t, h, http.MethodGet, "/api/v1/test-only/rid-benign", id, "")
		if got := rec.Header().Get(middleware.RequestIDHeader); got != id {
			t.Errorf("X-Request-Id = %q, want %q", got, id)
		}
		assertOneServerErrorRecord(t, logs, id, http.StatusInternalServerError, probeErr.Error())
	})

	t.Run("an ordinary ID longer than 128 characters is kept whole", func(t *testing.T) {
		logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
		probeErr := errors.New("request id probe: long")
		h := probeServer(t, "/test-only/rid-long", probeErr)
		id := "trace-" + strings.Repeat("0123456789", 20)
		rec := serveWithRequestID(t, h, http.MethodGet, "/api/v1/test-only/rid-long", id, "")
		if got := rec.Header().Get(middleware.RequestIDHeader); got != id {
			t.Errorf("X-Request-Id = %q, want the whole %d-character ID", got, len(id))
		}
		assertOneServerErrorRecord(t, logs, id, http.StatusInternalServerError, probeErr.Error())
	})

	t.Run("an ID that is too long or holds other than printable ASCII is replaced", func(t *testing.T) {
		chain := filterRequestID(middleware.RequestID(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, middleware.GetReqID(r.Context()))
		})))
		longest := strings.Repeat("a", maxRequestIDBytes)
		for name, tc := range map[string]struct {
			id   string
			kept bool
		}{
			"longest":         {longest, true},
			"space and signs": {`req 1/a+b="c"~`, true},
			"too long":        {longest + "a", false},
			"a megabyte":      {strings.Repeat("a", 1<<20), false},
			"C1 control":      {"req-\u009b31m", false},
			"raw C1 byte":     {"req-\x9b31m", false},
			"tab":             {"req-\t1", false},
			"delete":          {"req-\x7f1", false},
			"bidi control":    {"req-\u202e1", false},
			"accented letter": {"req-é", false},
		} {
			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/healthz", nil)
			r.Header[middleware.RequestIDHeader] = []string{tc.id}
			rec := httptest.NewRecorder()
			chain.ServeHTTP(rec, r)
			if got := rec.Body.String(); got == "" || (got == tc.id) != tc.kept {
				t.Errorf("%s: request ID %.80q, want the sent one kept: %v", name, got, tc.kept)
			}
		}
	})

	t.Run("a credential-bearing ID is replaced, differently for each request", func(t *testing.T) {
		logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
		firstErr := errors.New("request id probe: first replacement")
		secondErr := errors.New("request id probe: second replacement")
		first := probeServer(t, "/test-only/rid-first", firstErr)
		second := probeServer(t, "/test-only/rid-second", secondErr)

		firstRec := serveWithRequestID(t, first, http.MethodGet, "/api/v1/test-only/rid-first", credentialID, "")
		secondRec := serveWithRequestID(t, second, http.MethodGet, "/api/v1/test-only/rid-second", credentialID, "")

		firstID := assertReplacedRequestID(t, firstRec, credentialID, ridCallerKey)
		secondID := assertReplacedRequestID(t, secondRec, credentialID, ridCallerKey)
		if firstID == secondID {
			t.Errorf("both requests got the replacement %q, want two different IDs", firstID)
		}
		assertServerProblemWithoutErrors(t, firstRec, http.StatusInternalServerError, "unexpected error occurred")
		assertOneServerErrorRecord(t, logs, firstID, http.StatusInternalServerError, firstErr.Error())
		assertOneServerErrorRecord(t, logs, secondID, http.StatusInternalServerError, secondErr.Error())
		assertNoSecret(t, logs, firstRec, ridCallerKey)
		assertNoSecret(t, logs, secondRec, ridCallerKey)
	})

	t.Run("a duplicate header keeps its ordinary first value only", func(t *testing.T) {
		logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
		probeErr := errors.New("request id probe: duplicate")
		h := probeServer(t, "/test-only/rid-duplicate", probeErr)
		const id = "req-duplicate-first"
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/test-only/rid-duplicate", nil)
		r.Header.Add(middleware.RequestIDHeader, id)
		r.Header.Add(middleware.RequestIDHeader, credentialID)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if got := rec.Header().Values(middleware.RequestIDHeader); !slices.Equal(got, []string{id}) {
			t.Errorf("X-Request-Id = %q, want %q alone", got, id)
		}
		assertOneServerErrorRecord(t, logs, id, http.StatusInternalServerError, probeErr.Error())
		assertNoSecret(t, logs, rec, ridCallerKey)
	})

	t.Run("a public route", func(t *testing.T) {
		logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
		h := newDBFreeTestServer(t).Handler()
		rec := serveWithRequestID(t, h, http.MethodGet, "/healthz", credentialID, "")
		if rec.Code != http.StatusOK {
			t.Errorf("GET /healthz: status %d, want 200", rec.Code)
		}
		assertReplacedRequestID(t, rec, credentialID, ridCallerKey)
		assertNoSecret(t, logs, rec, ridCallerKey)
	})

	t.Run("a request refused before authentication", func(t *testing.T) {
		logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
		h := newDBFreeTestServer(t).Handler()
		const opaque = "opaque-value-7f3a91"
		const id = "trace-" + opaque
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/whoami?api_key=x", nil)
		r.Header.Set("Authorization", "Bearer "+opaque)
		r.Header.Set(middleware.RequestIDHeader, id)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("status %d, want the query refusal's 400; body %s", rec.Code, rec.Body.String())
		}
		assertReplacedRequestID(t, rec, id, opaque)
		assertNoSecret(t, logs, rec, opaque)
	})
}

// TestMCPRequestIDCorrelation checks that the MCP endpoint's outer response, its inner
// request, the inner request's log record, the tool's access-log line and the tool's problem
// all carry one request ID, and that a key in the supplied ID reaches none of them.
func TestMCPRequestIDCorrelation(t *testing.T) {
	// NewServer gives the tool catalog the default logger, so the capture comes first.
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	f := newMCPProtocolFixture(t, true)

	const (
		probeType    = "urn:cvert:error:request_id_probe"
		probeMessage = "request id probe: inner request"
	)
	type innerSeen struct {
		values []string
		id     string
	}
	var mu sync.Mutex
	var inner []innerSeen
	dispatch := requestIDTestChain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		inner = append(inner, innerSeen{values: slices.Clone(r.Header.Values(middleware.RequestIDHeader)), id: middleware.GetReqID(r.Context())})
		mu.Unlock()
		slog.InfoContext(r.Context(), probeMessage)
		writeProblemTyped(w, http.StatusConflict, probeType, "request id probe")
	}))
	ep := newMCPEndpoint(f.srv, f.srv.rootRouter, dispatch, nil)
	outer := requestIDTestChain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ep.serveIdentified(w, r, f.id, mcpTestKey)
	}))

	for _, tc := range []struct {
		name, id string
		kept     bool
	}{
		{"a short ordinary ID", "mcp-trace-42", true},
		{"an ID holding the caller's key", "trace-" + mcpTestKey + "-attempt2", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs.Reset()
			mu.Lock()
			inner = nil
			mu.Unlock()

			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/mcp", strings.NewReader(whoamiCall))
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Accept", mcpAccept)
			r.Header.Set("Authorization", "Bearer "+mcpTestKey)
			r.Header.Set(mcpProtocolVersionHeader, mcpLegacyProtocol)
			r.Header.Set(middleware.RequestIDHeader, tc.id)
			w := httptest.NewRecorder()
			outer.ServeHTTP(w, r)
			if w.Code != http.StatusOK {
				t.Fatalf("status %d, want 200; body %s", w.Code, w.Body.String())
			}

			id := w.Header().Get(middleware.RequestIDHeader)
			if tc.kept && id != tc.id {
				t.Errorf("outer X-Request-Id = %q, want %q", id, tc.id)
			}
			if !tc.kept {
				id = assertReplacedRequestID(t, w, tc.id, mcpTestKey)
			}

			mu.Lock()
			seen := slices.Clone(inner)
			mu.Unlock()
			if len(seen) != 1 {
				t.Fatalf("%d inner requests, want 1", len(seen))
			}
			if !slices.Equal(seen[0].values, []string{id}) || seen[0].id != id {
				t.Errorf("inner request: header %q, context ID %q; want %q in both", seen[0].values, seen[0].id, id)
			}
			if probes := logs.JSONRecords(t, "msg", probeMessage); len(probes) != 1 || probes[0]["request_id"] != id {
				t.Errorf("inner log records %v, want one with request_id %q", probes, id)
			}
			if lines := logs.JSONRecords(t, "msg", "mcp tool call"); len(lines) != 1 || lines[0]["request_id"] != id || lines[0]["tool"] != "whoami" {
				t.Errorf("tool access-log lines %v, want one whoami line with request_id %q", lines, id)
			}

			var answer struct {
				Result struct {
					IsError           bool           `json:"isError"`
					StructuredContent map[string]any `json:"structuredContent"`
				} `json:"result"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &answer); err != nil {
				t.Fatalf("decode the tool answer: %v\n%s", err, w.Body.String())
			}
			problem := answer.Result.StructuredContent
			if !answer.Result.IsError || problem["type"] != probeType || problem["request_id"] != id {
				t.Errorf("tool result %s, want the probe's problem with request_id %q", w.Body.String(), id)
			}
			assertNoSecret(t, logs, w, mcpTestKey)
		})
	}
}
