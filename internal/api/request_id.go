// ABOUTME: Middleware around the request ID: the filter that discards a caller-supplied X-Request-Id that holds a
// ABOUTME: credential or is unfit for a log before chi's RequestID adopts it, and the echo of the adopted ID in the response.
package api

import (
	"net/http"
	"net/textproto"
	"regexp"
	"slices"
	"strings"

	"github.com/go-chi/chi/v5/middleware"

	"github.com/scarson/cvert-ops/internal/auth"
)

// issuedJWTHeader is the encoded JOSE header of every JWT the server issues: the issuers in
// internal/auth use jwt.NewWithClaims with HS256, which encodes {"alg":"HS256","typ":"JWT"}.
const issuedJWTHeader = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"

// issuedCredentialPattern matches, anywhere in a value, a credential the server issues: an API
// key, a SCIM token, or a compact JWT with the issued header followed by its payload and
// signature segments. Go's regexp runs in time linear in the value, and nothing is decoded.
var issuedCredentialPattern = regexp.MustCompile(
	regexp.QuoteMeta(auth.APIKeyPrefix) + `[0-9a-f]{64}` +
		`|` + regexp.QuoteMeta(auth.SCIMTokenPrefix) + `[0-9a-f]{64}` +
		`|` + issuedJWTHeader + `\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`)

// credentialCookieNames are the cookies that carry a session, sign-in or remember-device
// credential, or a started SSO link (internal/api/auth.go, auth_mfa.go, oauth_helpers.go, sso_link.go).
var credentialCookieNames = []string{
	"access_token", "refresh_token", "mfa_pending_token", "mfa_enroll_token", "mfa_device_token",
	"oauth_state", "oidc_nonce", ssoLinkCookieName,
}

// dbscProofHeader is the header in which the browser sends its signed DBSC proof.
const dbscProofHeader = "Secure-Session-Response"

// isProviderCallback reports whether path is a provider's callback, whose code and state query
// values are credentials: the authorization code has no matching cookie. The callbacks of an org's
// SSO connection are the ones oidcCallbackPath and ssoLinkCallbackPath return.
func isProviderCallback(path string) bool {
	return path == gitHubCallbackPath || path == googleCallbackPath ||
		strings.HasPrefix(path, oidcPathPrefix) && (strings.HasSuffix(path, "/callback") || strings.HasSuffix(path, "/link-callback"))
}

// invitationPathPrefix starts the two invitation routes, GET /auth/invitations/{token} and
// POST /auth/invitations/{token}/accept, whose token is a credential.
const invitationPathPrefix = "/api/v1/auth/invitations/"

// maxPresentedCredentials is the most distinct presented credential values the filter compares
// with a request ID. A request that presents more gets a generated ID.
const maxPresentedCredentials = 16

// maxRequestIDBytes is the longest request ID taken from a caller. Every log record of the request
// carries the ID, and anyone can send one, so its length bounds how much log a request makes.
const maxRequestIDBytes = 256

// requestIDFitsLog reports whether id is at most maxRequestIDBytes of printable ASCII.
func requestIDFitsLog(id string) bool {
	return len(id) <= maxRequestIDBytes && !strings.ContainsFunc(id, func(r rune) bool { return r < ' ' || r > '~' })
}

// filterRequestID deletes a request's X-Request-Id header when its first value does not fit the
// log (requestIDFitsLog) or holds a credential (requestIDHoldsCredential), so chi's RequestID
// middleware generates the ID, and otherwise deletes every value after the first, so no other copy
// reaches the handlers. It never refuses a request and never logs the value. It is registered
// immediately before middleware.RequestID and runs again on each MCP inner request.
func filterRequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if values := r.Header.Values(middleware.RequestIDHeader); len(values) > 0 {
			if !requestIDFitsLog(values[0]) || requestIDHoldsCredential(r, values[0]) {
				r.Header.Del(middleware.RequestIDHeader)
			} else if len(values) > 1 {
				r.Header[middleware.RequestIDHeader] = values[:1]
			}
		}
		next.ServeHTTP(w, r)
	})
}

// requestIDHoldsCredential reports whether id holds, anywhere in it, a credential the server
// issues (issuedCredentialPattern) or a non-empty credential value r presents: its bearer, the
// values of its credential cookies, its DBSC proof, the code and state of a sign-in callback,
// and the token of an invitation route. It also reports true when r presents more than
// maxPresentedCredentials distinct values, and when r's Cookie headers name a credential cookie
// but Go's parser returned no cookies (over its count limit, or all malformed), since the
// values cannot then be read.
//
// The work is linear in the combined size of id and the presented values: one regexp scan of
// id, one pass that collects the distinct values and stops at the first one over the bound,
// then at most maxPresentedCredentials searches of id (holdsSubstring), each linear in the size
// of id plus that value, however often a cookie name repeats. A presented value is compared exactly, so an arbitrarily short malformed bearer can
// match an ordinary ID by chance; that ID is then replaced, which is harmless.
func requestIDHoldsCredential(r *http.Request, id string) bool {
	if id == "" {
		return false
	}
	if issuedCredentialPattern.MatchString(id) {
		return true
	}
	presented := make(map[string]struct{}, maxPresentedCredentials+1)
	// add records a non-empty value and reports whether the bound is still kept.
	add := func(v string) bool {
		if v != "" {
			presented[v] = struct{}{}
		}
		return len(presented) <= maxPresentedCredentials
	}

	if bearer, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok && !add(bearer) {
		return true
	}
	cookies := r.Cookies()
	if len(cookies) == 0 && cookieHeadersNameCredential(r.Header["Cookie"]) {
		return true
	}
	for _, c := range cookies {
		if slices.Contains(credentialCookieNames, c.Name) && !add(c.Value) {
			return true
		}
	}
	for _, proof := range r.Header.Values(dbscProofHeader) {
		if !add(proof) {
			return true
		}
	}
	if isProviderCallback(r.URL.Path) {
		query := r.URL.Query()
		for _, v := range slices.Concat(query["code"], query["state"]) {
			if !add(v) {
				return true
			}
		}
	}
	if !add(invitationToken(r.URL.Path)) {
		return true
	}

	for v := range presented {
		if holdsSubstring(id, v) {
			return true
		}
	}
	return false
}

// cookieHeadersNameCredential reports whether any cookie in the Cookie header lines has one of
// credentialCookieNames as its name, splitting the lines as net/http does but reading no value.
func cookieHeadersNameCredential(lines []string) bool {
	for _, line := range lines {
		for part := range strings.SplitSeq(line, ";") {
			name, _, _ := strings.Cut(part, "=")
			if slices.Contains(credentialCookieNames, textproto.TrimString(name)) {
				return true
			}
		}
	}
	return false
}

// invitationToken returns the token of path when it is one of the two invitation routes, and
// "" otherwise.
func invitationToken(path string) string {
	rest, ok := strings.CutPrefix(path, invitationPathPrefix)
	if !ok {
		return ""
	}
	token := strings.TrimSuffix(rest, "/accept")
	if strings.IndexByte(token, '/') >= 0 {
		return ""
	}
	return token
}

// holdsSubstring reports whether text contains pattern, in time linear in len(text) plus
// len(pattern) whatever both hold, by the Knuth-Morris-Pratt search. Both are caller-controlled
// here, and strings.Contains can fall back to Rabin-Karp, which compares in full on every hash
// match. An empty pattern is refused before the search: it holds no credential.
func holdsSubstring(text, pattern string) bool {
	if pattern == "" || len(pattern) > len(text) {
		return false
	}
	// border[i] is the length of the longest proper prefix of pattern[:i+1] that is also its suffix.
	border := make([]int, len(pattern))
	for i, k := 1, 0; i < len(pattern); i++ {
		for k > 0 && pattern[i] != pattern[k] {
			k = border[k-1]
		}
		if pattern[i] == pattern[k] {
			k++
		}
		border[i] = k
	}
	for i, k := 0, 0; i < len(text); i++ {
		for k > 0 && text[i] != pattern[k] {
			k = border[k-1]
		}
		if text[i] == pattern[k] {
			k++
		}
		if k == len(pattern) {
			return true
		}
	}
	return false
}

// echoRequestID sets the X-Request-Id response header to the request's ID, as chi's RequestID
// middleware stored it in the context, on every response it reaches.
func echoRequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if reqID := middleware.GetReqID(r.Context()); reqID != "" {
			w.Header().Set(middleware.RequestIDHeader, reqID)
		}
		next.ServeHTTP(w, r)
	})
}
