// ABOUTME: Integration tests for GET /api/v1/auth/sign-in-state, which reports a pending sign-in's steps.
// ABOUTME: Covers valid and refused pending cookies, and a GitHub sign-in finished through MFA verify.
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"
	"golang.org/x/time/rate"

	"github.com/scarson/cvert-ops/internal/auth"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// signInStateBody is the response body of GET /auth/sign-in-state.
type signInStateBody struct {
	Pending []string `json:"pending"`
	Methods []string `json:"methods"`
	Email   string   `json:"email"`
}

// getSignInState sends GET /api/v1/auth/sign-in-state with client and the
// given cookies. The caller closes the body.
func getSignInState(t *testing.T, client *http.Client, baseURL string, cookies ...*http.Cookie) *http.Response {
	t.Helper()
	req := authedRequest(t, context.Background(), http.MethodGet, baseURL+"/api/v1/auth/sign-in-state", "", cookies)
	resp, err := client.Do(req) //nolint:gosec // G704 false positive: baseURL is an httptest.Server URL
	if err != nil {
		t.Fatalf("GET sign-in-state: %v", err)
	}
	return resp
}

func TestSignInState_ReturnsPendingStepsMethodsAndEmail(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	reg := doRegister(t, ctx, ts, "state-valid@example.com", "test-password-1234")
	enrollTOTP(t, ctx, srv, uuid.MustParse(reg.UserID))
	pending := pendingCookie(t, ctx, ts, "state-valid@example.com", "test-password-1234")

	resp := getSignInState(t, ts.Client(), ts.URL, pending)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	var body signInStateBody
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if !slices.Equal(body.Pending, []string{"mfa_challenge"}) {
		t.Errorf("pending = %v, want [mfa_challenge]", body.Pending)
	}
	if !slices.Equal(body.Methods, []string{"totp"}) {
		t.Errorf("methods = %v, want [totp]", body.Methods)
	}
	if body.Email != "state-valid@example.com" {
		t.Errorf("email = %q, want %q", body.Email, "state-valid@example.com")
	}
	// Reading the state must leave the browser's cookies as they are.
	if got := resp.Header.Values("Set-Cookie"); len(got) != 0 {
		t.Errorf("Set-Cookie = %v, want none", got)
	}
}

// The email comes from the user row, so a change made after the pending token
// was issued shows in the response.
func TestSignInState_ReturnsCurrentEmail(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	reg := doRegister(t, ctx, ts, "state-before@example.com", "test-password-1234")
	userID := uuid.MustParse(reg.UserID)
	enrollTOTP(t, ctx, srv, userID)
	pending := pendingCookie(t, ctx, ts, "state-before@example.com", "test-password-1234")
	if err := db.UpdateUserEmail(ctx, userID, "state-after@example.com"); err != nil {
		t.Fatalf("UpdateUserEmail: %v", err)
	}

	resp := getSignInState(t, ts.Client(), ts.URL, pending)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	var body signInStateBody
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if body.Email != "state-after@example.com" {
		t.Errorf("email = %q, want %q", body.Email, "state-after@example.com")
	}
}

// A pending session whose only step is not an MFA challenge has no methods.
func TestSignInState_EnrollmentStepHasNoMethods(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	reg := doRegister(t, ctx, ts, "state-enroll@example.com", "test-password-1234")
	user, err := srv.store.GetUserByID(ctx, uuid.MustParse(reg.UserID))
	if err != nil || user == nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	token, err := auth.IssuePendingToken(srv.jwtSecret(), user.ID, int(user.TokenVersion),
		[]string{"mfa_enrollment_required"}, nil, nil, time.Minute)
	if err != nil {
		t.Fatalf("IssuePendingToken: %v", err)
	}

	resp := getSignInState(t, ts.Client(), ts.URL, requestCookie("mfa_pending_token", token))
	defer resp.Body.Close() //nolint:errcheck,gosec // G104

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	var body signInStateBody
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if !slices.Equal(body.Pending, []string{"mfa_enrollment_required"}) {
		t.Errorf("pending = %v, want [mfa_enrollment_required]", body.Pending)
	}
	if len(body.Methods) != 0 {
		t.Errorf("methods = %v, want none", body.Methods)
	}
	if body.Email != "state-enroll@example.com" {
		t.Errorf("email = %q, want %q", body.Email, "state-enroll@example.com")
	}
}

// sign-in-state shares the per-IP sign-in rate limit with the other sign-in
// endpoints.
func TestSignInState_RateLimited(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	srv, ts := newMFAServer(t, db)

	// Burst of one, and no refill between the two requests.
	srv.rateLimiter.Stop()
	srv.rateLimiter = newIPRateLimiter(rate.Every(time.Hour), 1, time.Minute)

	first := getSignInState(t, ts.Client(), ts.URL)
	first.Body.Close() //nolint:errcheck,gosec // G104
	if first.StatusCode != http.StatusUnauthorized {
		t.Fatalf("first request: status = %d, want 401 (no pending cookie)", first.StatusCode)
	}

	second := getSignInState(t, ts.Client(), ts.URL)
	defer second.Body.Close() //nolint:errcheck,gosec // G104
	if second.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("second request: status = %d, want 429", second.StatusCode)
	}
}

func TestSignInState_RefusesInvalidPendingSession(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	// Each case gets its own server, and so its own per-IP sign-in rate limit.
	// Users are created in the store and their pending tokens signed here; the
	// valid-cookie tests above cover tokens from a real sign-in.

	// newUser creates a user and returns its ID and token version.
	newUser := func(t *testing.T, email string) (uuid.UUID, int) {
		t.Helper()
		user, err := db.CreateUser(ctx, email, "Sign-in State User", dummyPasswordHash, 1)
		if err != nil {
			t.Fatalf("CreateUser: %v", err)
		}
		return user.ID, int(user.TokenVersion)
	}
	// issue signs a pending token.
	issue := func(t *testing.T, secret []byte, userID uuid.UUID, tokenVersion int, pending []string, ttl time.Duration) *http.Cookie {
		t.Helper()
		token, err := auth.IssuePendingToken(secret, userID, tokenVersion, pending, []string{"totp"}, nil, ttl)
		if err != nil {
			t.Fatalf("IssuePendingToken: %v", err)
		}
		return requestCookie("mfa_pending_token", token)
	}
	// requireAccepted checks that cookie is accepted before the case changes
	// the account, so the refusal that follows is caused by that change.
	requireAccepted := func(t *testing.T, ts *httptest.Server, cookie *http.Cookie) {
		t.Helper()
		resp := getSignInState(t, ts.Client(), ts.URL, cookie)
		resp.Body.Close() //nolint:errcheck,gosec // G104
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("before the change: status = %d, want 200", resp.StatusCode)
		}
	}
	challenge := []string{"mfa_challenge"}

	tests := []struct {
		name   string
		cookie func(t *testing.T, srv *Server, ts *httptest.Server) *http.Cookie // nil result sends no cookie
	}{
		{"missing cookie", func(_ *testing.T, _ *Server, _ *httptest.Server) *http.Cookie { return nil }},
		{"malformed token", func(_ *testing.T, _ *Server, _ *httptest.Server) *http.Cookie {
			return requestCookie("mfa_pending_token", "not-a-jwt")
		}},
		{"expired token", func(t *testing.T, srv *Server, _ *httptest.Server) *http.Cookie {
			userID, version := newUser(t, "state-expired@example.com")
			return issue(t, srv.jwtSecret(), userID, version, challenge, -1*time.Second)
		}},
		{"token signed with another secret", func(t *testing.T, _ *Server, _ *httptest.Server) *http.Cookie {
			userID, version := newUser(t, "state-other-secret@example.com")
			return issue(t, []byte("another-secret-of-at-least-32-bytes"), userID, version, challenge, time.Minute)
		}},
		{"unknown user", func(t *testing.T, srv *Server, _ *httptest.Server) *http.Cookie {
			return issue(t, srv.jwtSecret(), uuid.New(), 1, challenge, time.Minute)
		}},
		{"no pending steps", func(t *testing.T, srv *Server, _ *httptest.Server) *http.Cookie {
			userID, version := newUser(t, "state-empty@example.com")
			return issue(t, srv.jwtSecret(), userID, version, []string{}, time.Minute)
		}},
		{"token version incremented", func(t *testing.T, srv *Server, ts *httptest.Server) *http.Cookie {
			userID, version := newUser(t, "state-version@example.com")
			cookie := issue(t, srv.jwtSecret(), userID, version, challenge, time.Minute)
			requireAccepted(t, ts, cookie)
			if _, err := srv.store.IncrementTokenVersion(ctx, userID); err != nil {
				t.Fatalf("IncrementTokenVersion: %v", err)
			}
			return cookie
		}},
		// Disabling an account does not change its token_version, so the
		// version check alone would not refuse it.
		{"disabled user", func(t *testing.T, srv *Server, ts *httptest.Server) *http.Cookie {
			userID, version := newUser(t, "state-disabled@example.com")
			cookie := issue(t, srv.jwtSecret(), userID, version, challenge, time.Minute)
			requireAccepted(t, ts, cookie)
			if _, err := db.AdminDisableUser(ctx, userID); err != nil {
				t.Fatalf("AdminDisableUser: %v", err)
			}
			return cookie
		}},
	}
	// The cases whose token parses are refused after the user row is read, and
	// all of them look the same, so the detail does not say which check failed.
	refusedAfterUserLoad := map[string]bool{
		"unknown user":              true,
		"token version incremented": true,
		"disabled user":             true,
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, ts := newMFAServer(t, db)
			var cookies []*http.Cookie
			if c := tc.cookie(t, srv, ts); c != nil {
				cookies = append(cookies, c)
			}
			resp := getSignInState(t, ts.Client(), ts.URL, cookies...)
			defer resp.Body.Close() //nolint:errcheck,gosec // G104

			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", resp.StatusCode)
			}
			var problem struct {
				Type   string `json:"type"`
				Detail string `json:"detail"`
			}
			if err := json.NewDecoder(resp.Body).Decode(&problem); err != nil {
				t.Fatalf("decode problem body: %v", err)
			}
			if problem.Type != problemTypePendingSessionInvalid {
				t.Errorf("problem type = %q, want %q", problem.Type, problemTypePendingSessionInvalid)
			}
			const wantDetail = "session invalidated — please log in again"
			if refusedAfterUserLoad[tc.name] && problem.Detail != wantDetail {
				t.Errorf("detail = %q, want %q", problem.Detail, wantDetail)
			}
			if got := resp.Header.Values("Set-Cookie"); len(got) != 0 {
				t.Errorf("Set-Cookie = %v, want none", got)
			}
		})
	}
}

// Integration test of our handlers with the simulated GitHub provider, not an
// end-to-end test: a GitHub sign-in of a TOTP user leaves an MFA challenge
// pending, the SPA restores it from sign-in-state, and MFA verify finishes the
// sign-in. The client's cookie jar carries the pending cookie between the
// steps, as a browser does.
func TestSignInState_GitHubSignInFinishedThroughMFAVerify(t *testing.T) {
	t.Parallel()
	p := newGitHubSignIn(t)
	ctx := context.Background()
	user := p.newLinkedUser(t, "state-flow@example.com", "")
	secret := enrollTOTP(t, ctx, p.srv, user.ID)
	browser := newSignInClient(t)

	callback := p.signIn(t, browser)
	callback.Body.Close() //nolint:errcheck,gosec // G104
	if got := callback.Header.Get("Location"); got != p.continueLocation {
		t.Fatalf("callback Location = %q, want %q", got, p.continueLocation)
	}
	if liveCookieValue(callback, "mfa_pending_token") == "" {
		t.Fatal("callback set no mfa_pending_token cookie")
	}

	state := getSignInState(t, browser, p.ts.URL)
	defer state.Body.Close() //nolint:errcheck,gosec // G104
	if state.StatusCode != http.StatusOK {
		t.Fatalf("sign-in-state: status = %d, want 200", state.StatusCode)
	}
	var body signInStateBody
	if err := json.NewDecoder(state.Body).Decode(&body); err != nil {
		t.Fatalf("decode sign-in-state body: %v", err)
	}
	if !slices.Equal(body.Pending, []string{"mfa_challenge"}) {
		t.Errorf("pending = %v, want [mfa_challenge]", body.Pending)
	}
	if !slices.Contains(body.Methods, "totp") {
		t.Errorf("methods = %v, want totp among them", body.Methods)
	}
	if body.Email != "state-flow@example.com" {
		t.Errorf("email = %q, want %q", body.Email, "state-flow@example.com")
	}

	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatalf("generate TOTP: %v", err)
	}
	verifyReq := authedRequest(t, ctx, http.MethodPost, p.ts.URL+"/api/v1/auth/mfa/verify",
		fmt.Sprintf(`{"method":"totp","code":%q}`, code), nil)
	verify, err := browser.Do(verifyReq) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	defer verify.Body.Close() //nolint:errcheck,gosec // G104
	if verify.StatusCode != http.StatusOK {
		t.Fatalf("verify: status = %d, want 200", verify.StatusCode)
	}
	access := liveCookieValue(verify, "access_token")
	if access == "" {
		t.Fatal("verify set no access_token cookie")
	}
	claims, err := auth.ParseAccessToken(access, p.srv.jwtSecret(), nil)
	if err != nil {
		t.Fatalf("ParseAccessToken: %v", err)
	}
	if claims.UserID != user.ID {
		t.Errorf("access token user = %v, want %v", claims.UserID, user.ID)
	}
	if liveCookieValue(verify, "refresh_token") == "" {
		t.Error("verify set no refresh_token cookie")
	}
	if !cookieExpired(verify, "mfa_pending_token", "/api/v1/auth") {
		t.Error("verify must expire the mfa_pending_token cookie at path /api/v1/auth")
	}
	if n := refreshTokenRows(t, p.db, user.ID); n != 1 {
		t.Errorf("refresh_tokens rows = %d, want 1", n)
	}
}
