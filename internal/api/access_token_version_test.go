// ABOUTME: Tests that every route behind RequireAuthenticated accepts an access token only at its user's token_version.
// ABOUTME: Covers password change, forced reset, and every operation the spec declares for a browser session.
package api

import (
	"context"
	"io"
	"net/http"
	"slices"
	"testing"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// statusOf sends one request with the access token as its session cookie and returns the
// answer's status and problem type.
func statusOf(t *testing.T, s *testServer, accessToken, method, path, body string) (status int, problemType string) {
	t.Helper()
	resp := s.do(t, accessToken, method, path, body)
	defer resp.Body.Close() //nolint:errcheck // read below
	answer, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("%s %s: read body: %v", method, path, err)
	}
	if resp.StatusCode >= http.StatusBadRequest {
		problemType, _, _ = problemOf(t, answer)
	}
	return resp.StatusCode, problemType
}

// TestAccessToken_EndsWithPasswordChange signs a user in, changes the password, and uses the
// access token of the session that made the change and that of another session. Neither reads
// anything or creates an API key; a token of a sign-in after the change does both.
func TestAccessToken_EndsWithPasswordChange(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	s := newTestServer(t, db)
	const email, password, changed = "owner@example.com", "first-password-1234", "second-password-1234"
	reg := doRegister(t, ctx, s.ts, email, password)
	signIn := func(password string) string {
		t.Helper()
		resp := doLogin(t, ctx, s.ts, email, password)
		defer resp.Body.Close() //nolint:errcheck,gosec // G104
		token := cookieValue(resp, "access_token")
		if token == "" {
			t.Fatalf("sign in = %d without an access token", resp.StatusCode)
		}
		return token
	}
	changing, other := signIn(password), signIn(password)
	org := "/api/v1/orgs/" + reg.OrgID
	requests := []struct{ method, path, body string }{
		{http.MethodGet, org, ""},
		{http.MethodGet, org + "/members", ""},
		{http.MethodGet, "/api/v1/admin/users", ""},
		{http.MethodGet, "/api/v1/whoami", ""},
		{http.MethodGet, "/api/v1/cves", ""},
		{http.MethodPost, org + "/api-keys", `{"name":"k","role":"admin"}`},
	}
	accepted := func(token string) {
		t.Helper()
		for _, r := range requests {
			if status, _ := statusOf(t, s, token, r.method, r.path, r.body); status >= http.StatusBadRequest {
				t.Errorf("%s %s = %d with a current token, want success", r.method, r.path, status)
			}
		}
	}
	accepted(changing)
	accepted(other)

	if status, _ := statusOf(t, s, changing, http.MethodPost, "/api/v1/auth/change-password",
		`{"current_password":"`+password+`","new_password":"`+changed+`"}`); status >= http.StatusBadRequest {
		t.Fatalf("change password = %d", status)
	}

	for name, token := range map[string]string{"changing": changing, "other": other} {
		for _, r := range requests {
			if status, _ := statusOf(t, s, token, r.method, r.path, r.body); status != http.StatusUnauthorized {
				t.Errorf("%s session: %s %s = %d after the change, want 401", name, r.method, r.path, status)
			}
		}
	}
	keys, err := db.ListOrgAPIKeys(ctx, uuid.MustParse(reg.OrgID))
	if err != nil {
		t.Fatalf("ListOrgAPIKeys: %v", err)
	}
	if len(keys) != 2 {
		t.Errorf("API keys = %d, want the 2 made before the change", len(keys))
	}
	accepted(signIn(changed))
}

// TestAccessToken_ForcedReset follows a forced password reset. Until the new password is set,
// the access token from before it gets the typed 403 that sends the web app to sign in again.
// Setting the password does not make that token valid again, and the session it starts works.
func TestAccessToken_ForcedReset(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	s := newTestServer(t, db)
	const email, password = "owner@example.com", "first-password-1234"
	reg := doRegister(t, ctx, s.ts, email, password)
	login := doLogin(t, ctx, s.ts, email, password)
	defer login.Body.Close() //nolint:errcheck,gosec // G104
	before := cookieValue(login, "access_token")
	org := "/api/v1/orgs/" + reg.OrgID

	if err := db.ForcePasswordReset(ctx, uuid.MustParse(reg.UserID)); err != nil {
		t.Fatalf("ForcePasswordReset: %v", err)
	}
	if status, problemType := statusOf(t, s, before, http.MethodGet, org, ""); status != http.StatusForbidden || problemType != "password_change_required" {
		t.Errorf("during the reset = %d %q, want 403 password_change_required", status, problemType)
	}

	// The next sign-in has the password change as a step, which starts a session.
	pending := doLogin(t, ctx, s.ts, email, password)
	defer pending.Body.Close() //nolint:errcheck,gosec // G104
	done := doSessionRequest(t, ctx, s.ts, http.MethodPost, "/api/v1/auth/change-password", `{"new_password":"second-password-1234"}`,
		[]*http.Cookie{requestCookie("mfa_pending_token", cookieValue(pending, "mfa_pending_token"))})
	defer done.Body.Close() //nolint:errcheck,gosec // G104
	after := cookieValue(done, "access_token")
	if after == "" {
		t.Fatalf("setting the new password = %d without an access token", done.StatusCode)
	}

	if status, _ := statusOf(t, s, before, http.MethodGet, org, ""); status != http.StatusUnauthorized {
		t.Errorf("the token from before the reset = %d, want 401", status)
	}
	if status, _ := statusOf(t, s, after, http.MethodGet, org, ""); status != http.StatusOK {
		t.Errorf("the session that set the password = %d, want 200", status)
	}
}

// TestAccessToken_EveryCookieOperationComparesTokenVersion calls every operation that the spec
// declares for a browser session with a token whose user's token_version has since changed.
func TestAccessToken_EveryCookieOperationComparesTokenVersion(t *testing.T) {
	t.Parallel()
	f := newSecurityFixture(t)
	if _, err := f.db.DB().ExecContext(t.Context(), `UPDATE users SET token_version = token_version + 1`); err != nil {
		t.Fatalf("raise token versions: %v", err)
	}
	called := 0
	for _, op := range declaredOperations(t, f.server.Config.Handler) {
		if !slices.Contains(op.schemes, "cookieAuth") {
			continue
		}
		called++
		token := f.session
		if op.minRole == roleSiteAdmin {
			token = f.siteAdmin
		}
		if status := f.call(t, op.name, "", token); status != http.StatusUnauthorized {
			t.Errorf("%s = %d, want 401", op.name, status)
		}
	}
	if called < 100 {
		t.Errorf("called %d operations, want at least 100", called)
	}
}
