// ABOUTME: Integration tests that a disabled account cannot obtain or use a credential on
// ABOUTME: the auth endpoints that read their cookies or tokens outside RequireAuthenticated.
package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/auth"
	"github.com/scarson/cvert-ops/internal/secure"
	"github.com/scarson/cvert-ops/internal/store"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// createDisabledUser creates a password user, disables it, and returns the
// user row as it is after the disable. Disabling increments token_version, so
// a token issued at the returned row's version is current: a refusal of it
// comes from the disabled_at check, not from the version check.
func createDisabledUser(t *testing.T, ctx context.Context, db *testutil.TestDB, email string) *generated.User {
	t.Helper()
	hash, err := auth.HashPassword("test-password-1234")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	user, err := db.CreateUser(ctx, email, "Disabled User", hash, 1)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if _, err := db.AdminDisableUser(ctx, user.ID); err != nil {
		t.Fatalf("AdminDisableUser: %v", err)
	}
	disabled, err := db.GetUserByID(ctx, user.ID)
	if err != nil || disabled == nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	return disabled
}

// currentAccessToken issues an access token at the user's current token_version.
func currentAccessToken(t *testing.T, srv *Server, user *generated.User) string {
	t.Helper()
	token, err := auth.IssueAccessToken(srv.jwtSecret(), user.ID, int(user.TokenVersion), uuid.Nil, 15*time.Minute)
	if err != nil {
		t.Fatalf("IssueAccessToken: %v", err)
	}
	return token
}

// storedRefreshToken stores a browser session for user at its current
// token_version, with its first refresh token, and returns the signed token and its JTI.
func storedRefreshToken(t *testing.T, ctx context.Context, srv *Server, db *testutil.TestDB, user *generated.User) (string, uuid.UUID) {
	t.Helper()
	jti := uuid.New()
	now := time.Now()
	if err := db.CreateBrowserSession(ctx, store.NewBrowserSession{
		SessionID:        uuid.New(),
		UserID:           user.ID,
		TokenVersion:     int(user.TokenVersion),
		Now:              now,
		IdleTTL:          sessionIdleTTL,
		RefreshJTI:       jti,
		RefreshExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("CreateBrowserSession: %v", err)
	}
	token, err := auth.IssueRefreshToken(srv.jwtSecret(), user.ID, int(user.TokenVersion), jti, time.Hour)
	if err != nil {
		t.Fatalf("IssueRefreshToken: %v", err)
	}
	return token, jti
}

// doRefresh posts the refresh token to /auth/refresh.
func doRefresh(t *testing.T, ctx context.Context, ts interface{ Client() *http.Client }, url, refreshToken string) *http.Response {
	t.Helper()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, url+"/api/v1/auth/refresh", nil)
	req.AddCookie(requestCookie("refresh_token", refreshToken))
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: httptest URL
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	return resp
}

// assertNoAuthCookies fails the test if the response sets an access or refresh token.
func assertNoAuthCookies(t *testing.T, resp *http.Response) {
	t.Helper()
	if cookieValue(resp, "access_token") != "" {
		t.Error("response set an access_token cookie")
	}
	if cookieValue(resp, "refresh_token") != "" {
		t.Error("response set a refresh_token cookie")
	}
}

// Disabling an account ends the sessions it already holds: a refresh token
// issued before the disable no longer refreshes.
func TestRefresh_SessionFromBeforeDisableEnds(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	user, err := db.CreateUser(ctx, "refresh-before-disable@example.com", "Before Disable", dummyPasswordHash, 1)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	refresh, _ := storedRefreshToken(t, ctx, srv, db, user)
	if _, err := db.AdminDisableUser(ctx, user.ID); err != nil {
		t.Fatalf("AdminDisableUser: %v", err)
	}

	resp := doRefresh(t, ctx, ts, ts.URL, refresh)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.StatusCode)
	}
	assertNoAuthCookies(t, resp)
}

// The refresh endpoint refuses a disabled account even when the token's
// version is current, consumes nothing, and records a failed sign-in.
func TestRefresh_RefusesDisabledAccount(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts, ew := newMFAServerWithEvents(t, db)

	user := createDisabledUser(t, ctx, db, "refresh-disabled@example.com")
	refresh, jti := storedRefreshToken(t, ctx, srv, db, user)

	resp := doRefresh(t, ctx, ts, ts.URL, refresh)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.StatusCode)
	}
	assertNoAuthCookies(t, resp)

	stored, err := db.GetRefreshToken(ctx, jti)
	if err != nil || stored == nil {
		t.Fatalf("GetRefreshToken: %v", err)
	}
	if stored.UsedAt.Valid {
		t.Error("the refresh token was consumed for a disabled account")
	}
	requireDisabledAccountEvent(t, ew, db, user.ID)
}

// A used token presented inside the grace window re-signs its replacement;
// that path must refuse a disabled account too.
func TestRefreshGrace_RefusesDisabledAccount(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts, ew := newMFAServerWithEvents(t, db)

	user := createDisabledUser(t, ctx, db, "grace-disabled@example.com")
	refreshA, jtiA := storedRefreshToken(t, ctx, srv, db, user)
	// A refresh refuses a disabled account before it uses a token, so token A is
	// marked used by a replacement B in its session with raw SQL.
	jtiB := uuid.New()
	tx, err := db.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	insertUsedChainLink(t, ctx, tx, user.ID, user.TokenVersion, jtiA, jtiB)
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}

	rowA, rowB := mustGetRefreshToken(t, ctx, db, jtiA), mustGetRefreshToken(t, ctx, db, jtiB)
	if !rowA.UsedAt.Valid || time.Since(rowA.UsedAt.Time) > gracePeriod || !rowA.ReplacedByJti.Valid || rowA.ReplacedByJti.UUID != jtiB {
		t.Fatalf("token A used_at=%v replaced_by_jti=%v, want used inside the grace window and replaced by B %s", rowA.UsedAt, rowA.ReplacedByJti, jtiB)
	}
	if rowB.UsedAt.Valid || rowB.ReplacedByJti.Valid {
		t.Fatalf("token B used_at=%v replaced_by_jti=%v, want unused", rowB.UsedAt, rowB.ReplacedByJti)
	}
	if rowA.SessionID != rowB.SessionID {
		t.Fatalf("token A session %s, token B session %s, want one session", rowA.SessionID, rowB.SessionID)
	}
	current, err := db.GetUserByID(ctx, user.ID)
	if err != nil || current == nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	if rowA.TokenVersion != current.TokenVersion || rowB.TokenVersion != current.TokenVersion {
		t.Fatalf("token_version of A=%d B=%d, want the user's %d", rowA.TokenVersion, rowB.TokenVersion, current.TokenVersion)
	}
	if !current.DisabledAt.Valid {
		t.Fatal("user is not disabled")
	}

	resp := doRefresh(t, ctx, ts, ts.URL, refreshA)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.StatusCode)
	}
	assertNoAuthCookies(t, resp)
	requireDisabledAccountEvent(t, ew, db, user.ID)
}

// requireDisabledAccountEvent fails the test unless exactly one auth.login_failed
// event with reason "account disabled" was stored for userID.
func requireDisabledAccountEvent(t *testing.T, ew *secure.EventWriter, db *testutil.TestDB, userID uuid.UUID) {
	t.Helper()
	events := flushAndQueryEvents(t, ew, db, secure.EventAuthLoginFailed)
	var found int
	for _, ev := range events {
		uid, _ := ev["user_id"].(*uuid.UUID)
		details, _ := ev["details"].(map[string]any)
		if uid != nil && *uid == userID && details["reason"] == "account disabled" {
			found++
		}
	}
	if found != 1 {
		t.Errorf("%d %s events with reason \"account disabled\" for the user, want 1; got %v", found, secure.EventAuthLoginFailed, events)
	}
}

// /auth/me reads the access token itself: it must refuse the token of a
// disabled account and a token from before a token_version increment.
func TestMe_RefusesAccessTokenOfDisabledOrStaleAccount(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	disabled := createDisabledUser(t, ctx, db, "me-disabled@example.com")

	stale, err := db.CreateUser(ctx, "me-stale@example.com", "Me Stale", dummyPasswordHash, 1)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	staleToken := currentAccessToken(t, srv, stale)
	if _, err := db.IncrementTokenVersion(ctx, stale.ID); err != nil {
		t.Fatalf("IncrementTokenVersion: %v", err)
	}

	for name, token := range map[string]string{
		"disabled": currentAccessToken(t, srv, disabled),
		"stale":    staleToken,
	} {
		t.Run(name, func(t *testing.T) {
			resp := doSessionRequest(t, ctx, ts, http.MethodGet, "/api/v1/auth/me", "",
				[]*http.Cookie{requestCookie("access_token", token)})
			defer resp.Body.Close() //nolint:errcheck,gosec // G104
			if resp.StatusCode != http.StatusUnauthorized {
				t.Errorf("status = %d, want 401", resp.StatusCode)
			}
		})
	}
}

// Accepting an invitation reads the access token itself: a disabled account
// must not join the org.
func TestAcceptInvitation_RefusesDisabledAccount(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	srv, ts := newMFAServer(t, db)

	owner, err := db.CreateUser(ctx, "inv-owner@example.com", "Owner", dummyPasswordHash, 1)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	org, err := db.CreateOrgWithOwner(ctx, "Invite Org", owner.ID)
	if err != nil {
		t.Fatalf("CreateOrgWithOwner: %v", err)
	}
	invitee := createDisabledUser(t, ctx, db, "inv-disabled@example.com")
	inv, err := db.CreateOrgInvitation(ctx, org.ID, invitee.Email, "member", "disabled-invite-token", owner.ID, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("CreateOrgInvitation: %v", err)
	}

	resp := doAcceptInvitation(t, ctx, ts, currentAccessToken(t, srv, invitee), inv.Token)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", resp.StatusCode)
	}
	role, err := db.GetOrgMemberRole(ctx, org.ID, invitee.ID)
	if err != nil {
		t.Fatalf("GetOrgMemberRole: %v", err)
	}
	if role != nil {
		t.Errorf("disabled account joined the org as %q", *role)
	}
}

// Resending a verification email reads the access token itself: a disabled
// account must not get a verification email.
func TestResendVerification_RefusesDisabledAccount(t *testing.T) {
	t.Parallel()
	// A server that can send mail and allows resends, so only the account
	// check can stop the email.
	db, ts := newEmailVerificationServerWithSMTP(t, 10)
	ctx := context.Background()
	mbx := newMailbox(t)

	user := createDisabledUser(t, ctx, db, mbx.Address)
	// The JWT secret of newEmailVerificationServerWithSMTP.
	access, err := auth.IssueAccessToken([]byte("verifytest-secret-key"), user.ID, int(user.TokenVersion), uuid.Nil, 15*time.Minute)
	if err != nil {
		t.Fatalf("IssueAccessToken: %v", err)
	}

	resp := doSessionRequest(t, ctx, ts, http.MethodPost, "/api/v1/auth/resend-verification", "",
		[]*http.Cookie{requestCookie("access_token", access)})
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", resp.StatusCode)
	}
	count, err := db.CountRecentEmailVerificationTokens(ctx, user.ID, time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatalf("CountRecentEmailVerificationTokens: %v", err)
	}
	if count != 0 {
		t.Errorf("verification tokens created for a disabled account = %d, want 0", count)
	}
	wantMail(t, mbx) // no verification email
}

// Forgot-password answers a disabled account exactly as it answers an unknown
// email, and creates no reset token.
func TestForgotPassword_DisabledAccountGetsNoToken(t *testing.T) {
	t.Parallel()
	db, srv, ts := newPasswordResetServerWithBackground(t)
	ctx := context.Background()

	mbx := newMailbox(t)
	user := createDisabledUser(t, ctx, db, mbx.Address)

	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/forgot-password",
		bytes.NewBufferString(fmt.Sprintf(`{"email":%q}`, mbx.Address)))
	req.Header.Set("Content-Type", "application/json")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: httptest URL
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200 (same as an unknown email)", resp.StatusCode)
	}
	finishBackground(t, srv)
	count, err := db.CountRecentPasswordResetTokens(ctx, user.ID, time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatalf("CountRecentPasswordResetTokens: %v", err)
	}
	if count != 0 {
		t.Errorf("reset tokens created for a disabled account = %d, want 0", count)
	}
	wantMail(t, mbx) // no reset email: the handler returns before sending
}

// A disabled account's reset token, such as one issued before the disable,
// must not set a password or issue a pending sign-in token.
func TestResetPassword_RefusesDisabledAccount(t *testing.T) {
	t.Parallel()
	db, ts := newPasswordResetServer(t)
	ctx := context.Background()

	mbx := newMailbox(t)
	user := createDisabledUser(t, ctx, db, mbx.Address)
	// A disabled account gets no reset token, so the account is enabled while it is stored.
	setDisabled := func(disabled bool) {
		t.Helper()
		if _, err := db.DB().ExecContext(ctx,
			"UPDATE users SET disabled_at = CASE WHEN $2 THEN now() END WHERE id = $1", user.ID, disabled); err != nil {
			t.Fatalf("set disabled = %t: %v", disabled, err)
		}
	}
	setDisabled(false)
	tokenBytes := make([]byte, 32)
	for i := range tokenBytes {
		tokenBytes[i] = byte(i + 1)
	}
	tokenHash := sha256.Sum256(tokenBytes)
	if err := db.CreatePasswordResetToken(ctx, user.ID, tokenHash[:], time.Now().Add(time.Hour), 5); err != nil {
		t.Fatalf("CreatePasswordResetToken: %v", err)
	}
	setDisabled(true)

	body := `{"token":"` + hex.EncodeToString(tokenBytes) + `","new_password":"a-brand-new-password-1234"}`
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/reset-password", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: httptest URL
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400 (same as an invalid token)", resp.StatusCode)
	}
	if cookieValue(resp, "mfa_pending_token") != "" {
		t.Error("response set a pending sign-in token for a disabled account")
	}
	assertNoAuthCookies(t, resp)

	after, err := db.GetUserByID(ctx, user.ID)
	if err != nil || after == nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	if after.PasswordHash.String != user.PasswordHash.String {
		t.Error("the password changed for a disabled account")
	}
	wantMail(t, mbx) // a refused reset sends no email
}

// The OIDC link callback reads the access token itself: a disabled account
// must not link an identity.
func TestIdentityLinking_RefusesDisabledAccount(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	mock := testutil.NewMockOIDC(t, testutil.WithSharedKey())
	srv, ts := newOIDCTestServer(t, db, mock)

	orgID, connID := setupOIDCConnection(t, db, srv, ts, mock, "link-disabled@example.com", nil, true)

	loginResp := doLogin(t, ctx, ts, "link-disabled@example.com", "test-password-1234")
	defer loginResp.Body.Close() //nolint:errcheck,gosec // G104
	stateCookie, nonceCookie := doLinkInit(t, ctx, ts, orgID, cookieValue(loginResp, "access_token"))
	mock.SetNonce(nonceCookie.Value)

	user, err := db.GetUserByEmail(ctx, "link-disabled@example.com")
	if err != nil || user == nil {
		t.Fatalf("GetUserByEmail: %v", err)
	}
	if _, err := db.AdminDisableUser(ctx, user.ID); err != nil {
		t.Fatalf("AdminDisableUser: %v", err)
	}
	disabled, err := db.GetUserByID(ctx, user.ID)
	if err != nil || disabled == nil {
		t.Fatalf("GetUserByID: %v", err)
	}

	client := ts.Client()
	client.CheckRedirect = noRedirect
	callbackURL := ts.URL + "/api/v1/auth/oidc/link-callback?code=mock-code&state=" + stateCookie.Value
	cbReq, err := http.NewRequestWithContext(ctx, http.MethodGet, callbackURL, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	cbReq.AddCookie(stateCookie)
	cbReq.AddCookie(nonceCookie)
	cbReq.AddCookie(requestCookie("access_token", currentAccessToken(t, srv, disabled)))
	cbResp, err := client.Do(cbReq) //nolint:gosec // G704 false positive: httptest URL
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	defer cbResp.Body.Close() //nolint:errcheck,gosec // G104

	if cbResp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", cbResp.StatusCode)
	}
	linked, err := db.GetUserByProviderID(ctx, "oidc:"+connID, mock.Sub)
	if err != nil {
		t.Fatalf("GetUserByProviderID: %v", err)
	}
	if linked != nil {
		t.Error("a disabled account linked an identity")
	}
}
