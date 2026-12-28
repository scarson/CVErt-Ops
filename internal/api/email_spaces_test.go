// ABOUTME: Tests that spaces around an email address are not part of it, in every flow that takes one.
// ABOUTME: Registration, sign-in and invitations name the same account with or without them (password reset: email_case_test.go).
package api

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestEmail_SpacesAroundAddress(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")
	const password = "test-password-1234"

	owner := doRegister(t, ctx, ts, " owner@example.com ", password)
	requireUserCount(t, ctx, db, 1)
	user, err := db.GetUserByID(ctx, mustParseUUID(t, owner.UserID))
	if err != nil || user == nil || user.Email != "owner@example.com" {
		t.Fatalf("stored user = %+v (%v), want email owner@example.com", user, err)
	}
	if strings.HasPrefix(user.DisplayName, " ") {
		t.Errorf("display name = %q, want it without the space", user.DisplayName)
	}

	send := func(token, path, body string, want int) string {
		t.Helper()
		status, answer := sendWithToken(t, ctx, ts, token, http.MethodPost, path, body)
		if status != want {
			t.Errorf("POST %s %s = %d %s, want %d", path, body, status, answer, want)
		}
		return answer
	}
	credentials := func(email string) string {
		return fmt.Sprintf(`{"email":%q,"password":%q}`, email, password)
	}
	send("", "/api/v1/auth/register", credentials("owner@example.com "), http.StatusConflict)
	requireUserCount(t, ctx, db, 1)

	login := doLogin(t, ctx, ts, "  owner@example.com", password)
	defer login.Body.Close() //nolint:errcheck,gosec // G104
	if login.StatusCode != http.StatusOK {
		t.Fatalf("sign-in with spaces = %d, want 200", login.StatusCode)
	}
	token := cookieValue(login, "access_token")

	invitations := "/api/v1/orgs/" + owner.OrgID + "/invitations"
	if answer := send(token, invitations, `{"email":" guest@example.com "}`, http.StatusAccepted); !strings.Contains(answer, `"email":"guest@example.com"`) {
		t.Errorf("invitation = %s, want email guest@example.com", answer)
	}
	send(token, invitations, `{"email":"guest@example.com"}`, http.StatusConflict)
	send(token, invitations, `{"email":"guest@example.com  "}`, http.StatusConflict)
}

// TestEmail_StoreIgnoresSurroundingSpaces covers the store methods that take an address:
// each stores it, or finds the account, without the spaces.
func TestEmail_StoreIgnoresSurroundingSpaces(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	user := db.MustCreateUser(t, ctx, "\tuser@example.com ", "User", "", 0)
	if user.Email != "user@example.com" {
		t.Errorf("CreateUser stored %q", user.Email)
	}
	const typed = " user@example.com "
	if state, err := db.RecordLoginFailure(ctx, typed, 1); err != nil || state.FailedCount != 1 || state.LockedAt == nil {
		t.Fatalf("RecordLoginFailure = (%+v, %v), want one failure and a lock", state, err)
	}
	state, err := db.GetLoginLockoutState(ctx, typed)
	if err != nil || state.LockedAt == nil {
		t.Fatalf("GetLoginLockoutState = (%+v, %v), want the lock", state, err)
	}
	if err := db.ClearLoginLock(ctx, typed, *state.LockedAt); err != nil {
		t.Fatalf("ClearLoginLock: %v", err)
	}
	if state, err := db.GetLoginLockoutState(ctx, "user@example.com"); err != nil || state.LockedAt != nil {
		t.Errorf("lockout state after ClearLoginLock = (%+v, %v), want no lock", state, err)
	}
	if state, err := db.RecordLoginFailure(ctx, typed, 1); err != nil || state.LockedAt == nil {
		t.Fatalf("RecordLoginFailure = (%+v, %v), want a lock", state, err)
	}
	if err := db.RecordLoginSuccess(ctx, typed); err != nil {
		t.Fatalf("RecordLoginSuccess: %v", err)
	}
	if state, err := db.GetLoginLockoutState(ctx, "user@example.com"); err != nil || state.LockedAt != nil {
		t.Errorf("lockout state after a success = (%+v, %v), want no lock", state, err)
	}

	storedEmail := func(query string, args ...any) string {
		t.Helper()
		var email string
		if err := db.DB().QueryRowContext(ctx, query, args...).Scan(&email); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		return email
	}
	if err := db.UpdateUserEmail(ctx, user.ID, " second@example.com "); err != nil {
		t.Fatalf("UpdateUserEmail: %v", err)
	}
	if got := storedEmail("SELECT email FROM users WHERE id = $1", user.ID); got != "second@example.com" {
		t.Errorf("UpdateUserEmail stored %q", got)
	}
	if err := db.UpdateUserProfile(ctx, user.ID, " third@example.com ", "User"); err != nil {
		t.Fatalf("UpdateUserProfile: %v", err)
	}
	if got := storedEmail("SELECT email FROM users WHERE id = $1", user.ID); got != "third@example.com" {
		t.Errorf("UpdateUserProfile stored %q", got)
	}
	if err := db.UpsertUserIdentity(ctx, user.ID, "github", "subject", " third@example.com "); err != nil {
		t.Fatalf("UpsertUserIdentity: %v", err)
	}
	if got := storedEmail("SELECT email FROM user_identities WHERE user_id = $1", user.ID); got != "third@example.com" {
		t.Errorf("UpsertUserIdentity stored %q", got)
	}
	org := db.MustCreateOrg(t, ctx, "Org")
	inv, err := db.CreateOrgInvitation(ctx, org.ID, " guest@example.com ", "member", "token", user.ID, time.Now().Add(time.Hour))
	if err != nil || inv.Email != "guest@example.com" {
		t.Errorf("CreateOrgInvitation = (%+v, %v), want email guest@example.com", inv, err)
	}
}
