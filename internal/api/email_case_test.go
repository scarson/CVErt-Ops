// ABOUTME: Integration tests that every flow naming an account by email treats addresses differing only in case as one.
// ABOUTME: Covers registration, password reset, provider sign-in, SCIM provisioning, invitations and the security event filter.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// requireUserCount fails the test unless the users table holds want rows.
func requireUserCount(t *testing.T, ctx context.Context, db *testutil.TestDB, want int64) {
	t.Helper()
	got, err := db.CountUsers(ctx)
	if err != nil {
		t.Fatalf("CountUsers: %v", err)
	}
	if got != want {
		t.Errorf("users = %d, want %d", got, want)
	}
}

func TestEmailCase_RegisterRefusesCaseVariant(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")
	reg := doRegister(t, ctx, ts, "Dup.Case@Example.com", "test-password-1234")

	body := `{"email":"dup.case@example.com","password":"test-password-5678"}`
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/register", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("register case variant: %v", err)
	}
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusConflict {
		t.Errorf("register case variant: got %d, want 409", resp.StatusCode)
	}
	requireUserCount(t, ctx, db, 1)

	// The address keeps the case it was registered with.
	user, err := db.GetUserByID(ctx, uuid.MustParse(reg.UserID))
	if err != nil || user == nil {
		t.Fatalf("GetUserByID: user %v, err %v", user, err)
	}
	if user.Email != "Dup.Case@Example.com" {
		t.Errorf("stored email = %q, want it as registered", user.Email)
	}
}

// TestEmailCase_ForgotPasswordMailsStoredAddress requires a reset asked for in
// another casing, with spaces around the address, to reach the account, and its mail to go to the address the
// account holds, never to the address in the request.
func TestEmailCase_ForgotPasswordMailsStoredAddress(t *testing.T) {
	t.Parallel()
	db, srv, ts := newPasswordResetServerWithBackground(t)
	ctx := context.Background()
	mbx := newMailbox(t)
	reg := doRegister(t, ctx, ts, mbx.Address, "test-password-1234")
	registered := wantMail(t, mbx, verifySubject)

	typed := strings.ToUpper(mbx.Address)
	if typed == mbx.Address {
		t.Fatalf("setup: mailbox address %q has no lowercase letter", mbx.Address)
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/auth/forgot-password",
		bytes.NewBufferString(fmt.Sprintf(`{"email":%q}`, " "+typed+" ")))
	req.Header.Set("Content-Type", "application/json")
	resp, err := ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
	if err != nil {
		t.Fatalf("forgot-password: %v", err)
	}
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("forgot-password: got %d, want 200", resp.StatusCode)
	}
	finishBackground(t, srv)
	count, err := db.CountRecentPasswordResetTokens(ctx, uuid.MustParse(reg.UserID), time.Now().Add(-time.Minute))
	if err != nil {
		t.Fatalf("CountRecentPasswordResetTokens: %v", err)
	}
	if count != 1 {
		t.Fatalf("reset tokens = %d, want 1", count)
	}
	resetID := requireNewID(t, registered, wantMail(t, mbx, verifySubject, resetSubject))
	// Recipients are blind copied, so no header names them; the text names the
	// address the handler mails.
	if text := mbx.Message(t, resetID).Body.Text; !strings.Contains(text, "("+mbx.Address+")") {
		t.Errorf("reset mail text = %q, want it to name the stored address %s", text, mbx.Address)
	}
}

// TestEmailCase_ProviderSignInDoesNotLinkByEmail signs in through each provider
// as someone with no linked identity whose email matches an existing account's
// except in case. The sign-in must be refused, with no identity linked, no
// account created and no session issued.
func TestEmailCase_ProviderSignInDoesNotLinkByEmail(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		setup      func(t *testing.T) *providerSignIn
		stored     string
		wantStatus int
	}{
		{"github", newGitHubSignIn, "GhUser@Example.com", http.StatusConflict},
		{"google", newGoogleSignIn, "GUser@Example.com", http.StatusConflict},
		{"oidc", newOIDCSignIn, "SSO-User@Example.com", http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			p := tc.setup(t)
			p.db.MustCreateUser(t, ctx, tc.stored, "Native User", "somehash", 1)
			before, err := p.db.CountUsers(ctx)
			if err != nil {
				t.Fatalf("CountUsers: %v", err)
			}

			resp := p.runFlow(t, newSignInClient(t))
			resp.Body.Close() //nolint:errcheck,gosec // G104
			if resp.StatusCode != tc.wantStatus {
				t.Errorf("callback: got %d, want %d", resp.StatusCode, tc.wantStatus)
			}
			for _, name := range []string{"access_token", "refresh_token", "mfa_pending_token"} {
				if liveCookieValue(resp, name) != "" {
					t.Errorf("callback issued %s", name)
				}
			}
			requireUserCount(t, ctx, p.db, before)
			linked, err := p.db.GetUserByProviderID(ctx, p.providerKey, p.providerUserID)
			if err != nil {
				t.Fatalf("GetUserByProviderID: %v", err)
			}
			if linked != nil {
				t.Errorf("provider identity linked to %s, want none", linked.Email)
			}
		})
	}
}

// TestEmailCase_SCIM covers userName, which RFC 7643 section 4.1.1 makes
// case-insensitive.
func TestEmailCase_SCIM(t *testing.T) {
	t.Parallel()
	env := newSCIMUserTestEnv(t)
	ctx := context.Background()
	member := env.db.MustCreateUser(t, ctx, "Scim.Member@Example.com", "Member", "", 0)
	if err := env.db.CreateOrgMember(ctx, env.orgID, member.ID, "member"); err != nil {
		t.Fatalf("CreateOrgMember: %v", err)
	}
	other := env.db.MustCreateUser(t, ctx, "Scim.Other@Example.com", "Other", "", 0)
	if err := env.db.CreateOrgMember(ctx, env.orgID, other.ID, "member"); err != nil {
		t.Fatalf("CreateOrgMember: %v", err)
	}
	const schema = "urn:ietf:params:scim:schemas:core:2.0:User"
	// send makes a request, requires wantStatus and returns the response body.
	send := func(t *testing.T, method, path string, body map[string]any, wantStatus int) []byte {
		t.Helper()
		resp := env.scimRequest(t, method, path, body)
		defer resp.Body.Close() //nolint:errcheck
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("%s %s: read body: %v", method, path, err)
		}
		if resp.StatusCode != wantStatus {
			t.Fatalf("%s %s: got %d, want %d (body: %s)", method, path, resp.StatusCode, wantStatus, raw)
		}
		return raw
	}
	patchUserName := func(value string) map[string]any {
		return map[string]any{
			"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
			"Operations": []map[string]any{{"op": "replace", "path": "userName", "value": value}},
		}
	}

	t.Run("create matches the existing member", func(t *testing.T) {
		raw := send(t, http.MethodPost, "/Users", map[string]any{
			"schemas": []string{schema}, "externalId": "ext-case", "userName": "scim.member@example.com", "active": true,
		}, http.StatusOK)
		var got SCIMUser
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatalf("decode user: %v", err)
		}
		if got.ID != member.ID.String() || got.UserName != member.Email {
			t.Errorf("created user = %s %q, want the existing %s %q", got.ID, got.UserName, member.ID, member.Email)
		}
		requireUserCount(t, ctx, env.db, 2)
	})
	t.Run("filter ignores case", func(t *testing.T) {
		resp := env.scimRequestWithFilter(t, "/Users", `userName eq "SCIM.MEMBER@example.com"`)
		defer resp.Body.Close() //nolint:errcheck
		if list := decodeSCIMList(t, resp); list.TotalResults != 1 {
			t.Errorf("totalResults = %d, want 1", list.TotalResults)
		}
	})
	t.Run("another account's userName is refused", func(t *testing.T) {
		send(t, http.MethodPatch, "/Users/"+other.ID.String(), patchUserName("scim.member@example.com"), http.StatusConflict)
		send(t, http.MethodPut, "/Users/"+other.ID.String(), map[string]any{
			"schemas": []string{schema}, "userName": "SCIM.member@example.com", "active": true,
		}, http.StatusConflict)
	})
	t.Run("a user's own userName can change case", func(t *testing.T) {
		send(t, http.MethodPatch, "/Users/"+other.ID.String(), patchUserName("scim.other@example.com"), http.StatusOK)
		user, err := env.db.GetUserByID(ctx, other.ID)
		if err != nil || user == nil {
			t.Fatalf("GetUserByID: user %v, err %v", user, err)
		}
		if user.Email != "scim.other@example.com" {
			t.Errorf("email = %q, want scim.other@example.com", user.Email)
		}
	})
}

// TestEmailCase_InvitationAcceptedByCaseVariant invites an address typed in one
// casing and accepts as the account registered in another.
func TestEmailCase_InvitationAcceptedByCaseVariant(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")
	owner := doRegister(t, ctx, ts, "inviter@example.com", "test-password-1234")
	doRegister(t, ctx, ts, "Invited.User@Example.com", "test-password-1234")
	orgID := uuid.MustParse(owner.OrgID)
	if _, err := db.CreateOrgInvitation(ctx, orgID, "invited.user@example.com", "member", "case-invite-token",
		uuid.MustParse(owner.UserID), time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("CreateOrgInvitation: %v", err)
	}
	if _, err := db.InviteToOrg(ctx, orgID, -1, "INVITED.USER@example.com", "member", "other-casing-token",
		uuid.MustParse(owner.UserID), time.Now().Add(time.Hour), nil); !errors.Is(err, store.ErrInvitationPending) {
		t.Errorf("InviteToOrg for another casing = %v, want ErrInvitationPending", err)
	}

	login := doLogin(t, ctx, ts, "invited.user@example.com", "test-password-1234")
	defer login.Body.Close() //nolint:errcheck,gosec // G104
	resp := doAcceptInvitation(t, ctx, ts, cookieValue(login, "access_token"), "case-invite-token")
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("accept: got %d, want 200", resp.StatusCode)
	}
}

// TestEmailCase_SecurityEventFilter requires the actor_email filter to find
// events whatever casing the address was typed in: a failed login records it as
// typed.
func TestEmailCase_SecurityEventFilter(t *testing.T) {
	t.Parallel()
	env := setupSecurityEventsTest(t)
	ctx := context.Background()
	for _, email := range []string{"actor@example.com", "Actor@Example.com", "ACTOR@EXAMPLE.COM", "someone@example.com"} {
		if err := env.db.InsertSecurityEvent(ctx, store.InsertSecurityEventParams{
			EventType: "login_failed", Severity: "warning", ActorEmail: email,
		}); err != nil {
			t.Fatalf("insert event: %v", err)
		}
	}
	resp := env.doGet(t, env.ts.URL+"/api/v1/admin/security-events?actor_email=aCTOR@example.com")
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("got %d, want 200", resp.StatusCode)
	}
	var result struct {
		Items []struct {
			ActorEmail string `json:"actor_email"`
		} `json:"items"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(result.Items) != 3 {
		t.Fatalf("got %d events (%v), want the 3 of actor@example.com in any case", len(result.Items), result.Items)
	}
	for _, item := range result.Items {
		if !strings.EqualFold(item.ActorEmail, "actor@example.com") {
			t.Errorf("event of %s returned", item.ActorEmail)
		}
	}
}
