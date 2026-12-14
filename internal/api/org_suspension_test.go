// ABOUTME: Integration tests for org suspension through the full server: sessions, API keys and the SCIM
// ABOUTME: token are refused for a suspended org, site-admin routes still work, and unsuspend restores access.
package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/auth"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// setOrgSuspended suspends or unsuspends orgID through the site-admin store method.
func setOrgSuspended(t *testing.T, db *testutil.TestDB, f *securityFixture, suspend bool) {
	t.Helper()
	if _, err := db.AdminPatchOrg(context.Background(), f.orgID, store.AdminPatchOrgParams{Suspend: &suspend}); err != nil {
		t.Fatalf("set suspended=%v: %v", suspend, err)
	}
}

// assertOrgSuspendedProblem fails the test unless body is a problem with the org_suspended type.
func assertOrgSuspendedProblem(t *testing.T, label string, body []byte) {
	t.Helper()
	var problem struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(body, &problem); err != nil {
		t.Fatalf("%s: decode problem %s: %v", label, body, err)
	}
	if problem.Type != problemTypeOrgSuspended {
		t.Errorf("%s: problem type = %q, want %q (body %s)", label, problem.Type, problemTypeOrgSuspended, body)
	}
}

func TestOrgSuspension_SessionRefusedOnOrgRoutes(t *testing.T) {
	t.Parallel()
	f := newSecurityFixture(t)
	path := "/api/v1/orgs/" + f.orgID.String() + "/watchlists"

	mustScopeCall(t, f, http.MethodGet, path, "", f.session, "", http.StatusOK)

	setOrgSuspended(t, f.db, f, true)
	body := mustScopeCall(t, f, http.MethodGet, path, "", f.session, "", http.StatusForbidden)
	assertOrgSuspendedProblem(t, "session GET watchlists", body)
	body = mustScopeCall(t, f, http.MethodPost, path, "", f.session, `{"name":"w"}`, http.StatusForbidden)
	assertOrgSuspendedProblem(t, "session POST watchlists", body)

	setOrgSuspended(t, f.db, f, false)
	mustScopeCall(t, f, http.MethodGet, path, "", f.session, "", http.StatusOK)
}

func TestOrgSuspension_NonMemberGetsPlainForbidden(t *testing.T) {
	t.Parallel()
	f := newSecurityFixture(t)
	ctx := context.Background()
	outsider, err := f.db.CreateUser(ctx, "suspension-outsider@example.test", "Outsider", "fakehash", 1)
	if err != nil {
		t.Fatalf("create outsider: %v", err)
	}
	session, err := auth.IssueAccessToken([]byte("test-jwt-secret-openapi-security"), outsider.ID, 1, uuid.Nil, 15*time.Minute)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}

	setOrgSuspended(t, f.db, f, true)
	body := mustScopeCall(t, f, http.MethodGet, "/api/v1/orgs/"+f.orgID.String()+"/watchlists",
		"", session, "", http.StatusForbidden)
	var problem struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(body, &problem); err != nil {
		t.Fatalf("decode problem %s: %v", body, err)
	}
	if problem.Type == problemTypeOrgSuspended {
		t.Errorf("non-member was told the org is suspended: %s", body)
	}
}

func TestOrgSuspension_APIKeyRefusedOnEveryRoute(t *testing.T) {
	t.Parallel()
	f := newSecurityFixture(t)
	key := f.keys["owner"]
	paths := []string{
		"/api/v1/orgs/" + f.orgID.String() + "/watchlists",
		"/api/v1/cves",
		"/api/v1/whoami",
	}
	for _, p := range paths {
		mustScopeCall(t, f, http.MethodGet, p, key, "", "", http.StatusOK)
	}

	setOrgSuspended(t, f.db, f, true)
	for _, p := range paths {
		body := mustScopeCall(t, f, http.MethodGet, p, key, "", "", http.StatusForbidden)
		assertOrgSuspendedProblem(t, "api key GET "+p, body)
	}

	setOrgSuspended(t, f.db, f, false)
	for _, p := range paths {
		mustScopeCall(t, f, http.MethodGet, p, key, "", "", http.StatusOK)
	}
}

func TestOrgSuspension_SiteAdminRoutesUnaffected(t *testing.T) {
	t.Parallel()
	f := newSecurityFixture(t)
	setOrgSuspended(t, f.db, f, true)

	mustScopeCall(t, f, http.MethodGet, "/api/v1/admin/orgs", "", f.siteAdmin, "", http.StatusOK)
	mustScopeCall(t, f, http.MethodGet, "/api/v1/admin/orgs/"+f.orgID.String()+"/usage", "", f.siteAdmin, "", http.StatusOK)
	mustScopeCall(t, f, http.MethodPatch, "/api/v1/admin/orgs/"+f.orgID.String(), "", f.siteAdmin,
		`{"suspend":false}`, http.StatusOK)

	// The unsuspend through the admin route restores the owner's access.
	mustScopeCall(t, f, http.MethodGet, "/api/v1/orgs/"+f.orgID.String()+"/watchlists", "", f.session, "", http.StatusOK)
}

func TestOrgSuspension_SessionIdentityShowsSuspendedOrg(t *testing.T) {
	t.Parallel()
	f := newSecurityFixture(t)
	setOrgSuspended(t, f.db, f, true)

	body := mustScopeCall(t, f, http.MethodGet, "/api/v1/whoami", "", f.session, "", http.StatusOK)
	var who struct {
		Orgs []struct {
			ID        string `json:"id"`
			Suspended bool   `json:"suspended"`
		} `json:"orgs"`
	}
	if err := json.Unmarshal(body, &who); err != nil {
		t.Fatalf("decode whoami %s: %v", body, err)
	}
	if len(who.Orgs) != 1 || who.Orgs[0].ID != f.orgID.String() || !who.Orgs[0].Suspended {
		t.Errorf("whoami orgs = %+v, want the one org marked suspended", who.Orgs)
	}

	body = mustScopeCall(t, f, http.MethodGet, "/api/v1/auth/me", "", f.session, "", http.StatusOK)
	var me struct {
		Orgs []struct {
			OrgID     string `json:"org_id"`
			Suspended bool   `json:"suspended"`
		} `json:"orgs"`
	}
	if err := json.Unmarshal(body, &me); err != nil {
		t.Fatalf("decode me %s: %v", body, err)
	}
	if len(me.Orgs) != 1 || me.Orgs[0].OrgID != f.orgID.String() || !me.Orgs[0].Suspended {
		t.Errorf("me orgs = %+v, want the one org marked suspended", me.Orgs)
	}
}

func TestOrgSuspension_SCIMTokenRefused(t *testing.T) {
	t.Parallel()
	env := newSCIME2EEnv(t)

	resp := env.scimReq(t, http.MethodGet, "/Users", nil)
	resp.Body.Close() //nolint:errcheck,gosec
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("before suspend: got %d, want 200", resp.StatusCode)
	}

	suspend := true
	if _, err := env.db.AdminPatchOrg(context.Background(), env.orgID, store.AdminPatchOrgParams{Suspend: &suspend}); err != nil {
		t.Fatalf("suspend: %v", err)
	}
	resp = env.scimReq(t, http.MethodGet, "/Users", nil)
	body := readSCIMBody(t, resp)
	resp.Body.Close() //nolint:errcheck,gosec
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("suspended: got %d, want 403 (body %v)", resp.StatusCode, body)
	}
	if body["detail"] != "organization is suspended" {
		t.Errorf("suspended detail = %v, want %q", body["detail"], "organization is suspended")
	}

	// An invalid token is still a 401: suspension is not disclosed without a valid token.
	resp = env.scimReqWithToken(t, http.MethodGet, "/Users", "cvrt_not-a-real-token")
	resp.Body.Close() //nolint:errcheck,gosec
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("invalid token on suspended org: got %d, want 401", resp.StatusCode)
	}

	unsuspend := false
	if _, err := env.db.AdminPatchOrg(context.Background(), env.orgID, store.AdminPatchOrgParams{Suspend: &unsuspend}); err != nil {
		t.Fatalf("unsuspend: %v", err)
	}
	resp = env.scimReq(t, http.MethodGet, "/Users", nil)
	resp.Body.Close() //nolint:errcheck,gosec
	if resp.StatusCode != http.StatusOK {
		t.Errorf("after unsuspend: got %d, want 200", resp.StatusCode)
	}
}

func TestOrgSuspension_InvitationAcceptRefused(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")

	aliceReg := doRegister(t, ctx, ts, "suspend-alice@example.com", "test-password-1234")
	bobReg := doRegister(t, ctx, ts, "suspend-bob@example.com", "test-password-1234")

	aliceLoginResp := doLogin(t, ctx, ts, "suspend-alice@example.com", "test-password-1234")
	defer aliceLoginResp.Body.Close() //nolint:errcheck,gosec // G104
	aliceToken := cookieValue(aliceLoginResp, "access_token")
	createResp := doCreateInvitation(t, ctx, ts, aliceToken, aliceReg.OrgID, "suspend-bob@example.com", "member")
	defer createResp.Body.Close() //nolint:errcheck,gosec // G104
	if createResp.StatusCode != http.StatusAccepted {
		t.Fatalf("create invitation: got %d, want 202", createResp.StatusCode)
	}
	orgID := mustParseUUID(t, aliceReg.OrgID)
	invitations, err := db.ListOrgInvitations(ctx, orgID)
	if err != nil || len(invitations) != 1 {
		t.Fatalf("list invitations: err=%v, len=%d", err, len(invitations))
	}

	suspend := true
	if _, err := db.AdminPatchOrg(ctx, orgID, store.AdminPatchOrgParams{Suspend: &suspend}); err != nil {
		t.Fatalf("suspend: %v", err)
	}

	bobLoginResp := doLogin(t, ctx, ts, "suspend-bob@example.com", "test-password-1234")
	defer bobLoginResp.Body.Close() //nolint:errcheck,gosec // G104
	bobToken := cookieValue(bobLoginResp, "access_token")

	resp := doAcceptInvitation(t, ctx, ts, bobToken, invitations[0].Token)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("accept into suspended org: got %d, want 403 (body %s)", resp.StatusCode, body)
	}
	assertOrgSuspendedProblem(t, "accept invitation", body)
	bobID := mustParseUUID(t, bobReg.UserID)
	role, err := db.GetOrgMemberRole(ctx, orgID, bobID)
	if err != nil {
		t.Fatalf("get role: %v", err)
	}
	if role != nil {
		t.Fatalf("refused accept created a membership with role %q", *role)
	}

	unsuspend := false
	if _, err := db.AdminPatchOrg(ctx, orgID, store.AdminPatchOrgParams{Suspend: &unsuspend}); err != nil {
		t.Fatalf("unsuspend: %v", err)
	}
	resp = doAcceptInvitation(t, ctx, ts, bobToken, invitations[0].Token)
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("accept after unsuspend: got %d, want 200", resp.StatusCode)
	}

	// Accepting again as a member is refused while the org is suspended, and is the
	// usual no-op success once it is unsuspended.
	if _, err := db.AdminPatchOrg(ctx, orgID, store.AdminPatchOrgParams{Suspend: &suspend}); err != nil {
		t.Fatalf("suspend again: %v", err)
	}
	resp = doAcceptInvitation(t, ctx, ts, bobToken, invitations[0].Token)
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("member re-accepting into suspended org: got %d, want 403 (body %s)", resp.StatusCode, body)
	}
	assertOrgSuspendedProblem(t, "member re-accepting invitation", body)
	if _, err := db.AdminPatchOrg(ctx, orgID, store.AdminPatchOrgParams{Suspend: &unsuspend}); err != nil {
		t.Fatalf("unsuspend again: %v", err)
	}
	resp = doAcceptInvitation(t, ctx, ts, bobToken, invitations[0].Token)
	resp.Body.Close() //nolint:errcheck,gosec // G104
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("member re-accepting after unsuspend: got %d, want 200", resp.StatusCode)
	}
}
