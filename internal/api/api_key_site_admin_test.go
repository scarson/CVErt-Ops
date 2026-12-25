// ABOUTME: Tests that a request with an API key never has site admin rights, whoever created the key.
// ABOUTME: Calls every operation with such keys, and compares them with the user's session on the member reset and MFA routes.
package api

import (
	"context"
	"database/sql"
	"net/http"
	"slices"
	"testing"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/auth"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// TestAPIKey_OfSiteAdminFollowsOrgRoles gives a site admin who owns an org an admin and an
// owner key. Each key may act on the members its role may act on and on nobody else, while
// the site admin's session may act on anyone.
func TestAPIKey_OfSiteAdminFollowsOrgRoles(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	s := newTestServer(t, db)
	caller := s.firstUser(t, "site-admin@example.com")
	orgID, callerID := uuid.MustParse(caller.OrgID), uuid.MustParse(caller.UserID)
	if err := db.UpdateOrgTier(ctx, orgID, "enterprise"); err != nil {
		t.Fatalf("UpdateOrgTier: %v", err)
	}
	if admin, err := db.IsSiteAdmin(ctx, callerID); err != nil || !admin {
		t.Fatalf("IsSiteAdmin = %v (%v), want a site admin", admin, err)
	}
	targets := map[string]uuid.UUID{}
	for _, role := range []string{"member", "admin", "owner"} {
		u := s.user(t, role+"@example.com")
		targets[role] = uuid.MustParse(u.UserID)
		if err := db.CreateOrgMember(ctx, orgID, targets[role], role); err != nil {
			t.Fatalf("CreateOrgMember(%s): %v", role, err)
		}
	}
	key := func(role string) string {
		t.Helper()
		raw, hash, err := auth.GenerateAPIKey()
		if err != nil {
			t.Fatalf("GenerateAPIKey: %v", err)
		}
		if _, err := db.CreateAPIKey(ctx, orgID, callerID, hash, role, role, "full", sql.NullTime{}); err != nil {
			t.Fatalf("CreateAPIKey(%s): %v", role, err)
		}
		return raw
	}

	for _, tc := range []struct {
		name    string
		key     string // "" for the session
		allowed []string
	}{
		{"admin key", key("admin"), []string{"member"}},
		{"owner key", key("owner"), []string{"member", "admin"}},
		{"session", "", []string{"member", "admin", "owner"}},
	} {
		for role, targetID := range targets {
			before, err := db.GetUserByID(ctx, targetID)
			if err != nil {
				t.Fatalf("GetUserByID: %v", err)
			}
			for _, op := range []struct{ method, action string }{
				{http.MethodPost, "reset-mfa"},
				{http.MethodPost, "force-password-reset"},
				{http.MethodPost, "require-mfa"},
				{http.MethodDelete, "require-mfa"},
			} {
				req, err := http.NewRequestWithContext(ctx, op.method,
					s.ts.URL+"/api/v1/orgs/"+caller.OrgID+"/members/"+targetID.String()+"/"+op.action, nil)
				if err != nil {
					t.Fatalf("new request: %v", err)
				}
				if tc.key != "" {
					req.Header.Set("Authorization", "Bearer "+tc.key)
				} else {
					req.AddCookie(requestCookie("access_token", caller.Token))
					req.Header.Set("X-Requested-By", "CVErt-Ops")
				}
				resp, err := s.ts.Client().Do(req) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
				if err != nil {
					t.Fatalf("%s %s: %v", op.method, op.action, err)
				}
				resp.Body.Close() //nolint:errcheck,gosec // G104
				if slices.Contains(tc.allowed, role) {
					if resp.StatusCode >= http.StatusBadRequest {
						t.Errorf("%s: %s %s on the %s = %d, want success", tc.name, op.method, op.action, role, resp.StatusCode)
					}
				} else if resp.StatusCode != http.StatusForbidden {
					t.Errorf("%s: %s %s on the %s = %d, want 403", tc.name, op.method, op.action, role, resp.StatusCode)
				}
			}
			after, err := db.GetUserByID(ctx, targetID)
			if err != nil {
				t.Fatalf("GetUserByID: %v", err)
			}
			if changed := after.TokenVersion != before.TokenVersion; changed != slices.Contains(tc.allowed, role) {
				t.Errorf("%s: the %s's sessions ended = %v", tc.name, role, changed)
			}
		}
	}
}

// TestAPIKey_OfSiteAdminIsRefusedAboveItsRole calls every operation of the spec with keys of each
// role that belong to a site admin who owns the org. A key is refused where the operation asks
// for a higher role than the key's, for a browser session, or for a site admin.
func TestAPIKey_OfSiteAdminIsRefusedAboveItsRole(t *testing.T) {
	t.Parallel()
	f := newSecurityFixture(t)
	owner, err := f.db.GetUserByEmail(t.Context(), "conformance-owner@example.test")
	if err != nil || owner == nil {
		t.Fatalf("GetUserByEmail = %v (%v)", owner, err)
	}
	f.makeOwnerSiteAdmin(t, owner.ID)
	if status := f.call(t, "GET /admin/users", "", f.session); status != http.StatusOK {
		t.Fatalf("the owner's session on /admin/users = %d, want 200", status)
	}
	refused := map[string]int{}
	for _, op := range declaredOperations(t, f.server.Config.Handler) {
		access := operationAccess[op.name]
		if access.kind != accessSession && access.kind != accessAny {
			continue
		}
		for role, key := range f.keys {
			if access.kind == accessAny && parseRole(access.minRole) <= parseRole(role) {
				continue
			}
			refused[role]++
			if status := f.call(t, op.name, key, ""); !deniedStatus(status) {
				t.Errorf("%s with a %s key = %d, want 401 or 403", op.name, role, status)
			}
		}
	}
	if refused["viewer"] <= refused["member"] || refused["member"] <= refused["admin"] || refused["admin"] <= refused["owner"] || refused["owner"] < 25 {
		t.Errorf("operations refused by key role = %v, want fewer for each higher role, and the session and site admin ones for an owner key", refused)
	}
}
