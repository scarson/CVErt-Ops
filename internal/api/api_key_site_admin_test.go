// ABOUTME: Tests that a request with an API key never has site admin rights, whoever created the key.
// ABOUTME: Compares a site admin's keys with the same user's browser session on the member reset and MFA routes.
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
