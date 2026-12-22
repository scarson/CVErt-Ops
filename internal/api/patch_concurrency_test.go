// ABOUTME: Tests that two PATCH requests for one resource at the same time both take effect.
// ABOUTME: A row lock held by the test makes the requests overlap, so the order does not depend on timing.
package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// sqlcStatement is part of the text of every statement sqlc generates.
const sqlcStatement = "-- name: "

// TestPatch_SimultaneousEditsBothStored sends two PATCH requests that change different
// fields of one resource while a test transaction holds its row lock, so both are in
// progress before either can write. Both answer 200 and both changes are stored.
func TestPatch_SimultaneousEditsBothStored(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")
	orgID, token := signInAdmin(t, ctx, ts)
	orgUUID := mustParseUUID(t, orgID)
	// The free tier's request burst is smaller than the number of requests below.
	if err := db.UpdateOrgTier(ctx, orgUUID, "enterprise"); err != nil {
		t.Fatalf("UpdateOrgTier: %v", err)
	}
	cookies := []*http.Cookie{requestCookie("access_token", token)}
	base := "/api/v1/orgs/" + orgID

	createdID := func(collection, body string) uuid.UUID {
		t.Helper()
		status, answer := sendWithToken(t, ctx, ts, token, http.MethodPost, base+collection, body)
		var created struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal([]byte(answer), &created); err != nil || status != http.StatusCreated {
			t.Fatalf("create = %d %s (%v), want 201", status, answer, err)
		}
		return mustParseUUID(t, created.ID)
	}
	rule := db.MustCreateAlertRule(t, ctx, orgUUID, "before")
	if err := db.SetAlertRuleStatus(ctx, orgUUID, rule.ID, "active"); err != nil {
		t.Fatalf("SetAlertRuleStatus: %v", err)
	}
	sso, err := db.CreateSSOConnection(ctx, orgUUID, "IdP", "https://idp.example.com", "client", []byte("ciphertext"), []string{"openid"}, true)
	if err != nil {
		t.Fatalf("CreateSSOConnection: %v", err)
	}
	scim, err := db.CreateSCIMConfig(ctx, orgUUID, sso.ID, true, "token hash", "prefix", "viewer")
	if err != nil {
		t.Fatalf("CreateSCIMConfig: %v", err)
	}

	for _, tc := range []struct {
		name          string
		table         string
		path          string // the resource's ID follows it if it ends in a slash
		id            uuid.UUID
		first, second string
		stored        string // a condition on the row that holds when both changes are stored
	}{
		{
			name: "channel", table: "notification_channels", path: "/channels/",
			id:     createdID("/channels", `{"name":"before","type":"webhook","config":{"url":"https://example.com/before"}}`),
			first:  `{"name":"after"}`,
			second: `{"config":{"url":"https://example.com/after"}}`,
			stored: "name = 'after' AND config->>'url' = 'https://example.com/after'",
		},
		{
			name: "saved search", table: "saved_searches", path: "/saved-searches/",
			id:     createdID("/saved-searches", `{"name":"before","query_json":`+validDSLJSON+`}`),
			first:  `{"name":"after"}`,
			second: `{"is_shared":true}`,
			stored: "name = 'after' AND is_shared",
		},
		{
			name: "watchlist", table: "watchlists", path: "/watchlists/",
			id:     createdID("/watchlists", `{"name":"before"}`),
			first:  `{"name":"after"}`,
			second: `{"description":"after"}`,
			stored: "name = 'after' AND description = 'after'",
		},
		{
			name: "group", table: "groups", path: "/groups/",
			id:     createdID("/groups", `{"name":"before","description":"before"}`),
			first:  `{"name":"after"}`,
			second: `{"description":"after"}`,
			stored: "name = 'after' AND description = 'after'",
		},
		{
			// Whichever comes first, an active rule that is disabled and gets conditions
			// ends disabled: the status is worked out from the status the other edit left.
			name: "alert rule", table: "alert_rules", path: "/alert-rules/",
			id:     rule.ID,
			first:  `{"enabled":false}`,
			second: `{"conditions":[{"field":"severity","operator":"eq","value":"low"}]}`,
			stored: `status = 'disabled' AND conditions->0->>'value' = 'low'`,
		},
		{
			name: "MFA settings", table: "organizations", path: "/mfa-settings",
			id:     orgUUID,
			first:  `{"mfa_required_all":true}`,
			second: `{"mfa_remember_device_days":7}`,
			stored: "mfa_required_all AND mfa_remember_device_days = 7",
		},
		{
			name: "SCIM configuration", table: "scim_configs", path: "/sso/scim",
			id:     scim.ID,
			first:  `{"enabled":false}`,
			second: `{"default_role":"member"}`,
			stored: "NOT enabled AND default_role = 'member'",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lock := holdLock(t, ctx, db, "SELECT 1 FROM "+tc.table+" WHERE id = $1 FOR UPDATE", tc.id)
			path := base + tc.path
			if strings.HasSuffix(path, "/") {
				path += tc.id.String()
			}
			first := sendUntilLockWait(t, ctx, db, ts, http.MethodPatch, path, tc.first, cookies, sqlcStatement, 1)
			second := sendUntilLockWait(t, ctx, db, ts, http.MethodPatch, path, tc.second, cookies, sqlcStatement, 2)
			if err := lock.Rollback(); err != nil {
				t.Fatalf("release row lock: %v", err)
			}
			for _, responses := range []<-chan lockedResponse{first, second} {
				if resp := receiveResponse(t, responses); resp.StatusCode != http.StatusOK {
					t.Errorf("PATCH = %d, want 200. Body: %s", resp.StatusCode, resp.body)
				}
			}
			var stored bool
			var row string
			if err := db.DB().QueryRowContext(ctx,
				"SELECT "+tc.stored+", to_jsonb(r)::text FROM "+tc.table+" r WHERE id = $1", tc.id).Scan(&stored, &row); err != nil {
				t.Fatalf("read row: %v", err)
			}
			if !stored {
				t.Errorf("one of two simultaneous edits was lost: want %s, got %s", tc.stored, row)
			}
		})
	}
}

// TestPatchSavedSearch_PermissionOfTheEditedRow covers an admin's PATCH of another user's
// shared search that waits while the creator makes the search private. The answer follows
// the search as it is when the edit runs: only its creator may change it.
func TestPatchSavedSearch_PermissionOfTheEditedRow(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	_, ts := newRegisterServer(t, db, "open")
	orgID, token := signInAdmin(t, ctx, ts)
	orgUUID := mustParseUUID(t, orgID)
	adminToken := addOrgMemberAndLogin(t, ctx, ts, db, orgUUID, "other-admin@example.com", "admin")

	resp := doCreateSavedSearch(t, ctx, ts, token, orgID, `{"name":"before","query_json":`+validDSLJSON+`,"is_shared":true}`)
	defer resp.Body.Close() //nolint:errcheck,gosec // G104
	var created struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("create = %d (%v), want 201", resp.StatusCode, err)
	}

	lock := holdLock(t, ctx, db, "SELECT 1 FROM saved_searches WHERE id = $1 FOR UPDATE", created.ID)
	patched := sendUntilLockWait(t, ctx, db, ts, http.MethodPatch, "/api/v1/orgs/"+orgID+"/saved-searches/"+created.ID,
		`{"name":"taken over"}`, []*http.Cookie{requestCookie("access_token", adminToken)}, sqlcStatement, 1)
	if _, err := lock.ExecContext(ctx, "UPDATE saved_searches SET is_shared = false WHERE id = $1", created.ID); err != nil {
		t.Fatalf("make search private: %v", err)
	}
	if err := lock.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
	if got := receiveResponse(t, patched); got.StatusCode != http.StatusForbidden {
		t.Errorf("PATCH = %d, want 403. Body: %s", got.StatusCode, got.body)
	}
	stored, err := db.GetSavedSearch(ctx, orgUUID, mustParseUUID(t, created.ID))
	if err != nil || stored == nil || stored.Name != "before" {
		t.Errorf("stored search = (%+v, %v), want it unchanged", stored, err)
	}
}
