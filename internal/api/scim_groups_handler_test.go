// ABOUTME: Integration tests for SCIM 2.0 Group handlers (RFC 7644).
// ABOUTME: Uses real Postgres via testutil.NewTestDB and httptest.Server with SCIM auth.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scarson/cvert-ops/internal/auth"
	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// scimGroupTestEnv bundles a test server with SCIM group routes mounted.
type scimGroupTestEnv struct {
	ts       *httptest.Server
	srv      *Server
	db       *testutil.TestDB
	orgID    uuid.UUID
	configID uuid.UUID
	rawToken string
	baseURL  string // e.g. http://host/api/v1/orgs/{org_id}/scim/v2
}

// newSCIMGroupTestEnv creates a full SCIM test environment with group routes.
func newSCIMGroupTestEnv(t *testing.T) *scimGroupTestEnv {
	t.Helper()

	db := testutil.NewTestDB(t)
	ctx := context.Background()

	org := db.MustCreateOrg(t, ctx, "scim-group-test-"+uuid.New().String()[:8])

	// SSO connection (FK for scim_configs).
	ssoConn, err := db.CreateSSOConnection(ctx, org.ID, "Test IdP",
		"https://idp.example.com", "client-id", []byte("encrypted"), nil, true)
	require.NoError(t, err, "CreateSSOConnection")

	rawToken, tokenHash, tokenPrefix, err := auth.GenerateSCIMToken()
	require.NoError(t, err, "GenerateSCIMToken")

	scimCfg, err := db.CreateSCIMConfig(ctx, org.ID, ssoConn.ID, true, tokenHash, tokenPrefix, "viewer")
	require.NoError(t, err, "CreateSCIMConfig")

	cfg := &config.Config{ //nolint:exhaustruct,gosec // test: only relevant fields set; G101: test-only credential
		JWTSecret:           "scim-group-test-secret-32bytesmin",
		Argon2MaxConcurrent: 1,
	}
	srv, err := NewServer(db.Store, cfg, ServerDeps{})
	require.NoError(t, err, "NewServer")
	t.Cleanup(srv.Close)

	r := chi.NewRouter()
	r.Route("/api/v1/orgs/{org_id}/scim/v2", func(sub chi.Router) {
		sub.Use(srv.requireSCIMAuth)
		sub.Post("/Groups", srv.scimCreateGroup)
		sub.Get("/Groups", srv.scimListGroups)
		sub.Get("/Groups/{id}", srv.scimGetGroup)
		sub.Put("/Groups/{id}", srv.scimReplaceGroup)
		sub.Patch("/Groups/{id}", srv.scimPatchGroup)
		sub.Delete("/Groups/{id}", srv.scimDeleteGroup)
	})

	ts := httptest.NewServer(r)
	t.Cleanup(ts.Close)

	env := &scimGroupTestEnv{
		ts:       ts,
		srv:      srv,
		db:       db,
		orgID:    org.ID,
		configID: scimCfg.ID,
		rawToken: rawToken,
		baseURL:  fmt.Sprintf("%s/api/v1/orgs/%s/scim/v2", ts.URL, org.ID),
	}

	return env
}

// scimRequest makes an authenticated SCIM request through the test server's own
// client: another test's server close cannot reach that client's transport.
func (env *scimGroupTestEnv) scimRequest(t *testing.T, method, path string, body any) *http.Response {
	t.Helper()
	var bodyReader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		require.NoError(t, err)
		bodyReader = bytes.NewReader(b)
	}

	req, err := http.NewRequest(method, env.baseURL+path, bodyReader) //nolint:noctx // test code
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+env.rawToken)
	if body != nil {
		req.Header.Set("Content-Type", "application/scim+json")
	}

	resp, err := env.ts.Client().Do(req) //nolint:gosec // G704: test httptest URL is not user-controlled
	require.NoError(t, err)
	return resp
}

// createTestUser creates a user and adds them as a member of the test org.
func (env *scimGroupTestEnv) createTestUser(t *testing.T, ctx context.Context, role string) uuid.UUID {
	t.Helper()
	user := env.db.MustCreateUser(t, ctx, uuid.New().String()+"@example.com", "Test User", "hash", 1)
	err := env.db.CreateOrgMember(ctx, env.orgID, user.ID, role)
	require.NoError(t, err, "CreateOrgMember")
	return user.ID
}

// ── Tests ────────────────────────────────────────────────────────────────

func TestSCIMCreateGroup_Basic(t *testing.T) {
	t.Parallel()
	env := newSCIMGroupTestEnv(t)

	resp := env.scimRequest(t, "POST", "/Groups", map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"displayName": "Engineering",
		"externalId":  "ext-eng-001",
	})
	defer resp.Body.Close()

	require.Equal(t, http.StatusCreated, resp.StatusCode)
	assert.Equal(t, "application/scim+json", resp.Header.Get("Content-Type"))

	var group SCIMGroup
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&group))
	assert.Equal(t, "Engineering", group.DisplayName)
	assert.Equal(t, "ext-eng-001", group.ExternalID)
	assert.NotEmpty(t, group.ID)
	assert.Equal(t, "Group", group.Meta.ResourceType)
	assert.Empty(t, group.Members)
}

func TestSCIMCreateGroup_WithMembers(t *testing.T) {
	t.Parallel()
	env := newSCIMGroupTestEnv(t)
	ctx := context.Background()

	userID := env.createTestUser(t, ctx, "viewer")

	resp := env.scimRequest(t, "POST", "/Groups", map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"displayName": "Team Alpha",
		"members": []map[string]string{
			{"value": userID.String()},
		},
	})
	defer resp.Body.Close()

	require.Equal(t, http.StatusCreated, resp.StatusCode)

	var group SCIMGroup
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&group))
	assert.Equal(t, "Team Alpha", group.DisplayName)
	require.Len(t, group.Members, 1)
	assert.Equal(t, userID.String(), group.Members[0].Value)
}

func TestSCIMGetGroup_WithMembers(t *testing.T) {
	t.Parallel()
	env := newSCIMGroupTestEnv(t)
	ctx := context.Background()

	userID := env.createTestUser(t, ctx, "viewer")

	// Create group with member.
	createResp := env.scimRequest(t, "POST", "/Groups", map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"displayName": "DevOps",
		"members":     []map[string]string{{"value": userID.String()}},
	})
	defer createResp.Body.Close()
	require.Equal(t, http.StatusCreated, createResp.StatusCode)

	var created SCIMGroup
	require.NoError(t, json.NewDecoder(createResp.Body).Decode(&created))

	// GET the group.
	getResp := env.scimRequest(t, "GET", "/Groups/"+created.ID, nil)
	defer getResp.Body.Close()

	require.Equal(t, http.StatusOK, getResp.StatusCode)
	assert.Equal(t, "application/scim+json", getResp.Header.Get("Content-Type"))

	var got SCIMGroup
	require.NoError(t, json.NewDecoder(getResp.Body).Decode(&got))
	assert.Equal(t, "DevOps", got.DisplayName)
	require.Len(t, got.Members, 1)
	assert.Equal(t, userID.String(), got.Members[0].Value)
}

func TestSCIMGetGroup_NotFound(t *testing.T) {
	t.Parallel()
	env := newSCIMGroupTestEnv(t)

	resp := env.scimRequest(t, "GET", "/Groups/"+uuid.New().String(), nil)
	defer resp.Body.Close()

	require.Equal(t, http.StatusNotFound, resp.StatusCode)
}

func TestSCIMListGroups_FilterByDisplayName(t *testing.T) {
	t.Parallel()
	env := newSCIMGroupTestEnv(t)

	// Create two groups.
	r1 := env.scimRequest(t, "POST", "/Groups", map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"displayName": "Frontend",
	})
	require.Equal(t, http.StatusCreated, r1.StatusCode)
	_ = r1.Body.Close()

	r2 := env.scimRequest(t, "POST", "/Groups", map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"displayName": "Backend",
	})
	require.Equal(t, http.StatusCreated, r2.StatusCode)
	_ = r2.Body.Close()

	// Filter by displayName. URL-encode the filter value.
	resp := env.scimRequest(t, "GET", `/Groups?filter=displayName+eq+"Frontend"`, nil)
	defer resp.Body.Close()

	require.Equal(t, http.StatusOK, resp.StatusCode)

	var listResp SCIMListResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&listResp))
	assert.Equal(t, 1, listResp.TotalResults)
	require.Len(t, listResp.Resources, 1)

	// Verify the returned group is Frontend.
	raw, err := json.Marshal(listResp.Resources[0])
	require.NoError(t, err)
	var group SCIMGroup
	require.NoError(t, json.Unmarshal(raw, &group))
	assert.Equal(t, "Frontend", group.DisplayName)
}

func TestSCIMListGroups_NoFilter(t *testing.T) {
	t.Parallel()
	env := newSCIMGroupTestEnv(t)

	ra := env.scimRequest(t, "POST", "/Groups", map[string]any{
		"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:Group"}, "displayName": "A",
	})
	require.Equal(t, http.StatusCreated, ra.StatusCode)
	_ = ra.Body.Close()

	rb := env.scimRequest(t, "POST", "/Groups", map[string]any{
		"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:Group"}, "displayName": "B",
	})
	require.Equal(t, http.StatusCreated, rb.StatusCode)
	_ = rb.Body.Close()

	resp := env.scimRequest(t, "GET", "/Groups", nil)
	defer resp.Body.Close()

	require.Equal(t, http.StatusOK, resp.StatusCode)

	var listResp SCIMListResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&listResp))
	assert.Equal(t, 2, listResp.TotalResults)
	assert.Len(t, listResp.Resources, 2)
}

func TestSCIMPatchGroup_AddMembers(t *testing.T) {
	t.Parallel()
	env := newSCIMGroupTestEnv(t)
	ctx := context.Background()

	userID := env.createTestUser(t, ctx, "viewer")

	// Create empty group.
	createResp := env.scimRequest(t, "POST", "/Groups", map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"displayName": "PatchTest",
	})
	defer createResp.Body.Close()
	require.Equal(t, http.StatusCreated, createResp.StatusCode)

	var created SCIMGroup
	require.NoError(t, json.NewDecoder(createResp.Body).Decode(&created))

	// PATCH add member.
	patchResp := env.scimRequest(t, "PATCH", "/Groups/"+created.ID, map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{
			{
				"op":   "add",
				"path": "members",
				"value": []map[string]string{
					{"value": userID.String()},
				},
			},
		},
	})
	defer patchResp.Body.Close()

	require.Equal(t, http.StatusOK, patchResp.StatusCode)

	var patched SCIMGroup
	require.NoError(t, json.NewDecoder(patchResp.Body).Decode(&patched))
	require.Len(t, patched.Members, 1)
	assert.Equal(t, userID.String(), patched.Members[0].Value)
}

func TestSCIMPatchGroup_RemoveMembers_Standard(t *testing.T) {
	t.Parallel()
	env := newSCIMGroupTestEnv(t)
	ctx := context.Background()

	userID := env.createTestUser(t, ctx, "viewer")

	// Create group with member.
	createResp := env.scimRequest(t, "POST", "/Groups", map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"displayName": "RemoveStd",
		"members":     []map[string]string{{"value": userID.String()}},
	})
	defer createResp.Body.Close()
	require.Equal(t, http.StatusCreated, createResp.StatusCode)

	var created SCIMGroup
	require.NoError(t, json.NewDecoder(createResp.Body).Decode(&created))
	require.Len(t, created.Members, 1)

	// PATCH remove member using standard path filter format.
	patchResp := env.scimRequest(t, "PATCH", "/Groups/"+created.ID, map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{
			{
				"op":   "remove",
				"path": fmt.Sprintf(`members[value eq "%s"]`, userID.String()),
			},
		},
	})
	defer patchResp.Body.Close()

	require.Equal(t, http.StatusOK, patchResp.StatusCode)

	var patched SCIMGroup
	require.NoError(t, json.NewDecoder(patchResp.Body).Decode(&patched))
	assert.Empty(t, patched.Members)
}

func TestSCIMPatchGroup_RemoveMembers_EntraID(t *testing.T) {
	t.Parallel()
	env := newSCIMGroupTestEnv(t)
	ctx := context.Background()

	userID := env.createTestUser(t, ctx, "viewer")

	// Create group with member.
	createResp := env.scimRequest(t, "POST", "/Groups", map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"displayName": "RemoveEntra",
		"members":     []map[string]string{{"value": userID.String()}},
	})
	defer createResp.Body.Close()
	require.Equal(t, http.StatusCreated, createResp.StatusCode)

	var created SCIMGroup
	require.NoError(t, json.NewDecoder(createResp.Body).Decode(&created))
	require.Len(t, created.Members, 1)

	// PATCH remove member using Entra ID format (value array).
	patchResp := env.scimRequest(t, "PATCH", "/Groups/"+created.ID, map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{
			{
				"op":   "Remove",
				"path": "members",
				"value": []map[string]string{
					{"value": userID.String()},
				},
			},
		},
	})
	defer patchResp.Body.Close()

	require.Equal(t, http.StatusOK, patchResp.StatusCode)

	var patched SCIMGroup
	require.NoError(t, json.NewDecoder(patchResp.Body).Decode(&patched))
	assert.Empty(t, patched.Members)
}

func TestSCIMPatchGroup_UpdateDisplayName(t *testing.T) {
	t.Parallel()
	env := newSCIMGroupTestEnv(t)

	// Create group.
	createResp := env.scimRequest(t, "POST", "/Groups", map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"displayName": "OldName",
	})
	defer createResp.Body.Close()
	require.Equal(t, http.StatusCreated, createResp.StatusCode)

	var created SCIMGroup
	require.NoError(t, json.NewDecoder(createResp.Body).Decode(&created))

	// PATCH replace displayName.
	patchResp := env.scimRequest(t, "PATCH", "/Groups/"+created.ID, map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{
			{
				"op":    "Replace",
				"path":  "displayName",
				"value": "NewName",
			},
		},
	})
	defer patchResp.Body.Close()

	require.Equal(t, http.StatusOK, patchResp.StatusCode)

	var patched SCIMGroup
	require.NoError(t, json.NewDecoder(patchResp.Body).Decode(&patched))
	assert.Equal(t, "NewName", patched.DisplayName)
}

func TestSCIMReplaceGroup_MemberDiff(t *testing.T) {
	t.Parallel()
	env := newSCIMGroupTestEnv(t)
	ctx := context.Background()

	user1 := env.createTestUser(t, ctx, "viewer")
	user2 := env.createTestUser(t, ctx, "viewer")

	// Create group with user1.
	createResp := env.scimRequest(t, "POST", "/Groups", map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"displayName": "ReplaceTest",
		"members":     []map[string]string{{"value": user1.String()}},
	})
	defer createResp.Body.Close()
	require.Equal(t, http.StatusCreated, createResp.StatusCode)

	var created SCIMGroup
	require.NoError(t, json.NewDecoder(createResp.Body).Decode(&created))
	require.Len(t, created.Members, 1)

	// PUT with user2 only (removes user1, adds user2).
	putResp := env.scimRequest(t, "PUT", "/Groups/"+created.ID, map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"displayName": "ReplaceTest Updated",
		"members":     []map[string]string{{"value": user2.String()}},
	})
	defer putResp.Body.Close()

	require.Equal(t, http.StatusOK, putResp.StatusCode)

	var replaced SCIMGroup
	require.NoError(t, json.NewDecoder(putResp.Body).Decode(&replaced))
	assert.Equal(t, "ReplaceTest Updated", replaced.DisplayName)
	require.Len(t, replaced.Members, 1)
	assert.Equal(t, user2.String(), replaced.Members[0].Value)
}

// TestSCIMReplaceGroup_MemberWithoutUserID verifies that a PUT which lists a member whose value is
// no user ID is refused and changes nothing: the group would lose the members it meant to keep.
func TestSCIMReplaceGroup_MemberWithoutUserID(t *testing.T) {
	t.Parallel()
	env := newSCIMGroupTestEnv(t)
	ctx := context.Background()
	member := env.createTestUser(t, ctx, "viewer")
	group, err := env.db.CreateSCIMGroup(ctx, env.orgID, nil, "Before")
	require.NoError(t, err)
	require.NoError(t, env.db.AddSCIMGroupMember(ctx, group.ID, member, env.orgID))

	resp := env.scimRequest(t, "PUT", "/Groups/"+group.ID.String(), map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"displayName": "After",
		"members":     []map[string]string{{"value": "jsmith"}},
	})
	defer resp.Body.Close()
	requireSCIMError(t, resp, http.StatusBadRequest, "invalidValue", "user ID")

	stored, err := env.db.GetSCIMGroup(ctx, env.orgID, group.ID)
	require.NoError(t, err)
	assert.Equal(t, "Before", stored.DisplayName)
	members, err := env.db.ListSCIMGroupMembers(ctx, env.orgID, group.ID)
	require.NoError(t, err)
	assert.Equal(t, []uuid.UUID{member}, members)
}

func TestSCIMDeleteGroup_CascadesMembers(t *testing.T) {
	t.Parallel()
	env := newSCIMGroupTestEnv(t)
	ctx := context.Background()

	userID := env.createTestUser(t, ctx, "viewer")

	// Create group with member.
	createResp := env.scimRequest(t, "POST", "/Groups", map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"displayName": "DeleteTest",
		"members":     []map[string]string{{"value": userID.String()}},
	})
	defer createResp.Body.Close()
	require.Equal(t, http.StatusCreated, createResp.StatusCode)

	var created SCIMGroup
	require.NoError(t, json.NewDecoder(createResp.Body).Decode(&created))

	// DELETE the group.
	delResp := env.scimRequest(t, "DELETE", "/Groups/"+created.ID, nil)
	defer delResp.Body.Close()

	require.Equal(t, http.StatusNoContent, delResp.StatusCode)

	// Verify group is gone.
	getResp := env.scimRequest(t, "GET", "/Groups/"+created.ID, nil)
	defer getResp.Body.Close()
	assert.Equal(t, http.StatusNotFound, getResp.StatusCode)

	// Verify members are gone.
	memberIDs, err := env.db.ListSCIMGroupMembers(ctx, env.orgID, uuid.MustParse(created.ID))
	require.NoError(t, err)
	assert.Empty(t, memberIDs)
}

func TestSCIMDeleteGroup_RecomputesRoles(t *testing.T) {
	t.Parallel()
	env := newSCIMGroupTestEnv(t)
	ctx := context.Background()

	userID := env.createTestUser(t, ctx, "viewer")

	// Create a SCIM group with mapped_role=admin and add the user.
	group, err := env.db.CreateSCIMGroup(ctx, env.orgID, nil, "AdminGroup")
	require.NoError(t, err)
	adminRole := "admin"
	require.NoError(t, env.db.UpdateSCIMGroupMapping(ctx, env.orgID, group.ID, &adminRole, nil))
	require.NoError(t, env.db.AddSCIMGroupMember(ctx, group.ID, userID, env.orgID))

	// Recompute role to set user to admin.
	_, err = env.db.RecomputeSCIMRole(ctx, env.orgID, userID, "viewer")
	require.NoError(t, err)
	member, err := env.db.GetOrgMemberFull(ctx, env.orgID, userID)
	require.NoError(t, err)
	require.Equal(t, "admin", member.Role)

	// DELETE the group via SCIM.
	delResp := env.scimRequest(t, "DELETE", "/Groups/"+group.ID.String(), nil)
	defer delResp.Body.Close()
	require.Equal(t, http.StatusNoContent, delResp.StatusCode)

	// Verify role was recomputed back to default (viewer).
	member, err = env.db.GetOrgMemberFull(ctx, env.orgID, userID)
	require.NoError(t, err)
	require.Equal(t, "viewer", member.Role)
}

func TestSCIMDeleteGroup_Idempotent(t *testing.T) {
	t.Parallel()
	env := newSCIMGroupTestEnv(t)

	// Delete a non-existent group — should return 204.
	resp := env.scimRequest(t, "DELETE", "/Groups/"+uuid.New().String(), nil)
	defer resp.Body.Close()

	require.Equal(t, http.StatusNoContent, resp.StatusCode)
}

func TestSCIMCreateGroup_MissingDisplayName(t *testing.T) {
	t.Parallel()
	env := newSCIMGroupTestEnv(t)

	resp := env.scimRequest(t, "POST", "/Groups", map[string]any{
		"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
	})
	defer resp.Body.Close()

	require.Equal(t, http.StatusBadRequest, resp.StatusCode)

	var scimErr SCIMError
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&scimErr))
	assert.Equal(t, "invalidValue", scimErr.SCIMType)
}

func TestSCIMPatchGroup_NotFound(t *testing.T) {
	t.Parallel()
	env := newSCIMGroupTestEnv(t)

	resp := env.scimRequest(t, "PATCH", "/Groups/"+uuid.New().String(), map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{
			{"op": "replace", "path": "displayName", "value": "X"},
		},
	})
	defer resp.Body.Close()

	require.Equal(t, http.StatusNotFound, resp.StatusCode)
}

func TestSCIMPatchGroup_DuplicateAttributeRefused(t *testing.T) {
	t.Parallel()
	env := newSCIMGroupTestEnv(t)
	ctx := context.Background()

	createResp := env.scimRequest(t, "POST", "/Groups", map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"displayName": "DupAttrOriginal",
	})
	defer createResp.Body.Close()
	require.Equal(t, http.StatusCreated, createResp.StatusCode)

	var created SCIMGroup
	require.NoError(t, json.NewDecoder(createResp.Body).Decode(&created))

	// "value" and "VALUE" name one attribute twice.
	body := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],` +
		`"Operations":[{"op":"replace","path":"displayName","value":"DupAttrA","VALUE":"DupAttrB"}]}`
	patchResp := sendSCIMRawBody(t, env.ts.Client(), http.MethodPatch,
		env.baseURL+"/Groups/"+created.ID, env.rawToken, body)
	defer patchResp.Body.Close()

	require.Equal(t, http.StatusBadRequest, patchResp.StatusCode)
	assertSCIMContentType(t, patchResp)
	scimErr := decodeSCIMErrorResponse(t, patchResp)
	assert.Equal(t, "400", scimErr.Status)
	assert.Equal(t, "invalidValue", scimErr.SCIMType)
	assert.Equal(t, "invalid JSON body", scimErr.Detail)

	group, err := env.db.GetSCIMGroup(ctx, env.orgID, uuid.MustParse(created.ID))
	require.NoError(t, err, "GetSCIMGroup")
	require.NotNil(t, group)
	assert.Equal(t, "DupAttrOriginal", group.DisplayName)
}

// createSCIMGroupWithMembers creates a group through the API and returns its ID.
func (env *scimGroupTestEnv) createSCIMGroupWithMembers(t *testing.T, displayName string, memberIDs ...uuid.UUID) uuid.UUID {
	t.Helper()
	members := make([]map[string]string, 0, len(memberIDs))
	for _, id := range memberIDs {
		members = append(members, map[string]string{"value": id.String()})
	}
	resp := env.scimRequest(t, "POST", "/Groups", map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"displayName": displayName,
		"members":     members,
	})
	defer resp.Body.Close()
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	var created SCIMGroup
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&created))
	return uuid.MustParse(created.ID)
}

// patchSCIMGroupRaw sends a single-operation PatchOp body to the group.
func (env *scimGroupTestEnv) patchSCIMGroupRaw(t *testing.T, groupID uuid.UUID, operation string) *http.Response {
	t.Helper()
	body := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[` + operation + `]}`
	return sendSCIMRawBody(t, env.ts.Client(), http.MethodPatch,
		env.baseURL+"/Groups/"+groupID.String(), env.rawToken, body)
}

// assertSCIMGroupMembers checks the group's stored members.
func (env *scimGroupTestEnv) assertSCIMGroupMembers(t *testing.T, groupID uuid.UUID, want ...uuid.UUID) {
	t.Helper()
	got, err := env.db.ListSCIMGroupMembers(context.Background(), env.orgID, groupID)
	require.NoError(t, err, "ListSCIMGroupMembers")
	if want == nil {
		want = []uuid.UUID{}
	}
	if got == nil {
		got = []uuid.UUID{}
	}
	assert.ElementsMatch(t, want, got)
}

// assertInvalidMembersValue checks a 400 invalidValue "invalid members value" response.
func assertInvalidMembersValue(t *testing.T, resp *http.Response) {
	t.Helper()
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assertSCIMContentType(t, resp)
	scimErr := decodeSCIMErrorResponse(t, resp)
	assert.Equal(t, "400", scimErr.Status)
	assert.Equal(t, "invalidValue", scimErr.SCIMType)
	assert.Equal(t, "invalid members value", scimErr.Detail)
}

func TestSCIMPatchGroup_MemberValueNamedTwiceRefused(t *testing.T) {
	t.Parallel()
	env := newSCIMGroupTestEnv(t)
	ctx := context.Background()

	userA := env.createTestUser(t, ctx, "viewer")
	userB := env.createTestUser(t, ctx, "viewer")

	t.Run("add", func(t *testing.T) {
		groupID := env.createSCIMGroupWithMembers(t, "MemberDupAdd")
		resp := env.patchSCIMGroupRaw(t, groupID, fmt.Sprintf(
			`{"op":"add","path":"members","value":[{"value":%q,"VALUE":%q}]}`, userA, userB))
		defer resp.Body.Close()
		assertInvalidMembersValue(t, resp)
		env.assertSCIMGroupMembers(t, groupID)
	})

	t.Run("remove", func(t *testing.T) {
		groupID := env.createSCIMGroupWithMembers(t, "MemberDupRemove", userA, userB)
		resp := env.patchSCIMGroupRaw(t, groupID, fmt.Sprintf(
			`{"op":"remove","path":"members","value":[{"value":%q,"VALUE":%q}]}`, userA, userB))
		defer resp.Body.Close()
		assertInvalidMembersValue(t, resp)
		env.assertSCIMGroupMembers(t, groupID, userA, userB)
	})

	t.Run("add single member object", func(t *testing.T) {
		groupID := env.createSCIMGroupWithMembers(t, "MemberDupAddSingle")
		resp := env.patchSCIMGroupRaw(t, groupID, fmt.Sprintf(
			`{"op":"add","path":"members","value":{"value":%q,"VALUE":%q}}`, userA, userB))
		defer resp.Body.Close()
		assertInvalidMembersValue(t, resp)
		env.assertSCIMGroupMembers(t, groupID)
	})

	t.Run("add value that is neither array nor object", func(t *testing.T) {
		groupID := env.createSCIMGroupWithMembers(t, "MemberValueString")
		resp := env.patchSCIMGroupRaw(t, groupID, fmt.Sprintf(
			`{"op":"add","path":"members","value":%q}`, userA))
		defer resp.Body.Close()
		assertInvalidMembersValue(t, resp)
		env.assertSCIMGroupMembers(t, groupID)
	})

	t.Run("remove value that is neither array nor object", func(t *testing.T) {
		groupID := env.createSCIMGroupWithMembers(t, "MemberRemoveString", userA)
		resp := env.patchSCIMGroupRaw(t, groupID, fmt.Sprintf(
			`{"op":"remove","path":"members","value":%q}`, userA))
		defer resp.Body.Close()
		assertInvalidMembersValue(t, resp)
		env.assertSCIMGroupMembers(t, groupID, userA)
	})
}

func TestSCIMPatchGroup_MemberValueAccepted(t *testing.T) {
	t.Parallel()
	env := newSCIMGroupTestEnv(t)
	ctx := context.Background()

	userA := env.createTestUser(t, ctx, "viewer")

	t.Run("add array with one member", func(t *testing.T) {
		groupID := env.createSCIMGroupWithMembers(t, "MemberAddArray")
		resp := env.patchSCIMGroupRaw(t, groupID, fmt.Sprintf(
			`{"op":"add","path":"members","value":[{"value":%q}]}`, userA))
		defer resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)
		env.assertSCIMGroupMembers(t, groupID, userA)
	})

	t.Run("add single member object with case-variant name", func(t *testing.T) {
		groupID := env.createSCIMGroupWithMembers(t, "MemberAddSingle")
		resp := env.patchSCIMGroupRaw(t, groupID, fmt.Sprintf(
			`{"op":"add","path":"members","value":{"Value":%q}}`, userA))
		defer resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)
		env.assertSCIMGroupMembers(t, groupID, userA)
	})

	t.Run("add non-UUID member value is skipped", func(t *testing.T) {
		groupID := env.createSCIMGroupWithMembers(t, "MemberAddNonUUID")
		resp := env.patchSCIMGroupRaw(t, groupID,
			`{"op":"add","path":"members","value":[{"value":"not-a-uuid"}]}`)
		defer resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)
		env.assertSCIMGroupMembers(t, groupID)
	})

	t.Run("add members without value is a no-op", func(t *testing.T) {
		groupID := env.createSCIMGroupWithMembers(t, "MemberAddNoValue", userA)
		resp := env.patchSCIMGroupRaw(t, groupID, `{"op":"add","path":"members"}`)
		defer resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)
		env.assertSCIMGroupMembers(t, groupID, userA)
	})

	t.Run("remove members with null value is a no-op", func(t *testing.T) {
		groupID := env.createSCIMGroupWithMembers(t, "MemberRemoveNull", userA)
		resp := env.patchSCIMGroupRaw(t, groupID, `{"op":"remove","path":"members","value":null}`)
		defer resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)
		env.assertSCIMGroupMembers(t, groupID, userA)
	})
}

// TestSCIMPatchGroup_RemoveAllMembers verifies RFC 7644 section 3.5.2.2: a remove
// of path members without a value removes every member, and each member's role is
// recomputed.
func TestSCIMPatchGroup_RemoveAllMembers(t *testing.T) {
	t.Parallel()
	env := newSCIMGroupTestEnv(t)
	ctx := context.Background()
	userA := env.createTestUser(t, ctx, "admin")
	userB := env.createTestUser(t, ctx, "admin")
	groupID := env.createSCIMGroupWithMembers(t, "RemoveAll", userA, userB)
	adminRole := "admin"
	require.NoError(t, env.db.UpdateSCIMGroupMapping(ctx, env.orgID, groupID, &adminRole, nil))

	resp := env.patchSCIMGroupRaw(t, groupID, `{"op":"Remove","path":"Members"}`)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var patched SCIMGroup
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&patched))
	assert.Empty(t, patched.Members)
	env.assertSCIMGroupMembers(t, groupID)
	for _, userID := range []uuid.UUID{userA, userB} {
		role, err := env.db.GetOrgMemberRole(ctx, env.orgID, userID)
		require.NoError(t, err)
		assert.Equal(t, "viewer", *role, "the default role applies once no group maps one")
	}
}

// TestSCIMPatchGroup_SingleValuedAttributes verifies RFC 7644 section 3.5.2.1: an
// add to a single-valued attribute replaces its value. A change of one attribute
// leaves the other as it is, and a value another group has is refused with the
// group and its members unchanged.
func TestSCIMPatchGroup_SingleValuedAttributes(t *testing.T) {
	t.Parallel()
	env := newSCIMGroupTestEnv(t)
	ctx := context.Background()
	taken := "ext-taken"
	_, err := env.db.CreateSCIMGroup(ctx, env.orgID, &taken, "Taken")
	require.NoError(t, err)
	member := env.createTestUser(t, ctx, "viewer")

	for _, op := range []string{"add", "Replace"} {
		t.Run(op, func(t *testing.T) {
			before := "ext-before-" + op
			group, err := env.db.CreateSCIMGroup(ctx, env.orgID, &before, "Before "+op)
			require.NoError(t, err)
			for _, step := range []struct{ path, value, wantName, wantExternalID string }{
				{"displayName", "After " + op, "After " + op, before},
				{"externalId", "ext-after-" + op, "After " + op, "ext-after-" + op},
			} {
				resp := env.patchSCIMGroupRaw(t, group.ID, fmt.Sprintf(`{"op":%q,"path":%q,"value":%q}`, op, step.path, step.value))
				require.Equal(t, http.StatusOK, resp.StatusCode)
				var patched SCIMGroup
				require.NoError(t, json.NewDecoder(resp.Body).Decode(&patched))
				_ = resp.Body.Close()
				assert.Equal(t, step.wantName, patched.DisplayName)
				assert.Equal(t, step.wantExternalID, patched.ExternalID)
			}
			for path, value := range map[string]string{"displayName": "Taken", "externalId": taken} {
				resp := env.patchSCIMGroupRaw(t, group.ID, fmt.Sprintf(
					`{"op":"add","path":"members","value":[{"value":%q}]},{"op":%q,"path":%q,"value":%q}`, member, op, path, value))
				requireSCIMError(t, resp, http.StatusConflict, "uniqueness", path)
				_ = resp.Body.Close()
				env.assertSCIMGroupMembers(t, group.ID)
			}
			stored, err := env.db.GetSCIMGroup(ctx, env.orgID, group.ID)
			require.NoError(t, err)
			assert.Equal(t, "After "+op, stored.DisplayName)
			assert.Equal(t, "ext-after-"+op, stored.ExternalID.String)
		})
	}
}

// TestSCIMPatchGroup_ReplaceMembers verifies RFC 7644 section 3.5.2.3 for members,
// with and without a path: a replace leaves the group with exactly the members it
// lists, recomputes the roles of those it adds and removes, and leaves the other
// attributes as they are. Okta sends the form with a path to push a whole group.
func TestSCIMPatchGroup_ReplaceMembers(t *testing.T) {
	t.Parallel()
	env := newSCIMGroupTestEnv(t)
	ctx := context.Background()
	adminRole := "admin"
	roleOf := func(t *testing.T, userID uuid.UUID) string {
		t.Helper()
		role, err := env.db.GetOrgMemberRole(ctx, env.orgID, userID)
		require.NoError(t, err)
		return *role
	}
	list := func(userIDs ...uuid.UUID) string {
		members := make([]string, len(userIDs))
		for i, userID := range userIDs {
			members[i] = fmt.Sprintf(`{"value":%q,"display":"someone@example.com"}`, userID)
		}
		return "[" + strings.Join(members, ",") + "]"
	}

	for i, format := range []string{
		`{"op":"replace","path":"members","value":%s}`,
		`{"op":"Replace","value":{"Members":%s}}`,
	} {
		t.Run(format, func(t *testing.T) {
			leaves, stays, joins := env.createTestUser(t, ctx, "admin"), env.createTestUser(t, ctx, "admin"), env.createTestUser(t, ctx, "viewer")
			externalID := fmt.Sprintf("ext-replace-%d", i)
			group, err := env.db.CreateSCIMGroup(ctx, env.orgID, &externalID, fmt.Sprintf("Replace %d", i))
			require.NoError(t, err)
			require.NoError(t, env.db.UpdateSCIMGroupMapping(ctx, env.orgID, group.ID, &adminRole, nil))
			for _, userID := range []uuid.UUID{leaves, stays} {
				require.NoError(t, env.db.AddSCIMGroupMember(ctx, group.ID, userID, env.orgID))
			}

			resp := env.patchSCIMGroupRaw(t, group.ID, fmt.Sprintf(format, list(stays, joins)))
			require.Equal(t, http.StatusOK, resp.StatusCode)
			_ = resp.Body.Close()
			env.assertSCIMGroupMembers(t, group.ID, stays, joins)
			assert.Equal(t, "viewer", roleOf(t, leaves))
			assert.Equal(t, "admin", roleOf(t, stays))
			assert.Equal(t, "admin", roleOf(t, joins))

			// Operations apply in order: the replace removes the member added before it.
			resp = env.patchSCIMGroupRaw(t, group.ID, fmt.Sprintf(`{"op":"add","path":"members","value":%s},`+format+`,{"op":"add","path":"members","value":%s}`,
				list(leaves), list(joins), list(stays)))
			require.Equal(t, http.StatusOK, resp.StatusCode)
			_ = resp.Body.Close()
			env.assertSCIMGroupMembers(t, group.ID, joins, stays)

			// A value that lists nobody and one that is missing are told apart.
			resp = env.patchSCIMGroupRaw(t, group.ID, fmt.Sprintf(format, "null"))
			requireSCIMError(t, resp, http.StatusBadRequest, "invalidValue", "members")
			_ = resp.Body.Close()
			env.assertSCIMGroupMembers(t, group.ID, joins, stays)
			resp = env.patchSCIMGroupRaw(t, group.ID, fmt.Sprintf(format, "[]"))
			require.Equal(t, http.StatusOK, resp.StatusCode)
			_ = resp.Body.Close()
			env.assertSCIMGroupMembers(t, group.ID)
			assert.Equal(t, "viewer", roleOf(t, joins))

			stored, err := env.db.GetSCIMGroup(ctx, env.orgID, group.ID)
			require.NoError(t, err)
			assert.Equal(t, group.DisplayName, stored.DisplayName)
			assert.Equal(t, externalID, stored.ExternalID.String)
		})
	}
}

// TestSCIMPatchGroup_WithoutPath verifies operations without a path, whose value
// names the attributes (RFC 7644 sections 3.5.2.1 and 3.5.2.3): those the server
// supports are set and others ignored. Okta renames a group in this form and sends
// the group's id with the name.
func TestSCIMPatchGroup_WithoutPath(t *testing.T) {
	t.Parallel()
	env := newSCIMGroupTestEnv(t)
	ctx := context.Background()
	first, second := env.createTestUser(t, ctx, "viewer"), env.createTestUser(t, ctx, "viewer")
	externalID := "ext-pathless"
	group, err := env.db.CreateSCIMGroup(ctx, env.orgID, &externalID, "Before")
	require.NoError(t, err)
	require.NoError(t, env.db.AddSCIMGroupMember(ctx, group.ID, first, env.orgID))
	_, err = env.db.CreateSCIMGroup(ctx, env.orgID, nil, "Taken")
	require.NoError(t, err)

	for _, step := range []struct {
		name, operation, wantName, wantExternalID string
		wantMembers                               []uuid.UUID
	}{
		{"rename as Okta sends it", fmt.Sprintf(`{"op":"replace","value":{"id":%q,"displayName":"Test SCIMv2"}}`, group.ID),
			"Test SCIMv2", externalID, []uuid.UUID{first}},
		{"only attributes that are not supported", `{"op":"replace","value":{"nickName":"x"}}`,
			"Test SCIMv2", externalID, []uuid.UUID{first}},
		{"add of every attribute", fmt.Sprintf(`{"op":"Add","value":{"DISPLAYNAME":"After","externalid":"ext-after","members":[{"value":%q}]}}`, second),
			"After", "ext-after", []uuid.UUID{first, second}},
	} {
		t.Run(step.name, func(t *testing.T) {
			resp := env.patchSCIMGroupRaw(t, group.ID, step.operation)
			defer resp.Body.Close()
			require.Equal(t, http.StatusOK, resp.StatusCode)
			var patched SCIMGroup
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&patched))
			assert.Equal(t, step.wantName, patched.DisplayName)
			assert.Equal(t, step.wantExternalID, patched.ExternalID)
			env.assertSCIMGroupMembers(t, group.ID, step.wantMembers...)
		})
	}

	resp := env.patchSCIMGroupRaw(t, group.ID, `{"op":"replace","value":{"displayName":"Taken","externalId":"ext-other","members":[]}}`)
	defer resp.Body.Close()
	requireSCIMError(t, resp, http.StatusConflict, "uniqueness", "displayName")
	stored, err := env.db.GetSCIMGroup(ctx, env.orgID, group.ID)
	require.NoError(t, err)
	assert.Equal(t, "After", stored.DisplayName)
	assert.Equal(t, "ext-after", stored.ExternalID.String)
	env.assertSCIMGroupMembers(t, group.ID, first, second)
}

// TestSCIMPatchGroup_UnrecognisedShapeRefused verifies that an operation the
// server does not act on is refused, and that nothing of the request is applied:
// each request adds a member in an earlier operation.
func TestSCIMPatchGroup_UnrecognisedShapeRefused(t *testing.T) {
	t.Parallel()
	env := newSCIMGroupTestEnv(t)
	ctx := context.Background()
	member := env.createTestUser(t, ctx, "viewer")
	other := env.createTestUser(t, ctx, "viewer")

	for i, tc := range []struct{ name, operation, scimType string }{
		{"replace without a path, value no object", `{"op":"replace","value":"x"}`, "invalidValue"},
		{"replace without a path or value", `{"op":"replace"}`, "invalidValue"},
		{"replace without a path, attribute named twice", `{"op":"replace","value":{"displayName":"x","DisplayName":"y"}}`, "invalidValue"},
		{"replace without a path, empty displayName", `{"op":"replace","value":{"displayName":" ","members":[]}}`, "invalidValue"},
		{"replace of members without a value", `{"op":"replace","path":"members"}`, "invalidValue"},
		{"replace of members with a value that is no user ID", fmt.Sprintf(`{"op":"replace","path":"members","value":[{"value":%q},{"value":"jsmith"}]}`, member), "invalidValue"},
		{"replace of members without a path, member without a value", `{"op":"replace","value":{"members":[{"display":"J. Smith"}]}}`, "invalidValue"},
		{"replace of a member by filter", fmt.Sprintf(`{"op":"replace","path":"members[value eq \"%s\"]","value":{}}`, member), "invalidPath"},
		{"add to an unknown path", `{"op":"add","path":"nickName","value":"x"}`, "invalidPath"},
		{"add of a displayName that is no string", `{"op":"add","path":"displayName","value":[{"value":"x"}]}`, "invalidValue"},
		{"add of an empty externalId", `{"op":"add","path":"externalId","value":""}`, "invalidValue"},
		{"remove without a path", `{"op":"remove"}`, "noTarget"},
		{"remove without a path, members in the value", fmt.Sprintf(`{"op":"remove","value":{"members":[{"value":%q}]}}`, member), "noTarget"},
		{"remove of displayName", `{"op":"remove","path":"displayName"}`, "invalidPath"},
		{"remove by another member attribute", `{"op":"remove","path":"members[display eq \"x\"]"}`, "invalidPath"},
		{"remove by a value that is no user ID", `{"op":"remove","path":"members[value eq \"jsmith\"]"}`, "invalidPath"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			groupID := env.createSCIMGroupWithMembers(t, fmt.Sprintf("Unrecognised %d", i), member)
			resp := env.patchSCIMGroupRaw(t, groupID, fmt.Sprintf(
				`{"op":"add","path":"members","value":[{"value":%q}]},%s`, other, tc.operation))
			defer resp.Body.Close()
			requireSCIMError(t, resp, http.StatusBadRequest, tc.scimType, "")
			env.assertSCIMGroupMembers(t, groupID, member)
		})
	}
}

func TestSCIMReplaceGroup_NotFound(t *testing.T) {
	t.Parallel()
	env := newSCIMGroupTestEnv(t)

	resp := env.scimRequest(t, "PUT", "/Groups/"+uuid.New().String(), map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"displayName": "NoSuchGroup",
	})
	defer resp.Body.Close()

	require.Equal(t, http.StatusNotFound, resp.StatusCode)
}

// TestSCIMPatchGroup_AddFailureReturnsError verifies that a SCIM group PATCH
// whose member add fails answers with an error and leaves no trace of the add.
// The add and the role change it causes are one transaction, so a failed role
// write rolls back the membership row too; answering 200 would report a member
// the group does not have. The test makes the role write fail with a check
// constraint on its own database.
func TestSCIMPatchGroup_AddFailureReturnsError(t *testing.T) {
	t.Parallel()
	env := newSCIMGroupTestEnv(t)
	ctx := context.Background()

	userID := env.createTestUser(t, ctx, "viewer")
	group, err := env.db.CreateSCIMGroup(ctx, env.orgID, nil, "FailingAdmins")
	require.NoError(t, err)
	adminRole := "admin"
	require.NoError(t, env.db.UpdateSCIMGroupMapping(ctx, env.orgID, group.ID, &adminRole, nil))
	_, err = env.db.DB().ExecContext(ctx,
		`ALTER TABLE org_members ADD CONSTRAINT test_no_new_admins CHECK (role <> 'admin') NOT VALID`)
	require.NoError(t, err)

	patchResp := env.scimRequest(t, "PATCH", "/Groups/"+group.ID.String(), map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{
			{"op": "add", "path": "members", "value": []map[string]string{{"value": userID.String()}}},
		},
	})
	defer patchResp.Body.Close()
	assert.Equal(t, http.StatusInternalServerError, patchResp.StatusCode)

	members, err := env.db.ListSCIMGroupMembers(ctx, env.orgID, group.ID)
	require.NoError(t, err)
	assert.Empty(t, members, "the failed add must leave no membership row")
	member, err := env.db.GetOrgMemberFull(ctx, env.orgID, userID)
	require.NoError(t, err)
	assert.Equal(t, "viewer", member.Role)
}

// TestSCIMListGroups_UnsupportedFilterAttribute: the attribute is logged once, whatever the number
// of groups, and only the start of a long one.
func TestSCIMListGroups_UnsupportedFilterAttribute(t *testing.T) {
	env := newSCIMGroupTestEnv(t)
	for _, name := range []string{"one", "two", "three"} {
		env.createSCIMGroupWithMembers(t, name)
	}
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	resp := env.scimRequest(t, http.MethodGet, "/Groups?filter="+strings.Repeat("a", 100_000)+"+eq+x", nil)
	defer resp.Body.Close() //nolint:errcheck
	var list SCIMListResponse
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil || resp.StatusCode != http.StatusOK || list.TotalResults != 0 {
		t.Fatalf("status %d, %d groups, error %v; want 200 and none", resp.StatusCode, list.TotalResults, err)
	}
	records := logs.JSONRecords(t, "msg", "scim list groups: unsupported filter attribute")
	if len(records) != 1 || records[0]["attribute"] != strings.Repeat("a", maxLoggedText)+"..." {
		t.Errorf("log records = %.900v, want one with the start of the attribute", records)
	}
}
