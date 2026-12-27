// ABOUTME: Tests of which accounts and which account fields an org's SCIM configuration may change.
// ABOUTME: Covers refused joins, email and display name ownership, and externalId replacement.
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/scarson/cvert-ops/internal/secure"
	"github.com/scarson/cvert-ops/internal/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newSCIMOwnershipTestEnv is newSCIMUserTestEnv with an org on the enterprise tier,
// whose member count is not limited.
func newSCIMOwnershipTestEnv(t *testing.T) *scimUserTestEnv {
	t.Helper()
	env := newSCIMUserTestEnv(t)
	require.NoError(t, env.db.UpdateOrgTier(context.Background(), env.orgID, "enterprise"))
	return env
}

// provider is the identity provider key of the test's SCIM configuration.
func (env *scimUserTestEnv) provider() string {
	return scimProvider(env.scimConfigID)
}

// createSCIMUser provisions a user through POST /Users and returns its ID.
func (env *scimUserTestEnv) createSCIMUser(t *testing.T, externalID, userName, displayName string) uuid.UUID {
	t.Helper()
	resp := env.postSCIMUser(t, externalID, userName, displayName)
	defer resp.Body.Close() //nolint:errcheck
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	return uuid.MustParse(decodeSCIMUser(t, resp).ID)
}

func (env *scimUserTestEnv) postSCIMUser(t *testing.T, externalID, userName, displayName string) *http.Response {
	t.Helper()
	return env.scimRequest(t, http.MethodPost, "/Users", map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:User"},
		"externalId":  externalID,
		"userName":    userName,
		"displayName": displayName,
		"active":      true,
	})
}

// externalIDs returns the external IDs this configuration links to the user.
func (env *scimUserTestEnv) externalIDs(t *testing.T, userID uuid.UUID) []string {
	t.Helper()
	rows, err := env.db.Pool().Query(context.Background(),
		`SELECT provider_user_id FROM user_identities WHERE provider = $1 AND user_id = $2 ORDER BY 1`,
		env.provider(), userID)
	require.NoError(t, err)
	defer rows.Close()
	ids := []string{}
	for rows.Next() {
		var id string
		require.NoError(t, rows.Scan(&id))
		ids = append(ids, id)
	}
	require.NoError(t, rows.Err())
	return ids
}

// requireSCIMError checks the response's status, scimType and detail.
func requireSCIMError(t *testing.T, resp *http.Response, status int, scimType, detailPart string) {
	t.Helper()
	if resp.StatusCode != status {
		body, _ := io.ReadAll(resp.Body) //nolint:errcheck
		t.Fatalf("status = %d, want %d (body: %s)", resp.StatusCode, status, body)
	}
	assertSCIMContentType(t, resp)
	scimErr := decodeSCIMErrorResponse(t, resp)
	assert.Equal(t, scimType, scimErr.SCIMType)
	assert.Contains(t, scimErr.Detail, detailPart)
}

// scimUserWrite is one request shape that can change a user's attributes.
type scimUserWrite struct {
	name string
	// send sets the given attributes. userName is the account's current one, for
	// the shape that must name it.
	send func(t *testing.T, env *scimUserTestEnv, userID uuid.UUID, userName string, attrs map[string]any) *http.Response
}

// scimUserWrites are the request shapes that change a user: all must apply the same rules.
var scimUserWrites = []scimUserWrite{
	{"PUT", func(t *testing.T, env *scimUserTestEnv, userID uuid.UUID, userName string, attrs map[string]any) *http.Response {
		t.Helper()
		body := map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:User"}, "userName": userName}
		for k, v := range attrs {
			body[k] = v
		}
		return env.scimRequest(t, http.MethodPut, "/Users/"+userID.String(), body)
	}},
	{"PATCH with a path", func(t *testing.T, env *scimUserTestEnv, userID uuid.UUID, _ string, attrs map[string]any) *http.Response {
		t.Helper()
		ops := []map[string]any{}
		for k, v := range attrs {
			ops = append(ops, map[string]any{"op": "replace", "path": k, "value": v})
		}
		return env.scimRequest(t, http.MethodPatch, "/Users/"+userID.String(), map[string]any{
			"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"}, "Operations": ops,
		})
	}},
	{"PATCH without a path", func(t *testing.T, env *scimUserTestEnv, userID uuid.UUID, _ string, attrs map[string]any) *http.Response {
		t.Helper()
		return env.scimRequest(t, http.MethodPatch, "/Users/"+userID.String(), map[string]any{
			"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
			"Operations": []map[string]any{{"op": "Replace", "value": attrs}},
		})
	}},
}

// TestSCIMCreateUser_ExistingByExternalId_NotMember verifies that a create whose
// externalId is linked to an account that has left the org does not put it back.
func TestSCIMCreateUser_ExistingByExternalId_NotMember(t *testing.T) {
	t.Parallel()
	env := newSCIMOwnershipTestEnv(t)
	ctx := context.Background()
	userID := env.createSCIMUser(t, "ext-left", "left@example.com", "Left")
	require.NoError(t, env.db.RemoveOrgMember(ctx, env.orgID, userID))

	resp := env.postSCIMUser(t, "ext-left", "left@example.com", "Left")
	defer resp.Body.Close() //nolint:errcheck
	requireSCIMError(t, resp, http.StatusConflict, "uniqueness", "invitation")

	member, err := env.db.GetOrgMemberFull(ctx, env.orgID, userID)
	require.NoError(t, err)
	assert.Nil(t, member, "the account must not be a member again")
}

// TestSCIMCreateUser_RecycledExternalId verifies that a create for one person
// never answers with, or reactivates, the account of another person who holds
// the externalId.
func TestSCIMCreateUser_RecycledExternalId(t *testing.T) {
	t.Parallel()
	env := newSCIMOwnershipTestEnv(t)
	ctx := context.Background()
	holder := env.createSCIMUser(t, "jsmith", "john.smith@example.com", "John Smith")
	require.NoError(t, env.db.DeactivateOrgMember(ctx, env.orgID, holder))

	resp := env.postSCIMUser(t, "jsmith", "jane.smith@example.com", "Jane Smith")
	defer resp.Body.Close() //nolint:errcheck
	requireSCIMError(t, resp, http.StatusConflict, "uniqueness", "another userName")

	member, err := env.db.GetOrgMemberFull(ctx, env.orgID, holder)
	require.NoError(t, err)
	assert.True(t, member.DeactivatedAt.Valid, "the holder's membership must stay deactivated")
}

// TestSCIMCreateUser_RecycledEmail verifies the design's email recycling rule: a
// create whose email belongs to a member linked under another externalId is refused.
func TestSCIMCreateUser_RecycledEmail(t *testing.T) {
	t.Parallel()
	env := newSCIMOwnershipTestEnv(t)
	ctx := context.Background()
	holder := env.createSCIMUser(t, "emp-1", "sales@example.com", "First")
	require.NoError(t, env.db.DeactivateOrgMember(ctx, env.orgID, holder))

	resp := env.postSCIMUser(t, "emp-2", "sales@example.com", "Second")
	defer resp.Body.Close() //nolint:errcheck
	requireSCIMError(t, resp, http.StatusConflict, "uniqueness", "another externalId")

	member, err := env.db.GetOrgMemberFull(ctx, env.orgID, holder)
	require.NoError(t, err)
	assert.True(t, member.DeactivatedAt.Valid, "the holder's membership must stay deactivated")
	assert.Equal(t, []string{"emp-1"}, env.externalIDs(t, holder))
}

// TestSCIMCreateUser_MemberByEmailIgnoringCase verifies that a deactivated member
// whose stored email differs from userName in letter case only is linked and
// reactivated, not provisioned a second time.
func TestSCIMCreateUser_MemberByEmailIgnoringCase(t *testing.T) {
	t.Parallel()
	env := newSCIMOwnershipTestEnv(t)
	ctx := context.Background()
	user := env.db.MustCreateUser(t, ctx, "Case.Member@Example.com", "Case", "hash", 1)
	env.db.MustCreateOrgMember(t, ctx, env.orgID, user.ID, "member")
	require.NoError(t, env.db.DeactivateOrgMember(ctx, env.orgID, user.ID))

	resp := env.postSCIMUser(t, "ext-case", "case.member@example.com", "Case")
	defer resp.Body.Close() //nolint:errcheck
	require.Equal(t, http.StatusOK, resp.StatusCode)
	got := decodeSCIMUser(t, resp)
	assert.Equal(t, user.ID.String(), got.ID)
	assert.True(t, got.Active)
	assert.Equal(t, []string{"ext-case"}, env.externalIDs(t, user.ID))
}

// TestSCIMCreateUser_Inactive verifies that a create with active false leaves the
// member deactivated, whoever it finds, that repeating it changes nothing, and that
// a later request with active true activates the member.
func TestSCIMCreateUser_Inactive(t *testing.T) {
	t.Parallel()
	env := newSCIMOwnershipTestEnv(t)
	ctx := context.Background()
	create := func(t *testing.T, name string, active any, wantStatus int) SCIMUser {
		t.Helper()
		resp := env.scimRequest(t, http.MethodPost, "/Users", map[string]any{
			"externalId": "ext-" + name, "userName": name + "@example.com", "displayName": name, "active": active,
		})
		defer resp.Body.Close() //nolint:errcheck
		require.Equal(t, wantStatus, resp.StatusCode)
		return decodeSCIMUser(t, resp)
	}
	requireActive := func(t *testing.T, userID uuid.UUID, want bool) {
		t.Helper()
		member, err := env.db.GetOrgMemberFull(ctx, env.orgID, userID)
		require.NoError(t, err)
		require.NotNil(t, member)
		assert.Equal(t, want, !member.DeactivatedAt.Valid)
	}
	member := func(t *testing.T, name string) uuid.UUID {
		t.Helper()
		user := env.db.MustCreateUser(t, ctx, name+"@example.com", name, "hash", 1)
		env.db.MustCreateOrgMember(t, ctx, env.orgID, user.ID, "member")
		return user.ID
	}

	for i, inactive := range []any{false, "False"} {
		t.Run(fmt.Sprintf("no account, active %#v", inactive), func(t *testing.T) {
			name := fmt.Sprintf("unknown-%d", i)
			got := create(t, name, inactive, http.StatusCreated)
			assert.False(t, got.Active)
			userID := uuid.MustParse(got.ID)
			requireActive(t, userID, false)

			assert.False(t, create(t, name, inactive, http.StatusOK).Active)
			requireActive(t, userID, false)

			resp := env.scimRequest(t, http.MethodPatch, "/Users/"+got.ID, map[string]any{
				"Operations": []map[string]any{{"op": "replace", "path": "active", "value": true}},
			})
			defer resp.Body.Close() //nolint:errcheck
			require.Equal(t, http.StatusOK, resp.StatusCode)
			assert.True(t, decodeSCIMUser(t, resp).Active)
			requireActive(t, userID, true)
		})
	}
	t.Run("activated by a second create", func(t *testing.T) {
		userID := uuid.MustParse(create(t, "again", false, http.StatusCreated).ID)
		assert.True(t, create(t, "again", true, http.StatusOK).Active)
		requireActive(t, userID, true)
	})
	t.Run("deactivated member", func(t *testing.T) {
		userID := member(t, "gone")
		require.NoError(t, env.db.DeactivateOrgMember(ctx, env.orgID, userID))
		assert.False(t, create(t, "gone", false, http.StatusOK).Active)
		requireActive(t, userID, false)
		assert.Equal(t, []string{"ext-gone"}, env.externalIDs(t, userID))
	})
	t.Run("active member", func(t *testing.T) {
		userID := member(t, "present")
		assert.False(t, create(t, "present", false, http.StatusOK).Active)
		requireActive(t, userID, false)
	})
	t.Run("exempt member", func(t *testing.T) {
		userID := member(t, "exempt")
		require.NoError(t, env.db.UpdateOrgMemberSCIMExempt(ctx, env.orgID, userID, true))
		assert.True(t, create(t, "exempt", false, http.StatusOK).Active)
		requireActive(t, userID, true)
	})
	t.Run("sole owner", func(t *testing.T) {
		owner := env.db.MustCreateUser(t, ctx, "owner@example.com", "Owner", "hash", 1)
		env.db.MustCreateOrgMember(t, ctx, env.orgID, owner.ID, "owner")
		resp := env.scimRequest(t, http.MethodPost, "/Users", map[string]any{
			"externalId": "ext-owner", "userName": "owner@example.com", "active": false,
		})
		defer resp.Body.Close() //nolint:errcheck
		requireSCIMError(t, resp, http.StatusBadRequest, "", "sole owner")
		requireActive(t, owner.ID, true)
		assert.Empty(t, env.externalIDs(t, owner.ID))
	})
}

// TestSCIMUpdateUser_AccountNotManaged verifies that SCIM cannot change the email
// or display name of an account that is not wholly managed by the configuration,
// in any request shape, and that a request repeating the current values succeeds.
func TestSCIMUpdateUser_AccountNotManaged(t *testing.T) {
	t.Parallel()
	env := newSCIMOwnershipTestEnv(t)
	ctx := context.Background()
	otherOrg := env.db.MustCreateOrg(t, ctx, "another-org")

	owners := []struct {
		name string
		take func(t *testing.T, userID uuid.UUID)
	}{
		{"password", func(t *testing.T, userID uuid.UUID) {
			t.Helper()
			_, err := env.db.UpdatePasswordHash(ctx, userID, 1, "hash", 1)
			require.NoError(t, err)
		}},
		{"identity of another provider", func(t *testing.T, userID uuid.UUID) {
			t.Helper()
			require.NoError(t, env.db.UpsertUserIdentity(ctx, userID, "github", userID.String(), "x@example.com"))
		}},
		{"identity of another SCIM configuration", func(t *testing.T, userID uuid.UUID) {
			t.Helper()
			require.NoError(t, env.db.UpsertUserIdentity(ctx, userID, scimProvider(uuid.New()), "elsewhere", "x@example.com"))
		}},
		{"membership of another org", func(t *testing.T, userID uuid.UUID) {
			t.Helper()
			env.db.MustCreateOrgMember(t, ctx, otherOrg.ID, userID, "viewer")
		}},
		{"disabled by a site admin", func(t *testing.T, userID uuid.UUID) {
			t.Helper()
			_, err := env.db.AdminDisableUser(ctx, userID)
			require.NoError(t, err)
		}},
		{"site admin", func(t *testing.T, userID uuid.UUID) {
			t.Helper()
			// An instance has one site admin (a unique index), so the role moves.
			_, err := env.db.Pool().Exec(ctx, `UPDATE users SET is_site_admin = false WHERE is_site_admin`)
			require.NoError(t, err)
			_, err = env.db.Pool().Exec(ctx, `UPDATE users SET is_site_admin = true WHERE id = $1`, userID)
			require.NoError(t, err)
		}},
	}
	for i, owner := range owners {
		for j, write := range scimUserWrites {
			t.Run(owner.name+"/"+write.name, func(t *testing.T) {
				email := fmt.Sprintf("Owned-%d-%d@example.com", i, j)
				userID := env.createSCIMUser(t, fmt.Sprintf("owned-%d-%d", i, j), email, "Current Name")
				owner.take(t, userID)
				stored := func() (string, string, bool) {
					member, err := env.db.GetOrgMemberFull(ctx, env.orgID, userID)
					require.NoError(t, err)
					return member.Email, member.DisplayName, !member.DeactivatedAt.Valid
				}

				for _, attrs := range []map[string]any{
					{"userName": "taken-" + email, "displayName": "Current Name"},
					{"displayName": "Other Name"},
					{"displayName": "Other Name", "active": true, "externalId": "changed-" + email},
				} {
					resp := write.send(t, env, userID, email, attrs)
					requireSCIMError(t, resp, http.StatusBadRequest, "mutability", "managed")
					_ = resp.Body.Close()
				}
				gotEmail, gotName, gotActive := stored()
				assert.Equal(t, email, gotEmail)
				assert.Equal(t, "Current Name", gotName)
				assert.True(t, gotActive, "a refused request must change nothing")
				assert.Equal(t, []string{fmt.Sprintf("owned-%d-%d", i, j)}, env.externalIDs(t, userID))

				resp := write.send(t, env, userID, email, map[string]any{
					"userName": strings.ToLower(email), "displayName": "Current Name", "active": false,
				})
				defer resp.Body.Close() //nolint:errcheck
				require.Equal(t, http.StatusOK, resp.StatusCode)
				got := decodeSCIMUser(t, resp)
				assert.Equal(t, email, got.UserName)
				assert.False(t, got.Active)
				gotEmail, _, gotActive = stored()
				assert.Equal(t, email, gotEmail)
				assert.False(t, gotActive)
			})
		}
	}
}

// TestSCIMUpdateUser_DeactivationAppliedWithRefusedChange verifies that a request
// which deactivates a member does so whatever else it holds: attributes it may not
// set keep their values, those it may set are set, and the answer is the stored user.
func TestSCIMUpdateUser_DeactivationAppliedWithRefusedChange(t *testing.T) {
	t.Parallel()
	env := newSCIMOwnershipTestEnv(t)
	ctx := context.Background()
	env.db.MustCreateUser(t, ctx, "someone@example.com", "Someone", "hash", 1)
	env.createSCIMUser(t, "held", "held@example.com", "Held")

	type object = map[string]any
	put := func(body object) (string, object) { return http.MethodPut, body }
	patch := func(ops ...object) (string, object) {
		return http.MethodPatch, object{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"}, "Operations": ops}
	}
	op := func(path string, value any) object { return object{"op": "Replace", "path": path, "value": value} }

	for i, tc := range []struct {
		name           string
		managed        bool
		request        func() (string, object)
		wantExternalID string // the ID is unchanged when empty
	}{
		{"PUT, account not managed", false, func() (string, object) {
			return put(object{"userName": "moved@example.com", "displayName": "Other", "active": false})
		}, ""},
		{"PUT, string active", false, func() (string, object) {
			return put(object{"userName": "moved@example.com", "displayName": "Other", "active": "False"})
		}, ""},
		{"PUT, externalId set", false, func() (string, object) {
			return put(object{"userName": "moved@example.com", "externalId": "free-put", "active": false})
		}, "free-put"},
		{"PUT, userName taken", true, func() (string, object) {
			return put(object{"userName": "someone@example.com", "displayName": "Other", "active": false})
		}, ""},
		{"PUT, no userName", true, func() (string, object) { return put(object{"active": false}) }, ""},
		{"PATCH, active first", false, func() (string, object) {
			return patch(op("active", false), op("displayName", "Other"), op("userName", "moved@example.com"))
		}, ""},
		{"PATCH, active last", false, func() (string, object) {
			return patch(op("userName", "moved@example.com"), op("displayName", "Other"), op("active", "False"))
		}, ""},
		{"PATCH, active in the middle, externalId set", false, func() (string, object) {
			return patch(op("externalId", "free-patch"), op("active", "false"), op("displayName", "Other"))
		}, "free-patch"},
		{"PATCH without a path", false, func() (string, object) {
			return patch(object{"op": "replace", "value": object{"displayName": "Other", "active": "False"}})
		}, ""},
		{"PATCH, userName and externalId taken", true, func() (string, object) {
			return patch(op("userName", "someone@example.com"), op("externalId", "held"), op("active", false))
		}, ""},
		{"PATCH, invalid operations", true, func() (string, object) {
			return patch(object{"op": "remove", "path": "title"}, op("externalId", ""), op("userName", 7),
				object{"op": "replace", "value": "x"}, op("active", false))
		}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			externalID, email := fmt.Sprintf("leaver-%d", i), fmt.Sprintf("leaver-%d@example.com", i)
			userID := env.createSCIMUser(t, externalID, email, "Leaver")
			if !tc.managed {
				_, err := env.db.UpdatePasswordHash(ctx, userID, 1, "hash", 1)
				require.NoError(t, err)
			}
			if tc.wantExternalID != "" {
				externalID = tc.wantExternalID
			}
			method, body := tc.request()
			// The second request finds the member deactivated already.
			for range 2 {
				resp := env.scimRequest(t, method, "/Users/"+userID.String(), body)
				if resp.StatusCode != http.StatusOK {
					answer, _ := io.ReadAll(resp.Body) //nolint:errcheck
					t.Fatalf("status = %d, want 200 (body: %s)", resp.StatusCode, answer)
				}
				got := decodeSCIMUser(t, resp)
				_ = resp.Body.Close()
				assert.False(t, got.Active)
				assert.Equal(t, email, got.UserName)
				assert.Equal(t, "Leaver", got.DisplayName)
				assert.Equal(t, externalID, got.ExternalID)
			}
			member, err := env.db.GetOrgMemberFull(ctx, env.orgID, userID)
			require.NoError(t, err)
			assert.True(t, member.DeactivatedAt.Valid)
			assert.Equal(t, email, member.Email)
			assert.Equal(t, "Leaver", member.DisplayName)
			assert.Equal(t, []string{externalID}, env.externalIDs(t, userID))
		})
	}
}

// TestSCIMUpdateUser_UnstorableValue verifies that a value that cannot be stored or
// identifies no one (scimValueProblem, scimExternalIDProblem) is refused with 400, and
// does not stop a request that deactivates the member.
func TestSCIMUpdateUser_UnstorableValue(t *testing.T) {
	t.Parallel()
	env := newSCIMOwnershipTestEnv(t)
	ctx := context.Background()
	for i, tc := range []struct{ name, attr, value string }{
		{"NUL in userName", "userName", "a\x00b@example.com"},
		{"NUL in displayName", "displayName", "a\x00b"},
		{"NUL in externalId", "externalId", "a\x00b"},
		{"long userName", "userName", strings.Repeat("a", 243) + "@example.com"},
		{"long displayName", "displayName", tooLongName},
		{"long externalId", "externalId", tooLongName},
		{"externalId of spaces", "externalId", "  \t"},
	} {
		for j, write := range scimUserWrites {
			t.Run(tc.name+"/"+write.name, func(t *testing.T) {
				externalID := fmt.Sprintf("unstorable-%d-%d", i, j)
				email := externalID + "@example.com"
				userID := env.createSCIMUser(t, externalID, email, "Stored")
				for _, active := range []bool{true, false} {
					attrs := map[string]any{"displayName": "Stored", "active": active} // a PUT without displayName resets it
					attrs[tc.attr] = tc.value
					resp := write.send(t, env, userID, email, attrs)
					if active {
						refused := tc.attr
						if write.name == "PATCH with a path" && strings.Contains(tc.value, "\x00") {
							refused = "].value " + holdsNullCharacter // refused by its place in the body
						}
						requireSCIMError(t, resp, http.StatusBadRequest, "invalidValue", refused)
					} else {
						assert.Equal(t, http.StatusOK, resp.StatusCode)
					}
					_ = resp.Body.Close()
					member, err := env.db.GetOrgMemberFull(ctx, env.orgID, userID)
					require.NoError(t, err)
					assert.Equal(t, active, !member.DeactivatedAt.Valid)
					assert.Equal(t, email, member.Email)
					assert.Equal(t, "Stored", member.DisplayName)
					assert.Equal(t, []string{externalID}, env.externalIDs(t, userID))
				}
			})
		}
	}
}

// TestSCIMUpdateUser_DatabaseFailureNotApplied verifies that a failure of the
// database is answered with 500 and not taken for a refused attribute, though the
// request deactivates the member.
func TestSCIMUpdateUser_DatabaseFailureNotApplied(t *testing.T) {
	t.Parallel()
	env := newSCIMOwnershipTestEnv(t)
	ctx := context.Background()
	userID := env.createSCIMUser(t, "failing", "failing@example.com", "Before")
	_, err := env.db.DB().ExecContext(ctx, `ALTER TABLE users ADD CONSTRAINT test_no_after CHECK (display_name <> 'After')`)
	require.NoError(t, err)
	for _, write := range scimUserWrites {
		resp := write.send(t, env, userID, "failing@example.com", map[string]any{"displayName": "After", "active": false})
		requireSCIMError(t, resp, http.StatusInternalServerError, "", "internal error")
		_ = resp.Body.Close()
		member, err := env.db.GetOrgMemberFull(ctx, env.orgID, userID)
		require.NoError(t, err)
		assert.False(t, member.DeactivatedAt.Valid)
		assert.Equal(t, "Before", member.DisplayName)
	}
}

// TestSCIMUpdateUser_DeactivationLogsWhatItLeftOut verifies that a deactivation
// applied without part of its request logs that at info level, naming the user by ID
// and holding none of the values sent or stored.
func TestSCIMUpdateUser_DeactivationLogsWhatItLeftOut(t *testing.T) { //nolint:paralleltest // captures the default log
	env := newSCIMOwnershipTestEnv(t)
	ctx := context.Background()
	for name, tc := range map[string]struct {
		body    map[string]any
		message string
	}{
		http.MethodPut: {map[string]any{"userName": "sent@example.com", "displayName": "Sent Name", "active": false},
			"scim: deactivation applied without a refused attribute"},
		http.MethodPatch: {map[string]any{"Operations": []map[string]any{
			{"op": "replace", "path": "userName", "value": []string{"sent@example.com"}},
			{"op": "replace", "path": "active", "value": false},
		}}, "scim patch: deactivation applied without an invalid operation"},
	} {
		t.Run(name, func(t *testing.T) { //nolint:paralleltest // captures the default log
			userID := env.createSCIMUser(t, "stored-"+name, "stored-"+name+"@example.com", "Stored Name")
			_, err := env.db.UpdatePasswordHash(ctx, userID, 1, "hash", 1)
			require.NoError(t, err)
			logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
			resp := env.scimRequest(t, name, "/Users/"+userID.String(), tc.body)
			_ = resp.Body.Close()
			require.Equal(t, http.StatusOK, resp.StatusCode)

			records := logs.JSONRecords(t, "target_user_id", userID.String())
			require.Len(t, records, 1)
			assert.Equal(t, "INFO", records[0]["level"])
			assert.Equal(t, tc.message, records[0]["msg"])
			record, err := json.Marshal(records[0])
			require.NoError(t, err)
			for _, personal := range []string{"@example.com", "Sent Name", "Stored Name"} {
				assert.NotContains(t, string(record), personal)
			}
		})
	}
}

// TestSCIMUpdateUser_DeactivationStillRefused verifies the requests that do not
// deactivate: the org's sole owner stays active and changes nothing, a later
// operation that activates wins, and an unreadable value of active is refused.
func TestSCIMUpdateUser_DeactivationStillRefused(t *testing.T) {
	t.Parallel()
	env := newSCIMOwnershipTestEnv(t)
	ctx := context.Background()
	owner := env.db.MustCreateUser(t, ctx, "owner@example.com", "Owner", "hash", 1)
	env.db.MustCreateOrgMember(t, ctx, env.orgID, owner.ID, "owner")
	member := env.db.MustCreateUser(t, ctx, "member@example.com", "Member", "hash", 1)
	env.db.MustCreateOrgMember(t, ctx, env.orgID, member.ID, "member")

	for _, tc := range []struct {
		name, operations, scimType, detail string
		userID                             uuid.UUID
	}{
		{"sole owner", `{"op":"replace","path":"displayName","value":"Other"},{"op":"replace","path":"active","value":false}`,
			"", "sole owner", owner.ID},
		{"activated by the last operation", `{"op":"replace","path":"active","value":false},{"op":"replace","path":"displayName","value":"Other"},{"op":"replace","path":"active","value":true}`,
			"mutability", "managed", member.ID},
		{"unreadable active", `{"op":"replace","path":"active","value":false},{"op":"replace","path":"active","value":"no"}`,
			"invalidValue", "active", member.ID},
		{"null active", `{"op":"replace","value":{"active":null}}`, "invalidValue", "active", member.ID},
		{"attribute named twice", `{"op":"replace","path":"active","value":false},{"op":"replace","value":{"active":true,"ACTIVE":true}}`,
			"invalidValue", "duplicate", member.ID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := sendSCIMRawBody(t, env.ts.Client(), http.MethodPatch,
				fmt.Sprintf("%s/api/v1/orgs/%s/scim/v2/Users/%s", env.ts.URL, env.orgID, tc.userID), env.rawToken,
				`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[`+tc.operations+`]}`)
			defer resp.Body.Close() //nolint:errcheck
			requireSCIMError(t, resp, http.StatusBadRequest, tc.scimType, tc.detail)
			got, err := env.db.GetOrgMemberFull(ctx, env.orgID, tc.userID)
			require.NoError(t, err)
			assert.False(t, got.DeactivatedAt.Valid)
			assert.NotEqual(t, "Other", got.DisplayName)
		})
	}
}

// TestSCIMReplaceUser_DisplayNameOmitted verifies that a PUT without a
// displayName resets it to the userName on a managed account, and does not count
// as a change of an account that is not managed.
func TestSCIMReplaceUser_DisplayNameOmitted(t *testing.T) {
	t.Parallel()
	env := newSCIMOwnershipTestEnv(t)
	ctx := context.Background()
	managed := env.createSCIMUser(t, "omit-1", "omit-managed@example.com", "Managed")
	unmanaged := env.createSCIMUser(t, "omit-2", "omit-unmanaged@example.com", "Unmanaged")
	_, err := env.db.UpdatePasswordHash(ctx, unmanaged, 1, "hash", 1)
	require.NoError(t, err)

	for userID, want := range map[uuid.UUID]struct{ email, name string }{
		managed:   {"omit-managed@example.com", "omit-managed@example.com"},
		unmanaged: {"omit-unmanaged@example.com", "Unmanaged"},
	} {
		resp := env.scimRequest(t, http.MethodPut, "/Users/"+userID.String(), map[string]any{"userName": want.email})
		require.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, want.name, decodeSCIMUser(t, resp).DisplayName)
		_ = resp.Body.Close()
	}
}

// TestSCIMUpdateUser_ManagedAccount verifies that every request shape changes all
// attributes of an account the configuration manages.
func TestSCIMUpdateUser_ManagedAccount(t *testing.T) {
	t.Parallel()
	env := newSCIMOwnershipTestEnv(t)
	for i, write := range scimUserWrites {
		t.Run(write.name, func(t *testing.T) {
			email := fmt.Sprintf("managed-%d@example.com", i)
			userID := env.createSCIMUser(t, fmt.Sprintf("managed-%d", i), email, "Before")
			resp := write.send(t, env, userID, email, map[string]any{
				"userName": fmt.Sprintf("Renamed-%d@example.com", i), "displayName": "After",
				"externalId": fmt.Sprintf("renamed-%d", i), "active": false,
			})
			defer resp.Body.Close() //nolint:errcheck
			require.Equal(t, http.StatusOK, resp.StatusCode)
			_ = decodeSCIMUser(t, resp)

			reread := env.scimRequest(t, http.MethodGet, "/Users/"+userID.String(), nil)
			defer reread.Body.Close() //nolint:errcheck
			got := decodeSCIMUser(t, reread)
			assert.Equal(t, fmt.Sprintf("Renamed-%d@example.com", i), got.UserName)
			assert.Equal(t, "After", got.DisplayName)
			assert.Equal(t, fmt.Sprintf("renamed-%d", i), got.ExternalID)
			assert.False(t, got.Active)
			assert.Equal(t, []string{fmt.Sprintf("renamed-%d", i)}, env.externalIDs(t, userID),
				"the configuration must link one externalId")
		})
	}
}

// TestSCIMPatchUser_AddReplacesSingleValuedAttributes verifies RFC 7644 section
// 3.5.2.1 for a user: an add to a single-valued attribute replaces its value.
func TestSCIMPatchUser_AddReplacesSingleValuedAttributes(t *testing.T) {
	t.Parallel()
	env := newSCIMOwnershipTestEnv(t)
	userID := env.createSCIMUser(t, "add-before", "add-before@example.com", "Before")
	resp := env.scimRequest(t, http.MethodPatch, "/Users/"+userID.String(), map[string]any{
		"Operations": []map[string]any{
			{"op": "Add", "path": "userName", "value": "add-after@example.com"},
			{"op": "add", "path": "displayName", "value": "After"},
			{"op": "add", "path": "externalId", "value": "add-after"},
			{"op": "add", "path": "active", "value": false},
		},
	})
	defer resp.Body.Close() //nolint:errcheck
	require.Equal(t, http.StatusOK, resp.StatusCode)
	got := decodeSCIMUser(t, resp)
	assert.Equal(t, "add-after@example.com", got.UserName)
	assert.Equal(t, "After", got.DisplayName)
	assert.False(t, got.Active)
	assert.Equal(t, []string{"add-after"}, env.externalIDs(t, userID))
}

// TestSCIMUpdateUser_UserNameTaken verifies that a rename to another account's
// email, in any letter case, is refused.
func TestSCIMUpdateUser_UserNameTaken(t *testing.T) {
	t.Parallel()
	env := newSCIMOwnershipTestEnv(t)
	env.db.MustCreateUser(t, context.Background(), "holder@example.com", "Holder", "hash", 1)
	for i, write := range scimUserWrites {
		t.Run(write.name, func(t *testing.T) {
			email := fmt.Sprintf("renamer-%d@example.com", i)
			userID := env.createSCIMUser(t, fmt.Sprintf("renamer-%d", i), email, "Renamer")
			resp := write.send(t, env, userID, email, map[string]any{"userName": "Holder@example.com", "displayName": "Renamer"})
			defer resp.Body.Close() //nolint:errcheck
			requireSCIMError(t, resp, http.StatusConflict, "uniqueness", "userName")
		})
	}
}

// TestSCIMUpdateUser_ExternalId verifies that a changed externalId replaces the
// configuration's link, that an ID held by another user is refused, and that a
// released ID can be given to another person.
func TestSCIMUpdateUser_ExternalId(t *testing.T) {
	t.Parallel()
	env := newSCIMOwnershipTestEnv(t)
	for i, write := range scimUserWrites {
		t.Run(write.name, func(t *testing.T) {
			ext := func(name string) string { return fmt.Sprintf("%s-%d", name, i) }
			alice := env.createSCIMUser(t, ext("alice"), ext("alice")+"@example.com", "Alice")
			bob := env.createSCIMUser(t, ext("bob"), ext("bob")+"@example.com", "Bob")

			resp := write.send(t, env, alice, ext("alice")+"@example.com",
				map[string]any{"externalId": ext("bob"), "displayName": "Alice"})
			requireSCIMError(t, resp, http.StatusConflict, "uniqueness", "externalId")
			_ = resp.Body.Close()
			assert.Equal(t, []string{ext("alice")}, env.externalIDs(t, alice))
			assert.Equal(t, []string{ext("bob")}, env.externalIDs(t, bob))

			resp = write.send(t, env, alice, ext("alice")+"@example.com",
				map[string]any{"externalId": ext("alice2"), "displayName": "Alice"})
			require.Equal(t, http.StatusOK, resp.StatusCode)
			assert.Equal(t, ext("alice2"), decodeSCIMUser(t, resp).ExternalID)
			_ = resp.Body.Close()
			assert.Equal(t, []string{ext("alice2")}, env.externalIDs(t, alice))

			carol := env.createSCIMUser(t, ext("alice"), ext("carol")+"@example.com", "Carol")
			assert.NotEqual(t, alice, carol)
		})
	}
}

// TestSCIMPatchUser_EmptyExternalIdRefused verifies that a PATCH cannot store an
// empty externalId, which would link every such user to one key.
func TestSCIMPatchUser_EmptyExternalIdRefused(t *testing.T) {
	t.Parallel()
	env := newSCIMOwnershipTestEnv(t)
	userID := env.createSCIMUser(t, "keep", "empty-ext@example.com", "Empty")
	for _, write := range scimUserWrites[1:] {
		resp := write.send(t, env, userID, "", map[string]any{"externalId": ""})
		requireSCIMError(t, resp, http.StatusBadRequest, "invalidValue", "externalId")
		_ = resp.Body.Close()
	}
	assert.Equal(t, []string{"keep"}, env.externalIDs(t, userID))
}

// TestSCIMAudit_InactiveCreate verifies what a create with active false records: a
// membership created inactive, and then the deactivation of a member it finds active.
func TestSCIMAudit_InactiveCreate(t *testing.T) {
	t.Parallel()
	env := newSCIMAuditTestEnv(t)
	ctx := context.Background()
	present := env.db.MustCreateUser(t, ctx, "present@example.com", "Present", "hash", 1)
	env.db.MustCreateOrgMember(t, ctx, env.orgID, present.ID, "member")

	for name, want := range map[string]struct{ action, state string }{
		"absent":  {"create", `{"role":"viewer","active":false}`},
		"present": {"update", `{"active":false}`},
	} {
		resp := env.scimAuditRequest(t, http.MethodPost, "/Users", map[string]any{
			"externalId": "ext-" + name, "userName": name + "@example.com", "active": false,
		})
		userID := decodeSCIMUser(t, resp).ID
		_ = resp.Body.Close()
		env.aw.Flush()
		var action, state string
		require.NoError(t, env.db.Pool().QueryRow(ctx,
			`SELECT action, new_state::text FROM audit_log WHERE org_id = $1 AND entity_type = 'member' AND entity_id = $2`,
			env.orgID, userID).Scan(&action, &state))
		assert.Equal(t, want.action, action)
		assert.JSONEq(t, want.state, state)
	}
}

// TestSCIMAudit_ActiveChangeByUpdate verifies what a PUT and a PATCH record of the
// membership: a deactivation, applied without a refused attribute, once in the audit
// log and once as a security event, an activation in the audit log, and no change of
// state for a request that finds the member in the state it asks for.
func TestSCIMAudit_ActiveChangeByUpdate(t *testing.T) {
	t.Parallel()
	env := newSCIMAuditTestEnv(t)
	ctx := context.Background()
	for _, method := range []string{http.MethodPut, http.MethodPatch} {
		email := strings.ToLower(method) + "@example.com"
		user := env.db.MustCreateUser(t, ctx, email, "Stored", "hash", 1) // has a password: not managed
		env.db.MustCreateOrgMember(t, ctx, env.orgID, user.ID, "member")
		send := func(active bool, displayName string) {
			body := map[string]any{"userName": email, "displayName": displayName, "active": active}
			if method == http.MethodPatch {
				body = map[string]any{"Operations": []map[string]any{{"op": "replace", "value": body}}}
			}
			resp := env.scimAuditRequest(t, method, "/Users/"+user.ID.String(), body)
			defer resp.Body.Close() //nolint:errcheck
			require.Equal(t, http.StatusOK, resp.StatusCode)
			env.aw.Flush()
		}
		send(false, "Refused")
		send(false, "Refused")
		send(true, "Stored")
		send(true, "Stored")

		rows, err := env.db.Pool().Query(ctx,
			`SELECT coalesce(new_state::text, '') FROM audit_log WHERE org_id = $1 AND entity_id = $2 AND action = 'update' AND success ORDER BY created_at`,
			env.orgID, user.ID.String())
		require.NoError(t, err)
		states, err := pgx.CollectRows(rows, pgx.RowTo[string])
		require.NoError(t, err)
		assert.Equal(t, []string{`{"active": false}`, "", `{"active": true}`, ""}, states, method)
	}
	assert.Len(t, flushAndQueryEvents(t, env.ew, env.db, secure.EventSCIMUserDeprovisioned), 2, "one for each member")
}

// TestSCIMAudit_RefusedJoin verifies that a create refused because the account is
// not a member of the org leaves a failed audit entry that names the userName and
// the reason, and not the ID of the account.
func TestSCIMAudit_RefusedJoin(t *testing.T) {
	t.Parallel()
	env := newSCIMAuditTestEnv(t)
	ctx := context.Background()
	outsider := env.db.MustCreateUser(t, ctx, "outsider@example.com", "Outsider", "hash", 1)

	resp := env.scimAuditRequest(t, http.MethodPost, "/Users", map[string]any{
		"externalId": "ext-outsider", "userName": "Outsider@example.com", "displayName": "Outsider",
	})
	defer resp.Body.Close() //nolint:errcheck
	requireSCIMError(t, resp, http.StatusConflict, "uniqueness", "invitation")

	entries := env.queryAuditEntries(t, "member")
	require.Len(t, entries, 1)
	assert.Equal(t, "create", entries[0].Action)
	assert.False(t, entries[0].Success)
	assert.NotContains(t, entries[0].EntityID, outsider.ID.String())
	var meta map[string]any
	require.NoError(t, json.Unmarshal(entries[0].Metadata, &meta))
	assert.Equal(t, "account_not_a_member", meta["reason"])
	assert.Equal(t, "ext-outsider", meta["external_id"])
	assert.Equal(t, "scim", meta["source"])

	var entityName string
	require.NoError(t, env.db.Pool().QueryRow(ctx,
		`SELECT entity_name FROM audit_log WHERE org_id = $1 AND entity_type = 'member'`, env.orgID).Scan(&entityName))
	assert.Equal(t, "Outsider@example.com", entityName)
}
