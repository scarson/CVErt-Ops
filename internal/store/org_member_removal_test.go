// ABOUTME: Integration tests for removing a member from an org: their group rows in that org go too.
// ABOUTME: Covers group_members and scim_group_members, rejoining, other orgs, and adds that race a removal.
package store_test

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

const (
	countGroupRowsSQL     = `SELECT COUNT(*) FROM group_members WHERE org_id = $1 AND user_id = $2`
	countSCIMGroupRowsSQL = `SELECT COUNT(*) FROM scim_group_members WHERE org_id = $1 AND user_id = $2`
)

// countUserRows runs one of the count queries above as the superuser, so RLS
// hides nothing.
func countUserRows(t *testing.T, s *testutil.TestDB, query string, orgID, userID uuid.UUID) int {
	t.Helper()
	var n int
	if err := s.DB().QueryRowContext(context.Background(), query, orgID, userID).Scan(&n); err != nil {
		t.Fatalf("count rows: %v", err)
	}
	return n
}

func mustCreateSCIMGroup(t *testing.T, s *testutil.TestDB, orgID uuid.UUID, name string) uuid.UUID {
	t.Helper()
	g, err := s.CreateSCIMGroup(context.Background(), orgID, nil, name)
	if err != nil {
		t.Fatalf("CreateSCIMGroup: %v", err)
	}
	return g.ID
}

func mustAddSCIMGroupMember(t *testing.T, s *testutil.TestDB, orgID, scimGroupID, userID uuid.UUID) {
	t.Helper()
	if err := s.AddSCIMGroupMember(context.Background(), scimGroupID, userID, orgID); err != nil {
		t.Fatalf("AddSCIMGroupMember: %v", err)
	}
}

// TestRemoveOrgMember_DeletesGroupMemberships verifies that removing a user from
// an org deletes their notification group rows (manual and SCIM-managed) and
// their SCIM group rows in that org, and leaves other users' rows and the same
// user's rows in another org alone. The removal runs through AppStore, under RLS,
// as in the API.
func TestRemoveOrgMember_DeletesGroupMemberships(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "RemovalOrg")
	otherOrg := s.MustCreateOrg(t, ctx, "RemovalOtherOrg")
	leaves := s.MustCreateUser(t, ctx, "removal-leaves@example.com", "RemovalLeaves", "", 0)
	stays := s.MustCreateUser(t, ctx, "removal-stays@example.com", "RemovalStays", "", 0)
	for _, m := range []struct{ org, user uuid.UUID }{
		{org.ID, leaves.ID}, {org.ID, stays.ID}, {otherOrg.ID, leaves.ID},
	} {
		if err := s.CreateOrgMember(ctx, m.org, m.user, "member"); err != nil {
			t.Fatalf("CreateOrgMember: %v", err)
		}
	}

	manual := s.MustCreateGroup(t, ctx, org.ID, "Manual Team", "")
	synced := s.MustCreateGroup(t, ctx, org.ID, "Synced Team", "")
	otherGroup := s.MustCreateGroup(t, ctx, otherOrg.ID, "Other Team", "")
	mustAddGroupMember(t, s.Store, org.ID, manual.ID, leaves.ID)
	mustAddGroupMember(t, s.Store, org.ID, manual.ID, stays.ID)
	if err := s.AddGroupMemberSCIMManaged(ctx, synced.ID, leaves.ID, org.ID); err != nil {
		t.Fatalf("AddGroupMemberSCIMManaged: %v", err)
	}
	mustAddGroupMember(t, s.Store, otherOrg.ID, otherGroup.ID, leaves.ID)

	scimGroup := mustCreateSCIMGroup(t, s, org.ID, "IdP Team")
	otherSCIMGroup := mustCreateSCIMGroup(t, s, otherOrg.ID, "IdP Team")
	mustAddSCIMGroupMember(t, s, org.ID, scimGroup, leaves.ID)
	mustAddSCIMGroupMember(t, s, org.ID, scimGroup, stays.ID)
	mustAddSCIMGroupMember(t, s, otherOrg.ID, otherSCIMGroup, leaves.ID)

	if err := s.AppStore.RemoveOrgMember(ctx, org.ID, leaves.ID); err != nil {
		t.Fatalf("RemoveOrgMember: %v", err)
	}

	for _, c := range []struct {
		name        string
		query       string
		org, user   uuid.UUID
		wantRemains int
	}{
		{"removed user's group rows", countGroupRowsSQL, org.ID, leaves.ID, 0},
		{"removed user's SCIM group rows", countSCIMGroupRowsSQL, org.ID, leaves.ID, 0},
		{"other member's group rows", countGroupRowsSQL, org.ID, stays.ID, 1},
		{"other member's SCIM group rows", countSCIMGroupRowsSQL, org.ID, stays.ID, 1},
		{"removed user's group rows in another org", countGroupRowsSQL, otherOrg.ID, leaves.ID, 1},
		{"removed user's SCIM group rows in another org", countSCIMGroupRowsSQL, otherOrg.ID, leaves.ID, 1},
	} {
		if got := countUserRows(t, s, c.query, c.org, c.user); got != c.wantRemains {
			t.Errorf("%s: %d rows, want %d", c.name, got, c.wantRemains)
		}
	}
}

// TestRemoveOrgMember_RejoinRestoresNoGroups verifies that a user who is removed
// from an org and later added again starts with no notification groups and no
// SCIM groups in it.
func TestRemoveOrgMember_RejoinRestoresNoGroups(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "RejoinOrg")
	user := s.MustCreateUser(t, ctx, "rejoin@example.com", "Rejoin", "", 0)
	if err := s.CreateOrgMember(ctx, org.ID, user.ID, "member"); err != nil {
		t.Fatalf("CreateOrgMember: %v", err)
	}
	grp := s.MustCreateGroup(t, ctx, org.ID, "Rejoin Team", "")
	mustAddGroupMember(t, s.Store, org.ID, grp.ID, user.ID)
	scimGroup := mustCreateSCIMGroup(t, s, org.ID, "Rejoin IdP Team")
	mustAddSCIMGroupMember(t, s, org.ID, scimGroup, user.ID)

	if err := s.AppStore.RemoveOrgMember(ctx, org.ID, user.ID); err != nil {
		t.Fatalf("RemoveOrgMember: %v", err)
	}
	if err := s.CreateOrgMember(ctx, org.ID, user.ID, "viewer"); err != nil {
		t.Fatalf("CreateOrgMember (rejoin): %v", err)
	}

	members, err := s.AppStore.ListGroupMembers(ctx, org.ID, grp.ID)
	if err != nil {
		t.Fatalf("ListGroupMembers: %v", err)
	}
	if len(members) != 0 {
		t.Errorf("group members after rejoin = %+v, want none", members)
	}
	scimGroups, err := s.AppStore.ListUserSCIMGroups(ctx, user.ID, org.ID)
	if err != nil {
		t.Fatalf("ListUserSCIMGroups: %v", err)
	}
	if len(scimGroups) != 0 {
		t.Errorf("SCIM groups after rejoin = %+v, want none", scimGroups)
	}
}

// TestGroupMemberAdds_WaitForMembershipRemoval verifies that a group add which
// runs while the user's org membership is being removed waits for the removal and
// then adds nothing. Without the wait, the add sees the membership row the
// removal has not committed yet, and its group row is written after the removal
// deleted the user's group rows, so it outlives the membership. The removal is
// held open in a superuser transaction that deletes in RemoveOrgMember's order.
func TestGroupMemberAdds_WaitForMembershipRemoval(t *testing.T) {
	t.Parallel()

	adds := []struct {
		name  string
		query string // sqlc query name; it appears in the statement text
		add   func(ctx context.Context, s *store.Store, orgID, groupID, userID uuid.UUID) error
	}{
		{
			name:  "manual",
			query: "AddGroupMember :one",
			add: func(ctx context.Context, s *store.Store, orgID, groupID, userID uuid.UUID) error {
				_, _, err := s.AddGroupMember(ctx, orgID, groupID, userID)
				return err
			},
		},
		{
			name:  "scim managed",
			query: "AddGroupMemberSCIMManaged",
			add: func(ctx context.Context, s *store.Store, orgID, groupID, userID uuid.UUID) error {
				return s.AddGroupMemberSCIMManaged(ctx, groupID, userID, orgID)
			},
		},
	}

	for _, tc := range adds {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := testutil.NewTestDB(t)
			ctx := context.Background()

			org := s.MustCreateOrg(t, ctx, "RaceOrg")
			user := s.MustCreateUser(t, ctx, "race@example.com", "Race", "", 0)
			if err := s.CreateOrgMember(ctx, org.ID, user.ID, "member"); err != nil {
				t.Fatalf("CreateOrgMember: %v", err)
			}
			grp := s.MustCreateGroup(t, ctx, org.ID, "Race Team", "")

			removal := mustBegin(t, s.DB())
			mustExec(t, removal, `DELETE FROM org_members WHERE org_id = $1 AND user_id = $2`, org.ID, user.ID)
			mustExec(t, removal, `DELETE FROM group_members WHERE org_id = $1 AND user_id = $2`, org.ID, user.ID)

			finished := make(chan struct{})
			addErr := make(chan error, 1)
			go func() {
				defer close(finished)
				addErr <- tc.add(ctx, s.AppStore, org.ID, grp.ID, user.ID)
			}()
			s.WaitForLockWait(t, ctx, tc.query, finished)
			mustCommit(t, removal)
			<-finished
			if err := <-addErr; err != nil {
				t.Fatalf("add: %v", err)
			}

			if got := countUserRows(t, s, countGroupRowsSQL, org.ID, user.ID); got != 0 {
				t.Errorf("group rows after the removal committed = %d, want 0", got)
			}
		})
	}
}
