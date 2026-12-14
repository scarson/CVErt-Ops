// ABOUTME: Integration tests for store/group.go — group and group_member CRUD.
// ABOUTME: Uses testutil.NewTestDB; each test runs in its own container (t.Parallel).
package store_test

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestCreateAndGetGroup(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "GroupOrg1")

	grp, err := s.CreateGroup(ctx, org.ID, "Alpha Team", "First team")
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	if grp.Name != "Alpha Team" {
		t.Errorf("Name = %q, want %q", grp.Name, "Alpha Team")
	}

	got, err := s.GetGroup(ctx, org.ID, grp.ID)
	if err != nil {
		t.Fatalf("GetGroup: %v", err)
	}
	if got == nil {
		t.Fatal("GetGroup returned nil for existing group")
	}
	if got.ID != grp.ID {
		t.Errorf("ID mismatch: got %v, want %v", got.ID, grp.ID)
	}

	// GetGroup with wrong org returns nil.
	org2 := s.MustCreateOrg(t, ctx, "GroupOrg1b")
	missing, err := s.GetGroup(ctx, org2.ID, grp.ID)
	if err != nil {
		t.Fatalf("GetGroup(wrong org): %v", err)
	}
	if missing != nil {
		t.Error("GetGroup with wrong org should return nil")
	}
}

func TestSoftDeleteGroup_NameReuseAllowed(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "GroupOrg2")

	// Create group named "X" and soft-delete it.
	grp := s.MustCreateGroup(t, ctx, org.ID, "X", "")
	if err := s.SoftDeleteGroup(ctx, org.ID, grp.ID); err != nil {
		t.Fatalf("SoftDeleteGroup: %v", err)
	}

	// Create another group with the same name — partial unique index allows reuse.
	grp2, err := s.CreateGroup(ctx, org.ID, "X", "")
	if err != nil {
		t.Fatalf("CreateGroup (name reuse after delete): %v", err)
	}
	if grp2.ID == grp.ID {
		t.Error("expected new group with different ID")
	}
}

func TestGetGroup_DeletedReturnsNil(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "GroupOrg3")
	grp := s.MustCreateGroup(t, ctx, org.ID, "Deleted Team", "")

	if err := s.SoftDeleteGroup(ctx, org.ID, grp.ID); err != nil {
		t.Fatalf("SoftDeleteGroup: %v", err)
	}

	got, err := s.GetGroup(ctx, org.ID, grp.ID)
	if err != nil {
		t.Fatalf("GetGroup(deleted): %v", err)
	}
	if got != nil {
		t.Error("GetGroup should return nil for soft-deleted group")
	}
}

func TestAddGroupMember_Idempotent(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "GroupOrg4")
	grp := s.MustCreateGroup(t, ctx, org.ID, "Idempotent Team", "")
	user := s.MustCreateUser(t, ctx, "grpuser4@example.com", "GrpUser4", "", 0)
	if err := s.CreateOrgMember(ctx, org.ID, user.ID, "member"); err != nil {
		t.Fatalf("CreateOrgMember: %v", err)
	}

	// Add user twice — second should be a no-op (ON CONFLICT DO NOTHING).
	mustAddGroupMember(t, s.Store, org.ID, grp.ID, user.ID)
	eligible, inserted, err := s.AddGroupMember(ctx, org.ID, grp.ID, user.ID)
	if err != nil {
		t.Fatalf("AddGroupMember (duplicate): %v", err)
	}
	if !eligible || inserted {
		t.Errorf("duplicate add: eligible=%v inserted=%v, want eligible=true inserted=false", eligible, inserted)
	}

	members, err := s.ListGroupMembers(ctx, org.ID, grp.ID)
	if err != nil {
		t.Fatalf("ListGroupMembers: %v", err)
	}
	if len(members) != 1 {
		t.Errorf("expected 1 member after duplicate add, got %d", len(members))
	}
}

// mustAddGroupMember adds userID to groupID and fails the test unless the user
// was eligible (an org member) and a row was inserted.
func mustAddGroupMember(t *testing.T, s *store.Store, orgID, groupID, userID uuid.UUID) {
	t.Helper()
	eligible, inserted, err := s.AddGroupMember(context.Background(), orgID, groupID, userID)
	if err != nil {
		t.Fatalf("AddGroupMember: %v", err)
	}
	if !eligible || !inserted {
		t.Fatalf("AddGroupMember: eligible=%v inserted=%v, want both true", eligible, inserted)
	}
}

// TestAddGroupMember_Eligibility verifies that only members of the group's org
// can be added: a user of another org or an unknown user ID is refused and no
// row is written. Deactivated org members stay eligible, as they keep their
// existing group memberships. The adds run through AppStore so the eligibility
// check is exercised under RLS, as in the API.
func TestAddGroupMember_Eligibility(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "GroupEligOrg")
	otherOrg := s.MustCreateOrg(t, ctx, "GroupEligOtherOrg")
	grp := s.MustCreateGroup(t, ctx, org.ID, "Elig Team", "")

	member := s.MustCreateUser(t, ctx, "elig-member@example.com", "EligMember", "", 0)
	if err := s.CreateOrgMember(ctx, org.ID, member.ID, "member"); err != nil {
		t.Fatalf("CreateOrgMember(member): %v", err)
	}
	deactivated := s.MustCreateUser(t, ctx, "elig-deactivated@example.com", "EligDeactivated", "", 0)
	if err := s.CreateOrgMember(ctx, org.ID, deactivated.ID, "member"); err != nil {
		t.Fatalf("CreateOrgMember(deactivated): %v", err)
	}
	if err := s.DeactivateOrgMember(ctx, org.ID, deactivated.ID); err != nil {
		t.Fatalf("DeactivateOrgMember: %v", err)
	}
	outsider := s.MustCreateUser(t, ctx, "elig-outsider@example.com", "EligOutsider", "", 0)
	if err := s.CreateOrgMember(ctx, otherOrg.ID, outsider.ID, "owner"); err != nil {
		t.Fatalf("CreateOrgMember(outsider): %v", err)
	}

	cases := []struct {
		name         string
		userID       uuid.UUID
		wantEligible bool
		wantInserted bool
	}{
		{"member", member.ID, true, true},
		{"member repeat", member.ID, true, false},
		{"deactivated member", deactivated.ID, true, true},
		{"user of another org", outsider.ID, false, false},
		{"unknown user", uuid.New(), false, false},
	}
	for _, tc := range cases {
		eligible, inserted, err := s.AppStore.AddGroupMember(ctx, org.ID, grp.ID, tc.userID)
		if err != nil {
			t.Fatalf("%s: AddGroupMember: %v", tc.name, err)
		}
		if eligible != tc.wantEligible || inserted != tc.wantInserted {
			t.Errorf("%s: eligible=%v inserted=%v, want eligible=%v inserted=%v",
				tc.name, eligible, inserted, tc.wantEligible, tc.wantInserted)
		}
	}

	members, err := s.ListGroupMembers(ctx, org.ID, grp.ID)
	if err != nil {
		t.Fatalf("ListGroupMembers: %v", err)
	}
	got := make(map[uuid.UUID]bool, len(members))
	for _, m := range members {
		got[m.UserID] = true
	}
	if len(members) != 2 || !got[member.ID] || !got[deactivated.ID] {
		t.Errorf("group members = %v, want exactly the member and the deactivated member", got)
	}

	// The list hides users without an org membership, so count the stored rows
	// directly: none may exist for the refused users.
	var rows int
	if err := s.DB().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM group_members WHERE group_id = $1`, grp.ID).Scan(&rows); err != nil {
		t.Fatalf("count group_members rows: %v", err)
	}
	if rows != 2 {
		t.Errorf("group_members rows = %d, want 2", rows)
	}
}

// TestAddGroupMemberSCIMManaged_RequiresOrgMembership verifies that the SCIM
// notification-group sync adds only members of the group's org: a user of
// another org and an unknown user ID are skipped without error. The outsider's
// SCIM group row is written as the superuser, since AddSCIMGroupMember refuses
// it, so that only the org membership check stands in the way.
func TestAddGroupMemberSCIMManaged_RequiresOrgMembership(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "GroupSCIMEligOrg")
	otherOrg := s.MustCreateOrg(t, ctx, "GroupSCIMEligOtherOrg")
	grp := s.MustCreateGroup(t, ctx, org.ID, "SCIM Elig Team", "")
	scimGroup := mustCreateSCIMGroup(t, s, org.ID, "SCIM Elig IdP Team")

	member := s.MustCreateUser(t, ctx, "scim-elig-member@example.com", "SCIMEligMember", "", 0)
	if err := s.CreateOrgMember(ctx, org.ID, member.ID, "member"); err != nil {
		t.Fatalf("CreateOrgMember(member): %v", err)
	}
	outsider := s.MustCreateUser(t, ctx, "scim-elig-outsider@example.com", "SCIMEligOutsider", "", 0)
	if err := s.CreateOrgMember(ctx, otherOrg.ID, outsider.ID, "owner"); err != nil {
		t.Fatalf("CreateOrgMember(outsider): %v", err)
	}
	mustAddSCIMGroupMember(t, s, org.ID, scimGroup, member.ID)
	if _, err := s.DB().ExecContext(ctx,
		`INSERT INTO scim_group_members (scim_group_id, user_id, org_id) VALUES ($1, $2, $3)`,
		scimGroup, outsider.ID, org.ID); err != nil {
		t.Fatalf("insert outsider SCIM group row: %v", err)
	}

	for _, userID := range []uuid.UUID{member.ID, outsider.ID, uuid.New()} {
		if err := s.AppStore.AddGroupMemberSCIMManaged(ctx, grp.ID, scimGroup, userID, org.ID); err != nil {
			t.Fatalf("AddGroupMemberSCIMManaged(%s): %v", userID, err)
		}
	}

	members, err := s.ListGroupMembers(ctx, org.ID, grp.ID)
	if err != nil {
		t.Fatalf("ListGroupMembers: %v", err)
	}
	if len(members) != 1 || members[0].UserID != member.ID || !members[0].ScimManaged {
		t.Errorf("group members = %+v, want only the org member, scim_managed", members)
	}
}

// TestAddGroupMemberSCIMManaged_RequiresSCIMGroupMembership verifies that the
// SCIM notification-group sync adds a user only while they are in the SCIM group
// the sync acts for. An org member outside that SCIM group is skipped, and so is
// a user who was removed from the org and rejoined: the removal deleted their
// SCIM group row, so a SCIM request still running from before the removal cannot
// put the new membership into the notification group.
func TestAddGroupMemberSCIMManaged_RequiresSCIMGroupMembership(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "GroupSCIMSourceOrg")
	grp := s.MustCreateGroup(t, ctx, org.ID, "SCIM Source Team", "")
	scimGroup := mustCreateSCIMGroup(t, s, org.ID, "SCIM Source IdP Team")

	inGroup := s.MustCreateUser(t, ctx, "scim-source-in@example.com", "SCIMSourceIn", "", 0)
	notInGroup := s.MustCreateUser(t, ctx, "scim-source-out@example.com", "SCIMSourceOut", "", 0)
	rejoined := s.MustCreateUser(t, ctx, "scim-source-rejoined@example.com", "SCIMSourceRejoined", "", 0)
	for _, u := range []uuid.UUID{inGroup.ID, notInGroup.ID, rejoined.ID} {
		if err := s.CreateOrgMember(ctx, org.ID, u, "member"); err != nil {
			t.Fatalf("CreateOrgMember(%s): %v", u, err)
		}
	}
	mustAddSCIMGroupMember(t, s, org.ID, scimGroup, inGroup.ID)
	mustAddSCIMGroupMember(t, s, org.ID, scimGroup, rejoined.ID)
	if err := s.RemoveOrgMember(ctx, org.ID, rejoined.ID); err != nil {
		t.Fatalf("RemoveOrgMember: %v", err)
	}
	if err := s.CreateOrgMember(ctx, org.ID, rejoined.ID, "viewer"); err != nil {
		t.Fatalf("CreateOrgMember (rejoin): %v", err)
	}

	for _, userID := range []uuid.UUID{inGroup.ID, notInGroup.ID, rejoined.ID} {
		if err := s.AppStore.AddGroupMemberSCIMManaged(ctx, grp.ID, scimGroup, userID, org.ID); err != nil {
			t.Fatalf("AddGroupMemberSCIMManaged(%s): %v", userID, err)
		}
	}

	members, err := s.ListGroupMembers(ctx, org.ID, grp.ID)
	if err != nil {
		t.Fatalf("ListGroupMembers: %v", err)
	}
	if len(members) != 1 || members[0].UserID != inGroup.ID {
		t.Errorf("group members = %+v, want only the user in the SCIM group", members)
	}
}

// TestListGroupMembers_OmitsUsersWithoutOrgMembership verifies that the member
// list shows only users who are still members of the org: a group row whose user
// has no membership is not listed. RemoveOrgMember deletes such rows, so the test
// deletes only the membership row, as the superuser, to leave one behind.
func TestListGroupMembers_OmitsUsersWithoutOrgMembership(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "GroupListMembershipOrg")
	grp := s.MustCreateGroup(t, ctx, org.ID, "List Team", "")

	stays := s.MustCreateUser(t, ctx, "list-stays@example.com", "ListStays", "", 0)
	leaves := s.MustCreateUser(t, ctx, "list-leaves@example.com", "ListLeaves", "", 0)
	for _, u := range []uuid.UUID{stays.ID, leaves.ID} {
		if err := s.CreateOrgMember(ctx, org.ID, u, "member"); err != nil {
			t.Fatalf("CreateOrgMember(%s): %v", u, err)
		}
		mustAddGroupMember(t, s.Store, org.ID, grp.ID, u)
	}
	if _, err := s.DB().ExecContext(ctx,
		`DELETE FROM org_members WHERE org_id = $1 AND user_id = $2`, org.ID, leaves.ID); err != nil {
		t.Fatalf("delete membership: %v", err)
	}

	members, err := s.AppStore.ListGroupMembers(ctx, org.ID, grp.ID)
	if err != nil {
		t.Fatalf("ListGroupMembers: %v", err)
	}
	if len(members) != 1 || members[0].UserID != stays.ID {
		t.Errorf("group members = %+v, want only the user still in the org", members)
	}
}

func TestListGroupMembers_OrgScoped(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org1 := s.MustCreateOrg(t, ctx, "GroupOrg5a")
	org2 := s.MustCreateOrg(t, ctx, "GroupOrg5b")

	grp1 := s.MustCreateGroup(t, ctx, org1.ID, "Team A", "")
	grp2 := s.MustCreateGroup(t, ctx, org2.ID, "Team B", "")

	user1 := s.MustCreateUser(t, ctx, "gmember1@example.com", "GMember1", "", 0)
	user2 := s.MustCreateUser(t, ctx, "gmember2@example.com", "GMember2", "", 0)
	if err := s.CreateOrgMember(ctx, org1.ID, user1.ID, "member"); err != nil {
		t.Fatalf("CreateOrgMember(user1): %v", err)
	}
	if err := s.CreateOrgMember(ctx, org2.ID, user2.ID, "member"); err != nil {
		t.Fatalf("CreateOrgMember(user2): %v", err)
	}

	mustAddGroupMember(t, s.Store, org1.ID, grp1.ID, user1.ID)
	mustAddGroupMember(t, s.Store, org2.ID, grp2.ID, user2.ID)

	members, err := s.ListGroupMembers(ctx, org1.ID, grp1.ID)
	if err != nil {
		t.Fatalf("ListGroupMembers: %v", err)
	}
	if len(members) != 1 {
		t.Fatalf("expected 1 member for grp1, got %d", len(members))
	}
	if members[0].UserID != user1.ID {
		t.Errorf("unexpected member: got %v, want %v", members[0].UserID, user1.ID)
	}
}

func TestRemoveGroupMember(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "GroupOrg6")
	grp := s.MustCreateGroup(t, ctx, org.ID, "RemoveTeam", "")
	user := s.MustCreateUser(t, ctx, "grpremove@example.com", "GrpRemove", "", 0)
	if err := s.CreateOrgMember(ctx, org.ID, user.ID, "member"); err != nil {
		t.Fatalf("CreateOrgMember: %v", err)
	}

	mustAddGroupMember(t, s.Store, org.ID, grp.ID, user.ID)

	if err := s.RemoveGroupMember(ctx, org.ID, grp.ID, user.ID); err != nil {
		t.Fatalf("RemoveGroupMember: %v", err)
	}

	members, err := s.ListGroupMembers(ctx, org.ID, grp.ID)
	if err != nil {
		t.Fatalf("ListGroupMembers: %v", err)
	}
	if len(members) != 0 {
		t.Errorf("expected 0 members after remove, got %d", len(members))
	}
}

func TestRemoveGroupMember_NonExistentIsNoOp(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "GroupOrg7")
	grp := s.MustCreateGroup(t, ctx, org.ID, "NoopRemove", "")
	user := s.MustCreateUser(t, ctx, "grpnoopremove@example.com", "GrpNoopRemove", "", 0)

	// Removing a user who was never added should not error.
	if err := s.RemoveGroupMember(ctx, org.ID, grp.ID, user.ID); err != nil {
		t.Fatalf("RemoveGroupMember (non-existent): %v", err)
	}
}

func TestListGroupMembers_EmptyGroup(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "GroupOrg8")
	grp := s.MustCreateGroup(t, ctx, org.ID, "Empty Team", "")

	members, err := s.ListGroupMembers(ctx, org.ID, grp.ID)
	if err != nil {
		t.Fatalf("ListGroupMembers (empty): %v", err)
	}
	if len(members) != 0 {
		t.Errorf("expected 0 members in empty group, got %d", len(members))
	}
}

func TestUpdateGroup(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "GroupOrg9")
	grp := s.MustCreateGroup(t, ctx, org.ID, "OriginalTeam", "old desc")

	if err := s.UpdateGroup(ctx, org.ID, grp.ID, "RenamedTeam", "new desc"); err != nil {
		t.Fatalf("UpdateGroup: %v", err)
	}

	got, err := s.GetGroup(ctx, org.ID, grp.ID)
	if err != nil {
		t.Fatalf("GetGroup: %v", err)
	}
	if got == nil {
		t.Fatal("GetGroup returned nil after update")
	}
	if got.Name != "RenamedTeam" {
		t.Errorf("Name = %q, want RenamedTeam", got.Name)
	}
	if got.Description != "new desc" {
		t.Errorf("Description = %q, want 'new desc'", got.Description)
	}
}

func TestListOrgGroups(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "GroupOrg10")
	if _, err := s.CreateGroup(ctx, org.ID, "Beta Team", ""); err != nil {
		t.Fatalf("setup: CreateGroup: %v", err)
	}
	if _, err := s.CreateGroup(ctx, org.ID, "Alpha Team", ""); err != nil {
		t.Fatalf("setup: CreateGroup: %v", err)
	}

	groups, err := s.ListOrgGroups(ctx, org.ID)
	if err != nil {
		t.Fatalf("ListOrgGroups: %v", err)
	}
	if len(groups) != 2 {
		t.Fatalf("ListOrgGroups = %d groups, want 2", len(groups))
	}
	// ListOrgGroups orders by name ASC.
	if groups[0].Name != "Alpha Team" || groups[1].Name != "Beta Team" {
		t.Errorf("unexpected order: %q, %q", groups[0].Name, groups[1].Name)
	}
}

func TestListOrgGroups_Empty(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "GroupOrg11")

	groups, err := s.ListOrgGroups(ctx, org.ID)
	if err != nil {
		t.Fatalf("ListOrgGroups (empty): %v", err)
	}
	if len(groups) != 0 {
		t.Errorf("ListOrgGroups on empty org = %d groups, want 0", len(groups))
	}
}

func TestListOrgGroups_ExcludesDeleted(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "GroupOrg12")
	grp1 := s.MustCreateGroup(t, ctx, org.ID, "Active Team", "")
	grp2 := s.MustCreateGroup(t, ctx, org.ID, "Deleted Team", "")
	if err := s.SoftDeleteGroup(ctx, org.ID, grp2.ID); err != nil {
		t.Fatalf("SoftDeleteGroup: %v", err)
	}

	groups, err := s.ListOrgGroups(ctx, org.ID)
	if err != nil {
		t.Fatalf("ListOrgGroups: %v", err)
	}
	if len(groups) != 1 {
		t.Fatalf("ListOrgGroups = %d groups, want 1 (soft-deleted excluded)", len(groups))
	}
	if groups[0].ID != grp1.ID {
		t.Errorf("expected active group %v, got %v", grp1.ID, groups[0].ID)
	}
}
