// ABOUTME: Integration tests for removing a member from an org: their group rows in that org go too.
// ABOUTME: Covers group_members and scim_group_members, rejoining, other orgs, and adds that race a removal.
package store_test

import (
	"context"
	"fmt"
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
	mustAddGroupMember(t, s.Store, otherOrg.ID, otherGroup.ID, leaves.ID)

	scimGroup := mustCreateSCIMGroup(t, s, org.ID, "IdP Team")
	otherSCIMGroup := mustCreateSCIMGroup(t, s, otherOrg.ID, "IdP Team")
	mustAddSCIMGroupMember(t, s, org.ID, scimGroup, leaves.ID)
	mustAddSCIMGroupMember(t, s, org.ID, scimGroup, stays.ID)
	if err := s.AddGroupMemberSCIMManaged(ctx, synced.ID, scimGroup, leaves.ID, org.ID); err != nil {
		t.Fatalf("AddGroupMemberSCIMManaged: %v", err)
	}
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

// TestAddSCIMGroupMember_RequiresOrgMembership verifies that a SCIM group takes
// only members of its org: a user of another org and an unknown user ID are
// skipped without error, and no row is written. A deactivated member is added.
// The adds run through AppStore, under RLS, as in the SCIM API.
func TestAddSCIMGroupMember_RequiresOrgMembership(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "SCIMEligOrg")
	otherOrg := s.MustCreateOrg(t, ctx, "SCIMEligOtherOrg")
	member := s.MustCreateUser(t, ctx, "scim-group-elig-member@example.com", "SCIMGroupEligMember", "", 0)
	deactivated := s.MustCreateUser(t, ctx, "scim-group-elig-deact@example.com", "SCIMGroupEligDeact", "", 0)
	outsider := s.MustCreateUser(t, ctx, "scim-group-elig-outsider@example.com", "SCIMGroupEligOutsider", "", 0)
	for _, m := range []struct{ org, user uuid.UUID }{
		{org.ID, member.ID}, {org.ID, deactivated.ID}, {otherOrg.ID, outsider.ID},
	} {
		if err := s.CreateOrgMember(ctx, m.org, m.user, "member"); err != nil {
			t.Fatalf("CreateOrgMember: %v", err)
		}
	}
	if err := s.DeactivateOrgMember(ctx, org.ID, deactivated.ID); err != nil {
		t.Fatalf("DeactivateOrgMember: %v", err)
	}
	scimGroup := mustCreateSCIMGroup(t, s, org.ID, "Elig IdP Team")

	for _, userID := range []uuid.UUID{member.ID, deactivated.ID, outsider.ID, uuid.New()} {
		if err := s.AppStore.AddSCIMGroupMember(ctx, scimGroup, userID, org.ID); err != nil {
			t.Fatalf("AddSCIMGroupMember(%s): %v", userID, err)
		}
	}

	got, err := s.ListSCIMGroupMembers(ctx, org.ID, scimGroup)
	if err != nil {
		t.Fatalf("ListSCIMGroupMembers: %v", err)
	}
	want := map[uuid.UUID]bool{member.ID: true, deactivated.ID: true}
	if len(got) != len(want) || !want[got[0]] || !want[got[1]] {
		t.Errorf("SCIM group members = %v, want the member and the deactivated member", got)
	}
}

// TestRemoveOrgMember_WaitsForGroupAddInProgress verifies that a removal that
// starts while a group add holds the membership row deletes the rows that add
// writes. RemoveOrgMember must delete the membership before the group rows: the
// membership delete waits for the add, and the group deletes that follow see its
// rows. Deleting the group rows first would miss the add's uncommitted rows. The
// add is held open in a superuser transaction that locks the membership as the
// add queries do.
func TestRemoveOrgMember_WaitsForGroupAddInProgress(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "AddFirstOrg")
	user := s.MustCreateUser(t, ctx, "add-first@example.com", "AddFirst", "", 0)
	if err := s.CreateOrgMember(ctx, org.ID, user.ID, "member"); err != nil {
		t.Fatalf("CreateOrgMember: %v", err)
	}
	grp := s.MustCreateGroup(t, ctx, org.ID, "Add First Team", "")
	scimGroup := mustCreateSCIMGroup(t, s, org.ID, "Add First IdP Team")

	add := mustBegin(t, s.DB())
	mustExec(t, add, `SELECT 1 FROM org_members WHERE org_id = $1 AND user_id = $2 FOR KEY SHARE`, org.ID, user.ID)
	mustExec(t, add, `INSERT INTO group_members (org_id, group_id, user_id) VALUES ($1, $2, $3)`, org.ID, grp.ID, user.ID)
	mustExec(t, add, `INSERT INTO scim_group_members (scim_group_id, user_id, org_id) VALUES ($1, $2, $3)`, scimGroup, user.ID, org.ID)

	finished := make(chan struct{})
	removeErr := make(chan error, 1)
	go func() {
		defer close(finished)
		removeErr <- s.AppStore.RemoveOrgMember(ctx, org.ID, user.ID)
	}()
	s.WaitForLockWait(t, ctx, "DeleteOrgMember", finished)
	mustCommit(t, add)
	<-finished
	if err := <-removeErr; err != nil {
		t.Fatalf("RemoveOrgMember: %v", err)
	}

	if got := countUserRows(t, s, countGroupRowsSQL, org.ID, user.ID); got != 0 {
		t.Errorf("group rows after removal = %d, want 0", got)
	}
	if got := countUserRows(t, s, countSCIMGroupRowsSQL, org.ID, user.ID); got != 0 {
		t.Errorf("SCIM group rows after removal = %d, want 0", got)
	}
}

// TestRemoveOrgMember_WaitsForSCIMGroupDelete verifies that a removal from the
// org waits for a delete of one of the user's SCIM groups before deleting any of
// the user's SCIM group rows. Both delete several scim_group_members rows; if each
// held one row the other wanted (with a second removal and a second group delete
// holding the rest), the transactions would deadlock. Taking the group row locks
// first, in group order, makes them queue at the group instead. The group delete
// is held open in a superuser transaction that locks its group row, as
// DeleteSCIMGroup does.
func TestRemoveOrgMember_WaitsForSCIMGroupDelete(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "SCIMDeleteOrderOrg")
	user := s.MustCreateUser(t, ctx, "scim-delete-order@example.com", "SCIMDeleteOrder", "", 0)
	if err := s.CreateOrgMember(ctx, org.ID, user.ID, "member"); err != nil {
		t.Fatalf("CreateOrgMember: %v", err)
	}
	// The group with the smaller ID ("first") is created after the other one, so
	// a scan in storage order meets the groups out of ID order.
	second := mustCreateSCIMGroup(t, s, org.ID, "Order IdP Team 0")
	first := second
	for i := 1; first.String() >= second.String(); i++ {
		first = mustCreateSCIMGroup(t, s, org.ID, fmt.Sprintf("Order IdP Team %d", i))
	}
	mustAddSCIMGroupMember(t, s, org.ID, second, user.ID)
	mustAddSCIMGroupMember(t, s, org.ID, first, user.ID)

	groupDelete := mustBegin(t, s.DB())
	mustExec(t, groupDelete, `SELECT 1 FROM scim_groups WHERE id = $1 FOR UPDATE`, first)

	finished := make(chan struct{})
	removeErr := make(chan error, 1)
	go func() {
		defer close(finished)
		removeErr <- s.AppStore.RemoveOrgMember(ctx, org.ID, user.ID)
	}()
	s.WaitForLockWait(t, ctx, "LockUserSCIMGroups", finished)

	// While the removal waits on the first group, it holds no lock on the second
	// group's row (it locks groups in ID order), none on the membership row (it
	// locks the groups first, as a group delete that recomputes the member's role
	// locks the group before the membership), and none on the user's SCIM group
	// rows (it locks the groups before deleting them).
	probe := mustBegin(t, s.DB())
	mustExec(t, probe, `SELECT 1 FROM scim_groups WHERE id = $1 FOR UPDATE NOWAIT`, second)
	mustExec(t, probe, `SELECT 1 FROM org_members WHERE org_id = $1 AND user_id = $2 FOR NO KEY UPDATE NOWAIT`, org.ID, user.ID)
	mustExec(t, probe, `SELECT 1 FROM scim_group_members WHERE scim_group_id = $1 AND user_id = $2 FOR UPDATE NOWAIT`, second, user.ID)
	mustCommit(t, probe)

	mustCommit(t, groupDelete)
	<-finished
	if err := <-removeErr; err != nil {
		t.Fatalf("RemoveOrgMember: %v", err)
	}
	if got := countUserRows(t, s, countSCIMGroupRowsSQL, org.ID, user.ID); got != 0 {
		t.Errorf("SCIM group rows after removal = %d, want 0", got)
	}
}

// TestRemoveOrgMember_KeepsMembershipReplacedWhileWaiting verifies that a removal
// deletes only the membership it found. It locks the user's SCIM groups before
// the membership row, so it can wait there (behind a mapping change or delete of
// a group) while another removal commits and the user rejoins; it must then not
// delete the new membership. The wait is a superuser transaction that locks the
// group row, as a mapping change does.
func TestRemoveOrgMember_KeepsMembershipReplacedWhileWaiting(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "ReplacedWhileWaitingOrg")
	user := s.MustCreateUser(t, ctx, "replaced-while-waiting@example.com", "Replaced", "", 0)
	if err := s.CreateOrgMember(ctx, org.ID, user.ID, "member"); err != nil {
		t.Fatalf("CreateOrgMember: %v", err)
	}
	scimGroup := mustCreateSCIMGroup(t, s, org.ID, "Waiting Group")
	mustAddSCIMGroupMember(t, s, org.ID, scimGroup, user.ID)

	mapping := mustBegin(t, s.DB())
	mustExec(t, mapping, `SELECT 1 FROM scim_groups WHERE id = $1 FOR UPDATE`, scimGroup)

	finished := make(chan struct{})
	removeErr := make(chan error, 1)
	go func() {
		defer close(finished)
		removeErr <- s.AppStore.RemoveOrgMember(ctx, org.ID, user.ID)
	}()
	s.WaitForLockWait(t, ctx, "LockUserSCIMGroups", finished)

	// Another removal commits, and the user rejoins.
	replace := mustBegin(t, s.DB())
	mustExec(t, replace, `DELETE FROM scim_group_members WHERE org_id = $1 AND user_id = $2`, org.ID, user.ID)
	mustExec(t, replace, `DELETE FROM org_members WHERE org_id = $1 AND user_id = $2`, org.ID, user.ID)
	mustCommit(t, replace)
	if err := s.CreateOrgMember(ctx, org.ID, user.ID, "viewer"); err != nil {
		t.Fatalf("CreateOrgMember (rejoin): %v", err)
	}

	mustCommit(t, mapping)
	<-finished
	if err := <-removeErr; err != nil {
		t.Fatalf("RemoveOrgMember: %v", err)
	}
	role, err := s.GetOrgMemberRole(ctx, org.ID, user.ID)
	if err != nil {
		t.Fatalf("GetOrgMemberRole: %v", err)
	}
	if role == nil || *role != "viewer" {
		t.Errorf("rejoined membership after the delayed removal: role = %v, want viewer", role)
	}
}

// TestRemoveOrgMember_SkipsGroupsWhenNoMembershipDeleted verifies that a removal
// which deletes no membership row leaves the user's group rows alone. Two
// removals can overlap: the second waits for the first, then finds the row gone.
// If the user rejoins and is added to groups before the second goes on, those
// groups belong to the new membership and must stay. The first removal and the
// rejoin run in one superuser transaction.
func TestRemoveOrgMember_SkipsGroupsWhenNoMembershipDeleted(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "DoubleRemoveOrg")
	user := s.MustCreateUser(t, ctx, "double-remove@example.com", "DoubleRemove", "", 0)
	if err := s.CreateOrgMember(ctx, org.ID, user.ID, "member"); err != nil {
		t.Fatalf("CreateOrgMember: %v", err)
	}
	grp := s.MustCreateGroup(t, ctx, org.ID, "Double Remove Team", "")
	scimGroup := mustCreateSCIMGroup(t, s, org.ID, "Double Remove IdP Team")

	first := mustBegin(t, s.DB())
	mustExec(t, first, `DELETE FROM org_members WHERE org_id = $1 AND user_id = $2`, org.ID, user.ID)

	finished := make(chan struct{})
	removeErr := make(chan error, 1)
	go func() {
		defer close(finished)
		removeErr <- s.AppStore.RemoveOrgMember(ctx, org.ID, user.ID)
	}()
	s.WaitForLockWait(t, ctx, "DeleteOrgMember", finished)
	mustExec(t, first, `INSERT INTO org_members (org_id, user_id, role) VALUES ($1, $2, 'viewer')`, org.ID, user.ID)
	mustExec(t, first, `INSERT INTO group_members (org_id, group_id, user_id) VALUES ($1, $2, $3)`, org.ID, grp.ID, user.ID)
	mustExec(t, first, `INSERT INTO scim_group_members (scim_group_id, user_id, org_id) VALUES ($1, $2, $3)`, scimGroup, user.ID, org.ID)
	mustCommit(t, first)
	<-finished
	if err := <-removeErr; err != nil {
		t.Fatalf("RemoveOrgMember: %v", err)
	}

	role, err := s.GetOrgMemberRole(ctx, org.ID, user.ID)
	if err != nil {
		t.Fatalf("GetOrgMemberRole: %v", err)
	}
	if role == nil {
		t.Fatal("the rejoined membership is gone, want it kept")
	}
	if got := countUserRows(t, s, countGroupRowsSQL, org.ID, user.ID); got != 1 {
		t.Errorf("group rows of the rejoined member = %d, want 1", got)
	}
	if got := countUserRows(t, s, countSCIMGroupRowsSQL, org.ID, user.ID); got != 1 {
		t.Errorf("SCIM group rows of the rejoined member = %d, want 1", got)
	}
}

// TestGroupMemberAdds_WaitForMembershipRemoval verifies that a group add which
// runs while the user's org membership is being removed waits for the removal and
// then adds nothing. Without the wait, the add sees the membership row the
// removal has not committed yet, and its row is written after the removal
// deleted the user's group rows, so it outlives the membership. The removal is
// held open in a superuser transaction that deletes in RemoveOrgMember's order.
func TestGroupMemberAdds_WaitForMembershipRemoval(t *testing.T) {
	t.Parallel()

	adds := []struct {
		name  string
		query string // sqlc query name; it appears in the statement text
		add   func(ctx context.Context, s *store.Store, orgID, groupID, scimGroupID, userID uuid.UUID) error
	}{
		{
			name:  "manual",
			query: "AddGroupMember :one",
			add: func(ctx context.Context, s *store.Store, orgID, groupID, _, userID uuid.UUID) error {
				_, _, err := s.AddGroupMember(ctx, orgID, groupID, userID)
				return err
			},
		},
		{
			name:  "scim managed",
			query: "AddGroupMemberSCIMManaged",
			add: func(ctx context.Context, s *store.Store, orgID, groupID, scimGroupID, userID uuid.UUID) error {
				return s.AddGroupMemberSCIMManaged(ctx, groupID, scimGroupID, userID, orgID)
			},
		},
		{
			name:  "scim group",
			query: "AddSCIMGroupMember",
			add: func(ctx context.Context, s *store.Store, orgID, _, scimGroupID, userID uuid.UUID) error {
				return s.AddSCIMGroupMember(ctx, scimGroupID, userID, orgID)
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
			scimGroup := mustCreateSCIMGroup(t, s, org.ID, "Race IdP Team")
			// The user is in the SCIM group until the removal, as when a SCIM
			// request syncs their notification group.
			mustAddSCIMGroupMember(t, s, org.ID, scimGroup, user.ID)

			removal := mustBegin(t, s.DB())
			mustExec(t, removal, `DELETE FROM org_members WHERE org_id = $1 AND user_id = $2`, org.ID, user.ID)
			mustExec(t, removal, `DELETE FROM group_members WHERE org_id = $1 AND user_id = $2`, org.ID, user.ID)
			mustExec(t, removal, `DELETE FROM scim_group_members WHERE org_id = $1 AND user_id = $2`, org.ID, user.ID)

			finished := make(chan struct{})
			addErr := make(chan error, 1)
			go func() {
				defer close(finished)
				addErr <- tc.add(ctx, s.AppStore, org.ID, grp.ID, scimGroup, user.ID)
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
			if got := countUserRows(t, s, countSCIMGroupRowsSQL, org.ID, user.ID); got != 0 {
				t.Errorf("SCIM group rows after the removal committed = %d, want 0", got)
			}
		})
	}
}
