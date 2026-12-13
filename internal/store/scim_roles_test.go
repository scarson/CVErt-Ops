// ABOUTME: Integration tests for RecomputeSCIMRole and the SCIM membership reads and deletes that feed it.
// ABOUTME: Covers the scope checks: listed membership, acting SCIM group, role-mapped group, and removal waits.
package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// scimRoleFixture is an org with a SCIM group mapped to admin and a member of it.
type scimRoleFixture struct {
	org       uuid.UUID
	user      uuid.UUID
	scimGroup uuid.UUID
}

func newSCIMRoleFixture(t *testing.T, s *testutil.TestDB, role string) scimRoleFixture {
	t.Helper()
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "SCIMRoleOrg")
	user := s.MustCreateUser(t, ctx, "scim-role@example.com", "SCIMRole", "", 0)
	if err := s.CreateOrgMember(ctx, org.ID, user.ID, role); err != nil {
		t.Fatalf("CreateOrgMember: %v", err)
	}
	scimGroup := mustCreateSCIMGroup(t, s, org.ID, "SCIM Role Admins")
	adminRole := "admin"
	if err := s.UpdateSCIMGroupMapping(ctx, org.ID, scimGroup, &adminRole, nil); err != nil {
		t.Fatalf("UpdateSCIMGroupMapping: %v", err)
	}
	mustAddSCIMGroupMember(t, s, org.ID, scimGroup, user.ID)
	return scimRoleFixture{org: org.ID, user: user.ID, scimGroup: scimGroup}
}

// listedMembership returns the membership ListSCIMGroupMemberships reports for
// the fixture's user, as a caller that lists a SCIM group's members sees it.
func (f scimRoleFixture) listedMembership(t *testing.T, s *testutil.TestDB) time.Time {
	t.Helper()
	memberships, err := s.AppStore.ListSCIMGroupMemberships(context.Background(), f.org, f.scimGroup)
	if err != nil {
		t.Fatalf("ListSCIMGroupMemberships: %v", err)
	}
	if len(memberships) != 1 || memberships[0].UserID != f.user {
		t.Fatalf("memberships = %+v, want the fixture user", memberships)
	}
	return memberships[0].MemberSince
}

func mustOrgRole(t *testing.T, s *testutil.TestDB, orgID, userID uuid.UUID) string {
	t.Helper()
	role, err := s.GetOrgMemberRole(context.Background(), orgID, userID)
	if err != nil {
		t.Fatalf("GetOrgMemberRole: %v", err)
	}
	if role == nil {
		t.Fatal("user is not a member of the org")
	}
	return *role
}

// rejoin removes the user from the org and adds them again with role.
func rejoin(t *testing.T, s *testutil.TestDB, orgID, userID uuid.UUID, role string) {
	t.Helper()
	ctx := context.Background()
	if err := s.RemoveOrgMember(ctx, orgID, userID); err != nil {
		t.Fatalf("RemoveOrgMember: %v", err)
	}
	if err := s.CreateOrgMember(ctx, orgID, userID, role); err != nil {
		t.Fatalf("CreateOrgMember (rejoin): %v", err)
	}
}

// TestRecomputeSCIMRole_SetsMappedRole verifies that a recomputation for the
// listed membership of a user in a mapped SCIM group sets the mapped role and
// reports the change.
func TestRecomputeSCIMRole_SetsMappedRole(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	f := newSCIMRoleFixture(t, s, "viewer")
	since := f.listedMembership(t, s)

	change, err := s.AppStore.RecomputeSCIMRole(ctx, f.org, f.user, "member", store.SCIMRoleScope{MemberSince: &since})
	if err != nil {
		t.Fatalf("RecomputeSCIMRole: %v", err)
	}
	if change == nil || change.OldRole != "viewer" || change.NewRole != "admin" {
		t.Errorf("change = %+v, want viewer to admin", change)
	}
	if got := mustOrgRole(t, s, f.org, f.user); got != "admin" {
		t.Errorf("role = %q, want admin", got)
	}
}

// TestRecomputeSCIMRole_SkipsReplacedMembership verifies that a recomputation
// for a listed membership leaves alone a membership created after it. A SCIM
// group mapping PATCH lists the group's members, then recomputes each one. If a
// listed user is removed from the org and rejoins in between, their new role
// must not be replaced by one computed for the old membership.
func TestRecomputeSCIMRole_SkipsReplacedMembership(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	f := newSCIMRoleFixture(t, s, "viewer")
	since := f.listedMembership(t, s)

	rejoin(t, s, f.org, f.user, "viewer")

	change, err := s.AppStore.RecomputeSCIMRole(ctx, f.org, f.user, "member", store.SCIMRoleScope{MemberSince: &since})
	if err != nil {
		t.Fatalf("RecomputeSCIMRole: %v", err)
	}
	if change != nil {
		t.Errorf("change = %+v, want none", change)
	}
	if got := mustOrgRole(t, s, f.org, f.user); got != "viewer" {
		t.Errorf("rejoined role = %q, want viewer", got)
	}
}

// TestRecomputeSCIMRole_RecomputesListedMemberWhoLeftGroup verifies that a
// recomputation for a listed membership still runs when the user has left the
// SCIM group since the listing. A request that removes them from the group can
// skip its own recomputation (it saw the group unmapped), so the mapping PATCH
// that listed them is what takes away the role the group gave.
func TestRecomputeSCIMRole_RecomputesListedMemberWhoLeftGroup(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	f := newSCIMRoleFixture(t, s, "admin")
	since := f.listedMembership(t, s)

	if err := s.UpdateSCIMGroupMapping(ctx, f.org, f.scimGroup, nil, nil); err != nil {
		t.Fatalf("UpdateSCIMGroupMapping (clear): %v", err)
	}
	if _, err := s.RemoveSCIMGroupMember(ctx, f.org, f.scimGroup, f.user); err != nil {
		t.Fatalf("RemoveSCIMGroupMember: %v", err)
	}

	change, err := s.AppStore.RecomputeSCIMRole(ctx, f.org, f.user, "viewer", store.SCIMRoleScope{MemberSince: &since})
	if err != nil {
		t.Fatalf("RecomputeSCIMRole: %v", err)
	}
	if change == nil || change.NewRole != "viewer" {
		t.Errorf("change = %+v, want admin to viewer", change)
	}
	if got := mustOrgRole(t, s, f.org, f.user); got != "viewer" {
		t.Errorf("role = %q, want viewer", got)
	}
}

// TestRecomputeSCIMRole_InSCIMGroup verifies that a recomputation acting for a
// SCIM group the user was just added to leaves the role alone once the user is
// no longer in that group, as after a removal from the org and a rejoin.
func TestRecomputeSCIMRole_InSCIMGroup(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	f := newSCIMRoleFixture(t, s, "viewer")

	rejoin(t, s, f.org, f.user, "viewer")

	scope := store.SCIMRoleScope{InSCIMGroup: uuid.NullUUID{UUID: f.scimGroup, Valid: true}}
	change, err := s.AppStore.RecomputeSCIMRole(ctx, f.org, f.user, "member", scope)
	if err != nil {
		t.Fatalf("RecomputeSCIMRole: %v", err)
	}
	if change != nil {
		t.Errorf("change = %+v, want none", change)
	}
	if got := mustOrgRole(t, s, f.org, f.user); got != "viewer" {
		t.Errorf("rejoined role = %q, want viewer", got)
	}
}

// TestRecomputeSCIMRole_OnlyIfRoleMapped verifies that a recomputation scoped to
// a SCIM group's role mapping reads the mapping in its own transaction: it does
// nothing while the group maps no role, and recomputes once it does.
func TestRecomputeSCIMRole_OnlyIfRoleMapped(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	f := newSCIMRoleFixture(t, s, "viewer")
	scope := store.SCIMRoleScope{OnlyIfRoleMapped: uuid.NullUUID{UUID: f.scimGroup, Valid: true}}

	if err := s.UpdateSCIMGroupMapping(ctx, f.org, f.scimGroup, nil, nil); err != nil {
		t.Fatalf("UpdateSCIMGroupMapping (clear): %v", err)
	}
	change, err := s.AppStore.RecomputeSCIMRole(ctx, f.org, f.user, "member", scope)
	if err != nil {
		t.Fatalf("RecomputeSCIMRole (unmapped): %v", err)
	}
	if change != nil {
		t.Errorf("unmapped group: change = %+v, want none", change)
	}

	adminRole := "admin"
	if err := s.UpdateSCIMGroupMapping(ctx, f.org, f.scimGroup, &adminRole, nil); err != nil {
		t.Fatalf("UpdateSCIMGroupMapping (admin): %v", err)
	}
	change, err = s.AppStore.RecomputeSCIMRole(ctx, f.org, f.user, "member", scope)
	if err != nil {
		t.Fatalf("RecomputeSCIMRole (mapped): %v", err)
	}
	if change == nil || change.NewRole != "admin" {
		t.Errorf("mapped group: change = %+v, want viewer to admin", change)
	}
}

// TestRecomputeSCIMRole_WaitsForMembershipRemoval verifies that a recomputation
// which starts while the user is being removed from the org and re-added waits
// for that transaction before reading anything, and then leaves the new
// membership's role alone. Without the wait, it reads the old SCIM group rows
// and can write a role computed from them after the removal commits. The removal
// and the rejoin are held open in one superuser transaction.
func TestRecomputeSCIMRole_WaitsForMembershipRemoval(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	f := newSCIMRoleFixture(t, s, "viewer")
	since := f.listedMembership(t, s)

	removal := mustBegin(t, s.DB())
	mustExec(t, removal, `DELETE FROM org_members WHERE org_id = $1 AND user_id = $2`, f.org, f.user)
	mustExec(t, removal, `DELETE FROM scim_group_members WHERE org_id = $1 AND user_id = $2`, f.org, f.user)
	mustExec(t, removal, `INSERT INTO org_members (org_id, user_id, role) VALUES ($1, $2, 'viewer')`, f.org, f.user)

	finished := make(chan struct{})
	type result struct {
		change *store.SCIMRoleChange
		err    error
	}
	done := make(chan result, 1)
	go func() {
		defer close(finished)
		change, err := s.AppStore.RecomputeSCIMRole(ctx, f.org, f.user, "member", store.SCIMRoleScope{MemberSince: &since})
		done <- result{change, err}
	}()
	s.WaitForLockWait(t, ctx, "GetOrgMemberForSCIMRole", finished)
	mustCommit(t, removal)
	<-finished
	r := <-done
	if r.err != nil {
		t.Fatalf("RecomputeSCIMRole: %v", r.err)
	}
	if r.change != nil {
		t.Errorf("change = %+v, want none", r.change)
	}
	if got := mustOrgRole(t, s, f.org, f.user); got != "viewer" {
		t.Errorf("rejoined role = %q, want viewer", got)
	}
}

// TestRemoveSCIMGroupMember_ReturnsMembership verifies that removing a user from
// a SCIM group reports the org membership the removed row belonged to, and
// reports none when the user was not in the group.
func TestRemoveSCIMGroupMember_ReturnsMembership(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	f := newSCIMRoleFixture(t, s, "viewer")
	since := f.listedMembership(t, s)

	removed, err := s.AppStore.RemoveSCIMGroupMember(ctx, f.org, f.scimGroup, f.user)
	if err != nil {
		t.Fatalf("RemoveSCIMGroupMember: %v", err)
	}
	if removed == nil || !removed.Equal(since) {
		t.Errorf("removed membership = %v, want %v", removed, since)
	}

	removed, err = s.AppStore.RemoveSCIMGroupMember(ctx, f.org, f.scimGroup, f.user)
	if err != nil {
		t.Fatalf("RemoveSCIMGroupMember (again): %v", err)
	}
	if removed != nil {
		t.Errorf("second removal reported membership %v, want none", removed)
	}
}

// TestDeleteSCIMGroup_ReturnsMemberships verifies that deleting a SCIM group
// reports the memberships it removed, read in the same transaction as the
// delete, so a member added just before the delete is not missed.
func TestDeleteSCIMGroup_ReturnsMemberships(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	f := newSCIMRoleFixture(t, s, "viewer")
	since := f.listedMembership(t, s)

	deleted, err := s.AppStore.DeleteSCIMGroup(ctx, f.org, f.scimGroup)
	if err != nil {
		t.Fatalf("DeleteSCIMGroup: %v", err)
	}
	if len(deleted) != 1 || deleted[0].UserID != f.user || !deleted[0].MemberSince.Equal(since) {
		t.Errorf("deleted memberships = %+v, want the fixture user's", deleted)
	}
	group, err := s.GetSCIMGroup(ctx, f.org, f.scimGroup)
	if err != nil {
		t.Fatalf("GetSCIMGroup: %v", err)
	}
	if group != nil {
		t.Error("SCIM group still exists after delete")
	}
}

// TestDeleteSCIMGroup_WaitsForAddInProgress verifies that a SCIM group delete
// which starts while a member is being added to the group waits for the add and
// returns that member too. Without the wait, the delete reads the members before
// the add commits, and the group's cascade then removes the added row without the
// delete reporting it, so the role the add granted is never recomputed. The add
// is held open in a superuser transaction; its insert locks the group row, as an
// add's foreign key check does.
func TestDeleteSCIMGroup_WaitsForAddInProgress(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	f := newSCIMRoleFixture(t, s, "viewer")
	added := s.MustCreateUser(t, ctx, "scim-late-add@example.com", "SCIMLateAdd", "", 0)
	if err := s.CreateOrgMember(ctx, f.org, added.ID, "viewer"); err != nil {
		t.Fatalf("CreateOrgMember: %v", err)
	}

	add := mustBegin(t, s.DB())
	mustExec(t, add, `INSERT INTO scim_group_members (scim_group_id, user_id, org_id) VALUES ($1, $2, $3)`,
		f.scimGroup, added.ID, f.org)

	finished := make(chan struct{})
	type result struct {
		removed []store.SCIMMembership
		err     error
	}
	done := make(chan result, 1)
	go func() {
		defer close(finished)
		removed, err := s.AppStore.DeleteSCIMGroup(ctx, f.org, f.scimGroup)
		done <- result{removed, err}
	}()
	s.WaitForLockWait(t, ctx, "FROM scim_groups", finished)
	mustCommit(t, add)
	<-finished
	r := <-done
	if r.err != nil {
		t.Fatalf("DeleteSCIMGroup: %v", r.err)
	}
	got := map[uuid.UUID]bool{}
	for _, m := range r.removed {
		got[m.UserID] = true
	}
	if len(r.removed) != 2 || !got[f.user] || !got[added.ID] {
		t.Errorf("removed memberships = %+v, want the fixture user and the added user", r.removed)
	}
}
