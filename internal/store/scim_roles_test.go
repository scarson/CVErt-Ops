// ABOUTME: Integration tests for SCIM group member and mapping changes that set roles in the same transaction.
// ABOUTME: Covers the role effects of each change and the lock waits that keep concurrent changes consistent.
package store_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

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
	s.MustCreateOrgMember(t, ctx, org.ID, user.ID, role)
	scimGroup := mustCreateSCIMGroup(t, s, org.ID, "SCIM Role Admins")
	adminRole := "admin"
	if err := s.UpdateSCIMGroupMapping(ctx, org.ID, scimGroup, &adminRole, nil); err != nil {
		t.Fatalf("UpdateSCIMGroupMapping: %v", err)
	}
	mustAddSCIMGroupMember(t, s, org.ID, scimGroup, user.ID)
	return scimRoleFixture{org: org.ID, user: user.ID, scimGroup: scimGroup}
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

func mustCreateOrgMemberUser(t *testing.T, s *testutil.TestDB, orgID uuid.UUID, email, role string) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	u := s.MustCreateUser(t, ctx, email, email, "", 0)
	s.MustCreateOrgMember(t, ctx, orgID, u.ID, role)
	return u.ID
}

// TestAddSCIMGroupMemberAndSetRole verifies that adding a user to a SCIM group
// sets their role when the group maps one, leaves it alone when the group maps
// none or the member is SCIM-exempt, and does not add a user who is not in the
// org.
func TestAddSCIMGroupMemberAndSetRole(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "SCIMAddOrg")
	mapped := mustCreateSCIMGroup(t, s, org.ID, "Mapped")
	unmapped := mustCreateSCIMGroup(t, s, org.ID, "Unmapped")
	adminRole := "admin"
	if err := s.UpdateSCIMGroupMapping(ctx, org.ID, mapped, &adminRole, nil); err != nil {
		t.Fatalf("UpdateSCIMGroupMapping: %v", err)
	}

	member := mustCreateOrgMemberUser(t, s, org.ID, "scim-add-member@example.com", "viewer")
	change, err := s.AppStore.AddSCIMGroupMemberAndSetRole(ctx, org.ID, mapped, member, "viewer")
	if err != nil {
		t.Fatalf("add to mapped group: %v", err)
	}
	if !change.GroupFound || !change.OrgMember || change.RoleChange == nil || change.RoleChange.NewRole != "admin" {
		t.Errorf("add to mapped group: change = %+v, want admin", change)
	}

	manual := mustCreateOrgMemberUser(t, s, org.ID, "scim-add-manual@example.com", "member")
	change, err = s.AppStore.AddSCIMGroupMemberAndSetRole(ctx, org.ID, unmapped, manual, "viewer")
	if err != nil {
		t.Fatalf("add to unmapped group: %v", err)
	}
	if change.RoleChange != nil || mustOrgRole(t, s, org.ID, manual) != "member" {
		t.Errorf("add to unmapped group changed the role: %+v", change.RoleChange)
	}

	exempt := mustCreateOrgMemberUser(t, s, org.ID, "scim-add-exempt@example.com", "viewer")
	if err := s.UpdateOrgMemberSCIMExempt(ctx, org.ID, exempt, true); err != nil {
		t.Fatalf("UpdateOrgMemberSCIMExempt: %v", err)
	}
	change, err = s.AppStore.AddSCIMGroupMemberAndSetRole(ctx, org.ID, mapped, exempt, "viewer")
	if err != nil {
		t.Fatalf("add exempt member: %v", err)
	}
	if !change.SCIMExempt || change.RoleChange != nil || mustOrgRole(t, s, org.ID, exempt) != "viewer" {
		t.Errorf("add exempt member: change = %+v, want no role change", change)
	}

	outsider := s.MustCreateUser(t, ctx, "scim-add-outsider@example.com", "Outsider", "", 0)
	change, err = s.AppStore.AddSCIMGroupMemberAndSetRole(ctx, org.ID, mapped, outsider.ID, "viewer")
	if err != nil {
		t.Fatalf("add outsider: %v", err)
	}
	if change.OrgMember {
		t.Errorf("add outsider: change = %+v, want not an org member", change)
	}
	members, err := s.ListSCIMGroupMembers(ctx, org.ID, mapped)
	if err != nil {
		t.Fatalf("ListSCIMGroupMembers: %v", err)
	}
	if len(members) != 2 {
		t.Errorf("mapped group members = %v, want the member and the exempt member", members)
	}

	change, err = s.AppStore.AddSCIMGroupMemberAndSetRole(ctx, org.ID, uuid.New(), member, "viewer")
	if err != nil {
		t.Fatalf("add to missing group: %v", err)
	}
	if change.GroupFound {
		t.Errorf("add to missing group: change = %+v, want group not found", change)
	}
}

// TestRemoveSCIMGroupMemberAndSetRole verifies that removing a user from a SCIM
// group that maps a role recomputes their role, also when the user was already
// removed (a retry after a request that stopped before recomputing), and that a
// removal from a group that maps no role leaves a role set by hand alone.
func TestRemoveSCIMGroupMemberAndSetRole(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	f := newSCIMRoleFixture(t, s, "admin")

	change, err := s.AppStore.RemoveSCIMGroupMemberAndSetRole(ctx, f.org, f.scimGroup, f.user, "viewer")
	if err != nil {
		t.Fatalf("remove: %v", err)
	}
	if change.RoleChange == nil || change.RoleChange.NewRole != "viewer" {
		t.Errorf("remove from mapped group: change = %+v, want admin to viewer", change)
	}

	// A retry: the row is already gone, and the role was set by hand since.
	if err := s.UpdateOrgMemberRole(ctx, f.org, f.user, "admin"); err != nil {
		t.Fatalf("UpdateOrgMemberRole: %v", err)
	}
	change, err = s.AppStore.RemoveSCIMGroupMemberAndSetRole(ctx, f.org, f.scimGroup, f.user, "viewer")
	if err != nil {
		t.Fatalf("remove again: %v", err)
	}
	if change.RoleChange == nil || change.RoleChange.NewRole != "viewer" {
		t.Errorf("retried removal: change = %+v, want admin to viewer", change)
	}

	unmapped := mustCreateSCIMGroup(t, s, f.org, "Unmapped")
	manual := mustCreateOrgMemberUser(t, s, f.org, "scim-remove-manual@example.com", "member")
	mustAddSCIMGroupMember(t, s, f.org, unmapped, manual)
	change, err = s.AppStore.RemoveSCIMGroupMemberAndSetRole(ctx, f.org, unmapped, manual, "viewer")
	if err != nil {
		t.Fatalf("remove from unmapped group: %v", err)
	}
	if change.RoleChange != nil || mustOrgRole(t, s, f.org, manual) != "member" {
		t.Errorf("remove from unmapped group changed the role: %+v", change.RoleChange)
	}
}

// TestUpdateSCIMGroupMappingAndSetRoles verifies that a role mapping change
// recomputes every member of the group and no one else, and that a change of
// only the notification group keeps the role mapping and recomputes no one.
func TestUpdateSCIMGroupMappingAndSetRoles(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "SCIMMappingOrg")
	scimGroup := mustCreateSCIMGroup(t, s, org.ID, "Platform")
	var members []uuid.UUID
	for _, email := range []string{"scim-map-1@example.com", "scim-map-2@example.com"} {
		id := mustCreateOrgMemberUser(t, s, org.ID, email, "viewer")
		mustAddSCIMGroupMember(t, s, org.ID, scimGroup, id)
		members = append(members, id)
	}
	outside := mustCreateOrgMemberUser(t, s, org.ID, "scim-map-outside@example.com", "viewer")

	adminRole := "admin"
	change, err := s.AppStore.UpdateSCIMGroupMappingAndSetRoles(ctx, org.ID, scimGroup,
		store.SCIMMappingUpdate{RoleSet: true, Role: &adminRole}, "viewer")
	if err != nil {
		t.Fatalf("set role mapping: %v", err)
	}
	if !change.GroupFound || len(change.Members) != 2 || len(change.RoleChanges) != 2 {
		t.Errorf("set role mapping: change = %+v, want both members recomputed", change)
	}
	for _, id := range members {
		if got := mustOrgRole(t, s, org.ID, id); got != "admin" {
			t.Errorf("member %s role = %q, want admin", id, got)
		}
	}
	if got := mustOrgRole(t, s, org.ID, outside); got != "viewer" {
		t.Errorf("member outside the group: role = %q, want viewer", got)
	}

	// A role set by hand since must survive a change of the notification group
	// only: that change recomputes no one.
	if err := s.UpdateOrgMemberRole(ctx, org.ID, members[0], "member"); err != nil {
		t.Fatalf("UpdateOrgMemberRole: %v", err)
	}
	notifGroup := s.MustCreateGroup(t, ctx, org.ID, "Alerts", "")
	change, err = s.AppStore.UpdateSCIMGroupMappingAndSetRoles(ctx, org.ID, scimGroup,
		store.SCIMMappingUpdate{GroupSet: true, GroupID: &notifGroup.ID}, "viewer")
	if err != nil {
		t.Fatalf("set notification group: %v", err)
	}
	if len(change.RoleChanges) != 0 || !change.NewRole.Valid || change.NewRole.String != "admin" ||
		!change.NewGroupID.Valid || change.NewGroupID.UUID != notifGroup.ID {
		t.Errorf("set notification group: change = %+v, want role mapping kept and no recomputation", change)
	}
	if got := mustOrgRole(t, s, org.ID, members[0]); got != "member" {
		t.Errorf("role set by hand after a notification-only change = %q, want member", got)
	}

	change, err = s.AppStore.UpdateSCIMGroupMappingAndSetRoles(ctx, org.ID, uuid.New(),
		store.SCIMMappingUpdate{RoleSet: true, Role: &adminRole}, "viewer")
	if err != nil {
		t.Fatalf("update missing group: %v", err)
	}
	if change.GroupFound {
		t.Errorf("update missing group: change = %+v, want group not found", change)
	}
}

// TestDeleteSCIMGroupAndSetRoles verifies that deleting a SCIM group recomputes
// the role of each of its members and removes the group.
func TestDeleteSCIMGroupAndSetRoles(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	f := newSCIMRoleFixture(t, s, "admin")

	changes, err := s.AppStore.DeleteSCIMGroupAndSetRoles(ctx, f.org, f.scimGroup, "viewer")
	if err != nil {
		t.Fatalf("DeleteSCIMGroupAndSetRoles: %v", err)
	}
	if len(changes) != 1 || changes[0].UserID != f.user || changes[0].NewRole != "viewer" {
		t.Errorf("changes = %+v, want the member set to viewer", changes)
	}
	group, err := s.GetSCIMGroup(ctx, f.org, f.scimGroup)
	if err != nil {
		t.Fatalf("GetSCIMGroup: %v", err)
	}
	if group != nil {
		t.Error("SCIM group still exists after delete")
	}
}

// TestSCIMMemberChange_WaitsForMappingChange verifies that a member removal
// waits for a mapping change of the same group in progress and then reads the
// new mapping. A removal that read the old mapping could skip the recomputation
// after the mapping change had already recomputed the group's members, leaving
// a role no mapping gives. The mapping change is held open in a superuser
// transaction that updates the group row.
func TestSCIMMemberChange_WaitsForMappingChange(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "SCIMWaitMappingOrg")
	scimGroup := mustCreateSCIMGroup(t, s, org.ID, "Becoming Admins")
	user := mustCreateOrgMemberUser(t, s, org.ID, "scim-wait-mapping@example.com", "admin")
	mustAddSCIMGroupMember(t, s, org.ID, scimGroup, user)

	mapping := mustBegin(t, s.DB())
	mustExec(t, mapping, `UPDATE scim_groups SET mapped_role = 'admin' WHERE id = $1`, scimGroup)

	finished := make(chan struct{})
	type result struct {
		change store.SCIMMemberChange
		err    error
	}
	done := make(chan result, 1)
	go func() {
		defer close(finished)
		change, err := s.AppStore.RemoveSCIMGroupMemberAndSetRole(ctx, org.ID, scimGroup, user, "viewer")
		done <- result{change, err}
	}()
	s.WaitForLockWait(t, ctx, "LockSCIMGroupForMemberChange", finished)
	mustCommit(t, mapping)
	<-finished
	r := <-done
	if r.err != nil {
		t.Fatalf("RemoveSCIMGroupMemberAndSetRole: %v", r.err)
	}
	if r.change.RoleChange == nil || r.change.RoleChange.NewRole != "viewer" {
		t.Errorf("change = %+v, want the role recomputed from the new mapping", r.change)
	}
}

// TestSCIMMappingChange_WaitsForMemberChange verifies that a mapping change
// waits for a member add or removal of the same group in progress, so it lists
// the members after the add or removal commits. The member change is held open
// in a superuser transaction that locks the group row FOR SHARE, as a member
// change does.
func TestSCIMMappingChange_WaitsForMemberChange(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "SCIMWaitMemberOrg")
	scimGroup := mustCreateSCIMGroup(t, s, org.ID, "Joining")
	user := mustCreateOrgMemberUser(t, s, org.ID, "scim-wait-member@example.com", "viewer")

	memberChange := mustBegin(t, s.DB())
	mustExec(t, memberChange, `SELECT 1 FROM scim_groups WHERE id = $1 FOR SHARE`, scimGroup)
	mustExec(t, memberChange, `INSERT INTO scim_group_members (scim_group_id, user_id, org_id) VALUES ($1, $2, $3)`,
		scimGroup, user, org.ID)

	finished := make(chan struct{})
	type result struct {
		change store.SCIMMappingChange
		err    error
	}
	done := make(chan result, 1)
	adminRole := "admin"
	go func() {
		defer close(finished)
		change, err := s.AppStore.UpdateSCIMGroupMappingAndSetRoles(ctx, org.ID, scimGroup,
			store.SCIMMappingUpdate{RoleSet: true, Role: &adminRole}, "viewer")
		done <- result{change, err}
	}()
	s.WaitForLockWait(t, ctx, "LockSCIMGroupForUpdate", finished)
	mustCommit(t, memberChange)
	<-finished
	r := <-done
	if r.err != nil {
		t.Fatalf("UpdateSCIMGroupMappingAndSetRoles: %v", r.err)
	}
	if got := mustOrgRole(t, s, org.ID, user); got != "admin" {
		t.Errorf("added member role = %q, want admin", got)
	}
}

// TestSCIMMemberChange_WaitsForMembershipRemoval verifies that a SCIM group add
// which runs while the user is being removed from the org and re-added waits for
// that, then acts on nothing: the membership it would have locked is gone, and
// the new one is not visible to it. The removal and re-add are held open in one
// superuser transaction.
func TestSCIMMemberChange_WaitsForMembershipRemoval(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	f := newSCIMRoleFixture(t, s, "viewer")
	other := mustCreateSCIMGroup(t, s, f.org, "Other Admins")
	adminRole := "admin"
	if err := s.UpdateSCIMGroupMapping(ctx, f.org, other, &adminRole, nil); err != nil {
		t.Fatalf("UpdateSCIMGroupMapping: %v", err)
	}

	rejoin := mustBegin(t, s.DB())
	mustExec(t, rejoin, `DELETE FROM org_members WHERE org_id = $1 AND user_id = $2`, f.org, f.user)
	mustExec(t, rejoin, `DELETE FROM scim_group_members WHERE org_id = $1 AND user_id = $2`, f.org, f.user)
	mustExec(t, rejoin, `INSERT INTO org_members (org_id, user_id, role) VALUES ($1, $2, 'viewer')`, f.org, f.user)

	finished := make(chan struct{})
	type result struct {
		change store.SCIMMemberChange
		err    error
	}
	done := make(chan result, 1)
	go func() {
		defer close(finished)
		change, err := s.AppStore.AddSCIMGroupMemberAndSetRole(ctx, f.org, other, f.user, "member")
		done <- result{change, err}
	}()
	s.WaitForLockWait(t, ctx, "GetOrgMemberForSCIMRole", finished)
	mustCommit(t, rejoin)
	<-finished
	r := <-done
	if r.err != nil {
		t.Fatalf("AddSCIMGroupMemberAndSetRole: %v", r.err)
	}
	if r.change.OrgMember || r.change.RoleChange != nil {
		t.Errorf("change = %+v, want nothing done", r.change)
	}
	if got := mustOrgRole(t, s, f.org, f.user); got != "viewer" {
		t.Errorf("rejoined role = %q, want viewer", got)
	}
}

// TestDeleteSCIMGroupAndSetRoles_WaitsForAddInProgress verifies that a SCIM group
// delete which starts while a member is being added to the group waits for the
// add and recomputes that member too. The add is held open in a superuser
// transaction; its insert locks the group row, as an add's foreign key check does.
func TestDeleteSCIMGroupAndSetRoles_WaitsForAddInProgress(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	f := newSCIMRoleFixture(t, s, "admin")
	added := mustCreateOrgMemberUser(t, s, f.org, "scim-late-add@example.com", "admin")

	add := mustBegin(t, s.DB())
	mustExec(t, add, `INSERT INTO scim_group_members (scim_group_id, user_id, org_id) VALUES ($1, $2, $3)`,
		f.scimGroup, added, f.org)

	finished := make(chan struct{})
	type result struct {
		changes []store.SCIMRoleChange
		err     error
	}
	done := make(chan result, 1)
	go func() {
		defer close(finished)
		changes, err := s.AppStore.DeleteSCIMGroupAndSetRoles(ctx, f.org, f.scimGroup, "viewer")
		done <- result{changes, err}
	}()
	s.WaitForLockWait(t, ctx, "LockSCIMGroupForUpdate", finished)
	mustCommit(t, add)
	<-finished
	r := <-done
	if r.err != nil {
		t.Fatalf("DeleteSCIMGroupAndSetRoles: %v", r.err)
	}
	for _, id := range []uuid.UUID{f.user, added} {
		if got := mustOrgRole(t, s, f.org, id); got != "viewer" {
			t.Errorf("member %s role = %q, want viewer", id, got)
		}
	}
}

// TestRemoveSCIMGroupMemberAndSetRole_NonMemberChangesNothing verifies that a
// SCIM group removal of a user who is not a member of the org changes nothing.
// Removing the user from the org already removed their SCIM group rows. A row
// present now was written for a later membership that the removal did not lock,
// so deleting it could take a rejoined user out of a group they were just added
// to. The row is written by the superuser to stand in for that later add.
func TestRemoveSCIMGroupMemberAndSetRole_NonMemberChangesNothing(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "SCIMRemoveNonMemberOrg")
	scimGroup := mustCreateSCIMGroup(t, s, org.ID, "Late Group")
	user := s.MustCreateUser(t, ctx, "scim-remove-nonmember@example.com", "NonMember", "", 0)
	if _, err := s.DB().ExecContext(ctx,
		`INSERT INTO scim_group_members (scim_group_id, user_id, org_id) VALUES ($1, $2, $3)`,
		scimGroup, user.ID, org.ID); err != nil {
		t.Fatalf("insert SCIM group row: %v", err)
	}

	change, err := s.AppStore.RemoveSCIMGroupMemberAndSetRole(ctx, org.ID, scimGroup, user.ID, "viewer")
	if err != nil {
		t.Fatalf("RemoveSCIMGroupMemberAndSetRole: %v", err)
	}
	if change.OrgMember || change.RoleChange != nil {
		t.Errorf("change = %+v, want nothing done", change)
	}
	members, err := s.ListSCIMGroupMembers(ctx, org.ID, scimGroup)
	if err != nil {
		t.Fatalf("ListSCIMGroupMembers: %v", err)
	}
	if len(members) != 1 {
		t.Errorf("SCIM group members = %v, want the row left in place", members)
	}
}

// TestUpdateSCIMGroupMappingAndSetRoles_OneTransaction verifies that a mapping
// change and the role changes it makes become visible together. While the
// change waits to lock its second member, another connection must see neither
// the new mapping nor the first member's new role; after it commits, all of
// them. The second member's row is locked by a superuser transaction.
func TestUpdateSCIMGroupMappingAndSetRoles_OneTransaction(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "SCIMMappingTxOrg")
	scimGroup := mustCreateSCIMGroup(t, s, org.ID, "Atomic")
	first := mustCreateOrgMemberUser(t, s, org.ID, "scim-atomic-a@example.com", "viewer")
	second := mustCreateOrgMemberUser(t, s, org.ID, "scim-atomic-b@example.com", "viewer")
	if second.String() < first.String() {
		first, second = second, first
	}
	mustAddSCIMGroupMember(t, s, org.ID, scimGroup, first)
	mustAddSCIMGroupMember(t, s, org.ID, scimGroup, second)

	hold := mustBegin(t, s.DB())
	mustExec(t, hold, `SELECT 1 FROM org_members WHERE org_id = $1 AND user_id = $2 FOR SHARE`, org.ID, second)

	finished := make(chan struct{})
	updateErr := make(chan error, 1)
	adminRole := "admin"
	go func() {
		defer close(finished)
		_, err := s.AppStore.UpdateSCIMGroupMappingAndSetRoles(ctx, org.ID, scimGroup,
			store.SCIMMappingUpdate{RoleSet: true, Role: &adminRole}, "viewer")
		updateErr <- err
	}()
	s.WaitForLockWait(t, ctx, "GetOrgMemberForSCIMRole", finished)

	group, err := s.GetSCIMGroup(ctx, org.ID, scimGroup)
	if err != nil || group == nil {
		t.Fatalf("GetSCIMGroup: %v", err)
	}
	if group.MappedRole.Valid {
		t.Errorf("mapping visible before commit: %q", group.MappedRole.String)
	}
	if got := mustOrgRole(t, s, org.ID, first); got != "viewer" {
		t.Errorf("first member's role visible before commit: %q", got)
	}

	mustCommit(t, hold)
	<-finished
	if err := <-updateErr; err != nil {
		t.Fatalf("UpdateSCIMGroupMappingAndSetRoles: %v", err)
	}
	for _, id := range []uuid.UUID{first, second} {
		if got := mustOrgRole(t, s, org.ID, id); got != "admin" {
			t.Errorf("member %s role = %q, want admin", id, got)
		}
	}
}

// replaceMembershipWhilePaused runs op, which must lock the members of the SCIM
// group in user ID order, and pauses it at the first member: a superuser
// transaction holds that member's row. While op waits, the second member's
// membership is replaced (removed and added again as member, with no SCIM
// groups) the way an org member removal that did not see the group would leave
// it. It returns the second member's ID.
func replaceMembershipWhilePaused(t *testing.T, s *testutil.TestDB, orgID, scimGroupID uuid.UUID, op func()) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	a := mustCreateOrgMemberUser(t, s, orgID, "scim-replaced-a@example.com", "admin")
	b := mustCreateOrgMemberUser(t, s, orgID, "scim-replaced-b@example.com", "admin")
	first, second := a, b
	if second.String() < first.String() {
		first, second = second, first
	}
	mustAddSCIMGroupMember(t, s, orgID, scimGroupID, first)
	mustAddSCIMGroupMember(t, s, orgID, scimGroupID, second)

	hold := mustBegin(t, s.DB())
	mustExec(t, hold, `SELECT 1 FROM org_members WHERE org_id = $1 AND user_id = $2 FOR SHARE`, orgID, first)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		op()
	}()
	s.WaitForLockWait(t, ctx, "GetOrgMemberForSCIMRole", finished)

	replace := mustBegin(t, s.DB())
	mustExec(t, replace, `DELETE FROM scim_group_members WHERE org_id = $1 AND user_id = $2`, orgID, second)
	mustExec(t, replace, `DELETE FROM org_members WHERE org_id = $1 AND user_id = $2`, orgID, second)
	mustCommit(t, replace)
	replaced := mustBegin(t, s.DB())
	mustExec(t, replaced, `INSERT INTO org_members (org_id, user_id, role) VALUES ($1, $2, 'member')`, orgID, second)
	mustCommit(t, replaced)

	mustCommit(t, hold)
	<-finished
	return second
}

// TestUpdateSCIMGroupMappingAndSetRoles_SkipsReplacedMembership verifies that a
// mapping change recomputes only the memberships it listed. If a listed member's
// membership is replaced while the change runs (the user left the org and
// rejoined), the new membership keeps its role.
func TestUpdateSCIMGroupMappingAndSetRoles_SkipsReplacedMembership(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	f := newSCIMRoleFixture(t, s, "admin")

	updateErr := make(chan error, 1)
	second := replaceMembershipWhilePaused(t, s, f.org, f.scimGroup, func() {
		_, err := s.AppStore.UpdateSCIMGroupMappingAndSetRoles(ctx, f.org, f.scimGroup,
			store.SCIMMappingUpdate{RoleSet: true}, "viewer")
		updateErr <- err
	})
	if err := <-updateErr; err != nil {
		t.Fatalf("UpdateSCIMGroupMappingAndSetRoles: %v", err)
	}
	if got := mustOrgRole(t, s, f.org, second); got != "member" {
		t.Errorf("replaced membership role = %q, want member (unchanged)", got)
	}
}

// TestDeleteSCIMGroupAndSetRoles_SkipsReplacedMembership verifies that a SCIM
// group delete recomputes only the memberships it listed, as the mapping change
// does.
func TestDeleteSCIMGroupAndSetRoles_SkipsReplacedMembership(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	f := newSCIMRoleFixture(t, s, "admin")

	deleteErr := make(chan error, 1)
	second := replaceMembershipWhilePaused(t, s, f.org, f.scimGroup, func() {
		_, err := s.AppStore.DeleteSCIMGroupAndSetRoles(ctx, f.org, f.scimGroup, "viewer")
		deleteErr <- err
	})
	if err := <-deleteErr; err != nil {
		t.Fatalf("DeleteSCIMGroupAndSetRoles: %v", err)
	}
	if got := mustOrgRole(t, s, f.org, second); got != "member" {
		t.Errorf("replaced membership role = %q, want member (unchanged)", got)
	}
}

// TestEndSCIMExemption verifies that ending a member's exemption gives them the highest
// role their SCIM groups map, in the transaction that clears the flag, and leaves the role
// of an owner and of a member whose groups map none.
func TestEndSCIMExemption(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := testutil.NewTestDB(t)
	viewer, admin := "viewer", "admin"
	for _, tc := range []struct {
		name, role string
		mapped     []*string
		want       string
	}{
		{"the highest mapped role", "member", []*string{&viewer, &admin}, "admin"},
		{"a lower mapped role", "admin", []*string{&viewer, nil}, "viewer"},
		{"a mapped role they have", "viewer", []*string{&viewer}, "viewer"},
		{"no mapped role", "admin", []*string{nil}, "admin"},
		{"no SCIM group", "member", nil, "member"},
		{"an owner", "owner", []*string{&viewer}, "owner"},
	} {
		org := s.MustCreateOrg(t, ctx, tc.name)
		user := mustCreateOrgMemberUser(t, s, org.ID, strings.ReplaceAll(tc.name, " ", "-")+"@example.com", tc.role)
		for i, role := range tc.mapped {
			group := mustCreateSCIMGroup(t, s, org.ID, fmt.Sprintf("group %d", i))
			if err := s.UpdateSCIMGroupMapping(ctx, org.ID, group, role, nil); err != nil {
				t.Fatalf("UpdateSCIMGroupMapping: %v", err)
			}
			mustAddSCIMGroupMember(t, s, org.ID, group, user)
		}
		if err := s.UpdateOrgMemberSCIMExempt(ctx, org.ID, user, true); err != nil {
			t.Fatalf("UpdateOrgMemberSCIMExempt: %v", err)
		}

		change, err := s.AppStore.EndSCIMExemption(ctx, org.ID, user)
		if err != nil {
			t.Fatalf("%s: EndSCIMExemption: %v", tc.name, err)
		}
		if tc.role == tc.want && change != nil {
			t.Errorf("%s: change = %+v, want none", tc.name, change)
		}
		if tc.role != tc.want && (change == nil || *change != store.SCIMRoleChange{UserID: user, OldRole: tc.role, NewRole: tc.want}) {
			t.Errorf("%s: change = %+v, want %s to %s", tc.name, change, tc.role, tc.want)
		}
		member, err := s.GetOrgMemberFull(ctx, org.ID, user)
		if err != nil || member == nil {
			t.Fatalf("GetOrgMemberFull = %+v, %v", member, err)
		}
		if member.Role != tc.want || member.ScimExempt {
			t.Errorf("%s: member has role %s, exempt %v; want %s and not exempt", tc.name, member.Role, member.ScimExempt, tc.want)
		}
	}
}

// TestEndSCIMExemption_NotificationGroups verifies that ending a member's exemption brings their
// groups in line with their SCIM groups: a mapped group is joined, one that only other SCIM
// groups map is left, and what an admin did by hand or no SCIM group maps stays as it is.
func TestEndSCIMExemption_NotificationGroups(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := testutil.NewTestDB(t)
	org := s.MustCreateOrg(t, ctx, "notification groups")
	user := mustCreateOrgMemberUser(t, s, org.ID, "exempt@example.com", "member")
	other := mustCreateOrgMemberUser(t, s, org.ID, "other@example.com", "member")

	// Each case is a group of its own, mapped by SCIM groups that have the user or not.
	type membership struct{ member, scimManaged bool }
	none, byHand, bySCIM := membership{}, membership{true, false}, membership{true, true}
	cases := map[string]struct {
		mappedBy []bool // a SCIM group each: whether the user is in it
		before   membership
		deleted  bool
		want     membership
	}{
		"joined while exempt":                {[]bool{true}, none, false, bySCIM},
		"joined through two SCIM groups":     {[]bool{true, true}, none, false, bySCIM},
		"left while exempt":                  {[]bool{false}, bySCIM, false, none},
		"left one of two SCIM groups":        {[]bool{false, true}, bySCIM, false, bySCIM},
		"added by hand, in the SCIM group":   {[]bool{true}, byHand, false, byHand},
		"added by hand, not in it":           {[]bool{false}, byHand, false, byHand},
		"its SCIM group is gone":             {nil, bySCIM, false, bySCIM},
		"in no SCIM group and not in it":     {[]bool{false}, none, false, none},
		"deleted group mapped by SCIM group": {[]bool{true}, none, true, none},
	}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := s.DB().ExecContext(ctx, query, args...); err != nil {
			t.Fatalf("exec %q: %v", query, err)
		}
	}
	groups := map[string]uuid.UUID{}
	for name, tc := range cases {
		group := s.MustCreateGroup(t, ctx, org.ID, name, "").ID
		groups[name] = group
		if tc.before.member {
			exec(`INSERT INTO group_members (org_id, group_id, user_id, scim_managed) VALUES ($1, $2, $3, $4)`,
				org.ID, group, user, tc.before.scimManaged)
		}
		// Another member's memberships are not the exempt member's.
		exec(`INSERT INTO group_members (org_id, group_id, user_id, scim_managed) VALUES ($1, $2, $3, true)`, org.ID, group, other)
		for i, isMember := range tc.mappedBy {
			scimGroup := mustCreateSCIMGroup(t, s, org.ID, fmt.Sprintf("%s %d", name, i))
			if err := s.UpdateSCIMGroupMapping(ctx, org.ID, scimGroup, nil, &group); err != nil {
				t.Fatalf("UpdateSCIMGroupMapping: %v", err)
			}
			mustAddSCIMGroupMember(t, s, org.ID, scimGroup, other)
			if isMember {
				mustAddSCIMGroupMember(t, s, org.ID, scimGroup, user)
			}
		}
		if tc.deleted {
			exec(`UPDATE groups SET deleted_at = now() WHERE id = $1`, group)
		}
	}
	if err := s.UpdateOrgMemberSCIMExempt(ctx, org.ID, user, true); err != nil {
		t.Fatalf("UpdateOrgMemberSCIMExempt: %v", err)
	}

	if _, err := s.AppStore.EndSCIMExemption(ctx, org.ID, user); err != nil {
		t.Fatalf("EndSCIMExemption: %v", err)
	}
	for name, tc := range cases {
		members, err := s.ListGroupMembers(ctx, org.ID, groups[name])
		if err != nil {
			t.Fatalf("ListGroupMembers: %v", err)
		}
		var got membership
		others := 0
		for _, m := range members {
			if m.UserID == user {
				got = membership{true, m.ScimManaged}
			} else {
				others++
			}
		}
		if got != tc.want || others != 1 {
			t.Errorf("%s: membership %+v and %d other members, want %+v and 1", name, got, others, tc.want)
		}
	}
}

// TestEndSCIMExemption_WaitsForGroupMapping verifies that the member joins the group of a
// mapping change in progress, not the one it replaces.
func TestEndSCIMExemption_WaitsForGroupMapping(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := testutil.NewTestDB(t)
	f := newSCIMRoleFixture(t, s, "viewer")
	replaced := s.MustCreateGroup(t, ctx, f.org, "replaced", "").ID
	wanted := s.MustCreateGroup(t, ctx, f.org, "wanted", "").ID
	if err := s.UpdateSCIMGroupMapping(ctx, f.org, f.scimGroup, nil, &replaced); err != nil {
		t.Fatalf("UpdateSCIMGroupMapping: %v", err)
	}
	if err := s.UpdateOrgMemberSCIMExempt(ctx, f.org, f.user, true); err != nil {
		t.Fatalf("UpdateOrgMemberSCIMExempt: %v", err)
	}
	mapping := mustBegin(t, s.DB())
	mustExec(t, mapping, `SELECT 1 FROM scim_groups WHERE id = $1 FOR UPDATE`, f.scimGroup) // LockSCIMGroupForUpdate
	mustExec(t, mapping, `UPDATE scim_groups SET mapped_group_id = $2 WHERE id = $1`, f.scimGroup, wanted)

	finished := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		defer close(finished)
		_, err := s.AppStore.EndSCIMExemption(ctx, f.org, f.user)
		done <- err
	}()
	s.WaitForLockWait(t, ctx, "LockUserSCIMGroups", finished)
	mustCommit(t, mapping)
	<-finished
	if err := <-done; err != nil {
		t.Fatalf("EndSCIMExemption: %v", err)
	}
	for group, want := range map[uuid.UUID]int{replaced: 0, wanted: 1} {
		members, err := s.ListGroupMembers(ctx, f.org, group)
		if err != nil || len(members) != want {
			t.Errorf("group %s has members %v (%v), want %d", group, members, err, want)
		}
	}
}

// TestEndSCIMExemption_WaitsForMappingChange verifies that the role comes from the mapping
// as a mapping change in progress commits it: that change skipped the member, who was exempt.
func TestEndSCIMExemption_WaitsForMappingChange(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := testutil.NewTestDB(t)
	f := newSCIMRoleFixture(t, s, "viewer")
	if err := s.UpdateOrgMemberSCIMExempt(ctx, f.org, f.user, true); err != nil {
		t.Fatalf("UpdateOrgMemberSCIMExempt: %v", err)
	}
	mapping := mustBegin(t, s.DB())
	mustExec(t, mapping, `UPDATE scim_groups SET mapped_role = 'member' WHERE id = $1`, f.scimGroup)
	mustExec(t, mapping, `SELECT 1 FROM org_members WHERE org_id = $1 AND user_id = $2 FOR NO KEY UPDATE`, f.org, f.user)

	finished := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		defer close(finished)
		_, err := s.AppStore.EndSCIMExemption(ctx, f.org, f.user)
		done <- err
	}()
	s.WaitForLockWait(t, ctx, "GetOrgMemberForSCIMRole", finished)
	mustCommit(t, mapping)
	<-finished
	if err := <-done; err != nil {
		t.Fatalf("EndSCIMExemption: %v", err)
	}
	if got := mustOrgRole(t, s, f.org, f.user); got != "member" {
		t.Errorf("role = %q, want member, the role the change mapped", got)
	}
}
