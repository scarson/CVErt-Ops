// ABOUTME: Integration tests for RecomputeSCIMRole: role rules and the acting SCIM group check.
// ABOUTME: Covers a member removed and re-added while a SCIM request still acts on them.
package store_test

import (
	"context"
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

// TestRecomputeSCIMRole_ActingGroupMember verifies that a recomputation acting for
// a SCIM group the user is in sets the mapped role and reports the change.
func TestRecomputeSCIMRole_ActingGroupMember(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	f := newSCIMRoleFixture(t, s, "viewer")

	change, err := s.AppStore.RecomputeSCIMRole(ctx, f.org, f.user, "member", uuid.NullUUID{UUID: f.scimGroup, Valid: true})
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

// TestRecomputeSCIMRole_SkipsRejoinedMember verifies that a recomputation acting
// for a SCIM group leaves alone a user who is no longer in that group. A SCIM
// group mapping PATCH lists the group's members, then recomputes each one. If a
// listed user is removed from the org and rejoins in between, the removal took
// them out of the SCIM group, and their new role must not be replaced by the
// SCIM default role.
func TestRecomputeSCIMRole_SkipsRejoinedMember(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	f := newSCIMRoleFixture(t, s, "viewer")

	if err := s.RemoveOrgMember(ctx, f.org, f.user); err != nil {
		t.Fatalf("RemoveOrgMember: %v", err)
	}
	if err := s.CreateOrgMember(ctx, f.org, f.user, "viewer"); err != nil {
		t.Fatalf("CreateOrgMember (rejoin): %v", err)
	}

	change, err := s.AppStore.RecomputeSCIMRole(ctx, f.org, f.user, "member", uuid.NullUUID{UUID: f.scimGroup, Valid: true})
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

	rejoin := mustBegin(t, s.DB())
	mustExec(t, rejoin, `DELETE FROM org_members WHERE org_id = $1 AND user_id = $2`, f.org, f.user)
	mustExec(t, rejoin, `DELETE FROM scim_group_members WHERE org_id = $1 AND user_id = $2`, f.org, f.user)
	mustExec(t, rejoin, `INSERT INTO org_members (org_id, user_id, role) VALUES ($1, $2, 'viewer')`, f.org, f.user)

	finished := make(chan struct{})
	type result struct {
		change *store.SCIMRoleChange
		err    error
	}
	done := make(chan result, 1)
	go func() {
		defer close(finished)
		change, err := s.AppStore.RecomputeSCIMRole(ctx, f.org, f.user, "member", uuid.NullUUID{UUID: f.scimGroup, Valid: true})
		done <- result{change, err}
	}()
	s.WaitForLockWait(t, ctx, "GetOrgMemberForSCIMRole", finished)
	mustCommit(t, rejoin)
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
