// ABOUTME: Integration tests for the SCIM user store methods: account ownership, externalId links and lock waits.
// ABOUTME: Runs them as the application role, so row-level security and grants apply.
package store_test

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

const testSCIMProvider = "scim:00000000-0000-0000-0000-000000000001"

func mustCreateSCIMUser(t *testing.T, s *testutil.TestDB, orgID uuid.UUID, externalID, userName string) uuid.UUID {
	t.Helper()
	result, err := s.AppStore.CreateSCIMUser(context.Background(), orgID, testSCIMProvider, externalID, userName, "SCIM User", "viewer", true)
	if err != nil {
		t.Fatalf("CreateSCIMUser: %v", err)
	}
	if result.ExternalID != externalID || result.Member.Email != userName || result.Member.Role != "viewer" {
		t.Fatalf("CreateSCIMUser result = %+v, want the values given", result)
	}
	return result.Member.UserID
}

// TestUpdateSCIMUser_OtherOrgMembershipUnderRLS verifies that the ownership check
// sees memberships of other orgs, which row-level security hides from an org's
// own context.
func TestUpdateSCIMUser_OtherOrgMembershipUnderRLS(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "SCIMOwnOrg")
	other := s.MustCreateOrg(t, ctx, "SCIMOtherOrg")
	userID := mustCreateSCIMUser(t, s, org.ID, "e1", "own@example.com")
	name := "Changed"

	result, err := s.AppStore.UpdateSCIMUser(ctx, org.ID, testSCIMProvider, userID, store.SCIMUserUpdate{DisplayName: &name})
	if err != nil || result.Member.DisplayName != name {
		t.Fatalf("update of a managed account = %+v, %v; want it changed", result, err)
	}

	s.MustCreateOrgMember(t, ctx, other.ID, userID, "viewer")
	if err := s.DeactivateOrgMember(ctx, other.ID, userID); err != nil {
		t.Fatalf("DeactivateOrgMember: %v", err)
	}
	name = "Again"
	if _, err := s.AppStore.UpdateSCIMUser(ctx, org.ID, testSCIMProvider, userID, store.SCIMUserUpdate{DisplayName: &name}); !errors.Is(err, store.ErrSCIMAccountNotManaged) {
		t.Errorf("update with a deactivated membership elsewhere: error = %v, want ErrSCIMAccountNotManaged", err)
	}
}

// TestUpdateSCIMUser_WaitsForOwnershipChange verifies that a join of another org,
// an identity link, a password change, a grant of site admin rights and a disable in
// progress are waited for and then decide the ownership check. Each is held open in a
// superuser transaction.
func TestUpdateSCIMUser_WaitsForOwnershipChange(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "SCIMWaitOrg")
	other := s.MustCreateOrg(t, ctx, "SCIMWaitOtherOrg")

	for _, tc := range []struct {
		name string
		take func(t *testing.T, tx *sql.Tx, userID uuid.UUID)
	}{
		{"join", func(t *testing.T, tx *sql.Tx, userID uuid.UUID) {
			t.Helper()
			mustExec(t, tx, `INSERT INTO org_members (org_id, user_id, role) VALUES ($1, $2, 'viewer')`, other.ID, userID)
		}},
		{"identity", func(t *testing.T, tx *sql.Tx, userID uuid.UUID) {
			t.Helper()
			mustExec(t, tx, `INSERT INTO user_identities (user_id, provider, provider_user_id, email) VALUES ($1, 'github', 'gh-1', 'x@example.com')`, userID)
		}},
		{"password", func(t *testing.T, tx *sql.Tx, userID uuid.UUID) {
			t.Helper()
			mustExec(t, tx, `UPDATE users SET password_hash = 'hash' WHERE id = $1`, userID)
		}},
		{"site-admin", func(t *testing.T, tx *sql.Tx, userID uuid.UUID) {
			t.Helper()
			mustExec(t, tx, `UPDATE users SET is_site_admin = true WHERE id = $1`, userID)
		}},
		{"disable", func(t *testing.T, tx *sql.Tx, userID uuid.UUID) {
			t.Helper()
			mustExec(t, tx, `UPDATE users SET disabled_at = now() WHERE id = $1`, userID)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			email := "wait-" + tc.name + "@example.com"
			userID := mustCreateSCIMUser(t, s, org.ID, tc.name, email)
			change := mustBegin(t, s.DB())
			tc.take(t, change, userID)

			finished := make(chan struct{})
			done := make(chan error, 1)
			renamed := "renamed-" + email
			go func() {
				defer close(finished)
				_, err := s.AppStore.UpdateSCIMUser(ctx, org.ID, testSCIMProvider, userID, store.SCIMUserUpdate{UserName: &renamed})
				done <- err
			}()
			s.WaitForLockWait(t, ctx, "LockAccountForSCIMUser", finished)
			mustCommit(t, change)
			<-finished
			if err := <-done; !errors.Is(err, store.ErrSCIMAccountNotManaged) {
				t.Errorf("error = %v, want ErrSCIMAccountNotManaged", err)
			}
			account, err := s.GetUserByID(ctx, userID)
			if err != nil || account == nil {
				t.Fatalf("GetUserByID: %v, %v", account, err)
			}
			if account.Email != email {
				t.Errorf("email = %q, want %q", account.Email, email)
			}
		})
	}
}

// TestUpdateSCIMUser_OwnershipChangeWaits verifies the other order: a change that
// makes the account unmanaged waits for a SCIM update that has passed its ownership
// check, and then succeeds. The update is held at the unique index on emails by an
// uncommitted account that has the email.
func TestUpdateSCIMUser_OwnershipChangeWaits(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "SCIMFirstOrg")
	other := newInvitationFixture(t, s, time.Now().Add(time.Hour))

	for _, tc := range []struct {
		name, waitsIn string
		change        func(userID uuid.UUID) error
	}{
		{"invitation", "CreateOrgMember", func(userID uuid.UUID) error { return other.accept(ctx, s, userID) }},
		{"identity", "UpsertUserIdentity", func(userID uuid.UUID) error {
			return s.AppStore.UpsertUserIdentity(ctx, userID, "github", "gh-1", "x@example.com")
		}},
		{"password", "UpdatePasswordHash", func(userID uuid.UUID) error {
			_, err := s.AppStore.UpdatePasswordHash(ctx, userID, 1, "hash", 1)
			return err
		}},
		{"site-admin", "SetFirstSiteAdmin", func(userID uuid.UUID) error {
			return s.AppStore.SetFirstSiteAdmin(ctx, userID)
		}},
		{"disable", "AdminDisableUser", func(userID uuid.UUID) error {
			_, err := s.AppStore.AdminDisableUser(ctx, userID)
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			userID := mustCreateSCIMUser(t, s, org.ID, tc.name, "first-"+tc.name+"@example.com")
			renamed := "second-" + tc.name + "@example.com"
			holder := mustBegin(t, s.DB())
			mustExec(t, holder, `INSERT INTO users (email, display_name) VALUES ($1, 'Holder')`, renamed)

			updated, changed := make(chan error, 1), make(chan error, 1)
			updateDone, changeDone := make(chan struct{}), make(chan struct{})
			go func() {
				defer close(updateDone)
				_, err := s.AppStore.UpdateSCIMUser(ctx, org.ID, testSCIMProvider, userID, store.SCIMUserUpdate{UserName: &renamed})
				updated <- err
			}()
			s.WaitForLockWait(t, ctx, "UpdateUserProfile", updateDone)
			go func() {
				defer close(changeDone)
				changed <- tc.change(userID)
			}()
			s.WaitForLockWait(t, ctx, tc.waitsIn, changeDone)
			if err := holder.Rollback(); err != nil {
				t.Fatalf("release the email: %v", err)
			}
			if err := <-updated; err != nil {
				t.Errorf("UpdateSCIMUser: %v", err)
			}
			if err := <-changed; err != nil {
				t.Errorf("%s: %v", tc.name, err)
			}
			account, err := s.GetUserByID(ctx, userID)
			if err != nil || account == nil {
				t.Fatalf("GetUserByID: %v, %v", account, err)
			}
			if account.Email != renamed {
				t.Errorf("email = %q, want %q", account.Email, renamed)
			}
		})
	}
}

// TestUpdateSCIMUser_DeactivationWithEmailTakenMeanwhile verifies that a
// deactivation is applied without its email change when another account takes the
// email while the update runs, which the unique index on emails reports.
func TestUpdateSCIMUser_DeactivationWithEmailTakenMeanwhile(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "SCIMLeaverOrg")
	userID := mustCreateSCIMUser(t, s, org.ID, "e1", "leaver@example.com")
	taken, externalID, inactive := "taken@example.com", "e2", false
	holder := mustBegin(t, s.DB())
	mustExec(t, holder, `INSERT INTO users (email, display_name) VALUES ($1, 'Holder')`, taken)

	type outcome struct {
		result *store.SCIMUserResult
		err    error
	}
	finished := make(chan struct{})
	done := make(chan outcome, 1)
	go func() {
		defer close(finished)
		result, err := s.AppStore.UpdateSCIMUser(ctx, org.ID, testSCIMProvider, userID,
			store.SCIMUserUpdate{UserName: &taken, ExternalID: &externalID, Active: &inactive})
		done <- outcome{result, err}
	}()
	s.WaitForLockWait(t, ctx, "UpdateUserProfile", finished)
	mustCommit(t, holder)
	got := <-done
	if got.err != nil || got.result == nil {
		t.Fatalf("UpdateSCIMUser = %+v, %v; want the member", got.result, got.err)
	}
	if !got.result.Deactivated || !got.result.Member.DeactivatedAt.Valid ||
		got.result.Member.Email != "leaver@example.com" || got.result.ExternalID != externalID {
		t.Errorf("result = %+v, want the member deactivated with the email unchanged and the externalId set", got.result)
	}
	if len(got.result.Refused) != 1 || !errors.Is(got.result.Refused[0], store.ErrSCIMUserNameTaken) {
		t.Errorf("refused = %v, want ErrSCIMUserNameTaken", got.result.Refused)
	}
}

// TestUpdateSCIMUser_NotMember verifies that a user of another org is not found
// and not changed.
func TestUpdateSCIMUser_NotMember(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "SCIMAskingOrg")
	other := s.MustCreateOrg(t, ctx, "SCIMHoldingOrg")
	userID := mustCreateSCIMUser(t, s, other.ID, "e1", "elsewhere@example.com")
	name, inactive := "Changed", false

	result, err := s.AppStore.UpdateSCIMUser(ctx, org.ID, testSCIMProvider, userID, store.SCIMUserUpdate{DisplayName: &name, Active: &inactive})
	if err != nil || result != nil {
		t.Fatalf("UpdateSCIMUser = %+v, %v; want nil, nil", result, err)
	}
	member, err := s.GetOrgMemberFull(ctx, other.ID, userID)
	if err != nil || member == nil {
		t.Fatalf("GetOrgMemberFull: %v, %v", member, err)
	}
	if member.DisplayName != "SCIM User" || member.DeactivatedAt.Valid {
		t.Errorf("member = %+v, want it unchanged", member)
	}
}

// TestUpdateSCIMUser_ExemptMember verifies that a SCIM-exempt member is returned unchanged.
func TestUpdateSCIMUser_ExemptMember(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "SCIMExemptOrg")
	userID := mustCreateSCIMUser(t, s, org.ID, "e1", "exempt@example.com")
	if err := s.UpdateOrgMemberSCIMExempt(ctx, org.ID, userID, true); err != nil {
		t.Fatalf("UpdateOrgMemberSCIMExempt: %v", err)
	}
	name, externalID, inactive := "Changed", "e2", false
	result, err := s.AppStore.UpdateSCIMUser(ctx, org.ID, testSCIMProvider, userID,
		store.SCIMUserUpdate{DisplayName: &name, ExternalID: &externalID, Active: &inactive})
	if err != nil {
		t.Fatalf("UpdateSCIMUser: %v", err)
	}
	if result.Member.DisplayName != "SCIM User" || result.ExternalID != "e1" || result.Member.DeactivatedAt.Valid || result.Deactivated {
		t.Errorf("result = %+v, want the member unchanged", result)
	}
}

// TestCreateSCIMUser_AllOrNothing verifies that a refused create leaves no
// account behind, and that an email that exists in another letter case is taken.
func TestCreateSCIMUser_AllOrNothing(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "SCIMCreateOrg")
	mustCreateSCIMUser(t, s, org.ID, "taken", "first@example.com")

	if _, err := s.AppStore.CreateSCIMUser(ctx, org.ID, testSCIMProvider, "taken", "second@example.com", "Second", "viewer", true); !errors.Is(err, store.ErrSCIMExternalIDTaken) {
		t.Errorf("create with a linked externalId: error = %v, want ErrSCIMExternalIDTaken", err)
	}
	account, err := s.GetUserByEmail(ctx, "second@example.com")
	if err != nil {
		t.Fatalf("GetUserByEmail: %v", err)
	}
	if account != nil {
		t.Error("the refused create left an account")
	}
	if _, err := s.AppStore.CreateSCIMUser(ctx, org.ID, testSCIMProvider, "free", "FIRST@example.com", "First", "viewer", true); !errors.Is(err, store.ErrSCIMUserNameTaken) {
		t.Errorf("create with an email in another letter case: error = %v, want ErrSCIMUserNameTaken", err)
	}
}

// TestLinkSCIMUser_WaitsForMembershipRemoval verifies that a link which runs
// while the member is being removed from the org waits and then refuses, linking
// nothing.
func TestLinkSCIMUser_WaitsForMembershipRemoval(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "SCIMLinkOrg")
	userID := mustCreateOrgMemberUser(t, s, org.ID, "leaving@example.com", "member")
	removal := mustBegin(t, s.DB())
	mustExec(t, removal, `DELETE FROM org_members WHERE org_id = $1 AND user_id = $2`, org.ID, userID)

	finished := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		defer close(finished)
		_, err := s.AppStore.LinkSCIMUser(ctx, org.ID, testSCIMProvider, "e1", "leaving@example.com", true)
		done <- err
	}()
	s.WaitForLockWait(t, ctx, "LockMembershipForSCIMUser", finished)
	mustCommit(t, removal)
	<-finished
	if err := <-done; !errors.Is(err, store.ErrSCIMAccountNotMember) {
		t.Errorf("error = %v, want ErrSCIMAccountNotMember", err)
	}
	identity, err := s.GetIdentityByProviderAndUser(ctx, testSCIMProvider, userID)
	if err != nil {
		t.Fatalf("GetIdentityByProviderAndUser: %v", err)
	}
	if identity != nil {
		t.Errorf("identity = %+v, want none", identity)
	}
}

// TestSCIMDeactivation_SoleOwnerUnderConcurrency verifies that a deactivation of
// one of the org's two active owners waits for a deactivation of the other in
// progress, and is then refused: the org keeps an active owner.
func TestSCIMDeactivation_SoleOwnerUnderConcurrency(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	inactive := false

	for _, tc := range []struct {
		name       string
		deactivate func(orgID, userID uuid.UUID, email string) error
	}{
		{"update", func(orgID, userID uuid.UUID, _ string) error {
			_, err := s.AppStore.UpdateSCIMUser(ctx, orgID, testSCIMProvider, userID, store.SCIMUserUpdate{Active: &inactive})
			return err
		}},
		{"create", func(orgID, _ uuid.UUID, email string) error {
			_, err := s.AppStore.LinkSCIMUser(ctx, orgID, testSCIMProvider, "ext-owner", email, false)
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			org := s.MustCreateOrg(t, ctx, "SCIMOwners-"+tc.name)
			first := mustCreateOrgMemberUser(t, s, org.ID, "first-owner-"+tc.name+"@example.com", "owner")
			email := "second-owner-" + tc.name + "@example.com"
			second := mustCreateOrgMemberUser(t, s, org.ID, email, "owner")
			other := mustBegin(t, s.DB())
			mustExec(t, other, `UPDATE org_members SET deactivated_at = now() WHERE org_id = $1 AND user_id = $2`, org.ID, first)

			finished := make(chan struct{})
			done := make(chan error, 1)
			go func() {
				defer close(finished)
				done <- tc.deactivate(org.ID, second, email)
			}()
			s.WaitForLockWait(t, ctx, "LockSCIMDeactivation", finished)
			mustCommit(t, other)
			<-finished
			if err := <-done; !errors.Is(err, store.ErrSCIMSoleOwner) {
				t.Errorf("error = %v, want ErrSCIMSoleOwner", err)
			}
			owners, err := s.CountActiveOrgOwners(ctx, org.ID)
			if err != nil {
				t.Fatalf("CountActiveOrgOwners: %v", err)
			}
			if owners != 1 {
				t.Errorf("active owners = %d, want 1", owners)
			}
		})
	}
}
