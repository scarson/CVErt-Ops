// ABOUTME: Integration tests for accepting an org invitation that changed since the caller read it.
// ABOUTME: Covers cancelled, expired and used invitations, and lock waits against a change in progress.
package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// invitationFixture is an org with a pending invitation and the invited user.
type invitationFixture struct {
	org, admin, invitee, invitation uuid.UUID
}

func newInvitationFixture(t *testing.T, s *testutil.TestDB, expiresAt time.Time) invitationFixture {
	t.Helper()
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "InvitationOrg")
	admin := mustCreateOrgMemberUser(t, s, org.ID, "inviter@example.com", "admin")
	invitee := s.MustCreateUser(t, ctx, "invitee@example.com", "Invitee", "", 0)
	invitation, err := s.CreateOrgInvitation(ctx, org.ID, "invitee@example.com", "member", "invitation-token", admin, expiresAt)
	if err != nil {
		t.Fatalf("CreateOrgInvitation: %v", err)
	}
	return invitationFixture{org: org.ID, admin: admin, invitee: invitee.ID, invitation: invitation.ID}
}

func (f invitationFixture) accept(ctx context.Context, s *testutil.TestDB, userID uuid.UUID) error {
	_, err := s.AppStore.AcceptOrgInvitation(ctx, f.org, userID, "member", f.invitation)
	return err
}

func requireNoMembership(t *testing.T, s *testutil.TestDB, orgID, userID uuid.UUID) {
	t.Helper()
	role, err := s.GetOrgMemberRole(context.Background(), orgID, userID)
	if err != nil {
		t.Fatalf("GetOrgMemberRole: %v", err)
	}
	if role != nil {
		t.Errorf("role = %q, want no membership", *role)
	}
}

func TestAcceptOrgInvitation_Cancelled(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	f := newInvitationFixture(t, s, time.Now().Add(time.Hour))
	if _, err := s.CancelInvitation(ctx, f.org, f.invitation); err != nil {
		t.Fatalf("CancelInvitation: %v", err)
	}
	if err := f.accept(ctx, s, f.invitee); !errors.Is(err, store.ErrInvitationCancelled) {
		t.Errorf("error = %v, want ErrInvitationCancelled", err)
	}
	requireNoMembership(t, s, f.org, f.invitee)
}

func TestAcceptOrgInvitation_Expired(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	f := newInvitationFixture(t, s, time.Now().Add(-time.Hour))
	if err := f.accept(ctx, s, f.invitee); !errors.Is(err, store.ErrInvitationExpired) {
		t.Errorf("error = %v, want ErrInvitationExpired", err)
	}
	requireNoMembership(t, s, f.org, f.invitee)
}

// TestAcceptOrgInvitation_Used verifies that a used invitation adds nobody else,
// adds a user who has since left the org no second time, and stays accepted for
// the member who used it.
func TestAcceptOrgInvitation_Used(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	f := newInvitationFixture(t, s, time.Now().Add(time.Hour))
	other := s.MustCreateUser(t, ctx, "other-invitee@example.com", "Other", "", 0)

	for range 2 {
		if err := f.accept(ctx, s, f.invitee); err != nil {
			t.Fatalf("AcceptOrgInvitation: %v", err)
		}
	}
	if err := f.accept(ctx, s, other.ID); !errors.Is(err, store.ErrInvitationAccepted) {
		t.Errorf("another user: error = %v, want ErrInvitationAccepted", err)
	}
	requireNoMembership(t, s, f.org, other.ID)

	if err := s.RemoveOrgMember(ctx, f.org, f.invitee); err != nil {
		t.Fatalf("RemoveOrgMember: %v", err)
	}
	if err := f.accept(ctx, s, f.invitee); !errors.Is(err, store.ErrInvitationAccepted) {
		t.Errorf("removed member: error = %v, want ErrInvitationAccepted", err)
	}
	requireNoMembership(t, s, f.org, f.invitee)
}

// TestAcceptOrgInvitation_Joined verifies that an acceptance reports whether it
// created the membership, and that a member keeps the role they have.
func TestAcceptOrgInvitation_Joined(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, memberAs, wantRole string
		wantJoined               bool
	}{
		{"not a member", "", "member", true},
		{"already a member", "viewer", "viewer", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := testutil.NewTestDB(t)
			ctx := context.Background()
			f := newInvitationFixture(t, s, time.Now().Add(time.Hour))
			if tc.memberAs != "" {
				s.MustCreateOrgMember(t, ctx, f.org, f.invitee, tc.memberAs)
			}
			joined, err := s.AppStore.AcceptOrgInvitation(ctx, f.org, f.invitee, "member", f.invitation)
			if err != nil || joined != tc.wantJoined {
				t.Errorf("AcceptOrgInvitation = %v, %v; want %v, nil", joined, err, tc.wantJoined)
			}
			role, err := s.GetOrgMemberRole(ctx, f.org, f.invitee)
			if err != nil || role == nil {
				t.Fatalf("GetOrgMemberRole: %v, %v", role, err)
			}
			if *role != tc.wantRole {
				t.Errorf("role = %q, want %q", *role, tc.wantRole)
			}
			var accepted bool
			if err := s.DB().QueryRowContext(ctx, `SELECT accepted_at IS NOT NULL FROM org_invitations WHERE id = $1`, f.invitation).Scan(&accepted); err != nil {
				t.Fatalf("read invitation: %v", err)
			}
			if !accepted {
				t.Error("the invitation is not marked accepted")
			}
		})
	}
}

// TestAcceptOrgInvitation_WaitsForChange verifies that an acceptance waits for a
// cancellation or another acceptance in progress and then refuses. Each is held
// open in a superuser transaction.
func TestAcceptOrgInvitation_WaitsForChange(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, statement string
		want            error
	}{
		{"cancellation", `DELETE FROM org_invitations WHERE id = $1`, store.ErrInvitationCancelled},
		{"acceptance", `UPDATE org_invitations SET accepted_at = now() WHERE id = $1`, store.ErrInvitationAccepted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := testutil.NewTestDB(t)
			ctx := context.Background()
			f := newInvitationFixture(t, s, time.Now().Add(time.Hour))
			change := mustBegin(t, s.DB())
			mustExec(t, change, tc.statement, f.invitation)

			finished := make(chan struct{})
			done := make(chan error, 1)
			go func() {
				defer close(finished)
				done <- f.accept(ctx, s, f.invitee)
			}()
			s.WaitForLockWait(t, ctx, "LockOrgInvitation", finished)
			mustCommit(t, change)
			<-finished
			if err := <-done; !errors.Is(err, tc.want) {
				t.Errorf("error = %v, want %v", err, tc.want)
			}
			requireNoMembership(t, s, f.org, f.invitee)
		})
	}
}
