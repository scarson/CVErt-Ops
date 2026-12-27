// ABOUTME: Store methods for organization, membership, and invitation management.
// ABOUTME: All org-scoped methods take orgID as Layer 1 tenant isolation.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// CreateOrg inserts a new organization row. Returns the created org.
func (s *Store) CreateOrg(ctx context.Context, name string) (*generated.Organization, error) {
	row, err := s.q.CreateOrg(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("create org: %w", err)
	}
	return &row, nil
}

// UpdateOrg applies edit to the org and returns it as it was before and after, or
// (nil, nil, nil) if it does not exist or is deleted (see editRow). edit changes Name in place.
func (s *Store) UpdateOrg(ctx context.Context, id uuid.UUID, edit func(org *generated.Organization) error) (before, after *generated.Organization, err error) {
	return editRow(ctx, s, id, "org",
		func(q *generated.Queries) (generated.Organization, error) {
			return q.GetOrgForUpdate(ctx, id)
		},
		edit,
		func(q *generated.Queries, org *generated.Organization) (generated.Organization, error) {
			return q.UpdateOrg(ctx, generated.UpdateOrgParams{ID: id, Name: org.Name})
		})
}

// UpdateOrgMFASettings applies edit to the org and returns it as it was before and after, or
// (nil, nil, nil) if it does not exist or is deleted (see editRow). edit changes
// MfaRequiredAll, MfaRememberDeviceAllowed and MfaRememberDeviceDays in place.
func (s *Store) UpdateOrgMFASettings(ctx context.Context, id uuid.UUID, edit func(org *generated.Organization) error) (before, after *generated.Organization, err error) {
	return editRow(ctx, s, id, "org mfa settings",
		func(q *generated.Queries) (generated.Organization, error) {
			return q.GetOrgForUpdate(ctx, id)
		},
		edit,
		func(q *generated.Queries, org *generated.Organization) (generated.Organization, error) {
			return q.UpdateOrgMFASettings(ctx, generated.UpdateOrgMFASettingsParams{
				ID:                       id,
				MfaRequiredAll:           org.MfaRequiredAll,
				MfaRememberDeviceAllowed: org.MfaRememberDeviceAllowed,
				MfaRememberDeviceDays:    org.MfaRememberDeviceDays,
			})
		})
}

// CreateOrgWithOwner atomically creates a new org and adds ownerID as owner.
// Uses RLS bypass since no org context exists at creation time.
func (s *Store) CreateOrgWithOwner(ctx context.Context, name string, ownerID uuid.UUID) (*generated.Organization, error) {
	var org generated.Organization
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		org, err = createOrgWithOwner(ctx, q, name, ownerID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &org, nil
}

// createOrgWithOwner creates an org and its owner's membership in the transaction of q.
func createOrgWithOwner(ctx context.Context, q *generated.Queries, name string, ownerID uuid.UUID) (generated.Organization, error) {
	org, err := q.CreateOrg(ctx, name)
	if err != nil {
		return generated.Organization{}, fmt.Errorf("create org: %w", err)
	}
	if _, err := q.CreateOrgMember(ctx, generated.CreateOrgMemberParams{
		OrgID:  org.ID,
		UserID: ownerID,
		Role:   "owner",
	}); err != nil {
		return generated.Organization{}, fmt.Errorf("create owner membership: %w", err)
	}
	return org, nil
}

// GetOrgByID returns the org with the given ID, or (nil, nil) if not found or soft-deleted.
// Uses withBypassTx — called from middleware and registration before org context is established.
func (s *Store) GetOrgByID(ctx context.Context, id uuid.UUID) (*generated.Organization, error) {
	var result *generated.Organization
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		row, err := q.GetOrgByID(ctx, id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		result = &row
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("get org by id: %w", err)
	}
	return result, nil
}

// CreateOrgMember adds a user to an org with the given role.
func (s *Store) CreateOrgMember(ctx context.Context, orgID, userID uuid.UUID, role string) error {
	return s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		if _, err := q.CreateOrgMember(ctx, generated.CreateOrgMemberParams{
			OrgID:  orgID,
			UserID: userID,
			Role:   role,
		}); err != nil {
			return fmt.Errorf("create org member: %w", err)
		}
		return nil
	})
}

// GetOrgMemberRole returns the role of userID in orgID, or (nil, nil) if not a member.
// Executes with RLS bypass — called from RequireOrgRole middleware before org context is set.
func (s *Store) GetOrgMemberRole(ctx context.Context, orgID, userID uuid.UUID) (*string, error) {
	var result *string
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		role, err := q.GetOrgMemberRole(ctx, generated.GetOrgMemberRoleParams{
			OrgID:  orgID,
			UserID: userID,
		})
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		result = &role
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("get org member role: %w", err)
	}
	return result, nil
}

// GetOrgMemberRoleAndStatus returns the role and deactivation status of userID in orgID,
// or (nil, nil) if not a member.
// Executes with RLS bypass — called from RequireOrgRole middleware before org context is set.
func (s *Store) GetOrgMemberRoleAndStatus(ctx context.Context, orgID, userID uuid.UUID) (*generated.GetOrgMemberRoleAndStatusRow, error) {
	var result *generated.GetOrgMemberRoleAndStatusRow
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		row, err := q.GetOrgMemberRoleAndStatus(ctx, generated.GetOrgMemberRoleAndStatusParams{
			OrgID:  orgID,
			UserID: userID,
		})
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		result = &row
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("get org member role and status: %w", err)
	}
	return result, nil
}

// ListOrgMembers returns all members of an org ordered by join time.
func (s *Store) ListOrgMembers(ctx context.Context, orgID uuid.UUID) ([]generated.ListOrgMembersRow, error) {
	var rows []generated.ListOrgMembersRow
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		var err error
		rows, err = q.ListOrgMembers(ctx, orgID)
		if err != nil {
			return fmt.Errorf("list org members: %w", err)
		}
		return nil
	})
	return rows, err
}

// UpdateOrgMemberRole changes the role of userID in orgID. It returns ErrMemberIsOwner, and
// changes nothing, if the member is an owner when the change is made.
func (s *Store) UpdateOrgMemberRole(ctx context.Context, orgID, userID uuid.UUID, role string) error {
	return s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		member, isMember, err := lockMemberForSCIMRole(ctx, q, orgID, userID)
		if err != nil || !isMember {
			return err
		}
		if member.Role == "owner" {
			return ErrMemberIsOwner
		}
		if err := q.UpdateOrgMemberRole(ctx, generated.UpdateOrgMemberRoleParams{
			OrgID:  orgID,
			UserID: userID,
			Role:   role,
		}); err != nil {
			return fmt.Errorf("update org member role: %w", err)
		}
		return nil
	})
}

// RemoveOrgMember removes userID from orgID, together with their notification
// group and SCIM group memberships in orgID and the identities they linked
// through its SSO connection, so that a user who rejoins the org starts with no
// groups and no links. It follows the lock order in scim_roles.go: the user's
// SCIM groups first (FOR KEY SHARE, so a mapping change or delete of one of them
// finishes first), then the membership row, then the group rows and the SSO
// connection. A group add, a SCIM group add or a link running concurrently locks
// the membership row, so it either commits before its rows are deleted here, or
// waits for this transaction and then finds no membership. The removal deletes
// only the membership it found first: while it waits for a SCIM group lock,
// another removal can commit and the user can rejoin, and the new membership is
// not the one being removed. When no membership row is deleted, the other rows
// are left alone for the same reason.
// It returns ErrSoleOwner, and changes nothing, if the user is an owner and no other
// owner of the org is active (org_owner.go).
func (s *Store) RemoveOrgMember(ctx context.Context, orgID, userID uuid.UUID) error {
	return s.removeOrgMember(ctx, orgID, userID, true)
}

// RemoveOrgMemberBelowOwner is RemoveOrgMember for a caller who may not remove an owner: it
// returns ErrMemberIsOwner, and changes nothing, if the user is one when the change is made.
func (s *Store) RemoveOrgMemberBelowOwner(ctx context.Context, orgID, userID uuid.UUID) error {
	return s.removeOrgMember(ctx, orgID, userID, false)
}

func (s *Store) removeOrgMember(ctx context.Context, orgID, userID uuid.UUID, mayBeOwner bool) error {
	return s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		memberSince, err := q.GetOrgMemberCreatedAt(ctx, generated.GetOrgMemberCreatedAtParams{
			OrgID:  orgID,
			UserID: userID,
		})
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("remove org member: read membership: %w", err)
		}
		if err := q.LockUserSCIMGroups(ctx, generated.LockUserSCIMGroupsParams{
			OrgID:  orgID,
			UserID: userID,
		}); err != nil {
			return fmt.Errorf("remove org member: lock SCIM groups: %w", err)
		}
		if _, err := lockMemberToTakeAway(ctx, q, orgID, userID, mayBeOwner); err != nil {
			return fmt.Errorf("remove org member: %w", err)
		}
		deleted, err := q.DeleteOrgMember(ctx, generated.DeleteOrgMemberParams{
			OrgID:     orgID,
			UserID:    userID,
			CreatedAt: memberSince,
		})
		if err != nil {
			return fmt.Errorf("remove org member: %w", err)
		}
		if deleted == 0 {
			return nil
		}
		if err := q.DeleteUserGroupMemberships(ctx, generated.DeleteUserGroupMembershipsParams{
			OrgID:  orgID,
			UserID: userID,
		}); err != nil {
			return fmt.Errorf("remove org member: delete group memberships: %w", err)
		}
		if err := q.DeleteUserSCIMGroupMemberships(ctx, generated.DeleteUserSCIMGroupMembershipsParams{
			OrgID:  orgID,
			UserID: userID,
		}); err != nil {
			return fmt.Errorf("remove org member: delete SCIM group memberships: %w", err)
		}
		connectionID, err := q.LockSSOConnectionOfOrg(ctx, orgID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("remove org member: lock SSO connection: %w", err)
		}
		if err := q.DeleteUserIdentitiesOfProvider(ctx, generated.DeleteUserIdentitiesOfProviderParams{
			UserID:   userID,
			Provider: SSOIdentityProvider(connectionID),
		}); err != nil {
			return fmt.Errorf("remove org member: delete SSO identity links: %w", err)
		}
		return nil
	})
}

// ListUserOrgs returns all orgs a user belongs to, ordered by org name.
// Uses RLS bypass — this is a cross-org query; no single orgID context applies.
func (s *Store) ListUserOrgs(ctx context.Context, userID uuid.UUID) ([]generated.ListUserOrgsRow, error) {
	var rows []generated.ListUserOrgsRow
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		rows, err = q.ListUserOrgs(ctx, userID)
		if err != nil {
			return fmt.Errorf("list user orgs: %w", err)
		}
		return nil
	})
	return rows, err
}

// ErrInvitationPending reports that an unexpired, unaccepted invitation to the email exists.
var ErrInvitationPending = errors.New("a pending invitation to this email exists")

// InviteToOrg creates an invitation to an org whose tier allows limit members, pending
// invitations included; a negative limit does not apply. It returns ErrTierLimit if the org
// has that many, else ErrInvitationPending if the email has a pending invitation, and then
// creates nothing, also when several people are invited at once. Accepting an invitation
// keeps the number of slots in use, so it does not wait for this.
//
// mail limits the invitation mail that the caller sends after this returns, and is nil if the
// caller sends none. Over a limit it creates nothing and returns a MailLimitError.
func (s *Store) InviteToOrg(ctx context.Context, orgID uuid.UUID, limit int, email, role, token string, createdBy uuid.UUID, expiresAt time.Time, mail *InvitationMailLimits) (*generated.OrgInvitation, error) {
	var row generated.OrgInvitation
	err := s.withOrgRawTx(ctx, orgID, func(tx *sql.Tx) error {
		q := s.q.WithTx(tx)
		if err := requireBelowTierLimit(ctx, q, orgID, limitedMemberSlots, limit, q.CountMemberSlotsUsedByOrg); err != nil {
			return err
		}
		// The lock covers this check too.
		_, err := q.GetPendingInvitationByEmail(ctx, generated.GetPendingInvitationByEmailParams{OrgID: orgID, Email: TrimEmail(email)})
		if err == nil {
			return ErrInvitationPending
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("check pending invitation: %w", err)
		}
		row, err = q.CreateOrgInvitation(ctx, generated.CreateOrgInvitationParams{
			OrgID:     orgID,
			Email:     TrimEmail(email),
			Role:      role,
			Token:     token,
			CreatedBy: createdBy,
			ExpiresAt: expiresAt,
		})
		if err != nil || mail == nil {
			return err
		}
		return countInvitationMail(ctx, tx, q, orgID, row.Email, *mail)
	})
	if err != nil {
		return nil, fmt.Errorf("invite to org: %w", err)
	}
	return &row, nil
}

// CreateOrgInvitation inserts an invitation record and returns it.
func (s *Store) CreateOrgInvitation(ctx context.Context, orgID uuid.UUID, email, role, token string, createdBy uuid.UUID, expiresAt time.Time) (*generated.OrgInvitation, error) {
	var row generated.OrgInvitation
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		var err error
		row, err = q.CreateOrgInvitation(ctx, generated.CreateOrgInvitationParams{
			OrgID:     orgID,
			Email:     TrimEmail(email),
			Role:      role,
			Token:     token,
			CreatedBy: createdBy,
			ExpiresAt: expiresAt,
		})
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("create org invitation: %w", err)
	}
	return &row, nil
}

// ErrInvitationAccepted reports that the invitation was accepted, so its mail is not sent again
// and no one else can accept it.
var ErrInvitationAccepted = errors.New("the invitation was accepted")

// ErrInvitationExpired reports that the invitation has expired, so its mail is not sent again
// and it cannot be accepted.
var ErrInvitationExpired = errors.New("the invitation has expired")

// ResendOrgInvitation returns the org's invitation whose mail the caller is about to send
// again, or (nil, nil) if the org has none by that ID. It returns ErrInvitationAccepted or
// ErrInvitationExpired for one that is no longer pending. mail is as for InviteToOrg.
func (s *Store) ResendOrgInvitation(ctx context.Context, orgID, invID uuid.UUID, mail *InvitationMailLimits) (*generated.OrgInvitation, error) {
	var row generated.OrgInvitation
	err := s.withOrgRawTx(ctx, orgID, func(tx *sql.Tx) error {
		q := s.q.WithTx(tx)
		// InviteToOrg takes this lock too, so the org's mails are counted one after the other.
		if err := q.LockTierLimit(ctx, generated.LockTierLimitParams{Resource: int32(limitedMemberSlots), OrgID: orgID}); err != nil {
			return fmt.Errorf("lock member slots: %w", err)
		}
		var err error
		row, err = q.GetOrgInvitationByID(ctx, generated.GetOrgInvitationByIDParams{
			ID:    invID,
			OrgID: orgID,
		})
		switch {
		case err != nil:
			return err
		case row.AcceptedAt.Valid:
			return ErrInvitationAccepted
		case row.ExpiresAt.Before(time.Now()):
			return ErrInvitationExpired
		case mail == nil:
			return nil
		}
		return countInvitationMail(ctx, tx, q, orgID, row.Email, *mail)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil //nolint:nilnil // nil,nil = "not found" by convention
	}
	if err != nil {
		return nil, fmt.Errorf("resend org invitation: %w", err)
	}
	return &row, nil
}

// GetInvitationByToken returns the invitation for the given token, or (nil, nil) if not found.
// Uses RLS bypass — called from public and accept endpoints with no org context.
// Callers are responsible for checking expiry and accepted_at.
func (s *Store) GetInvitationByToken(ctx context.Context, token string) (*generated.OrgInvitation, error) {
	var row generated.OrgInvitation
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		var err error
		row, err = q.GetInvitationByToken(ctx, token)
		return err
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get invitation by token: %w", err)
	}
	return &row, nil
}

// ErrOrgSuspended is returned by an operation that a site admin's suspension of the org refuses.
var ErrOrgSuspended = errors.New("organization is suspended")

// ErrInvitationCancelled reports that the invitation was cancelled, so it cannot be accepted.
var ErrInvitationCancelled = errors.New("the invitation is cancelled")

// AcceptOrgInvitation atomically creates an org_members row and marks the invitation accepted.
// joined is whether it created the membership: a user who is already a member keeps
// the one they have, with its role.
// It returns ErrOrgSuspended, and changes nothing, when the org is suspended.
// The invitation is re-read under a lock: it returns ErrInvitationCancelled,
// ErrInvitationExpired or ErrInvitationAccepted, and changes nothing, when the
// invitation was cancelled, expired or accepted since the caller read it. A used
// invitation is not an error for a user who is a member, so two concurrent
// accepts by one user both succeed.
// Uses RLS bypass since the caller has no org context yet (they are joining the org).
func (s *Store) AcceptOrgInvitation(ctx context.Context, orgID, userID uuid.UUID, role string, invitationID uuid.UUID) (joined bool, err error) {
	err = s.withBypassTx(ctx, func(q *generated.Queries) error {
		suspended, err := q.GetOrgSuspendedForShare(ctx, orgID)
		if err != nil {
			return fmt.Errorf("check org suspended: %w", err)
		}
		if suspended {
			return ErrOrgSuspended
		}
		invitation, err := q.LockOrgInvitation(ctx, generated.LockOrgInvitationParams{ID: invitationID, OrgID: orgID})
		if errors.Is(err, sql.ErrNoRows) {
			return ErrInvitationCancelled
		}
		if err != nil {
			return fmt.Errorf("lock invitation: %w", err)
		}
		if invitation.AcceptedAt.Valid {
			_, err := q.GetOrgMemberRole(ctx, generated.GetOrgMemberRoleParams{OrgID: orgID, UserID: userID})
			if errors.Is(err, sql.ErrNoRows) {
				return ErrInvitationAccepted
			}
			if err != nil {
				return fmt.Errorf("check membership: %w", err)
			}
			return nil
		}
		if time.Now().After(invitation.ExpiresAt) {
			return ErrInvitationExpired
		}
		created, err := q.CreateOrgMember(ctx, generated.CreateOrgMemberParams{
			OrgID:  orgID,
			UserID: userID,
			Role:   role,
		})
		if err != nil {
			return fmt.Errorf("create org member: %w", err)
		}
		joined = created > 0
		return q.AcceptInvitation(ctx, invitationID)
	})
	if err != nil {
		return false, err
	}
	return joined, nil
}

// ListOrgInvitations returns all pending, unexpired invitations for an org.
func (s *Store) ListOrgInvitations(ctx context.Context, orgID uuid.UUID) ([]generated.OrgInvitation, error) {
	var rows []generated.OrgInvitation
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		var err error
		rows, err = q.ListOrgInvitations(ctx, orgID)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("list org invitations: %w", err)
	}
	return rows, nil
}

// CancelInvitation deletes an invitation by ID within an org.
// Returns true if a row was deleted, false if no matching invitation was found.
func (s *Store) CancelInvitation(ctx context.Context, orgID, id uuid.UUID) (bool, error) {
	var deleted bool
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		result, err := q.DeleteOrgInvitation(ctx, generated.DeleteOrgInvitationParams{
			OrgID: orgID,
			ID:    id,
		})
		if err != nil {
			return fmt.Errorf("cancel invitation: %w", err)
		}
		n, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("cancel invitation rows affected: %w", err)
		}
		deleted = n > 0
		return nil
	})
	return deleted, err
}

// OrgTierRow holds org identification and tier info for cross-org tier queries.
type OrgTierRow struct {
	ID        uuid.UUID
	Tier      string
	Overrides map[string]any
}

// GetOrgTier returns the tier name and overrides for an org.
// Uses RLS bypass — called from tier middleware before org context is set.
func (s *Store) GetOrgTier(ctx context.Context, orgID uuid.UUID) (string, map[string]any, error) {
	var tier string
	var overrides map[string]any
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		row, err := q.GetOrgTier(ctx, orgID)
		if err != nil {
			return fmt.Errorf("get org tier: %w", err)
		}
		tier = row.Tier
		if len(row.TierOverrides) > 0 {
			if err := json.Unmarshal(row.TierOverrides, &overrides); err != nil {
				return fmt.Errorf("unmarshal tier_overrides: %w", err)
			}
		}
		return nil
	})
	return tier, overrides, err
}

// UpdateOrgTier sets the tier for an org.
// Uses RLS bypass — called from admin endpoints and background operations.
// NOTE: callers must invalidate Server.tierCache after calling this method.
func (s *Store) UpdateOrgTier(ctx context.Context, orgID uuid.UUID, tier string) error {
	return s.withBypassTx(ctx, func(q *generated.Queries) error {
		return q.UpdateOrgTier(ctx, generated.UpdateOrgTierParams{
			ID:   orgID,
			Tier: tier,
		})
	})
}

// ListAllOrgs returns all orgs with their tier info.
// Uses RLS bypass — cross-org query for retention and batch operations.
func (s *Store) ListAllOrgs(ctx context.Context) ([]OrgTierRow, error) {
	var rows []OrgTierRow
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		dbRows, err := q.ListAllOrgs(ctx)
		if err != nil {
			return fmt.Errorf("list all orgs: %w", err)
		}
		rows = make([]OrgTierRow, len(dbRows))
		for i, r := range dbRows {
			rows[i] = OrgTierRow{ID: r.ID, Tier: r.Tier}
			if len(r.TierOverrides) > 0 {
				if err := json.Unmarshal(r.TierOverrides, &rows[i].Overrides); err != nil {
					return fmt.Errorf("unmarshal tier_overrides for org %s: %w", r.ID, err)
				}
			}
		}
		return nil
	})
	return rows, err
}

// CountAlertRulesByOrg returns the count of active (non-deleted) alert rules for an org.
// Uses org-scoped transaction (RLS active).
func (s *Store) CountAlertRulesByOrg(ctx context.Context, orgID uuid.UUID) (int64, error) {
	var n int64
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		var err error
		n, err = q.CountAlertRulesByOrg(ctx, orgID)
		if err != nil {
			return fmt.Errorf("count alert rules: %w", err)
		}
		return nil
	})
	return n, err
}

// CountWatchlistsByOrg returns the count of active (non-deleted) watchlists for an org.
// Uses org-scoped transaction (RLS active).
func (s *Store) CountWatchlistsByOrg(ctx context.Context, orgID uuid.UUID) (int64, error) {
	var n int64
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		var err error
		n, err = q.CountWatchlistsByOrg(ctx, orgID)
		if err != nil {
			return fmt.Errorf("count watchlists: %w", err)
		}
		return nil
	})
	return n, err
}

// CountMembersByOrg returns the total count of members in an org.
// Uses org-scoped transaction (RLS active).
func (s *Store) CountMembersByOrg(ctx context.Context, orgID uuid.UUID) (int64, error) {
	var n int64
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		var err error
		n, err = q.CountMembersByOrg(ctx, orgID)
		if err != nil {
			return fmt.Errorf("count members: %w", err)
		}
		return nil
	})
	return n, err
}

// CountMemberSlotsUsedByOrg returns members + pending (unexpired, unaccepted) invitations.
// Uses org-scoped transaction (RLS active).
func (s *Store) CountMemberSlotsUsedByOrg(ctx context.Context, orgID uuid.UUID) (int64, error) {
	var n int64
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		var err error
		n, err = q.CountMemberSlotsUsedByOrg(ctx, orgID)
		if err != nil {
			return fmt.Errorf("count member slots: %w", err)
		}
		return nil
	})
	return n, err
}

// DeactivateOrgMember sets deactivated_at on the org member row. It returns ErrSoleOwner, and
// changes nothing, if the user is an owner and no other owner of the org is active (org_owner.go).
func (s *Store) DeactivateOrgMember(ctx context.Context, orgID, userID uuid.UUID) error {
	return s.deactivateOrgMember(ctx, orgID, userID, true)
}

// DeactivateOrgMemberBelowOwner is DeactivateOrgMember for a caller who may not deactivate an
// owner: it returns ErrMemberIsOwner, and changes nothing, if the user is one when the change
// is made.
func (s *Store) DeactivateOrgMemberBelowOwner(ctx context.Context, orgID, userID uuid.UUID) error {
	return s.deactivateOrgMember(ctx, orgID, userID, false)
}

func (s *Store) deactivateOrgMember(ctx context.Context, orgID, userID uuid.UUID, mayBeOwner bool) error {
	return s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		if member, err := lockMemberToTakeAway(ctx, q, orgID, userID, mayBeOwner); err != nil || member == nil {
			return err
		}
		if err := q.DeactivateOrgMember(ctx, generated.DeactivateOrgMemberParams{
			OrgID:  orgID,
			UserID: userID,
		}); err != nil {
			return fmt.Errorf("deactivate org member: %w", err)
		}
		return nil
	})
}

// ReactivateOrgMember clears deactivated_at on the org member row.
func (s *Store) ReactivateOrgMember(ctx context.Context, orgID, userID uuid.UUID) error {
	return s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		if err := q.ReactivateOrgMember(ctx, generated.ReactivateOrgMemberParams{
			OrgID:  orgID,
			UserID: userID,
		}); err != nil {
			return fmt.Errorf("reactivate org member: %w", err)
		}
		return nil
	})
}

// GetOrgMemberFull returns full member info including deactivation status and user details.
// Returns (nil, nil) if the member is not found.
func (s *Store) GetOrgMemberFull(ctx context.Context, orgID, userID uuid.UUID) (*generated.GetOrgMemberFullRow, error) {
	var result *generated.GetOrgMemberFullRow
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		row, err := q.GetOrgMemberFull(ctx, generated.GetOrgMemberFullParams{
			OrgID:  orgID,
			UserID: userID,
		})
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		result = &row
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("get org member full: %w", err)
	}
	return result, nil
}

// CountActiveOrgOwners returns the count of non-deactivated owners in the org.
// An owner whose account is disabled does not count.
func (s *Store) CountActiveOrgOwners(ctx context.Context, orgID uuid.UUID) (int, error) {
	var n int32
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		var err error
		n, err = q.CountActiveOrgOwners(ctx, orgID)
		if err != nil {
			return fmt.Errorf("count active org owners: %w", err)
		}
		return nil
	})
	return int(n), err
}

// UpdateOrgMemberSCIMExempt sets the scim_exempt flag on the org member row, and nothing
// else: EndSCIMExemption clears it and applies the role and the groups that the
// member's SCIM groups map.
func (s *Store) UpdateOrgMemberSCIMExempt(ctx context.Context, orgID, userID uuid.UUID, exempt bool) error {
	return s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		if err := q.UpdateOrgMemberSCIMExempt(ctx, generated.UpdateOrgMemberSCIMExemptParams{
			OrgID:      orgID,
			UserID:     userID,
			ScimExempt: exempt,
		}); err != nil {
			return fmt.Errorf("update org member scim exempt: %w", err)
		}
		return nil
	})
}
