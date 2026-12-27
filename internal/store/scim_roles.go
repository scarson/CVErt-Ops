// ABOUTME: SCIM group member and mapping changes, each made with the role changes it causes in one transaction.
// ABOUTME: A SCIM-managed role is the highest role mapped by the member's SCIM groups, or the default role.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/google/uuid"

	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// Every transaction that changes SCIM groups, their members or org membership
// takes its locks in this order, and so does a link of an SSO identity
// (LinkSSOIdentity), so no two of them wait on each other in a cycle:
//
//  1. scim_groups rows, in ID order when there are several;
//  2. org_members rows, in user ID order when there are several (a removal or
//     deactivation locks those of the org's active owners too, org_owner.go);
//  3. scim_group_members and group_members rows;
//  4. the org's sso_connections row, then user_identities rows.
//
// A SCIM group member add or removal holds its group FOR SHARE; a mapping change
// or a group delete holds it FOR UPDATE; an org member removal and the end of a SCIM
// exemption hold the user's groups FOR KEY SHARE (RemoveOrgMember, EndSCIMExemption).
// A member's role is recomputed while its org_members row is held FOR NO KEY UPDATE,
// in the same transaction as the change that requires it, so no change commits between
// the reads that decide a role and the write that sets it.

// scimRoleRank maps SCIM-assignable roles to a numeric rank for comparison.
// Owner is excluded — SCIM never assigns owner.
var scimRoleRank = map[string]int{
	"viewer": 1,
	"member": 2,
	"admin":  3,
}

// SCIMRoleChange is a member's role change made by a SCIM change.
type SCIMRoleChange struct {
	UserID  uuid.UUID
	OldRole string
	NewRole string
}

// SCIMMemberChange is the result of adding a user to a SCIM group or removing
// them from one.
type SCIMMemberChange struct {
	// GroupFound is false if the SCIM group does not exist; nothing was changed.
	GroupFound bool
	// OrgMember is whether the user is a member of the org. For a user who is not,
	// nothing is changed: an add adds no row, and a removal leaves any row alone
	// (it belongs to a later membership the removal did not lock).
	OrgMember bool
	// SCIMExempt is the member's scim_exempt flag.
	SCIMExempt bool
	// MappedGroupID is the SCIM group's notification group mapping, read under
	// the group lock.
	MappedGroupID uuid.NullUUID
	// RoleChange is the role change made, or nil.
	RoleChange *SCIMRoleChange
}

// SCIMMappingUpdate holds the fields a mapping change sets. A field that is not
// set keeps its current value, read under the group lock.
type SCIMMappingUpdate struct {
	RoleSet bool
	// Role is the new mapped role; nil clears it.
	Role     *string
	GroupSet bool
	// GroupID is the new notification group; nil clears it.
	GroupID *uuid.UUID
}

// SCIMMappingChange is the result of a mapping change.
type SCIMMappingChange struct {
	// GroupFound is false if the SCIM group does not exist; nothing was changed.
	GroupFound bool
	OldRole    sql.NullString
	NewRole    sql.NullString
	OldGroupID uuid.NullUUID
	NewGroupID uuid.NullUUID
	// Members are the SCIM group's members who are in the org, in user ID order.
	Members []uuid.UUID
	// RoleChanges are the members' role changes, made when the role mapping
	// changed.
	RoleChanges []SCIMRoleChange
}

// AddSCIMGroupMemberAndSetRole adds userID to the SCIM group and, if the group
// maps a role, recomputes the user's role, in one transaction. A user who is not
// a member of the org is not added. Idempotent: adding a member again adds no row
// and recomputes the role again.
func (s *Store) AddSCIMGroupMemberAndSetRole(ctx context.Context, orgID, scimGroupID, userID uuid.UUID, defaultRole string) (SCIMMemberChange, error) {
	var result SCIMMemberChange
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		group, found, err := lockSCIMGroupForMemberChange(ctx, q, orgID, scimGroupID)
		if err != nil || !found {
			return err
		}
		result.GroupFound = true
		result.MappedGroupID = group.MappedGroupID

		member, isMember, err := lockMemberForSCIMRole(ctx, q, orgID, userID)
		if err != nil || !isMember {
			return err
		}
		result.OrgMember = true
		result.SCIMExempt = member.ScimExempt

		if err := q.AddSCIMGroupMember(ctx, generated.AddSCIMGroupMemberParams{
			ScimGroupID: scimGroupID,
			UserID:      userID,
			OrgID:       orgID,
		}); err != nil {
			return fmt.Errorf("add member: %w", err)
		}
		if group.MappedRole.Valid {
			result.RoleChange, err = setSCIMRole(ctx, q, orgID, userID, member, defaultRole)
		}
		return err
	})
	if err != nil {
		return SCIMMemberChange{}, fmt.Errorf("add scim group member: %w", err)
	}
	return result, nil
}

// RemoveSCIMGroupMemberAndSetRole removes userID from the SCIM group and, if the
// group maps a role, recomputes the user's role, in one transaction. The role is
// recomputed even if the user was not in the group, so a retry of a removal
// completes it.
func (s *Store) RemoveSCIMGroupMemberAndSetRole(ctx context.Context, orgID, scimGroupID, userID uuid.UUID, defaultRole string) (SCIMMemberChange, error) {
	var result SCIMMemberChange
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		group, found, err := lockSCIMGroupForMemberChange(ctx, q, orgID, scimGroupID)
		if err != nil || !found {
			return err
		}
		result.GroupFound = true
		result.MappedGroupID = group.MappedGroupID

		// A user who is not a member of the org has no SCIM group rows: removing
		// them from the org deleted those. A row present now belongs to a later
		// membership this transaction has not locked, so it is left alone.
		member, isMember, err := lockMemberForSCIMRole(ctx, q, orgID, userID)
		if err != nil || !isMember {
			return err
		}
		if err := q.RemoveSCIMGroupMember(ctx, generated.RemoveSCIMGroupMemberParams{
			ScimGroupID: scimGroupID,
			UserID:      userID,
			OrgID:       orgID,
		}); err != nil {
			return fmt.Errorf("remove member: %w", err)
		}
		result.OrgMember = true
		result.SCIMExempt = member.ScimExempt
		if group.MappedRole.Valid {
			result.RoleChange, err = setSCIMRole(ctx, q, orgID, userID, member, defaultRole)
		}
		return err
	})
	if err != nil {
		return SCIMMemberChange{}, fmt.Errorf("remove scim group member: %w", err)
	}
	return result, nil
}

// UpdateSCIMGroupMappingAndSetRoles changes the SCIM group's mapping and, if
// the role mapping changed, recomputes the role of every member of the group, in
// one transaction. Fields that update does not set keep their current values.
func (s *Store) UpdateSCIMGroupMappingAndSetRoles(ctx context.Context, orgID, scimGroupID uuid.UUID, update SCIMMappingUpdate, defaultRole string) (SCIMMappingChange, error) {
	var result SCIMMappingChange
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		current, err := q.LockSCIMGroupForUpdate(ctx, generated.LockSCIMGroupForUpdateParams{
			ID:    scimGroupID,
			OrgID: orgID,
		})
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("lock group: %w", err)
		}
		result.GroupFound = true
		result.OldRole, result.NewRole = current.MappedRole, current.MappedRole
		result.OldGroupID, result.NewGroupID = current.MappedGroupID, current.MappedGroupID
		if update.RoleSet {
			result.NewRole = sql.NullString{}
			if update.Role != nil {
				result.NewRole = sql.NullString{String: *update.Role, Valid: true}
			}
		}
		if update.GroupSet {
			result.NewGroupID = uuid.NullUUID{}
			if update.GroupID != nil {
				result.NewGroupID = uuid.NullUUID{UUID: *update.GroupID, Valid: true}
			}
		}
		if err := q.UpdateSCIMGroupMapping(ctx, generated.UpdateSCIMGroupMappingParams{
			ID:            scimGroupID,
			MappedRole:    result.NewRole,
			MappedGroupID: result.NewGroupID,
			OrgID:         orgID,
		}); err != nil {
			return fmt.Errorf("update mapping: %w", err)
		}

		memberships, err := q.ListSCIMGroupMemberships(ctx, generated.ListSCIMGroupMembershipsParams{
			ScimGroupID: scimGroupID,
			OrgID:       orgID,
		})
		if err != nil {
			return fmt.Errorf("list members: %w", err)
		}
		result.Members = make([]uuid.UUID, 0, len(memberships))
		for _, m := range memberships {
			result.Members = append(result.Members, m.UserID)
		}
		if result.OldRole == result.NewRole {
			return nil
		}
		result.RoleChanges, err = setSCIMRoles(ctx, q, orgID, memberships, defaultRole)
		return err
	})
	if err != nil {
		return SCIMMappingChange{}, fmt.Errorf("update scim group mapping: %w", err)
	}
	return result, nil
}

// DeleteSCIMGroupAndSetRoles deletes the SCIM group and recomputes the role of
// each of its members, in one transaction. It returns the role changes made.
// Deleting a group that does not exist changes nothing.
func (s *Store) DeleteSCIMGroupAndSetRoles(ctx context.Context, orgID, scimGroupID uuid.UUID, defaultRole string) ([]SCIMRoleChange, error) {
	var changes []SCIMRoleChange
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		if _, err := q.LockSCIMGroupForUpdate(ctx, generated.LockSCIMGroupForUpdateParams{
			ID:    scimGroupID,
			OrgID: orgID,
		}); errors.Is(err, sql.ErrNoRows) {
			return nil
		} else if err != nil {
			return fmt.Errorf("lock group: %w", err)
		}
		// Lock the listed members, in user ID order, before deleting their rows.
		// A membership replaced since the listing is skipped, as in setSCIMRoles.
		memberships, err := q.ListSCIMGroupMemberships(ctx, generated.ListSCIMGroupMembershipsParams{
			ScimGroupID: scimGroupID,
			OrgID:       orgID,
		})
		if err != nil {
			return fmt.Errorf("list members: %w", err)
		}
		type lockedMember struct {
			userID uuid.UUID
			row    generated.GetOrgMemberForSCIMRoleRow
		}
		locked := make([]lockedMember, 0, len(memberships))
		for _, m := range memberships {
			row, isMember, err := lockMemberForSCIMRole(ctx, q, orgID, m.UserID)
			if err != nil {
				return err
			}
			if isMember && row.CreatedAt.Equal(m.MemberSince) {
				locked = append(locked, lockedMember{userID: m.UserID, row: row})
			}
		}

		if _, err := q.DeleteSCIMGroupMemberships(ctx, generated.DeleteSCIMGroupMembershipsParams{
			ScimGroupID: scimGroupID,
			OrgID:       orgID,
		}); err != nil {
			return fmt.Errorf("delete members: %w", err)
		}
		if err := q.DeleteSCIMGroup(ctx, generated.DeleteSCIMGroupParams{
			ID:    scimGroupID,
			OrgID: orgID,
		}); err != nil {
			return fmt.Errorf("delete group: %w", err)
		}
		for _, m := range locked {
			change, err := setSCIMRole(ctx, q, orgID, m.userID, m.row, defaultRole)
			if err != nil {
				return err
			}
			if change != nil {
				changes = append(changes, *change)
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("delete scim group: %w", err)
	}
	return changes, nil
}

// RecomputeSCIMRole recomputes userID's role in orgID from their SCIM groups on
// its own, outside a SCIM change. It returns the change made, or nil.
func (s *Store) RecomputeSCIMRole(ctx context.Context, orgID, userID uuid.UUID, defaultRole string) (*SCIMRoleChange, error) {
	var change *SCIMRoleChange
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		member, isMember, err := lockMemberForSCIMRole(ctx, q, orgID, userID)
		if err != nil || !isMember {
			return err
		}
		change, err = setSCIMRole(ctx, q, orgID, userID, member, defaultRole)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("recompute SCIM role: %w", err)
	}
	return change, nil
}

// EndSCIMExemption clears userID's SCIM exemption in orgID and gives them the highest
// role their SCIM groups map and the groups those map, in one transaction: the group changes
// made while they were exempt skipped them. A member whose groups map no role keeps the role
// they have, as does an owner. Group memberships that SCIM does not manage stay. It returns
// the role change made, or nil.
func (s *Store) EndSCIMExemption(ctx context.Context, orgID, userID uuid.UUID) (*SCIMRoleChange, error) {
	var change *SCIMRoleChange
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		// A mapping change moves the group's members after it commits. With the lock, either
		// this transaction reads the changed mapping or that move finds its memberships.
		if err := q.LockUserSCIMGroups(ctx, generated.LockUserSCIMGroupsParams{OrgID: orgID, UserID: userID}); err != nil {
			return fmt.Errorf("lock SCIM groups: %w", err)
		}
		member, isMember, err := lockMemberForSCIMRole(ctx, q, orgID, userID)
		if err != nil || !isMember {
			return err
		}
		if err := q.UpdateOrgMemberSCIMExempt(ctx, generated.UpdateOrgMemberSCIMExemptParams{
			OrgID:      orgID,
			UserID:     userID,
			ScimExempt: false,
		}); err != nil {
			return fmt.Errorf("clear exemption: %w", err)
		}
		if err := q.RemoveUserFromOtherSCIMMappedGroups(ctx, generated.RemoveUserFromOtherSCIMMappedGroupsParams{OrgID: orgID, UserID: userID}); err != nil {
			return fmt.Errorf("leave groups: %w", err)
		}
		if err := q.AddUserToSCIMMappedGroups(ctx, generated.AddUserToSCIMMappedGroupsParams{OrgID: orgID, UserID: userID}); err != nil {
			return fmt.Errorf("join groups: %w", err)
		}
		member.ScimExempt = false
		change, err = setSCIMRole(ctx, q, orgID, userID, member, member.Role)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("end SCIM exemption: %w", err)
	}
	return change, nil
}

// lockSCIMGroupForMemberChange locks the SCIM group row FOR SHARE and returns its
// mapping, or found false if the group does not exist.
func lockSCIMGroupForMemberChange(ctx context.Context, q *generated.Queries, orgID, scimGroupID uuid.UUID) (generated.LockSCIMGroupForMemberChangeRow, bool, error) {
	group, err := q.LockSCIMGroupForMemberChange(ctx, generated.LockSCIMGroupForMemberChangeParams{
		ID:    scimGroupID,
		OrgID: orgID,
	})
	if errors.Is(err, sql.ErrNoRows) {
		return group, false, nil
	}
	if err != nil {
		return group, false, fmt.Errorf("lock group: %w", err)
	}
	return group, true, nil
}

// lockMemberForSCIMRole locks userID's org_members row FOR NO KEY UPDATE and
// returns it, or isMember false if the user is not a member of the org.
func lockMemberForSCIMRole(ctx context.Context, q *generated.Queries, orgID, userID uuid.UUID) (generated.GetOrgMemberForSCIMRoleRow, bool, error) {
	member, err := q.GetOrgMemberForSCIMRole(ctx, generated.GetOrgMemberForSCIMRoleParams{
		OrgID:  orgID,
		UserID: userID,
	})
	if errors.Is(err, sql.ErrNoRows) {
		return member, false, nil
	}
	if err != nil {
		return member, false, fmt.Errorf("lock membership: %w", err)
	}
	return member, true, nil
}

// setSCIMRoles locks each listed membership in the order given (user ID order,
// as the lock order requires) and recomputes its role. A user who is no longer a
// member is skipped, and so is one whose membership was replaced since it was
// listed: an org member removal that did not lock the group (it could not see a
// group the user was being added to) and a rejoin can both commit in between,
// and the new membership is not one this change acted on.
func setSCIMRoles(ctx context.Context, q *generated.Queries, orgID uuid.UUID, memberships []generated.ListSCIMGroupMembershipsRow, defaultRole string) ([]SCIMRoleChange, error) {
	var changes []SCIMRoleChange
	for _, m := range memberships {
		member, isMember, err := lockMemberForSCIMRole(ctx, q, orgID, m.UserID)
		if err != nil {
			return nil, err
		}
		if !isMember || !member.CreatedAt.Equal(m.MemberSince) {
			continue
		}
		change, err := setSCIMRole(ctx, q, orgID, m.UserID, member, defaultRole)
		if err != nil {
			return nil, err
		}
		if change != nil {
			changes = append(changes, *change)
		}
	}
	return changes, nil
}

// setSCIMRole sets the role of a member whose org_members row the transaction
// holds: the highest role mapped by their SCIM groups, or defaultRole if none
// maps a role. Owners and SCIM-exempt members are left unchanged. It returns the
// change made, or nil.
func setSCIMRole(ctx context.Context, q *generated.Queries, orgID, userID uuid.UUID, member generated.GetOrgMemberForSCIMRoleRow, defaultRole string) (*SCIMRoleChange, error) {
	if member.Role == "owner" || member.ScimExempt {
		return nil, nil
	}
	groups, err := q.ListUserSCIMGroups(ctx, generated.ListUserSCIMGroupsParams{
		UserID: userID,
		OrgID:  orgID,
	})
	if err != nil {
		return nil, fmt.Errorf("list SCIM groups: %w", err)
	}
	effectiveRole := defaultRole
	highestRank := 0
	for _, g := range groups {
		if !g.MappedRole.Valid {
			continue
		}
		if rank, ok := scimRoleRank[g.MappedRole.String]; ok && rank > highestRank {
			highestRank = rank
			effectiveRole = g.MappedRole.String
		}
	}
	if effectiveRole == member.Role {
		return nil, nil
	}
	if err := q.UpdateOrgMemberRole(ctx, generated.UpdateOrgMemberRoleParams{
		OrgID:  orgID,
		UserID: userID,
		Role:   effectiveRole,
	}); err != nil {
		return nil, fmt.Errorf("update role: %w", err)
	}
	return &SCIMRoleChange{UserID: userID, OldRole: member.Role, NewRole: effectiveRole}, nil
}
