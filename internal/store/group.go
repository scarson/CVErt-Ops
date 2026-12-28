// ABOUTME: Store methods for group and group membership management.
// ABOUTME: All methods are org-scoped; soft-delete preserves data for audit trails.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/google/uuid"

	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// CreateGroup inserts a new group for the given org. Returns the created group.
func (s *Store) CreateGroup(ctx context.Context, orgID uuid.UUID, name, description string) (*generated.Group, error) {
	var row generated.Group
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		var err error
		row, err = q.CreateGroup(ctx, generated.CreateGroupParams{
			OrgID:       orgID,
			Name:        name,
			Description: description,
		})
		if err != nil {
			return fmt.Errorf("create group: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &row, nil
}

// GetGroup returns the group with the given id within orgID, or (nil, nil) if not
// found or soft-deleted.
func (s *Store) GetGroup(ctx context.Context, orgID, id uuid.UUID) (*generated.Group, error) {
	var result *generated.Group
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		row, err := q.GetGroup(ctx, generated.GetGroupParams{
			ID:    id,
			OrgID: orgID,
		})
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("get group: %w", err)
		}
		result = &row
		return nil
	})
	return result, err
}

// ListOrgGroups returns all non-deleted groups for an org ordered by name.
func (s *Store) ListOrgGroups(ctx context.Context, orgID uuid.UUID) ([]generated.Group, error) {
	var rows []generated.Group
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		var err error
		rows, err = q.ListOrgGroups(ctx, orgID)
		if err != nil {
			return fmt.Errorf("list org groups: %w", err)
		}
		return nil
	})
	return rows, err
}

// UpdateGroup applies edit to the name and description of a group and returns the group as
// it was before and after, or (nil, nil, nil) if it is not found or soft-deleted. See editRow.
func (s *Store) UpdateGroup(ctx context.Context, orgID, id uuid.UUID, edit func(group *generated.Group) error) (before, after *generated.Group, err error) {
	return editRow(ctx, s, orgID, "group",
		func(q *generated.Queries) (generated.Group, error) {
			return q.GetGroupForUpdate(ctx, generated.GetGroupForUpdateParams{ID: id, OrgID: orgID})
		},
		edit,
		func(q *generated.Queries, group *generated.Group) (generated.Group, error) {
			return q.UpdateGroup(ctx, generated.UpdateGroupParams{
				ID:          id,
				OrgID:       orgID,
				Name:        group.Name,
				Description: group.Description,
			})
		})
}

// SoftDeleteGroup marks the group as deleted. Members are preserved in the database.
func (s *Store) SoftDeleteGroup(ctx context.Context, orgID, id uuid.UUID) error {
	return s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		if err := q.SoftDeleteGroup(ctx, generated.SoftDeleteGroupParams{
			ID:    id,
			OrgID: orgID,
		}); err != nil {
			return fmt.Errorf("soft delete group: %w", err)
		}
		return nil
	})
}

// AddGroupMember adds userID to the group if the user is a member of orgID.
// eligible reports whether the user is an org member, deactivated members
// included; inserted reports whether a row was written. A repeat add of a
// member is eligible and not inserted; a non-member is neither.
func (s *Store) AddGroupMember(ctx context.Context, orgID, groupID, userID uuid.UUID) (eligible, inserted bool, err error) {
	err = s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		row, qErr := q.AddGroupMember(ctx, generated.AddGroupMemberParams{
			OrgID:   orgID,
			GroupID: groupID,
			UserID:  userID,
		})
		if qErr != nil {
			return fmt.Errorf("add group member: %w", qErr)
		}
		eligible, inserted = row.Eligible, row.Inserted
		return nil
	})
	if err != nil {
		return false, false, err
	}
	return eligible, inserted, nil
}

// RemoveGroupMember removes userID from groupID within orgID. It reports false if the user
// was not a member of the group.
func (s *Store) RemoveGroupMember(ctx context.Context, orgID, groupID, userID uuid.UUID) (bool, error) {
	var changed int64
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		var err error
		changed, err = q.RemoveGroupMember(ctx, generated.RemoveGroupMemberParams{
			GroupID: groupID,
			UserID:  userID,
			OrgID:   orgID,
		})
		return err
	})
	if err != nil {
		return false, fmt.Errorf("remove group member: %w", err)
	}
	return changed > 0, nil
}

// ListGroupMembers returns all members of groupID within orgID, ordered by display name.
func (s *Store) ListGroupMembers(ctx context.Context, orgID, groupID uuid.UUID) ([]generated.ListGroupMembersRow, error) {
	var rows []generated.ListGroupMembersRow
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		var err error
		rows, err = q.ListGroupMembers(ctx, generated.ListGroupMembersParams{
			GroupID: groupID,
			OrgID:   orgID,
		})
		if err != nil {
			return fmt.Errorf("list group members: %w", err)
		}
		return nil
	})
	return rows, err
}

// GetGroupIfActive returns the group if it exists and is not soft-deleted,
// or (nil, nil) if not found or deleted.
func (s *Store) GetGroupIfActive(ctx context.Context, orgID uuid.UUID, id uuid.UUID) (*generated.Group, error) {
	var result *generated.Group
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		row, err := q.GetGroupIfActive(ctx, generated.GetGroupIfActiveParams{
			ID:    id,
			OrgID: orgID,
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
		return nil, fmt.Errorf("get group if active: %w", err)
	}
	return result, nil
}

// AddGroupMemberSCIMManaged adds a user to the group with scim_managed=true, on
// behalf of the SCIM group scimGroupID that is mapped to it. The user is added only
// while they are a member of the org and of that SCIM group; otherwise the call
// does nothing. Idempotent — ON CONFLICT DO NOTHING preserves existing memberships
// (including manual ones).
func (s *Store) AddGroupMemberSCIMManaged(ctx context.Context, groupID, scimGroupID, userID, orgID uuid.UUID) error {
	return s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		if err := q.AddGroupMemberSCIMManaged(ctx, generated.AddGroupMemberSCIMManagedParams{
			GroupID:     groupID,
			UserID:      userID,
			OrgID:       orgID,
			ScimGroupID: scimGroupID,
		}); err != nil {
			return fmt.Errorf("add group member scim managed: %w", err)
		}
		return nil
	})
}

// RemoveSCIMManagedGroupMember removes a user from a group only if their
// membership is scim_managed=true. Manual memberships are left intact.
func (s *Store) RemoveSCIMManagedGroupMember(ctx context.Context, groupID, userID, orgID uuid.UUID) error {
	return s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		if err := q.RemoveSCIMManagedGroupMember(ctx, generated.RemoveSCIMManagedGroupMemberParams{
			GroupID: groupID,
			UserID:  userID,
			OrgID:   orgID,
		}); err != nil {
			return fmt.Errorf("remove scim managed group member: %w", err)
		}
		return nil
	})
}
