// ABOUTME: Store methods for SCIM group and membership CRUD operations.
// ABOUTME: All methods use withOrgTx for dual-layer tenant isolation (orgID param + RLS).
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// CreateSCIMGroup inserts a new SCIM group for the given org. Returns the created row.
func (s *Store) CreateSCIMGroup(ctx context.Context, orgID uuid.UUID, externalID *string, displayName string) (*generated.ScimGroup, error) {
	var extID sql.NullString
	if externalID != nil {
		extID = sql.NullString{String: *externalID, Valid: true}
	}

	var row generated.ScimGroup
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		var err error
		row, err = q.CreateSCIMGroup(ctx, generated.CreateSCIMGroupParams{
			OrgID:       orgID,
			ExternalID:  extID,
			DisplayName: displayName,
		})
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("create scim group: %w", err)
	}
	return &row, nil
}

// GetSCIMGroup returns the SCIM group by ID within the given org, or (nil, nil) if not found.
func (s *Store) GetSCIMGroup(ctx context.Context, orgID uuid.UUID, id uuid.UUID) (*generated.ScimGroup, error) {
	var result *generated.ScimGroup
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		row, err := q.GetSCIMGroupByID(ctx, generated.GetSCIMGroupByIDParams{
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
		return nil, fmt.Errorf("get scim group: %w", err)
	}
	return result, nil
}

// GetSCIMGroupByExternalID returns the SCIM group matching (org_id, external_id),
// or (nil, nil) if not found.
func (s *Store) GetSCIMGroupByExternalID(ctx context.Context, orgID uuid.UUID, externalID string) (*generated.ScimGroup, error) {
	var result *generated.ScimGroup
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		row, err := q.GetSCIMGroupByExternalID(ctx, generated.GetSCIMGroupByExternalIDParams{
			OrgID:      orgID,
			ExternalID: sql.NullString{String: externalID, Valid: true},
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
		return nil, fmt.Errorf("get scim group by external id: %w", err)
	}
	return result, nil
}

// GetSCIMGroupByDisplayName returns the SCIM group matching (org_id, display_name),
// or (nil, nil) if not found.
func (s *Store) GetSCIMGroupByDisplayName(ctx context.Context, orgID uuid.UUID, displayName string) (*generated.ScimGroup, error) {
	var result *generated.ScimGroup
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		row, err := q.GetSCIMGroupByDisplayName(ctx, generated.GetSCIMGroupByDisplayNameParams{
			OrgID:       orgID,
			DisplayName: displayName,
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
		return nil, fmt.Errorf("get scim group by display name: %w", err)
	}
	return result, nil
}

// ListSCIMGroups returns all SCIM groups for the org with member counts,
// ordered by display_name.
func (s *Store) ListSCIMGroups(ctx context.Context, orgID uuid.UUID) ([]generated.ListSCIMGroupsRow, error) {
	var rows []generated.ListSCIMGroupsRow
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		var err error
		rows, err = q.ListSCIMGroups(ctx, orgID)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("list scim groups: %w", err)
	}
	return rows, err
}

// UpdateSCIMGroup updates the display name and external ID of a SCIM group.
func (s *Store) UpdateSCIMGroup(ctx context.Context, orgID uuid.UUID, id uuid.UUID, displayName string, externalID *string) error {
	var extID sql.NullString
	if externalID != nil {
		extID = sql.NullString{String: *externalID, Valid: true}
	}

	return s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		return q.UpdateSCIMGroup(ctx, generated.UpdateSCIMGroupParams{
			ID:          id,
			DisplayName: displayName,
			ExternalID:  extID,
			OrgID:       orgID,
		})
	})
}

// UpdateSCIMGroupMapping updates the mapped role and notification group for a SCIM group.
func (s *Store) UpdateSCIMGroupMapping(ctx context.Context, orgID uuid.UUID, id uuid.UUID, mappedRole *string, mappedGroupID *uuid.UUID) error {
	var role sql.NullString
	if mappedRole != nil {
		role = sql.NullString{String: *mappedRole, Valid: true}
	}
	var groupID uuid.NullUUID
	if mappedGroupID != nil {
		groupID = uuid.NullUUID{UUID: *mappedGroupID, Valid: true}
	}

	return s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		return q.UpdateSCIMGroupMapping(ctx, generated.UpdateSCIMGroupMappingParams{
			ID:            id,
			MappedRole:    role,
			MappedGroupID: groupID,
			OrgID:         orgID,
		})
	})
}

// SCIMMembership is a user's membership of a SCIM group, with the org
// membership it belongs to.
type SCIMMembership struct {
	UserID uuid.UUID
	// MemberSince is the created_at of the user's org_members row. It identifies
	// the org membership: a user who leaves the org and rejoins gets a new row.
	MemberSince time.Time
}

// DeleteSCIMGroup deletes a SCIM group by ID and returns the memberships it
// removed, read in the same transaction as the delete. Members who are not in
// the org are removed but not returned. The group row is locked first, so an add
// of a member in progress commits before the members are read, and later adds
// wait for the delete and then fail on the missing group.
func (s *Store) DeleteSCIMGroup(ctx context.Context, orgID uuid.UUID, id uuid.UUID) ([]SCIMMembership, error) {
	var removed []SCIMMembership
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		if err := q.LockSCIMGroupForDelete(ctx, generated.LockSCIMGroupForDeleteParams{
			ID:    id,
			OrgID: orgID,
		}); err != nil {
			return fmt.Errorf("lock group: %w", err)
		}
		rows, err := q.DeleteSCIMGroupMemberships(ctx, generated.DeleteSCIMGroupMembershipsParams{
			ScimGroupID: id,
			OrgID:       orgID,
		})
		if err != nil {
			return fmt.Errorf("delete members: %w", err)
		}
		removed = make([]SCIMMembership, 0, len(rows))
		for _, r := range rows {
			removed = append(removed, SCIMMembership{UserID: r.UserID, MemberSince: r.MemberSince})
		}
		return q.DeleteSCIMGroup(ctx, generated.DeleteSCIMGroupParams{
			ID:    id,
			OrgID: orgID,
		})
	})
	if err != nil {
		return nil, fmt.Errorf("delete scim group: %w", err)
	}
	return removed, nil
}

// AddSCIMGroupMember adds a user to a SCIM group. Idempotent — duplicate adds are ignored.
func (s *Store) AddSCIMGroupMember(ctx context.Context, scimGroupID, userID, orgID uuid.UUID) error {
	return s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		return q.AddSCIMGroupMember(ctx, generated.AddSCIMGroupMemberParams{
			ScimGroupID: scimGroupID,
			UserID:      userID,
			OrgID:       orgID,
		})
	})
}

// RemoveSCIMGroupMember removes a user from a SCIM group. It returns the
// MemberSince of the org membership the removed row belonged to, or nil if the
// user was not in the group or is not in the org.
func (s *Store) RemoveSCIMGroupMember(ctx context.Context, orgID uuid.UUID, scimGroupID, userID uuid.UUID) (*time.Time, error) {
	var memberSince *time.Time
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		since, err := q.RemoveSCIMGroupMember(ctx, generated.RemoveSCIMGroupMemberParams{
			ScimGroupID: scimGroupID,
			UserID:      userID,
			OrgID:       orgID,
		})
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		memberSince = &since
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("remove scim group member: %w", err)
	}
	return memberSince, nil
}

// ListSCIMGroupMemberships returns the SCIM group's members who are in the org,
// ordered by user ID, each with their org membership's MemberSince.
func (s *Store) ListSCIMGroupMemberships(ctx context.Context, orgID uuid.UUID, scimGroupID uuid.UUID) ([]SCIMMembership, error) {
	var result []SCIMMembership
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		rows, err := q.ListSCIMGroupMemberships(ctx, generated.ListSCIMGroupMembershipsParams{
			ScimGroupID: scimGroupID,
			OrgID:       orgID,
		})
		if err != nil {
			return err
		}
		result = make([]SCIMMembership, 0, len(rows))
		for _, r := range rows {
			result = append(result, SCIMMembership{UserID: r.UserID, MemberSince: r.MemberSince})
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("list scim group memberships: %w", err)
	}
	return result, nil
}

// ListSCIMGroupMembers returns all user IDs in the given SCIM group.
func (s *Store) ListSCIMGroupMembers(ctx context.Context, orgID uuid.UUID, scimGroupID uuid.UUID) ([]uuid.UUID, error) {
	var result []uuid.UUID
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		var err error
		result, err = q.ListSCIMGroupMembers(ctx, generated.ListSCIMGroupMembersParams{
			ScimGroupID: scimGroupID,
			OrgID:       orgID,
		})
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("list scim group members: %w", err)
	}
	return result, nil
}

// ListUserSCIMGroups returns all SCIM groups that the given user belongs to within the org.
func (s *Store) ListUserSCIMGroups(ctx context.Context, userID, orgID uuid.UUID) ([]generated.ScimGroup, error) {
	var rows []generated.ScimGroup
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		var err error
		rows, err = q.ListUserSCIMGroups(ctx, generated.ListUserSCIMGroupsParams{
			UserID: userID,
			OrgID:  orgID,
		})
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("list user scim groups: %w", err)
	}
	return rows, err
}

// CountOtherSCIMGroupsWithSameMapping counts how many other SCIM groups (excluding
// excludeGroupID) map to the same notification group and contain the given user.
func (s *Store) CountOtherSCIMGroupsWithSameMapping(ctx context.Context, orgID uuid.UUID, userID uuid.UUID, mappedGroupID uuid.UUID, excludeGroupID uuid.UUID) (int, error) {
	var count int32
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		var err error
		count, err = q.CountOtherSCIMGroupsWithSameMapping(ctx, generated.CountOtherSCIMGroupsWithSameMappingParams{
			UserID:        userID,
			MappedGroupID: uuid.NullUUID{UUID: mappedGroupID, Valid: true},
			ID:            excludeGroupID,
			OrgID:         orgID,
		})
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("count other scim groups with same mapping: %w", err)
	}
	return int(count), nil
}
