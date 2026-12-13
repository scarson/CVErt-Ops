// ABOUTME: Role recomputation from SCIM group mappings, run as one store transaction.
// ABOUTME: Sets a member's org role to the highest role mapped by their SCIM groups, or the default role.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/google/uuid"

	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// scimRoleRank maps SCIM-assignable roles to a numeric rank for comparison.
// Owner is excluded — SCIM never assigns owner.
var scimRoleRank = map[string]int{
	"viewer": 1,
	"member": 2,
	"admin":  3,
}

// SCIMRoleChange is a role change made by RecomputeSCIMRole.
type SCIMRoleChange struct {
	OldRole string
	NewRole string
}

// RecomputeSCIMRole sets userID's role in orgID from their SCIM group memberships:
// the highest role mapped by any of their SCIM groups, or defaultRole if none
// maps a role. Owners and SCIM-exempt members are left unchanged, as is a user
// who is not a member of the org. It returns the change made, or nil if the role
// was not changed.
//
// actingSCIMGroup, when valid, names the SCIM group the caller acts for, such as
// the group whose mapping changed. If the user is no longer in that group, the
// role is left unchanged: the caller listed the user before a change it does not
// know about, such as a removal from the org followed by a rejoin, and the new
// membership is not the one it acted for. The membership row is locked first, and
// the check, the reads and the write all run in one transaction, so a removal
// cannot commit between them.
func (s *Store) RecomputeSCIMRole(ctx context.Context, orgID, userID uuid.UUID, defaultRole string, actingSCIMGroup uuid.NullUUID) (*SCIMRoleChange, error) {
	var change *SCIMRoleChange
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		member, err := q.GetOrgMemberForSCIMRole(ctx, generated.GetOrgMemberForSCIMRoleParams{
			OrgID:  orgID,
			UserID: userID,
		})
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read membership: %w", err)
		}
		if member.Role == "owner" || member.ScimExempt {
			return nil
		}
		if actingSCIMGroup.Valid {
			inGroup, err := q.IsSCIMGroupMember(ctx, generated.IsSCIMGroupMemberParams{
				ScimGroupID: actingSCIMGroup.UUID,
				UserID:      userID,
				OrgID:       orgID,
			})
			if err != nil {
				return fmt.Errorf("check SCIM group membership: %w", err)
			}
			if !inGroup {
				return nil
			}
		}

		groups, err := q.ListUserSCIMGroups(ctx, generated.ListUserSCIMGroupsParams{
			UserID: userID,
			OrgID:  orgID,
		})
		if err != nil {
			return fmt.Errorf("list SCIM groups: %w", err)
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
			return nil
		}
		if err := q.UpdateOrgMemberRole(ctx, generated.UpdateOrgMemberRoleParams{
			OrgID:  orgID,
			UserID: userID,
			Role:   effectiveRole,
		}); err != nil {
			return fmt.Errorf("update role: %w", err)
		}
		change = &SCIMRoleChange{OldRole: member.Role, NewRole: effectiveRole}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("recompute SCIM role: %w", err)
	}
	return change, nil
}
