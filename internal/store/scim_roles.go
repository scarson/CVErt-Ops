// ABOUTME: Role recomputation from SCIM group mappings, run as one store transaction.
// ABOUTME: Sets a member's org role to the highest role mapped by their SCIM groups, or the default role.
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

// SCIMRoleScope limits a recomputation to the situation the caller observed. A
// SCIM request reads what it acts on (a group's members, the row it removed) in
// one transaction and recomputes later in another; each set field is checked
// again inside the recomputation's transaction, and if it no longer holds, the
// role is left unchanged. The zero value checks nothing.
type SCIMRoleScope struct {
	// MemberSince, if set, is the MemberSince of the org membership the caller
	// observed. A different value means the user left the org and rejoined since,
	// and the new membership is not the one the caller acted for.
	MemberSince *time.Time
	// InSCIMGroup, if set, requires the user to be in this SCIM group: a caller
	// that just added them acts only while they are still in it. If they have left
	// it, whatever removed them recomputes.
	InSCIMGroup uuid.NullUUID
	// OnlyIfRoleMapped, if set, recomputes only if this SCIM group maps a role,
	// read in the recomputation's transaction rather than when the caller read the
	// group.
	OnlyIfRoleMapped uuid.NullUUID
}

// RecomputeSCIMRole sets userID's role in orgID from their SCIM group memberships:
// the highest role mapped by any of their SCIM groups, or defaultRole if none
// maps a role. Owners and SCIM-exempt members are left unchanged, as is a user
// who is not a member of the org or does not match scope. It returns the change
// made, or nil if the role was not changed.
//
// The membership row is locked first (FOR NO KEY UPDATE), and the scope checks,
// the reads and the write run in one transaction, so a removal of the membership
// cannot commit between them.
func (s *Store) RecomputeSCIMRole(ctx context.Context, orgID, userID uuid.UUID, defaultRole string, scope SCIMRoleScope) (*SCIMRoleChange, error) {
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
		if scope.MemberSince != nil && !member.CreatedAt.Equal(*scope.MemberSince) {
			return nil
		}
		if scope.InSCIMGroup.Valid {
			inGroup, err := q.IsSCIMGroupMember(ctx, generated.IsSCIMGroupMemberParams{
				ScimGroupID: scope.InSCIMGroup.UUID,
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
		if scope.OnlyIfRoleMapped.Valid {
			mapped, err := q.SCIMGroupMapsRole(ctx, generated.SCIMGroupMapsRoleParams{
				ID:    scope.OnlyIfRoleMapped.UUID,
				OrgID: orgID,
			})
			if err != nil {
				return fmt.Errorf("check SCIM group role mapping: %w", err)
			}
			if !mapped {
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
