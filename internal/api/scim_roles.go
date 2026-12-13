// ABOUTME: Role recomputation from SCIM group mappings.
// ABOUTME: Called on group membership change and admin mapping change. Apply-on-write.
package api

import (
	"context"
	"log/slog"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/store"
)

// recomputeSCIMRole recalculates a user's org role based on their SCIM group
// memberships and the groups' mapped roles, through store.RecomputeSCIMRole. If
// the user is an owner or SCIM-exempt, their role is left unchanged. If no mapped
// roles exist, the defaultRole is used. scope holds what the caller observed, so
// the recomputation acts only while that still holds.
func (srv *Server) recomputeSCIMRole(ctx context.Context, orgID, userID uuid.UUID, defaultRole string, scope store.SCIMRoleScope) error {
	change, err := srv.store.RecomputeSCIMRole(ctx, orgID, userID, defaultRole, scope)
	if err != nil {
		return err
	}
	if change != nil {
		slog.InfoContext(ctx, "scim role recomputation changed role",
			slog.String("org_id", orgID.String()),
			slog.String("user_id", userID.String()),
			slog.String("old_role", change.OldRole),
			slog.String("new_role", change.NewRole),
		)
	}
	return nil
}
