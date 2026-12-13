// ABOUTME: Follow-up work for SCIM group changes whose role changes the store made in the same transaction.
// ABOUTME: Logs role changes and syncs the mapped notification group after a member add or removal.
package api

import (
	"context"
	"log/slog"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/store"
)

// logSCIMRoleChanges logs role changes made by a SCIM group change.
func logSCIMRoleChanges(ctx context.Context, orgID uuid.UUID, changes ...store.SCIMRoleChange) {
	for _, c := range changes {
		slog.InfoContext(ctx, "scim role recomputation changed role",
			slog.String("org_id", orgID.String()),
			slog.String("user_id", c.UserID.String()),
			slog.String("old_role", c.OldRole),
			slog.String("new_role", c.NewRole),
		)
	}
}

// finishSCIMMemberChange logs the role change of a SCIM group member add or
// removal, which the store made in the same transaction, and adds the member to
// or removes them from the SCIM group's mapped notification group. Members who
// are not in the org or are SCIM-exempt are not synced.
func (srv *Server) finishSCIMMemberChange(ctx context.Context, orgID, userID, scimGroupID uuid.UUID, change store.SCIMMemberChange, added bool) {
	if change.RoleChange != nil {
		logSCIMRoleChanges(ctx, orgID, *change.RoleChange)
	}
	if !change.OrgMember || change.SCIMExempt || !change.MappedGroupID.Valid {
		return
	}
	if added {
		if err := srv.syncNotifGroupAdd(ctx, orgID, userID, change.MappedGroupID.UUID, scimGroupID); err != nil {
			slog.ErrorContext(ctx, "scim: sync notif group add", "user_id", userID, "error", err)
		}
		return
	}
	if err := srv.syncNotifGroupRemove(ctx, orgID, userID, change.MappedGroupID.UUID, scimGroupID); err != nil {
		slog.ErrorContext(ctx, "scim: sync notif group remove", "user_id", userID, "error", err)
	}
}
