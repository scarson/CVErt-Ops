// ABOUTME: Follow-up work for SCIM group changes whose role changes the store made in the same transaction.
// ABOUTME: Logs role changes, syncs the mapped notification group and writes the requests' audit entries.
package api

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/audit"
	"github.com/scarson/cvert-ops/internal/store"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// logSCIMRoleChanges logs role changes made by a SCIM group change.
func logSCIMRoleChanges(ctx context.Context, orgID uuid.UUID, changes ...store.SCIMRoleChange) {
	for _, c := range changes {
		slog.InfoContext(ctx, "scim role recomputation changed role",
			slog.String("org_id", orgID.String()),
			slog.String("target_user_id", c.UserID.String()),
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
			slog.ErrorContext(ctx, "scim: sync notif group add", "target_user_id", userID, "error", err)
		}
		return
	}
	if err := srv.syncNotifGroupRemove(ctx, orgID, userID, change.MappedGroupID.UUID, scimGroupID); err != nil {
		slog.ErrorContext(ctx, "scim: sync notif group remove", "target_user_id", userID, "error", err)
	}
}

// scimGroupAuditEntry is the audit entry of a SCIM group request.
func scimGroupAuditEntry(ctx context.Context, orgID uuid.UUID, action string, groupID uuid.UUID, displayName string) audit.Entry {
	return audit.Entry{
		OrgID:      orgID,
		Action:     action,
		EntityType: "scim_group",
		EntityID:   groupID.String(),
		EntityName: displayName,
		Success:    true,
		Metadata:   map[string]any{"source": "scim", "scim_config_id": ctx.Value(ctxSCIMConfigID).(uuid.UUID).String()},
	}
}

// failSCIMGroupRequest records a SCIM group request that stopped partway as a
// failed audit entry and answers with status. Changes the request made before it
// stopped stay committed; the entry records that the request did not complete.
func (srv *Server) failSCIMGroupRequest(w http.ResponseWriter, r *http.Request, entry audit.Entry, status int, detail string) {
	entry.Success = false
	srv.auditLog(r, entry)
	writeSCIMError(w, status, "", detail)
}

// reloadSCIMGroup reads the SCIM group for a response at the end of a request
// that changed it. If the group is gone (deleted while the request ran) it
// answers 404, and if the read fails 500, recording entry as failed; ok is false
// then, and the caller must stop.
func (srv *Server) reloadSCIMGroup(w http.ResponseWriter, r *http.Request, entry audit.Entry, orgID, groupID uuid.UUID) (*generated.ScimGroup, bool) {
	group, err := srv.store.GetSCIMGroup(r.Context(), orgID, groupID)
	if err != nil {
		slog.ErrorContext(r.Context(), "scim: reload group", "error", err)
		srv.failSCIMGroupRequest(w, r, entry, http.StatusInternalServerError, "internal error")
		return nil, false
	}
	if group == nil {
		srv.failSCIMGroupRequest(w, r, entry, http.StatusNotFound, "group not found")
		return nil, false
	}
	return group, true
}
