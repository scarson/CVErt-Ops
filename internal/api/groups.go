// ABOUTME: HTTP handlers for group management: CRUD, soft-delete, and member management.
// ABOUTME: Routes use chi middleware for per-group RBAC enforcement.
package api

import (
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/scarson/cvert-ops/internal/audit"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// groupNameInUse is the 409 detail when another group of the org has the name.
const groupNameInUse = "a group with this name already exists"

// groupEntry is the JSON representation of a group in responses.
type groupEntry struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	CreatedAt   string `json:"created_at"`
}

// createGroupBody is the request body for POST /groups.
type createGroupBody struct {
	Name        string `json:"name" maxLength:"255"`
	Description string `json:"description" maxLength:"1000"`
}

// updateGroupBody is the request body for PATCH /groups/{id}.
// Pointer fields allow distinguishing "omitted" from "set to zero value".
type updateGroupBody struct {
	Name        *string `json:"name,omitempty" maxLength:"255"`
	Description *string `json:"description,omitempty" maxLength:"1000"`
}

// addGroupMemberBody is the request body for POST /groups/{id}/members.
type addGroupMemberBody struct {
	UserID string `json:"user_id"`
}

// groupMemberEntry is one row in the GET /groups/{id}/members response.
type groupMemberEntry struct {
	UserID      string `json:"user_id"`
	Email       string `json:"email"`
	DisplayName string `json:"display_name"`
	JoinedAt    string `json:"joined_at"`
}

// createGroupHandler handles POST /api/v1/orgs/{org_id}/groups.
// Requires admin+.
func (srv *Server) createGroupHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}

	var req createGroupBody
	if !decodeJSON(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
			&huma.ErrorDetail{Message: "name is required", Location: "body.name"})
		return
	}

	req.Name = strings.TrimSpace(req.Name)
	for _, detail := range []*huma.ErrorDetail{nameTooLong(req.Name), textTooLong("description", req.Description, maxDescriptionLength)} {
		if detail != nil {
			writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", detail)
			return
		}
	}

	group, err := srv.store.CreateGroup(r.Context(), orgID, req.Name, req.Description)
	if isUniqueViolation(err) {
		writeProblem(w, http.StatusConflict, groupNameInUse)
		return
	}
	if err != nil {
		slog.ErrorContext(r.Context(), "create group", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}

	writeLocation(w, r, group.ID.String())
	writeJSON(w, http.StatusCreated, groupEntry{
		ID:          group.ID.String(),
		Name:        group.Name,
		Description: group.Description,
		CreatedAt:   group.CreatedAt.Format(time.RFC3339),
	})
	srv.auditLog(r, audit.Entry{
		OrgID:      orgID,
		Action:     "create",
		EntityType: "group",
		EntityID:   group.ID.String(),
		EntityName: group.Name,
		Success:    true,
		NewState:   map[string]any{"name": group.Name, "description": group.Description},
	})
}

// listGroupsHandler handles GET /api/v1/orgs/{org_id}/groups.
// Requires viewer+.
func (srv *Server) listGroupsHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}

	rows, err := srv.store.ListOrgGroups(r.Context(), orgID)
	if err != nil {
		slog.ErrorContext(r.Context(), "list groups", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}

	entries := make([]groupEntry, 0, len(rows))
	for _, g := range rows {
		entries = append(entries, groupEntry{
			ID:          g.ID.String(),
			Name:        g.Name,
			Description: g.Description,
			CreatedAt:   g.CreatedAt.Format(time.RFC3339),
		})
	}
	writeList(w, entries, "")
}

// getGroupHandler handles GET /api/v1/orgs/{org_id}/groups/{group_id}.
// Requires viewer+.
func (srv *Server) getGroupHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}

	groupID, err := uuid.Parse(chi.URLParam(r, "group_id"))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid group_id")
		return
	}

	group, err := srv.store.GetGroup(r.Context(), orgID, groupID)
	if err != nil {
		slog.ErrorContext(r.Context(), "get group", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if group == nil {
		writeProblem(w, http.StatusNotFound, "group not found")
		return
	}

	writeJSON(w, http.StatusOK, groupEntry{
		ID:          group.ID.String(),
		Name:        group.Name,
		Description: group.Description,
		CreatedAt:   group.CreatedAt.Format(time.RFC3339),
	})
}

// updateGroupHandler handles PATCH /api/v1/orgs/{org_id}/groups/{group_id}.
// Requires admin+. Uses pointer DTO to distinguish omitted from empty fields.
func (srv *Server) updateGroupHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}

	groupID, err := uuid.Parse(chi.URLParam(r, "group_id"))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid group_id")
		return
	}

	var req updateGroupBody
	if !decodeJSON(w, r, &req) {
		return
	}

	// Validate provided name is not empty.
	if req.Name != nil && strings.TrimSpace(*req.Name) == "" {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
			&huma.ErrorDetail{Message: "name must not be empty", Location: "body.name"})
		return
	}

	if req.Name != nil {
		if detail := nameTooLong(strings.TrimSpace(*req.Name)); detail != nil {
			writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", detail)
			return
		}
	}

	existing, group, err := srv.store.UpdateGroup(r.Context(), orgID, groupID, func(group *generated.Group) error {
		if req.Name != nil {
			group.Name = strings.TrimSpace(*req.Name)
		}
		if req.Description != nil && *req.Description != group.Description {
			if detail := textTooLong("description", *req.Description, maxDescriptionLength); detail != nil {
				return invalidEdit(detail)
			}
			group.Description = *req.Description
		}
		return nil
	})
	if err != nil {
		writeEditError(w, r, err, "update group", "", groupNameInUse)
		return
	}
	if group == nil {
		writeProblem(w, http.StatusNotFound, "group not found")
		return
	}

	writeJSON(w, http.StatusOK, groupEntry{
		ID:          group.ID.String(),
		Name:        group.Name,
		Description: group.Description,
		CreatedAt:   group.CreatedAt.Format(time.RFC3339),
	})
	srv.auditLog(r, audit.Entry{
		OrgID:      orgID,
		Action:     "update",
		EntityType: "group",
		EntityID:   groupID.String(),
		EntityName: group.Name,
		Success:    true,
		OldState:   map[string]any{"name": existing.Name, "description": existing.Description},
		NewState:   map[string]any{"name": group.Name, "description": group.Description},
	})
}

// deleteGroupHandler handles DELETE /api/v1/orgs/{org_id}/groups/{group_id}.
// Requires admin+. Performs a soft delete.
func (srv *Server) deleteGroupHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}

	groupID, err := uuid.Parse(chi.URLParam(r, "group_id"))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid group_id")
		return
	}

	// Verify group exists before deleting.
	current, err := srv.store.GetGroup(r.Context(), orgID, groupID)
	if err != nil {
		slog.ErrorContext(r.Context(), "get group for delete", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if current == nil {
		writeProblem(w, http.StatusNotFound, "not found")
		return
	}

	if err := srv.store.SoftDeleteGroup(r.Context(), orgID, groupID); err != nil {
		slog.ErrorContext(r.Context(), "delete group", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	srv.auditLog(r, audit.Entry{
		OrgID:      orgID,
		Action:     "delete",
		EntityType: "group",
		EntityID:   groupID.String(),
		EntityName: current.Name,
		Success:    true,
		OldState:   map[string]any{"name": current.Name, "description": current.Description},
	})
	w.WriteHeader(http.StatusNoContent)
}

// requireGroup returns the group a sub-resource belongs to. If the org has no such group,
// or it is deleted, it writes 404 and returns false.
func (srv *Server) requireGroup(w http.ResponseWriter, r *http.Request, orgID, groupID uuid.UUID) (*generated.Group, bool) {
	group, err := srv.store.GetGroup(r.Context(), orgID, groupID)
	if err != nil {
		slog.ErrorContext(r.Context(), "get group", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return nil, false
	}
	if group == nil {
		writeProblem(w, http.StatusNotFound, "group not found")
		return nil, false
	}
	return group, true
}

// listGroupMembersHandler handles GET /api/v1/orgs/{org_id}/groups/{group_id}/members.
// Requires viewer+.
func (srv *Server) listGroupMembersHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}

	groupID, err := uuid.Parse(chi.URLParam(r, "group_id"))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid group_id")
		return
	}

	if _, ok := srv.requireGroup(w, r, orgID, groupID); !ok {
		return
	}

	rows, err := srv.store.ListGroupMembers(r.Context(), orgID, groupID)
	if err != nil {
		slog.ErrorContext(r.Context(), "list group members", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}

	entries := make([]groupMemberEntry, 0, len(rows))
	for _, m := range rows {
		entries = append(entries, groupMemberEntry{
			UserID:      m.UserID.String(),
			Email:       m.Email,
			DisplayName: m.DisplayName,
			JoinedAt:    m.CreatedAt.Format(time.RFC3339),
		})
	}
	writeList(w, entries, "")
}

// addGroupMemberHandler handles POST /api/v1/orgs/{org_id}/groups/{group_id}/members.
// Requires admin+.
func (srv *Server) addGroupMemberHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}

	groupID, err := uuid.Parse(chi.URLParam(r, "group_id"))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid group_id")
		return
	}

	group, ok := srv.requireGroup(w, r, orgID, groupID)
	if !ok {
		return
	}

	var req addGroupMemberBody
	if !decodeJSON(w, r, &req) {
		return
	}

	userID, err := uuid.Parse(req.UserID)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid user_id")
		return
	}

	eligible, inserted, err := srv.store.AddGroupMember(r.Context(), orgID, groupID, userID)
	if err != nil {
		slog.ErrorContext(r.Context(), "add group member", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if !eligible {
		writeProblem(w, http.StatusNotFound, "user not found in org")
		return
	}
	if !inserted {
		// Already a member of the group: nothing changed, so nothing to audit.
		w.WriteHeader(http.StatusNoContent)
		return
	}
	srv.auditLog(r, audit.Entry{
		OrgID:      orgID,
		Action:     "add",
		EntityType: "group_member",
		EntityID:   groupID.String(),
		EntityName: group.Name,
		Success:    true,
		NewState:   map[string]any{"user_id": userID.String(), "group_id": groupID.String()},
	})
	w.WriteHeader(http.StatusNoContent)
}

// removeGroupMemberHandler handles DELETE /api/v1/orgs/{org_id}/groups/{group_id}/members/{user_id}.
// Requires admin+.
func (srv *Server) removeGroupMemberHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}

	groupID, err := uuid.Parse(chi.URLParam(r, "group_id"))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid group_id")
		return
	}

	group, ok := srv.requireGroup(w, r, orgID, groupID)
	if !ok {
		return
	}

	userID, err := uuid.Parse(chi.URLParam(r, "user_id"))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid user_id")
		return
	}

	removed, err := srv.store.RemoveGroupMember(r.Context(), orgID, groupID, userID)
	if err != nil {
		slog.ErrorContext(r.Context(), "remove group member", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if !removed {
		// Not a member of the group: nothing changed, so nothing to audit.
		w.WriteHeader(http.StatusNoContent)
		return
	}
	srv.auditLog(r, audit.Entry{
		OrgID:      orgID,
		Action:     "remove",
		EntityType: "group_member",
		EntityID:   groupID.String(),
		EntityName: group.Name,
		Success:    true,
		OldState:   map[string]any{"user_id": userID.String(), "group_id": groupID.String()},
	})
	w.WriteHeader(http.StatusNoContent)
}
