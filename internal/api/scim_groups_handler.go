// ABOUTME: SCIM 2.0 Group endpoint handlers (RFC 7644 §3).
// ABOUTME: Mounted as chi handlers on /scim/v2/Groups. Supports create, get, list, replace, patch, delete.
package api

import (
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/audit"
	"github.com/scarson/cvert-ops/internal/store"
)

// scimGroupRequest is the JSON body for POST and PUT /Groups.
type scimGroupRequest struct {
	ExternalID  string            `json:"externalId"`
	DisplayName string            `json:"displayName"`
	Members     []SCIMGroupMember `json:"members"`
}

// memberFilterRE extracts a user UUID from a SCIM path filter expression like
// members[value eq "some-uuid"].
var memberFilterRE = regexp.MustCompile(`(?i)^members\[value\s+eq\s+"(.+)"\]$`)

// scimCreateGroup handles POST /Groups.
func (srv *Server) scimCreateGroup(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	orgID := ctx.Value(ctxOrgID).(uuid.UUID)

	slog.InfoContext(ctx, "scim create group", slog.String("org_id", orgID.String()))

	var body scimGroupRequest
	if !decodeSCIMBody(w, r, &body, "invalidValue") {
		return
	}

	if strings.TrimSpace(body.DisplayName) == "" {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "displayName is required")
		return
	}

	var externalID *string
	if body.ExternalID != "" {
		externalID = &body.ExternalID
	}

	group, err := srv.store.CreateSCIMGroup(ctx, orgID, externalID, body.DisplayName)
	if err != nil {
		if strings.Contains(err.Error(), "duplicate key") || strings.Contains(err.Error(), "unique constraint") {
			writeSCIMError(w, http.StatusConflict, "uniqueness", "group displayName already exists in this organization")
			return
		}
		slog.ErrorContext(ctx, "scim: create group", "error", err)
		writeSCIMError(w, http.StatusInternalServerError, "", "internal error")
		return
	}

	// Get default_role for role recomputation.
	cfg, err := srv.store.GetSCIMConfig(ctx, orgID)
	if err != nil {
		slog.ErrorContext(ctx, "scim: get config for role recompute", "error", err)
		writeSCIMError(w, http.StatusInternalServerError, "", "internal error")
		return
	}
	defaultRole := "viewer"
	if cfg != nil {
		defaultRole = cfg.DefaultRole
	}

	// Process initial members.
	for _, m := range body.Members {
		userID, parseErr := uuid.Parse(m.Value)
		if parseErr != nil {
			continue
		}
		if addErr := srv.store.AddSCIMGroupMember(ctx, group.ID, userID, orgID); addErr != nil {
			slog.ErrorContext(ctx, "scim: add group member", "group_id", group.ID, "user_id", userID, "error", addErr)
			continue
		}
		srv.processGroupMemberAdd(ctx, orgID, userID, group.ID, group.MappedRole.Valid, group.MappedGroupID, defaultRole)
	}

	// Load members for response.
	memberIDs, err := srv.store.ListSCIMGroupMembers(ctx, orgID, group.ID)
	if err != nil {
		slog.ErrorContext(ctx, "scim: list members after create", "error", err)
	}

	srv.auditLog(r, audit.Entry{
		OrgID:      orgID,
		Action:     "create",
		EntityType: "scim_group",
		EntityID:   group.ID.String(),
		EntityName: group.DisplayName,
		Success:    true,
		Metadata:   map[string]any{"source": "scim", "scim_config_id": ctx.Value(ctxSCIMConfigID).(uuid.UUID).String()},
	})

	resp := srv.buildSCIMGroupResponse(r, group.ID.String(), group.ExternalID.String, group.DisplayName, group.CreatedAt.Format("2006-01-02T15:04:05Z"), group.UpdatedAt.Format("2006-01-02T15:04:05Z"), memberIDs)
	writeSCIMJSON(w, http.StatusCreated, resp)
}

// scimGetGroup handles GET /Groups/{id}.
func (srv *Server) scimGetGroup(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	orgID := ctx.Value(ctxOrgID).(uuid.UUID)

	slog.InfoContext(ctx, "scim get group", slog.String("org_id", orgID.String()))

	groupIDStr := chi.URLParam(r, "id")
	groupID, err := uuid.Parse(groupIDStr)
	if err != nil {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "invalid group id")
		return
	}

	group, err := srv.store.GetSCIMGroup(ctx, orgID, groupID)
	if err != nil {
		slog.ErrorContext(ctx, "scim: get group", "error", err)
		writeSCIMError(w, http.StatusInternalServerError, "", "internal error")
		return
	}
	if group == nil {
		writeSCIMError(w, http.StatusNotFound, "", "group not found")
		return
	}

	memberIDs, err := srv.store.ListSCIMGroupMembers(ctx, orgID, group.ID)
	if err != nil {
		slog.ErrorContext(ctx, "scim: list group members", "error", err)
		writeSCIMError(w, http.StatusInternalServerError, "", "internal error")
		return
	}

	resp := srv.buildSCIMGroupResponse(r, group.ID.String(), group.ExternalID.String, group.DisplayName, group.CreatedAt.Format("2006-01-02T15:04:05Z"), group.UpdatedAt.Format("2006-01-02T15:04:05Z"), memberIDs)
	writeSCIMJSON(w, http.StatusOK, resp)
}

// scimListGroups handles GET /Groups with optional filtering.
func (srv *Server) scimListGroups(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	orgID := ctx.Value(ctxOrgID).(uuid.UUID)

	slog.InfoContext(ctx, "scim list groups", slog.String("org_id", orgID.String()))

	filterStr := r.URL.Query().Get("filter")
	exprs, err := parseSCIMFilter(filterStr)
	if err != nil {
		writeSCIMError(w, http.StatusBadRequest, "invalidFilter", err.Error())
		return
	}

	groups, err := srv.store.ListSCIMGroups(ctx, orgID)
	if err != nil {
		slog.ErrorContext(ctx, "scim: list groups", "error", err)
		writeSCIMError(w, http.StatusInternalServerError, "", "internal error")
		return
	}

	// Apply filters in-memory (group counts are small).
	var filtered []any
	for _, g := range groups {
		if matchesSCIMGroupFilter(g.ID.String(), g.ExternalID.String, g.DisplayName, exprs) {
			memberIDs, mErr := srv.store.ListSCIMGroupMembers(ctx, orgID, g.ID)
			if mErr != nil {
				slog.ErrorContext(ctx, "scim: list group members for list", "group_id", g.ID, "error", mErr)
				continue
			}
			resp := srv.buildSCIMGroupResponse(r, g.ID.String(), g.ExternalID.String, g.DisplayName, g.CreatedAt.Format("2006-01-02T15:04:05Z"), g.UpdatedAt.Format("2006-01-02T15:04:05Z"), memberIDs)
			filtered = append(filtered, resp)
		}
	}

	if filtered == nil {
		filtered = []any{}
	}

	writeSCIMJSON(w, http.StatusOK, SCIMListResponse{
		Schemas:      []string{"urn:ietf:params:scim:api:messages:2.0:ListResponse"},
		TotalResults: len(filtered),
		ItemsPerPage: len(filtered),
		StartIndex:   1,
		Resources:    filtered,
	})
}

// scimReplaceGroup handles PUT /Groups/{id}.
func (srv *Server) scimReplaceGroup(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	orgID := ctx.Value(ctxOrgID).(uuid.UUID)

	slog.InfoContext(ctx, "scim replace group", slog.String("org_id", orgID.String()))

	groupIDStr := chi.URLParam(r, "id")
	groupID, err := uuid.Parse(groupIDStr)
	if err != nil {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "invalid group id")
		return
	}

	group, err := srv.store.GetSCIMGroup(ctx, orgID, groupID)
	if err != nil {
		slog.ErrorContext(ctx, "scim: get group for replace", "error", err)
		writeSCIMError(w, http.StatusInternalServerError, "", "internal error")
		return
	}
	if group == nil {
		writeSCIMError(w, http.StatusNotFound, "", "group not found")
		return
	}

	var body scimGroupRequest
	if !decodeSCIMBody(w, r, &body, "invalidValue") {
		return
	}

	if strings.TrimSpace(body.DisplayName) == "" {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "displayName is required")
		return
	}

	var externalID *string
	if body.ExternalID != "" {
		externalID = &body.ExternalID
	}

	if err := srv.store.UpdateSCIMGroup(ctx, orgID, groupID, body.DisplayName, externalID); err != nil {
		if strings.Contains(err.Error(), "duplicate key") || strings.Contains(err.Error(), "unique constraint") {
			writeSCIMError(w, http.StatusConflict, "uniqueness", "group displayName already exists in this organization")
			return
		}
		slog.ErrorContext(ctx, "scim: update group", "error", err)
		writeSCIMError(w, http.StatusInternalServerError, "", "internal error")
		return
	}

	// Get config for role recomputation.
	cfg, err := srv.store.GetSCIMConfig(ctx, orgID)
	if err != nil {
		slog.ErrorContext(ctx, "scim: get config for replace", "error", err)
		writeSCIMError(w, http.StatusInternalServerError, "", "internal error")
		return
	}
	defaultRole := "viewer"
	if cfg != nil {
		defaultRole = cfg.DefaultRole
	}

	// Diff members: current vs new.
	currentMembers, err := srv.store.ListSCIMGroupMembers(ctx, orgID, groupID)
	if err != nil {
		slog.ErrorContext(ctx, "scim: list members for diff", "error", err)
		writeSCIMError(w, http.StatusInternalServerError, "", "internal error")
		return
	}

	newMemberSet := make(map[uuid.UUID]bool, len(body.Members))
	for _, m := range body.Members {
		uid, parseErr := uuid.Parse(m.Value)
		if parseErr != nil {
			continue
		}
		newMemberSet[uid] = true
	}

	currentSet := make(map[uuid.UUID]bool, len(currentMembers))
	for _, uid := range currentMembers {
		currentSet[uid] = true
	}

	// Reload group to get the current mapped_role and mapped_group_id.
	group, _ = srv.store.GetSCIMGroup(ctx, orgID, groupID)

	// Add new members.
	for uid := range newMemberSet {
		if !currentSet[uid] {
			if addErr := srv.store.AddSCIMGroupMember(ctx, groupID, uid, orgID); addErr != nil {
				slog.ErrorContext(ctx, "scim: add member in replace", "user_id", uid, "error", addErr)
				continue
			}
			srv.processGroupMemberAdd(ctx, orgID, uid, groupID, group.MappedRole.Valid, group.MappedGroupID, defaultRole)
		}
	}

	// Remove absent members.
	for _, uid := range currentMembers {
		if !newMemberSet[uid] {
			removed, rmErr := srv.store.RemoveSCIMGroupMember(ctx, orgID, groupID, uid)
			if rmErr != nil {
				slog.ErrorContext(ctx, "scim: remove member in replace", "user_id", uid, "error", rmErr)
				continue
			}
			srv.processGroupMemberRemove(ctx, orgID, uid, groupID, removed, group.MappedRole.Valid, group.MappedGroupID, defaultRole)
		}
	}

	srv.auditLog(r, audit.Entry{
		OrgID:      orgID,
		Action:     "update",
		EntityType: "scim_group",
		EntityID:   groupID.String(),
		EntityName: body.DisplayName,
		Success:    true,
		Metadata:   map[string]any{"source": "scim", "scim_config_id": ctx.Value(ctxSCIMConfigID).(uuid.UUID).String()},
	})

	// Reload for response.
	memberIDs, _ := srv.store.ListSCIMGroupMembers(ctx, orgID, groupID)
	group, _ = srv.store.GetSCIMGroup(ctx, orgID, groupID)
	resp := srv.buildSCIMGroupResponse(r, group.ID.String(), group.ExternalID.String, group.DisplayName, group.CreatedAt.Format("2006-01-02T15:04:05Z"), group.UpdatedAt.Format("2006-01-02T15:04:05Z"), memberIDs)
	writeSCIMJSON(w, http.StatusOK, resp)
}

// scimPatchGroup handles PATCH /Groups/{id}.
func (srv *Server) scimPatchGroup(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	orgID := ctx.Value(ctxOrgID).(uuid.UUID)

	slog.InfoContext(ctx, "scim patch group", slog.String("org_id", orgID.String()))

	groupIDStr := chi.URLParam(r, "id")
	groupID, err := uuid.Parse(groupIDStr)
	if err != nil {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "invalid group id")
		return
	}

	group, err := srv.store.GetSCIMGroup(ctx, orgID, groupID)
	if err != nil {
		slog.ErrorContext(ctx, "scim: get group for patch", "error", err)
		writeSCIMError(w, http.StatusInternalServerError, "", "internal error")
		return
	}
	if group == nil {
		writeSCIMError(w, http.StatusNotFound, "", "group not found")
		return
	}

	var patch SCIMPatchOp
	if !decodeSCIMBody(w, r, &patch, "invalidValue") {
		return
	}

	// Get config for role recomputation.
	cfg, err := srv.store.GetSCIMConfig(ctx, orgID)
	if err != nil {
		slog.ErrorContext(ctx, "scim: get config for patch", "error", err)
		writeSCIMError(w, http.StatusInternalServerError, "", "internal error")
		return
	}
	defaultRole := "viewer"
	if cfg != nil {
		defaultRole = cfg.DefaultRole
	}

	for _, op := range patch.Operations {
		opLower := strings.ToLower(op.Op)
		pathLower := strings.ToLower(op.Path)

		switch opLower {
		case "add":
			if pathLower == "members" {
				userIDs, err := extractMemberValues(op.Value)
				if err != nil {
					// The error names JSON pointers, member names and Go types, never member values.
					slog.DebugContext(ctx, "scim: patch add members value refused", "error", err)
					writeSCIMError(w, http.StatusBadRequest, "invalidValue", "invalid members value")
					return
				}
				for _, userID := range userIDs {
					if addErr := srv.store.AddSCIMGroupMember(ctx, group.ID, userID, orgID); addErr != nil {
						slog.ErrorContext(ctx, "scim: patch add member", "user_id", userID, "error", addErr)
						continue
					}
					srv.processGroupMemberAdd(ctx, orgID, userID, group.ID, group.MappedRole.Valid, group.MappedGroupID, defaultRole)
				}
			}

		case "remove":
			userIDs, err := srv.extractRemoveTargets(op)
			if err != nil {
				// The error names JSON pointers, member names and Go types, never member values.
				slog.DebugContext(ctx, "scim: patch remove members value refused", "error", err)
				writeSCIMError(w, http.StatusBadRequest, "invalidValue", "invalid members value")
				return
			}
			for _, userID := range userIDs {
				removed, rmErr := srv.store.RemoveSCIMGroupMember(ctx, orgID, group.ID, userID)
				if rmErr != nil {
					slog.ErrorContext(ctx, "scim: patch remove member", "user_id", userID, "error", rmErr)
					continue
				}
				srv.processGroupMemberRemove(ctx, orgID, userID, group.ID, removed, group.MappedRole.Valid, group.MappedGroupID, defaultRole)
			}

		case "replace":
			if pathLower == "displayname" {
				var newName string
				if err := json.Unmarshal(op.Value, &newName); err != nil {
					writeSCIMError(w, http.StatusBadRequest, "invalidValue", "displayName value must be a string")
					return
				}
				if strings.TrimSpace(newName) == "" {
					writeSCIMError(w, http.StatusBadRequest, "invalidValue", "displayName cannot be empty")
					return
				}
				if updateErr := srv.store.UpdateSCIMGroup(ctx, orgID, group.ID, newName, nil); updateErr != nil {
					if strings.Contains(updateErr.Error(), "duplicate key") || strings.Contains(updateErr.Error(), "unique constraint") {
						writeSCIMError(w, http.StatusConflict, "uniqueness", "group displayName already exists in this organization")
						return
					}
					slog.ErrorContext(ctx, "scim: patch replace displayName", "error", updateErr)
					writeSCIMError(w, http.StatusInternalServerError, "", "internal error")
					return
				}
			} else {
				writeSCIMError(w, http.StatusBadRequest, "invalidPath", fmt.Sprintf("unrecognized attribute path: %q", op.Path))
				return
			}

		default:
			writeSCIMError(w, http.StatusBadRequest, "invalidValue", fmt.Sprintf("unsupported operation: %q", op.Op))
			return
		}
	}

	srv.auditLog(r, audit.Entry{
		OrgID:      orgID,
		Action:     "update",
		EntityType: "scim_group",
		EntityID:   groupID.String(),
		EntityName: group.DisplayName,
		Success:    true,
		Metadata:   map[string]any{"source": "scim", "scim_config_id": ctx.Value(ctxSCIMConfigID).(uuid.UUID).String()},
	})

	// Reload for response.
	group, _ = srv.store.GetSCIMGroup(ctx, orgID, groupID)
	memberIDs, _ := srv.store.ListSCIMGroupMembers(ctx, orgID, groupID)
	resp := srv.buildSCIMGroupResponse(r, group.ID.String(), group.ExternalID.String, group.DisplayName, group.CreatedAt.Format("2006-01-02T15:04:05Z"), group.UpdatedAt.Format("2006-01-02T15:04:05Z"), memberIDs)
	writeSCIMJSON(w, http.StatusOK, resp)
}

// scimDeleteGroup handles DELETE /Groups/{id}.
func (srv *Server) scimDeleteGroup(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	orgID := ctx.Value(ctxOrgID).(uuid.UUID)

	slog.InfoContext(ctx, "scim delete group", slog.String("org_id", orgID.String()))

	groupIDStr := chi.URLParam(r, "id")
	groupID, err := uuid.Parse(groupIDStr)
	if err != nil {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "invalid group id")
		return
	}

	group, err := srv.store.GetSCIMGroup(ctx, orgID, groupID)
	if err != nil {
		slog.ErrorContext(ctx, "scim: get group for delete", "error", err)
		writeSCIMError(w, http.StatusInternalServerError, "", "internal error")
		return
	}
	if group == nil {
		// Idempotent — already deleted returns 204.
		w.WriteHeader(http.StatusNoContent)
		return
	}

	// Get config for role recomputation.
	cfg, err := srv.store.GetSCIMConfig(ctx, orgID)
	if err != nil {
		slog.ErrorContext(ctx, "scim: get config for delete", "error", err)
		writeSCIMError(w, http.StatusInternalServerError, "", "internal error")
		return
	}
	defaultRole := "viewer"
	if cfg != nil {
		defaultRole = cfg.DefaultRole
	}

	// Delete the group. The memberships it removed are read in the same
	// transaction, so a member added just before the delete is not missed.
	removed, err := srv.store.DeleteSCIMGroup(ctx, orgID, groupID)
	if err != nil {
		slog.ErrorContext(ctx, "scim: delete group", "error", err)
		writeSCIMError(w, http.StatusInternalServerError, "", "internal error")
		return
	}

	// Recompute roles for the removed members, each for the membership the
	// delete removed. RecomputeSCIMRole skips owners and SCIM-exempt members.
	for _, m := range removed {
		scope := store.SCIMRoleScope{MemberSince: &m.MemberSince}
		if roleErr := srv.recomputeSCIMRole(ctx, orgID, m.UserID, defaultRole, scope); roleErr != nil {
			slog.ErrorContext(ctx, "scim: recompute role after group delete", "user_id", m.UserID, "error", roleErr)
		}
	}
	// Design decision (§3.4): do NOT remove users from mapped notification group on group delete.

	srv.auditLog(r, audit.Entry{
		OrgID:      orgID,
		Action:     "delete",
		EntityType: "scim_group",
		EntityID:   groupID.String(),
		EntityName: group.DisplayName,
		Success:    true,
		Metadata:   map[string]any{"source": "scim", "scim_config_id": ctx.Value(ctxSCIMConfigID).(uuid.UUID).String()},
	})

	w.WriteHeader(http.StatusNoContent)
}

// roleMappingScope returns the role mapping condition for a recomputation that
// follows a change to scimGroupID's members. If the group mapped a role when the
// request read it, the recomputation runs regardless of the mapping now: a
// mapping cleared since then may have taken away a role the group gave. Otherwise
// it runs only if the group maps a role when it runs, so a mapping set since the
// request read the group is not missed.
func roleMappingScope(scimGroupID uuid.UUID, hadMappedRole bool) uuid.NullUUID {
	if hadMappedRole {
		return uuid.NullUUID{}
	}
	return uuid.NullUUID{UUID: scimGroupID, Valid: true}
}

// processGroupMemberAdd handles role recomputation and notification group sync
// when a user is added to a SCIM group. hadMappedRole is whether the group mapped
// a role when the request read it. The role is recomputed only while the user is
// still in the group (whatever later removes them recomputes), and only if the
// group maps a role then or now (roleMappingScope).
func (srv *Server) processGroupMemberAdd(ctx context.Context, orgID, userID, scimGroupID uuid.UUID, hadMappedRole bool, mappedGroupID uuid.NullUUID, defaultRole string) {
	member, err := srv.store.GetOrgMemberFull(ctx, orgID, userID)
	if err != nil || member == nil {
		return
	}
	if member.ScimExempt {
		return
	}

	scope := store.SCIMRoleScope{
		InSCIMGroup:      uuid.NullUUID{UUID: scimGroupID, Valid: true},
		OnlyIfRoleMapped: roleMappingScope(scimGroupID, hadMappedRole),
	}
	if err := srv.recomputeSCIMRole(ctx, orgID, userID, defaultRole, scope); err != nil {
		slog.ErrorContext(ctx, "scim: recompute role on add", "user_id", userID, "error", err)
	}

	if mappedGroupID.Valid {
		if err := srv.syncNotifGroupAdd(ctx, orgID, userID, mappedGroupID.UUID, scimGroupID); err != nil {
			slog.ErrorContext(ctx, "scim: sync notif group add", "user_id", userID, "error", err)
		}
	}
}

// processGroupMemberRemove handles role recomputation and notification group sync
// when a user is removed from a SCIM group. removed is the MemberSince of the org
// membership the removal took out of the group, or nil if it removed nothing;
// hadMappedRole is whether the group mapped a role when the request read it. The
// role is recomputed only for the removed membership, and only if the group maps
// a role then or now (roleMappingScope).
func (srv *Server) processGroupMemberRemove(ctx context.Context, orgID, userID, scimGroupID uuid.UUID, removed *time.Time, hadMappedRole bool, mappedGroupID uuid.NullUUID, defaultRole string) {
	member, err := srv.store.GetOrgMemberFull(ctx, orgID, userID)
	if err != nil || member == nil {
		return
	}
	if member.ScimExempt {
		return
	}

	if removed != nil {
		scope := store.SCIMRoleScope{
			MemberSince:      removed,
			OnlyIfRoleMapped: roleMappingScope(scimGroupID, hadMappedRole),
		}
		if err := srv.recomputeSCIMRole(ctx, orgID, userID, defaultRole, scope); err != nil {
			slog.ErrorContext(ctx, "scim: recompute role on remove", "user_id", userID, "error", err)
		}
	}

	if mappedGroupID.Valid {
		if err := srv.syncNotifGroupRemove(ctx, orgID, userID, mappedGroupID.UUID, scimGroupID); err != nil {
			slog.ErrorContext(ctx, "scim: sync notif group remove", "user_id", userID, "error", err)
		}
	}
}

// extractMemberValues parses member references from a SCIM PATCH value field.
// Handles both: [{value: "uuid"}, ...] and single {value: "uuid"}. An absent
// or null value has no members. Members are decoded with scimJSONOptions, so a
// member object that names one attribute twice (in any spelling) is an error,
// as is a value that is neither an array nor an object. Member values that are
// not UUIDs are skipped.
func extractMemberValues(raw json.RawMessage) ([]uuid.UUID, error) {
	if len(raw) == 0 {
		return nil, nil
	}

	var members []SCIMGroupMember
	switch jsontext.Value(raw).Kind() {
	case jsontext.KindNull:
		return nil, nil
	case jsontext.KindBeginArray:
		if err := jsonv2.Unmarshal(raw, &members, scimJSONOptions); err != nil {
			return nil, fmt.Errorf("decode members array: %w", err)
		}
	case jsontext.KindBeginObject:
		var single SCIMGroupMember
		if err := jsonv2.Unmarshal(raw, &single, scimJSONOptions); err != nil {
			return nil, fmt.Errorf("decode member object: %w", err)
		}
		members = []SCIMGroupMember{single}
	default:
		return nil, fmt.Errorf("members value must be an array or an object, got %s", jsontext.Value(raw).Kind())
	}

	result := make([]uuid.UUID, 0, len(members))
	for _, m := range members {
		uid, err := uuid.Parse(m.Value)
		if err == nil {
			result = append(result, uid)
		}
	}
	return result, nil
}

// extractRemoveTargets extracts user UUIDs from a remove operation.
// Supports two formats:
//  1. Standard: path = members[value eq "user-uuid"]
//  2. Entra ID: path = "members", value = [{value: "user-uuid"}, ...]
//
// It returns extractMemberValues' error for a format 2 value it refuses.
func (srv *Server) extractRemoveTargets(op SCIMPatchOperation) ([]uuid.UUID, error) {
	// Format 1: path filter expression.
	if matches := memberFilterRE.FindStringSubmatch(op.Path); len(matches) == 2 {
		uid, err := uuid.Parse(matches[1])
		if err == nil {
			return []uuid.UUID{uid}, nil
		}
	}

	// Format 2: Entra ID value array (path is "members", values in body).
	if strings.EqualFold(op.Path, "members") && len(op.Value) > 0 {
		return extractMemberValues(op.Value)
	}

	return nil, nil
}

// matchesSCIMGroupFilter checks if a group matches the given SCIM filter expressions.
func matchesSCIMGroupFilter(id, externalID, displayName string, exprs []SCIMFilterExpr) bool {
	if len(exprs) == 0 {
		return true
	}
	for _, expr := range exprs {
		attrLower := strings.ToLower(expr.Attr)
		switch attrLower {
		case "displayname":
			if expr.Value != displayName {
				return false
			}
		case "externalid":
			if expr.Value != externalID {
				return false
			}
		case "id":
			if expr.Value != id {
				return false
			}
		default:
			slog.Warn("scim list groups: unsupported filter attribute", slog.String("attribute", expr.Attr)) //nolint:gosec // G706: slog structured field, not interpolated into log format string
			return false
		}
	}
	return true
}

// buildSCIMGroupResponse constructs a SCIMGroup response.
func (srv *Server) buildSCIMGroupResponse(r *http.Request, id, externalID, displayName, created, lastModified string, memberIDs []uuid.UUID) SCIMGroup {
	members := make([]SCIMGroupMember, 0, len(memberIDs))
	for _, uid := range memberIDs {
		members = append(members, SCIMGroupMember{
			Value: uid.String(),
			Ref:   fmt.Sprintf("%s/Users/%s", scimBaseURL(r), uid.String()),
		})
	}

	return SCIMGroup{
		Schemas:     []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		ID:          id,
		ExternalID:  externalID,
		DisplayName: displayName,
		Members:     members,
		Meta: SCIMMeta{
			ResourceType: "Group",
			Created:      created,
			LastModified: lastModified,
			Location:     fmt.Sprintf("%s/Groups/%s", scimBaseURL(r), id),
		},
	}
}

// scimBaseURL returns the SCIM v2 base URL derived from the request.
// For a request to /api/v1/orgs/{org_id}/scim/v2/Groups/..., returns
// the URL up to and including /scim/v2.
func scimBaseURL(r *http.Request) string {
	path := r.URL.Path
	if idx := strings.Index(path, "/scim/v2"); idx >= 0 {
		path = path[:idx+len("/scim/v2")]
	}
	return fmt.Sprintf("%s://%s%s", scimScheme(r), r.Host, path)
}
