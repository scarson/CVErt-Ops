// ABOUTME: SCIM 2.0 Group endpoint handlers (RFC 7644 §3).
// ABOUTME: Mounted as chi handlers on /scim/v2/Groups. Supports create, get, list, replace, patch, delete.
package api

import (
	"cmp"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/audit"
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
	if problem := scimGroupProblem(&body); problem != "" {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", problem)
		return
	}

	var externalID *string
	if body.ExternalID != "" {
		externalID = &body.ExternalID
	}

	group, err := srv.store.CreateSCIMGroup(ctx, orgID, externalID, body.DisplayName)
	if err != nil {
		if isUniqueViolation(err) {
			writeSCIMGroupConflict(w, err)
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
		change, addErr := srv.store.AddSCIMGroupMemberAndSetRole(ctx, orgID, group.ID, userID, defaultRole)
		if addErr != nil {
			slog.ErrorContext(ctx, "scim: add group member", "group_id", group.ID, "target_user_id", userID, "error", addErr)
			// The change rolled back as a whole; report it rather than a
			// member list that does not hold.
			srv.failSCIMGroupRequest(w, r, scimGroupAuditEntry(ctx, orgID, "create", group.ID, group.DisplayName), http.StatusInternalServerError, "internal error")
			return
		}
		if !change.GroupFound {
			// The group was deleted while this request ran.
			srv.failSCIMGroupRequest(w, r, scimGroupAuditEntry(ctx, orgID, "create", group.ID, group.DisplayName), http.StatusNotFound, "group not found")
			return
		}
		srv.finishSCIMMemberChange(ctx, orgID, userID, group.ID, change, true)
	}

	// Load members for response.
	memberIDs, err := srv.store.ListSCIMGroupMembers(ctx, orgID, group.ID)
	if err != nil {
		slog.ErrorContext(ctx, "scim: list members after create", "error", err)
		srv.failSCIMGroupRequest(w, r, scimGroupAuditEntry(ctx, orgID, "create", group.ID, group.DisplayName), http.StatusInternalServerError, "internal error")
		return
	}

	srv.auditLog(r, scimGroupAuditEntry(ctx, orgID, "create", group.ID, group.DisplayName))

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

	// A filter on any other attribute matches no group.
	if i := slices.IndexFunc(exprs, func(e SCIMFilterExpr) bool {
		return !slices.Contains(scimGroupFilterAttributes, strings.ToLower(e.Attr))
	}); i >= 0 {
		slog.WarnContext(ctx, "scim list groups: unsupported filter attribute", slog.String("attribute", cutForLog(exprs[i].Attr)))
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
	if problem := scimGroupProblem(&body); problem != "" {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", problem)
		return
	}

	newMemberSet := make(map[uuid.UUID]bool, len(body.Members))
	for _, m := range body.Members {
		uid, parseErr := uuid.Parse(m.Value)
		if parseErr != nil {
			writeSCIMError(w, http.StatusBadRequest, "invalidValue", scimMemberIDNeeded)
			return
		}
		newMemberSet[uid] = true
	}

	var externalID *string
	if body.ExternalID != "" {
		externalID = &body.ExternalID
	}

	if err := srv.store.UpdateSCIMGroup(ctx, orgID, groupID, body.DisplayName, externalID); err != nil {
		if isUniqueViolation(err) {
			writeSCIMGroupConflict(w, err)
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

	currentSet := make(map[uuid.UUID]bool, len(currentMembers))
	for _, uid := range currentMembers {
		currentSet[uid] = true
	}

	// Add new members. Each add reads the group's mapping under its own lock.
	for uid := range newMemberSet {
		if !currentSet[uid] {
			change, addErr := srv.store.AddSCIMGroupMemberAndSetRole(ctx, orgID, groupID, uid, defaultRole)
			if addErr != nil {
				slog.ErrorContext(ctx, "scim: add member in replace", "target_user_id", uid, "error", addErr)
				// The change rolled back as a whole; report it rather than a
				// member list that does not hold.
				srv.failSCIMGroupRequest(w, r, scimGroupAuditEntry(ctx, orgID, "update", groupID, body.DisplayName), http.StatusInternalServerError, "internal error")
				return
			}
			if !change.GroupFound {
				// The group was deleted while this request ran.
				srv.failSCIMGroupRequest(w, r, scimGroupAuditEntry(ctx, orgID, "update", groupID, body.DisplayName), http.StatusNotFound, "group not found")
				return
			}
			srv.finishSCIMMemberChange(ctx, orgID, uid, groupID, change, true)
		}
	}

	// Remove absent members.
	for _, uid := range currentMembers {
		if !newMemberSet[uid] {
			change, rmErr := srv.store.RemoveSCIMGroupMemberAndSetRole(ctx, orgID, groupID, uid, defaultRole)
			if rmErr != nil {
				slog.ErrorContext(ctx, "scim: remove member in replace", "target_user_id", uid, "error", rmErr)
				// The change rolled back as a whole; report it rather than a
				// member list that does not hold.
				srv.failSCIMGroupRequest(w, r, scimGroupAuditEntry(ctx, orgID, "update", groupID, body.DisplayName), http.StatusInternalServerError, "internal error")
				return
			}
			if !change.GroupFound {
				// The group was deleted while this request ran.
				srv.failSCIMGroupRequest(w, r, scimGroupAuditEntry(ctx, orgID, "update", groupID, body.DisplayName), http.StatusNotFound, "group not found")
				return
			}
			srv.finishSCIMMemberChange(ctx, orgID, uid, groupID, change, false)
		}
	}

	// Reload for response. The group may have been deleted while this request
	// ran; the request is audited as successful only once the reload finds it.
	entry := scimGroupAuditEntry(ctx, orgID, "update", groupID, body.DisplayName)
	group, ok := srv.reloadSCIMGroup(w, r, entry, orgID, groupID)
	if !ok {
		return
	}
	memberIDs, listErr := srv.store.ListSCIMGroupMembers(ctx, orgID, groupID)
	if listErr != nil {
		slog.ErrorContext(ctx, "scim: list members after replace", "error", listErr)
		srv.failSCIMGroupRequest(w, r, entry, http.StatusInternalServerError, "internal error")
		return
	}
	srv.auditLog(r, entry)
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

	// Read every operation before applying any, so that a refused operation
	// leaves the group unchanged.
	changes := make([]scimGroupChange, 0, len(patch.Operations))
	for _, op := range patch.Operations {
		change, refusal := parseSCIMGroupOperation(ctx, op)
		if refusal != nil {
			writeSCIMError(w, http.StatusBadRequest, refusal.scimType, refusal.detail)
			return
		}
		changes = append(changes, change)
	}

	// The attributes are set once, before the members change, so that a value
	// another group holds is refused with the group unchanged. The last operation
	// that sets an attribute wins.
	var displayName, externalID *string
	for _, change := range changes {
		displayName = cmp.Or(change.displayName, displayName)
		externalID = cmp.Or(change.externalID, externalID)
	}
	if displayName != nil || externalID != nil {
		if err := srv.store.PatchSCIMGroup(ctx, orgID, group.ID, displayName, externalID); err != nil {
			if isUniqueViolation(err) {
				writeSCIMGroupConflict(w, err)
				return
			}
			slog.ErrorContext(ctx, "scim: patch group attributes", "error", err)
			writeSCIMError(w, http.StatusInternalServerError, "", "internal error")
			return
		}
	}

	for _, change := range changes {
		var current []uuid.UUID
		if change.replaceMembers {
			current, err = srv.store.ListSCIMGroupMembers(ctx, orgID, group.ID)
			if err != nil {
				slog.ErrorContext(ctx, "scim: list members for patch replace", "error", err)
				srv.failSCIMGroupRequest(w, r, scimGroupAuditEntry(ctx, orgID, "update", groupID, group.DisplayName), http.StatusInternalServerError, "internal error")
				return
			}
		}
		add, remove := change.memberChanges(current)
		for _, userID := range add {
			memberChange, addErr := srv.store.AddSCIMGroupMemberAndSetRole(ctx, orgID, group.ID, userID, defaultRole)
			if addErr != nil {
				slog.ErrorContext(ctx, "scim: patch add member", "target_user_id", userID, "error", addErr)
				// The change rolled back as a whole; report it rather than a
				// member list that does not hold.
				srv.failSCIMGroupRequest(w, r, scimGroupAuditEntry(ctx, orgID, "update", groupID, group.DisplayName), http.StatusInternalServerError, "internal error")
				return
			}
			if !memberChange.GroupFound {
				// The group was deleted while this request ran.
				srv.failSCIMGroupRequest(w, r, scimGroupAuditEntry(ctx, orgID, "update", groupID, group.DisplayName), http.StatusNotFound, "group not found")
				return
			}
			srv.finishSCIMMemberChange(ctx, orgID, userID, group.ID, memberChange, true)
		}

		for _, userID := range remove {
			memberChange, rmErr := srv.store.RemoveSCIMGroupMemberAndSetRole(ctx, orgID, group.ID, userID, defaultRole)
			if rmErr != nil {
				slog.ErrorContext(ctx, "scim: patch remove member", "target_user_id", userID, "error", rmErr)
				// The change rolled back as a whole; report it rather than a
				// member list that does not hold.
				srv.failSCIMGroupRequest(w, r, scimGroupAuditEntry(ctx, orgID, "update", groupID, group.DisplayName), http.StatusInternalServerError, "internal error")
				return
			}
			if !memberChange.GroupFound {
				// The group was deleted while this request ran.
				srv.failSCIMGroupRequest(w, r, scimGroupAuditEntry(ctx, orgID, "update", groupID, group.DisplayName), http.StatusNotFound, "group not found")
				return
			}
			srv.finishSCIMMemberChange(ctx, orgID, userID, group.ID, memberChange, false)
		}
	}

	// Reload for response. The group may have been deleted while this request
	// ran (a rename then changes no row); the request is audited as successful
	// only once the reload finds it.
	entry := scimGroupAuditEntry(ctx, orgID, "update", groupID, group.DisplayName)
	group, ok := srv.reloadSCIMGroup(w, r, entry, orgID, groupID)
	if !ok {
		return
	}
	memberIDs, listErr := srv.store.ListSCIMGroupMembers(ctx, orgID, groupID)
	if listErr != nil {
		slog.ErrorContext(ctx, "scim: list members after patch", "error", listErr)
		srv.failSCIMGroupRequest(w, r, entry, http.StatusInternalServerError, "internal error")
		return
	}
	srv.auditLog(r, entry)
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

	// Delete the group and recompute its members' roles, in one transaction.
	changes, err := srv.store.DeleteSCIMGroupAndSetRoles(ctx, orgID, groupID, defaultRole)
	if err != nil {
		slog.ErrorContext(ctx, "scim: delete group", "error", err)
		writeSCIMError(w, http.StatusInternalServerError, "", "internal error")
		return
	}
	logSCIMRoleChanges(ctx, orgID, changes...)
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

// extractMemberValues parses member references from a SCIM PATCH value field.
// Handles both: [{value: "uuid"}, ...] and single {value: "uuid"}. An absent
// or null value has no members. Members are decoded with scimJSONOptions, so a
// member object that names one attribute twice (in any spelling) is an error,
// as is a value that is neither an array nor an object. Member values that are
// not UUIDs are skipped, and skipped counts them.
func extractMemberValues(raw json.RawMessage) (userIDs []uuid.UUID, skipped int, err error) {
	if len(raw) == 0 {
		return nil, 0, nil
	}

	var members []SCIMGroupMember
	switch jsontext.Value(raw).Kind() {
	case jsontext.KindNull:
		return nil, 0, nil
	case jsontext.KindBeginArray:
		if err := jsonv2.Unmarshal(raw, &members, scimJSONOptions); err != nil {
			return nil, 0, fmt.Errorf("decode members array: %w", err)
		}
	case jsontext.KindBeginObject:
		var single SCIMGroupMember
		if err := jsonv2.Unmarshal(raw, &single, scimJSONOptions); err != nil {
			return nil, 0, fmt.Errorf("decode member object: %w", err)
		}
		members = []SCIMGroupMember{single}
	default:
		return nil, 0, fmt.Errorf("members value must be an array or an object, got %s", jsontext.Value(raw).Kind())
	}

	userIDs = make([]uuid.UUID, 0, len(members))
	for _, m := range members {
		uid, err := uuid.Parse(m.Value)
		if err == nil {
			userIDs = append(userIDs, uid)
		}
	}
	return userIDs, len(members) - len(userIDs), nil
}

// scimGroupChange is what one operation of a group PATCH does.
type scimGroupChange struct {
	add            []uuid.UUID
	remove         []uuid.UUID
	replaceMembers bool    // the group is left with the members in add and no others
	displayName    *string // nil unless the operation sets it
	externalID     *string // nil unless the operation sets it
}

// memberChanges returns the users to add to the group and to remove from it, whose
// members are current. Only a change that replaces the members reads current.
func (c scimGroupChange) memberChanges(current []uuid.UUID) (add, remove []uuid.UUID) {
	if !c.replaceMembers {
		return c.add, c.remove
	}
	// absent holds the current members until the change is found to keep them.
	absent := make(map[uuid.UUID]bool, len(current))
	for _, userID := range current {
		absent[userID] = true
	}
	for _, userID := range c.add {
		if _, isMember := absent[userID]; isMember {
			absent[userID] = false
			continue
		}
		add = append(add, userID)
	}
	for _, userID := range current {
		if absent[userID] {
			remove = append(remove, userID)
		}
	}
	return add, remove
}

// scimRefusal is the scimType and detail of a 400 response.
type scimRefusal struct{ scimType, detail string }

// parseSCIMGroupOperation reads one operation of a group PATCH. It accepts:
//   - add or replace, with a path that setSCIMGroupAttribute knows;
//   - add or replace without a path: the value is an object with the attributes to
//     set (RFC 7644 sections 3.5.2.1 and 3.5.2.3). Those the server does not support
//     are ignored: identity providers send extra ones, such as id (Okta);
//   - remove, path "members" without a value: every member (RFC 7644 section 3.5.2.2);
//   - remove, path "members" with a value: the members in it (Entra ID);
//   - remove, path members[value eq "user-uuid"]: that member.
//
// Anything else is refused.
func parseSCIMGroupOperation(ctx context.Context, op SCIMPatchOperation) (scimGroupChange, *scimRefusal) {
	var change scimGroupChange
	opLower := strings.ToLower(op.Op)
	switch opLower {
	case "add", "replace":
		if op.Path != "" {
			known, refusal := setSCIMGroupAttribute(ctx, &change, opLower, op.Path, op.Value)
			if !known {
				return change, unrecognizedSCIMPath(op.Path)
			}
			return change, refusal
		}
		var attributes map[string]json.RawMessage
		if err := json.Unmarshal(op.Value, &attributes); err != nil {
			return change, &scimRefusal{"invalidValue", "pathless operation value must be an object"}
		}
		if namesAttributeTwice(attributes) {
			return change, &scimRefusal{"invalidValue", "pathless operation value has duplicate attributes"}
		}
		for attribute, value := range attributes {
			if _, refusal := setSCIMGroupAttribute(ctx, &change, opLower, attribute, value); refusal != nil {
				return change, refusal
			}
		}
		return change, nil

	case "remove":
		if op.Path == "" {
			return change, &scimRefusal{"noTarget", "a remove operation needs a path"}
		}
		if matches := memberFilterRE.FindStringSubmatch(op.Path); len(matches) == 2 {
			userID, err := uuid.Parse(matches[1])
			if err != nil {
				return change, unrecognizedSCIMPath(op.Path)
			}
			change.remove = []uuid.UUID{userID}
			return change, nil
		}
		if !strings.EqualFold(op.Path, "members") {
			return change, unrecognizedSCIMPath(op.Path)
		}
		if len(op.Value) == 0 {
			change.replaceMembers = true
			return change, nil
		}
		var refusal *scimRefusal
		change.remove, refusal = readSCIMGroupMembers(ctx, op.Op, op.Value)
		return change, refusal

	default:
		return change, &scimRefusal{"invalidValue", fmt.Sprintf("unsupported operation: %q", op.Op)}
	}
}

// setSCIMGroupAttribute sets what an "add" or "replace" (op) of one attribute does to
// the group in change. An add of members adds them, and a replace leaves the group
// with those members alone. displayName and externalId get the value, a string that
// is not empty: an add to a single-valued attribute replaces it (RFC 7644 section
// 3.5.2.1). known is false for an attribute the server does not support.
func setSCIMGroupAttribute(ctx context.Context, change *scimGroupChange, op, attribute string, value json.RawMessage) (known bool, refusal *scimRefusal) {
	switch strings.ToLower(attribute) {
	case "members":
		if op == "replace" {
			// null does not say that every member is to go, as [] does.
			if len(value) == 0 || jsontext.Value(value).Kind() == jsontext.KindNull {
				return true, &scimRefusal{"invalidValue", "a replace of members needs a list of members"}
			}
			change.replaceMembers = true
		}
		change.add, refusal = readSCIMGroupMembers(ctx, op, value)
		return true, refusal
	case "displayname":
		change.displayName, refusal = readSCIMGroupString("displayName", value)
		return true, refusal
	case "externalid":
		change.externalID, refusal = readSCIMGroupString("externalId", value)
		return true, refusal
	default:
		return false, nil
	}
}

// scimMemberIDNeeded refuses a request that replaces a group's members and lists one whose value is
// no user ID: the group would lose the members the request meant to keep.
const scimMemberIDNeeded = "replacing the members of a group needs the user ID of every member as its value"

// readSCIMGroupMembers reads the members in the value of a group PATCH operation (extractMemberValues).
// It refuses a replace that lists a member whose value is no user ID.
func readSCIMGroupMembers(ctx context.Context, op string, value json.RawMessage) ([]uuid.UUID, *scimRefusal) {
	userIDs, skipped, err := extractMemberValues(value)
	if err != nil {
		// The error names JSON pointers, member names and Go types, never member values.
		slog.DebugContext(ctx, "scim: patch members value refused", "op", op, "error", err)
		return nil, &scimRefusal{"invalidValue", "invalid members value"}
	}
	if skipped > 0 && strings.EqualFold(op, "replace") {
		return nil, &scimRefusal{"invalidValue", scimMemberIDNeeded}
	}
	return userIDs, nil
}

// readSCIMGroupString reads the value of the single-valued attribute name, a string
// that is not empty and can be stored (scimValueProblem).
func readSCIMGroupString(name string, value json.RawMessage) (*string, *scimRefusal) {
	var s string
	if err := json.Unmarshal(value, &s); err != nil {
		return nil, &scimRefusal{"invalidValue", name + " value must be a string"}
	}
	if strings.TrimSpace(s) == "" {
		return nil, &scimRefusal{"invalidValue", name + " cannot be empty"}
	}
	if problem := scimValueProblem(name, s); problem != "" {
		return nil, &scimRefusal{"invalidValue", problem}
	}
	return &s, nil
}

// writeSCIMGroupConflict answers 409 for a unique violation on scim_groups and
// names the attribute whose value another group of the org has.
func writeSCIMGroupConflict(w http.ResponseWriter, err error) {
	attribute := "displayName"
	if strings.Contains(err.Error(), "scim_groups_org_external_id_idx") {
		attribute = "externalId"
	}
	writeSCIMError(w, http.StatusConflict, "uniqueness", "group "+attribute+" already exists in this organization")
}

// unrecognizedSCIMPath is the refusal of an operation on a path the server does not support.
func unrecognizedSCIMPath(path string) *scimRefusal {
	return &scimRefusal{"invalidPath", fmt.Sprintf("unrecognized attribute path: %q", path)}
}

// scimGroupFilterAttributes are the attributes, in lower case, that matchesSCIMGroupFilter compares.
var scimGroupFilterAttributes = []string{"displayname", "externalid", "id"}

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
			return false // an attribute not in scimGroupFilterAttributes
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
