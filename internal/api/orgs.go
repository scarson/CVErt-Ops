// ABOUTME: HTTP handlers for org management: create, read, update, members, invitations.
// ABOUTME: Routes use chi middleware (not huma.Register) for per-group RBAC enforcement.
package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/audit"
	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/store"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
	"github.com/scarson/cvert-ops/internal/tier"
)

// createOrgBody is the JSON request body for POST /api/v1/orgs.
type createOrgBody struct {
	Name string `json:"name" maxLength:"255"`
}

// createOrgResponseBody is the JSON response body for POST /api/v1/orgs.
type createOrgResponseBody struct {
	OrgID string `json:"org_id"`
	Name  string `json:"name"`
}

// orgResponseBody is the JSON response body for GET and PATCH /api/v1/orgs/{org_id}.
type orgResponseBody struct {
	OrgID     string `json:"org_id"`
	Name      string `json:"name"`
	CreatedAt string `json:"created_at"`
}

// updateOrgBody is the JSON request body for PATCH /api/v1/orgs/{org_id}.
type updateOrgBody struct {
	Name *string `json:"name,omitempty" maxLength:"255"`
}

// createOrgHandler handles POST /api/v1/orgs.
// Creates a new org and adds the authenticated user as owner.
func (srv *Server) createOrgHandler(w http.ResponseWriter, r *http.Request) {
	userID, ok := r.Context().Value(ctxUserID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	var req createOrgBody
	if !decodeJSON(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
			&huma.ErrorDetail{Message: "name is required", Location: "body.name"})
		return
	}

	if detail := nameTooLong(req.Name); detail != nil {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", detail)
		return
	}

	if !srv.allowOrgCreation(w, userID) {
		return
	}

	org, err := srv.store.CreateOrgWithOwner(r.Context(), req.Name, userID)
	if err != nil {
		slog.ErrorContext(r.Context(), "create org", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}

	writeLocation(w, r, org.ID.String())
	writeJSON(w, http.StatusCreated, createOrgResponseBody{
		OrgID: org.ID.String(),
		Name:  org.Name,
	})
}

// getOrgHandler handles GET /api/v1/orgs/{org_id}.
// Requires at least viewer role (enforced by RequireOrgRole middleware).
func (srv *Server) getOrgHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}

	org, err := srv.store.GetOrgByID(r.Context(), orgID)
	if err != nil {
		slog.ErrorContext(r.Context(), "get org", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if org == nil {
		writeProblem(w, http.StatusNotFound, "org not found")
		return
	}

	writeJSON(w, http.StatusOK, orgResponseBody{
		OrgID:     org.ID.String(),
		Name:      org.Name,
		CreatedAt: org.CreatedAt.Format(time.RFC3339),
	})
}

// updateOrgHandler handles PATCH /api/v1/orgs/{org_id}.
// Requires at least admin role (enforced by RequireOrgRole middleware).
func (srv *Server) updateOrgHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}

	var req updateOrgBody
	if !decodeJSON(w, r, &req) {
		return
	}

	if req.Name != nil && strings.TrimSpace(*req.Name) == "" {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
			&huma.ErrorDetail{Message: "name is required", Location: "body.name"})
		return
	}

	if req.Name != nil {
		if detail := nameTooLong(*req.Name); detail != nil {
			writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", detail)
			return
		}
	}

	before, org, err := srv.store.UpdateOrg(r.Context(), orgID, func(org *generated.Organization) error {
		if req.Name != nil {
			org.Name = *req.Name
		}
		return nil
	})
	if err != nil {
		slog.ErrorContext(r.Context(), "update org", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if org == nil {
		writeProblem(w, http.StatusNotFound, "org not found")
		return
	}
	if org.Name != before.Name {
		srv.auditLog(r, audit.Entry{
			OrgID:      orgID,
			Action:     "update",
			EntityType: "organization",
			EntityID:   orgID.String(),
			EntityName: org.Name,
			Success:    true,
			OldState:   map[string]any{"name": before.Name},
			NewState:   map[string]any{"name": org.Name},
		})
	}

	writeJSON(w, http.StatusOK, orgResponseBody{
		OrgID:     org.ID.String(),
		Name:      org.Name,
		CreatedAt: org.CreatedAt.Format(time.RFC3339),
	})
}

// ── Member management ─────────────────────────────────────────────────────────

// memberEntry is one row in the GET /members response.
type memberEntry struct {
	UserID        string  `json:"user_id"`
	Email         string  `json:"email"`
	DisplayName   string  `json:"display_name"`
	Role          string  `json:"role"`
	Active        bool    `json:"active"`
	DeactivatedAt *string `json:"deactivated_at,omitzero" nullable:"false"`
	SCIMExempt    bool    `json:"scim_exempt"`
	JoinedAt      string  `json:"joined_at"`
}

// patchMemberBody is the request body for PATCH /members/{user_id}.
// All fields are pointers: nil = not sent (no change).
type patchMemberBody struct {
	Role       *string `json:"role,omitempty"`
	Active     *bool   `json:"active,omitempty"`
	SCIMExempt *bool   `json:"scim_exempt,omitempty"`
}

// patchMemberResponseBody is the response for PATCH /members/{user_id}.
type patchMemberResponseBody struct {
	UserID        string  `json:"user_id"`
	Role          string  `json:"role"`
	Active        bool    `json:"active"`
	DeactivatedAt *string `json:"deactivated_at,omitzero" nullable:"false"`
	SCIMExempt    bool    `json:"scim_exempt"`
}

// listMembersHandler handles GET /api/v1/orgs/{org_id}/members.
// Requires viewer+ (enforced by outer RequireOrgRole middleware).
func (srv *Server) listMembersHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}

	rows, err := srv.store.ListOrgMembers(r.Context(), orgID)
	if err != nil {
		slog.ErrorContext(r.Context(), "list members", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}

	members := make([]memberEntry, 0, len(rows))
	for _, m := range rows {
		entry := memberEntry{
			UserID:      m.UserID.String(),
			Email:       m.Email,
			DisplayName: m.DisplayName,
			Role:        m.Role,
			Active:      !m.DeactivatedAt.Valid,
			SCIMExempt:  m.ScimExempt,
			JoinedAt:    m.CreatedAt.Format(time.RFC3339),
		}
		if m.DeactivatedAt.Valid {
			ts := m.DeactivatedAt.Time.Format(time.RFC3339)
			entry.DeactivatedAt = &ts
		}
		members = append(members, entry)
	}
	writeList(w, members, "")
}

// updateMemberRoleHandler handles PATCH /api/v1/orgs/{org_id}/members/{user_id}.
// Requires admin+ (enforced by middleware). Supports updating role, active status,
// and scim_exempt flag; clearing the flag applies the role and the groups that the
// member's SCIM groups map.
// Cannot change an existing owner's role or assign the owner
// role (use a transfer-ownership endpoint for that).
func (srv *Server) updateMemberRoleHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}
	callerRole, ok := r.Context().Value(ctxRole).(Role)
	if !ok {
		writeProblem(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	targetIDStr := chi.URLParam(r, "user_id")
	targetID, err := uuid.Parse(targetIDStr)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid user_id")
		return
	}

	var req patchMemberBody
	if !decodeJSON(w, r, &req) {
		return
	}

	// Look up the target's current state.
	current, err := srv.store.GetOrgMemberFull(r.Context(), orgID, targetID)
	if err != nil {
		slog.ErrorContext(r.Context(), "get target member", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if current == nil {
		writeProblem(w, http.StatusNotFound, "user not found in org")
		return
	}

	if current.Role == "owner" && callerRole < RoleOwner {
		writeProblem(w, http.StatusForbidden, "only owners can change another owner's membership")
		return
	}

	// The fields the request changes. One that already has the value sent is not written.
	oldState := map[string]any{}
	newState := map[string]any{}

	// Handle role update.
	if req.Role != nil {
		role := *req.Role
		// Owner role cannot be assigned via PATCH; use a transfer-ownership endpoint.
		if role == "owner" {
			writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
				&huma.ErrorDetail{Message: "cannot assign owner role via this endpoint", Location: "body.role"})
			return
		}
		if role != "admin" && role != "member" && role != "viewer" {
			writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
				&huma.ErrorDetail{Message: "invalid role: must be admin, member, or viewer", Location: "body.role"})
			return
		}

		// Caller cannot assign a role higher than their own.
		if parseRole(role) > callerRole {
			writeProblem(w, http.StatusForbidden, "cannot assign role higher than your own")
			return
		}

		if current.Role == "owner" {
			writeProblem(w, http.StatusForbidden, "cannot change role of an org owner")
			return
		}

		if role != current.Role {
			err := srv.store.UpdateOrgMemberRole(r.Context(), orgID, targetID, role)
			// The target can have become an owner since they were read above.
			if errors.Is(err, store.ErrMemberIsOwner) {
				writeProblem(w, http.StatusForbidden, "cannot change role of an org owner")
				return
			}
			if err != nil {
				slog.ErrorContext(r.Context(), "update member role", "error", err)
				writeProblem(w, http.StatusInternalServerError, "internal error")
				return
			}
			oldState["role"], newState["role"] = current.Role, role
		}
	}

	// Handle active status (deactivation/reactivation).
	active := !current.DeactivatedAt.Valid
	if req.Active != nil && *req.Active != active {
		if !*req.Active {
			deactivate := srv.store.DeactivateOrgMember
			if callerRole < RoleOwner {
				deactivate = srv.store.DeactivateOrgMemberBelowOwner
			}
			err := deactivate(r.Context(), orgID, targetID)
			switch {
			case errors.Is(err, store.ErrMemberIsOwner):
				writeProblem(w, http.StatusForbidden, "only owners can change another owner's membership")
				return
			case errors.Is(err, store.ErrSoleOwner):
				writeProblem(w, http.StatusBadRequest, "Cannot deactivate this owner: the organization must keep at least one active owner.")
				return
			case err != nil:
				slog.ErrorContext(r.Context(), "deactivate member", "error", err)
				writeProblem(w, http.StatusInternalServerError, "internal error")
				return
			}
		} else {
			if err := srv.store.ReactivateOrgMember(r.Context(), orgID, targetID); err != nil {
				slog.ErrorContext(r.Context(), "reactivate member", "error", err)
				writeProblem(w, http.StatusInternalServerError, "internal error")
				return
			}
		}
		oldState["active"], newState["active"] = active, *req.Active
	}

	// Handle scim_exempt flag. The end of an exemption gives the member the role their SCIM
	// groups map, which replaces a role in the same request.
	if req.SCIMExempt != nil && *req.SCIMExempt != current.ScimExempt {
		var roleChange *store.SCIMRoleChange
		if *req.SCIMExempt {
			err = srv.store.UpdateOrgMemberSCIMExempt(r.Context(), orgID, targetID, true)
		} else {
			roleChange, err = srv.store.EndSCIMExemption(r.Context(), orgID, targetID)
		}
		if err != nil {
			slog.ErrorContext(r.Context(), "update scim exempt", "error", err)
			writeProblem(w, http.StatusInternalServerError, "internal error")
			return
		}
		oldState["scim_exempt"], newState["scim_exempt"] = current.ScimExempt, *req.SCIMExempt
		if roleChange != nil {
			if roleChange.NewRole != current.Role {
				oldState["role"], newState["role"] = current.Role, roleChange.NewRole
			} else {
				delete(oldState, "role")
				delete(newState, "role")
			}
		}
	}

	// Re-read to get current state for response.
	updated, err := srv.store.GetOrgMemberFull(r.Context(), orgID, targetID)
	if err != nil || updated == nil {
		slog.ErrorContext(r.Context(), "re-read member after patch", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}

	resp := patchMemberResponseBody{
		UserID:     targetID.String(),
		Role:       updated.Role,
		Active:     !updated.DeactivatedAt.Valid,
		SCIMExempt: updated.ScimExempt,
	}
	if updated.DeactivatedAt.Valid {
		ts := updated.DeactivatedAt.Time.Format(time.RFC3339)
		resp.DeactivatedAt = &ts
	}

	writeJSON(w, http.StatusOK, resp)
	if len(newState) > 0 {
		srv.auditLog(r, audit.Entry{
			OrgID:      orgID,
			Action:     "update",
			EntityType: "member",
			EntityID:   targetID.String(),
			Success:    true,
			OldState:   oldState,
			NewState:   newState,
		})
	}
}

// removeMemberHandler handles DELETE /api/v1/orgs/{org_id}/members/{user_id}.
// Requires admin+ (enforced by middleware). Cannot remove the org's last active owner.
func (srv *Server) removeMemberHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}
	callerRole, ok := r.Context().Value(ctxRole).(Role)
	if !ok {
		writeProblem(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	targetIDStr := chi.URLParam(r, "user_id")
	targetID, err := uuid.Parse(targetIDStr)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid user_id")
		return
	}

	// Check the target's current role.
	currentRole, err := srv.store.GetOrgMemberRole(r.Context(), orgID, targetID)
	if err != nil {
		slog.ErrorContext(r.Context(), "get target role for remove", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if currentRole == nil {
		writeProblem(w, http.StatusNotFound, "user not found in org")
		return
	}

	// Only owners can remove other owners.
	remove := srv.store.RemoveOrgMember
	if callerRole < RoleOwner {
		remove = srv.store.RemoveOrgMemberBelowOwner
	}
	err = remove(r.Context(), orgID, targetID)
	switch {
	case errors.Is(err, store.ErrMemberIsOwner):
		writeProblem(w, http.StatusForbidden, "only owners can remove other owners")
		return
	case errors.Is(err, store.ErrSoleOwner):
		writeProblem(w, http.StatusForbidden, "Cannot remove this owner: the organization must keep at least one active owner.")
		return
	case err != nil:
		slog.ErrorContext(r.Context(), "remove member", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}

	srv.auditLog(r, audit.Entry{
		OrgID:      orgID,
		Action:     "delete",
		EntityType: "member",
		EntityID:   targetID.String(),
		Success:    true,
		OldState:   map[string]any{"role": *currentRole},
	})
	w.WriteHeader(http.StatusNoContent)
}

// ── Invitation management ──────────────────────────────────────────────────────

// createInvitationBody is the request body for POST /invitations.
type createInvitationBody struct {
	Email string `json:"email" format:"email" maxLength:"254"`
	Role  string `json:"role"`
}

// InvitationEntry is one invitation in the list and in the answers to a create and a resend.
type InvitationEntry struct {
	ID        string `json:"id"`
	Email     string `json:"email"`
	Role      string `json:"role"`
	ExpiresAt string `json:"expires_at"`
	CreatedAt string `json:"created_at"`
}

// mailedInvitation is the answer to a request that creates an invitation or mails it again.
type mailedInvitation struct {
	InvitationEntry
	EmailError string `json:"email_error,omitempty" doc:"Why no email went out, with the recipient's address if the mail server refused it. Absent if the mail server has taken the email. The invitation stands either way, and can be mailed again."`
}

// newMailedInvitation returns the answer for an invitation whose email ended with emailErr.
func newMailedInvitation(inv *generated.OrgInvitation, emailErr error) mailedInvitation {
	answer := mailedInvitation{InvitationEntry: newInvitationEntry(inv), EmailError: ""}
	if orgErr := notify.ErrorForOrg(emailErr); orgErr != nil {
		answer.EmailError = orgErr.Error()
	}
	return answer
}

// newInvitationEntry returns the row for an invitation.
func newInvitationEntry(inv *generated.OrgInvitation) InvitationEntry {
	return InvitationEntry{
		ID:        inv.ID.String(),
		Email:     inv.Email,
		Role:      inv.Role,
		ExpiresAt: inv.ExpiresAt.Format(time.RFC3339),
		CreatedAt: inv.CreatedAt.Format(time.RFC3339),
	}
}

// isBareEmail reports whether s is one email address and nothing else, as the email format of
// the account endpoints requires, at a domain name. "Name <address>", a quoted local part and
// an IP address in brackets can reach the same mailbox as another spelling, and would count as
// another address toward the limit on its mails.
func isBareEmail(s string) bool {
	addr, err := mail.ParseAddress(s)
	return err == nil && addr.Address == s && len(s) <= 254 && !strings.HasSuffix(s, "]")
}

// createInvitationHandler handles POST /api/v1/orgs/{org_id}/invitations.
// Requires admin+ (enforced by middleware). Always returns 202 — never reveals
// whether the invited email is already registered in the system.
func (srv *Server) createInvitationHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}
	callerID, ok := r.Context().Value(ctxUserID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	var req createInvitationBody
	if !decodeJSON(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Email) == "" {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
			&huma.ErrorDetail{Message: "email is required", Location: "body.email"})
		return
	}
	if !isBareEmail(store.TrimEmail(req.Email)) {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
			&huma.ErrorDetail{Message: "email must be one address of at most 254 characters", Location: "body.email"})
		return
	}
	if req.Role == "" {
		req.Role = "member"
	}
	if req.Role != "admin" && req.Role != "member" && req.Role != "viewer" {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
			&huma.ErrorDetail{Message: "invalid role: must be admin, member, or viewer", Location: "body.role"})
		return
	}

	resolver, ok := r.Context().Value(ctxTierResolver).(*tier.Resolver)
	if !ok {
		slog.ErrorContext(r.Context(), "tier resolver missing from context")
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}

	// Caller cannot invite with a role higher than their own effective role.
	callerRole, ok := r.Context().Value(ctxRole).(Role)
	if !ok {
		writeProblem(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if parseRole(req.Role) > callerRole {
		writeProblem(w, http.StatusForbidden, "cannot invite with role higher than your own")
		return
	}

	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		slog.ErrorContext(r.Context(), "create invitation: generate token", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	token := hex.EncodeToString(tokenBytes)
	expiresAt := time.Now().UTC().Add(7 * 24 * time.Hour)

	smtpCfg := srv.smtpConfig()
	inv, err := srv.store.InviteToOrg(r.Context(), orgID, resolver.ResolveInt(tier.LimitMembers), req.Email, req.Role, token, callerID, expiresAt, srv.invitationMailLimits(smtpCfg))
	if errors.Is(err, store.ErrTierLimit) {
		writeProblemTyped(w, http.StatusForbidden, problemTypeTierLimit, "tier limit: max members reached")
		return
	}
	if errors.Is(err, store.ErrInvitationPending) {
		writeProblem(w, http.StatusConflict, "a pending invitation already exists for this email")
		return
	}
	if limit, ok := errors.AsType[*store.MailLimitError](err); ok {
		writeInvitationMailLimited(w, limit)
		return
	}
	if err != nil {
		slog.ErrorContext(r.Context(), "create invitation", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}

	// Send invitation email (best-effort — don't fail the request if SMTP is down).
	emailErr := srv.sendInvitationEmail(r.Context(), smtpCfg, orgID, callerID, inv)

	srv.auditLog(r, audit.Entry{
		OrgID:      orgID,
		Action:     "create",
		EntityType: "invitation",
		EntityID:   inv.ID.String(),
		Success:    true,
		NewState:   map[string]any{"email": inv.Email, "role": inv.Role},
	})
	writeLocation(w, r, inv.ID.String())
	writeJSON(w, http.StatusAccepted, newMailedInvitation(inv, emailErr))
}

// listInvitationsHandler handles GET /api/v1/orgs/{org_id}/invitations.
// Requires admin+ (enforced by middleware). Returns pending, unexpired invitations.
func (srv *Server) listInvitationsHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}

	rows, err := srv.store.ListOrgInvitations(r.Context(), orgID)
	if err != nil {
		slog.ErrorContext(r.Context(), "list invitations", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}

	entries := make([]InvitationEntry, 0, len(rows))
	for i := range rows {
		entries = append(entries, newInvitationEntry(&rows[i]))
	}
	writeList(w, entries, "")
}

// cancelInvitationHandler handles DELETE /api/v1/orgs/{org_id}/invitations/{id}.
// Requires admin+ (enforced by middleware).
func (srv *Server) cancelInvitationHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}

	idStr := chi.URLParam(r, "id")
	invID, err := uuid.Parse(idStr)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid id")
		return
	}

	deleted, err := srv.store.CancelInvitation(r.Context(), orgID, invID)
	if err != nil {
		slog.ErrorContext(r.Context(), "cancel invitation", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if !deleted {
		writeProblem(w, http.StatusNotFound, "invitation not found")
		return
	}

	srv.auditLog(r, audit.Entry{
		OrgID:      orgID,
		Action:     "delete",
		EntityType: "invitation",
		EntityID:   invID.String(),
		Success:    true,
	})
	w.WriteHeader(http.StatusNoContent)
}

// resendInvitationHandler handles POST /api/v1/orgs/{org_id}/invitations/{id}/resend.
// Requires admin+ (enforced by middleware). Re-sends the invitation email for a
// pending, unexpired invitation.
func (srv *Server) resendInvitationHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}
	callerID, ok := r.Context().Value(ctxUserID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	idStr := chi.URLParam(r, "id")
	invID, err := uuid.Parse(idStr)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid id")
		return
	}

	smtpCfg := srv.smtpConfig()
	inv, err := srv.store.ResendOrgInvitation(r.Context(), orgID, invID, srv.invitationMailLimits(smtpCfg))
	if limit, ok := errors.AsType[*store.MailLimitError](err); ok {
		writeInvitationMailLimited(w, limit)
		return
	}
	switch {
	case errors.Is(err, store.ErrInvitationAccepted):
		writeProblem(w, http.StatusConflict, "invitation already accepted")
		return
	case errors.Is(err, store.ErrInvitationExpired):
		writeProblem(w, http.StatusConflict, "invitation expired")
		return
	case err != nil:
		slog.ErrorContext(r.Context(), "resend invitation", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	case inv == nil:
		writeProblem(w, http.StatusNotFound, "invitation not found")
		return
	}

	// Send invitation email (best-effort).
	emailErr := srv.sendInvitationEmail(r.Context(), smtpCfg, orgID, callerID, inv)

	srv.auditLog(r, audit.Entry{
		OrgID:      orgID,
		Action:     "update",
		EntityType: "invitation",
		EntityID:   inv.ID.String(),
		Success:    true,
		Metadata:   map[string]any{"action_detail": "resend"},
	})
	writeJSON(w, http.StatusOK, newMailedInvitation(inv, emailErr))
}

// invitationMailLimits returns the limits on the invitation mail that sendInvitationEmail
// sends through smtpCfg, or nil if it sends none because no mail server is configured.
func (srv *Server) invitationMailLimits(smtpCfg notify.SmtpConfig) *store.InvitationMailLimits {
	if smtpCfg.Host == "" {
		return nil
	}
	return &store.InvitationMailLimits{
		PerAddress: srv.cfg.InvitationMaxPerAddressPerHour,
		PerOrg:     srv.cfg.InvitationMaxPerOrgPerHour,
	}
}

// writeInvitationMailLimited answers a request whose invitation mail would exceed an hourly
// limit. The answer is the same for each limit: one of them counts the mails of other orgs.
func writeInvitationMailLimited(w http.ResponseWriter, limit *store.MailLimitError) {
	w.Header().Set("Retry-After", strconv.Itoa(retryAfterSeconds(limit.RetryAfter)))
	writeProblem(w, http.StatusTooManyRequests, "hourly limit on invitation emails reached, try again later")
}

// sendInvitationEmail sends the invitation email via SMTP. Best-effort — logs
// warnings on failure and returns the error, which the answer tells the caller in the words
// of notify.ErrorForOrg. The mail counts toward the hourly limits (invitationMailLimits) whether or not it is delivered.
func (srv *Server) sendInvitationEmail(ctx context.Context, smtpCfg notify.SmtpConfig, orgID, callerID uuid.UUID, inv *generated.OrgInvitation) error {
	if smtpCfg.Host == "" {
		return notify.ErrNoMailServer
	}
	org, err := srv.store.GetOrgByID(ctx, orgID)
	if err != nil {
		slog.ErrorContext(ctx, "invitation email: get org", "error", err)
		return err
	}
	inviter, err := srv.store.GetUserByID(ctx, callerID)
	if err != nil {
		slog.ErrorContext(ctx, "invitation email: get inviter", "error", err)
		return err
	}
	if org == nil {
		slog.WarnContext(ctx, "invitation email: org not found", "org_id", orgID)
		return errors.New("org not found")
	}
	if inviter == nil {
		slog.WarnContext(ctx, "invitation email: inviter not found", "user_id", callerID)
		return errors.New("inviter not found")
	}
	inviteURL := srv.cfg.ExternalURL + "/invitations/" + inv.Token
	subject, htmlBody, textBody, renderErr := notify.RenderInvitation(notify.InvitationData{
		OrgName:     org.Name,
		InviterName: inviter.DisplayName,
		Role:        inv.Role,
		InviteURL:   inviteURL,
		ExpiresAt:   inv.ExpiresAt.Format("January 2, 2006"),
	})
	if renderErr != nil {
		slog.ErrorContext(ctx, "invitation email: render", "error", renderErr)
		return renderErr
	}
	if emailErr := notify.EmailSend(ctx, smtpCfg, []string{inv.Email}, subject, htmlBody, textBody); emailErr != nil {
		slog.WarnContext(ctx, "invitation email failed", "email", inv.Email, "error", emailErr)
		return emailErr
	}
	return nil
}
