// ABOUTME: SCIM 2.0 User resource handlers (RFC 7643/7644).
// ABOUTME: Implements create, get, list, replace (PUT), patch, and delete for user provisioning.
package api

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/audit"
	"github.com/scarson/cvert-ops/internal/secure"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/tier"
)

// scimUserRequest is the JSON body for POST and PUT /Users.
type scimUserRequest struct {
	Schemas     []string  `json:"schemas"`
	ExternalID  string    `json:"externalId"`
	UserName    string    `json:"userName"`
	DisplayName string    `json:"displayName"`
	Active      *scimBool `json:"active,omitempty"`
}

// namesAttributeTwice reports whether two keys of a pathless PATCH value name
// the same attribute: whether their strings.ToLower forms are equal. It must
// normalise keys exactly as setSCIMUserAttribute and setSCIMGroupAttribute do
// (strings.ToLower), so that no two keys can reach the same case of their switches. The keys go into a set, so
// the cost is linear in the number of keys.
func namesAttributeTwice(m map[string]json.RawMessage) bool {
	seen := make(map[string]struct{}, len(m))
	for k := range m {
		lower := strings.ToLower(k)
		if _, dup := seen[lower]; dup {
			return true
		}
		seen[lower] = struct{}{}
	}
	return false
}

// scimProvider returns the SCIM identity provider string for the given config ID.
func scimProvider(scimConfigID uuid.UUID) string {
	return fmt.Sprintf("scim:%s", scimConfigID)
}

// scimScheme returns "https" or "http" based on TLS state and X-Forwarded-Proto.
// X-Forwarded-Proto is honoured only when the TCP peer is a TRUSTED_PROXIES
// proxy (ctxTrustedProxyPeer, set by clientIPMiddleware) and only if it names a
// valid scheme; any other client gets the scheme of its own connection.
func scimScheme(r *http.Request) string {
	if fromProxy, _ := r.Context().Value(ctxTrustedProxyPeer).(bool); fromProxy {
		if fwd := r.Header.Get("X-Forwarded-Proto"); fwd == "https" || fwd == "http" {
			return fwd
		}
	}
	if r.TLS != nil {
		return "https"
	}
	return "http"
}

// scimUserLocation returns the SCIM resource location for a user.
func scimUserLocation(r *http.Request, orgID, userID uuid.UUID) string {
	return fmt.Sprintf("%s://%s/api/v1/orgs/%s/scim/v2/Users/%s",
		scimScheme(r), r.Host, orgID, userID)
}

// buildSCIMUser constructs a SCIMUser response from component data.
func buildSCIMUser(r *http.Request, orgID, userID uuid.UUID, email, displayName, externalID string, active bool, createdAt, updatedAt time.Time) SCIMUser {
	return SCIMUser{
		Schemas:     []string{"urn:ietf:params:scim:schemas:core:2.0:User"},
		ID:          userID.String(),
		ExternalID:  externalID,
		UserName:    email,
		DisplayName: displayName,
		Active:      active,
		Meta: SCIMMeta{
			ResourceType: "User",
			Created:      createdAt.UTC().Format(time.RFC3339),
			LastModified: updatedAt.UTC().Format(time.RFC3339),
			Location:     scimUserLocation(r, orgID, userID),
		},
	}
}

// scimAuditMeta returns the standard SCIM audit metadata map.
func scimAuditMeta(scimConfigID uuid.UUID) map[string]any {
	return map[string]any{"source": "scim", "scim_config_id": scimConfigID.String()}
}

// scimCreateUser handles POST /Users — provision a new user.
func (srv *Server) scimCreateUser(w http.ResponseWriter, r *http.Request) {
	orgID := r.Context().Value(ctxOrgID).(uuid.UUID)
	scimConfigID := r.Context().Value(ctxSCIMConfigID).(uuid.UUID)
	provider := scimProvider(scimConfigID)
	ctx := r.Context()

	var req scimUserRequest
	if !decodeSCIMBody(w, r, &req, "") {
		return
	}

	if strings.TrimSpace(req.UserName) == "" {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "userName is required")
		return
	}

	if strings.TrimSpace(req.ExternalID) == "" {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "externalId is required")
		return
	}
	if problem := cmp.Or(scimUserProblems(provider, &req)); problem != "" {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", problem)
		return
	}

	slog.InfoContext(ctx, "scim create user",
		slog.String("org_id", orgID.String()),
		slog.String("scim_config_id", scimConfigID.String()),
		slog.String("external_id", req.ExternalID),
		slog.String("user_name", req.UserName),
	)

	// active defaults to true if omitted.
	active := req.Active == nil || bool(*req.Active)
	result, err := srv.store.LinkSCIMUser(ctx, orgID, provider, req.ExternalID, req.UserName, active)
	if errors.Is(err, store.ErrSCIMAccountNotMember) {
		// The entry holds what the request named, not the account's ID: the
		// account does not belong to this org.
		meta := scimAuditMeta(scimConfigID)
		meta["reason"] = "account_not_a_member"
		meta["external_id"] = req.ExternalID
		srv.scimAuditLog(r, orgID, scimConfigID, audit.Entry{
			OrgID:      orgID,
			Action:     "create",
			EntityType: "member",
			EntityName: req.UserName,
			Success:    false,
			Metadata:   meta,
		})
	}
	if err != nil {
		srv.writeSCIMUserError(w, r, orgID, err)
		return
	}
	if result != nil {
		switch {
		case result.Reactivated || result.Deactivated:
			event := secure.EventSCIMUserProvisioned
			if result.Deactivated {
				event = secure.EventSCIMUserDeprovisioned
			}
			srv.fireSCIMEvent(ctx, event, &orgID)
			srv.scimAuditLog(r, orgID, scimConfigID, audit.Entry{
				OrgID:      orgID,
				Action:     "update",
				EntityType: "member",
				EntityID:   result.Member.UserID.String(),
				Success:    true,
				NewState:   map[string]any{"active": active},
				Metadata:   scimAuditMeta(scimConfigID),
			})
		case active == result.Member.DeactivatedAt.Valid:
			// Only an exempt member is left in another state than the request asks for.
			srv.recordSCIMExempt(r, orgID, scimConfigID, result.Member.UserID)
		}
		writeSCIMJSON(w, http.StatusOK, buildSCIMUserFromResult(r, orgID, result))
		return
	}

	// No account has the externalId or the email.
	tierName, overrides, err := srv.store.GetOrgTier(ctx, orgID)
	if err != nil {
		slog.ErrorContext(ctx, "scim create user: get org tier", "error", err)
		writeSCIMError(w, http.StatusInternalServerError, "", "internal error")
		return
	}
	resolver := &tier.Resolver{Tier: tierName, Overrides: overrides}

	displayName := req.DisplayName
	if strings.TrimSpace(displayName) == "" {
		displayName = store.TrimEmail(req.UserName)
	}
	defaultRole := srv.getSCIMDefaultRole(ctx, orgID)
	result, err = srv.store.CreateSCIMUser(ctx, orgID, resolver.ResolveInt(tier.LimitMembers), provider, req.ExternalID, req.UserName, displayName, defaultRole, active)
	if err != nil {
		srv.writeSCIMUserError(w, r, orgID, err)
		return
	}

	newState := map[string]any{"role": defaultRole}
	if !active {
		newState["active"] = false
	}
	srv.fireSCIMEvent(ctx, secure.EventSCIMUserProvisioned, &orgID)
	srv.scimAuditLog(r, orgID, scimConfigID, audit.Entry{
		OrgID:      orgID,
		Action:     "create",
		EntityType: "member",
		EntityID:   result.Member.UserID.String(),
		Success:    true,
		NewState:   newState,
		Metadata:   scimAuditMeta(scimConfigID),
	})
	writeSCIMJSON(w, http.StatusCreated, buildSCIMUserFromResult(r, orgID, result))
}

// writeSCIMUserError answers a create or update the store refused or failed.
func (srv *Server) writeSCIMUserError(w http.ResponseWriter, r *http.Request, orgID uuid.UUID, err error) {
	switch {
	case errors.Is(err, store.ErrSCIMAccountNotMember):
		writeSCIMError(w, http.StatusConflict, "uniqueness",
			"an account with this userName or externalId exists but is not a member of this organization: it must first join through an invitation")
	case errors.Is(err, store.ErrSCIMUserNameTaken):
		writeSCIMError(w, http.StatusConflict, "uniqueness", "userName already belongs to another user, or to this member under another externalId")
	case errors.Is(err, store.ErrSCIMExternalIDTaken):
		writeSCIMError(w, http.StatusConflict, "uniqueness", "externalId already linked to another user, or to this member under another userName")
	case errors.Is(err, store.ErrSCIMAccountNotManaged):
		writeSCIMError(w, http.StatusBadRequest, "mutability",
			"userName and displayName cannot be changed: the account is not wholly managed by this SCIM configuration "+
				"(it has a password, another sign-in identity, a membership of another organization or site admin rights, or a site admin has disabled it)")
	case errors.Is(err, store.ErrSCIMProfileNotStorable):
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", store.ErrSCIMProfileNotStorable.Error())
	case errors.Is(err, store.ErrTierLimit):
		writeSCIMError(w, http.StatusForbidden, "", "member limit reached for this organization's tier")
	case errors.Is(err, store.ErrSoleOwner):
		srv.fireSCIMEvent(r.Context(), secure.EventSCIMSoleOwnerProtected, &orgID)
		writeSCIMError(w, http.StatusBadRequest, "", "cannot deactivate the sole owner")
	default:
		slog.ErrorContext(r.Context(), "scim: change user", "error", err)
		writeSCIMError(w, http.StatusInternalServerError, "", "internal error")
	}
}

// buildSCIMUserFromResult constructs the SCIMUser response of a store result.
func buildSCIMUserFromResult(r *http.Request, orgID uuid.UUID, result *store.SCIMUserResult) SCIMUser {
	m := result.Member
	return buildSCIMUser(r, orgID, m.UserID, m.Email, m.DisplayName, result.ExternalID,
		!m.DeactivatedAt.Valid, m.CreatedAt, m.UpdatedAt)
}

// recordSCIMExempt records that a request changed nothing because the member is SCIM-exempt.
func (srv *Server) recordSCIMExempt(r *http.Request, orgID, scimConfigID, userID uuid.UUID) {
	slog.WarnContext(r.Context(), "scim: exempt user, skipping",
		slog.String("method", r.Method),
		slog.String("target_user_id", userID.String()))
	srv.fireSCIMEvent(r.Context(), secure.EventSCIMExemptSuppressed, &orgID)
	srv.scimAuditLog(r, orgID, scimConfigID, audit.Entry{
		OrgID:      orgID,
		Action:     "update",
		EntityType: "member",
		EntityID:   userID.String(),
		Success:    true,
		Metadata:   map[string]any{"source": "scim", "suppressed": true, "reason": "scim_exempt"},
	})
}

// scimGetUser handles GET /Users/{id}.
func (srv *Server) scimGetUser(w http.ResponseWriter, r *http.Request) {
	orgID := r.Context().Value(ctxOrgID).(uuid.UUID)
	scimConfigID := r.Context().Value(ctxSCIMConfigID).(uuid.UUID)
	provider := scimProvider(scimConfigID)
	ctx := r.Context()

	slog.InfoContext(ctx, "scim get user",
		slog.String("org_id", orgID.String()),
		slog.String("scim_config_id", scimConfigID.String()),
	)

	userIDStr := chi.URLParam(r, "id")
	userID, err := uuid.Parse(userIDStr)
	if err != nil {
		writeSCIMError(w, http.StatusBadRequest, "", "invalid user id")
		return
	}

	member, err := srv.store.GetOrgMemberFull(ctx, orgID, userID)
	if err != nil {
		slog.ErrorContext(ctx, "scim get user: lookup", "error", err)
		writeSCIMError(w, http.StatusInternalServerError, "", "internal error")
		return
	}
	if member == nil {
		writeSCIMError(w, http.StatusNotFound, "", "user not found")
		return
	}

	// Get externalId from identity if exists.
	externalID := ""
	identity, _ := srv.store.GetIdentityByProviderAndUser(ctx, provider, userID)
	if identity != nil {
		externalID = identity.ProviderUserID
	}

	active := !member.DeactivatedAt.Valid
	writeSCIMJSON(w, http.StatusOK, buildSCIMUser(r, orgID, userID,
		member.Email, member.DisplayName, externalID,
		active, member.CreatedAt, member.UpdatedAt))
}

// scimListUsers handles GET /Users with optional SCIM filtering.
func (srv *Server) scimListUsers(w http.ResponseWriter, r *http.Request) {
	orgID := r.Context().Value(ctxOrgID).(uuid.UUID)
	scimConfigID := r.Context().Value(ctxSCIMConfigID).(uuid.UUID)
	provider := scimProvider(scimConfigID)
	ctx := r.Context()

	slog.InfoContext(ctx, "scim list users",
		slog.String("org_id", orgID.String()),
		slog.String("scim_config_id", scimConfigID.String()),
	)

	// Parse pagination params.
	startIndex := 1
	count := 100
	if si := r.URL.Query().Get("startIndex"); si != "" {
		if v, err := strconv.Atoi(si); err == nil && v >= 1 {
			startIndex = v
		}
	}
	if c := r.URL.Query().Get("count"); c != "" {
		if v, err := strconv.Atoi(c); err == nil && v >= 0 {
			count = v
		}
	}

	// Parse filters.
	filterStr := r.URL.Query().Get("filter")
	filters, err := parseSCIMFilter(filterStr)
	if err != nil {
		writeSCIMError(w, http.StatusBadRequest, "invalidFilter", err.Error())
		return
	}

	// Validate filter attributes.
	for _, f := range filters {
		switch strings.ToLower(f.Attr) {
		case "username", "externalid", "id", "active":
			// supported
		default:
			writeSCIMError(w, http.StatusBadRequest, "invalidFilter",
				fmt.Sprintf("unsupported filter attribute: %q", f.Attr))
			return
		}
	}

	// List all org members (including deactivated).
	members, err := srv.store.ListOrgMembers(ctx, orgID)
	if err != nil {
		slog.ErrorContext(ctx, "scim list users: list members", "error", err)
		writeSCIMError(w, http.StatusInternalServerError, "", "internal error")
		return
	}

	// Batch-load external IDs for all members.
	userIDs := make([]uuid.UUID, len(members))
	for i, m := range members {
		userIDs[i] = m.UserID
	}
	extIDMap := make(map[uuid.UUID]string)
	identities, idErr := srv.store.ListIdentitiesByProviderAndUsers(ctx, provider, userIDs)
	if idErr != nil {
		slog.ErrorContext(ctx, "scim list users: batch load identities", "error", idErr)
	}
	for _, identity := range identities {
		extIDMap[identity.UserID] = identity.ProviderUserID
	}

	// Apply filters.
	type scimMember struct {
		UserID      uuid.UUID
		Email       string
		DisplayName string
		Active      bool
		ExternalID  string
		CreatedAt   time.Time
		UpdatedAt   time.Time
	}

	var filtered []scimMember
	for _, m := range members {
		active := !m.DeactivatedAt.Valid
		extID := extIDMap[m.UserID]

		// Apply filters.
		match := true
		for _, f := range filters {
			switch strings.ToLower(f.Attr) {
			case "username":
				if !strings.EqualFold(m.Email, f.Value) {
					match = false
				}
			case "externalid":
				if extID != f.Value {
					match = false
				}
			case "id":
				if m.UserID.String() != f.Value {
					match = false
				}
			case "active":
				filterActive := strings.EqualFold(f.Value, "true")
				if active != filterActive {
					match = false
				}
			}
		}

		if match {
			filtered = append(filtered, scimMember{
				UserID:      m.UserID,
				Email:       m.Email,
				DisplayName: m.DisplayName,
				Active:      active,
				ExternalID:  extID,
				CreatedAt:   m.CreatedAt,
				UpdatedAt:   m.UpdatedAt,
			})
		}
	}

	totalResults := len(filtered)

	// Apply pagination (SCIM startIndex is 1-based).
	offset := startIndex - 1
	if offset < 0 {
		offset = 0
	}
	if offset > len(filtered) {
		offset = len(filtered)
	}
	end := offset + count
	if end > len(filtered) {
		end = len(filtered)
	}
	page := filtered[offset:end]

	resources := make([]any, 0, len(page))
	for _, m := range page {
		resources = append(resources, buildSCIMUser(r, orgID, m.UserID,
			m.Email, m.DisplayName, m.ExternalID,
			m.Active, m.CreatedAt, m.UpdatedAt))
	}

	writeSCIMJSON(w, http.StatusOK, SCIMListResponse{
		Schemas:      []string{"urn:ietf:params:scim:api:messages:2.0:ListResponse"},
		TotalResults: totalResults,
		ItemsPerPage: len(page),
		StartIndex:   startIndex,
		Resources:    resources,
	})
}

// scimReplaceUser handles PUT /Users/{id} — full resource replacement.
func (srv *Server) scimReplaceUser(w http.ResponseWriter, r *http.Request) {
	orgID := r.Context().Value(ctxOrgID).(uuid.UUID)
	scimConfigID := r.Context().Value(ctxSCIMConfigID).(uuid.UUID)
	provider := scimProvider(scimConfigID)
	ctx := r.Context()

	slog.InfoContext(ctx, "scim replace user",
		slog.String("org_id", orgID.String()),
		slog.String("scim_config_id", scimConfigID.String()),
	)

	userIDStr := chi.URLParam(r, "id")
	userID, err := uuid.Parse(userIDStr)
	if err != nil {
		writeSCIMError(w, http.StatusBadRequest, "", "invalid user id")
		return
	}

	var req scimUserRequest
	nulProblem, ok := decodeSCIMBodyAllowingNUL(w, r, &req, "")
	if !ok {
		return
	}

	// active defaults to true if omitted. An omitted externalId is preserved.
	active := req.Active == nil || bool(*req.Active)
	hasUserName := strings.TrimSpace(req.UserName) != ""
	// A deactivation applies without the required userName too: refusing it would
	// leave the person with access.
	if !hasUserName && active {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "userName is required")
		return
	}
	profileProblem, externalIDProblem := scimUserProblems(provider, &req)
	if problem := cmp.Or(nulProblem, profileProblem, externalIDProblem); problem != "" {
		if active {
			writeSCIMError(w, http.StatusBadRequest, "invalidValue", problem)
			return
		}
		slog.InfoContext(ctx, "scim replace: deactivation applied without an attribute that cannot be stored",
			slog.String("target_user_id", userID.String()))
	}

	if !srv.checkSCIMUserWritable(w, r, orgID, scimConfigID, userID) {
		return
	}

	update := store.SCIMUserUpdate{Active: &active} //nolint:exhaustruct // set below
	if profileProblem == "" {
		if hasUserName {
			update.UserName = &req.UserName
		}
		if strings.TrimSpace(req.DisplayName) != "" {
			update.DisplayName = &req.DisplayName
		} else {
			update.ResetDisplayName = hasUserName
		}
	}
	if req.ExternalID != "" && externalIDProblem == "" {
		update.ExternalID = &req.ExternalID
	}
	srv.applySCIMUserUpdate(w, r, orgID, scimConfigID, userID, update)
}

// scimPatchUser handles PATCH /Users/{id} — partial update.
func (srv *Server) scimPatchUser(w http.ResponseWriter, r *http.Request) {
	orgID := r.Context().Value(ctxOrgID).(uuid.UUID)
	scimConfigID := r.Context().Value(ctxSCIMConfigID).(uuid.UUID)
	provider := scimProvider(scimConfigID)
	ctx := r.Context()

	slog.InfoContext(ctx, "scim patch user",
		slog.String("org_id", orgID.String()),
		slog.String("scim_config_id", scimConfigID.String()),
	)

	userIDStr := chi.URLParam(r, "id")
	userID, err := uuid.Parse(userIDStr)
	if err != nil {
		writeSCIMError(w, http.StatusBadRequest, "", "invalid user id")
		return
	}

	var patchOp SCIMPatchOp
	nulProblem, ok := decodeSCIMBodyAllowingNUL(w, r, &patchOp, "")
	if !ok {
		return
	}

	if !srv.checkSCIMUserWritable(w, r, orgID, scimConfigID, userID) {
		return
	}

	// Collect what the operations set, then apply it as one change. The last
	// operation that sets an attribute wins. invalid is the first refusal of an
	// operation that does not decide active: a deactivation applies in spite of it.
	var update store.SCIMUserUpdate
	var invalid error
	if nulProblem != "" {
		invalid = errors.New(nulProblem)
	}
	ignored, firstIgnored := 0, "" // operations on unsupported paths, which one request can hold by the thousand
	for _, op := range patchOp.Operations {
		opLower := strings.ToLower(op.Op)
		if opLower != "replace" && opLower != "add" {
			invalid = cmp.Or(invalid, fmt.Errorf("unsupported operation: %q", op.Op))
			continue
		}

		if op.Path != "" {
			known, err := setSCIMUserAttribute(&update, provider, op.Path, op.Value)
			if errors.Is(err, errSCIMInvalidActive) {
				writeSCIMError(w, http.StatusBadRequest, "invalidValue", err.Error())
				return
			}
			invalid = cmp.Or(invalid, err)
			if !known {
				// Ignore unsupported paths — SCIM spec says unknown paths should not error.
				ignored++
				firstIgnored = cmp.Or(firstIgnored, op.Path)
			}
			continue
		}

		// Entra ID sometimes sends replace ops without a path, with the value as an object.
		// e.g., {"op": "Replace", "value": {"active": false}}
		var valMap map[string]json.RawMessage
		if err := json.Unmarshal(op.Value, &valMap); err != nil {
			invalid = cmp.Or(invalid, errors.New("pathless operation value must be an object"))
			continue
		}
		// namesAttributeTwice normalises keys with strings.ToLower, as setSCIMUserAttribute does.
		if namesAttributeTwice(valMap) {
			writeSCIMError(w, http.StatusBadRequest, "invalidValue", "pathless operation value has duplicate attributes")
			return
		}
		for attr, val := range valMap {
			// Unsupported pathless attributes are ignored — IdPs may send extras.
			_, err := setSCIMUserAttribute(&update, provider, attr, val)
			if errors.Is(err, errSCIMInvalidActive) {
				writeSCIMError(w, http.StatusBadRequest, "invalidValue", err.Error())
				return
			}
			invalid = cmp.Or(invalid, err)
		}
	}
	if ignored > 0 {
		slog.WarnContext(ctx, "scim patch: ignoring unsupported path",
			slog.String("path", cutForLog(firstIgnored)), slog.Int("operations", ignored))
	}
	if invalid != nil {
		if update.Active == nil || *update.Active {
			writeSCIMError(w, http.StatusBadRequest, "invalidValue", invalid.Error())
			return
		}
		slog.InfoContext(ctx, "scim patch: deactivation applied without an invalid operation",
			slog.String("target_user_id", userID.String()))
	}
	srv.applySCIMUserUpdate(w, r, orgID, scimConfigID, userID, update)
}

// errSCIMInvalidActive is wrapped by the error for a value of active that cannot be
// read. It leaves open whether the request deactivates the user.
var errSCIMInvalidActive = errors.New("invalid active value")

// setSCIMUserAttribute sets the field of update that a PATCH attribute names,
// from its JSON value. known is false for an attribute the server does not
// support. The error is the detail of a 400 invalidValue response.
func setSCIMUserAttribute(update *store.SCIMUserUpdate, provider, attr string, value json.RawMessage) (known bool, err error) {
	switch strings.ToLower(attr) {
	case "active":
		active, err := parseSCIMBool(value)
		if err != nil {
			return true, fmt.Errorf("%w: %w", errSCIMInvalidActive, err)
		}
		update.Active = &active

	case "username":
		var userName string
		if err := json.Unmarshal(value, &userName); err != nil {
			return true, errors.New("userName must be a string")
		}
		if strings.TrimSpace(userName) == "" {
			return true, errors.New("userName cannot be empty")
		}
		if problem := scimValueProblem("userName", userName); problem != "" {
			return true, errors.New(problem)
		}
		update.UserName = &userName

	case "displayname":
		var displayName string
		if err := json.Unmarshal(value, &displayName); err != nil {
			return true, errors.New("displayName must be a string")
		}
		if problem := scimValueProblem("displayName", displayName); problem != "" {
			return true, errors.New(problem)
		}
		update.DisplayName = &displayName

	case "externalid":
		var externalID string
		if err := json.Unmarshal(value, &externalID); err != nil {
			return true, errors.New("externalId must be a string")
		}
		if problem := scimExternalIDProblem(provider, externalID); problem != "" {
			return true, errors.New(problem)
		}
		update.ExternalID = &externalID

	default:
		return false, nil
	}
	return true, nil
}

// checkSCIMUserWritable reports whether a PUT or PATCH of the user may go on. If
// not, it has answered: 404 for a user who is not a member, or the unchanged
// user for a SCIM-exempt member.
func (srv *Server) checkSCIMUserWritable(w http.ResponseWriter, r *http.Request, orgID, scimConfigID, userID uuid.UUID) bool {
	ctx := r.Context()
	member, err := srv.store.GetOrgMemberFull(ctx, orgID, userID)
	if err != nil {
		slog.ErrorContext(ctx, "scim update user: lookup", "error", err)
		writeSCIMError(w, http.StatusInternalServerError, "", "internal error")
		return false
	}
	if member == nil {
		writeSCIMError(w, http.StatusNotFound, "", "user not found")
		return false
	}
	if !member.ScimExempt {
		return true
	}
	srv.recordSCIMExempt(r, orgID, scimConfigID, userID)
	result := &store.SCIMUserResult{Member: *member} //nolint:exhaustruct // nothing changed
	identity, err := srv.store.GetIdentityByProviderAndUser(ctx, scimProvider(scimConfigID), userID)
	if err != nil {
		slog.ErrorContext(ctx, "scim update user: read externalId", "error", err)
	}
	if identity != nil {
		result.ExternalID = identity.ProviderUserID
	}
	writeSCIMJSON(w, http.StatusOK, buildSCIMUserFromResult(r, orgID, result))
	return false
}

// applySCIMUserUpdate applies the attributes a PUT or PATCH sets and answers the
// request. It applies all or none, but for a deactivation, which leaves out the
// attributes the store refuses (UpdateSCIMUser).
func (srv *Server) applySCIMUserUpdate(w http.ResponseWriter, r *http.Request, orgID, scimConfigID, userID uuid.UUID, update store.SCIMUserUpdate) {
	result, err := srv.store.UpdateSCIMUser(r.Context(), orgID, scimProvider(scimConfigID), userID, update)
	if err != nil {
		srv.writeSCIMUserError(w, r, orgID, err)
		return
	}
	if result == nil {
		// The member was removed while this request ran.
		writeSCIMError(w, http.StatusNotFound, "", "user not found")
		return
	}
	if result.Member.ScimExempt {
		// The member was marked exempt while this request ran.
		srv.recordSCIMExempt(r, orgID, scimConfigID, userID)
		writeSCIMJSON(w, http.StatusOK, buildSCIMUserFromResult(r, orgID, result))
		return
	}
	for _, refusal := range result.Refused {
		slog.InfoContext(r.Context(), "scim: deactivation applied without a refused attribute",
			slog.String("target_user_id", userID.String()), slog.Any("refusal", refusal))
	}
	if result.Deactivated {
		srv.fireSCIMEvent(r.Context(), secure.EventSCIMUserDeprovisioned, &orgID)
	}
	var newState any // absent from the entry unless the membership changed
	if result.Deactivated || result.Reactivated {
		newState = map[string]any{"active": result.Reactivated}
	}
	srv.scimAuditLog(r, orgID, scimConfigID, audit.Entry{
		OrgID:      orgID,
		Action:     "update",
		EntityType: "member",
		EntityID:   userID.String(),
		Success:    true,
		NewState:   newState,
		Metadata:   scimAuditMeta(scimConfigID),
	})
	writeSCIMJSON(w, http.StatusOK, buildSCIMUserFromResult(r, orgID, result))
}

// scimDeleteUser handles DELETE /Users/{id} — soft deactivation.
func (srv *Server) scimDeleteUser(w http.ResponseWriter, r *http.Request) {
	orgID := r.Context().Value(ctxOrgID).(uuid.UUID)
	scimConfigID := r.Context().Value(ctxSCIMConfigID).(uuid.UUID)
	ctx := r.Context()

	slog.InfoContext(ctx, "scim delete user",
		slog.String("org_id", orgID.String()),
		slog.String("scim_config_id", scimConfigID.String()),
	)

	userIDStr := chi.URLParam(r, "id")
	userID, err := uuid.Parse(userIDStr)
	if err != nil {
		writeSCIMError(w, http.StatusBadRequest, "", "invalid user id")
		return
	}

	inactive := false
	result, err := srv.store.UpdateSCIMUser(ctx, orgID, scimProvider(scimConfigID), userID, store.SCIMUserUpdate{Active: &inactive}) //nolint:exhaustruct // nothing else changes
	if err != nil {
		srv.writeSCIMUserError(w, r, orgID, err)
		return
	}
	if result != nil && result.Member.ScimExempt {
		srv.recordSCIMExempt(r, orgID, scimConfigID, userID)
	}
	// 204 without a change (idempotent) for a user who is not a member, is exempt or
	// is deactivated already.
	if result == nil || !result.Deactivated {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	srv.fireSCIMEvent(ctx, secure.EventSCIMUserDeprovisioned, &orgID)
	srv.scimAuditLog(r, orgID, scimConfigID, audit.Entry{
		OrgID:      orgID,
		Action:     "update",
		EntityType: "member",
		EntityID:   userID.String(),
		Success:    true,
		NewState:   map[string]any{"active": false},
		Metadata:   scimAuditMeta(scimConfigID),
	})

	w.WriteHeader(http.StatusNoContent)
}

// getSCIMDefaultRole returns the default role from the SCIM config, or "viewer" if unavailable.
func (srv *Server) getSCIMDefaultRole(ctx context.Context, orgID uuid.UUID) string {
	cfg, err := srv.store.GetSCIMConfig(ctx, orgID)
	if err != nil || cfg == nil {
		return "viewer"
	}
	return cfg.DefaultRole
}

// scimAuditLog writes an audit log entry for SCIM operations.
// SCIM operations have no human actor (actor_id = nil).
func (srv *Server) scimAuditLog(r *http.Request, _, _ uuid.UUID, entry audit.Entry) {
	entry.ActorID = nil
	srv.auditLog(r, entry)
}
