// ABOUTME: HTTP handlers for saved search CRUD and execution.
// ABOUTME: Supports private and org-shared visibility with RBAC enforcement.
package api

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/validation"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/alert/dsl"
	"github.com/scarson/cvert-ops/internal/audit"
	"github.com/scarson/cvert-ops/internal/store"
)

// maxNlQueryLength is the most characters, not bytes, a natural-language query can have, in a
// search and in a saved search, whose table has CHECK (char_length(nl_query) <= 1000).
const maxNlQueryLength = 1000

// ── Request / response types ────────────────────────────────────────────────────

type createSavedSearchRequest struct {
	Name      string          `json:"name"`
	QueryJSON json.RawMessage `json:"query_json"`
	NlQuery   *string         `json:"nl_query,omitempty"`
	IsShared  bool            `json:"is_shared"`
}

type patchSavedSearchRequest struct {
	Name      *string          `json:"name,omitempty"`
	QueryJSON *json.RawMessage `json:"query_json,omitempty"`
	NlQuery   *string          `json:"nl_query,omitempty"`
	IsShared  *bool            `json:"is_shared,omitempty"`
}

// SavedSearch is a saved search as it is the same for every reader, which is what audit
// entries record. It is exported so huma documents its fields where savedSearchEntry
// embeds it.
type SavedSearch struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	QueryJSON json.RawMessage `json:"query_json"`
	NlQuery   *string         `json:"nl_query,omitzero" nullable:"false"`
	IsShared  bool            `json:"is_shared"`
	CreatedAt string          `json:"created_at"`
	UpdatedAt string          `json:"updated_at"`
}

// savedSearchEntry is a saved search as an API response gives it to one caller.
type savedSearchEntry struct {
	SavedSearch
	IsCreator bool `json:"is_creator" doc:"Whether the caller created the search."`
}

// savedSearchToEntry converts a store row to the saved search every reader sees.
func savedSearchToEntry(row *store.SavedSearchRow) SavedSearch {
	entry := SavedSearch{
		ID:        row.ID.String(),
		Name:      row.Name,
		QueryJSON: row.QueryJSON,
		IsShared:  row.IsShared,
		CreatedAt: row.CreatedAt.Format(time.RFC3339),
		UpdatedAt: row.UpdatedAt.Format(time.RFC3339),
	}
	if row.NlQuery.Valid {
		entry.NlQuery = &row.NlQuery.String
	}
	return entry
}

// savedSearchForCaller converts a store row to the API response entry for callerID.
func savedSearchForCaller(row *store.SavedSearchRow, callerID uuid.UUID) savedSearchEntry {
	return savedSearchEntry{SavedSearch: savedSearchToEntry(row), IsCreator: isSavedSearchCreator(row, callerID)}
}

// validateDSL parses and validates a DSL query JSON blob. It returns the 422
// error details for an invalid query, or none. Each is located at the condition
// it is about, as an alert rule's are, under body.query_json. A key the DSL does
// not define is located like the request body's own unknown members: at
// body.query_json.conditions[i].<key>, or body.query_json.<key> for a key of
// the query object. An error in the query's structure is at body.query_json.
func validateDSL(queryJSON json.RawMessage) []*huma.ErrorDetail {
	const base = "body.query_json"
	rule, err := dsl.Parse(queryJSON)
	if unknown, ok := errors.AsType[*dsl.UnknownKeyError](err); ok && unknown.Index < 0 {
		return []*huma.ErrorDetail{{Message: validation.MsgUnexpectedProperty, Location: base + "." + unknown.Key}}
	}
	if err != nil {
		if parseErr := parseErrorValidation(err); parseErr.Index >= 0 {
			return dslErrorDetailsUnder(base, []dsl.ValidationError{parseErr})
		}
		return []*huma.ErrorDetail{{Message: "invalid query_json: " + err.Error(), Location: base}}
	}
	return dslErrorDetailsUnder(base, dsl.ValidateSearch(rule))
}

// savedSearchNameInUse is the detail of the 409 for a name in use. Names are unique per
// creator, and an admin may rename another member's shared search.
const savedSearchNameInUse = "another saved search by the same person has this name"

// ── Handlers ────────────────────────────────────────────────────────────────────

// createSavedSearchHandler handles POST /api/v1/orgs/{org_id}/saved-searches.
func (srv *Server) createSavedSearchHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}
	userID, _ := r.Context().Value(ctxUserID).(uuid.UUID)

	var req createSavedSearchRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	if strings.TrimSpace(req.Name) == "" {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
			&huma.ErrorDetail{Message: "name is required", Location: "body.name", Value: ""})
		return
	}
	if detail := nameTooLong(req.Name); detail != nil {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", detail)
		return
	}
	if req.NlQuery != nil && utf8.RuneCountInString(*req.NlQuery) > maxNlQueryLength {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
			&huma.ErrorDetail{Message: "nl_query must not exceed 1000 characters", Location: "body.nl_query", Value: *req.NlQuery})
		return
	}

	if len(req.QueryJSON) == 0 {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
			&huma.ErrorDetail{Message: "query_json is required", Location: "body.query_json", Value: ""})
		return
	}

	if details := validateDSL(req.QueryJSON); len(details) > 0 {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", details...)
		return
	}

	row, err := srv.store.CreateSavedSearch(r.Context(), orgID, store.CreateSavedSearchParams{
		UserID:    uuid.NullUUID{UUID: userID, Valid: true},
		Name:      req.Name,
		QueryJSON: req.QueryJSON,
		NlQuery:   req.NlQuery,
		IsShared:  req.IsShared,
	})
	if err != nil {
		if isUniqueViolation(err) {
			writeProblem(w, http.StatusConflict, savedSearchNameInUse)
			return
		}
		slog.ErrorContext(r.Context(), "create saved search", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}

	writeLocation(w, r, row.ID.String())
	writeJSON(w, http.StatusCreated, savedSearchForCaller(row, userID))
	srv.auditLog(r, audit.Entry{
		OrgID:      orgID,
		Action:     "create",
		EntityType: "saved_search",
		EntityID:   row.ID.String(),
		EntityName: row.Name,
		Success:    true,
		NewState:   savedSearchToEntry(row),
	})
}

// listSavedSearchesHandler handles GET /api/v1/orgs/{org_id}/saved-searches.
func (srv *Server) listSavedSearchesHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}
	userID, _ := r.Context().Value(ctxUserID).(uuid.UUID)

	visibility := r.URL.Query().Get("visibility")
	if visibility == "" {
		visibility = "all"
	}
	if visibility != "private" && visibility != "shared" && visibility != "all" {
		writeProblem(w, http.StatusBadRequest, "visibility must be private, shared, or all")
		return
	}

	limit, ok := parseLimitParam(w, r, 200, 200)
	if !ok {
		return
	}

	rows, err := srv.store.ListSavedSearches(r.Context(), orgID, userID, visibility, limit)
	if err != nil {
		slog.ErrorContext(r.Context(), "list saved searches", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}

	entries := make([]savedSearchEntry, 0, len(rows))
	for i := range rows {
		entries = append(entries, savedSearchForCaller(&rows[i], userID))
	}
	writeList(w, entries, "")
}

// getSavedSearchHandler handles GET /api/v1/orgs/{org_id}/saved-searches/{id}.
func (srv *Server) getSavedSearchHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}
	userID, _ := r.Context().Value(ctxUserID).(uuid.UUID)

	idStr := chi.URLParam(r, "id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid id")
		return
	}

	row, err := srv.store.GetSavedSearch(r.Context(), orgID, id)
	if err != nil {
		slog.ErrorContext(r.Context(), "get saved search", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if row == nil {
		writeProblem(w, http.StatusNotFound, "not found")
		return
	}

	// Private access control: non-shared searches are only visible to the creator.
	if !row.IsShared && row.UserID.Valid && row.UserID.UUID != userID {
		writeProblem(w, http.StatusNotFound, "not found")
		return
	}

	writeJSON(w, http.StatusOK, savedSearchForCaller(row, userID))
}

// patchSavedSearchHandler handles PATCH /api/v1/orgs/{org_id}/saved-searches/{id}.
func (srv *Server) patchSavedSearchHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}
	userID, _ := r.Context().Value(ctxUserID).(uuid.UUID)
	role, _ := r.Context().Value(ctxRole).(Role)

	idStr := chi.URLParam(r, "id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid id")
		return
	}

	// Fetch existing search.
	existing, err := srv.store.GetSavedSearch(r.Context(), orgID, id)
	if err != nil {
		slog.ErrorContext(r.Context(), "get saved search for patch", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if existing == nil {
		writeProblem(w, http.StatusNotFound, "not found")
		return
	}

	oldEntry := savedSearchToEntry(existing)

	// RBAC: private → only creator; shared → creator OR admin+.
	if !canModifySavedSearch(existing, userID, role) {
		writeProblem(w, http.StatusForbidden, "forbidden")
		return
	}

	var req patchSavedSearchRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	// Apply updates (read-then-write).
	params := store.UpdateSavedSearchParams{
		Name:      existing.Name,
		QueryJSON: existing.QueryJSON,
		IsShared:  existing.IsShared,
	}
	if existing.NlQuery.Valid {
		s := existing.NlQuery.String
		params.NlQuery = &s
	}

	if req.Name != nil {
		if strings.TrimSpace(*req.Name) == "" {
			writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
				&huma.ErrorDetail{Message: "name must not be empty", Location: "body.name", Value: ""})
			return
		}
		if detail := nameTooLong(*req.Name); detail != nil {
			writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", detail)
			return
		}
		params.Name = *req.Name
	}
	if req.NlQuery != nil && utf8.RuneCountInString(*req.NlQuery) > maxNlQueryLength {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
			&huma.ErrorDetail{Message: "nl_query must not exceed 1000 characters", Location: "body.nl_query", Value: *req.NlQuery})
		return
	}
	if req.QueryJSON != nil {
		// Validate the provided DSL.
		if details := validateDSL(*req.QueryJSON); len(details) > 0 {
			writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", details...)
			return
		}
		params.QueryJSON = *req.QueryJSON
	}
	if req.NlQuery != nil {
		params.NlQuery = req.NlQuery
	}
	if req.IsShared != nil {
		params.IsShared = *req.IsShared
	}

	updated, err := srv.store.UpdateSavedSearch(r.Context(), orgID, id, params)
	if err != nil {
		if isUniqueViolation(err) {
			writeProblem(w, http.StatusConflict, savedSearchNameInUse)
			return
		}
		slog.ErrorContext(r.Context(), "update saved search", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if updated == nil {
		writeProblem(w, http.StatusNotFound, "not found")
		return
	}

	writeJSON(w, http.StatusOK, savedSearchForCaller(updated, userID))
	srv.auditLog(r, audit.Entry{
		OrgID:      orgID,
		Action:     "update",
		EntityType: "saved_search",
		EntityID:   id.String(),
		EntityName: updated.Name,
		Success:    true,
		OldState:   oldEntry,
		NewState:   savedSearchToEntry(updated),
	})
}

// deleteSavedSearchHandler handles DELETE /api/v1/orgs/{org_id}/saved-searches/{id}.
func (srv *Server) deleteSavedSearchHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}
	userID, _ := r.Context().Value(ctxUserID).(uuid.UUID)
	role, _ := r.Context().Value(ctxRole).(Role)

	idStr := chi.URLParam(r, "id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid id")
		return
	}

	// Fetch to check RBAC.
	existing, err := srv.store.GetSavedSearch(r.Context(), orgID, id)
	if err != nil {
		slog.ErrorContext(r.Context(), "get saved search for delete", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if existing == nil {
		writeProblem(w, http.StatusNotFound, "not found")
		return
	}

	if !canModifySavedSearch(existing, userID, role) {
		writeProblem(w, http.StatusForbidden, "forbidden")
		return
	}

	if err := srv.store.SoftDeleteSavedSearch(r.Context(), orgID, id); err != nil {
		slog.ErrorContext(r.Context(), "soft delete saved search", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}

	srv.auditLog(r, audit.Entry{
		OrgID:      orgID,
		Action:     "delete",
		EntityType: "saved_search",
		EntityID:   id.String(),
		EntityName: existing.Name,
		Success:    true,
		OldState:   savedSearchToEntry(existing),
	})
	w.WriteHeader(http.StatusNoContent)
}

// executeSavedSearchHandler handles POST /api/v1/orgs/{org_id}/saved-searches/{id}/execute.
func (srv *Server) executeSavedSearchHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}
	userID, _ := r.Context().Value(ctxUserID).(uuid.UUID)

	idStr := chi.URLParam(r, "id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid id")
		return
	}

	row, err := srv.store.GetSavedSearch(r.Context(), orgID, id)
	if err != nil {
		slog.ErrorContext(r.Context(), "get saved search for execute", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if row == nil {
		writeProblem(w, http.StatusNotFound, "not found")
		return
	}

	// Private access control.
	if !row.IsShared && row.UserID.Valid && row.UserID.UUID != userID {
		writeProblem(w, http.StatusNotFound, "not found")
		return
	}

	// Parse pagination params from query string.
	cursor := r.URL.Query().Get("cursor")
	if store.ValidateDSLCursor(cursor) != nil {
		writeProblem(w, http.StatusBadRequest, "invalid cursor")
		return
	}
	limit, ok2 := parseLimitParam(w, r, 25, 100)
	if !ok2 {
		return
	}

	// Parse, validate, compile DSL.
	rule, parseErr := dsl.Parse(row.QueryJSON)
	if parseErr != nil {
		slog.ErrorContext(r.Context(), "saved search: dsl parse", "error", parseErr)
		writeProblem(w, http.StatusUnprocessableEntity, "saved search has invalid query")
		return
	}

	valErrs := dsl.ValidateSearch(rule)
	if hasBlockingErrors(valErrs) {
		slog.ErrorContext(r.Context(), "saved search: dsl validation failed", "errors", valErrs)
		writeProblem(w, http.StatusUnprocessableEntity, "saved search has invalid query")
		return
	}

	compiled, compileErr := dsl.Compile(rule, uuid.Nil, 0, uuid.Nil, nil)
	if compileErr != nil {
		slog.ErrorContext(r.Context(), "saved search: dsl compile", "error", compileErr)
		writeProblem(w, http.StatusUnprocessableEntity, "saved search has invalid query")
		return
	}

	results, nextCursor, execErr := srv.store.ExecuteDSLQuery(r.Context(), compiled, cursor, limit)
	if errors.Is(execErr, store.ErrInvalidCursor) {
		// Backstop: ValidateDSLCursor has already refused any cursor that
		// ExecuteDSLQuery cannot decode.
		writeProblem(w, http.StatusBadRequest, "invalid cursor")
		return
	}
	if execErr != nil {
		slog.ErrorContext(r.Context(), "saved search: execute dsl query", "error", execErr)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}

	items := make([]CVEItem, len(results))
	for i, c := range results {
		items[i] = cveToItem(c)
	}

	writeList(w, items, nextCursor)
}

// ── Helpers ─────────────────────────────────────────────────────────────────────

// isSavedSearchCreator reports whether callerID created the search. A search whose creator
// is gone has no user.
func isSavedSearchCreator(search *store.SavedSearchRow, callerID uuid.UUID) bool {
	return search.UserID.Valid && search.UserID.UUID == callerID
}

// canModifySavedSearch checks whether the caller can update or delete a saved search.
// Private searches: only the creator. Shared searches: creator OR admin+.
func canModifySavedSearch(search *store.SavedSearchRow, callerID uuid.UUID, callerRole Role) bool {
	if isSavedSearchCreator(search, callerID) {
		return true
	}
	if search.IsShared && callerRole >= RoleAdmin {
		return true
	}
	return false
}
