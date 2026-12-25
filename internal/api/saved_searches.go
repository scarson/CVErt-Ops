// ABOUTME: HTTP handlers for saved search CRUD and execution.
// ABOUTME: Supports private and org-shared visibility with RBAC enforcement.
package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/danielgtaylor/huma/v2"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/alert/dsl"
	"github.com/scarson/cvert-ops/internal/audit"
	"github.com/scarson/cvert-ops/internal/store"
)

// ── Request / response types ────────────────────────────────────────────────────

type createSavedSearchRequest struct {
	Name      string          `json:"name" maxLength:"255"`
	QueryJSON json.RawMessage `json:"query_json"`
	NlQuery   *string         `json:"nl_query,omitempty" maxLength:"1000"`
	IsShared  bool            `json:"is_shared"`
}

type patchSavedSearchRequest struct {
	Name      *string          `json:"name,omitempty" maxLength:"255"`
	QueryJSON *json.RawMessage `json:"query_json,omitempty"`
	NlQuery   *string          `json:"nl_query,omitempty" maxLength:"1000"`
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

// parseSearchQuery parses and validates the query of a saved search. It returns the error
// details of a 422 for an invalid query, or none. base locates the query. Each error is at
// the condition it is about, as an alert rule's are, at base.<key> for logic, conditions or
// a key the query does not have, or at base when the value is no query at all.
func parseSearchQuery(queryJSON json.RawMessage, base string) (dsl.Rule, []*huma.ErrorDetail) {
	rule, err := dsl.Parse(queryJSON)
	if err != nil {
		fault := dsl.LocateParseError(err)
		if fault.Index < 0 && fault.Field == "" {
			return dsl.Rule{}, []*huma.ErrorDetail{{Message: fault.Message, Location: base}}
		}
		return dsl.Rule{}, dslErrorDetailsUnder(base, []dsl.ValidationError{fault})
	}
	return rule, dslErrorDetailsUnder(base, dsl.ValidateSearch(rule))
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
	if !decodeJSON(w, r, &req, "query_json") {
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

	if _, details := parseSearchQuery(req.QueryJSON, "body.query_json"); len(details) > 0 {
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

	var req patchSavedSearchRequest
	if !decodeJSON(w, r, &req, "query_json") {
		return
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
	}
	if req.NlQuery != nil && utf8.RuneCountInString(*req.NlQuery) > maxNlQueryLength {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
			&huma.ErrorDetail{Message: "nl_query must not exceed 1000 characters", Location: "body.nl_query", Value: *req.NlQuery})
		return
	}
	if req.QueryJSON != nil {
		if _, details := parseSearchQuery(*req.QueryJSON, "body.query_json"); len(details) > 0 {
			writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", details...)
			return
		}
	}

	existing, updated, err := srv.store.UpdateSavedSearch(r.Context(), orgID, id, func(search *store.SavedSearchRow) error {
		// RBAC: private → only creator; shared → creator OR admin+.
		if !canModifySavedSearch(search, userID, role) {
			return &editRefusal{status: http.StatusForbidden, detail: "forbidden"}
		}
		if req.Name != nil {
			search.Name = *req.Name
		}
		if req.QueryJSON != nil {
			search.QueryJSON = *req.QueryJSON
		}
		if req.NlQuery != nil {
			search.NlQuery = sql.NullString{String: *req.NlQuery, Valid: true}
		}
		if req.IsShared != nil {
			search.IsShared = *req.IsShared
		}
		return nil
	})
	if err != nil {
		writeEditError(w, r, err, "update saved search", "", savedSearchNameInUse)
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
		OldState:   savedSearchToEntry(existing),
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
	rule, errs := parseSearchQuery(row.QueryJSON, "query_json")
	if len(errs) > 0 {
		slog.ErrorContext(r.Context(), "saved search: stored query is invalid", "search_id", row.ID, "error", errs[0])
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "saved search has invalid query", errs...)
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
		writeSearchFailure(w, r, execErr)
		return
	}

	items := make([]CVEItem, len(results))
	for i, c := range results {
		items[i] = cveToItem(c)
	}

	writeList(w, items, nextCursor)
}

// ── Helpers ─────────────────────────────────────────────────────────────────────

// writeSearchFailure answers a search whose query failed, as writeDryRunFailure does a dry-run:
// 503 with problem type problemTypeSearchTimeLimit when it ran past the statement timeout, and
// 500 otherwise. A request whose client went away is no fault of the server.
func writeSearchFailure(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case r.Context().Err() != nil:
		slog.InfoContext(r.Context(), "search ended: the request was cancelled", "error", err)
	case pgErrCode(err) == store.SQLStateQueryCanceled:
		slog.WarnContext(r.Context(), "search exceeded its time limit", "error", err)
		writeProblemTyped(w, http.StatusServiceUnavailable, problemTypeSearchTimeLimit,
			"the search exceeded its time limit; narrow its conditions")
		return
	default:
		slog.ErrorContext(r.Context(), "execute search", "error", err)
	}
	writeProblem(w, http.StatusInternalServerError, "internal error")
}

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
