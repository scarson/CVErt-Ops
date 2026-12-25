// ABOUTME: HTTP handlers for alert rule CRUD, DSL validation, and dry-runs of saved and unsaved rules.
// ABOUTME: Validates and compiles DSL on every create/update; returns 202 when activating scan is queued.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/validation"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/alert"
	"github.com/scarson/cvert-ops/internal/alert/dsl"
	"github.com/scarson/cvert-ops/internal/audit"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/tier"
)

// ── Request / response types ──────────────────────────────────────────────────

type createAlertRuleBody struct {
	Name         string          `json:"name" maxLength:"255"`
	Logic        string          `json:"logic"`
	Conditions   json.RawMessage `json:"conditions"`
	WatchlistIDs []string        `json:"watchlist_ids"`
	Enabled      bool            `json:"enabled"`
}

// patchAlertRuleBody uses nil-check semantics for all fields.
// json.RawMessage is nil if the key was absent from the PATCH payload.
// Enabled maps to the status state machine: true → activating, false → disabled.
type patchAlertRuleBody struct {
	Name         *string         `json:"name,omitempty" maxLength:"255"`
	Logic        *string         `json:"logic,omitempty"`
	Conditions   json.RawMessage `json:"conditions,omitempty"` // nil = not provided
	WatchlistIDs *[]string       `json:"watchlist_ids,omitempty"`
	Enabled      *bool           `json:"enabled,omitempty"`
}

type alertRuleEntry struct {
	ID               string          `json:"id" format:"uuid"`
	Name             string          `json:"name"`
	Logic            string          `json:"logic" enum:"and,or"`
	Conditions       json.RawMessage `json:"conditions"`
	WatchlistIDs     []string        `json:"watchlist_ids" format:"uuid"`
	HasEPSSCondition bool            `json:"has_epss_condition"`
	IsEPSSOnly       bool            `json:"is_epss_only"`
	Status           string          `json:"status" enum:"draft,activating,active,error,disabled"`
	CreatedAt        string          `json:"created_at" format:"date-time"`
	UpdatedAt        string          `json:"updated_at" format:"date-time"`
}

type alertRuleCursor struct {
	T  string `json:"t"`  // created_at RFC3339Nano
	ID string `json:"id"` // UUID tiebreaker
}

type validateRuleBody struct {
	Logic        string          `json:"logic"`
	Conditions   json.RawMessage `json:"conditions"`
	WatchlistIDs []string        `json:"watchlist_ids"`
}

type validateRuleResponse struct {
	Valid            bool            `json:"valid"`
	Errors           []dslErrorEntry `json:"errors"`
	Warnings         []dslErrorEntry `json:"warnings"`
	IsEPSSOnly       bool            `json:"is_epss_only"`
	HasEPSSCondition bool            `json:"has_epss_condition"`
}

type dslErrorEntry struct {
	Index    int    `json:"index"`
	Field    string `json:"field"`
	Message  string `json:"message"`
	Severity string `json:"severity" enum:"error,warning"`
}

// ── Mapping helpers ───────────────────────────────────────────────────────────

func alertRuleToEntry(r store.AlertRuleRow) alertRuleEntry {
	ids := make([]string, len(r.WatchlistIds))
	for i, id := range r.WatchlistIds {
		ids[i] = id.String()
	}
	return alertRuleEntry{
		ID:               r.ID.String(),
		Name:             r.Name,
		Logic:            r.Logic,
		Conditions:       r.Conditions,
		WatchlistIDs:     ids,
		HasEPSSCondition: r.HasEpssCondition,
		IsEPSSOnly:       r.IsEpssOnly,
		Status:           r.Status,
		CreatedAt:        r.CreatedAt.Format(time.RFC3339),
		UpdatedAt:        r.UpdatedAt.Format(time.RFC3339),
	}
}

// dslMeta is the EPSS metadata Validate reports for a rule.
type dslMeta struct {
	hasEPSS    bool
	isEPSSOnly bool
}

// parseDSL builds a DSL Rule from logic and raw conditions JSON, validates it,
// and returns the rule, its metadata and the validation errors. A structural parse
// error is returned as a validation error: located at its condition and key for an
// unknown key, and about the conditions as a whole (Index -1) otherwise, as create,
// update and validate report it. err is a failure to build the payload.
func parseDSL(logic string, conditionsJSON json.RawMessage, watchlistCount int) (dsl.Rule, dslMeta, []dsl.ValidationError, error) {
	rule, parseErr, err := parseRule(logic, conditionsJSON)
	if err != nil {
		return dsl.Rule{}, dslMeta{}, nil, err
	}
	if parseErr != nil {
		valErr := parseErrorValidation(parseErr)
		if _, ok := errors.AsType[*dsl.ConditionDecodeError](parseErr); ok {
			valErr.Index, valErr.Field = -1, ""
		}
		return dsl.Rule{}, dslMeta{}, []dsl.ValidationError{valErr}, nil
	}
	errs, hasEPSS, isEPSSOnly := dsl.Validate(rule, watchlistCount > 0)
	return rule, dslMeta{hasEPSS: hasEPSS, isEPSSOnly: isEPSSOnly}, errs, nil
}

// parseRule builds the DSL payload from logic and raw conditions JSON and parses it.
// parseErr is dsl.Parse's structural error; err is a failure to build the payload.
func parseRule(logic string, conditionsJSON json.RawMessage) (rule dsl.Rule, parseErr, err error) {
	type rulePayload struct {
		Logic      string          `json:"logic"`
		Conditions json.RawMessage `json:"conditions"`
	}
	raw, err := json.Marshal(rulePayload{Logic: logic, Conditions: conditionsJSON})
	if err != nil {
		return dsl.Rule{}, nil, err
	}
	rule, parseErr = dsl.Parse(raw)
	return rule, parseErr, nil
}

// parseErrorValidation converts a dsl.Parse error to a blocking validation error at
// the condition, and the condition member, that the decoder names. A key the
// condition does not define is located like the request body's own unknown members,
// at body.conditions[i].<key>; a member of the wrong JSON type at
// body.conditions[i].<key>, and a condition that is not an object at
// body.conditions[i]. Any other error is about the conditions as a whole (Index -1).
func parseErrorValidation(err error) dsl.ValidationError {
	if unknown, ok := errors.AsType[*dsl.UnknownKeyError](err); ok && unknown.Index >= 0 {
		return dsl.ValidationError{Index: unknown.Index, Field: unknown.Key, Message: validation.MsgUnexpectedProperty, Severity: "error"}
	}
	if decodeErr, ok := errors.AsType[*dsl.ConditionDecodeError](err); ok {
		return dsl.ValidationError{Index: decodeErr.Index, Field: decodeErr.Key, Message: err.Error(), Severity: "error"}
	}
	return dsl.ValidationError{Index: -1, Field: "", Message: err.Error(), Severity: "error"}
}

// hasBlockingErrors returns true if any validation error has severity "error".
func hasBlockingErrors(errs []dsl.ValidationError) bool {
	for _, e := range errs {
		if e.Severity == "error" {
			return true
		}
	}
	return false
}

// parseWatchlistUUIDs converts string UUIDs to a deduplicated uuid.UUID slice,
// preserving first-occurrence order.
func parseWatchlistUUIDs(ids []string) ([]uuid.UUID, error) {
	result, malformed := parseWatchlistUUIDsAt(ids)
	if len(malformed) > 0 {
		return nil, fmt.Errorf("watchlist ID %q is not a UUID", ids[malformed[0]])
	}
	return result, nil
}

// parseWatchlistUUIDsAt converts string UUIDs to a deduplicated uuid.UUID slice,
// preserving first-occurrence order, and returns the index of every string that is
// not a UUID.
func parseWatchlistUUIDsAt(ids []string) (result []uuid.UUID, malformed []int) {
	seen := make(map[uuid.UUID]bool, len(ids))
	result = make([]uuid.UUID, 0, len(ids))
	for i, s := range ids {
		id, err := uuid.Parse(s)
		if err != nil {
			malformed = append(malformed, i)
			continue
		}
		if !seen[id] {
			seen[id] = true
			result = append(result, id)
		}
	}
	return result, malformed
}

// dslErrorDetails returns the blocking errors among errs as problem details located in
// a request body that holds the rule's conditions: body.conditions[i], with
// .<field> appended when the error names a field, for an error in condition i, and
// body.conditions for an error about the conditions as a whole. Warnings are left out.
func dslErrorDetails(errs []dsl.ValidationError) []*huma.ErrorDetail {
	return dslErrorDetailsUnder("body", errs)
}

// dslErrorDetailsUnder is dslErrorDetails for conditions held by the member of the request
// that base locates, such as body.query_json.
func dslErrorDetailsUnder(base string, errs []dsl.ValidationError) []*huma.ErrorDetail {
	var details []*huma.ErrorDetail
	for _, e := range errs {
		if e.Severity != "error" {
			continue
		}
		loc := base + ".conditions"
		if e.Index >= 0 {
			loc += "[" + strconv.Itoa(e.Index) + "]"
			if e.Field != "" {
				loc += "." + e.Field
			}
		}
		details = append(details, &huma.ErrorDetail{Message: e.Message, Location: loc})
	}
	return details
}

// Problem types of the 409s of alert rule create and PATCH. They let a client show a name
// in use at the name, and tell it from a rule whose scan has to finish first.
const (
	problemTypeAlertRuleNameTaken  = "urn:cvert:error:alert_rule_name_taken"
	problemTypeAlertRuleActivating = "urn:cvert:error:alert_rule_activating"
)

// alertRuleNameInUse is the detail of the 409 for a name in use. Names are unique per org.
const alertRuleNameInUse = "an alert rule with this name already exists"

// ── Handlers ──────────────────────────────────────────────────────────────────

// createAlertRuleHandler handles POST /api/v1/orgs/{org_id}/alert-rules.
// Returns 201 for draft rules, 202 for rules entering activation scan.
func (srv *Server) createAlertRuleHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}

	resolver, ok := r.Context().Value(ctxTierResolver).(*tier.Resolver)
	if !ok {
		slog.ErrorContext(r.Context(), "tier resolver missing from context")
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}

	var req createAlertRuleBody
	if !decodeJSON(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", &huma.ErrorDetail{Message: "name is required", Location: "body.name"})
		return
	}
	if detail := nameTooLong(req.Name); detail != nil {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", detail)
		return
	}

	wlUUIDs, err := parseWatchlistUUIDs(req.WatchlistIDs)
	if err != nil {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", &huma.ErrorDetail{Message: "invalid watchlist_id", Location: "body.watchlist_ids"})
		return
	}

	rule, meta, valErrs, err := parseDSL(req.Logic, req.Conditions, len(wlUUIDs))
	if err != nil {
		writeProblem(w, http.StatusUnprocessableEntity, "invalid DSL")
		return
	}
	if hasBlockingErrors(valErrs) {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "alert rule DSL validation failed", dslErrorDetails(valErrs)...)
		return
	}
	_ = rule // rule fields already captured via parseDSL; meta used below

	if !srv.requireOwnedWatchlists(w, r, orgID, wlUUIDs) {
		return
	}

	status := "activating"
	if !req.Enabled {
		status = "draft"
	}

	row, err := srv.store.CreateAlertRuleWithinLimit(r.Context(), orgID, resolver.ResolveInt(tier.LimitAlertRules), store.CreateAlertRuleParams{
		Name:             req.Name,
		Logic:            req.Logic,
		Conditions:       req.Conditions,
		WatchlistIds:     wlUUIDs,
		HasEpssCondition: meta.hasEPSS,
		IsEpssOnly:       meta.isEPSSOnly,
		Status:           status,
	})
	if err != nil {
		if errors.Is(err, store.ErrTierLimit) {
			srv.auditLog(r, audit.Entry{
				OrgID:      orgID,
				Action:     "create",
				EntityType: "alert_rule",
				Success:    false,
				Metadata:   map[string]any{"reason": "tier_limit"},
			})
			writeProblemTyped(w, http.StatusForbidden, problemTypeTierLimit, "alert rule limit reached for current tier")
			return
		}
		if isUniqueViolation(err) {
			writeProblemTyped(w, http.StatusConflict, problemTypeAlertRuleNameTaken, alertRuleNameInUse)
			return
		}
		slog.ErrorContext(r.Context(), "create alert rule", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}

	entry := alertRuleToEntry(*row)
	writeLocation(w, r, row.ID.String())

	if status == "activating" {
		srv.enqueueActivation(r.Context(), orgID, row.ID)
		writeJSON(w, http.StatusAccepted, entry)
	} else {
		writeJSON(w, http.StatusCreated, entry)
	}

	srv.auditLog(r, audit.Entry{
		OrgID:      orgID,
		Action:     "create",
		EntityType: "alert_rule",
		EntityID:   row.ID.String(),
		EntityName: row.Name,
		Success:    true,
		NewState:   entry,
	})
}

// getAlertRuleHandler handles GET /api/v1/orgs/{org_id}/alert-rules/{id}.
func (srv *Server) getAlertRuleHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid id")
		return
	}
	row, err := srv.store.GetAlertRule(r.Context(), orgID, id)
	if err != nil {
		slog.ErrorContext(r.Context(), "get alert rule", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if row == nil {
		writeProblem(w, http.StatusNotFound, "not found")
		return
	}
	writeJSON(w, http.StatusOK, alertRuleToEntry(*row))
}

// maxAlertRulePage is the alert rule list's page size: the default and the largest
// limit a request may ask for.
const maxAlertRulePage = 20

// isAlertRuleStatus reports whether s is a status an alert rule can have
// (migrations/000015_create_alert_rules.up.sql, the status CHECK constraint).
func isAlertRuleStatus(s string) bool {
	switch s {
	case "draft", "activating", "active", "error", "disabled":
		return true
	}
	return false
}

// listAlertRulesHandler handles GET /api/v1/orgs/{org_id}/alert-rules.
// Optional ?status= filter; cursor-based pagination on (created_at DESC, id DESC).
func (srv *Server) listAlertRulesHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}

	// rejectMalformedQuery has refused a query string that does not parse, so no pair
	// is dropped here.
	query := r.URL.Query()

	limit, ok := parsePageLimit(w, query, maxAlertRulePage)
	if !ok {
		return
	}
	var statusFilter *string
	var afterTime *time.Time
	var afterID *uuid.UUID

	// status is given once, as one of the statuses the alert_rules CHECK constraint
	// allows: an empty, repeated or unknown value is refused rather than matching nothing.
	if vals, present := query["status"]; present {
		if len(vals) != 1 || !isAlertRuleStatus(vals[0]) {
			writeProblem(w, http.StatusBadRequest, "invalid status (draft, activating, active, error or disabled)")
			return
		}
		statusFilter = &vals[0]
	}
	if c := query.Get("cursor"); c != "" {
		var cur alertRuleCursor
		if err := decodePageCursor(c, &cur); err != nil {
			writeProblemTyped(w, http.StatusBadRequest, problemTypeInvalidCursor, "invalid cursor")
			return
		}
		t, err := time.Parse(time.RFC3339Nano, cur.T)
		if err != nil {
			writeProblemTyped(w, http.StatusBadRequest, problemTypeInvalidCursor, "invalid cursor")
			return
		}
		id, err := uuid.Parse(cur.ID)
		if err != nil {
			writeProblemTyped(w, http.StatusBadRequest, problemTypeInvalidCursor, "invalid cursor")
			return
		}
		afterTime = &t
		afterID = &id
	}

	rows, err := srv.store.ListAlertRules(r.Context(), orgID, statusFilter, afterTime, afterID, limit+1)
	if err != nil {
		slog.ErrorContext(r.Context(), "list alert rules", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}

	var cursor string
	if len(rows) > limit {
		rows = rows[:limit]
		last := rows[len(rows)-1]
		cursor = encodePageCursor(alertRuleCursor{
			T:  last.CreatedAt.UTC().Format(time.RFC3339Nano),
			ID: last.ID.String(),
		})
	}

	entries := make([]alertRuleEntry, 0, len(rows))
	for _, r := range rows {
		entries = append(entries, alertRuleToEntry(r))
	}
	writeList(w, entries, cursor)
}

// applyAlertRulePatch applies req to rule. watchlistIDs are req's watchlists, parsed and
// known to belong to the org. The name in req has been validated. The rule's status follows
// from its current status and the type of change; "DSL change" is one of the logic, the
// conditions or the watchlists:
//   - activating + DSL change → 409 Conflict
//   - activating + metadata only → 200, update fields, keep activating
//   - enabled=false → 200, disabled, whatever else changes; a draft stays a draft
//   - active + DSL change → 200, re-activate (status=activating, evict cache)
//   - active + metadata only → 200, keep active
//   - error|draft|disabled + enabled=true → 200, re-activate (status=activating)
//
// A change the rule's current values rule out is refused with an editRefusal.
func applyAlertRulePatch(rule *store.AlertRuleRow, req *patchAlertRuleBody, watchlistIDs []uuid.UUID) error {
	dslChange := req.Logic != nil || len(req.Conditions) > 0 || req.WatchlistIDs != nil
	if rule.Status == "activating" && dslChange {
		return &editRefusal{status: http.StatusConflict, problemType: problemTypeAlertRuleActivating, detail: "rule is currently activating; wait for scan to complete before changing DSL"}
	}

	if req.Name != nil {
		rule.Name = *req.Name
	}
	if req.Logic != nil {
		rule.Logic = *req.Logic
	}
	if len(req.Conditions) > 0 {
		rule.Conditions = req.Conditions
	}
	if req.WatchlistIDs != nil {
		rule.WatchlistIds = watchlistIDs
	}

	// The rule as a whole is validated: a field sent may not fit one that stays.
	if dslChange {
		_, meta, valErrs, err := parseDSL(rule.Logic, rule.Conditions, len(rule.WatchlistIds))
		if err != nil {
			return &editRefusal{status: http.StatusUnprocessableEntity, detail: "invalid DSL"}
		}
		if hasBlockingErrors(valErrs) {
			return &editRefusal{status: http.StatusUnprocessableEntity, detail: "alert rule DSL validation failed", fields: dslErrorDetails(valErrs)}
		}
		rule.HasEpssCondition = meta.hasEPSS
		rule.IsEpssOnly = meta.isEPSSOnly
	}

	disable := req.Enabled != nil && !*req.Enabled
	enable := req.Enabled != nil && *req.Enabled
	switch {
	case disable && rule.Status != "draft":
		rule.Status = "disabled"
	case rule.Status == "active" && dslChange,
		enable && (rule.Status == "error" || rule.Status == "draft" || rule.Status == "disabled"):
		rule.Status = "activating"
	}
	return nil
}

// updateAlertRuleHandler handles PATCH /api/v1/orgs/{org_id}/alert-rules/{id}. The edit
// runs on the locked rule, so it starts from what a concurrent PATCH or a finished
// activation scan stored. applyAlertRulePatch describes the status transitions.
func (srv *Server) updateAlertRuleHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid id")
		return
	}

	var req patchAlertRuleBody
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Name != nil {
		if strings.TrimSpace(*req.Name) == "" {
			writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", &huma.ErrorDetail{Message: "name cannot be empty", Location: "body.name"})
			return
		}
		if detail := nameTooLong(*req.Name); detail != nil {
			writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", detail)
			return
		}
	}
	var watchlistIDs []uuid.UUID
	if req.WatchlistIDs != nil {
		watchlistIDs, err = parseWatchlistUUIDs(*req.WatchlistIDs)
		if err != nil {
			writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", &huma.ErrorDetail{Message: "invalid watchlist_id", Location: "body.watchlist_ids"})
			return
		}
		if !srv.requireOwnedWatchlists(w, r, orgID, watchlistIDs) {
			return
		}
	}

	current, row, err := srv.store.UpdateAlertRule(r.Context(), orgID, id, func(rule *store.AlertRuleRow) error {
		return applyAlertRulePatch(rule, &req, watchlistIDs)
	})
	if err != nil {
		writeEditError(w, r, err, "update alert rule", problemTypeAlertRuleNameTaken, alertRuleNameInUse)
		return
	}
	if row == nil {
		writeProblem(w, http.StatusNotFound, "not found")
		return
	}

	if row.Status != current.Status && srv.alertCache != nil {
		srv.alertCache.Evict(id)
	}
	if row.Status == "activating" {
		srv.enqueueActivation(r.Context(), orgID, id)
	}

	newEntry := alertRuleToEntry(*row)
	writeJSON(w, http.StatusOK, newEntry)
	srv.auditLog(r, audit.Entry{
		OrgID:      orgID,
		Action:     "update",
		EntityType: "alert_rule",
		EntityID:   id.String(),
		EntityName: row.Name,
		Success:    true,
		OldState:   alertRuleToEntry(*current),
		NewState:   newEntry,
	})
}

// deleteAlertRuleHandler handles DELETE /api/v1/orgs/{org_id}/alert-rules/{id}.
func (srv *Server) deleteAlertRuleHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid id")
		return
	}

	// Fetch before delete for audit log.
	current, err := srv.store.GetAlertRule(r.Context(), orgID, id)
	if err != nil {
		slog.ErrorContext(r.Context(), "get alert rule for delete", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if current == nil {
		writeProblem(w, http.StatusNotFound, "not found")
		return
	}

	if err := srv.store.SoftDeleteAlertRule(r.Context(), orgID, id); err != nil {
		slog.ErrorContext(r.Context(), "delete alert rule", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if srv.alertCache != nil {
		srv.alertCache.Evict(id)
	}
	srv.auditLog(r, audit.Entry{
		OrgID:      orgID,
		Action:     "delete",
		EntityType: "alert_rule",
		EntityID:   id.String(),
		EntityName: current.Name,
		Success:    true,
		OldState:   alertRuleToEntry(*current),
	})
	w.WriteHeader(http.StatusNoContent)
}

// validateAlertRuleHandler handles POST /api/v1/orgs/{org_id}/alert-rules/validate.
// Returns validation result without saving. Requires viewer+.
func (srv *Server) validateAlertRuleHandler(w http.ResponseWriter, r *http.Request) {
	_, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}

	var req validateRuleBody
	if !decodeJSON(w, r, &req) {
		return
	}

	_, meta, valErrs, err := parseDSL(req.Logic, req.Conditions, len(req.WatchlistIDs))
	if err != nil {
		writeJSON(w, http.StatusOK, validateRuleResponse{
			Valid:    false,
			Errors:   []dslErrorEntry{{Index: -1, Field: "", Message: "invalid request", Severity: "error"}},
			Warnings: []dslErrorEntry{},
		})
		return
	}

	errs := make([]dslErrorEntry, 0)
	warnings := make([]dslErrorEntry, 0)
	for _, e := range valErrs {
		entry := dslErrorEntry{Index: e.Index, Field: e.Field, Message: e.Message, Severity: e.Severity}
		if e.Severity == "warning" {
			warnings = append(warnings, entry)
		} else {
			errs = append(errs, entry)
		}
	}

	resp := validateRuleResponse{
		Valid:            !hasBlockingErrors(valErrs),
		Errors:           errs,
		Warnings:         warnings,
		IsEPSSOnly:       meta.isEPSSOnly,
		HasEPSSCondition: meta.hasEPSS,
	}
	writeJSON(w, http.StatusOK, resp)
}

// Bounds of a dry-run's look-back window, in days.
const (
	minLookbackDays = 1
	maxLookbackDays = 365
)

// maxConcurrentDryRuns is the most dry-runs, of saved and unsaved rules together, that
// evaluate at once on this server, whatever their org. Any viewer can dry-run
// caller-written conditions against the full corpus, so the number of such queries in
// flight is bounded server-wide. Per org, only the request-rate limiter applies; there
// is no per-org bound on concurrent dry-runs.
const maxConcurrentDryRuns = 2

// dryRunWriteTimeout bounds writing a dry-run response to the client.
const dryRunWriteTimeout = 30 * time.Second

// maxMalformedWatchlistDetails is the most body.watchlist_ids[i] errors an unsaved
// dry-run reports for malformed watchlist IDs, the first ones by index. It keeps the
// 422 response small whatever the number of IDs in the request.
const maxMalformedWatchlistDetails = 10

// lookbackDays is a dry-run request's lookback_days. Any JSON number whose value is an
// integer decodes, however it is written (30, 30.0, 3e1, 300e-1), and one beyond Go's
// int range to the nearest int, so that dryRunOptions answers every integer outside
// minLookbackDays–maxLookbackDays 422 at body.lookback_days rather than leaving it to
// fail the decode. Any other value, a number with a fractional part included, fails
// to decode as it would into an int.
type lookbackDays int

// UnmarshalJSONFrom decodes a JSON number whose value is an integer into d, clamping
// one beyond the int range to the nearest int, and decodes any other value as an int.
func (d *lookbackDays) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	if dec.PeekKind() != '0' {
		return jsonv2.UnmarshalDecode(dec, (*int)(d))
	}
	val, err := dec.ReadValue()
	if err != nil {
		return err
	}
	if n, ok := integralValue(string(val)); ok {
		*d = lookbackDays(n)
		return nil
	}
	return jsonv2.Unmarshal(val, (*int)(d))
}

// maxIntDigits is the number of decimal digits in the largest int.
var maxIntDigits = len(strconv.Itoa(math.MaxInt))

// integralValue reads a JSON number literal exactly, in decimal, and reports whether
// its value is an integer. If it is, integralValue returns it, or, beyond the int
// range, the int of greatest magnitude with the literal's sign. The literal is never
// rounded to a float, so 30.000000000000000000001 is not an integer and 1e400 is one
// beyond the range, and the work is linear in the literal's length whatever its
// exponent. lit must be a valid JSON number.
func integralValue(lit string) (int, bool) {
	sign := ""
	if strings.HasPrefix(lit, "-") {
		sign, lit = "-", lit[1:]
	}
	mantissa, exp := lit, ""
	if i := strings.IndexAny(lit, "eE"); i >= 0 {
		mantissa, exp = lit[:i], lit[i+1:]
	}
	whole, frac, _ := strings.Cut(mantissa, ".")
	digits := strings.TrimLeft(whole+frac, "0")
	if digits == "" {
		return 0, true
	}
	significant := strings.TrimRight(digits, "0")
	// The value is significant × 10^scale, and significant ends in a nonzero digit, so
	// it is an integer exactly when scale is not negative.
	scale := exponentValue(exp) - int64(len(frac)) + int64(len(digits)-len(significant))
	if scale < 0 {
		return 0, false
	}
	if int64(len(significant))+scale > int64(maxIntDigits) {
		if sign == "-" {
			return math.MinInt, true
		}
		return math.MaxInt, true
	}
	// On ErrRange, ParseInt returns the int of greatest magnitude with the literal's
	// sign; the string is digits only, so it fails in no other way.
	n, _ := strconv.ParseInt(sign+significant+strings.Repeat("0", int(scale)), 10, 0)
	return int(n), true
}

// maxExponent bounds the exponents integralValue works with. It is far beyond the
// length of any literal, so a larger exponent leaves the value an integer beyond the
// int range, or a number with a fractional part, exactly as maxExponent does.
const maxExponent = 1 << 40

// exponentValue reads the exponent of a JSON number, its digits with an optional
// sign, saturating at ±maxExponent. An empty exponent is 0.
func exponentValue(exp string) int64 {
	neg := strings.HasPrefix(exp, "-")
	exp = strings.TrimLeft(strings.TrimLeft(exp, "+-"), "0")
	// An exponent with fewer digits than maxExponent is smaller than it.
	var n int64 = maxExponent
	if len(exp) < len(strconv.FormatInt(maxExponent, 10)) {
		n = 0
		for _, c := range exp {
			n = n*10 + int64(c-'0')
		}
	}
	if neg {
		return -n
	}
	return n
}

// dryRunOptionsBody is the optional request body of a saved rule's dry-run.
type dryRunOptionsBody struct {
	LookbackDays *lookbackDays `json:"lookback_days,omitempty" minimum:"1" maximum:"365" nullable:"true" doc:"Adds a look-back block counting the rule's current matches published in the last lookback_days days. Omit it, or send null, for no look-back."`
}

// dryRunResponse holds the result of a dry-run evaluation.
type dryRunResponse struct {
	MatchCount          int             `json:"match_count" doc:"Number of CVEs in the whole corpus that match the rule now."`
	CandidatesEvaluated int             `json:"candidates_evaluated" doc:"Number of candidate CVEs the whole-corpus query read before the rule's regex conditions were applied."`
	Partial             bool            `json:"partial" doc:"True when the whole-corpus query read more than 5,000 candidate CVEs and stopped: match_count and sample_cves are then empty."`
	SampleCVEs          []string        `json:"sample_cves" doc:"Up to 10 IDs of matching CVEs."`
	Lookback            *dryRunLookback `json:"lookback,omitzero" doc:"Present only when lookback_days was requested."`
}

// dryRunLookback is the look-back block of a dry-run response. The count members
// are absent when Partial is true.
type dryRunLookback struct {
	Days       int                   `json:"days" doc:"Length of the look-back window in days, as requested."`
	Since      string                `json:"since" format:"date-time" doc:"Start of the window, in UTC: the time of the request less days times 24 hours, in whole seconds (fractional seconds dropped). The window is [since, time of the request]."`
	Basis      string                `json:"basis" enum:"current_data_published_in_window" doc:"What the counts are. current_data_published_in_window: CVEs that match the rule on current data and whose date_published is in the window. This is an estimate, not a replay: no history of past field values is kept, so a CVE counts by its current fields, and one that matched in the past but no longer does is not counted."`
	Partial    bool                  `json:"partial" doc:"True when the look-back query read more than 5,000 candidate CVEs and stopped: nothing was counted, and total, per_week, by_severity, in_cisa_kev and samples are absent."`
	Total      *int                  `json:"total,omitzero" nullable:"false" doc:"Number of matching CVEs published in the window. CVEs with no date_published are not counted, and their number is not reported."`
	PerWeek    []dryRunWeekCount     `json:"per_week,omitzero" doc:"Matches per ISO week (Monday, UTC), one entry for each week from the week containing since through the current week, weeks with no matches included."`
	BySeverity *dryRunSeverityCounts `json:"by_severity,omitzero" doc:"Matches in the window by severity, compared without regard to case."`
	InCISAKEV  *int                  `json:"in_cisa_kev,omitzero" nullable:"false" doc:"Number of matches in the window that are in the CISA KEV catalog."`
	Samples    []string              `json:"samples,omitzero" doc:"Up to 10 IDs of matches in the window, newest date_published first, then by CVE ID descending."`
}

// dryRunWeekCount is the number of look-back matches published in one ISO week.
type dryRunWeekCount struct {
	WeekStart string `json:"week_start" format:"date" doc:"Monday of the ISO week, UTC."`
	Count     int    `json:"count"`
}

// dryRunSeverityCounts buckets look-back matches by severity.
type dryRunSeverityCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	None     int `json:"none"`
	Unknown  int `json:"unknown" doc:"Matches with no severity, or one that is not critical, high, medium, low or none."`
}

// dryRunHandler handles POST /api/v1/orgs/{org_id}/alert-rules/{id}/dry-run.
// Evaluates the saved rule against the current CVE corpus without creating
// alert_events rows. Returns match count, sample CVEs, and evaluation metadata,
// and a look-back block when the optional body asks for one. Requires viewer+.
//
// The body is read and checked before a dry-run slot is taken, and the slot is given
// back before the response is written (runDryRun), so a slow reader of the response
// cannot hold one. The response must be written within dryRunWriteTimeout.
func (srv *Server) dryRunHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid id")
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeBodyDecodeFailure(w, err)
		return
	}
	// The body is optional: none, or only JSON whitespace, asks for no look-back.
	var req dryRunOptionsBody
	if len(bytes.Trim(body, " \t\r\n")) > 0 && !decodeJSONBytes(w, body, &req) {
		return
	}
	opts, ok := dryRunOptions(w, req.LookbackDays)
	if !ok {
		return
	}
	if srv.alertEvaluator == nil {
		writeProblem(w, http.StatusServiceUnavailable, "dry-run not available")
		return
	}
	result, err := srv.runDryRun(func() (*alert.DryRunResult, error) {
		return srv.alertEvaluator.DryRun(r.Context(), id, orgID, opts)
	})
	if err != nil {
		writeDryRunFailure(w, r, err)
		return
	}
	if result == nil {
		writeProblem(w, http.StatusNotFound, "not found")
		return
	}
	writeDryRunResult(w, r, result)
}

// dryRunRuleBody is the request body of an unsaved rule's dry-run.
type dryRunRuleBody struct {
	Logic        string          `json:"logic"`
	Conditions   json.RawMessage `json:"conditions"`
	WatchlistIDs []string        `json:"watchlist_ids"`
	LookbackDays *lookbackDays   `json:"lookback_days,omitempty" minimum:"1" maximum:"365" nullable:"true" doc:"Adds a look-back block counting the rule's current matches published in the last lookback_days days. Omit it, or send null, for no look-back."`
}

// dryRunUnsavedRuleHandler handles POST /api/v1/orgs/{org_id}/alert-rules/dry-run.
// Validates a rule that is not saved as create does, compiles it for the caller's org,
// and evaluates it as dryRunHandler evaluates a saved rule. Nothing is stored and the
// compiled rule is not cached. Requires viewer+.
//
// The first group of checks that fails answers 422: lookback_days
// (body.lookback_days), malformed watchlist IDs (body.watchlist_ids[i] each), logic
// (body.logic), the DSL (body.conditions[i][.field] or body.conditions), and
// watchlists the org does not own (body.watchlist_ids). The checks before ownership
// read only the request, and run before a dry-run slot is taken. The ownership read,
// compiling and evaluating run holding a slot, so with every slot taken the request
// is answered 503 without touching the database. The slot is given back before the
// response is written, as dryRunHandler does.
func (srv *Server) dryRunUnsavedRuleHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}
	var req dryRunRuleBody
	if !decodeJSON(w, r, &req) {
		return
	}
	opts, ok := dryRunOptions(w, req.LookbackDays)
	if !ok {
		return
	}
	wlUUIDs, malformed := parseWatchlistUUIDsAt(req.WatchlistIDs)
	if len(malformed) > 0 {
		malformed = malformed[:min(len(malformed), maxMalformedWatchlistDetails)]
		details := make([]*huma.ErrorDetail, len(malformed))
		for i, idx := range malformed {
			details[i] = &huma.ErrorDetail{Message: "invalid watchlist_id", Location: "body.watchlist_ids[" + strconv.Itoa(idx) + "]"}
		}
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", details...)
		return
	}
	// The DSL parser reports an unknown logic without a location, so it is checked here.
	if req.Logic != string(dsl.LogicAnd) && req.Logic != string(dsl.LogicOr) {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
			&huma.ErrorDetail{Message: `logic must be "and" or "or"`, Location: "body.logic"})
		return
	}
	rule, parseErr, err := parseRule(req.Logic, req.Conditions)
	if err != nil {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "invalid DSL",
			&huma.ErrorDetail{Message: "invalid DSL", Location: "body.conditions"})
		return
	}
	var valErrs []dsl.ValidationError
	if parseErr != nil {
		valErrs = []dsl.ValidationError{parseErrorValidation(parseErr)}
	} else {
		valErrs, _, _ = dsl.Validate(rule, len(wlUUIDs) > 0)
	}
	if details := dslErrorDetails(valErrs); len(details) > 0 {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "alert rule DSL validation failed", details...)
		return
	}
	if srv.alertEvaluator == nil {
		writeProblem(w, http.StatusServiceUnavailable, "dry-run not available")
		return
	}
	// The ownership read is database work, so it runs holding the slot: with every slot
	// taken the request is refused before it reads anything.
	var compileErr error
	result, err := srv.runDryRun(func() (*alert.DryRunResult, error) {
		if len(wlUUIDs) > 0 {
			owned, err := srv.store.ValidateWatchlistsOwnership(r.Context(), orgID, wlUUIDs)
			if err != nil {
				return nil, fmt.Errorf("validate watchlists ownership: %w", err)
			}
			if !owned {
				return nil, errWatchlistsNotOwned
			}
		}
		compiled, err := dsl.Compile(rule, uuid.Nil, store.AlertRuleDSLVersion, orgID, wlUUIDs)
		if err != nil {
			compileErr = err
			return nil, err
		}
		return srv.alertEvaluator.DryRunRule(r.Context(), compiled, orgID, opts)
	})
	switch {
	case errors.Is(err, errWatchlistsNotOwned):
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", &huma.ErrorDetail{Message: errWatchlistsNotOwned.Error(), Location: "body.watchlist_ids"})
	case compileErr != nil:
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "alert rule DSL validation failed",
			&huma.ErrorDetail{Message: compileErr.Error(), Location: "body.conditions"})
	case err != nil:
		writeDryRunFailure(w, r, err)
	default:
		writeDryRunResult(w, r, result)
	}
}

// errWatchlistsNotOwned reports that a request named a watchlist its org does not own, or one
// twice. Its text is shown to people beside the watchlists of a form.
var errWatchlistsNotOwned = errors.New("one or more watchlists do not exist in this organization, or one is listed twice")

// requireOwnedWatchlists reports whether every one of ids is a live watchlist of the org,
// each named once. If not, it has written the response.
func (srv *Server) requireOwnedWatchlists(w http.ResponseWriter, r *http.Request, orgID uuid.UUID, ids []uuid.UUID) bool {
	owned, err := srv.store.ValidateWatchlistsOwnership(r.Context(), orgID, ids)
	if err != nil {
		slog.ErrorContext(r.Context(), "validate watchlists ownership", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return false
	}
	if !owned {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", &huma.ErrorDetail{Message: errWatchlistsNotOwned.Error(), Location: "body.watchlist_ids"})
		return false
	}
	return true
}

// acquireDryRun takes a dry-run slot without waiting, and reports whether one was free.
func (srv *Server) acquireDryRun() bool {
	select {
	case srv.dryRunSem <- struct{}{}:
		return true
	default:
		return false
	}
}

func (srv *Server) releaseDryRun() { <-srv.dryRunSem }

// errDryRunSlotsBusy reports that every dry-run slot was in use.
var errDryRunSlotsBusy = errors.New("all dry-run slots are in use")

// runDryRun runs evaluate holding a dry-run slot for just that work, and gives the
// slot back however evaluate ends, a panic included. It returns errDryRunSlotsBusy
// when no slot is free.
func (srv *Server) runDryRun(evaluate func() (*alert.DryRunResult, error)) (*alert.DryRunResult, error) {
	if !srv.acquireDryRun() {
		return nil, errDryRunSlotsBusy
	}
	defer srv.releaseDryRun()
	return evaluate()
}

// problemTypeDryRunBusy marks a 503 for a dry-run that found every dry-run slot in use.
// The caller retries after the Retry-After header; the rule itself is not at fault.
const problemTypeDryRunBusy = "urn:cvert:error:dry_run_busy"

// writeDryRunSlotsBusy answers a dry-run that found every dry-run slot in use.
func writeDryRunSlotsBusy(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "1")
	writeProblemTyped(w, http.StatusServiceUnavailable, problemTypeDryRunBusy, "all dry-run slots are in use; retry shortly")
}

// dryRunOptions returns the dry-run options for a request's lookback_days. A nil
// lookback_days asks for no look-back. One outside minLookbackDays–maxLookbackDays
// is answered 422 at body.lookback_days, and dryRunOptions returns false.
func dryRunOptions(w http.ResponseWriter, lookback *lookbackDays) (alert.DryRunOptions, bool) {
	if lookback == nil {
		return alert.DryRunOptions{}, true
	}
	days := int(*lookback)
	if days < minLookbackDays || days > maxLookbackDays {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", &huma.ErrorDetail{
			Message:  fmt.Sprintf("lookback_days must be between %d and %d", minLookbackDays, maxLookbackDays),
			Location: "body.lookback_days",
		})
		return alert.DryRunOptions{}, false
	}
	return alert.DryRunOptions{LookbackDays: days}, true
}

// dryRunResponseFrom maps a dry-run result to its response body.
func dryRunResponseFrom(result *alert.DryRunResult) dryRunResponse {
	sample := result.SampleCVEs
	if sample == nil {
		sample = []string{}
	}
	resp := dryRunResponse{
		MatchCount:          result.MatchCount,
		CandidatesEvaluated: result.CandidatesEvaluated,
		Partial:             result.Partial,
		SampleCVEs:          sample,
	}
	if result.Lookback != nil {
		resp.Lookback = dryRunLookbackFrom(result.Lookback)
	}
	return resp
}

// dryRunLookbackFrom maps a look-back result to its response block. A look-back
// with no counts (a partial one) leaves the count members nil, so they are omitted.
func dryRunLookbackFrom(lb *alert.LookbackResult) *dryRunLookback {
	out := &dryRunLookback{
		Days:    lb.Days,
		Since:   lb.Since.UTC().Format(time.RFC3339),
		Basis:   lb.Basis,
		Partial: lb.Partial,
	}
	c := lb.Counts
	if c == nil {
		return out
	}
	perWeek := make([]dryRunWeekCount, len(c.PerWeek))
	for i, wk := range c.PerWeek {
		perWeek[i] = dryRunWeekCount{WeekStart: wk.WeekStart.UTC().Format(time.DateOnly), Count: wk.Count}
	}
	samples := make([]string, len(c.Samples))
	copy(samples, c.Samples)
	total, inKEV := c.Total, c.InCISAKEV
	out.Total = &total
	out.PerWeek = perWeek
	out.BySeverity = &dryRunSeverityCounts{
		Critical: c.BySeverity.Critical,
		High:     c.BySeverity.High,
		Medium:   c.BySeverity.Medium,
		Low:      c.BySeverity.Low,
		None:     c.BySeverity.None,
		Unknown:  c.BySeverity.Unknown,
	}
	out.InCISAKEV = &inKEV
	out.Samples = samples
	return out
}

// writeDryRunResult answers a dry-run's result. Its write deadline is tighter than the
// server's own, because a client that stops reading keeps the handler, and the result
// it holds, until it passes.
func writeDryRunResult(w http.ResponseWriter, r *http.Request, result *alert.DryRunResult) {
	if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(dryRunWriteTimeout)); err != nil &&
		!errors.Is(err, http.ErrNotSupported) {
		slog.WarnContext(r.Context(), "dry-run: set write deadline", "error", err)
	}
	writeJSON(w, http.StatusOK, dryRunResponseFrom(result))
}

// writeDryRunFailure answers a dry-run that found no free slot, or whose evaluation
// failed. No free slot answers 503 with Retry-After (writeDryRunSlotsBusy). A query
// that ran past the dry-run's statement timeout is logged as a warning and answers
// 503 with problem type problemTypeDryRunTimeLimit. Any other failure answers 500: it
// is logged at Info when the request's context has ended (the client went away, which
// is no fault of the server), and as an error otherwise.
func writeDryRunFailure(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, errDryRunSlotsBusy) {
		writeDryRunSlotsBusy(w)
		return
	}
	attrs := []any{"error", err}
	if orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID); ok {
		attrs = append(attrs, "org_id", orgID)
	}
	switch {
	case errors.Is(err, alert.ErrDryRunTimeLimit):
		slog.WarnContext(r.Context(), "dry-run exceeded its time limit", attrs...)
		writeProblemTyped(w, http.StatusServiceUnavailable, problemTypeDryRunTimeLimit,
			"dry-run exceeded its time limit; narrow the rule or the look-back")
		return
	case r.Context().Err() != nil:
		slog.InfoContext(r.Context(), "dry-run ended: the request was cancelled", attrs...)
	default:
		slog.ErrorContext(r.Context(), "dry-run evaluation", attrs...)
	}
	writeProblem(w, http.StatusInternalServerError, "internal error")
}

// requireAlertRule returns the rule a sub-resource belongs to. If the org has no such rule,
// or it is deleted, it writes 404 and returns false.
func (srv *Server) requireAlertRule(w http.ResponseWriter, r *http.Request, orgID, ruleID uuid.UUID) (*store.AlertRuleRow, bool) {
	rule, err := srv.store.GetAlertRule(r.Context(), orgID, ruleID)
	if err != nil {
		slog.ErrorContext(r.Context(), "get alert rule", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return nil, false
	}
	if rule == nil {
		writeProblem(w, http.StatusNotFound, "not found")
		return nil, false
	}
	return rule, true
}

// listRuleChannelsHandler handles GET /api/v1/orgs/{org_id}/alert-rules/{id}/channels.
// Returns all non-deleted notification channels bound to the rule.
func (srv *Server) listRuleChannelsHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}
	ruleID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid id")
		return
	}
	if _, ok := srv.requireAlertRule(w, r, orgID, ruleID); !ok {
		return
	}
	rows, err := srv.store.ListChannelsForRule(r.Context(), ruleID, orgID)
	if err != nil {
		slog.ErrorContext(r.Context(), "list channels for rule", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	items := make([]ChannelEntry, len(rows))
	for i, row := range rows {
		items[i] = channelToEntry(store.NotificationChannelRow(row))
	}
	writeList(w, items, "")
}

// bindRuleChannelHandler handles PUT /api/v1/orgs/{org_id}/alert-rules/{id}/channels/{channel_id}.
// Idempotent: binding an already-bound channel is a no-op and returns 204.
func (srv *Server) bindRuleChannelHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}
	ruleID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid id")
		return
	}
	channelID, err := uuid.Parse(chi.URLParam(r, "channel_id"))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid channel_id")
		return
	}

	rule, ok := srv.requireAlertRule(w, r, orgID, ruleID)
	if !ok {
		return
	}

	// Validate the channel exists in this org (cross-org bind prevention).
	ch, err := srv.store.GetNotificationChannel(r.Context(), orgID, channelID)
	if err != nil {
		slog.ErrorContext(r.Context(), "get notification channel for bind", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if ch == nil {
		writeProblem(w, http.StatusNotFound, "not found")
		return
	}

	bound, err := srv.store.BindChannelToRule(r.Context(), ruleID, channelID, orgID)
	if err != nil {
		slog.ErrorContext(r.Context(), "bind channel to rule", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if bound {
		srv.auditLog(r, audit.Entry{
			OrgID:      orgID,
			Action:     "bind",
			EntityType: "alert_rule_channel_binding",
			EntityID:   ruleID.String(),
			EntityName: rule.Name,
			Success:    true,
			NewState:   map[string]any{"rule_id": ruleID.String(), "channel_id": channelID.String()},
		})
	}
	w.WriteHeader(http.StatusNoContent)
}

// unbindRuleChannelHandler handles DELETE /api/v1/orgs/{org_id}/alert-rules/{id}/channels/{channel_id}.
// Returns 404 if the binding does not exist; 204 on success.
func (srv *Server) unbindRuleChannelHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}
	ruleID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid id")
		return
	}
	channelID, err := uuid.Parse(chi.URLParam(r, "channel_id"))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid channel_id")
		return
	}

	rule, ok := srv.requireAlertRule(w, r, orgID, ruleID)
	if !ok {
		return
	}

	unbound, err := srv.store.UnbindChannelFromRule(r.Context(), ruleID, channelID, orgID)
	if err != nil {
		slog.ErrorContext(r.Context(), "unbind channel from rule", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if !unbound {
		writeProblem(w, http.StatusNotFound, "not found")
		return
	}
	srv.auditLog(r, audit.Entry{
		OrgID:      orgID,
		Action:     "unbind",
		EntityType: "alert_rule_channel_binding",
		EntityID:   ruleID.String(),
		EntityName: rule.Name,
		Success:    true,
		OldState:   map[string]any{"rule_id": ruleID.String(), "channel_id": channelID.String()},
	})
	w.WriteHeader(http.StatusNoContent)
}

// enqueueActivation enqueues an alert_activation job for the given rule. If the rule's job
// is running, it runs once more: the running scan may have read the rule before the change
// this call is for.
// Errors are logged but not propagated — the rule is already persisted, and the
// zombie activation sweeper moves a rule left activating with no job to 'error'.
func (srv *Server) enqueueActivation(ctx context.Context, orgID, ruleID uuid.UUID) {
	payload, _ := json.Marshal(map[string]string{
		"rule_id": ruleID.String(),
		"org_id":  orgID.String(),
	})
	if err := srv.store.EnqueueJobOrRerun(ctx, "alert_activation", 10, payload, alert.ActivationLockKey(ruleID), 3); err != nil {
		slog.ErrorContext(ctx, "enqueue activation job", "rule_id", ruleID, "error", err)
	}
}
