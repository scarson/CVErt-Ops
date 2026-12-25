// ABOUTME: HTTP handlers for scheduled digest report CRUD and channel bindings.
// ABOUTME: Mirrors the alert-rules + channels handler patterns.
package api

import (
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/audit"
	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/store"
)

// ── Request / response types ──────────────────────────────────────────────────

type createReportBody struct {
	Name              string   `json:"name" maxLength:"255"`
	ScheduledTime     string   `json:"scheduled_time" doc:"Time of day in the report's timezone, HH:MM or HH:MM:SS, without a fraction of a second."`
	Timezone          string   `json:"timezone,omitempty" maxLength:"40" doc:"IANA time zone name, such as America/New_York. Omitted or blank means UTC. Local is refused."`
	SeverityThreshold *string  `json:"severity_threshold"` // nil = all severities
	WatchlistIDs      []string `json:"watchlist_ids" doc:"CVEs that match at least one item of these watchlists. Empty: every CVE. A digest lists CVEs that changed since the last one, so adding an item does not list CVEs that did not change."`
	SendOnEmpty       *bool    `json:"send_on_empty"`
	AISummary         *bool    `json:"ai_summary"`
	Frequency         *string  `json:"frequency,omitempty" enum:"daily,weekly" doc:"How often the report runs. Omitted means daily. A weekly report needs weekday."`
	Weekday           *string  `json:"weekday,omitempty" enum:"monday,tuesday,wednesday,thursday,friday,saturday,sunday" doc:"The day a weekly report runs, in the report's timezone. A daily report has no weekday."`
}

type patchReportBody struct {
	Name              *string   `json:"name,omitempty" maxLength:"255"`
	ScheduledTime     *string   `json:"scheduled_time,omitempty" doc:"Time of day in the report's timezone, HH:MM or HH:MM:SS, without a fraction of a second."`
	Timezone          *string   `json:"timezone,omitempty" maxLength:"40" doc:"IANA time zone name, such as America/New_York. Blank and Local are refused."`
	Frequency         *string   `json:"frequency,omitempty" enum:"daily,weekly" doc:"How often the report runs. Changing it to weekly needs weekday. Changing it to daily clears the weekday."`
	Weekday           *string   `json:"weekday,omitempty" enum:"monday,tuesday,wednesday,thursday,friday,saturday,sunday" doc:"The day a weekly report runs, in the report's timezone. Refused when the report is or becomes daily."`
	SeverityThreshold *string   `json:"severity_threshold,omitempty"`
	WatchlistIDs      *[]string `json:"watchlist_ids,omitempty" doc:"CVEs that match at least one item of these watchlists. Empty: every CVE. A digest lists CVEs that changed since the last one, so adding an item does not list CVEs that did not change."`
	SendOnEmpty       *bool     `json:"send_on_empty,omitempty"`
	AISummary         *bool     `json:"ai_summary,omitempty"`
	Status            *string   `json:"status,omitempty"`
}

type reportEntry struct {
	ID                string   `json:"id"`
	OrgID             string   `json:"org_id"`
	Name              string   `json:"name"`
	ScheduledTime     string   `json:"scheduled_time"`
	Timezone          string   `json:"timezone"`
	Frequency         string   `json:"frequency" enum:"daily,weekly"`
	Weekday           *string  `json:"weekday,omitzero" nullable:"false" enum:"monday,tuesday,wednesday,thursday,friday,saturday,sunday" doc:"The day a weekly report runs, in the report's timezone. Absent from a daily report."`
	NextRunAt         string   `json:"next_run_at"`
	LastRunAt         *string  `json:"last_run_at,omitzero" nullable:"false" doc:"When the report last ran. A digest lists the CVEs changed since then, or since the report was created. A run with no active channel counts as well: the changes before it are not sent to a channel added later."`
	SeverityThreshold *string  `json:"severity_threshold,omitzero" nullable:"false" enum:"critical,high,medium,low"`
	WatchlistIDs      []string `json:"watchlist_ids" doc:"The watchlists that limit the report's digests. Empty: every CVE. A deleted watchlist stays listed until a PATCH leaves it out, and matches no CVE. When every one is deleted, no CVE matches the report."`
	SendOnEmpty       bool     `json:"send_on_empty"`
	AISummary         bool     `json:"ai_summary"`
	Status            string   `json:"status" enum:"active,paused"`
	CreatedAt         string   `json:"created_at"`
	UpdatedAt         string   `json:"updated_at"`

	LastFailure *reportFailure `json:"last_failure,omitzero" doc:"The last failed run. Absent when no run has failed since the last one that succeeded. A report whose run failed stays due, and its run is tried again."`
}

// reportFailure is a failed digest run as its org sees it. The error itself is only in the
// server's log.
type reportFailure struct {
	At    string `json:"at"`
	Cause string `json:"cause" enum:"timeout,schedule,internal" doc:"timeout: the run ran into a time limit. schedule: no next run can be computed from the report's time, timezone and weekday. internal: any other error, which the server's log holds."`
}

// ── Mapping helpers ───────────────────────────────────────────────────────────

func reportToEntry(r store.ScheduledReportRow) reportEntry {
	ids := make([]string, len(r.WatchlistIds))
	for i, id := range r.WatchlistIds {
		ids[i] = id.String()
	}
	entry := reportEntry{
		ID:            r.ID.String(),
		OrgID:         r.OrgID.String(),
		Name:          r.Name,
		ScheduledTime: r.ScheduledTime,
		Timezone:      r.Timezone,
		Frequency:     r.Frequency,
		NextRunAt:     r.NextRunAt.Format(time.RFC3339),
		WatchlistIDs:  ids,
		SendOnEmpty:   r.SendOnEmpty,
		AISummary:     r.AiSummary,
		Status:        r.Status,
		CreatedAt:     r.CreatedAt.Format(time.RFC3339),
		UpdatedAt:     r.UpdatedAt.Format(time.RFC3339),
	}
	if r.Weekday.Valid {
		entry.Weekday = &r.Weekday.String
	}
	if r.LastRunAt.Valid {
		s := r.LastRunAt.Time.Format(time.RFC3339)
		entry.LastRunAt = &s
	}
	if r.SeverityThreshold.Valid {
		entry.SeverityThreshold = &r.SeverityThreshold.String
	}
	if r.LastFailureAt.Valid {
		entry.LastFailure = &reportFailure{
			At:    r.LastFailureAt.Time.Format(time.RFC3339),
			Cause: r.LastFailureCause.String,
		}
	}
	return entry
}

// validSeverityThresholds is the set of allowed severity_threshold values.
var validSeverityThresholds = map[string]bool{
	"critical": true,
	"high":     true,
	"medium":   true,
	"low":      true,
}

// reportScheduleProblem returns the error of a report's frequency and weekday, or nil when
// they are valid together. weekday is nil when the report has none.
func reportScheduleProblem(frequency string, weekday *string) *huma.ErrorDetail {
	switch {
	case frequency != notify.DigestDaily && frequency != notify.DigestWeekly:
		return &huma.ErrorDetail{Message: "frequency must be daily or weekly", Location: "body.frequency", Value: frequency}
	case weekday != nil && !notify.ValidDigestWeekday(*weekday):
		return &huma.ErrorDetail{Message: "weekday must be monday, tuesday, wednesday, thursday, friday, saturday, or sunday", Location: "body.weekday", Value: *weekday}
	case frequency == notify.DigestWeekly && weekday == nil:
		return &huma.ErrorDetail{Message: "weekday is required for a weekly report", Location: "body.weekday"}
	case frequency == notify.DigestDaily && weekday != nil:
		return &huma.ErrorDetail{Message: "weekday applies only to a weekly report", Location: "body.weekday", Value: *weekday}
	}
	return nil
}

// reportAuditState returns a report's audit state: when it runs, what its digest holds and
// whether an empty one is sent. A daily report has no weekday. A null severity_threshold
// means every severity, and an empty watchlist_ids every CVE.
func reportAuditState(r *store.ScheduledReportRow) map[string]any {
	state := map[string]any{
		"name":           r.Name,
		"scheduled_time": r.ScheduledTime,
		"timezone":       r.Timezone,
		"frequency":      r.Frequency,

		"severity_threshold": nil,
		"watchlist_ids":      append([]uuid.UUID{}, r.WatchlistIds...),
		"send_on_empty":      r.SendOnEmpty,
		"ai_summary":         r.AiSummary,
	}
	if r.SeverityThreshold.Valid {
		state["severity_threshold"] = r.SeverityThreshold.String
	}
	if r.Weekday.Valid {
		state["weekday"] = r.Weekday.String
	}
	return state
}

// ── Handlers ──────────────────────────────────────────────────────────────────

// createReportHandler handles POST /api/v1/orgs/{org_id}/reports.
func (srv *Server) createReportHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}

	var req createReportBody
	if !decodeJSON(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", &huma.ErrorDetail{Message: "name is required", Location: "body.name", Value: ""})
		return
	}
	if detail := nameTooLong(req.Name); detail != nil {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", detail)
		return
	}
	if strings.TrimSpace(req.ScheduledTime) == "" {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", &huma.ErrorDetail{Message: "scheduled_time is required", Location: "body.scheduled_time", Value: ""})
		return
	}
	if strings.TrimSpace(req.Timezone) == "" {
		req.Timezone = "UTC"
	}
	if !notify.ValidDigestTimezone(req.Timezone) {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", &huma.ErrorDetail{Message: "invalid timezone", Location: "body.timezone", Value: req.Timezone})
		return
	}
	if req.SeverityThreshold != nil && !validSeverityThresholds[*req.SeverityThreshold] {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", &huma.ErrorDetail{Message: "severity_threshold must be critical, high, medium, or low", Location: "body.severity_threshold", Value: *req.SeverityThreshold})
		return
	}

	frequency := notify.DigestDaily
	if req.Frequency != nil {
		frequency = *req.Frequency
	}
	if detail := reportScheduleProblem(frequency, req.Weekday); detail != nil {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", detail)
		return
	}
	var weekday sql.NullString
	if req.Weekday != nil {
		weekday = sql.NullString{String: *req.Weekday, Valid: true}
	}

	schedule := notify.DigestSchedule{
		Frequency: frequency,
		Weekday:   weekday.String,
		TimeOfDay: req.ScheduledTime,
		Timezone:  req.Timezone,
	}
	nextRun, err := schedule.NextAfter(time.Now())
	if err != nil {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", &huma.ErrorDetail{Message: err.Error(), Location: "body.scheduled_time", Value: req.ScheduledTime})
		return
	}

	// Parse watchlist IDs.
	watchlistIDs := make([]uuid.UUID, len(req.WatchlistIDs))
	for i, s := range req.WatchlistIDs {
		id, err := uuid.Parse(s)
		if err != nil {
			writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", &huma.ErrorDetail{Message: "invalid watchlist_id: " + s, Location: "body.watchlist_ids", Value: s})
			return
		}
		watchlistIDs[i] = id
	}
	if !srv.requireOwnedWatchlists(w, r, orgID, watchlistIDs) {
		return
	}

	params := store.CreateScheduledReportParams{
		Name:          req.Name,
		ScheduledTime: req.ScheduledTime,
		Timezone:      req.Timezone,
		Frequency:     sql.NullString{String: frequency, Valid: true},
		Weekday:       weekday,
		NextRunAt:     nextRun,
		WatchlistIds:  watchlistIDs,
		SendOnEmpty:   req.SendOnEmpty == nil || *req.SendOnEmpty,
		AiSummary:     req.AISummary != nil && *req.AISummary,
		Status:        "active",
	}
	if req.SeverityThreshold != nil {
		params.SeverityThreshold = sql.NullString{String: *req.SeverityThreshold, Valid: true}
	}

	row, err := srv.store.CreateScheduledReport(r.Context(), orgID, params)
	if err != nil {
		if isUniqueViolation(err) {
			writeProblem(w, http.StatusConflict, "a report with this name already exists")
			return
		}
		slog.ErrorContext(r.Context(), "create scheduled report", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeLocation(w, r, row.ID.String())
	writeJSON(w, http.StatusCreated, reportToEntry(*row))
	srv.auditLog(r, audit.Entry{
		OrgID:      orgID,
		Action:     "create",
		EntityType: "report",
		EntityID:   row.ID.String(),
		EntityName: row.Name,
		Success:    true,
		NewState:   reportAuditState(row),
	})
}

// getReportHandler handles GET /api/v1/orgs/{org_id}/reports/{id}.
func (srv *Server) getReportHandler(w http.ResponseWriter, r *http.Request) {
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
	row, err := srv.store.GetScheduledReport(r.Context(), orgID, id)
	if err != nil {
		slog.ErrorContext(r.Context(), "get scheduled report", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if row == nil {
		writeProblem(w, http.StatusNotFound, "not found")
		return
	}
	writeJSON(w, http.StatusOK, reportToEntry(*row))
}

// listReportsHandler handles GET /api/v1/orgs/{org_id}/reports.
func (srv *Server) listReportsHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}
	rows, err := srv.store.ListScheduledReports(r.Context(), orgID)
	if err != nil {
		slog.ErrorContext(r.Context(), "list scheduled reports", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	items := make([]reportEntry, len(rows))
	for i, row := range rows {
		items[i] = reportToEntry(row)
	}
	writeList(w, items, "")
}

// checkReportPatch checks the fields of a PATCH whose rules do not depend on the stored
// report. It returns the parsed watchlist IDs, or the first field's error.
func checkReportPatch(req *patchReportBody) ([]uuid.UUID, *huma.ErrorDetail) {
	if req.Name != nil {
		if strings.TrimSpace(*req.Name) == "" {
			return nil, &huma.ErrorDetail{Message: "name must not be empty", Location: "body.name", Value: ""}
		}
		if detail := nameTooLong(*req.Name); detail != nil {
			return nil, detail
		}
	}
	if req.Timezone != nil && !notify.ValidDigestTimezone(*req.Timezone) {
		return nil, &huma.ErrorDetail{Message: "invalid timezone", Location: "body.timezone", Value: *req.Timezone}
	}
	if req.SeverityThreshold != nil && *req.SeverityThreshold != "" && !validSeverityThresholds[*req.SeverityThreshold] {
		return nil, &huma.ErrorDetail{Message: "severity_threshold must be critical, high, medium, or low", Location: "body.severity_threshold", Value: *req.SeverityThreshold}
	}
	if req.Status != nil && *req.Status != "active" && *req.Status != "paused" {
		return nil, &huma.ErrorDetail{Message: "status must be 'active' or 'paused'", Location: "body.status", Value: *req.Status}
	}
	if req.WatchlistIDs == nil {
		return nil, nil
	}
	ids := make([]uuid.UUID, len(*req.WatchlistIDs))
	for i, s := range *req.WatchlistIDs {
		id, err := uuid.Parse(s)
		if err != nil {
			return nil, &huma.ErrorDetail{Message: "invalid watchlist_id: " + s, Location: "body.watchlist_ids", Value: s}
		}
		ids[i] = id
	}
	return ids, nil
}

// reportSchedule returns when report runs.
func reportSchedule(report *store.ScheduledReportRow) notify.DigestSchedule {
	return notify.DigestSchedule{
		Frequency: report.Frequency,
		Weekday:   report.Weekday.String,
		TimeOfDay: report.ScheduledTime,
		Timezone:  report.Timezone,
	}
}

// rescheduleReport applies the status and schedule fields of a PATCH to report. It
// recalculates the next run, from the present time, when the schedule changes or the report
// is unpaused. A schedule sent with the values it has keeps the next run, which can be due:
// recalculating it would skip that run. An error is a *huma.ErrorDetail.
func rescheduleReport(report *store.ScheduledReportRow, req *patchReportBody) error {
	before := reportSchedule(report)
	unpaused := false
	if req.Status != nil {
		unpaused = report.Status == "paused" && *req.Status == "active"
		report.Status = *req.Status
	}
	if req.ScheduledTime != nil {
		report.ScheduledTime = *req.ScheduledTime
	}
	if req.Timezone != nil {
		report.Timezone = *req.Timezone
	}
	if req.Frequency != nil {
		report.Frequency = *req.Frequency
	}
	// A weekly report keeps its weekday unless another is sent. A daily one has none.
	weekday := req.Weekday
	if weekday == nil && report.Frequency == notify.DigestWeekly && report.Weekday.Valid {
		weekday = &report.Weekday.String
	}
	if detail := reportScheduleProblem(report.Frequency, weekday); detail != nil {
		return detail
	}
	if weekday == nil {
		report.Weekday = sql.NullString{}
	} else {
		report.Weekday = sql.NullString{String: *weekday, Valid: true}
	}

	schedule := reportSchedule(report)
	if !unpaused && schedule.Same(before) {
		return nil
	}
	nextRun, err := schedule.NextAfter(time.Now())
	if err != nil {
		return &huma.ErrorDetail{Message: err.Error(), Location: "body.scheduled_time", Value: report.ScheduledTime}
	}
	report.NextRunAt = nextRun
	return nil
}

// patchReportHandler handles PATCH /api/v1/orgs/{org_id}/reports/{id}.
func (srv *Server) patchReportHandler(w http.ResponseWriter, r *http.Request) {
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

	var req patchReportBody
	if !decodeJSON(w, r, &req) {
		return
	}

	watchlistIDs, detail := checkReportPatch(&req)
	if detail != nil {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", detail)
		return
	}

	// Checked before the report's transaction. A list deleted between the two is stored as if
	// it had been deleted right after this PATCH: it matches nothing.
	if !srv.requireOwnedWatchlists(w, r, orgID, watchlistIDs) {
		return
	}

	current, updated, err := srv.store.UpdateScheduledReport(r.Context(), orgID, id, func(report *store.ScheduledReportRow) error {
		if req.Name != nil {
			report.Name = *req.Name
		}
		if req.SeverityThreshold != nil {
			// Empty string clears the severity threshold to NULL (no filter).
			report.SeverityThreshold = sql.NullString{String: *req.SeverityThreshold, Valid: *req.SeverityThreshold != ""}
		}
		if req.WatchlistIDs != nil {
			report.WatchlistIds = watchlistIDs
		}
		if req.SendOnEmpty != nil {
			report.SendOnEmpty = *req.SendOnEmpty
		}
		if req.AISummary != nil {
			report.AiSummary = *req.AISummary
		}
		return rescheduleReport(report, &req)
	})
	if err != nil {
		var detail *huma.ErrorDetail
		if errors.As(err, &detail) {
			writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", detail)
			return
		}
		if isUniqueViolation(err) {
			writeProblem(w, http.StatusConflict, "a report with this name already exists")
			return
		}
		slog.ErrorContext(r.Context(), "update scheduled report", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if updated == nil {
		writeProblem(w, http.StatusNotFound, "not found")
		return
	}
	writeJSON(w, http.StatusOK, reportToEntry(*updated))
	oldState, newState := reportAuditState(current), reportAuditState(updated)
	oldState["status"], newState["status"] = current.Status, updated.Status
	srv.auditLog(r, audit.Entry{
		OrgID:      orgID,
		Action:     "update",
		EntityType: "report",
		EntityID:   id.String(),
		EntityName: updated.Name,
		Success:    true,
		OldState:   oldState,
		NewState:   newState,
	})
}

// deleteReportHandler handles DELETE /api/v1/orgs/{org_id}/reports/{id}.
func (srv *Server) deleteReportHandler(w http.ResponseWriter, r *http.Request) {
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
	existing, err := srv.store.GetScheduledReport(r.Context(), orgID, id)
	if err != nil {
		slog.ErrorContext(r.Context(), "get report for delete", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if existing == nil {
		writeProblem(w, http.StatusNotFound, "not found")
		return
	}
	if err := srv.store.SoftDeleteScheduledReport(r.Context(), orgID, id); err != nil {
		slog.ErrorContext(r.Context(), "soft delete scheduled report", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	srv.auditLog(r, audit.Entry{
		OrgID:      orgID,
		Action:     "delete",
		EntityType: "report",
		EntityID:   id.String(),
		EntityName: existing.Name,
		Success:    true,
		OldState:   map[string]any{"name": existing.Name, "scheduled_time": existing.ScheduledTime},
	})
	w.WriteHeader(http.StatusNoContent)
}

// requireReport returns the org's scheduled report, or answers the request and returns
// false: 404 if the report is missing, deleted or another org's.
func (srv *Server) requireReport(w http.ResponseWriter, r *http.Request, orgID, reportID uuid.UUID) (*store.ScheduledReportRow, bool) {
	report, err := srv.store.GetScheduledReport(r.Context(), orgID, reportID)
	if err != nil {
		slog.ErrorContext(r.Context(), "get report", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return nil, false
	}
	if report == nil {
		writeProblem(w, http.StatusNotFound, "not found")
		return nil, false
	}
	return report, true
}

// bindChannelToReportHandler handles PUT /api/v1/orgs/{org_id}/reports/{id}/channels/{channel_id}.
func (srv *Server) bindChannelToReportHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}
	reportID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid id")
		return
	}
	channelID, err := uuid.Parse(chi.URLParam(r, "channel_id"))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid channel_id")
		return
	}

	report, ok := srv.requireReport(w, r, orgID, reportID)
	if !ok {
		return
	}

	// Verify channel exists within this org.
	ch, err := srv.store.GetNotificationChannel(r.Context(), orgID, channelID)
	if err != nil {
		slog.ErrorContext(r.Context(), "get channel for bind", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if ch == nil {
		writeProblem(w, http.StatusNotFound, "channel not found")
		return
	}

	bound, err := srv.store.BindChannelToReport(r.Context(), orgID, reportID, channelID)
	if err != nil {
		slog.ErrorContext(r.Context(), "bind channel to report", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if bound {
		srv.auditLog(r, audit.Entry{
			OrgID:      orgID,
			Action:     "bind",
			EntityType: "report_channel_binding",
			EntityID:   reportID.String(),
			EntityName: report.Name,
			Success:    true,
			NewState:   map[string]any{"report_id": reportID.String(), "channel_id": channelID.String()},
		})
	}
	w.WriteHeader(http.StatusNoContent)
}

// unbindChannelFromReportHandler handles DELETE /api/v1/orgs/{org_id}/reports/{id}/channels/{channel_id}.
// Returns 404 if the binding does not exist; 204 on success.
func (srv *Server) unbindChannelFromReportHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}
	reportID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid id")
		return
	}
	channelID, err := uuid.Parse(chi.URLParam(r, "channel_id"))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid channel_id")
		return
	}

	report, ok := srv.requireReport(w, r, orgID, reportID)
	if !ok {
		return
	}

	unbound, err := srv.store.UnbindChannelFromReport(r.Context(), orgID, reportID, channelID)
	if err != nil {
		slog.ErrorContext(r.Context(), "unbind channel from report", "error", err)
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
		EntityType: "report_channel_binding",
		EntityID:   reportID.String(),
		EntityName: report.Name,
		Success:    true,
		OldState:   map[string]any{"report_id": reportID.String(), "channel_id": channelID.String()},
	})
	w.WriteHeader(http.StatusNoContent)
}

// listReportChannelsHandler handles GET /api/v1/orgs/{org_id}/reports/{id}/channels.
func (srv *Server) listReportChannelsHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}
	reportID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid id")
		return
	}
	if _, ok := srv.requireReport(w, r, orgID, reportID); !ok {
		return
	}
	rows, err := srv.store.ListChannelsForReport(r.Context(), orgID, reportID)
	if err != nil {
		slog.ErrorContext(r.Context(), "list channels for report", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	items := make([]ChannelEntry, len(rows))
	for i, row := range rows {
		items[i] = channelToEntry(store.NotificationChannelRow(row))
	}
	writeList(w, items, "")
}
