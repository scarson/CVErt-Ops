// ABOUTME: HTTP handlers for scheduled digest report CRUD and channel bindings.
// ABOUTME: Mirrors the alert-rules + channels handler patterns.
package api

import (
	"database/sql"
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
	Name              string   `json:"name"`
	ScheduledTime     string   `json:"scheduled_time" doc:"Time of day in the report's timezone, HH:MM or HH:MM:SS, without a fraction of a second."`
	Timezone          string   `json:"timezone,omitempty" doc:"IANA time zone name, such as America/New_York. Omitted or blank means UTC. Local is refused."`
	SeverityThreshold *string  `json:"severity_threshold"` // nil = all severities
	WatchlistIDs      []string `json:"watchlist_ids"`      // nil = all watchlists
	SendOnEmpty       *bool    `json:"send_on_empty"`
	AISummary         *bool    `json:"ai_summary"`
	Frequency         *string  `json:"frequency,omitempty" enum:"daily,weekly" doc:"How often the report runs. Omitted means daily. A weekly report needs weekday."`
	Weekday           *string  `json:"weekday,omitempty" enum:"monday,tuesday,wednesday,thursday,friday,saturday,sunday" doc:"The day a weekly report runs, in the report's timezone. A daily report has no weekday."`
}

type patchReportBody struct {
	Name              *string   `json:"name,omitempty"`
	ScheduledTime     *string   `json:"scheduled_time,omitempty" doc:"Time of day in the report's timezone, HH:MM or HH:MM:SS, without a fraction of a second."`
	Timezone          *string   `json:"timezone,omitempty" doc:"IANA time zone name, such as America/New_York. Blank and Local are refused."`
	Frequency         *string   `json:"frequency,omitempty" enum:"daily,weekly" doc:"How often the report runs. Changing it to weekly needs weekday. Changing it to daily clears the weekday."`
	Weekday           *string   `json:"weekday,omitempty" enum:"monday,tuesday,wednesday,thursday,friday,saturday,sunday" doc:"The day a weekly report runs, in the report's timezone. Refused when the report is or becomes daily."`
	SeverityThreshold *string   `json:"severity_threshold,omitempty"`
	WatchlistIDs      *[]string `json:"watchlist_ids,omitempty"`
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
	LastRunAt         *string  `json:"last_run_at,omitzero" nullable:"false"`
	SeverityThreshold *string  `json:"severity_threshold,omitzero" nullable:"false" enum:"critical,high,medium,low"`
	WatchlistIDs      []string `json:"watchlist_ids"`
	SendOnEmpty       bool     `json:"send_on_empty"`
	AISummary         bool     `json:"ai_summary"`
	Status            string   `json:"status" enum:"active,paused"`
	CreatedAt         string   `json:"created_at"`
	UpdatedAt         string   `json:"updated_at"`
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

// reportScheduleAudit returns the members of a report's audit state that describe when
// it runs. A daily report has no weekday.
func reportScheduleAudit(r *store.ScheduledReportRow) map[string]any {
	state := map[string]any{
		"name":           r.Name,
		"scheduled_time": r.ScheduledTime,
		"timezone":       r.Timezone,
		"frequency":      r.Frequency,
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
		NewState:   reportScheduleAudit(row),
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

	current, err := srv.store.GetScheduledReport(r.Context(), orgID, id)
	if err != nil {
		slog.ErrorContext(r.Context(), "get scheduled report for patch", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if current == nil {
		writeProblem(w, http.StatusNotFound, "not found")
		return
	}

	params := store.UpdateScheduledReportParams{
		Name:              current.Name,
		ScheduledTime:     current.ScheduledTime,
		Timezone:          current.Timezone,
		Frequency:         current.Frequency,
		Weekday:           current.Weekday,
		SeverityThreshold: current.SeverityThreshold,
		WatchlistIds:      current.WatchlistIds,
		SendOnEmpty:       current.SendOnEmpty,
		AiSummary:         current.AiSummary,
		Status:            current.Status,
	}

	recalcNextRun := false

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
	if req.ScheduledTime != nil {
		params.ScheduledTime = *req.ScheduledTime
		recalcNextRun = true
	}
	if req.Timezone != nil {
		if !notify.ValidDigestTimezone(*req.Timezone) {
			writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", &huma.ErrorDetail{Message: "invalid timezone", Location: "body.timezone", Value: *req.Timezone})
			return
		}
		params.Timezone = *req.Timezone
		recalcNextRun = true
	}
	if req.Frequency != nil || req.Weekday != nil {
		if req.Frequency != nil {
			params.Frequency = *req.Frequency
		}
		// A weekly report keeps its weekday unless another is sent. A daily one has none.
		weekday := req.Weekday
		if weekday == nil && params.Frequency == notify.DigestWeekly && current.Weekday.Valid {
			weekday = &current.Weekday.String
		}
		if detail := reportScheduleProblem(params.Frequency, weekday); detail != nil {
			writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", detail)
			return
		}
		params.Weekday = sql.NullString{}
		if weekday != nil {
			params.Weekday = sql.NullString{String: *weekday, Valid: true}
		}
		recalcNextRun = true
	}
	if req.SeverityThreshold != nil {
		if *req.SeverityThreshold == "" {
			// Empty string clears the severity threshold to NULL (no filter).
			params.SeverityThreshold = sql.NullString{}
		} else if !validSeverityThresholds[*req.SeverityThreshold] {
			writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", &huma.ErrorDetail{Message: "severity_threshold must be critical, high, medium, or low", Location: "body.severity_threshold", Value: *req.SeverityThreshold})
			return
		} else {
			params.SeverityThreshold = sql.NullString{String: *req.SeverityThreshold, Valid: true}
		}
	}
	if req.WatchlistIDs != nil {
		ids := make([]uuid.UUID, len(*req.WatchlistIDs))
		for i, s := range *req.WatchlistIDs {
			wID, err := uuid.Parse(s)
			if err != nil {
				writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", &huma.ErrorDetail{Message: "invalid watchlist_id: " + s, Location: "body.watchlist_ids", Value: s})
				return
			}
			ids[i] = wID
		}
		params.WatchlistIds = ids
	}
	if req.SendOnEmpty != nil {
		params.SendOnEmpty = *req.SendOnEmpty
	}
	if req.AISummary != nil {
		params.AiSummary = *req.AISummary
	}
	if req.Status != nil {
		switch *req.Status {
		case "active", "paused":
			// Un-pausing: recalculate next_run_at so the report resumes from now.
			if current.Status == "paused" && *req.Status == "active" {
				recalcNextRun = true
			}
			params.Status = *req.Status
		default:
			writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", &huma.ErrorDetail{Message: "status must be 'active' or 'paused'", Location: "body.status", Value: *req.Status})
			return
		}
	}

	if recalcNextRun {
		schedule := notify.DigestSchedule{
			Frequency: params.Frequency,
			Weekday:   params.Weekday.String,
			TimeOfDay: params.ScheduledTime,
			Timezone:  params.Timezone,
		}
		nextRun, err := schedule.NextAfter(time.Now())
		if err != nil {
			writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", &huma.ErrorDetail{Message: err.Error(), Location: "body.scheduled_time", Value: params.ScheduledTime})
			return
		}
		params.NextRunAt = sql.NullTime{Time: nextRun, Valid: true}
	}

	updated, err := srv.store.UpdateScheduledReport(r.Context(), orgID, id, params)
	if err != nil {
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
	oldState, newState := reportScheduleAudit(current), reportScheduleAudit(updated)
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

	// Verify report exists within this org.
	report, err := srv.store.GetScheduledReport(r.Context(), orgID, reportID)
	if err != nil {
		slog.ErrorContext(r.Context(), "get report for bind", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if report == nil {
		writeProblem(w, http.StatusNotFound, "not found")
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

	if err := srv.store.BindChannelToReport(r.Context(), orgID, reportID, channelID); err != nil {
		slog.ErrorContext(r.Context(), "bind channel to report", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	srv.auditLog(r, audit.Entry{
		OrgID:      orgID,
		Action:     "bind",
		EntityType: "report_channel_binding",
		EntityID:   reportID.String(),
		EntityName: report.Name,
		Success:    true,
		NewState:   map[string]any{"report_id": reportID.String(), "channel_id": channelID.String()},
	})
	w.WriteHeader(http.StatusNoContent)
}

// unbindChannelFromReportHandler handles DELETE /api/v1/orgs/{org_id}/reports/{id}/channels/{channel_id}.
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
	if err := srv.store.UnbindChannelFromReport(r.Context(), orgID, reportID, channelID); err != nil {
		slog.ErrorContext(r.Context(), "unbind channel from report", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	srv.auditLog(r, audit.Entry{
		OrgID:      orgID,
		Action:     "unbind",
		EntityType: "report_channel_binding",
		EntityID:   reportID.String(),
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
