// ABOUTME: HTTP handlers for delivery history list, detail, and replay endpoints.
// ABOUTME: Replay uses an in-memory per-org rate limiter: max 10 replays per hour.
package api

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/audit"
)

// ── Rate limiter ──────────────────────────────────────────────────────────────

// replayBucket tracks replay calls for a single org within the current window.
type replayBucket struct {
	mu      sync.Mutex
	count   int
	resetAt time.Time
}

// replayBuckets is a package-level map of orgID → *replayBucket.
// Keyed by orgID.String(). Package-level so rate limit state persists within a process.
var replayBuckets sync.Map

const replayMaxPerHour = 10

// checkReplayLimit returns true if the org is within the rate limit and increments the
// counter. If the limit is exceeded it returns false and the time until the window ends,
// for the caller's 429 and its Retry-After.
func checkReplayLimit(orgID uuid.UUID) (allowed bool, wait time.Duration) {
	key := orgID.String()
	val, _ := replayBuckets.LoadOrStore(key, &replayBucket{})
	bucket := val.(*replayBucket) //nolint:forcetypeassert // type is always *replayBucket

	bucket.mu.Lock()
	defer bucket.mu.Unlock()

	now := time.Now()
	if now.After(bucket.resetAt) {
		// Window has elapsed — start a new window.
		bucket.count = 0
		bucket.resetAt = now.Add(time.Hour)
	}
	if bucket.count >= replayMaxPerHour {
		return false, bucket.resetAt.Sub(now)
	}
	bucket.count++
	return true, 0
}

// ── Response types ────────────────────────────────────────────────────────────

// DeliveryEntry is the list item shape (no payload to keep list responses small).
// It is exported so huma documents its fields where deliveryDetail embeds it.
type DeliveryEntry struct {
	ID              string  `json:"id"`
	OrgID           string  `json:"org_id"`
	RuleID          *string `json:"rule_id,omitzero" nullable:"false" doc:"The alert rule of an alert or resolution delivery. Absent on a digest delivery."`
	ChannelID       string  `json:"channel_id"`
	Kind            string  `json:"kind" enum:"alert,digest,resolution"`
	ReportID        *string `json:"report_id,omitzero" nullable:"false" doc:"The report of a digest delivery. Absent on other deliveries."`
	Status          string  `json:"status" enum:"pending,processing,succeeded,failed,cancelled"`
	AttemptCount    int32   `json:"attempt_count" doc:"How many tries to send it failed, counted from its creation or from when it was last sent again. 0 if the first try succeeded. A try of an email that did not reach every recipient counts as failed."`
	SendAfter       string  `json:"send_after"`
	LastAttemptedAt *string `json:"last_attempted_at,omitzero" nullable:"false"`
	DeliveredAt     *string `json:"delivered_at,omitzero" nullable:"false"`
	LastError       *string `json:"last_error,omitzero" nullable:"false" doc:"Why the last failed try failed. On an email with status succeeded: which recipients did not get it."`
	CreatedAt       string  `json:"created_at"`
	UpdatedAt       string  `json:"updated_at"`
}

// deliveryDetail extends DeliveryEntry with the full payload.
type deliveryDetail struct {
	DeliveryEntry
	Payload json.RawMessage `json:"payload"`
}

// firstPageCursorTime is the created_at bound for a delivery list request with no cursor.
// It is later than any created_at a delivery can have.
var firstPageCursorTime = time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC)

// deliveryCursor encodes the keyset pagination position for delivery lists.
type deliveryCursor struct {
	T  string `json:"t"`  // created_at RFC3339Nano
	ID string `json:"id"` // UUID tiebreaker
}

// ── Handlers ──────────────────────────────────────────────────────────────────

// listDeliveriesHandler handles GET /api/v1/orgs/{org_id}/deliveries.
// Supports optional filters: rule_id, channel_id, status, limit, cursor.
func (srv *Server) listDeliveriesHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}

	q := r.URL.Query()

	// Optional UUID filters.
	ruleID := uuid.Nil
	if s := q.Get("rule_id"); s != "" {
		parsed, err := uuid.Parse(s)
		if err != nil {
			writeProblem(w, http.StatusBadRequest, "invalid rule_id")
			return
		}
		ruleID = parsed
	}

	channelID := uuid.Nil
	if s := q.Get("channel_id"); s != "" {
		parsed, err := uuid.Parse(s)
		if err != nil {
			writeProblem(w, http.StatusBadRequest, "invalid channel_id")
			return
		}
		channelID = parsed
	}

	status := q.Get("status")

	limit, ok := parseLimitParam(w, r, 50, 200)
	if !ok {
		return
	}

	// Keyset cursor. With no cursor, the bound is later than any created_at so the first
	// page starts at the newest row. created_at comes from the database clock, which can
	// lead the app clock, so the bound must not come from time.Now().
	cursorTime := firstPageCursorTime
	cursorID := uuid.Max
	if c := q.Get("cursor"); c != "" {
		var cur deliveryCursor
		if err := decodePageCursor(c, &cur); err != nil {
			writeProblem(w, http.StatusBadRequest, "invalid cursor")
			return
		}
		t, err := time.Parse(time.RFC3339Nano, cur.T)
		if err != nil {
			writeProblem(w, http.StatusBadRequest, "invalid cursor")
			return
		}
		id, err := uuid.Parse(cur.ID)
		if err != nil {
			writeProblem(w, http.StatusBadRequest, "invalid cursor")
			return
		}
		cursorTime = t
		cursorID = id
	}

	// Fetch limit+1 rows to detect if more pages exist without a phantom last page.
	rows, err := srv.store.ListDeliveries(r.Context(), orgID, ruleID, channelID, status, cursorTime, cursorID, limit+1)
	if err != nil {
		slog.ErrorContext(r.Context(), "list deliveries", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}

	hasMore := len(rows) > limit
	if hasMore {
		rows = rows[:limit]
	}

	items := make([]DeliveryEntry, len(rows))
	for i, row := range rows {
		entry := DeliveryEntry{
			ID:           row.ID.String(),
			OrgID:        row.OrgID.String(),
			ChannelID:    row.ChannelID.String(),
			Kind:         row.Kind,
			Status:       row.Status,
			AttemptCount: row.AttemptCount,
			SendAfter:    row.SendAfter.Format(time.RFC3339),
			CreatedAt:    row.CreatedAt.Format(time.RFC3339),
			UpdatedAt:    row.UpdatedAt.Format(time.RFC3339),
		}
		if row.RuleID.Valid {
			s := row.RuleID.UUID.String()
			entry.RuleID = &s
		}
		if row.ReportID.Valid {
			s := row.ReportID.UUID.String()
			entry.ReportID = &s
		}
		if row.LastAttemptedAt.Valid {
			s := row.LastAttemptedAt.Time.Format(time.RFC3339)
			entry.LastAttemptedAt = &s
		}
		if row.DeliveredAt.Valid {
			s := row.DeliveredAt.Time.Format(time.RFC3339)
			entry.DeliveredAt = &s
		}
		if row.LastErrorForOrg.Valid {
			s := row.LastErrorForOrg.String
			entry.LastError = &s
		}
		items[i] = entry
	}

	var nextCursor string
	if hasMore {
		last := rows[len(rows)-1]
		nextCursor = encodePageCursor(deliveryCursor{
			T:  last.CreatedAt.UTC().Format(time.RFC3339Nano),
			ID: last.ID.String(),
		})
	}

	writeList(w, items, nextCursor)
}

// getDeliveryHandler handles GET /api/v1/orgs/{org_id}/deliveries/{id}.
// Returns 404 if the delivery does not exist or belongs to a different org.
func (srv *Server) getDeliveryHandler(w http.ResponseWriter, r *http.Request) {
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

	row, err := srv.store.GetDelivery(r.Context(), id, orgID)
	if err != nil {
		slog.ErrorContext(r.Context(), "get delivery", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if row == nil {
		writeProblem(w, http.StatusNotFound, "not found")
		return
	}

	entry := DeliveryEntry{
		ID:           row.ID.String(),
		OrgID:        row.OrgID.String(),
		ChannelID:    row.ChannelID.String(),
		Kind:         row.Kind,
		Status:       row.Status,
		AttemptCount: row.AttemptCount,
		SendAfter:    row.SendAfter.Format(time.RFC3339),
		CreatedAt:    row.CreatedAt.Format(time.RFC3339),
		UpdatedAt:    row.UpdatedAt.Format(time.RFC3339),
	}
	if row.RuleID.Valid {
		s := row.RuleID.UUID.String()
		entry.RuleID = &s
	}
	if row.ReportID.Valid {
		s := row.ReportID.UUID.String()
		entry.ReportID = &s
	}
	if row.LastAttemptedAt.Valid {
		s := row.LastAttemptedAt.Time.Format(time.RFC3339)
		entry.LastAttemptedAt = &s
	}
	if row.DeliveredAt.Valid {
		s := row.DeliveredAt.Time.Format(time.RFC3339)
		entry.DeliveredAt = &s
	}
	if row.LastErrorForOrg.Valid {
		s := row.LastErrorForOrg.String
		entry.LastError = &s
	}

	writeJSON(w, http.StatusOK, deliveryDetail{
		DeliveryEntry: entry,
		Payload:       row.Payload,
	})
}

// replayDeliveryHandler handles POST /api/v1/orgs/{org_id}/deliveries/{id}/replay.
// Requires RoleAdmin (enforced at route registration). Rate-limited to 10 per org per hour.
func (srv *Server) replayDeliveryHandler(w http.ResponseWriter, r *http.Request) {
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

	// Verify delivery exists before consuming a rate-limit token.
	delivery, err := srv.store.GetDelivery(r.Context(), id, orgID)
	if err != nil {
		slog.ErrorContext(r.Context(), "get delivery for replay", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if delivery == nil {
		writeProblem(w, http.StatusNotFound, "not found")
		return
	}

	if allowed, wait := checkReplayLimit(orgID); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(retryAfterSeconds(wait)))
		writeProblem(w, http.StatusTooManyRequests, "rate limit exceeded: max 10 replays per hour per org")
		return
	}

	replayed, err := srv.store.ReplayDelivery(r.Context(), id, orgID)
	if err != nil {
		slog.ErrorContext(r.Context(), "replay delivery", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if replayed {
		srv.auditLog(r, audit.Entry{
			OrgID:      orgID,
			Action:     "update",
			EntityType: "delivery",
			EntityID:   id.String(),
			Success:    true,
			NewState:   map[string]any{"replayed": true, "channel_id": delivery.ChannelID.String()},
		})
	}

	w.WriteHeader(http.StatusNoContent)
}
