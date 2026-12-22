// ABOUTME: Store methods for scheduled_reports digest configuration CRUD.
// ABOUTME: The digest runner (RunDueDigest, DigestRun) uses withBypassRawTx; API ops use withOrgTx.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/alert/dsl"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// ScheduledReportRow is the scheduled report record returned by store methods.
type ScheduledReportRow = generated.ScheduledReport

// CreateScheduledReportParams holds the fields for creating a new scheduled report.
type CreateScheduledReportParams struct {
	Name              string
	ScheduledTime     string // "HH:MM:SS" format — Postgres TIME column
	Timezone          string
	NextRunAt         time.Time
	SeverityThreshold sql.NullString
	WatchlistIds      []uuid.UUID
	SendOnEmpty       bool
	AiSummary         bool
	Status            string
	Frequency         sql.NullString // "daily" or "weekly"; null means daily
	Weekday           sql.NullString // lower-case English name, set only when weekly
}

// CreateScheduledReport creates a new scheduled report within orgID.
func (s *Store) CreateScheduledReport(ctx context.Context, orgID uuid.UUID, p CreateScheduledReportParams) (*ScheduledReportRow, error) {
	var result *ScheduledReportRow
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		row, err := q.CreateScheduledReport(ctx, generated.CreateScheduledReportParams{
			OrgID:             orgID,
			Name:              p.Name,
			ScheduledTime:     p.ScheduledTime,
			Timezone:          p.Timezone,
			NextRunAt:         p.NextRunAt,
			SeverityThreshold: p.SeverityThreshold,
			WatchlistIds:      p.WatchlistIds,
			SendOnEmpty:       p.SendOnEmpty,
			AiSummary:         p.AiSummary,
			Status:            p.Status,
			Frequency:         p.Frequency,
			Weekday:           p.Weekday,
		})
		if err != nil {
			return fmt.Errorf("create scheduled report: %w", err)
		}
		result = &row
		return nil
	})
	return result, err
}

// GetScheduledReport returns the scheduled report with the given id within orgID,
// or nil if not found.
func (s *Store) GetScheduledReport(ctx context.Context, orgID, id uuid.UUID) (*ScheduledReportRow, error) {
	var result *ScheduledReportRow
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		row, err := q.GetScheduledReport(ctx, generated.GetScheduledReportParams{
			ID:    id,
			OrgID: orgID,
		})
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("get scheduled report: %w", err)
		}
		result = &row
		return nil
	})
	return result, err
}

// ListScheduledReports returns all non-deleted scheduled reports for orgID.
func (s *Store) ListScheduledReports(ctx context.Context, orgID uuid.UUID) ([]ScheduledReportRow, error) {
	var result []ScheduledReportRow
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		rows, err := q.ListScheduledReports(ctx, orgID)
		if err != nil {
			return fmt.Errorf("list scheduled reports: %w", err)
		}
		result = rows
		return nil
	})
	return result, err
}

// UpdateScheduledReport applies edit to a scheduled report and returns the report as it was
// before and after, or (nil, nil, nil) if none exists within orgID. The row stays locked
// from the read that edit receives until the write, so a concurrent edit or digest run is
// neither lost nor mixed with this one. edit changes the mutable fields in place, and sets
// NextRunAt when it changes the schedule. An error from edit is returned as it is and
// stores nothing. edit must not block: it runs inside the transaction.
func (s *Store) UpdateScheduledReport(ctx context.Context, orgID, id uuid.UUID, edit func(report *ScheduledReportRow) error) (before, after *ScheduledReportRow, err error) {
	err = s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		current, err := q.GetScheduledReportForUpdate(ctx, generated.GetScheduledReportForUpdateParams{
			ID:    id,
			OrgID: orgID,
		})
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("lock scheduled report: %w", err)
		}
		edited := current
		if err := edit(&edited); err != nil {
			return err
		}
		updated, err := q.UpdateScheduledReport(ctx, generated.UpdateScheduledReportParams{
			ID:                id,
			OrgID:             orgID,
			Name:              edited.Name,
			ScheduledTime:     edited.ScheduledTime,
			Timezone:          edited.Timezone,
			Frequency:         edited.Frequency,
			Weekday:           edited.Weekday,
			NextRunAt:         edited.NextRunAt,
			SeverityThreshold: edited.SeverityThreshold,
			WatchlistIds:      edited.WatchlistIds,
			SendOnEmpty:       edited.SendOnEmpty,
			AiSummary:         edited.AiSummary,
			Status:            edited.Status,
		})
		if err != nil {
			return fmt.Errorf("update scheduled report: %w", err)
		}
		before, after = &current, &updated
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return before, after, nil
}

// SoftDeleteScheduledReport marks a scheduled report as deleted.
func (s *Store) SoftDeleteScheduledReport(ctx context.Context, orgID, id uuid.UUID) error {
	return s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		return q.SoftDeleteScheduledReport(ctx, generated.SoftDeleteScheduledReportParams{
			ID:    id,
			OrgID: orgID,
		})
	})
}

// DigestRun is one claimed report's digest run. Its methods run in the
// transaction that holds the report's row lock, so the delivery rows and the
// report's advance commit together or not at all, and no other run can claim
// the report until then.
type DigestRun struct {
	Report ScheduledReportRow
	// OrgSuspended is true when a site admin has suspended the report's org. The org
	// row is share-locked for the run, so a suspend cannot commit while it runs.
	OrgSuspended bool
	tx           *sql.Tx
	q            *generated.Queries
}

// RunDueDigest claims the earliest due scheduled report that is not in skip and
// not held by another run, and calls fn with it in one bypass-RLS (worker
// context) transaction. The transaction commits if fn returns nil and rolls back
// otherwise, leaving the report due. Returns the claimed report, or nil when no
// report is due, together with fn's error.
func (s *Store) RunDueDigest(ctx context.Context, skip []uuid.UUID, fn func(*DigestRun) error) (*ScheduledReportRow, error) {
	// A nil array binds as NULL, and id <> ALL(NULL) matches no rows.
	if skip == nil {
		skip = []uuid.UUID{}
	}
	var claimed *ScheduledReportRow
	err := s.withBypassRawTx(ctx, func(tx *sql.Tx) error {
		q := s.q.WithTx(tx)
		report, err := q.ClaimDueReport(ctx, skip)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("claim due report: %w", err)
		}
		claimed = &report
		suspended, err := q.GetOrgSuspendedForShare(ctx, report.OrgID)
		if err != nil {
			return fmt.Errorf("check org suspended: %w", err)
		}
		return fn(&DigestRun{Report: report, OrgSuspended: suspended, tx: tx, q: q})
	})
	return claimed, err
}

// HasWatchlistItems reports whether the report's watchlists hold a live item in the
// report's org. When they hold none, because they are empty, deleted or another org's, no
// CVE can match the report.
func (r *DigestRun) HasWatchlistItems(ctx context.Context) (bool, error) {
	has, err := r.q.HasLiveWatchlistItems(ctx, generated.HasLiveWatchlistItemsParams{
		WatchlistIds: r.Report.WatchlistIds,
		OrgID:        r.Report.OrgID,
	})
	if err != nil {
		return false, fmt.Errorf("check watchlist items: %w", err)
	}
	return has, nil
}

// CVEs returns the CVEs for this digest; see Store.DigestCVEs. The org and the watchlists
// are the report's: q's are ignored. The statement runs under dsl.RuleQuerySettings and may
// take statementTimeoutMS. Both settings last until the run's transaction ends.
func (r *DigestRun) CVEs(ctx context.Context, q DigestQuery, statementTimeoutMS int) ([]DigestCVEsRow, error) {
	q.OrgID = r.Report.OrgID
	q.WatchlistIDs = r.Report.WatchlistIds
	if err := dsl.PrepareRuleQueryTx(ctx, r.tx); err != nil {
		return nil, fmt.Errorf("digest cves: %w", err)
	}
	if err := SetStatementTimeout(ctx, r.tx, statementTimeoutMS); err != nil {
		return nil, fmt.Errorf("digest cves: %w", err)
	}
	return digestCVEs(ctx, r.tx, q)
}

// Channels returns the non-deleted channels of the report's org bound to the report; see
// Store.ListActiveChannelsForDigest.
func (r *DigestRun) Channels(ctx context.Context) ([]generated.ListActiveChannelsForDigestRow, error) {
	return listActiveChannelsForDigest(ctx, r.q, r.Report.OrgID, r.Report.ID)
}

// InsertDelivery inserts the report's digest delivery for one channel.
func (r *DigestRun) InsertDelivery(ctx context.Context, channelID uuid.UUID, payload json.RawMessage) error {
	return insertDigestDelivery(ctx, r.q, r.Report.OrgID, r.Report.ID, channelID, payload)
}

// Advance updates last_run_at, next_run_at, and the sent CVE versions the next
// run's re-scan window must leave out.
func (r *DigestRun) Advance(ctx context.Context, lastRunAt, nextRunAt time.Time, sent []DigestSentCVE) error {
	sentJSON, err := marshalDigestSentCVEs(sent)
	if err != nil {
		return fmt.Errorf("advance report: %w", err)
	}
	return r.q.AdvanceReport(ctx, generated.AdvanceReportParams{
		ID:             r.Report.ID,
		LastRunAt:      sql.NullTime{Time: lastRunAt, Valid: true},
		NextRunAt:      nextRunAt,
		RescanSentCves: sentJSON,
	})
}

// GetAlertRuleName returns the name of an alert rule by ID.
// Returns "" if the rule does not exist. Uses bypass-RLS (worker context).
func (s *Store) GetAlertRuleName(ctx context.Context, ruleID uuid.UUID) (string, error) {
	var result string
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		name, err := q.GetAlertRuleName(ctx, ruleID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("get alert rule name: %w", err)
		}
		result = name
		return nil
	})
	return result, err
}

// GetScheduledReportName returns the name of a scheduled report by ID.
// Returns "" if the report does not exist. Uses bypass-RLS (worker context).
func (s *Store) GetScheduledReportName(ctx context.Context, reportID uuid.UUID) (string, error) {
	var result string
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		name, err := q.GetScheduledReportName(ctx, reportID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("get scheduled report name: %w", err)
		}
		result = name
		return nil
	})
	return result, err
}
