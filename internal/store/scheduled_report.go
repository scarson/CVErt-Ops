// ABOUTME: Store methods for scheduled_reports digest configuration CRUD.
// ABOUTME: The digest runner (RunDueDigest, DigestRun, RecordDigestFailure) bypasses RLS; API ops use withOrgTx.
package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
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

// ErrDigestReportChanged is DigestRun.Claim's error when what the run read before the claim
// no longer holds: the report was changed, paused, deleted or run by another, or its org
// was unsuspended.
var ErrDigestReportChanged = errors.New("the scheduled report changed during its digest run")

// errDigestNotClaimed reports a write of a digest run that Claim did not precede.
var errDigestNotClaimed = errors.New("digest run writes before it claimed its report")

// DigestRun is one due report's digest run, in two transactions. What the digest holds is read
// in the first, which can take minutes. It is one snapshot, so the digest describes one state
// of the watchlists and the CVEs, and it locks no row, so a change of the report or of its org
// does not wait for it. Claim ends it and begins the second, which sees what was committed
// since. Claim locks both rows for the writes, so the delivery rows and the report's advance
// commit together or not at all. Another run passes over the report while it holds the digest
// run lock. One that starts between the two transactions costs only its reads: one of the two
// claims the report first, and the other's claim is refused.
type DigestRun struct {
	// Report is the report as read when the run started, and from Claim on the locked row.
	Report ScheduledReportRow
	// OrgSuspended is true when a site admin has suspended the report's org. From Claim on
	// the org row is share-locked, so a suspend cannot commit before the run ends.
	OrgSuspended bool
	claimed      bool
	st           *Store
	tx           *sql.Tx // the transaction in progress
	q            *generated.Queries
}

// DigestSkip is a report that RunDueDigest passes over. With UpdatedAt, it does so only while
// the report's updated_at is that: a report changed since then runs, but after every other
// due report.
type DigestSkip struct {
	ReportID  uuid.UUID
	UpdatedAt time.Time
}

// RunDueDigest calls fn with the earliest due scheduled report that skip does not pass over
// and that no other run works on, with RLS bypassed (worker context). The run's writes commit
// if fn returns nil and roll back otherwise, leaving the report due. Returns the report as
// read when the run started, or nil when none is due, together with fn's error.
func (s *Store) RunDueDigest(ctx context.Context, skip []DigestSkip, fn func(*DigestRun) error) (*ScheduledReportRow, error) {
	run := &DigestRun{st: s}
	if err := run.begin(ctx, &snapshotTxOptions); err != nil {
		return nil, err
	}
	defer func() { _ = run.tx.Rollback() }() // does nothing after the commit
	report, err := nextDigestReport(ctx, run.q, skip)
	if err != nil || report == nil {
		return nil, err
	}
	run.Report = *report
	run.OrgSuspended, err = run.q.GetOrgSuspended(ctx, report.OrgID)
	if err != nil {
		return report, fmt.Errorf("check org suspended: %w", err)
	}
	if err := fn(run); err != nil {
		return report, err
	}
	return report, run.tx.Commit()
}

// begin begins the run's next transaction, with opts as in Store.beginBypassTx.
func (r *DigestRun) begin(ctx context.Context, opts *sql.TxOptions) error {
	tx, err := r.st.beginBypassTx(ctx, opts)
	if err != nil {
		return err
	}
	r.tx, r.q = tx, r.st.q.WithTx(tx)
	return nil
}

// nextDigestReport returns the earliest due report that skip does not pass over and whose
// digest run lock it could take, or nil. A run that ended just before leaves its report as
// this read saw it at worst: Claim refuses it then.
func nextDigestReport(ctx context.Context, q *generated.Queries, skip []DigestSkip) (*ScheduledReportRow, error) {
	// Not nil: a nil array binds as NULL, and id <> ALL(NULL) matches no rows.
	params := generated.NextDueReportParams{SkipIds: []uuid.UUID{}, WaitingIds: []uuid.UUID{}, WaitingUpdatedAt: []time.Time{}}
	for _, s := range skip {
		if s.UpdatedAt.IsZero() {
			params.SkipIds = append(params.SkipIds, s.ReportID)
			continue
		}
		params.WaitingIds = append(params.WaitingIds, s.ReportID)
		params.WaitingUpdatedAt = append(params.WaitingUpdatedAt, s.UpdatedAt)
	}
	for {
		report, err := q.NextDueReport(ctx, params)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		if err != nil {
			return nil, fmt.Errorf("read next due report: %w", err)
		}
		locked, err := q.TryLockDigestRun(ctx, report.ID)
		if err != nil {
			return nil, fmt.Errorf("lock digest run: %w", err)
		}
		if locked {
			return &report, nil
		}
		params.SkipIds = append(params.SkipIds, report.ID)
	}
}

// The causes of a failed digest run that a report stores, for its org to read.
const (
	DigestFailureTimeout  = "timeout"  // a statement ran into its time limit
	DigestFailureSchedule = "schedule" // no next run can be computed from the report's schedule
	DigestFailureInternal = "internal" // anything else
)

// RecordDigestFailure stores on the org's report that its digest run failed just now, and
// cause, one of the DigestFailure constants. updatedAt is that of the report the run
// started from: nothing is stored when the report has changed since, or another worker ran
// it. The next run that succeeds clears both. Uses bypass-RLS (worker context).
func (s *Store) RecordDigestFailure(ctx context.Context, orgID, reportID uuid.UUID, updatedAt time.Time, cause string) error {
	return s.withBypassTx(ctx, func(q *generated.Queries) error {
		if err := q.RecordDigestFailure(ctx, generated.RecordDigestFailureParams{
			ID:        reportID,
			OrgID:     orgID,
			UpdatedAt: updatedAt,
			Cause:     cause,
		}); err != nil {
			return fmt.Errorf("record digest failure: %w", err)
		}
		return nil
	})
}

// Claim locks the report and its org for the rest of the run, and reads both again into
// Report and OrgSuspended. It returns ErrDigestReportChanged when the report is no longer
// due, or when a value that decides which CVEs the digest holds has changed since the run
// started: the run must then end without writing. The long statement timeout of CVEs ends
// with the transaction of the reads, since from here on others wait for the run. The reads'
// connection goes back to the pool first, so a run never holds two.
func (r *DigestRun) Claim(ctx context.Context) error {
	if err := r.tx.Commit(); err != nil {
		return fmt.Errorf("end digest reads: %w", err)
	}
	return r.claimAfterReads(ctx)
}

// claimAfterReads is Claim once the transaction of the reads has ended.
func (r *DigestRun) claimAfterReads(ctx context.Context) error {
	if err := r.begin(ctx, nil); err != nil {
		return err
	}
	// Whether the lock is free does not matter here: only the claim decides who writes.
	if _, err := r.q.TryLockDigestRun(ctx, r.Report.ID); err != nil {
		return fmt.Errorf("lock digest run: %w", err)
	}
	report, err := r.q.ClaimDueReport(ctx, r.Report.ID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrDigestReportChanged
	}
	if err != nil {
		return fmt.Errorf("claim due report: %w", err)
	}
	suspended, err := r.q.GetOrgSuspendedForShare(ctx, report.OrgID)
	if err != nil {
		return fmt.Errorf("check org suspended: %w", err)
	}
	// A run of a suspended org reads no CVEs, so it cannot go on once the org is not.
	if !sameDigestCVEs(&r.Report, &report) || (r.OrgSuspended && !suspended) {
		return ErrDigestReportChanged
	}
	r.Report, r.OrgSuspended, r.claimed = report, suspended, true
	return nil
}

// sameDigestCVEs reports whether a and b, two readings of one report, have the same values
// of every column that decides which CVEs its digest holds.
func sameDigestCVEs(a, b *ScheduledReportRow) bool {
	return a.LastRunAt.Valid == b.LastRunAt.Valid && a.LastRunAt.Time.Equal(b.LastRunAt.Time) &&
		a.SeverityThreshold == b.SeverityThreshold &&
		slices.Equal(a.WatchlistIds, b.WatchlistIds) &&
		bytes.Equal(a.RescanSentCves, b.RescanSentCves)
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

// DeletedWatchlists returns how many of the report's watchlists the report's org does not
// have any more.
func (r *DigestRun) DeletedWatchlists(ctx context.Context) (int, error) {
	n, err := r.q.CountDeletedWatchlists(ctx, generated.CountDeletedWatchlistsParams{
		WatchlistIds: r.Report.WatchlistIds,
		OrgID:        r.Report.OrgID,
	})
	if err != nil {
		return 0, fmt.Errorf("count deleted watchlists: %w", err)
	}
	return int(n), nil
}

// CVEs returns the CVEs for this digest; see Store.DigestCVEs. The org and the watchlists
// are the report's: q's are ignored. Each statement runs under dsl.RuleQuerySettings and may
// take statementTimeoutMS, until Claim.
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

// InsertDelivery inserts the claimed report's digest delivery for one channel.
func (r *DigestRun) InsertDelivery(ctx context.Context, channelID uuid.UUID, payload json.RawMessage) error {
	if !r.claimed {
		return errDigestNotClaimed
	}
	return insertDigestDelivery(ctx, r.q, r.Report.OrgID, r.Report.ID, channelID, payload)
}

// Advance updates last_run_at, next_run_at, and the sent CVE versions the next
// run's re-scan window must leave out, of the claimed report, and clears its last failure.
func (r *DigestRun) Advance(ctx context.Context, lastRunAt, nextRunAt time.Time, sent []DigestSentCVE) error {
	if !r.claimed {
		return errDigestNotClaimed
	}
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
