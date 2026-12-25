// ABOUTME: Digest runner: claims due reports, queries matching CVEs, fans out to channels.
// ABOUTME: Runs in a goroutine beside the worker select loop, at most one per worker. All DB, no outbound HTTP.
package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime/debug"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/scarson/cvert-ops/internal/store"
)

// digestRescanWindow is how far behind the stored cursor each digest scan starts.
// date_modified_canonical is stamped by the merge worker's clock before its
// transaction commits, so a CVE can become visible after a digest's scan while
// carrying a timestamp earlier than the cursor that digest records. The window
// lets the next digest pick such CVEs up; the report's rescan_sent_cves keeps the
// versions already sent out of it (implementation-pitfalls.md NOTIFY-21).
const digestRescanWindow = 2 * time.Minute

// digestEmailCVECap is the most CVEs one digest email lists (PLAN.md §12.1).
const digestEmailCVECap = 25

// What a digest covers, the scope of its payload. A payload without one covers every CVE.
const (
	digestScopeAll             = "all"              // the report has no watchlists
	digestScopeWatchlists      = "watchlists"       // CVEs that match the report's watchlists
	digestScopeWatchlistsEmpty = "watchlists_empty" // the report's watchlists hold no item, so no CVE can match
)

// digestEmptyText is what a digest of scope says when it lists no CVE. It names no
// period, because a run after an outage covers more than one.
func digestEmptyText(scope string) string {
	if scope == digestScopeWatchlistsEmpty {
		return "This report's watchlists have no items, so no CVE can match."
	}
	return "No new or changed CVEs matched this report since its last run."
}

// digestEmptyNote is the line an email shows below digestEmptyText to say that the report
// is at work. It is empty when no CVE can match, since nothing is then being watched.
func digestEmptyNote(scope string) string {
	switch scope {
	case digestScopeWatchlistsEmpty:
		return ""
	case digestScopeWatchlists:
		return "Your watchlists are being monitored."
	default:
		return "CVErt Ops is running and will report changes when they appear."
	}
}

// digestDeletedText is the line a digest starts with when n of its report's watchlists were
// deleted, or "" when none was.
func digestDeletedText(n int) string {
	switch n {
	case 0:
		return ""
	case 1:
		return "1 watchlist of this report was deleted, so its digests no longer cover it."
	default:
		return fmt.Sprintf("%d watchlists of this report were deleted, so its digests no longer cover them.", n)
	}
}

// digestPayload is the payload of a digest delivery. Frequency is the report's, daily or
// weekly. Scope is one of the digestScope constants. DeletedWatchlists is the number of the
// report's watchlists that no longer exist. CVEs holds at most the
// digest query's row limit, highest severity first. TotalCount is the number of
// CVEs that matched, so a consumer can tell when CVEs holds only part of them.
type digestPayload struct {
	Frequency         string        `json:"frequency"`
	Scope             string        `json:"scope"`
	DeletedWatchlists int           `json:"deleted_watchlists"`
	TotalCount        int           `json:"total_count"`
	CVEs              []cveSnapshot `json:"cves"`
}

// severityRank maps severity strings to numeric rank for threshold expansion.
var severityRank = map[string]int{
	"critical": 4,
	"high":     3,
	"medium":   2,
	"low":      1,
}

// expandSeverityThreshold returns all severities at or above the given threshold.
// Returns nil if threshold is empty (all severities).
func expandSeverityThreshold(threshold string) []string {
	if threshold == "" {
		return nil
	}
	minRank, ok := severityRank[threshold]
	if !ok {
		return nil
	}
	var result []string
	for sev, rank := range severityRank {
		if rank >= minRank {
			result = append(result, sev)
		}
	}
	sort.Strings(result) // deterministic order for testing
	return result
}

// parseTimeOfDay parses "HH:MM" or "HH:MM:SS" and returns (hour, min, sec). It refuses a
// fraction of a second, which time.Parse accepts after the seconds: Postgres rounds a stored
// 23:59:59.9999999 to 24:00:00, a time that no run can be computed from.
func parseTimeOfDay(s string) (int, int, int, error) {
	t, err := time.Parse("15:04:05", s)
	if err != nil {
		t, err = time.Parse("15:04", s)
	}
	if err != nil || strings.ContainsAny(s, ".,") {
		return 0, 0, 0, fmt.Errorf("scheduled_time must be HH:MM or HH:MM:SS, got %q", s)
	}
	return t.Hour(), t.Minute(), t.Second(), nil
}

// digestReportsPerTick is the most reports one digest tick runs.
const digestReportsPerTick = 10

// startDigest runs runDigest in a goroutine that Start waits for, unless the worker's
// previous one is still running. A digest over a long period can take minutes, and the
// worker's loop must go on claiming deliveries meanwhile. The run gets ctx itself, so a
// shutdown cancels it.
func (w *Worker) startDigest(ctx context.Context) {
	if !w.digestRunning.CompareAndSwap(false, true) {
		w.log.Debug("digest run in progress; tick skipped")
		return
	}
	w.wg.Go(func() {
		defer w.digestRunning.Store(false)
		w.runDigest(ctx)
	})
}

// runDigest runs up to digestReportsPerTick due reports, each in its own
// transaction. More than one notify worker can be live (serve and worker both
// start one); a report another worker is running is skipped. A report whose run
// fails is rolled back, stays due, and is left out until its wait in digestRetries ends or
// it is changed. The failure is stored on the report, for its org to see.
// One that changed during its run is left for the next tick, as is one that the end of ctx
// cancels, which is no failure and ends the tick.
func (w *Worker) runDigest(ctx context.Context) {
	skip := w.digestRetries.waiting(time.Now())
	for range digestReportsPerTick {
		report, err := w.store.RunDueDigest(ctx, skip, func(run *store.DigestRun) error {
			return w.runDigestReport(ctx, run)
		})
		// ctx decides, not err: a cancelled run can also fail with SQLSTATE 57014, which a
		// statement timeout has too, or with sql.ErrTxDone.
		if ctx.Err() != nil {
			return
		}
		if report == nil {
			if err != nil {
				w.log.Error("claim due report", "err", err)
			}
			return
		}
		skip = append(skip, store.DigestSkip{ReportID: report.ID})
		if err != nil && !errors.Is(err, store.ErrDigestReportChanged) {
			wait := w.digestRetries.failed(report.ID, report.UpdatedAt, time.Now())
			w.log.Error("execute digest report", "report_id", report.ID, "org_id", report.OrgID, "retry_in", wait, "err", err)
			if err := w.store.RecordDigestFailure(ctx, report.OrgID, report.ID, report.UpdatedAt, digestFailureCause(err)); err != nil {
				w.log.Error("record digest failure", "report_id", report.ID, "org_id", report.OrgID, "err", err)
			}
			continue
		}
		delete(w.digestRetries, report.ID)
		if err != nil {
			w.log.Info("digest run dropped: its report changed meanwhile", "report_id", report.ID, "org_id", report.OrgID)
		}
	}
}

// errDigestNoNextRun reports that a run cannot advance its report.
var errDigestNoNextRun = errors.New("no next run can be computed from the report's schedule")

// digestFailureCause returns the store.DigestFailure constant for err, the error of a run.
func digestFailureCause(err error) string {
	var pgErr *pgconn.PgError
	switch {
	case errors.Is(err, errDigestNoNextRun):
		return store.DigestFailureSchedule
	case errors.As(err, &pgErr) && pgErr.Code == store.SQLStateQueryCanceled:
		return store.DigestFailureTimeout
	default:
		return store.DigestFailureInternal
	}
}

// runDigestReport is executeDigestReport with a panic returned as an error, so that one
// report cannot end the process, and end it again after each restart.
func (w *Worker) runDigestReport(ctx context.Context, run *store.DigestRun) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("panic: %v\n%s", p, debug.Stack())
		}
	}()
	return w.executeDigestReport(ctx, run)
}

// digestContent is what a run read for its digest before it claims its report.
type digestContent struct {
	scope             string // one of the digestScope constants
	deletedWatchlists int    // how many of the report's watchlists no longer exist
	cves              []store.DigestCVEsRow
	cursor            time.Time             // the report's next last_run_at
	sent              []store.DigestSentCVE // the versions the next run's scan leaves out
}

// executeDigestReport processes a single digest report:
// 1. Read what the digest holds (readDigest), which can take minutes and locks nothing
// 2. Claim the report, which fails if it changed meanwhile
// 3. List active channels for the report
// 4. Insert delivery row per channel
// 5. Advance last_run_at, next_run_at, and the sent versions in the re-scan window
// All steps run in run's transaction, so an error leaves no delivery rows and
// the report unadvanced.
func (w *Worker) executeDigestReport(ctx context.Context, run *store.DigestRun) error {
	var content digestContent
	if !run.OrgSuspended {
		var err error
		if content, err = w.readDigest(ctx, run); err != nil {
			return err
		}
	}
	if err := run.Claim(ctx); err != nil {
		return fmt.Errorf("claim digest report: %w", err)
	}
	report := run.Report

	// A suspended org's report is advanced past this run without sending, so the
	// first digest after unsuspend covers only the time since this run.
	if run.OrgSuspended {
		w.log.Info("digest skipped: organization suspended", "report_id", report.ID, "org_id", report.OrgID)
		return w.advanceReport(ctx, run, time.Now().UTC(), nil)
	}

	// Skip if no CVEs and send_on_empty is false.
	if len(content.cves) == 0 && !report.SendOnEmpty {
		// Still advance so we don't re-query the same window.
		return w.advanceReport(ctx, run, content.cursor, content.sent)
	}

	// Build the payload from the CVE rows. Every row carries the same total.
	snaps := make([]cveSnapshot, len(content.cves))
	for i, row := range content.cves {
		snaps[i] = store.NewCVESnapshot(row.CveID, row.Severity, row.CvssV3Score, row.CvssV4Score, row.EpssScore,
			row.DescriptionPrimary.String, row.ExploitAvailable, row.InCisaKev)
	}
	digest := digestPayload{
		Frequency:         report.Frequency,
		Scope:             content.scope,
		DeletedWatchlists: content.deletedWatchlists,
		CVEs:              snaps,
	}
	if len(content.cves) > 0 {
		digest.TotalCount = int(content.cves[0].TotalCount)
	}
	payload, err := json.Marshal(digest)
	if err != nil {
		return fmt.Errorf("marshal digest payload: %w", err)
	}

	// List active channels for this report (bypass-RLS — worker context).
	channels, err := run.Channels(ctx)
	if err != nil {
		return fmt.Errorf("list channels for digest: %w", err)
	}

	// Insert a delivery row per channel. A failed insert aborts the transaction,
	// so the whole run fails and is retried on the next tick.
	for _, ch := range channels {
		if err := run.InsertDelivery(ctx, ch.ID, payload); err != nil {
			return fmt.Errorf("insert digest delivery for channel %s: %w", ch.ID, err)
		}
	}

	return w.advanceReport(ctx, run, content.cursor, content.sent)
}

// readDigest reads what run's digest holds:
// 1. Compute since-time from COALESCE(last_run_at, created_at)
// 2. Expand severity threshold
// 3. Read what the report's watchlists cover, and how many were deleted
// 4. Query matching CVEs from digestRescanWindow before since, minus versions already sent;
// none if the report's watchlists hold no item
func (w *Worker) readDigest(ctx context.Context, run *store.DigestRun) (digestContent, error) {
	report := run.Report

	// Determine the "since" cutoff — new CVEs since last run or since creation.
	since := report.CreatedAt
	if report.LastRunAt.Valid {
		since = report.LastRunAt.Time
	}

	// A malformed list only costs repeats in this digest, so it must not stop the report.
	var sent []store.DigestSentCVE
	if err := json.Unmarshal(report.RescanSentCves, &sent); err != nil {
		w.log.Error("decode digest rescan_sent_cves", "report_id", report.ID, "err", err)
		sent = nil
	}

	// Expand severity threshold.
	var severities []string
	if report.SeverityThreshold.Valid {
		severities = expandSeverityThreshold(report.SeverityThreshold.String)
	}

	// The next run's cursor is read before the query, so a CVE stamped while this
	// run is in progress falls after it.
	cursor := time.Now().UTC()

	scope, err := w.digestScope(ctx, run)
	if err != nil {
		return digestContent{}, err
	}
	deleted, err := run.DeletedWatchlists(ctx)
	if err != nil {
		return digestContent{}, err
	}

	// Query matching CVEs.
	var cves []store.DigestCVEsRow
	if scope != digestScopeWatchlistsEmpty {
		cves, err = run.CVEs(ctx, store.DigestQuery{
			Since:      since.Add(-digestRescanWindow),
			Severities: severities,
			Sent:       sent,
		}, w.cfg.DigestStatementTimeoutMS)
		if err != nil {
			return digestContent{}, fmt.Errorf("query digest CVEs: %w", err)
		}
	}
	return digestContent{
		scope:             scope,
		deletedWatchlists: deleted,
		cves:              cves,
		cursor:            cursor,
		sent:              sentInRescanWindow(sent, cves, cursor),
	}, nil
}

// digestScope returns what run's digest covers. A report whose watchlists hold no item, or
// were all deleted, matches nothing: covering every CVE instead would tell the org about
// CVEs it did not ask for. A report set not to send empty digests then goes silent, so the
// log says why.
func (w *Worker) digestScope(ctx context.Context, run *store.DigestRun) (string, error) {
	report := run.Report
	if len(report.WatchlistIds) == 0 {
		return digestScopeAll, nil
	}
	hasItems, err := run.HasWatchlistItems(ctx)
	if err != nil {
		return "", err
	}
	if !hasItems {
		w.log.Warn("digest report's watchlists have no items, so no CVE can match", "report_id", report.ID, "org_id", report.OrgID)
		return digestScopeWatchlistsEmpty, nil
	}
	return digestScopeWatchlists, nil
}

// digestTemplateData builds the digest email's template data from a digest
// payload: the first digestEmailCVECap CVEs and the payload's total, marked
// truncated when the total exceeds the CVEs listed.
func digestTemplateData(p digestPayload, reportName, orgName, externalURL string) DigestTemplateData {
	summaries := snapshotsToCVESummaries(p.CVEs, externalURL)
	if len(summaries) > digestEmailCVECap {
		summaries = summaries[:digestEmailCVECap]
	}
	title := "Daily Digest"
	if p.Frequency == DigestWeekly {
		title = "Weekly Digest"
	}
	return DigestTemplateData{
		Title:       title,
		OrgName:     orgName,
		ReportName:  reportName,
		Date:        time.Now().UTC().Format("2006-01-02"),
		CVEs:        summaries,
		TotalCount:  p.TotalCount,
		Truncated:   p.TotalCount > len(summaries),
		DeletedText: digestDeletedText(p.DeletedWatchlists),
		EmptyText:   digestEmptyText(p.Scope),
		EmptyNote:   digestEmptyNote(p.Scope),
		ViewAllURL:  externalURL,
		CVErtOpsURL: externalURL,
	}
}

// sentInRescanWindow returns the sent CVE versions that the next run's scan, which
// starts digestRescanWindow before cursor, will reach again: those in previous
// (sent by earlier runs) and in cves (sent by this run).
func sentInRescanWindow(previous []store.DigestSentCVE, cves []store.DigestCVEsRow, cursor time.Time) []store.DigestSentCVE {
	floor := cursor.Add(-digestRescanWindow)
	var kept []store.DigestSentCVE
	for _, s := range previous {
		if s.DateModifiedCanonical.After(floor) {
			kept = append(kept, s)
		}
	}
	for _, row := range cves {
		if row.DateModifiedCanonical.After(floor) {
			kept = append(kept, store.DigestSentCVE{CVEID: row.CveID, DateModifiedCanonical: row.DateModifiedCanonical})
		}
	}
	return kept
}

// nextRunAfter returns report's first run after a digest run that ends at now. It is
// after the later of now and the report's next_run_at: reports are claimed by the
// database's clock, so a worker clock slightly behind it would otherwise give the slot
// that has just run. Slots missed since next_run_at are skipped.
func nextRunAfter(report store.ScheduledReportRow, now time.Time) (time.Time, error) {
	after := now
	if report.NextRunAt.After(after) {
		after = report.NextRunAt
	}
	return DigestSchedule{
		Frequency: report.Frequency,
		Weekday:   report.Weekday.String,
		TimeOfDay: report.ScheduledTime,
		Timezone:  report.Timezone,
	}.NextAfter(after)
}

// advanceReport sets last_run_at to cursor, records the sent CVE versions the next
// run must leave out, and sets next_run_at to the schedule's next run.
func (w *Worker) advanceReport(ctx context.Context, run *store.DigestRun, cursor time.Time, sent []store.DigestSentCVE) error {
	nextRun, err := nextRunAfter(run.Report, time.Now())
	if err != nil {
		return fmt.Errorf("%w: %w", errDigestNoNextRun, err)
	}
	return run.Advance(ctx, cursor, nextRun, sent)
}
