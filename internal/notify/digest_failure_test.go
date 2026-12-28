// ABOUTME: Integration tests for the last failure a digest run stores on its report, and for the run after a repair.
// ABOUTME: They cover each stored cause, the successful run that clears it, and the skipped runs that are no failure.
package notify_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func mustGetReport(t *testing.T, ctx context.Context, s *testutil.TestDB, orgID, id uuid.UUID) *store.ScheduledReportRow {
	t.Helper()
	report, err := s.GetScheduledReport(ctx, orgID, id)
	if err != nil || report == nil {
		t.Fatalf("GetScheduledReport = %v, %v, want the report", report, err)
	}
	return report
}

// TestWorker_Digest_RecordsFailure fails a report's run in one way after the other. The
// report must hold the time and the cause, and a run that succeeds must clear both.
func TestWorker_Digest_RecordsFailure(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "DigestRecordsFailureOrg")
	report := newBoundReport(t, ctx, s, org.ID, dueReportParams("Failing", true, packageWatchlist(t, ctx, s, org.ID, "widget")))
	exec := func(stmt string) {
		t.Helper()
		if _, err := s.DB().ExecContext(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	// holdPackages makes the digest's query wait until release is called.
	holdPackages := func() (release func()) {
		t.Helper()
		tx, err := s.DB().BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("begin: %v", err)
		}
		t.Cleanup(func() { _ = tx.Rollback() })
		if _, err := tx.ExecContext(ctx, `LOCK TABLE cve_affected_packages IN ACCESS EXCLUSIVE MODE`); err != nil {
			t.Fatalf("lock table: %v", err)
		}
		return func() { _ = tx.Rollback() }
	}

	cfg := digestWorkerConfig
	cfg.DigestStatementTimeoutMS = 200
	w := newTestWorker(s, nil, cfg)
	log := notify.CaptureLog(w)

	started := report.CreatedAt
	for i, tc := range []struct {
		cause string
		fail  func() (repair func())
	}{
		{"timeout", holdPackages},
		{"schedule", func() func() {
			exec(`UPDATE scheduled_reports SET timezone = 'No/Such_Zone'`)
			return func() { exec(`UPDATE scheduled_reports SET timezone = 'UTC'`) }
		}},
		{"internal", func() func() {
			exec(`ALTER TABLE report_channels RENAME TO report_channels_away`)
			return func() { exec(`ALTER TABLE report_channels_away RENAME TO report_channels`) }
		}},
	} {
		repair := tc.fail()
		notify.EndDigestRetryWaits(w)
		w.RunDigestOnce(ctx)
		repair()

		if n := strings.Count(log.String(), "execute digest report"); n != i+1 {
			t.Fatalf("%s: %d failed runs logged, want %d:\n%s", tc.cause, n, i+1, log.String())
		}
		got := mustGetReport(t, ctx, s, org.ID, report.ID)
		if !got.LastFailureAt.Valid || !got.LastFailureAt.Time.After(started) || got.LastFailureCause.String != tc.cause {
			t.Errorf("last failure = %v %v, want one after %v of cause %q", got.LastFailureAt, got.LastFailureCause, started, tc.cause)
		}
		if got.LastRunAt.Valid || !got.NextRunAt.Equal(report.NextRunAt) {
			t.Errorf("%s: last_run_at %v, next_run_at %v, want the report still due", tc.cause, got.LastRunAt, got.NextRunAt)
		}
		started = got.LastFailureAt.Time
	}

	notify.EndDigestRetryWaits(w)
	w.RunDigestOnce(ctx)
	got := mustGetReport(t, ctx, s, org.ID, report.ID)
	if !got.LastRunAt.Valid || len(digestPayloads(t, ctx, s.DB(), report.ID)) != 1 {
		t.Fatalf("the repaired report did not run; log:\n%s", log.String())
	}
	if got.LastFailureAt.Valid || got.LastFailureCause.Valid {
		t.Errorf("last failure after a successful run = %v %v, want none", got.LastFailureAt, got.LastFailureCause)
	}
}

// TestWorker_Digest_SkippedRunIsNoFailure ticks over due reports that send nothing: of a
// suspended org, without a live channel, and paused.
func TestWorker_Digest_SkippedRunIsNoFailure(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "DigestSkippedOrg")
	suspendedOrg := s.MustCreateOrg(t, ctx, "DigestSkippedSuspendedOrg")
	if _, err := s.DB().ExecContext(ctx, `UPDATE organizations SET suspended_at = now() WHERE id = $1`, suspendedOrg.ID); err != nil {
		t.Fatalf("suspend the org: %v", err)
	}

	suspended := newBoundReport(t, ctx, s, suspendedOrg.ID, dueReportParams("Suspended", true))
	channelDeleted := newBoundReport(t, ctx, s, org.ID, dueReportParams("ChannelDeleted", true))
	if _, err := s.DB().ExecContext(ctx, `UPDATE notification_channels SET deleted_at = now() WHERE org_id = $1`, org.ID); err != nil {
		t.Fatalf("delete the channel: %v", err)
	}
	paused := newBoundReport(t, ctx, s, org.ID, dueReportParams("Paused", true))
	if _, _, err := s.UpdateScheduledReport(ctx, org.ID, paused.ID, func(r *store.ScheduledReportRow) error {
		r.Status = "paused"
		return nil
	}); err != nil {
		t.Fatalf("pause the report: %v", err)
	}

	w := newTestWorker(s, nil, digestWorkerConfig)
	log := notify.CaptureLog(w)
	w.RunDigestOnce(ctx)

	for _, tc := range []struct {
		report  *store.ScheduledReportRow
		wantRun bool
	}{{suspended, true}, {channelDeleted, true}, {paused, false}} {
		got := mustGetReport(t, ctx, s, tc.report.OrgID, tc.report.ID)
		if got.LastRunAt.Valid != tc.wantRun {
			t.Errorf("%s: last_run_at = %v, want it set: %v", got.Name, got.LastRunAt, tc.wantRun)
		}
		if got.LastFailureAt.Valid || got.LastFailureCause.Valid {
			t.Errorf("%s: last failure = %v %v, want none", got.Name, got.LastFailureAt, got.LastFailureCause)
		}
	}
	if text := log.String(); strings.Contains(text, "level=ERROR") {
		t.Errorf("a skipped run logged an error:\n%s", text)
	}
}

// TestWorker_Digest_RepairedReportRunsAtNextTick fails a report until its next try is far
// away. A change of the report must end that wait.
func TestWorker_Digest_RepairedReportRunsAtNextTick(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "DigestRepairedOrg")
	p := dueReportParams("Repaired", true)
	p.Timezone = "No/Such_Zone" // the next run cannot be computed
	report := newBoundReport(t, ctx, s, org.ID, p)

	w := newTestWorker(s, nil, digestWorkerConfig)
	log := notify.CaptureLog(w)
	requireFailedRuns := func(want int) {
		t.Helper()
		w.RunDigestOnce(ctx)
		if n := strings.Count(log.String(), "execute digest report"); n != want {
			t.Fatalf("failed runs = %d, want %d:\n%s", n, want, log.String())
		}
	}
	setTimezone := func(timezone string) {
		t.Helper()
		if _, _, err := s.UpdateScheduledReport(ctx, org.ID, report.ID, func(r *store.ScheduledReportRow) error {
			r.Timezone = timezone
			return nil
		}); err != nil {
			t.Fatalf("change the timezone: %v", err)
		}
	}
	requireFailedRuns(1)
	requireFailedRuns(1) // it waits
	setTimezone("No/Such_Zone_Either")
	requireFailedRuns(2) // the change did not repair it
	requireFailedRuns(2) // it waits again
	setTimezone("UTC")
	requireFailedRuns(2)
	if n := len(digestPayloads(t, ctx, s.DB(), report.ID)); n != 1 {
		t.Errorf("digests at the tick after the repair = %d, want 1", n)
	}
	if got := mustGetReport(t, ctx, s, org.ID, report.ID); !got.NextRunAt.After(time.Now()) || got.LastFailureAt.Valid {
		t.Errorf("next_run_at %v, last failure %v, want a run to come and no failure", got.NextRunAt, got.LastFailureAt)
	}
}
