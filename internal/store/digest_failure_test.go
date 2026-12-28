// ABOUTME: Integration tests for the last failure stored on a scheduled report, and for passing over a report until it changes.
// ABOUTME: A failure belongs to the version of the report that failed, and a successful run clears it.
package store_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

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

// renameReport changes a report as a PATCH does.
func renameReport(t *testing.T, ctx context.Context, s *testutil.TestDB, orgID, id uuid.UUID) {
	t.Helper()
	if _, updated, err := s.UpdateScheduledReport(ctx, orgID, id, func(r *store.ScheduledReportRow) error {
		r.Name = uuid.NewString()
		return nil
	}); err != nil || updated == nil {
		t.Fatalf("UpdateScheduledReport = %v, %v", updated, err)
	}
}

func TestRecordDigestFailure(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "DigestFailureOrg")
	otherOrg := s.MustCreateOrg(t, ctx, "DigestFailureOtherOrg")
	failed := mustCreateDueScheduledReport(t, s, ctx, org.ID, "Failed")
	bystander := mustCreateDueScheduledReport(t, s, ctx, org.ID, "Bystander")

	record := func(orgID uuid.UUID, updatedAt time.Time, cause string) *store.ScheduledReportRow {
		t.Helper()
		if err := s.AppStore.RecordDigestFailure(ctx, orgID, failed.ID, updatedAt, cause); err != nil {
			t.Fatalf("RecordDigestFailure: %v", err)
		}
		return mustGetReport(t, ctx, s, org.ID, failed.ID)
	}

	if got := record(otherOrg.ID, failed.UpdatedAt, store.DigestFailureTimeout); got.LastFailureAt.Valid {
		t.Errorf("another org's ID recorded a failure: %v", got.LastFailureAt.Time)
	}
	got := record(org.ID, failed.UpdatedAt, store.DigestFailureTimeout)
	if !got.LastFailureAt.Valid || got.LastFailureAt.Time.Before(failed.CreatedAt) || got.LastFailureCause.String != store.DigestFailureTimeout {
		t.Errorf("last failure = %v %v, want the present time and %q", got.LastFailureAt, got.LastFailureCause, store.DigestFailureTimeout)
	}
	if !got.UpdatedAt.Equal(failed.UpdatedAt) || !got.NextRunAt.Equal(failed.NextRunAt) {
		t.Errorf("updated_at %v and next_run_at %v changed, want %v and %v", got.UpdatedAt, got.NextRunAt, failed.UpdatedAt, failed.NextRunAt)
	}
	first := got.LastFailureAt.Time
	got = record(org.ID, failed.UpdatedAt, store.DigestFailureInternal)
	if !got.LastFailureAt.Time.After(first) || got.LastFailureCause.String != store.DigestFailureInternal {
		t.Errorf("last failure after another = %v %v, want a later one of cause %q", got.LastFailureAt, got.LastFailureCause, store.DigestFailureInternal)
	}

	// A PATCH keeps the failure, and one of the earlier version is not recorded after it.
	renameReport(t, ctx, s, org.ID, failed.ID)
	second := got.LastFailureAt.Time
	got = record(org.ID, failed.UpdatedAt, store.DigestFailureTimeout)
	if !got.LastFailureAt.Time.Equal(second) || got.LastFailureCause.String != store.DigestFailureInternal {
		t.Errorf("last failure after a PATCH = %v %v, want still %v %q", got.LastFailureAt, got.LastFailureCause, second, store.DigestFailureInternal)
	}
	if got := mustGetReport(t, ctx, s, org.ID, bystander.ID); got.LastFailureAt.Valid || got.LastFailureCause.Valid {
		t.Errorf("another report has the last failure %v %v, want none", got.LastFailureAt, got.LastFailureCause)
	}

	if _, err := s.AppStore.RunDueDigest(ctx, []store.DigestSkip{{ReportID: bystander.ID}}, func(run *store.DigestRun) error {
		if err := run.Claim(ctx); err != nil {
			return err
		}
		return run.Advance(ctx, time.Now(), time.Now().Add(time.Hour), nil)
	}); err != nil {
		t.Fatalf("RunDueDigest: %v", err)
	}
	if got := mustGetReport(t, ctx, s, org.ID, failed.ID); got.LastFailureAt.Valid || got.LastFailureCause.Valid {
		t.Errorf("last failure after a successful run = %v %v, want none", got.LastFailureAt, got.LastFailureCause)
	}
}

// TestRunDueDigest_SkipsVersion passes over reports as they were when their run failed. One
// that was changed since runs, but after every other due report.
func TestRunDueDigest_SkipsVersion(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "DigestSkipOrg")
	unchanged := mustCreateDueScheduledReport(t, s, ctx, org.ID, "Unchanged")
	changed := mustCreateDueScheduledReport(t, s, ctx, org.ID, "Changed")
	changedThenRun := mustCreateDueScheduledReport(t, s, ctx, org.ID, "ChangedThenRun")
	other := mustCreateDueScheduledReport(t, s, ctx, org.ID, "Other")
	if _, err := s.DB().ExecContext(ctx, `UPDATE scheduled_reports SET next_run_at = now() - interval '1 minute' WHERE id = $1`, other.ID); err != nil {
		t.Fatalf("make the other report due last: %v", err)
	}

	skip := []store.DigestSkip{
		{ReportID: unchanged.ID, UpdatedAt: unchanged.UpdatedAt},
		{ReportID: changed.ID, UpdatedAt: changed.UpdatedAt},
		{ReportID: changedThenRun.ID, UpdatedAt: changedThenRun.UpdatedAt},
		{ReportID: changedThenRun.ID},
	}
	renameReport(t, ctx, s, org.ID, changed.ID)
	renameReport(t, ctx, s, org.ID, changedThenRun.ID)

	var ran []uuid.UUID
	for len(ran) < 4 {
		report, err := s.AppStore.RunDueDigest(ctx, skip, func(*store.DigestRun) error { return nil })
		if err != nil {
			t.Fatalf("RunDueDigest: %v", err)
		}
		if report == nil {
			break
		}
		ran = append(ran, report.ID)
		skip = append(skip, store.DigestSkip{ReportID: report.ID})
	}
	if want := []uuid.UUID{other.ID, changed.ID}; !slices.Equal(ran, want) {
		t.Errorf("reports run = %v, want %v: the other one, then the changed one", ran, want)
	}
}

// TestDigestRun_DeletedWatchlists counts the report's watchlists that the org no longer has.
func TestDigestRun_DeletedWatchlists(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "DigestDeletedListsOrg")
	otherOrg := s.MustCreateOrg(t, ctx, "DigestDeletedListsOtherOrg")
	live := mustCreateWatchlist(t, s, ctx, org.ID, "Live")
	deleted := mustCreateWatchlist(t, s, ctx, org.ID, "Deleted")
	if err := s.DeleteWatchlist(ctx, org.ID, deleted.ID); err != nil {
		t.Fatalf("DeleteWatchlist: %v", err)
	}
	foreign := mustCreateWatchlist(t, s, ctx, otherOrg.ID, "Foreign")

	for _, tc := range []struct {
		name  string
		lists []uuid.UUID
		want  int
	}{
		{"none", nil, 0},
		{"live", []uuid.UUID{live.ID}, 0},
		{"live and deleted", []uuid.UUID{live.ID, deleted.ID}, 1},
		{"all but one gone", []uuid.UUID{deleted.ID, live.ID, foreign.ID}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := mustCreateDueScheduledReport(t, s, ctx, org.ID, tc.name)
			if _, _, err := s.UpdateScheduledReport(ctx, org.ID, report.ID, func(r *store.ScheduledReportRow) error {
				r.WatchlistIds = tc.lists
				return nil
			}); err != nil {
				t.Fatalf("UpdateScheduledReport: %v", err)
			}
			ran, err := s.AppStore.RunDueDigest(ctx, nil, func(run *store.DigestRun) error {
				got, err := run.DeletedWatchlists(ctx)
				if err != nil {
					return err
				}
				if got != tc.want {
					t.Errorf("DeletedWatchlists = %d, want %d", got, tc.want)
				}
				return nil
			})
			if err != nil || ran == nil || ran.ID != report.ID {
				t.Fatalf("RunDueDigest = %v, %v, want report %v", ran, err, report.ID)
			}
			if err := s.SoftDeleteScheduledReport(ctx, org.ID, report.ID); err != nil { // out of the next case's way
				t.Fatalf("SoftDeleteScheduledReport: %v", err)
			}
		})
	}
}
