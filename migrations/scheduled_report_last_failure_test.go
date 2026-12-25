// ABOUTME: Applies migration 000077 to scheduled reports on real Postgres, down then up.
// ABOUTME: Checks which pairs of failure time and cause the table accepts, and that the way down keeps the reports.
package migrations_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestScheduledReportLastFailureMigrationRoundTrip(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tdb := testutil.NewTestDB(t)
	org := tdb.MustCreateOrg(t, ctx, "ReportFailureMigrationOrg")
	report, err := tdb.CreateScheduledReport(ctx, org.ID, store.CreateScheduledReportParams{
		Name: "Failing", ScheduledTime: "08:00:00", Timezone: "UTC", NextRunAt: time.Now(), Status: "active",
	})
	if err != nil {
		t.Fatalf("CreateScheduledReport: %v", err)
	}

	requirePairs := func(when string) {
		t.Helper()
		for _, tc := range []struct {
			at, cause string
			refusedBy string
		}{
			{"now()", "'timeout'", ""},
			{"now()", "'schedule'", ""},
			{"now()", "'internal'", ""},
			{"NULL", "NULL", ""},
			{"now()", "'other'", "scheduled_reports_last_failure_cause_check"},
			{"now()", "NULL", "scheduled_reports_last_failure_check"},
			{"NULL", "'timeout'", "scheduled_reports_last_failure_check"},
		} {
			_, err := tdb.DB().ExecContext(ctx,
				`UPDATE scheduled_reports SET last_failure_at = `+tc.at+`, last_failure_cause = `+tc.cause+` WHERE id = $1`, report.ID)
			var pgErr *pgconn.PgError
			switch {
			case tc.refusedBy == "" && err != nil:
				t.Errorf("%s: last failure (%s, %s): %v, want it stored", when, tc.at, tc.cause, err)
			case tc.refusedBy != "" && (!errors.As(err, &pgErr) || pgErr.ConstraintName != tc.refusedBy):
				t.Errorf("%s: last failure (%s, %s): error %v, want it refused by %s", when, tc.at, tc.cause, err, tc.refusedBy)
			}
		}
	}
	requirePairs("as migrated")
	if _, err := tdb.DB().ExecContext(ctx,
		`UPDATE scheduled_reports SET last_failure_at = now(), last_failure_cause = 'timeout' WHERE id = $1`, report.ID); err != nil {
		t.Fatalf("record a failure: %v", err)
	}

	m := newMigrator(t, tdb)
	if err := m.Migrate(76); err != nil {
		t.Fatalf("migrate down to 000076: %v", err)
	}
	var columns, reports int
	if err := tdb.DB().QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM information_schema.columns
		 WHERE table_schema = current_schema() AND table_name = 'scheduled_reports' AND column_name LIKE 'last_failure%'),
		(SELECT count(*) FROM scheduled_reports)`).Scan(&columns, &reports); err != nil {
		t.Fatalf("read the table after down: %v", err)
	}
	if columns != 0 || reports != 1 {
		t.Errorf("after down: %d last_failure columns and %d reports, want none and 1", columns, reports)
	}

	if err := m.Migrate(77); err != nil {
		t.Fatalf("migrate up to 000077: %v", err)
	}
	requireSchemaVersion(t, ctx, tdb, 77)
	var clean bool
	if err := tdb.DB().QueryRowContext(ctx,
		`SELECT last_failure_at IS NULL AND last_failure_cause IS NULL FROM scheduled_reports`).Scan(&clean); err != nil {
		t.Fatalf("read the report after up: %v", err)
	}
	if !clean {
		t.Error("after up: the report has a last failure, want none")
	}
	requirePairs("after up")
}
