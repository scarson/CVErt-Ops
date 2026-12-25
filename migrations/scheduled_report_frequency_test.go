// ABOUTME: Applies migration 000076 to scheduled reports on real Postgres, down then up.
// ABOUTME: Checks that a weekly report becomes daily on the way down and that every report is daily on the way up.
package migrations_test

import (
	"context"
	"database/sql"
	"maps"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// readReportFrequencyConstraints returns the check constraints on scheduled_reports that
// migration 000076 adds, by name, with whether each is validated.
func readReportFrequencyConstraints(t *testing.T, ctx context.Context, db *sql.DB) map[string]bool {
	t.Helper()
	rows, err := db.QueryContext(ctx, `SELECT conname, convalidated FROM pg_constraint
		WHERE conrelid = 'scheduled_reports'::regclass AND contype = 'c'
		  AND (conname LIKE '%frequency%' OR conname LIKE '%weekday%')`)
	if err != nil {
		t.Fatalf("read constraints: %v", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	got := map[string]bool{}
	for rows.Next() {
		var name string
		var validated bool
		if err := rows.Scan(&name, &validated); err != nil {
			t.Fatalf("scan constraint: %v", err)
		}
		got[name] = validated
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate constraints: %v", err)
	}
	return got
}

func TestScheduledReportFrequencyMigrationRoundTrip(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tdb := testutil.NewTestDB(t)
	org := tdb.MustCreateOrg(t, ctx, "ReportFrequencyMigrationOrg")

	nextRun := time.Now().Add(6 * 24 * time.Hour).Truncate(time.Microsecond)
	schedules := map[string]struct{ frequency, weekday sql.NullString }{
		"DailyReport": {frequency: sql.NullString{String: "daily", Valid: true}},
		"WeeklyReport": {
			frequency: sql.NullString{String: "weekly", Valid: true},
			weekday:   sql.NullString{String: "monday", Valid: true},
		},
	}
	for name, schedule := range schedules {
		if _, err := tdb.CreateScheduledReport(ctx, org.ID, store.CreateScheduledReportParams{
			Name:          name,
			ScheduledTime: "08:00:00",
			Timezone:      "UTC",
			NextRunAt:     nextRun,
			Status:        "active",
			Frequency:     schedule.frequency,
			Weekday:       schedule.weekday,
		}); err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
	}

	wantConstraints := map[string]bool{
		"scheduled_reports_frequency_check":      true,
		"scheduled_reports_weekday_check":        true,
		"scheduled_reports_weekly_weekday_check": true,
	}
	if got := readReportFrequencyConstraints(t, ctx, tdb.DB()); !maps.Equal(got, wantConstraints) {
		t.Errorf("as migrated: constraints = %v, want %v", got, wantConstraints)
	}

	m := newMigrator(t, tdb)
	if err := m.Migrate(75); err != nil {
		t.Fatalf("migrate down to 000075: %v", err)
	}
	if got := readReportFrequencyConstraints(t, ctx, tdb.DB()); len(got) != 0 {
		t.Errorf("after down: constraints %v remain, want none", got)
	}
	var columns int
	if err := tdb.DB().QueryRowContext(ctx, `SELECT count(*) FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = 'scheduled_reports'
		  AND column_name IN ('frequency', 'weekday')`).Scan(&columns); err != nil {
		t.Fatalf("count columns: %v", err)
	}
	if columns != 0 {
		t.Errorf("after down: %d of the columns frequency and weekday remain, want none", columns)
	}

	if err := m.Migrate(76); err != nil {
		t.Fatalf("migrate up to 000076: %v", err)
	}
	requireSchemaVersion(t, ctx, tdb, 76)
	if got := readReportFrequencyConstraints(t, ctx, tdb.DB()); !maps.Equal(got, wantConstraints) {
		t.Errorf("after up: constraints = %v, want %v", got, wantConstraints)
	}
	// The store reads the columns of the latest schema.
	if err := m.Up(); err != nil {
		t.Fatalf("migrate up to the latest version: %v", err)
	}
	reports, err := tdb.ListScheduledReports(ctx, org.ID)
	if err != nil {
		t.Fatalf("ListScheduledReports: %v", err)
	}
	if len(reports) != len(schedules) {
		t.Fatalf("after up: %d reports, want %d", len(reports), len(schedules))
	}
	for _, r := range reports {
		if r.Frequency != "daily" || r.Weekday.Valid || !r.NextRunAt.Equal(nextRun) {
			t.Errorf("after up: %s has frequency %q, weekday %v, next run %v; want daily, null, %v",
				r.Name, r.Frequency, r.Weekday, r.NextRunAt, nextRun)
		}
	}
}
