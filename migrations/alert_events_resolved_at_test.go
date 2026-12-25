// ABOUTME: Applies migration 000080 to alert events on real Postgres: down, up, a rerun and a partial apply.
// ABOUTME: Checks the time given to resolved events, the constraint that ties it to the state, and the partial index.
package migrations_test

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/scarson/cvert-ops/internal/testutil"
)

const (
	resolvedAtUp         = "000080_alert_events_resolved_at.up.sql"
	resolvedAtDown       = "000080_alert_events_resolved_at.down.sql"
	resolvedAtIndex      = "alert_events_resolved_at_idx"
	resolvedAtConstraint = "alert_events_resolved_at_matches_state"
)

// resolvedAtSchema reports which parts of the migration's schema exist and are usable.
type resolvedAtSchema struct{ Column, Constraint, Index bool }

func readResolvedAtSchema(t *testing.T, ctx context.Context, db *sql.DB) (s resolvedAtSchema) {
	t.Helper()
	if err := db.QueryRowContext(ctx, `SELECT
		EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'alert_events'::regclass AND attname = 'resolved_at' AND NOT attisdropped),
		EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'alert_events'::regclass AND conname = $1 AND convalidated),
		EXISTS (SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
		        WHERE i.indrelid = 'alert_events'::regclass AND c.relname = $2 AND i.indisvalid
		          AND pg_get_indexdef(i.indexrelid) LIKE '%(resolved_at) WHERE (resolved_at IS NOT NULL)')`,
		resolvedAtConstraint, resolvedAtIndex).Scan(&s.Column, &s.Constraint, &s.Index); err != nil {
		t.Fatalf("read schema: %v", err)
	}
	return s
}

func readResolvedAt(t *testing.T, ctx context.Context, db *sql.DB, id uuid.UUID) sql.NullTime {
	t.Helper()
	var at sql.NullTime
	if err := db.QueryRowContext(ctx, `SELECT resolved_at FROM alert_events WHERE id = $1`, id).Scan(&at); err != nil {
		t.Fatalf("read resolved_at: %v", err)
	}
	return at
}

// TestAlertEventsResolvedAtMigration runs the up file as a table owner that row-level security
// applies to, over an open and a resolved event, and after a run that stopped with the column
// added and the index invalid.
func TestAlertEventsResolvedAtMigration(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	db := tdb.DB()

	runMigrationFile(t, ctx, db, resolvedAtDown)
	if got := readResolvedAtSchema(t, ctx, db); got != (resolvedAtSchema{}) {
		t.Errorf("after down = %+v, want nothing left", got)
	}
	orgID, ruleID := createFanoutFixtureRule(t, ctx, tdb)
	open := insertFanoutFixtureEvent(t, ctx, db, orgID, ruleID, "CVE-2024-1", false)
	resolved := insertFanoutFixtureEvent(t, ctx, db, orgID, ruleID, "CVE-2024-2", false)
	if _, err := db.ExecContext(ctx, `UPDATE alert_events SET last_match_state = false, first_fired_at = first_fired_at - interval '2 years',
		last_fired_at = last_fired_at - interval '2 years' WHERE id = $1`, resolved); err != nil {
		t.Fatalf("resolve: %v", err)
	}

	first := firstMigrationStatement(t, resolvedAtUp)
	if !strings.Contains(first, "ADD COLUMN IF NOT EXISTS resolved_at") {
		t.Fatalf("first statement = %q, want the column", first)
	}
	if _, err := db.ExecContext(ctx, first); err != nil {
		t.Fatalf("run first statement: %v", err)
	}
	if _, err := db.ExecContext(ctx, `CREATE UNIQUE INDEX CONCURRENTLY `+resolvedAtIndex+` ON alert_events (org_id)`); err == nil {
		t.Fatal("unique index over two events of one org succeeded, want a duplicate-key failure")
	}

	// The role that runs the file is created there, and building an index needs this right.
	if _, err := db.ExecContext(ctx, `GRANT CREATE ON SCHEMA public TO PUBLIC`); err != nil {
		t.Fatalf("grant: %v", err)
	}
	before := time.Now().Add(-time.Minute)
	runMigrationFileAsTableOwner(t, ctx, db, resolvedAtUp, "alert_events")
	want := resolvedAtSchema{Column: true, Constraint: true, Index: true}
	if got := readResolvedAtSchema(t, ctx, db); got != want {
		t.Errorf("after up = %+v, want %+v", got, want)
	}
	if at := readResolvedAt(t, ctx, db, open); at.Valid {
		t.Errorf("open event: resolved_at = %v, want null", at.Time)
	}
	at := readResolvedAt(t, ctx, db, resolved)
	if !at.Valid || at.Time.Before(before) {
		t.Errorf("resolved event: resolved_at = %+v, want the migration's time", at)
	}

	for name, query := range map[string]string{
		"open event with a time":        `UPDATE alert_events SET resolved_at = now() WHERE last_match_state`,
		"resolved event without a time": `UPDATE alert_events SET resolved_at = NULL WHERE NOT last_match_state`,
	} {
		_, err := db.ExecContext(ctx, query)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != resolvedAtConstraint {
			t.Errorf("%s: err = %v, want SQLSTATE 23514 on %s", name, err, resolvedAtConstraint)
		}
	}

	runMigrationFile(t, ctx, db, resolvedAtUp)
	if got := readResolvedAtSchema(t, ctx, db); got != want {
		t.Errorf("after the rerun = %+v, want %+v", got, want)
	}
	if again := readResolvedAt(t, ctx, db, resolved); again != at {
		t.Errorf("after the rerun: resolved_at = %+v, want %+v unchanged", again, at)
	}
}
