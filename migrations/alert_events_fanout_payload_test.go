// ABOUTME: Applies migration 000074 to alert events on real Postgres: down, up, reruns and a partial apply.
// ABOUTME: Checks the fanout_payload column, its not-suppressed constraint and the valid partial pending index.
package migrations_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/golang-migrate/migrate/v4/database/multistmt"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
	"github.com/scarson/cvert-ops/migrations"
)

const (
	fanoutPayloadUp         = "000074_alert_events_fanout_payload.up.sql"
	fanoutPayloadDown       = "000074_alert_events_fanout_payload.down.sql"
	fanoutPendingIndex      = "alert_events_fanout_pending_idx"
	fanoutPayloadConstraint = "alert_events_fanout_payload_not_suppressed"
)

// fanoutPendingIndexState is the pending index as pg_index reports it.
type fanoutPendingIndexState struct {
	def    string
	unique bool
	valid  bool
}

// readFanoutPendingIndex returns the pending index's definition and flags.
// found is false when no index of that name exists on alert_events.
func readFanoutPendingIndex(t *testing.T, ctx context.Context, db *sql.DB) (idx fanoutPendingIndexState, found bool) {
	t.Helper()
	err := db.QueryRowContext(ctx, `SELECT pg_get_indexdef(i.indexrelid), i.indisunique, i.indisvalid
		FROM pg_index i
		JOIN pg_class c ON c.oid = i.indexrelid
		WHERE c.relname = $1 AND i.indrelid = 'alert_events'::regclass`, fanoutPendingIndex).Scan(&idx.def, &idx.unique, &idx.valid)
	if errors.Is(err, sql.ErrNoRows) {
		return fanoutPendingIndexState{}, false
	}
	if err != nil {
		t.Fatalf("read index: %v", err)
	}
	return idx, true
}

// assertFanoutPendingIndex checks the pending index exists, is valid and not
// unique, and has the key columns and predicate recovery's scan needs.
func assertFanoutPendingIndex(t *testing.T, ctx context.Context, db *sql.DB, when string) {
	t.Helper()
	idx, found := readFanoutPendingIndex(t, ctx, db)
	if !found {
		t.Fatalf("%s: %s missing", when, fanoutPendingIndex)
	}
	const wantPrefix = "CREATE INDEX " + fanoutPendingIndex + " ON "
	const wantSuffix = " USING btree (last_fired_at, id) WHERE ((fanout_payload IS NOT NULL) AND last_match_state)"
	if !strings.HasPrefix(idx.def, wantPrefix) || !strings.HasSuffix(idx.def, wantSuffix) || idx.unique || !idx.valid {
		t.Errorf("%s: index %q unique = %v, valid = %v; want %q...%q, not unique, valid",
			when, idx.def, idx.unique, idx.valid, wantPrefix, wantSuffix)
	}
}

// readFanoutPayloadColumn returns the column's type, nullability and whether it
// has a default. found is false when the column does not exist.
func readFanoutPayloadColumn(t *testing.T, ctx context.Context, db *sql.DB) (dataType, nullable string, defaulted, found bool) {
	t.Helper()
	err := db.QueryRowContext(ctx, `SELECT data_type, is_nullable, column_default IS NOT NULL
		FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = 'alert_events' AND column_name = 'fanout_payload'`).
		Scan(&dataType, &nullable, &defaulted)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", false, false
	}
	if err != nil {
		t.Fatalf("read column: %v", err)
	}
	return dataType, nullable, defaulted, true
}

// readFanoutPayloadConstraint returns whether the check constraint is validated.
// found is false when the constraint does not exist.
func readFanoutPayloadConstraint(t *testing.T, ctx context.Context, db *sql.DB) (validated, found bool) {
	t.Helper()
	err := db.QueryRowContext(ctx, `SELECT convalidated FROM pg_constraint
		WHERE conrelid = 'alert_events'::regclass AND conname = $1 AND contype = 'c'`, fanoutPayloadConstraint).Scan(&validated)
	if errors.Is(err, sql.ErrNoRows) {
		return false, false
	}
	if err != nil {
		t.Fatalf("read constraint: %v", err)
	}
	return validated, true
}

// assertFanoutPayloadSchema checks the column, the validated constraint and the index all exist.
func assertFanoutPayloadSchema(t *testing.T, ctx context.Context, db *sql.DB, when string) {
	t.Helper()
	dataType, nullable, defaulted, found := readFanoutPayloadColumn(t, ctx, db)
	if !found {
		t.Fatalf("%s: column fanout_payload missing", when)
	}
	if dataType != "jsonb" || nullable != "YES" || defaulted {
		t.Errorf("%s: column fanout_payload is %s, nullable %s, defaulted %v; want jsonb, nullable, no default",
			when, dataType, nullable, defaulted)
	}
	validated, found := readFanoutPayloadConstraint(t, ctx, db)
	if !found || !validated {
		t.Errorf("%s: constraint %s found = %v, validated = %v; want both true", when, fanoutPayloadConstraint, found, validated)
	}
	assertFanoutPendingIndex(t, ctx, db, when)
}

// assertFanoutPayloadSchemaAbsent checks the down file removed the column, the constraint and the index.
func assertFanoutPayloadSchemaAbsent(t *testing.T, ctx context.Context, db *sql.DB, when string) {
	t.Helper()
	if _, _, _, found := readFanoutPayloadColumn(t, ctx, db); found {
		t.Errorf("%s: column fanout_payload remains, want it dropped", when)
	}
	if _, found := readFanoutPayloadConstraint(t, ctx, db); found {
		t.Errorf("%s: constraint %s remains, want it dropped", when, fanoutPayloadConstraint)
	}
	if _, found := readFanoutPendingIndex(t, ctx, db); found {
		t.Errorf("%s: %s remains, want it dropped", when, fanoutPendingIndex)
	}
}

// createFanoutFixtureRule creates an org and an active rule for raw event inserts.
func createFanoutFixtureRule(t *testing.T, ctx context.Context, tdb *testutil.TestDB) (orgID, ruleID uuid.UUID) {
	t.Helper()
	org, err := tdb.CreateOrg(ctx, "Fanout Payload Migration Org")
	if err != nil {
		t.Fatalf("create org: %v", err)
	}
	rule, err := tdb.CreateAlertRule(ctx, org.ID, store.CreateAlertRuleParams{
		Name: "r", Logic: "and", Conditions: json.RawMessage(`[{"field":"severity","operator":"eq","value":"high"}]`), Status: "active",
	})
	if err != nil {
		t.Fatalf("create rule: %v", err)
	}
	return org.ID, rule.ID
}

// insertFanoutFixtureEvent inserts an event with raw SQL, which works while the
// fanout_payload column is absent. It returns the event's ID.
func insertFanoutFixtureEvent(t *testing.T, ctx context.Context, db *sql.DB, orgID, ruleID uuid.UUID, cveID string, suppressed bool) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := db.QueryRowContext(ctx, `INSERT INTO alert_events (org_id, rule_id, cve_id, material_hash, suppress_delivery, feed_seq)
		VALUES ($1, $2, $3, 'h', $4, nextval('alert_event_feed_seq')) RETURNING id`, orgID, ruleID, cveID, suppressed).Scan(&id); err != nil {
		t.Fatalf("insert event %s: %v", cveID, err)
	}
	return id
}

// firstMigrationStatement returns the first statement of a migration file, split
// by golang-migrate's parser, as the migrate command splits it.
func firstMigrationStatement(t *testing.T, name string) string {
	t.Helper()
	script, err := migrations.FS.ReadFile(name)
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	var first string
	parseErr := multistmt.Parse(bytes.NewReader(script), []byte(";"), 1<<20, func(stmt []byte) bool {
		if len(bytes.TrimSpace(stmt)) == 0 {
			return true
		}
		first = string(stmt)
		return false
	})
	if parseErr != nil && !errors.Is(parseErr, io.EOF) {
		t.Fatalf("parse %s: %v", name, parseErr)
	}
	return first
}

func TestAlertEventsFanoutPayloadMigration(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	db := tdb.DB()

	runMigrationFile(t, ctx, db, fanoutPayloadDown)
	assertFanoutPayloadSchemaAbsent(t, ctx, db, "after down")

	orgID, ruleID := createFanoutFixtureRule(t, ctx, tdb)
	deliverable := insertFanoutFixtureEvent(t, ctx, db, orgID, ruleID, "CVE-2024-1", false)
	suppressed := insertFanoutFixtureEvent(t, ctx, db, orgID, ruleID, "CVE-2024-2", true)

	runMigrationFile(t, ctx, db, fanoutPayloadUp)

	var withPayload int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM alert_events
		WHERE org_id = $1 AND fanout_payload IS NOT NULL`, orgID).Scan(&withPayload); err != nil {
		t.Fatalf("count payloads: %v", err)
	}
	if withPayload != 0 {
		t.Errorf("after up: %d existing events have a payload, want 0 (existing rows get null)", withPayload)
	}
	assertFanoutPayloadSchema(t, ctx, db, "after up")

	const setPayload = `UPDATE alert_events SET fanout_payload = '{"cve_id":"x"}'::jsonb WHERE id = $1`
	_, err := db.ExecContext(ctx, setPayload, suppressed)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != fanoutPayloadConstraint {
		t.Errorf("payload on a suppressed event: err = %v, want SQLSTATE 23514 on %s", err, fanoutPayloadConstraint)
	}

	res, err := db.ExecContext(ctx, setPayload, deliverable)
	if err != nil {
		t.Fatalf("payload on a deliverable event: %v", err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		t.Errorf("payload on a deliverable event: rows = %d (err %v), want 1", n, err)
	}
}

func TestAlertEventsFanoutPayloadMigration_DownUpAndRerun(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	db := tdb.DB()

	runMigrationFile(t, ctx, db, fanoutPayloadDown)
	assertFanoutPayloadSchemaAbsent(t, ctx, db, "after first down")
	runMigrationFile(t, ctx, db, fanoutPayloadUp)
	assertFanoutPayloadSchema(t, ctx, db, "after first up")

	// A retried deploy runs the up file again over a complete schema.
	runMigrationFile(t, ctx, db, fanoutPayloadUp)
	assertFanoutPayloadSchema(t, ctx, db, "after rerun of up")

	runMigrationFile(t, ctx, db, fanoutPayloadDown)
	assertFanoutPayloadSchemaAbsent(t, ctx, db, "after second down")
	runMigrationFile(t, ctx, db, fanoutPayloadUp)
	assertFanoutPayloadSchema(t, ctx, db, "after second up")
}

func TestAlertEventsFanoutPayloadMigration_ReplacesInvalidIndex(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	db := tdb.DB()

	runMigrationFile(t, ctx, db, fanoutPayloadDown)

	// A partly applied up file: the column exists, the index build failed.
	first := firstMigrationStatement(t, fanoutPayloadUp)
	if !strings.Contains(first, "ADD COLUMN IF NOT EXISTS fanout_payload") {
		t.Fatalf("first statement of %s = %q, want the column", fanoutPayloadUp, first)
	}
	if _, err := db.ExecContext(ctx, first); err != nil {
		t.Fatalf("run first statement: %v", err)
	}

	orgID, ruleID := createFanoutFixtureRule(t, ctx, tdb)
	insertFanoutFixtureEvent(t, ctx, db, orgID, ruleID, "CVE-2024-1", false)
	insertFanoutFixtureEvent(t, ctx, db, orgID, ruleID, "CVE-2024-2", false)

	// A failed concurrent build leaves an invalid index under the name.
	if _, err := db.ExecContext(ctx, `CREATE UNIQUE INDEX CONCURRENTLY `+fanoutPendingIndex+` ON alert_events (org_id)`); err == nil {
		t.Fatal("unique index over two events of one org succeeded, want a duplicate-key failure")
	}
	idx, found := readFanoutPendingIndex(t, ctx, db)
	if !found || idx.valid || !idx.unique {
		t.Fatalf("after the failed build: found = %v, valid = %v, unique = %v; want an invalid unique index left behind",
			found, idx.valid, idx.unique)
	}

	runMigrationFile(t, ctx, db, fanoutPayloadUp)
	assertFanoutPayloadSchema(t, ctx, db, "after up over the invalid index")
}
