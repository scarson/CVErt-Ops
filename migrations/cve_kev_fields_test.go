// ABOUTME: Applies migration 000066 on real Postgres: down, up, up again (idempotency), then down.
// ABOUTME: Checks the three KEV columns on cves and that only the KEV feed cursor loses its catalog_version.
package migrations_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"maps"
	"testing"

	"github.com/scarson/cvert-ops/internal/feed/kev"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// kevColumn is one KEV column of cves as information_schema reports it.
type kevColumn struct {
	dataType string
	nullable string
	dflt     string
}

// readKEVColumns returns the KEV columns cves has, by name.
func readKEVColumns(t *testing.T, ctx context.Context, db *sql.DB) map[string]kevColumn {
	t.Helper()
	rows, err := db.QueryContext(ctx, `SELECT column_name, data_type, is_nullable, coalesce(column_default, '')
		FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = 'cves'
		  AND column_name IN ('kev_ransomware_use', 'kev_date_added', 'kev_due_date')`)
	if err != nil {
		t.Fatalf("read columns: %v", err)
	}
	defer rows.Close() //nolint:errcheck
	got := map[string]kevColumn{}
	for rows.Next() {
		var name string
		var c kevColumn
		if err := rows.Scan(&name, &c.dataType, &c.nullable, &c.dflt); err != nil {
			t.Fatalf("scan column: %v", err)
		}
		got[name] = c
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("columns: %v", err)
	}
	return got
}

// assertFeedCursor fails the test unless the feed's stored cursor equals want as jsonb.
func assertFeedCursor(t *testing.T, ctx context.Context, db *sql.DB, feed, want string) {
	t.Helper()
	var equal bool
	var got string
	err := db.QueryRowContext(ctx, `SELECT cursor_json = $2::jsonb, cursor_json::text
		FROM feed_sync_state WHERE feed_name = $1`, feed, want).Scan(&equal, &got)
	if err != nil {
		t.Fatalf("read %s cursor: %v", feed, err)
	}
	if !equal {
		t.Errorf("%s cursor = %s, want %s", feed, got, want)
	}
}

func TestCveKevFieldsMigration(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	db := tdb.DB()

	runMigrationFile(t, ctx, db, "000066_cve_kev_fields.down.sql")
	if cols := readKEVColumns(t, ctx, db); len(cols) != 0 {
		t.Fatalf("after down: columns %v remain, want none", cols)
	}

	// The KEV cursor is written by the adapter's own cursor type, so a change to
	// its JSON field names breaks this test instead of silently voiding the reset.
	// The other feed's cursor also holds a catalog_version key, so the test
	// shows the reset is limited to the KEV row.
	kevCursorJSON, err := json.Marshal(kev.Cursor{CatalogVersion: "2025.01.15", DateReleased: "2025-01-15"})
	if err != nil {
		t.Fatalf("marshal KEV cursor: %v", err)
	}
	kevCursor := string(kevCursorJSON)
	const nvdCursor = `{"catalog_version":"2025.01.15","last_modified":"2025-01-15T00:00:00Z"}`
	for feed, cursor := range map[string]string{"kev": kevCursor, "nvd": nvdCursor} {
		if _, err := db.ExecContext(ctx, `INSERT INTO feed_sync_state (feed_name, cursor_json)
			VALUES ($1, $2::jsonb)
			ON CONFLICT (feed_name) DO UPDATE SET cursor_json = EXCLUDED.cursor_json`, feed, cursor); err != nil {
			t.Fatalf("seed %s cursor: %v", feed, err)
		}
	}

	want := map[string]kevColumn{
		"kev_ransomware_use": {dataType: "boolean", nullable: "NO", dflt: "false"},
		"kev_date_added":     {dataType: "timestamp with time zone", nullable: "YES"},
		"kev_due_date":       {dataType: "timestamp with time zone", nullable: "YES"},
	}
	checkUp := func(stage string) {
		t.Helper()
		if got := readKEVColumns(t, ctx, db); !maps.Equal(got, want) {
			t.Errorf("%s: KEV columns = %+v, want %+v", stage, got, want)
		}
		assertFeedCursor(t, ctx, db, "kev", `{"date_released":"2025-01-15"}`)
		assertFeedCursor(t, ctx, db, "nvd", nvdCursor)

		// The adapter reads the reset cursor with an empty catalog version, which
		// never equals CISA's, so its next run emits every record.
		var stored []byte
		if err := db.QueryRowContext(ctx, `SELECT cursor_json FROM feed_sync_state WHERE feed_name = 'kev'`).Scan(&stored); err != nil {
			t.Fatalf("%s: read KEV cursor: %v", stage, err)
		}
		var cur kev.Cursor
		if err := json.Unmarshal(stored, &cur); err != nil {
			t.Fatalf("%s: decode KEV cursor %s: %v", stage, stored, err)
		}
		if cur.CatalogVersion != "" || cur.DateReleased != "2025-01-15" {
			t.Errorf("%s: decoded KEV cursor = %+v, want empty catalog version and date released 2025-01-15", stage, cur)
		}
	}

	runMigrationFile(t, ctx, db, "000066_cve_kev_fields.up.sql")
	checkUp("after up")

	// The up file is safe to run again, as a retried deploy would.
	runMigrationFile(t, ctx, db, "000066_cve_kev_fields.up.sql")
	checkUp("after second up")

	runMigrationFile(t, ctx, db, "000066_cve_kev_fields.down.sql")
	if cols := readKEVColumns(t, ctx, db); len(cols) != 0 {
		t.Errorf("after second down: columns %v remain, want none", cols)
	}
}
