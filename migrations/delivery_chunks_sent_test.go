// ABOUTME: Applies migration 000068 on real Postgres, down then up then up again then down.
// ABOUTME: Checks the chunk-progress columns on notification_deliveries and their two validated CHECK constraints.
package migrations_test

import (
	"context"
	"database/sql"
	"testing"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// chunkProgressColumn is one chunk-progress column as information_schema reports it.
type chunkProgressColumn struct {
	dataType     string
	nullable     string
	defaultValue string
}

// readChunkProgressColumns returns the chunk-progress columns notification_deliveries has, by name.
func readChunkProgressColumns(t *testing.T, ctx context.Context, db *sql.DB) map[string]chunkProgressColumn {
	t.Helper()
	rows, err := db.QueryContext(ctx, `SELECT column_name, data_type, is_nullable, coalesce(column_default, '')
		FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = 'notification_deliveries'
		  AND column_name IN ('chunks_sent', 'chunks_destination')`)
	if err != nil {
		t.Fatalf("read columns: %v", err)
	}
	defer rows.Close() //nolint:errcheck
	got := map[string]chunkProgressColumn{}
	for rows.Next() {
		var name string
		var c chunkProgressColumn
		if err := rows.Scan(&name, &c.dataType, &c.nullable, &c.defaultValue); err != nil {
			t.Fatalf("scan column: %v", err)
		}
		got[name] = c
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("columns: %v", err)
	}
	return got
}

// chunkProgressConstraint is one chunk-progress CHECK constraint as pg_constraint reports it.
type chunkProgressConstraint struct {
	definition string
	validated  bool
}

// readChunkProgressConstraints returns the chunk-progress CHECK constraints on
// notification_deliveries, by name.
func readChunkProgressConstraints(t *testing.T, ctx context.Context, db *sql.DB) map[string]chunkProgressConstraint {
	t.Helper()
	rows, err := db.QueryContext(ctx, `SELECT conname, pg_get_constraintdef(oid), convalidated
		FROM pg_constraint
		WHERE conrelid = 'notification_deliveries'::regclass AND contype = 'c'
		  AND conname IN ('notification_deliveries_chunks_sent_nonnegative',
		                  'notification_deliveries_chunks_sent_destination')`)
	if err != nil {
		t.Fatalf("read constraints: %v", err)
	}
	defer rows.Close() //nolint:errcheck
	got := map[string]chunkProgressConstraint{}
	for rows.Next() {
		var name string
		var c chunkProgressConstraint
		if err := rows.Scan(&name, &c.definition, &c.validated); err != nil {
			t.Fatalf("scan constraint: %v", err)
		}
		got[name] = c
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("constraints: %v", err)
	}
	return got
}

func assertChunkProgressSchemaAbsent(t *testing.T, ctx context.Context, db *sql.DB) {
	t.Helper()
	if cols := readChunkProgressColumns(t, ctx, db); len(cols) != 0 {
		t.Errorf("after down: columns %v remain, want none", cols)
	}
	if cons := readChunkProgressConstraints(t, ctx, db); len(cons) != 0 {
		t.Errorf("after down: constraints %v remain, want none", cons)
	}
}

func assertChunkProgressSchemaPresent(t *testing.T, ctx context.Context, db *sql.DB) {
	t.Helper()
	cols := readChunkProgressColumns(t, ctx, db)
	wantCols := map[string]chunkProgressColumn{
		"chunks_sent":        {dataType: "integer", nullable: "NO", defaultValue: "0"},
		"chunks_destination": {dataType: "text", nullable: "YES"},
	}
	for name, w := range wantCols {
		got, ok := cols[name]
		if !ok {
			t.Errorf("after up: column %s missing", name)
			continue
		}
		if got != w {
			t.Errorf("after up: column %s = %+v, want %+v", name, got, w)
		}
	}

	cons := readChunkProgressConstraints(t, ctx, db)
	wantCons := map[string]chunkProgressConstraint{
		"notification_deliveries_chunks_sent_nonnegative": {
			definition: "CHECK ((chunks_sent >= 0))", validated: true,
		},
		"notification_deliveries_chunks_sent_destination": {
			definition: "CHECK (((chunks_sent = 0) OR (chunks_destination IS NOT NULL)))", validated: true,
		},
	}
	for name, w := range wantCons {
		got, ok := cons[name]
		if !ok {
			t.Errorf("after up: constraint %s missing", name)
			continue
		}
		if got != w {
			t.Errorf("after up: constraint %s = %+v, want %+v", name, got, w)
		}
	}
}

func TestDeliveryChunksSentMigration(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	db := tdb.DB()

	runMigrationFile(t, ctx, db, "000068_delivery_chunks_sent.down.sql")
	assertChunkProgressSchemaAbsent(t, ctx, db)

	runMigrationFile(t, ctx, db, "000068_delivery_chunks_sent.up.sql")
	assertChunkProgressSchemaPresent(t, ctx, db)

	// The up file is safe to run again, as a retried deploy would.
	runMigrationFile(t, ctx, db, "000068_delivery_chunks_sent.up.sql")
	assertChunkProgressSchemaPresent(t, ctx, db)

	runMigrationFile(t, ctx, db, "000068_delivery_chunks_sent.down.sql")
	assertChunkProgressSchemaAbsent(t, ctx, db)
}
