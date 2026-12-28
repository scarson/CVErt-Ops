// ABOUTME: Applies migration 000078, which creates invitation_mails, on real Postgres, down then up.
// ABOUTME: Checks the table's indexes, its row-level security and what the app's database role may do.
package migrations_test

import (
	"context"
	"testing"

	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestInvitationMailsMigrationRoundTrip(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tdb := testutil.NewTestDB(t)

	requireTable := func(when string) {
		t.Helper()
		var indexes int
		var protected, granted, updatable bool
		if err := tdb.DB().QueryRowContext(ctx, `SELECT
			(SELECT count(*) FROM pg_index WHERE indrelid = c.oid AND indisvalid),
			c.relrowsecurity AND c.relforcerowsecurity
				AND EXISTS (SELECT 1 FROM pg_policy WHERE polrelid = c.oid AND polname = 'org_isolation'),
			has_table_privilege('cvert_ops_app', c.oid, 'SELECT') AND has_table_privilege('cvert_ops_app', c.oid, 'INSERT')
				AND has_table_privilege('cvert_ops_app', c.oid, 'DELETE'),
			has_table_privilege('cvert_ops_app', c.oid, 'UPDATE')
			FROM pg_class c WHERE c.oid = 'invitation_mails'::regclass`).Scan(&indexes, &protected, &granted, &updatable); err != nil {
			t.Fatalf("%s: read the table: %v", when, err)
		}
		if indexes != 4 || !protected || !granted || updatable {
			t.Errorf("%s: %d valid indexes, row-level security %v, SELECT, INSERT and DELETE granted %v, UPDATE granted %v; want 4, true, true, false",
				when, indexes, protected, granted, updatable)
		}
	}
	requireTable("as migrated")

	m := newMigrator(t, tdb)
	if err := m.Migrate(77); err != nil {
		t.Fatalf("migrate down to 000077: %v", err)
	}
	requireSchemaVersion(t, ctx, tdb, 77)
	var left int
	if err := tdb.DB().QueryRowContext(ctx, `SELECT count(*) FROM pg_class WHERE relname LIKE 'invitation\_mails%'`).Scan(&left); err != nil {
		t.Fatalf("read the schema after down: %v", err)
	}
	if left != 0 {
		t.Errorf("after down: %d relations of invitation_mails left, want none", left)
	}

	if err := m.Migrate(78); err != nil {
		t.Fatalf("migrate up to 000078: %v", err)
	}
	requireSchemaVersion(t, ctx, tdb, 78)
	requireTable("after up")
}
