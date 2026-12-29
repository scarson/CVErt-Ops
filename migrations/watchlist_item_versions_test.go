// ABOUTME: Applies migration 000083 down and up again on a database holding watchlist items with and without a version,
// ABOUTME: checking that the down keeps the items without one and that each index refuses the duplicates it should.
package migrations_test

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestWatchlistItemVersionsMigrationRoundTrip(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tdb := testutil.NewTestDB(t)
	orgID := tdb.MustCreateOrg(t, ctx, "ItemVersions").ID
	list := uuid.New()
	if _, err := tdb.DB().ExecContext(ctx, `INSERT INTO watchlists (id, org_id, name) VALUES ($1, $2, 'list')`, list, orgID); err != nil {
		t.Fatalf("insert watchlist: %v", err)
	}
	add := func(columns, values string) error {
		_, err := tdb.DB().ExecContext(ctx, `INSERT INTO watchlist_items (watchlist_id, org_id, `+columns+`)
			VALUES ($1, $2, `+values+`)`, list, orgID)
		return err
	}
	const pkg = "item_type, ecosystem, package_name"
	for _, values := range []string{"'package', 'npm', 'lodash', '4.17.20'", "'package', 'npm', 'lodash', '4.17.21'", "'package', 'npm', 'lodash', NULL"} {
		if err := add(pkg+", version", values); err != nil {
			t.Fatalf("add %s: %v", values, err)
		}
	}
	for _, values := range []string{"'package', 'npm', 'lodash', '4.17.20'", "'package', 'npm', 'lodash', NULL"} {
		if err := add(pkg+", version", values); !store.IsUniqueViolation(err) {
			t.Errorf("add %s again: %v, want a unique violation", values, err)
		}
	}
	if err := add("item_type, cve_id, version", "'cve', 'CVE-2026-1000', '1.0'"); err == nil {
		t.Error("a CVE item with a version was stored")
	}
	if err := add(pkg+", version", "'package', 'npm', 'other', ''"); err == nil {
		t.Error("an item with an empty version was stored")
	}

	m := newMigrator(t, tdb)
	if err := m.Migrate(82); err != nil {
		t.Fatalf("migrate down to 000082: %v", err)
	}
	requireSchemaVersion(t, ctx, tdb, 82)
	var items int
	if err := tdb.DB().QueryRowContext(ctx, `SELECT count(*) FROM watchlist_items`).Scan(&items); err != nil {
		t.Fatalf("count items: %v", err)
	}
	if items != 1 {
		t.Errorf("items after down = %d, want 1, the one without a version", items)
	}
	if err := add(pkg, "'package', 'npm', 'lodash'"); !store.IsUniqueViolation(err) {
		t.Errorf("add the package again at 000082: %v, want a unique violation", err)
	}

	// A run that was interrupted while it built the index leaves the column, the constraint and
	// an invalid index.
	for _, stmt := range []string{
		`ALTER TABLE watchlist_items ADD COLUMN version text`,
		`ALTER TABLE watchlist_items ADD CONSTRAINT wi_version_package CHECK (version IS NULL OR item_type = 'package')`,
		`CREATE INDEX watchlist_items_pkg_version_uq ON watchlist_items (watchlist_id, ecosystem, package_name, version)`,
		`UPDATE pg_index SET indisvalid = false, indisready = false WHERE indexrelid = 'watchlist_items_pkg_version_uq'::regclass`,
	} {
		if _, err := tdb.DB().ExecContext(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	if err := m.Migrate(83); err != nil {
		t.Fatalf("migrate up to 000083 again: %v", err)
	}
	requireSchemaVersion(t, ctx, tdb, 83)
	if err := add(pkg+", version", "'package', 'npm', 'lodash', '4.17.20'"); err != nil {
		t.Errorf("add a version after the second up: %v", err)
	}
	if err := add(pkg+", version", "'package', 'npm', 'lodash', '4.17.20'"); !store.IsUniqueViolation(err) {
		t.Errorf("add the version again after the second up: %v, want a unique violation", err)
	}
}

// TestWatchlistItemVersionsDown_TableOwner runs the down migration as an owner of the table who
// is subject to row-level security. An item with a version must not stay as one without.
func TestWatchlistItemVersionsDown_TableOwner(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tdb := testutil.NewTestDB(t)
	orgID := tdb.MustCreateOrg(t, ctx, "ItemVersionsOwner").ID
	list := uuid.New()
	if _, err := tdb.DB().ExecContext(ctx, `INSERT INTO watchlists (id, org_id, name) VALUES ($1, $2, 'list')`, list, orgID); err != nil {
		t.Fatalf("insert watchlist: %v", err)
	}
	if _, err := tdb.DB().ExecContext(ctx, `INSERT INTO watchlist_items (watchlist_id, org_id, item_type, ecosystem, package_name, version)
		VALUES ($1, $2, 'package', 'npm', 'lodash', '4.17.20'), ($1, $2, 'package', 'npm', 'lodash', '4.17.21'), ($1, $2, 'package', 'npm', 'react', NULL)`, list, orgID); err != nil {
		t.Fatalf("insert items: %v", err)
	}
	// The table owner builds the index in the schema.
	if _, err := tdb.DB().ExecContext(ctx, `GRANT CREATE ON SCHEMA public TO PUBLIC`); err != nil {
		t.Fatalf("grant create: %v", err)
	}
	runMigrationFileAsTableOwner(t, ctx, tdb.DB(), "000083_watchlist_item_versions.down.sql", "watchlist_items")
	var names string
	if err := tdb.DB().QueryRowContext(ctx, `SELECT string_agg(package_name, ',') FROM watchlist_items`).Scan(&names); err != nil {
		t.Fatalf("read items: %v", err)
	}
	if names != "react" {
		t.Errorf("items after down = %q, want react alone", names)
	}
}
