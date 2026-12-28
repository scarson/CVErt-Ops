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

	if err := m.Migrate(83); err != nil {
		t.Fatalf("migrate up to 000083 again: %v", err)
	}
	requireSchemaVersion(t, ctx, tdb, 83)
	if err := add(pkg+", version", "'package', 'npm', 'lodash', '4.17.20'"); err != nil {
		t.Errorf("add a version after the second up: %v", err)
	}
}
