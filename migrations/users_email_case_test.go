// ABOUTME: Applies migration 000075 on real Postgres, down then up, and against accounts whose emails collide ignoring case.
// ABOUTME: Checks the unique index each direction leaves, and that a collision stops the migration and changes no account.
package migrations_test

import (
	"context"
	"database/sql"
	"maps"
	"strings"
	"testing"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// readUserEmailIndexes returns the unique indexes on users whose definition
// names the email column, by name, with " (invalid)" appended to the definition
// of one Postgres marks invalid. The schema name is left out of each definition.
func readUserEmailIndexes(t *testing.T, ctx context.Context, db *sql.DB) map[string]string {
	t.Helper()
	rows, err := db.QueryContext(ctx, `
		SELECT c.relname,
		       replace(pg_get_indexdef(i.indexrelid), current_schema() || '.', '')
		           || CASE WHEN i.indisvalid THEN '' ELSE ' (invalid)' END
		FROM pg_index i
		JOIN pg_class c ON c.oid = i.indexrelid
		WHERE i.indrelid = 'users'::regclass AND i.indisunique
		  AND pg_get_indexdef(i.indexrelid) LIKE '%(%email%'`)
	if err != nil {
		t.Fatalf("read unique indexes on users.email: %v", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	got := map[string]string{}
	for rows.Next() {
		var name, def string
		if err := rows.Scan(&name, &def); err != nil {
			t.Fatalf("scan index: %v", err)
		}
		got[name] = def
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate indexes: %v", err)
	}
	return got
}

var (
	exactEmailIndex = map[string]string{
		"users_email_uq": "CREATE UNIQUE INDEX users_email_uq ON users USING btree (email)",
	}
	caseInsensitiveEmailIndex = map[string]string{
		"users_email_lower_uq": "CREATE UNIQUE INDEX users_email_lower_uq ON users USING btree (lower(email))",
	}
)

func requireUserEmailIndexes(t *testing.T, ctx context.Context, db *sql.DB, want map[string]string, step string) {
	t.Helper()
	if got := readUserEmailIndexes(t, ctx, db); !maps.Equal(got, want) {
		t.Errorf("%s: unique indexes on users.email = %v, want %v", step, got, want)
	}
}

// createInvalidIndex leaves the invalid unique index on users that a failed
// concurrent build of name leaves behind.
func createInvalidIndex(t *testing.T, ctx context.Context, db *sql.DB, name, column string) {
	t.Helper()
	if _, err := db.ExecContext(ctx, `CREATE UNIQUE INDEX `+name+` ON users (`+column+`)`); err != nil {
		t.Fatalf("create index %s: %v", name, err)
	}
	if _, err := db.ExecContext(ctx,
		`UPDATE pg_index SET indisvalid = false WHERE indexrelid = $1::text::regclass`, name); err != nil {
		t.Fatalf("mark index %s invalid: %v", name, err)
	}
}

// TestUsersEmailCaseInsensitiveMigrationRoundTrip requires each direction to
// leave exactly its own valid index, also when a failed build left an invalid
// one of that name, and to leave the stored emails unchanged.
func TestUsersEmailCaseInsensitiveMigrationRoundTrip(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tdb := testutil.NewTestDB(t)
	tdb.MustCreateUser(t, ctx, "Kept.Case@Example.com", "Kept", "", 0)
	tdb.MustCreateUser(t, ctx, "someone@example.com", "Someone", "", 0)
	requireUserEmailIndexes(t, ctx, tdb.DB(), caseInsensitiveEmailIndex, "as migrated")

	createInvalidIndex(t, ctx, tdb.DB(), "users_email_uq", "email")
	m := newMigrator(t, tdb)
	if err := m.Migrate(73); err != nil {
		t.Fatalf("migrate down to 000073: %v", err)
	}
	requireUserEmailIndexes(t, ctx, tdb.DB(), exactEmailIndex, "after down")

	createInvalidIndex(t, ctx, tdb.DB(), "users_email_lower_uq", "lower(email)")

	if err := m.Migrate(75); err != nil {
		t.Fatalf("migrate up to 000075: %v", err)
	}
	requireSchemaVersion(t, ctx, tdb, 75)
	requireUserEmailIndexes(t, ctx, tdb.DB(), caseInsensitiveEmailIndex, "after up")
	var email string
	if err := tdb.DB().QueryRowContext(ctx, `SELECT email FROM users WHERE display_name = 'Kept'`).Scan(&email); err != nil {
		t.Fatalf("read email: %v", err)
	}
	if email != "Kept.Case@Example.com" {
		t.Errorf("email after up = %q, want it unchanged", email)
	}
}

// TestUsersEmailCaseInsensitiveMigrationRefusesCollisions requires accounts whose
// emails differ only in case to stop the migration with an error that says why
// and names them, leaving every account and the exact-text index in place, and
// the migration to apply once the collision is resolved.
func TestUsersEmailCaseInsensitiveMigrationRefusesCollisions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tdb := testutil.NewTestDB(t)
	first := tdb.MustCreateUser(t, ctx, "Twin@Example.com", "First", "", 0)
	single := tdb.MustCreateUser(t, ctx, "Single@Example.com", "Single", "", 0)

	m := newMigrator(t, tdb)
	if err := m.Migrate(73); err != nil {
		t.Fatalf("migrate down to 000073: %v", err)
	}
	second := tdb.MustCreateUser(t, ctx, "twin@example.com", "Second", "", 0)

	err := m.Migrate(75)
	if err == nil {
		t.Fatal("migrate up with colliding emails succeeded, want an error")
	}
	msg := err.Error()
	for _, want := range []string{
		"cannot make account emails unique regardless of letter case",
		"1 email address(es) belong to more than one account",
		first.ID.String(), second.ID.String(),
		"docs/deployment/upgrading.md",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("error does not contain %q: %v", want, err)
		}
	}
	for _, unwanted := range []string{single.ID.String(), "win@"} {
		if strings.Contains(msg, unwanted) {
			t.Errorf("error contains %q: %v", unwanted, err)
		}
	}
	requireUserEmailIndexes(t, ctx, tdb.DB(), exactEmailIndex, "after the refused up")
	var accounts int
	if err := tdb.DB().QueryRowContext(ctx,
		`SELECT count(*) FROM users WHERE email IN ('Twin@Example.com', 'twin@example.com', 'Single@Example.com')`).Scan(&accounts); err != nil {
		t.Fatalf("count accounts: %v", err)
	}
	if accounts != 3 {
		t.Errorf("accounts after the refused up = %d, want 3 unchanged", accounts)
	}

	if err := tdb.UpdateUserEmail(ctx, second.ID, "twin-2@example.com"); err != nil {
		t.Fatalf("resolve collision: %v", err)
	}
	if err := m.Force(73); err != nil {
		t.Fatalf("clear the dirty version: %v", err)
	}
	if err := m.Migrate(75); err != nil {
		t.Fatalf("migrate up after resolving the collision: %v", err)
	}
	requireUserEmailIndexes(t, ctx, tdb.DB(), caseInsensitiveEmailIndex, "after the collision is resolved")
}
