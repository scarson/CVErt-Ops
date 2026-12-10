// ABOUTME: Applies migration 000067 on real Postgres, down then up then up again then down.
// ABOUTME: Checks existing API keys become full-scope keys and the scope check constraint refuses other values.
package migrations_test

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// apiKeyScopeColumn reports whether api_keys.scope exists, and the number of
// constraints named api_keys_scope_check on api_keys.
func apiKeyScopeColumn(t *testing.T, ctx context.Context, db *sql.DB) (exists bool, checks int) {
	t.Helper()
	if err := db.QueryRowContext(ctx, `SELECT EXISTS (
			SELECT 1 FROM information_schema.columns
			WHERE table_schema = current_schema() AND table_name = 'api_keys' AND column_name = 'scope')`).Scan(&exists); err != nil {
		t.Fatalf("read api_keys.scope column: %v", err)
	}
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_constraint
			WHERE conname = 'api_keys_scope_check' AND conrelid = 'api_keys'::regclass`).Scan(&checks); err != nil {
		t.Fatalf("read api_keys_scope_check constraint: %v", err)
	}
	return exists, checks
}

func TestAPIKeyScopeMigration(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	db := tdb.DB()

	org := tdb.MustCreateOrg(t, ctx, "ScopeMigrationOrg")
	user := tdb.MustCreateUser(t, ctx, "scopemigration@example.com", "ScopeMigration", "", 0)

	runMigrationFile(t, ctx, db, "000067_api_key_scope.down.sql")
	if exists, checks := apiKeyScopeColumn(t, ctx, db); exists || checks != 0 {
		t.Fatalf("after down: scope column exists = %v, scope checks = %d, want false, 0", exists, checks)
	}

	// A key created before the migration has no scope.
	var keyID uuid.UUID
	if err := db.QueryRowContext(ctx, `
		INSERT INTO api_keys (org_id, created_by_user_id, key_hash, name, role)
		VALUES ($1, $2, $3, 'Existing Key', 'admin')
		RETURNING id`, org.ID, user.ID, "scopemigration_"+uuid.New().String()).Scan(&keyID); err != nil {
		t.Fatalf("insert key before up: %v", err)
	}

	runMigrationFile(t, ctx, db, "000067_api_key_scope.up.sql")
	if exists, checks := apiKeyScopeColumn(t, ctx, db); !exists || checks != 1 {
		t.Fatalf("after up: scope column exists = %v, scope checks = %d, want true, 1", exists, checks)
	}
	var scope string
	if err := db.QueryRowContext(ctx, `SELECT scope FROM api_keys WHERE id = $1`, keyID).Scan(&scope); err != nil {
		t.Fatalf("read existing key scope: %v", err)
	}
	if scope != "full" {
		t.Errorf("existing key scope after up = %q, want full", scope)
	}

	for _, value := range []string{"watch", "full"} {
		if _, err := db.ExecContext(ctx, `UPDATE api_keys SET scope = $1 WHERE id = $2`, value, keyID); err != nil {
			t.Errorf("UPDATE scope = %q: %v", value, err)
		}
	}
	_, err := db.ExecContext(ctx, `UPDATE api_keys SET scope = 'admin' WHERE id = $1`, keyID)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != "api_keys_scope_check" {
		t.Errorf("UPDATE scope = 'admin': err = %v, want check violation (23514) on api_keys_scope_check", err)
	}

	// The up file is safe to run again, as a retried deploy would.
	runMigrationFile(t, ctx, db, "000067_api_key_scope.up.sql")
	if exists, checks := apiKeyScopeColumn(t, ctx, db); !exists || checks != 1 {
		t.Fatalf("after second up: scope column exists = %v, scope checks = %d, want true, 1", exists, checks)
	}

	runMigrationFile(t, ctx, db, "000067_api_key_scope.down.sql")
	if exists, checks := apiKeyScopeColumn(t, ctx, db); exists || checks != 0 {
		t.Fatalf("after second down: scope column exists = %v, scope checks = %d, want false, 0", exists, checks)
	}
}
