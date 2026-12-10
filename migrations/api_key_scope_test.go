// ABOUTME: Applies migration 000067 on real Postgres, down then up then up again then down.
// ABOUTME: Checks existing keys become full-scope keys, the check refuses other values, and down revokes watch keys.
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

	// Down revokes live watch keys, which a binary without scope enforcement
	// would accept as full keys. Live full keys stay usable. api_keys has FORCE
	// ROW LEVEL SECURITY, so this runs as a table owner that is not a superuser,
	// which sees no rows unless the file turns the bypass setting on.
	watchKeyID := insertScopedKey(t, ctx, db, org.ID, user.ID, "Watch Key", "watch")
	fullKeyID := insertScopedKey(t, ctx, db, org.ID, user.ID, "Full Key", "full")

	runMigrationFileAsTableOwner(t, ctx, db, "000067_api_key_scope.down.sql", "api_keys")
	if exists, checks := apiKeyScopeColumn(t, ctx, db); exists || checks != 0 {
		t.Fatalf("after second down: scope column exists = %v, scope checks = %d, want false, 0", exists, checks)
	}
	if !apiKeyRevoked(t, ctx, db, watchKeyID) {
		t.Errorf("watch key after down: revoked = false, want true")
	}
	if apiKeyRevoked(t, ctx, db, fullKeyID) {
		t.Errorf("full key after down: revoked = true, want false")
	}

	// The down file is safe to run again once the column is gone.
	runMigrationFile(t, ctx, db, "000067_api_key_scope.down.sql")
	if exists, checks := apiKeyScopeColumn(t, ctx, db); exists || checks != 0 {
		t.Fatalf("after third down: scope column exists = %v, scope checks = %d, want false, 0", exists, checks)
	}

	runMigrationFile(t, ctx, db, "000067_api_key_scope.up.sql")
	if !apiKeyRevoked(t, ctx, db, watchKeyID) {
		t.Errorf("watch key after down then up: revoked = false, want true")
	}
	if apiKeyRevoked(t, ctx, db, fullKeyID) {
		t.Errorf("full key after down then up: revoked = true, want false")
	}
}

// insertScopedKey inserts a live member API key with the given scope and returns its ID.
func insertScopedKey(t *testing.T, ctx context.Context, db *sql.DB, orgID, userID uuid.UUID, name, scope string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := db.QueryRowContext(ctx, `
		INSERT INTO api_keys (org_id, created_by_user_id, key_hash, name, role, scope)
		VALUES ($1, $2, $3, $4, 'member', $5)
		RETURNING id`, orgID, userID, "scopemigration_"+uuid.New().String(), name, scope).Scan(&id); err != nil {
		t.Fatalf("insert %s key: %v", scope, err)
	}
	return id
}

// apiKeyRevoked reports whether the API key's revoked_at is set.
func apiKeyRevoked(t *testing.T, ctx context.Context, db *sql.DB, id uuid.UUID) bool {
	t.Helper()
	var revoked bool
	if err := db.QueryRowContext(ctx, `SELECT revoked_at IS NOT NULL FROM api_keys WHERE id = $1`, id).Scan(&revoked); err != nil {
		t.Fatalf("read revoked_at of key %s: %v", id, err)
	}
	return revoked
}
