// ABOUTME: Applies the browser session migrations up, down and up again on a database holding a refresh token,
// ABOUTME: checking the schema objects and the deletion of old tokens, and that a failed 000072 deletes nothing.
package migrations_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// browserSessionObjects reports which of the objects that migrations 000071 to
// 000073 create exist: tables, the refresh_tokens.session_id column, and indexes.
func browserSessionObjects(t *testing.T, ctx context.Context, tdb *testutil.TestDB) map[string]bool {
	t.Helper()
	rows, err := tdb.DB().QueryContext(ctx, `
		SELECT 'table:' || table_name FROM information_schema.tables
		WHERE table_schema = 'public' AND table_name IN ('browser_sessions', 'dbsc_challenges')
		UNION ALL
		SELECT 'column:' || column_name FROM information_schema.columns
		WHERE table_schema = 'public' AND table_name = 'refresh_tokens' AND column_name = 'session_id'
		UNION ALL
		SELECT 'index:' || indexname FROM pg_indexes
		WHERE schemaname = 'public' AND indexname IN ('browser_sessions_user_idx', 'browser_sessions_idle_idx',
			'dbsc_challenges_session_idx', 'dbsc_challenges_expires_idx', 'refresh_tokens_session_idx')`)
	if err != nil {
		t.Fatalf("read browser session objects: %v", err)
	}
	defer rows.Close() //nolint:errcheck // read-only query
	got := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan object name: %v", err)
		}
		got[name] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate objects: %v", err)
	}
	return got
}

var browserSessionObjectNames = []string{
	"table:browser_sessions",
	"table:dbsc_challenges",
	"column:session_id",
	"index:browser_sessions_user_idx",
	"index:browser_sessions_idle_idx",
	"index:dbsc_challenges_session_idx",
	"index:dbsc_challenges_expires_idx",
	"index:refresh_tokens_session_idx",
}

// requireBrowserSessionObjects fails the test unless every object the migrations
// create exists (present true) or none does (present false).
func requireBrowserSessionObjects(t *testing.T, ctx context.Context, tdb *testutil.TestDB, present bool, step string) {
	t.Helper()
	got := browserSessionObjects(t, ctx, tdb)
	for _, name := range browserSessionObjectNames {
		if got[name] != present {
			t.Errorf("%s: %s exists = %v, want %v", step, name, got[name], present)
		}
	}
}

func TestBrowserSessionsMigrationRoundTrip(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tdb := testutil.NewTestDB(t)
	user := tdb.MustCreateUser(t, ctx, "session-migration@example.com", "SessionMigration", "", 0)

	m := newMigrator(t, tdb)
	if err := m.Migrate(70); err != nil {
		t.Fatalf("migrate down to 000070: %v", err)
	}
	requireSchemaVersion(t, ctx, tdb, 70)
	requireBrowserSessionObjects(t, ctx, tdb, false, "at 000070")

	oldJTI := uuid.New()
	if _, err := tdb.DB().ExecContext(ctx, `INSERT INTO refresh_tokens (jti, user_id, token_version, expires_at)
		VALUES ($1, $2, 1, $3)`, oldJTI, user.ID, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("insert refresh token without a session: %v", err)
	}

	if err := m.Migrate(73); err != nil {
		t.Fatalf("migrate up to 000073: %v", err)
	}
	requireSchemaVersion(t, ctx, tdb, 73)
	requireBrowserSessionObjects(t, ctx, tdb, true, "after up")
	var tokens int
	if err := tdb.DB().QueryRowContext(ctx, `SELECT count(*) FROM refresh_tokens`).Scan(&tokens); err != nil {
		t.Fatalf("count refresh tokens: %v", err)
	}
	if tokens != 0 {
		t.Errorf("refresh tokens after up = %d, want 0 (tokens without a session are deleted)", tokens)
	}

	if err := m.Migrate(70); err != nil {
		t.Fatalf("migrate down to 000070: %v", err)
	}
	requireSchemaVersion(t, ctx, tdb, 70)
	requireBrowserSessionObjects(t, ctx, tdb, false, "after down")

	if err := m.Migrate(73); err != nil {
		t.Fatalf("migrate up to 000073 again: %v", err)
	}
	requireSchemaVersion(t, ctx, tdb, 73)
	requireBrowserSessionObjects(t, ctx, tdb, true, "after second up")
}

// TestRefreshTokensSessionMigrationIsAtomic covers a 000072 whose ALTER fails after
// its DELETE: the old tokens are still there, because both statements share one
// transaction. The ALTER is made to fail by hiding the browser_sessions table it references.
func TestRefreshTokensSessionMigrationIsAtomic(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tdb := testutil.NewTestDB(t)
	user := tdb.MustCreateUser(t, ctx, "session-migration-atomic@example.com", "SessionMigrationAtomic", "", 0)

	m := openMigrator(t, tdb)
	if err := m.Migrate(70); err != nil {
		_, _ = m.Close()
		t.Fatalf("migrate down to 000070: %v", err)
	}
	if _, err := tdb.DB().ExecContext(ctx, `INSERT INTO refresh_tokens (jti, user_id, token_version, expires_at)
		VALUES ($1, $2, 1, $3)`, uuid.New(), user.ID, time.Now().Add(time.Hour)); err != nil {
		_, _ = m.Close()
		t.Fatalf("insert refresh token without a session: %v", err)
	}
	if err := m.Migrate(71); err != nil {
		_, _ = m.Close()
		t.Fatalf("migrate up to 000071: %v", err)
	}
	if _, err := tdb.DB().ExecContext(ctx, `ALTER TABLE browser_sessions RENAME TO browser_sessions_hidden`); err != nil {
		_, _ = m.Close()
		t.Fatalf("hide browser_sessions: %v", err)
	}

	migrateErr := m.Migrate(72)
	// Closing the migrator ends its connection, and with it a transaction the
	// failed migration left open, before the test reads the table it locked.
	_, _ = m.Close()
	if migrateErr == nil {
		t.Fatal("migrate up to 000072 with browser_sessions hidden succeeded, want an error")
	}
	// The ALTER's REFERENCES browser_sessions(id) is the statement meant to fail.
	if msg := migrateErr.Error(); !strings.Contains(msg, `relation "browser_sessions" does not exist`) ||
		!strings.Contains(msg, "42P01") {
		t.Errorf("migrate up to 000072 error = %v, want the ALTER's undefined-table error for browser_sessions (SQLSTATE 42P01)", migrateErr)
	}
	var version int64
	var dirty bool
	if err := tdb.DB().QueryRowContext(ctx, `SELECT version, dirty FROM schema_migrations`).Scan(&version, &dirty); err != nil {
		t.Fatalf("read schema_migrations: %v", err)
	}
	if version != 72 || !dirty {
		t.Errorf("schema_migrations = version %d, dirty %v; want version 72, dirty", version, dirty)
	}

	var tokens int
	if err := tdb.DB().QueryRowContext(ctx, `SELECT count(*) FROM refresh_tokens`).Scan(&tokens); err != nil {
		t.Fatalf("count refresh tokens: %v", err)
	}
	if tokens != 1 {
		t.Errorf("refresh tokens after a failed 000072 = %d, want 1 (the DELETE rolls back with the ALTER)", tokens)
	}
}
