// ABOUTME: Integration tests for OrgReadOnlyTx, the read-only org-scoped transaction run over a stdlib DB handle.
// ABOUTME: Covers the session settings inside it when no statement timeout override is given.
package store_test

import (
	"context"
	"database/sql"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"

	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestOrgReadOnlyTx_ZeroTimeoutKeepsTheConnectionDefault(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	orgID := uuid.New()

	// A connection-level statement_timeout, as cmd/cvert-ops sets from
	// DB_STATEMENT_TIMEOUT_MS, so a timeout of 0 has a default to keep.
	cfg, err := pgx.ParseConfig(tdb.URL)
	require.NoError(t, err)
	cfg.RuntimeParams["statement_timeout"] = "7000"
	db := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { _ = db.Close() })

	var orgSetting, timeout, readOnly string
	err = store.OrgReadOnlyTx(ctx, db, orgID, 0, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT current_setting('app.org_id'),
			current_setting('statement_timeout'),
			current_setting('transaction_read_only')`).Scan(&orgSetting, &timeout, &readOnly)
	})
	require.NoError(t, err)
	require.Equal(t, orgID.String(), orgSetting)
	require.Equal(t, "7s", timeout)
	require.Equal(t, "on", readOnly)
}
