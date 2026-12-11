// ABOUTME: Integration tests for OrgReadOnlyTx, the read-only org-scoped transaction run over a stdlib DB handle.
// ABOUTME: Covers the session settings inside it with no statement timeout override, and its one snapshot across statements.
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

	var orgSetting, timeout, readOnly, isolation string
	err = store.OrgReadOnlyTx(ctx, db, orgID, 0, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT current_setting('app.org_id'),
			current_setting('statement_timeout'),
			current_setting('transaction_read_only'),
			current_setting('transaction_isolation')`).Scan(&orgSetting, &timeout, &readOnly, &isolation)
	})
	require.NoError(t, err)
	require.Equal(t, orgID.String(), orgSetting)
	require.Equal(t, "7s", timeout)
	require.Equal(t, "on", readOnly)
	require.Equal(t, "repeatable read", isolation)
}

// TestOrgReadOnlyTx_StatementsShareOneSnapshot checks every statement in the
// transaction reads one snapshot: a watchlist item committed by another connection
// between two statements is invisible to the second, as it is to the first.
func TestOrgReadOnlyTx_StatementsShareOneSnapshot(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	org := tdb.MustCreateOrg(t, ctx, "read-only snapshot")
	wl, err := tdb.CreateWatchlist(ctx, org.ID, uuid.NullUUID{}, "snapshot list", sql.NullString{})
	require.NoError(t, err)

	countItems := func(tx *sql.Tx) int {
		t.Helper()
		var n int
		require.NoError(t, tx.QueryRowContext(ctx,
			"SELECT count(*) FROM watchlist_items WHERE watchlist_id = $1", wl.ID).Scan(&n))
		return n
	}
	var before, after int
	err = store.OrgReadOnlyTx(ctx, tdb.DB(), org.ID, 0, func(tx *sql.Tx) error {
		before = countItems(tx)
		cveID := "CVE-2024-0001"
		if _, err := tdb.CreateWatchlistItem(ctx, org.ID, wl.ID,
			store.CreateWatchlistItemParams{ItemType: "cve", CveID: &cveID}); err != nil {
			return err
		}
		after = countItems(tx)
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, 0, before)
	require.Equal(t, before, after, "the second statement saw an item committed after the first")
}
