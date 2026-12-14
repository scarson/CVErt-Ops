// ABOUTME: Test of an item add to a watchlist that is soft-deleted while the add waits for its lock.
// ABOUTME: Holds an uncommitted soft-delete, waits until the add blocks on LockWatchlist, then commits.
package api

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// TestCreateWatchlistItem_WatchlistDeletedDuringAdd checks the add handler's answer when
// the watchlist passes the ownership check and is soft-deleted before the insert: the add
// waits on the watchlist row lock that the deleting transaction holds, finds no live
// watchlist once it commits, and answers 404, storing no item and writing no create
// audit entry.
func TestCreateWatchlistItem_WatchlistDeletedDuringAdd(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, ts, aw := newAuditServer(t, db)
	token, orgID, wlID := watchlistFixture(t, ctx, ts, "add-race@example.com")

	// The soft-delete holds the watchlist row lock until it commits. The ownership
	// check reads the committed, live row and does not wait.
	deleting, err := db.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	t.Cleanup(func() { _ = deleting.Rollback() }) //nolint:errcheck // a no-op after commit
	if _, err := deleting.ExecContext(ctx, `UPDATE watchlists SET deleted_at = now() WHERE id = $1`, wlID); err != nil {
		t.Fatalf("soft-delete the watchlist: %v", err)
	}

	status := make(chan int, 1)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		resp := doCreateWatchlistItem(t, ctx, ts, token, orgID, wlID, `{"item_type":"cve","cve_id":"CVE-2024-3094"}`)
		_ = resp.Body.Close() //nolint:errcheck,gosec // G104
		status <- resp.StatusCode
	}()
	db.WaitForLockWait(t, ctx, "LockWatchlist", finished)
	if err := deleting.Commit(); err != nil {
		t.Fatalf("commit the soft-delete: %v", err)
	}

	select {
	case <-finished:
	case <-ctx.Done():
		t.Fatal("the add did not return after the soft-delete committed")
	}
	if got := <-status; got != http.StatusNotFound {
		t.Errorf("add: got %d, want 404", got)
	}

	var stored int
	if err := db.DB().QueryRowContext(ctx, `SELECT count(*) FROM watchlist_items WHERE watchlist_id = $1`, wlID).Scan(&stored); err != nil {
		t.Fatalf("count items: %v", err)
	}
	if stored != 0 {
		t.Errorf("the refused add stored %d items, want 0", stored)
	}
	aw.Flush()
	var creates int
	if err := db.DB().QueryRowContext(ctx, `
		SELECT count(*) FROM audit_log WHERE org_id = $1 AND entity_type = 'watchlist_item' AND action = 'create'`,
		orgID).Scan(&creates); err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if creates != 0 {
		t.Errorf("the refused add wrote %d create audit entries, want 0", creates)
	}
}
