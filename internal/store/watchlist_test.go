// ABOUTME: Integration tests for store/watchlist.go -- watchlist and item CRUD.
// ABOUTME: Uses testutil.NewTestDB; each test runs in its own container (t.Parallel).
package store_test

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func mustCreateWatchlist(t *testing.T, s *testutil.TestDB, ctx context.Context, orgID uuid.UUID, name string) *store.WatchlistRow {
	t.Helper()
	w, err := s.CreateWatchlist(ctx, orgID, uuid.NullUUID{}, name, sql.NullString{})
	if err != nil {
		t.Fatalf("CreateWatchlist(%q): %v", name, err)
	}
	return w
}

// mustAddWatchlistItem adds an item to a live watchlist and returns it. CreateWatchlistItem
// returns (nil, nil) when the watchlist is not live, so the helper fails the test on a nil
// item as well as on an error: a caller that read the item would otherwise panic, or pass
// without the item it meant to add.
func mustAddWatchlistItem(t *testing.T, s *testutil.TestDB, ctx context.Context, orgID, watchlistID uuid.UUID, p store.CreateWatchlistItemParams) *store.WatchlistItemRow {
	t.Helper()
	item, err := s.CreateWatchlistItem(ctx, orgID, watchlistID, p)
	if err != nil {
		t.Fatalf("CreateWatchlistItem: %v", err)
	}
	if item == nil {
		t.Fatalf("CreateWatchlistItem added no item: watchlist %s is not live in org %s", watchlistID, orgID)
	}
	return item
}

func TestCreateAndGetWatchlist(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "WLOrg1")

	w, err := s.CreateWatchlist(ctx, org.ID, uuid.NullUUID{}, "My List", sql.NullString{Valid: true, String: "desc"})
	if err != nil {
		t.Fatalf("CreateWatchlist: %v", err)
	}
	if w.Name != "My List" {
		t.Errorf("Name = %q, want %q", w.Name, "My List")
	}
	if !w.Description.Valid || w.Description.String != "desc" {
		t.Errorf("Description = %v, want desc", w.Description)
	}
	if w.ItemCount != 0 {
		t.Errorf("ItemCount = %d, want 0", w.ItemCount)
	}

	got, err := s.GetWatchlist(ctx, org.ID, w.ID)
	if err != nil {
		t.Fatalf("GetWatchlist: %v", err)
	}
	if got == nil {
		t.Fatal("GetWatchlist returned nil for existing watchlist")
	}
	if got.ID != w.ID {
		t.Errorf("ID mismatch: got %v, want %v", got.ID, w.ID)
	}
}

func TestGetWatchlist_WrongOrgReturnsNil(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org1 := s.MustCreateOrg(t, ctx, "WLOrg2a")
	org2 := s.MustCreateOrg(t, ctx, "WLOrg2b")
	w := mustCreateWatchlist(t, s, ctx, org1.ID, "List A")

	got, err := s.GetWatchlist(ctx, org2.ID, w.ID)
	if err != nil {
		t.Fatalf("GetWatchlist(wrong org): %v", err)
	}
	if got != nil {
		t.Error("GetWatchlist with wrong org should return nil")
	}
}

func TestSoftDeleteWatchlist(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "WLOrg3")
	w := mustCreateWatchlist(t, s, ctx, org.ID, "ToDelete")

	if err := s.DeleteWatchlist(ctx, org.ID, w.ID); err != nil {
		t.Fatalf("DeleteWatchlist: %v", err)
	}

	got, err := s.GetWatchlist(ctx, org.ID, w.ID)
	if err != nil {
		t.Fatalf("GetWatchlist(deleted): %v", err)
	}
	if got != nil {
		t.Error("GetWatchlist should return nil for soft-deleted watchlist")
	}
}

func TestUpdateWatchlist(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "WLOrg4")
	w := mustCreateWatchlist(t, s, ctx, org.ID, "Original")

	_, updated, err := s.UpdateWatchlist(ctx, org.ID, w.ID, func(watchlist *store.WatchlistRow) error {
		watchlist.Name = "Renamed"
		watchlist.Description = sql.NullString{Valid: true, String: "new desc"}
		return nil
	})
	if err != nil {
		t.Fatalf("UpdateWatchlist: %v", err)
	}
	if updated == nil {
		t.Fatal("UpdateWatchlist returned nil")
	}
	if updated.Name != "Renamed" {
		t.Errorf("Name = %q, want Renamed", updated.Name)
	}
}

func TestUpdateWatchlist_NotFound(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "WLOrg4b")

	_, updated, err := s.UpdateWatchlist(ctx, org.ID, uuid.New(), func(*store.WatchlistRow) error {
		t.Error("edit was called for a watchlist that does not exist")
		return nil
	})
	if err != nil {
		t.Fatalf("UpdateWatchlist(not found): %v", err)
	}
	if updated != nil {
		t.Error("UpdateWatchlist on non-existent id should return nil")
	}
}

func TestCreateWatchlistItem_Package(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "WLOrg5")
	w := mustCreateWatchlist(t, s, ctx, org.ID, "PkgList")

	item := mustAddWatchlistItem(t, s, ctx, org.ID, w.ID, store.CreateWatchlistItemParams{
		ItemType:    "package",
		Ecosystem:   new("npm"),
		PackageName: new("express"),
	})
	if item.ItemType != "package" {
		t.Errorf("ItemType = %q, want package", item.ItemType)
	}
	if !item.Ecosystem.Valid || item.Ecosystem.String != "npm" {
		t.Errorf("Ecosystem = %v, want npm", item.Ecosystem)
	}

	count, err := s.CountWatchlistItems(ctx, org.ID, w.ID)
	if err != nil {
		t.Fatalf("CountWatchlistItems: %v", err)
	}
	if count != 1 {
		t.Errorf("ItemCount = %d, want 1", count)
	}
}

func TestCreateWatchlistItem_CPE(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "WLOrg6")
	w := mustCreateWatchlist(t, s, ctx, org.ID, "CPEList")

	item := mustAddWatchlistItem(t, s, ctx, org.ID, w.ID, store.CreateWatchlistItemParams{
		ItemType:      "cpe",
		CpeNormalized: new("cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*"),
	})
	if item.ItemType != "cpe" {
		t.Errorf("ItemType = %q, want cpe", item.ItemType)
	}
}

func TestCreateWatchlistItem_DuplicateConflict(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "WLOrg7")
	w := mustCreateWatchlist(t, s, ctx, org.ID, "DupList")

	p := store.CreateWatchlistItemParams{
		ItemType:    "package",
		Ecosystem:   new("npm"),
		PackageName: new("lodash"),
	}
	if _, err := s.CreateWatchlistItem(ctx, org.ID, w.ID, p); err != nil {
		t.Fatalf("CreateWatchlistItem (first): %v", err)
	}
	_, err := s.CreateWatchlistItem(ctx, org.ID, w.ID, p)
	if err == nil {
		t.Error("expected error on duplicate package item, got nil")
	}
}

func TestDeleteWatchlistItem(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "WLOrg8")
	w := mustCreateWatchlist(t, s, ctx, org.ID, "ItemDel")

	item := mustAddWatchlistItem(t, s, ctx, org.ID, w.ID, store.CreateWatchlistItemParams{
		ItemType:    "package",
		Ecosystem:   new("pypi"),
		PackageName: new("requests"),
	})

	if _, err := s.DeleteWatchlistItem(ctx, org.ID, w.ID, item.ID); err != nil {
		t.Fatalf("DeleteWatchlistItem: %v", err)
	}

	count, err := s.CountWatchlistItems(ctx, org.ID, w.ID)
	if err != nil {
		t.Fatalf("CountWatchlistItems: %v", err)
	}
	if count != 0 {
		t.Errorf("ItemCount after delete = %d, want 0", count)
	}
}

func TestListWatchlistItems_ItemTypeFilter(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "WLOrg9")
	w := mustCreateWatchlist(t, s, ctx, org.ID, "MixedList")

	if _, err := s.CreateWatchlistItem(ctx, org.ID, w.ID, store.CreateWatchlistItemParams{
		ItemType: "cpe", CpeNormalized: new("cpe:2.3:a:a:b:1.0:*:*:*:*:*:*:*"),
	}); err != nil {
		t.Fatalf("setup: CreateWatchlistItem(cpe): %v", err)
	}
	if _, err := s.CreateWatchlistItem(ctx, org.ID, w.ID, store.CreateWatchlistItemParams{
		ItemType: "package", Ecosystem: new("npm"), PackageName: new("axios"),
	}); err != nil {
		t.Fatalf("setup: CreateWatchlistItem(package): %v", err)
	}

	pkgType := store.WatchlistItemType("package")
	itemsAll, err := s.ListWatchlistItems(ctx, org.ID, w.ID, nil, nil, 10)
	if err != nil {
		t.Fatalf("ListWatchlistItems(all): %v", err)
	}
	if len(itemsAll) != 2 {
		t.Errorf("all items: got %d, want 2", len(itemsAll))
	}

	pkgItems, err := s.ListWatchlistItems(ctx, org.ID, w.ID, &pkgType, nil, 10)
	if err != nil {
		t.Fatalf("ListWatchlistItems(package): %v", err)
	}
	if len(pkgItems) != 1 {
		t.Errorf("package items: got %d, want 1", len(pkgItems))
	}
	if pkgItems[0].ItemType != "package" {
		t.Errorf("ItemType = %q, want package", pkgItems[0].ItemType)
	}
}

func TestListWatchlists_KeysetPagination(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "WLOrg10")
	for range 5 {
		mustCreateWatchlist(t, s, ctx, org.ID, uuid.NewString())
	}

	page1, err := s.ListWatchlists(ctx, org.ID, nil, nil, 3)
	if err != nil {
		t.Fatalf("ListWatchlists(page1): %v", err)
	}
	if len(page1) != 3 {
		t.Fatalf("page1: got %d items, want 3", len(page1))
	}

	last := page1[len(page1)-1]
	page2, err := s.ListWatchlists(ctx, org.ID, &last.CreatedAt, &last.ID, 3)
	if err != nil {
		t.Fatalf("ListWatchlists(page2): %v", err)
	}
	if len(page2) != 2 {
		t.Fatalf("page2: got %d items, want 2", len(page2))
	}

	seen := map[uuid.UUID]bool{}
	for _, w := range page1 {
		seen[w.ID] = true
	}
	for _, w := range page2 {
		if seen[w.ID] {
			t.Errorf("overlap: %v appeared in both pages", w.ID)
		}
	}
}

func TestValidateWatchlistsOwnership(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org1 := s.MustCreateOrg(t, ctx, "WLOrg11a")
	org2 := s.MustCreateOrg(t, ctx, "WLOrg11b")
	w1 := mustCreateWatchlist(t, s, ctx, org1.ID, "Org1List")
	w2 := mustCreateWatchlist(t, s, ctx, org2.ID, "Org2List")

	ok, err := s.ValidateWatchlistsOwnership(ctx, org1.ID, []uuid.UUID{w1.ID})
	if err != nil {
		t.Fatalf("ValidateWatchlistsOwnership (owned): %v", err)
	}
	if !ok {
		t.Error("expected true for owned watchlist")
	}

	ok2, err := s.ValidateWatchlistsOwnership(ctx, org1.ID, []uuid.UUID{w1.ID, w2.ID})
	if err != nil {
		t.Fatalf("ValidateWatchlistsOwnership (cross-org): %v", err)
	}
	if ok2 {
		t.Error("expected false when cross-org watchlist included")
	}

	ok3, err := s.ValidateWatchlistsOwnership(ctx, org1.ID, nil)
	if err != nil {
		t.Fatalf("ValidateWatchlistsOwnership (empty): %v", err)
	}
	if !ok3 {
		t.Error("expected true for empty watchlist slice")
	}
}

func TestListWatchlists_RLSIsolation(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org1 := s.MustCreateOrg(t, ctx, "WLRLSOrg1")
	org2 := s.MustCreateOrg(t, ctx, "WLRLSOrg2")
	mustCreateWatchlist(t, s, ctx, org1.ID, "Org1-List")
	mustCreateWatchlist(t, s, ctx, org2.ID, "Org2-List")

	// AppStore connects as cvert_ops_app (NOBYPASSRLS).
	// Layer 2 (RLS) enforces tenant isolation via SET LOCAL app.org_id.
	got, err := s.AppStore.ListWatchlists(ctx, org1.ID, nil, nil, 10)
	if err != nil {
		t.Fatalf("AppStore.ListWatchlists: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("expected 1 watchlist for org1, got %d", len(got))
	}
	if got[0].Name != "Org1-List" {
		t.Errorf("Name = %q, want Org1-List", got[0].Name)
	}

	got2, err := s.AppStore.ListWatchlists(ctx, org2.ID, nil, nil, 10)
	if err != nil {
		t.Fatalf("AppStore.ListWatchlists(org2): %v", err)
	}
	if len(got2) != 1 {
		t.Fatalf("expected 1 watchlist for org2, got %d", len(got2))
	}
	if got2[0].Name != "Org2-List" {
		t.Errorf("Name = %q, want Org2-List", got2[0].Name)
	}
}

func TestListWatchlistItems_RLSIsolation(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org1 := s.MustCreateOrg(t, ctx, "WLItemRLS1")
	org2 := s.MustCreateOrg(t, ctx, "WLItemRLS2")
	w1 := mustCreateWatchlist(t, s, ctx, org1.ID, "Org1-Items")
	w2 := mustCreateWatchlist(t, s, ctx, org2.ID, "Org2-Items")

	if _, err := s.CreateWatchlistItem(ctx, org1.ID, w1.ID, store.CreateWatchlistItemParams{
		ItemType: "package", Ecosystem: new("npm"), PackageName: new("express"),
	}); err != nil {
		t.Fatalf("setup: CreateWatchlistItem(org1): %v", err)
	}
	if _, err := s.CreateWatchlistItem(ctx, org2.ID, w2.ID, store.CreateWatchlistItemParams{
		ItemType: "package", Ecosystem: new("pypi"), PackageName: new("django"),
	}); err != nil {
		t.Fatalf("setup: CreateWatchlistItem(org2): %v", err)
	}

	items, err := s.AppStore.ListWatchlistItems(ctx, org1.ID, w1.ID, nil, nil, 10)
	if err != nil {
		t.Fatalf("AppStore.ListWatchlistItems: %v", err)
	}
	if len(items) != 1 {
		t.Fatalf("expected 1 item for org1, got %d", len(items))
	}
}

func TestDeleteWatchlist_ItemCountDropsToZero(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "WLOrg12")
	w := mustCreateWatchlist(t, s, ctx, org.ID, "CascadeList")

	// Add items.
	if _, err := s.CreateWatchlistItem(ctx, org.ID, w.ID, store.CreateWatchlistItemParams{
		ItemType: "package", Ecosystem: new("npm"), PackageName: new("lodash"),
	}); err != nil {
		t.Fatalf("setup: CreateWatchlistItem(lodash): %v", err)
	}
	if _, err := s.CreateWatchlistItem(ctx, org.ID, w.ID, store.CreateWatchlistItemParams{
		ItemType: "cpe", CpeNormalized: new("cpe:2.3:a:v:p:1.0:*:*:*:*:*:*:*"),
	}); err != nil {
		t.Fatalf("setup: CreateWatchlistItem(cpe): %v", err)
	}

	count, err := s.CountWatchlistItems(ctx, org.ID, w.ID)
	if err != nil {
		t.Fatalf("CountWatchlistItems: %v", err)
	}
	if count != 2 {
		t.Fatalf("expected 2 items before delete, got %d", count)
	}

	// Soft-delete the watchlist.
	if err := s.DeleteWatchlist(ctx, org.ID, w.ID); err != nil {
		t.Fatalf("DeleteWatchlist: %v", err)
	}

	// Watchlist should be nil (soft-deleted).
	got, err := s.GetWatchlist(ctx, org.ID, w.ID)
	if err != nil {
		t.Fatalf("GetWatchlist(soft-deleted): %v", err)
	}
	if got != nil {
		t.Error("expected nil for soft-deleted watchlist")
	}

	// CountWatchlistItems should return 0 for a soft-deleted watchlist.
	count, err = s.CountWatchlistItems(ctx, org.ID, w.ID)
	if err != nil {
		t.Fatalf("CountWatchlistItems after delete: %v", err)
	}
	if count != 0 {
		t.Errorf("expected 0 items after watchlist soft-delete, got %d", count)
	}

	// ListWatchlistItems should return empty for a soft-deleted watchlist.
	items, err := s.ListWatchlistItems(ctx, org.ID, w.ID, nil, nil, 10)
	if err != nil {
		t.Fatalf("ListWatchlistItems after delete: %v", err)
	}
	if len(items) != 0 {
		t.Errorf("expected 0 items from ListWatchlistItems after watchlist soft-delete, got %d", len(items))
	}
}

// itemStates returns, per item ID, whether the item is soft-deleted, for every item row of a
// watchlist, read past the store so that the items of a deleted list are visible.
func itemStates(t *testing.T, s *testutil.TestDB, ctx context.Context, watchlistID uuid.UUID) map[uuid.UUID]bool {
	t.Helper()
	rows, err := s.DB().QueryContext(ctx,
		`SELECT id, deleted_at IS NOT NULL FROM watchlist_items WHERE watchlist_id = $1`, watchlistID)
	if err != nil {
		t.Fatalf("read items: %v", err)
	}
	defer rows.Close() //nolint:errcheck // read-only rows
	states := make(map[uuid.UUID]bool)
	for rows.Next() {
		var id uuid.UUID
		var deleted bool
		if err := rows.Scan(&id, &deleted); err != nil {
			t.Fatalf("scan item: %v", err)
		}
		states[id] = deleted
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read items: %v", err)
	}
	return states
}

// TestDeleteWatchlist_DeletesItems: deleting a list deletes its items of every type, and no
// item of another list, in the same org or in another.
func TestDeleteWatchlist_DeletesItems(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "WLDeleteItems")
	otherOrg := s.MustCreateOrg(t, ctx, "WLDeleteItemsOther")

	addItems := func(orgID, watchlistID uuid.UUID) {
		t.Helper()
		for _, p := range []store.CreateWatchlistItemParams{
			{ItemType: "package", Ecosystem: new("npm"), PackageName: new("lodash")},
			{ItemType: "cpe", CpeNormalized: new("cpe:2.3:a:v:p:")},
			cveItem("CVE-2024-0001"),
		} {
			mustAddWatchlistItem(t, s, ctx, orgID, watchlistID, p)
		}
	}
	deleted := mustCreateWatchlist(t, s, ctx, org.ID, "Deleted")
	sibling := mustCreateWatchlist(t, s, ctx, org.ID, "Sibling")
	foreign := mustCreateWatchlist(t, s, ctx, otherOrg.ID, "Foreign")
	addItems(org.ID, deleted.ID)
	addItems(org.ID, sibling.ID)
	addItems(otherOrg.ID, foreign.ID)

	// Another org's delete of the list changes nothing.
	if err := s.AppStore.DeleteWatchlist(ctx, otherOrg.ID, deleted.ID); err != nil {
		t.Fatalf("DeleteWatchlist from another org: %v", err)
	}
	for id, isDeleted := range itemStates(t, s, ctx, deleted.ID) {
		if isDeleted {
			t.Errorf("item %s was deleted by another org's delete", id)
		}
	}

	if err := s.AppStore.DeleteWatchlist(ctx, org.ID, deleted.ID); err != nil {
		t.Fatalf("DeleteWatchlist: %v", err)
	}
	for _, tc := range []struct {
		name string
		id   uuid.UUID
		want bool
	}{
		{"deleted list", deleted.ID, true},
		{"sibling list", sibling.ID, false},
		{"other org's list", foreign.ID, false},
	} {
		states := itemStates(t, s, ctx, tc.id)
		if len(states) != 3 {
			t.Errorf("%s has %d item rows, want 3", tc.name, len(states))
		}
		for id, isDeleted := range states {
			if isDeleted != tc.want {
				t.Errorf("%s: item %s deleted = %v, want %v", tc.name, id, isDeleted, tc.want)
			}
		}
	}
}

// TestDeleteWatchlist_WaitsForItemWriter: an item writer holds the watchlist row lock until it
// commits. A delete that took its items before waiting for that lock would miss the item the
// writer adds. The test holds the lock as a writer does, checks that the delete waits on the
// list row, adds an item in the locking transaction, and checks that the item is deleted too.
func TestDeleteWatchlist_WaitsForItemWriter(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), lockWaitTestTimeout)
	defer cancel()
	org := s.MustCreateOrg(t, ctx, "WLDeleteWaits")
	w := mustCreateWatchlist(t, s, ctx, org.ID, "CVEs")
	existing := mustAddWatchlistItem(t, s, ctx, org.ID, w.ID, cveItem("CVE-2024-0001"))
	writer := holdWatchlistLock(t, s, ctx, w.ID)

	var deleteErr error
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		deleteErr = s.AppStore.DeleteWatchlist(ctx, org.ID, w.ID)
	}()
	s.WaitForLockWait(t, ctx, "-- name: SoftDeleteWatchlist :exec", finished)

	var added uuid.UUID
	if err := writer.QueryRowContext(ctx, `
		INSERT INTO watchlist_items (watchlist_id, org_id, item_type, cve_id)
		VALUES ($1, $2, 'cve', 'CVE-2024-0002') RETURNING id`, w.ID, org.ID).Scan(&added); err != nil {
		t.Fatalf("add an item in the locking transaction: %v", err)
	}
	if err := writer.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}

	select {
	case <-finished:
	case <-ctx.Done():
		t.Fatal("delete did not return after the watchlist lock was released")
	}
	if deleteErr != nil {
		t.Fatalf("DeleteWatchlist: %v", deleteErr)
	}
	states := itemStates(t, s, ctx, w.ID)
	for _, id := range []uuid.UUID{existing.ID, added} {
		if isDeleted, found := states[id]; !found || !isDeleted {
			t.Errorf("item %s: found = %v, deleted = %v, want a deleted item", id, found, isDeleted)
		}
	}
}

func TestListWatchlistItems_Pagination(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "WLOrg13")
	w := mustCreateWatchlist(t, s, ctx, org.ID, "PageList")

	// Create 5 items.
	for i := range 5 {
		eco := "npm"
		pkg := "pkg-" + string(rune('a'+i))
		_, err := s.CreateWatchlistItem(ctx, org.ID, w.ID, store.CreateWatchlistItemParams{
			ItemType: "package", Ecosystem: &eco, PackageName: &pkg,
		})
		if err != nil {
			t.Fatalf("CreateWatchlistItem(%s): %v", pkg, err)
		}
	}

	// Page 1: first 3 items.
	page1, err := s.ListWatchlistItems(ctx, org.ID, w.ID, nil, nil, 3)
	if err != nil {
		t.Fatalf("ListWatchlistItems(page1): %v", err)
	}
	if len(page1) != 3 {
		t.Fatalf("page1: got %d items, want 3", len(page1))
	}

	// Page 2: remaining items using cursor from last item.
	lastID := page1[len(page1)-1].ID
	page2, err := s.ListWatchlistItems(ctx, org.ID, w.ID, nil, &lastID, 3)
	if err != nil {
		t.Fatalf("ListWatchlistItems(page2): %v", err)
	}
	if len(page2) != 2 {
		t.Fatalf("page2: got %d items, want 2", len(page2))
	}

	// No overlap between pages.
	seen := map[uuid.UUID]bool{}
	for _, item := range page1 {
		seen[item.ID] = true
	}
	for _, item := range page2 {
		if seen[item.ID] {
			t.Errorf("overlap: item %v appeared in both pages", item.ID)
		}
	}
}

func TestCountWatchlistItems_AfterDelete(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "WLOrg14")
	w := mustCreateWatchlist(t, s, ctx, org.ID, "CountAfterDel")

	item := mustAddWatchlistItem(t, s, ctx, org.ID, w.ID, store.CreateWatchlistItemParams{
		ItemType: "package", Ecosystem: new("npm"), PackageName: new("foo"),
	})

	count1, err := s.CountWatchlistItems(ctx, org.ID, w.ID)
	if err != nil {
		t.Fatalf("CountWatchlistItems: %v", err)
	}
	if count1 != 1 {
		t.Fatalf("expected 1 item, got %d", count1)
	}

	// Soft-delete the item.
	if _, err := s.DeleteWatchlistItem(ctx, org.ID, w.ID, item.ID); err != nil {
		t.Fatalf("DeleteWatchlistItem: %v", err)
	}

	count2, err := s.CountWatchlistItems(ctx, org.ID, w.ID)
	if err != nil {
		t.Fatalf("CountWatchlistItems(after delete): %v", err)
	}
	if count2 != 0 {
		t.Errorf("expected 0 items after delete, got %d", count2)
	}
}

func TestGetWatchlist_IncludesItemCount(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "WLOrg15")
	w := mustCreateWatchlist(t, s, ctx, org.ID, "ItemCountList")

	if _, err := s.CreateWatchlistItem(ctx, org.ID, w.ID, store.CreateWatchlistItemParams{
		ItemType: "package", Ecosystem: new("npm"), PackageName: new("a"),
	}); err != nil {
		t.Fatalf("setup: CreateWatchlistItem(a): %v", err)
	}
	if _, err := s.CreateWatchlistItem(ctx, org.ID, w.ID, store.CreateWatchlistItemParams{
		ItemType: "package", Ecosystem: new("npm"), PackageName: new("b"),
	}); err != nil {
		t.Fatalf("setup: CreateWatchlistItem(b): %v", err)
	}

	got, err := s.GetWatchlist(ctx, org.ID, w.ID)
	if err != nil {
		t.Fatalf("GetWatchlist: %v", err)
	}
	if got.ItemCount != 2 {
		t.Errorf("ItemCount = %d, want 2", got.ItemCount)
	}
}

func TestValidateWatchlistsOwnership_DeletedWatchlist(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "WLOrg16")
	w := mustCreateWatchlist(t, s, ctx, org.ID, "DeletedOwnership")
	if err := s.DeleteWatchlist(ctx, org.ID, w.ID); err != nil {
		t.Fatalf("DeleteWatchlist: %v", err)
	}

	// Deleted watchlist should NOT count as owned.
	ok, err := s.ValidateWatchlistsOwnership(ctx, org.ID, []uuid.UUID{w.ID})
	if err != nil {
		t.Fatalf("ValidateWatchlistsOwnership: %v", err)
	}
	if ok {
		t.Error("expected false for deleted watchlist")
	}
}

func TestCreateWatchlistItem_Namespace(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "WLOrg17")
	w := mustCreateWatchlist(t, s, ctx, org.ID, "NsList")

	item := mustAddWatchlistItem(t, s, ctx, org.ID, w.ID, store.CreateWatchlistItemParams{
		ItemType:    "package",
		Ecosystem:   new("maven"),
		PackageName: new("commons-lang"),
		Namespace:   new("org.apache"),
	})
	if !item.Namespace.Valid || item.Namespace.String != "org.apache" {
		t.Errorf("Namespace = %v, want org.apache", item.Namespace)
	}
}

// Silence unused import.
var _ = time.Time{}
