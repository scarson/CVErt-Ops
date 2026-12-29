// ABOUTME: Integration tests for watchlist package items with a version: adding, listing, replacing and conflicts.
// ABOUTME: The version is part of an item's identity, so two versions of one package are two items.
package store_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func lodash(version string) store.CreateWatchlistItemParams {
	p := store.CreateWatchlistItemParams{ItemType: "package", Ecosystem: new("npm"), PackageName: new("lodash")}
	if version != "" {
		p.Version = &version
	}
	return p
}

// liveVersions returns the versions of the list's live items, sorted, "" for an item with none.
func liveVersions(t *testing.T, s *testutil.TestDB, ctx context.Context, orgID, listID uuid.UUID) []string {
	t.Helper()
	items, err := s.ListWatchlistItems(ctx, orgID, listID, nil, nil, 100)
	if err != nil {
		t.Fatalf("ListWatchlistItems: %v", err)
	}
	var versions []string
	for _, item := range items {
		if item.Version.Valid == (item.Version.String == "") {
			t.Errorf("version = %+v, want NULL or a version", item.Version)
		}
		versions = append(versions, item.Version.String)
	}
	slices.Sort(versions)
	return versions
}

func TestCreateWatchlistItem_Version(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "WLVersion1")
	w := mustCreateWatchlist(t, s, ctx, org.ID, "versions")

	for _, v := range []string{"4.17.20", "4.17.21", ""} {
		if item := mustAddWatchlistItem(t, s, ctx, org.ID, w.ID, lodash(v)); item.Version.String != v {
			t.Errorf("added version %q, returned %q", v, item.Version.String)
		}
	}
	if got, want := liveVersions(t, s, ctx, org.ID, w.ID), []string{"", "4.17.20", "4.17.21"}; !slices.Equal(got, want) {
		t.Errorf("live versions = %q, want %q", got, want)
	}
	for _, v := range []string{"4.17.20", ""} {
		if _, err := s.CreateWatchlistItem(ctx, org.ID, w.ID, lodash(v)); !errors.Is(err, store.ErrWatchlistItemExists) {
			t.Errorf("add version %q again: %v, want ErrWatchlistItemExists", v, err)
		}
	}
	other := lodash("4.17.20")
	other.Namespace = new("@corp")
	if _, err := s.CreateWatchlistItem(ctx, org.ID, w.ID, other); !errors.Is(err, store.ErrWatchlistItemNamespaceDiffers) {
		t.Errorf("add version 4.17.20 with a namespace: %v, want ErrWatchlistItemNamespaceDiffers", err)
	}
}

func TestReplaceWatchlistItems_Version(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "WLVersion2")
	w := mustCreateWatchlist(t, s, ctx, org.ID, "versions")

	steps := []struct {
		name  string
		items []store.CreateWatchlistItemParams
		want  store.ReplaceWatchlistItemsResult
		live  []string
	}{
		{"two versions, one repeated", []store.CreateWatchlistItemParams{lodash("4.17.20"), lodash("4.17.21"), lodash("4.17.20")},
			store.ReplaceWatchlistItemsResult{Added: 2}, []string{"4.17.20", "4.17.21"}},
		{"the same again", []store.CreateWatchlistItemParams{lodash("4.17.21"), lodash("4.17.20")},
			store.ReplaceWatchlistItemsResult{Unchanged: 2}, []string{"4.17.20", "4.17.21"}},
		{"upgrade one", []store.CreateWatchlistItemParams{lodash("4.17.21"), lodash("4.18.0")},
			store.ReplaceWatchlistItemsResult{Added: 1, Removed: 1, Unchanged: 1}, []string{"4.17.21", "4.18.0"}},
		{"no version", []store.CreateWatchlistItemParams{lodash("")},
			store.ReplaceWatchlistItemsResult{Added: 1, Removed: 2}, []string{""}},
		{"a version again", []store.CreateWatchlistItemParams{lodash("4.17.20")},
			store.ReplaceWatchlistItemsResult{Added: 1, Removed: 1}, []string{"4.17.20"}},
	}
	for _, step := range steps {
		if got := mustReplace(t, s.Store, ctx, org.ID, w.ID, step.items); got != step.want {
			t.Errorf("%s: result = %+v, want %+v", step.name, got, step.want)
		}
		if got := liveVersions(t, s, ctx, org.ID, w.ID); !slices.Equal(got, step.live) {
			t.Errorf("%s: live versions = %q, want %q", step.name, got, step.live)
		}
	}
}
