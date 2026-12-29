// ABOUTME: Unit tests for naming the live item that a refused watchlist item add conflicted with.
// ABOUTME: Pure function over item rows: identical item, package with another namespace, or none.
package store

import (
	"database/sql"
	"errors"
	"testing"

	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

func TestWatchlistItemConflict(t *testing.T) {
	t.Parallel()
	str := func(s string) *string { return &s }
	valid := func(s string) sql.NullString { return sql.NullString{String: s, Valid: true} }
	pkg := func(eco, name string, namespace sql.NullString) generated.WatchlistItem {
		return generated.WatchlistItem{ItemType: "package", Ecosystem: valid(eco), PackageName: valid(name), Namespace: namespace}
	}
	versioned := func(version string) generated.WatchlistItem {
		item := pkg("npm", "express", valid("@corp"))
		item.Version = valid(version)
		return item
	}
	cve := generated.WatchlistItem{ItemType: "cve", CveID: valid("CVE-2024-3094")}

	cases := []struct {
		name string
		add  CreateWatchlistItemParams
		live []generated.WatchlistItem
		want error
	}{
		{"identical cve", CreateWatchlistItemParams{ItemType: "cve", CveID: str("CVE-2024-3094")},
			[]generated.WatchlistItem{cve}, ErrWatchlistItemExists},
		{"identical package with namespace", CreateWatchlistItemParams{ItemType: "package", Ecosystem: str("npm"), PackageName: str("express"), Namespace: str("@corp")},
			[]generated.WatchlistItem{cve, pkg("npm", "express", valid("@corp"))}, ErrWatchlistItemExists},
		{"identical package without namespace", CreateWatchlistItemParams{ItemType: "package", Ecosystem: str("npm"), PackageName: str("express")},
			[]generated.WatchlistItem{pkg("npm", "express", sql.NullString{})}, ErrWatchlistItemExists},
		{"package with another namespace", CreateWatchlistItemParams{ItemType: "package", Ecosystem: str("npm"), PackageName: str("express"), Namespace: str("@other")},
			[]generated.WatchlistItem{pkg("npm", "express", valid("@corp"))}, ErrWatchlistItemNamespaceDiffers},
		{"package without namespace, live one has one", CreateWatchlistItemParams{ItemType: "package", Ecosystem: str("npm"), PackageName: str("express")},
			[]generated.WatchlistItem{pkg("npm", "express", valid("@corp"))}, ErrWatchlistItemNamespaceDiffers},
		{"another version with another namespace", CreateWatchlistItemParams{ItemType: "package", Ecosystem: str("npm"), PackageName: str("express"), Version: str("1.0.0")},
			[]generated.WatchlistItem{versioned("2.0.0"), pkg("npm", "express", valid("@corp"))}, ErrWatchlistItemConflictGone},
		{"same version with another namespace", CreateWatchlistItemParams{ItemType: "package", Ecosystem: str("npm"), PackageName: str("express"), Version: str("1.0.0")},
			[]generated.WatchlistItem{versioned("2.0.0"), versioned("1.0.0")}, ErrWatchlistItemNamespaceDiffers},
		{"conflicting item gone", CreateWatchlistItemParams{ItemType: "cve", CveID: str("CVE-2024-3094")},
			nil, ErrWatchlistItemConflictGone},
		{"only other packages live", CreateWatchlistItemParams{ItemType: "package", Ecosystem: str("npm"), PackageName: str("express")},
			[]generated.WatchlistItem{pkg("npm", "lodash", sql.NullString{}), pkg("PyPI", "express", sql.NullString{})}, ErrWatchlistItemConflictGone},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := watchlistItemConflict(tc.add, tc.live); !errors.Is(got, tc.want) {
				t.Errorf("watchlistItemConflict = %v, want %v", got, tc.want)
			}
		})
	}
}
