// ABOUTME: Integration tests for the cve_fix_first_seen queries against real Postgres, as the application role.
// ABOUTME: Covers insert-once recording, name folding, fixed versions over the btree row limit, and deletion with the CVE.
package store_test

import (
	"context"
	"database/sql"
	"slices"
	"testing"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/merge"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// ingestBareCVE stores a CVE with no package rows through the merge pipeline.
func ingestBareCVE(t *testing.T, ctx context.Context, tdb *testutil.TestDB, cveID string) {
	t.Helper()
	description := "First-seen fixture"
	if err := merge.Ingest(ctx, tdb.Store, feed.CanonicalPatch{
		CVEID:              cveID,
		Status:             "Published",
		DescriptionPrimary: &description,
	}, merge.SourceNVD); err != nil {
		t.Fatalf("merge.Ingest(%s): %v", cveID, err)
	}
}

// fixKey is the part of a first-seen row that identifies the fix.
type fixKey struct {
	Ecosystem    string
	PackageName  string
	FixedVersion string
}

func listFixes(t *testing.T, ctx context.Context, q *generated.Queries, cveID string) ([]fixKey, []sql.NullTime) {
	t.Helper()
	rows, err := q.GetCVEFixFirstSeen(ctx, cveID)
	if err != nil {
		t.Fatalf("GetCVEFixFirstSeen(%s): %v", cveID, err)
	}
	keys := make([]fixKey, len(rows))
	times := make([]sql.NullTime, len(rows))
	for i, r := range rows {
		keys[i] = fixKey{Ecosystem: r.Ecosystem, PackageName: r.PackageName, FixedVersion: r.FixedVersion}
		times[i] = r.FirstSeenAt
	}
	return keys, times
}

func TestInsertCVEFixFirstSeen_RecordsEachFixOnce(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	q := generated.New(tdb.AppStore.DB())
	const cveID = "CVE-2026-6901"
	ingestBareCVE(t, ctx, tdb, cveID)
	// The CVE was first seen two hours ago, so a fix date copied from it is not
	// recent and fails requireRecent below.
	if _, err := tdb.DB().ExecContext(ctx,
		"UPDATE cves SET date_first_seen = date_first_seen - interval '2 hours' WHERE cve_id = $1", cveID); err != nil {
		t.Fatalf("backdate date_first_seen: %v", err)
	}

	// A fix listed twice in one call is recorded once, and an empty fixed
	// version is skipped. Fixed versions have no length bound, and one over the
	// btree row limit is stored whole. The value is random so PostgreSQL cannot
	// compress it below the limit.
	longFix := testutil.RandomText(t, 4096, 'а', 32)
	if err := q.InsertCVEFixFirstSeen(ctx, generated.InsertCVEFixFirstSeenParams{
		CveID:         cveID,
		Ecosystems:    []string{"Debian:12", "Ubuntu:24.04:LTS", "Debian:12", "Debian:12", "Alpine:v3.20"},
		PackageNames:  []string{"openssl", "openssl", "openssl", "libfoo", "busybox"},
		FixedVersions: []string{"3.0.15-1~deb12u1", "3.0.13-0ubuntu3.4", "3.0.15-1~deb12u1", "", longFix},
	}); err != nil {
		t.Fatalf("first InsertCVEFixFirstSeen: %v", err)
	}
	wantKeys := []fixKey{
		{Ecosystem: "Alpine:v3.20", PackageName: "busybox", FixedVersion: longFix},
		{Ecosystem: "Debian:12", PackageName: "openssl", FixedVersion: "3.0.15-1~deb12u1"},
		{Ecosystem: "Ubuntu:24.04:LTS", PackageName: "openssl", FixedVersion: "3.0.13-0ubuntu3.4"},
	}
	keys, first := listFixes(t, ctx, q, cveID)
	if !slices.Equal(keys, wantKeys) {
		t.Fatalf("after first insert: fixes %+v, want %+v", keys, wantKeys)
	}
	for i, ts := range first {
		if !ts.Valid {
			t.Fatalf("after first insert: %+v has no first_seen_at", keys[i])
		}
		requireRecent(t, tdb, ctx, ts.Time, "first insert first_seen_at")
	}

	// The recorded dates move an hour into the past, so a fix first seen in the
	// next insert has a later date whatever the clock does between transactions.
	res, err := tdb.DB().ExecContext(ctx,
		"UPDATE cve_fix_first_seen SET first_seen_at = first_seen_at - interval '1 hour' WHERE cve_id = $1", cveID)
	if err != nil {
		t.Fatalf("backdate first_seen_at: %v", err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 3 {
		t.Fatalf("backdated %d rows (err %v), want 3", n, err)
	}
	_, first = listFixes(t, ctx, q, cveID)

	// Recording the same fixes again, one with another spelling of the package
	// name, changes nothing; a fix not seen before gets a later date.
	if err := q.InsertCVEFixFirstSeen(ctx, generated.InsertCVEFixFirstSeenParams{
		CveID:         cveID,
		Ecosystems:    []string{"Debian:12", "Ubuntu:24.04:LTS", "Alpine:v3.20", "Debian:13"},
		PackageNames:  []string{"OpenSSL", "openssl", "busybox", "openssl"},
		FixedVersions: []string{"3.0.15-1~deb12u1", "3.0.13-0ubuntu3.4", longFix, "3.5.1-1"},
	}); err != nil {
		t.Fatalf("second InsertCVEFixFirstSeen: %v", err)
	}
	wantKeys = []fixKey{
		wantKeys[0],
		wantKeys[1],
		{Ecosystem: "Debian:13", PackageName: "openssl", FixedVersion: "3.5.1-1"},
		wantKeys[2],
	}
	keys, second := listFixes(t, ctx, q, cveID)
	if !slices.Equal(keys, wantKeys) {
		t.Fatalf("after second insert: fixes %+v, want %+v", keys, wantKeys)
	}
	// The three fixes of the first insert are rows 0, 1 and 3 after the second.
	for i, row := range []int{0, 1, 3} {
		if ts := second[row]; !ts.Valid || !ts.Time.Equal(first[i].Time) {
			t.Errorf("after second insert: %+v first_seen_at = %v, want %v", keys[row], ts, first[i])
		}
	}
	if !second[2].Valid || !second[2].Time.After(first[1].Time) {
		t.Errorf("fix first seen in the second insert has first_seen_at %v, want later than %v", second[2], first[1].Time)
	}
	requireRecent(t, tdb, ctx, second[2].Time, "second insert first_seen_at")
}

func TestCVEFixFirstSeen_DeletedWithCVE(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	q := generated.New(tdb.AppStore.DB())
	const deleted, kept = "CVE-2026-6902", "CVE-2026-6903"
	for _, cveID := range []string{deleted, kept} {
		ingestBareCVE(t, ctx, tdb, cveID)
		if err := q.InsertCVEFixFirstSeen(ctx, generated.InsertCVEFixFirstSeenParams{
			CveID:         cveID,
			Ecosystems:    []string{"Debian:12"},
			PackageNames:  []string{"openssl"},
			FixedVersions: []string{"3.0.15-1~deb12u1"},
		}); err != nil {
			t.Fatalf("InsertCVEFixFirstSeen(%s): %v", cveID, err)
		}
	}

	// The merge deletes a CVE row when it folds an advisory ID into an existing
	// CVE, removing the search index row first.
	for _, stmt := range []string{
		`DELETE FROM cve_search_index WHERE cve_id = $1`,
		`DELETE FROM cves WHERE cve_id = $1`,
	} {
		if _, err := tdb.AppStore.DB().ExecContext(ctx, stmt, deleted); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	if keys, _ := listFixes(t, ctx, q, deleted); len(keys) != 0 {
		t.Errorf("deleted CVE still has fixes %+v", keys)
	}
	if keys, _ := listFixes(t, ctx, q, kept); len(keys) != 1 {
		t.Errorf("other CVE has fixes %+v, want its one fix", keys)
	}
}
