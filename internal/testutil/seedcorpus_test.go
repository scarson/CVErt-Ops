// ABOUTME: Integration test for the SeedCorpus helper.
// ABOUTME: Verifies that golden fixtures can be ingested through the merge pipeline into a test DB.
package testutil_test

import (
	"context"
	"maps"
	"slices"
	"testing"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// TestSeedCorpus pins what SeedCorpus stores in an empty database: every feed's
// patches, the CVEs they make, each source's advisories and the EPSS scores. The
// helper itself skips a feed that returns no patches, so a feed that stops working
// shows up here and nowhere else. The counts change when the golden fixtures do.
func TestSeedCorpus(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("requires testcontainer")
	}
	ctx := context.Background()
	db := testutil.NewTestDB(t)

	stats := testutil.SeedCorpus(t, db)

	wantFeeds := []string{"nvd", "mitre", "ghsa", "osv", "kev", "msrc", "redhat", "epss"}
	if !slices.Equal(stats.FeedNames, wantFeeds) || stats.FeedsSeeded != len(wantFeeds) {
		t.Errorf("SeedCorpus seeded %d feeds %v, want %v", stats.FeedsSeeded, stats.FeedNames, wantFeeds)
	}

	var storedCVEs, scored int
	if err := db.DB().QueryRowContext(ctx,
		"SELECT count(*), count(*) FILTER (WHERE epss_score IS NOT NULL) FROM cves",
	).Scan(&storedCVEs, &scored); err != nil {
		t.Fatalf("count CVEs: %v", err)
	}
	if storedCVEs != 71 || stats.TotalCVEs != 71 {
		t.Errorf("SeedCorpus stored %d CVEs and reported %d, want 71", storedCVEs, stats.TotalCVEs)
	}
	if scored != 21 {
		t.Errorf("SeedCorpus gave %d CVEs an EPSS score, want 21", scored)
	}

	rows, err := db.DB().QueryContext(ctx, "SELECT source_name, count(*) FROM cve_sources GROUP BY source_name")
	if err != nil {
		t.Fatalf("count advisories: %v", err)
	}
	defer rows.Close() //nolint:errcheck
	advisories := map[string]int{}
	for rows.Next() {
		var source string
		var n int
		if err := rows.Scan(&source, &n); err != nil {
			t.Fatalf("scan advisory count: %v", err)
		}
		advisories[source] = n
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read advisory counts: %v", err)
	}
	// One advisory row per patch: 166 in all.
	wantAdvisories := map[string]int{"nvd": 29, "mitre": 39, "ghsa": 12, "osv": 68, "kev": 10, "msrc": 3, "redhat": 5}
	if !maps.Equal(advisories, wantAdvisories) {
		t.Errorf("advisories by source = %v, want %v", advisories, wantAdvisories)
	}
}

// TestSeedCorpus_ParallelCallers verifies that SeedCorpus and an NVD GoldenPatch
// can be called from parallel tests: neither may change process-wide state such as
// environment variables, which the testing package forbids in a parallel test.
func TestSeedCorpus_ParallelCallers(t *testing.T) {
	t.Parallel()
	t.Run("SeedCorpus", func(t *testing.T) {
		t.Parallel()
		if stats := testutil.SeedCorpus(t, testutil.NewTestDB(t)); stats.TotalCVEs == 0 {
			t.Fatal("SeedCorpus produced 0 CVEs")
		}
	})
	t.Run("GoldenPatch nvd", func(t *testing.T) {
		t.Parallel()
		if p := testutil.GoldenPatch(t, "nvd", "CVE-2017-17461"); p.CVEID != "CVE-2017-17461" {
			t.Fatalf("GoldenPatch returned %q, want CVE-2017-17461", p.CVEID)
		}
	})
}
