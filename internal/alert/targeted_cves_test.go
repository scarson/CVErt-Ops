// ABOUTME: Test helpers that write one CVE with a chosen severity, score or publication date through the merge pipeline.
// ABOUTME: Tests that need a few known CVEs use it in place of the seeded golden corpus.
package alert_test

import (
	"context"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/merge"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// ingestTargetedCVE runs one CVE through the merge pipeline as an NVD record with
// the given severity and publication date and a description that names no severity.
// Severity is written in upper case, as NVD sends it.
func ingestTargetedCVE(t *testing.T, ctx context.Context, tdb *testutil.TestDB, cveID, severity string, published time.Time) {
	t.Helper()
	desc := "targeted fixture " + cveID
	if err := merge.Ingest(ctx, tdb.Store, feed.CanonicalPatch{
		CVEID:              cveID,
		SourceID:           cveID,
		Status:             "Published",
		Severity:           &severity,
		DatePublished:      &published,
		DescriptionPrimary: &desc,
	}, "nvd"); err != nil {
		t.Fatalf("merge.Ingest(nvd, %s): %v", cveID, err)
	}
}

// ingestAnalyzed runs one CVE through the merge pipeline as an NVD record with status
// Analyzed and the given description and CVSS v3 score. A second call for a CVE replaces
// its NVD record.
func ingestAnalyzed(t *testing.T, ctx context.Context, tdb *testutil.TestDB, cveID, description string, cvssV3 float64) {
	t.Helper()
	tdb.IngestCVEs(t, ctx, "nvd", []testutil.CVESpec{{
		ID: cveID, Status: "Analyzed", Description: description, CVSSv3: &cvssV3,
	}})
}
