// ABOUTME: Integration tests for the vendor enrichment row a source's patches leave behind:
// ABOUTME: a live patch without enrichment removes the row, so the fix-status view drops a fix the vendor no longer lists.
package merge_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/fixstatus"
	"github.com/scarson/cvert-ops/internal/merge"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// redHatPatch is a Red Hat patch for cveID; withFix gives it enrichment that
// lists one RHEL 9 fix.
func redHatPatch(cveID string, withFix, withdrawn bool) feed.CanonicalPatch {
	p := feed.CanonicalPatch{CVEID: cveID, SourceID: cveID, Status: "published", IsWithdrawn: withdrawn}
	if withFix {
		p.VendorEnrichment = &feed.VendorEnrichment{Data: json.RawMessage(
			`{"affected_release":[{"product_name":"Red Hat Enterprise Linux 9","advisory":"RHSA-2026:0001",` +
				`"cpe":"cpe:/o:redhat:enterprise_linux:9","package":"openssl-1:3.0.7-27.el9","release_date":"2026-10-01T00:00:00Z"}]}`)}
	}
	return p
}

// redHatFixReleases returns the ecosystems of the releases with a Red Hat entry
// in the fix-status view of cveID.
func redHatFixReleases(t *testing.T, tdb *testutil.TestDB, cveID string) []string {
	t.Helper()
	in, err := tdb.FixStatusInput(context.Background(), cveID)
	if err != nil || in == nil {
		t.Fatalf("FixStatusInput = %v, %v", in, err)
	}
	var ecosystems []string
	for _, r := range fixstatus.Assemble(*in, time.Now()).Releases {
		for _, p := range r.Packages {
			if p.Source == fixstatus.SourceRedHat {
				ecosystems = append(ecosystems, r.Ecosystem)
				break
			}
		}
	}
	return ecosystems
}

// hasVendorEnrichment reports whether the (cveID, source) enrichment row exists.
func hasVendorEnrichment(t *testing.T, tdb *testutil.TestDB, cveID, source string) bool {
	t.Helper()
	_, err := generated.New(tdb.DB()).GetVendorEnrichment(context.Background(),
		generated.GetVendorEnrichmentParams{CveID: cveID, SourceName: source})
	if errors.Is(err, sql.ErrNoRows) {
		return false
	}
	if err != nil {
		t.Fatalf("GetVendorEnrichment: %v", err)
	}
	return true
}

// TestIngest_LivePatchWithoutEnrichmentRemovesIt: a Red Hat record that lists a
// fix, then a live update of it that carries no enrichment, leaves no
// enrichment row, and the fix-status view shows no Red Hat fix. The merges run
// as the application role, which needs DELETE on cve_vendor_enrichment.
func TestIngest_LivePatchWithoutEnrichmentRemovesIt(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	const cveID = "CVE-2026-6970"

	if err := merge.Ingest(ctx, tdb.AppStore, redHatPatch(cveID, true, false), merge.SourceRedHat); err != nil {
		t.Fatalf("Ingest with enrichment: %v", err)
	}
	if !hasVendorEnrichment(t, tdb, cveID, merge.SourceRedHat) {
		t.Fatal("no enrichment row after a patch with enrichment")
	}
	if got := redHatFixReleases(t, tdb, cveID); len(got) != 1 || got[0] != "Red Hat:enterprise_linux:9" {
		t.Fatalf("Red Hat releases = %v, want [Red Hat:enterprise_linux:9]", got)
	}

	if err := merge.Ingest(ctx, tdb.AppStore, redHatPatch(cveID, false, false), merge.SourceRedHat); err != nil {
		t.Fatalf("Ingest without enrichment: %v", err)
	}
	if hasVendorEnrichment(t, tdb, cveID, merge.SourceRedHat) {
		t.Error("enrichment row kept after a live patch without enrichment, want it removed")
	}
	if got := redHatFixReleases(t, tdb, cveID); len(got) != 0 {
		t.Errorf("Red Hat releases = %v, want none", got)
	}
}

// TestIngest_EnrichmentRemovalIsPerSource: a live patch without enrichment
// removes only its own source's row.
func TestIngest_EnrichmentRemovalIsPerSource(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	const cveID = "CVE-2026-6971"

	if err := merge.Ingest(ctx, tdb.Store, redHatPatch(cveID, true, false), merge.SourceRedHat); err != nil {
		t.Fatalf("Ingest Red Hat: %v", err)
	}
	if err := merge.Ingest(ctx, tdb.Store, feed.CanonicalPatch{CVEID: cveID, Status: "published"}, merge.SourceNVD); err != nil {
		t.Fatalf("Ingest NVD: %v", err)
	}
	if !hasVendorEnrichment(t, tdb, cveID, merge.SourceRedHat) {
		t.Error("Red Hat enrichment row removed by another source's patch")
	}
}

// TestIngest_WithdrawnPatchWithoutEnrichmentKeepsIt: a withdrawn patch without
// enrichment leaves the row. The fix-status view already drops the enrichment
// of a source whose rows are all withdrawn.
func TestIngest_WithdrawnPatchWithoutEnrichmentKeepsIt(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	const cveID = "CVE-2026-6972"

	if err := merge.Ingest(ctx, tdb.Store, feed.CanonicalPatch{CVEID: cveID, Status: "published"}, merge.SourceNVD); err != nil {
		t.Fatalf("Ingest NVD: %v", err)
	}
	if err := merge.Ingest(ctx, tdb.Store, redHatPatch(cveID, true, false), merge.SourceRedHat); err != nil {
		t.Fatalf("Ingest Red Hat: %v", err)
	}
	if err := merge.Ingest(ctx, tdb.Store, redHatPatch(cveID, false, true), merge.SourceRedHat); err != nil {
		t.Fatalf("Ingest withdrawn Red Hat: %v", err)
	}
	if !hasVendorEnrichment(t, tdb, cveID, merge.SourceRedHat) {
		t.Error("enrichment row removed by a withdrawn patch, want it kept")
	}
	if got := redHatFixReleases(t, tdb, cveID); len(got) != 0 {
		t.Errorf("Red Hat releases = %v, want none for a withdrawn source", got)
	}
}
