// ABOUTME: Integration tests for Store.FixStatusInput against real Postgres, as the application role:
// ABOUTME: which rows of a CVE and its tracker records it reads, that a withdrawn Red Hat row drops the Red Hat entries, and its feed names.
package store_test

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/fixstatus"
	"github.com/scarson/cvert-ops/internal/merge"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// ingestFixStatusPatch stores patch through the merge pipeline as source.
func ingestFixStatusPatch(t *testing.T, tdb *testutil.TestDB, patch feed.CanonicalPatch, source string) {
	t.Helper()
	if err := merge.Ingest(context.Background(), tdb.Store, patch, source); err != nil {
		t.Fatalf("merge.Ingest(%s %s/%s): %v", source, patch.CVEID, patch.SourceID, err)
	}
}

// redHatFixStatusPatch is a Red Hat patch for cveID whose enrichment lists one fix.
func redHatFixStatusPatch(cveID string, withdrawn bool) feed.CanonicalPatch {
	return feed.CanonicalPatch{
		CVEID:       cveID,
		SourceID:    cveID,
		IsWithdrawn: withdrawn,
		VendorEnrichment: &feed.VendorEnrichment{Data: json.RawMessage(
			`{"affected_release":[{"advisory":"RHSA-2026:0001","cpe":"cpe:/o:redhat:enterprise_linux:9","package":"openssl-1:3.0.7-27.el9"}]}`)},
	}
}

func osvSourceIDs(in *fixstatus.Input) []string {
	ids := make([]string, len(in.OSVSources))
	for i, row := range in.OSVSources {
		ids[i] = row.SourceID
	}
	slices.Sort(ids)
	return ids
}

func TestFixStatusInput_UnknownCVE(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	in, err := tdb.AppStore.FixStatusInput(context.Background(), "CVE-2026-6999")
	if err != nil {
		t.Fatalf("FixStatusInput: %v", err)
	}
	if in != nil {
		t.Errorf("FixStatusInput = %+v, want nil for an unknown CVE", in)
	}
}

// TestFixStatusSourceNames_MatchTheMerge: the feed names the fix-status view
// reads and reports are the source_name values the merge writes. The store keeps
// copies of merge.SourceOSV and merge.SourceRedHat because it cannot import
// merge, and fixstatus names the same feeds in its response. The literal in the
// ListFixStatusSources query is checked by TestFixStatusInput_ReadsCVEAndTrackerRows
// (OSV rows) and TestFixStatusInput_WithdrawnRedHatRowDropsRedHatEntries (Red Hat
// rows), which store their rows under the merge's names.
func TestFixStatusSourceNames_MatchTheMerge(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, merge, store, fixStatus string
	}{
		{"OSV", merge.SourceOSV, store.FixStatusSourceOSV, string(fixstatus.SourceOSV)},
		{"Red Hat", merge.SourceRedHat, store.FixStatusSourceRedHat, string(fixstatus.SourceRedHat)},
	}
	for _, tt := range tests {
		if tt.store != tt.merge {
			t.Errorf("%s: store source name %q, merge writes %q", tt.name, tt.store, tt.merge)
		}
		if tt.fixStatus != tt.merge {
			t.Errorf("%s: fixstatus source %q, merge writes %q", tt.name, tt.fixStatus, tt.merge)
		}
	}
}

// TestFixStatusInput_ReadsCVEAndTrackerRows: the input holds the CVE row's status
// and date, the OSV rows and first-seen rows of the CVE and of its tracker record,
// and the Red Hat enrichment, and nothing of another CVE.
func TestFixStatusInput_ReadsCVEAndTrackerRows(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	const cveID, otherID = "CVE-2026-6950", "CVE-2026-6951"
	tracker := "DEBIAN-" + cveID
	published := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)

	ingestFixStatusPatch(t, tdb, feed.CanonicalPatch{CVEID: cveID, Status: "Published", DatePublished: &published}, merge.SourceNVD)
	ingestFixStatusPatch(t, tdb, feed.CanonicalPatch{
		CVEID: cveID, SourceID: "USN-7001-1",
		AffectedPackages: []feed.AffectedPackage{{Ecosystem: "Ubuntu:24.04:LTS", PackageName: "openssl", Fixed: "3.0.13-0ubuntu3.5"}},
	}, merge.SourceOSV)
	ingestFixStatusPatch(t, tdb, feed.CanonicalPatch{
		CVEID: tracker, SourceID: tracker,
		AffectedPackages: []feed.AffectedPackage{{Ecosystem: "Debian:12", PackageName: "openssl", Fixed: "3.0.15-1~deb12u1"}},
	}, merge.SourceOSV)
	// A withdrawn row is read too: fixstatus.Assemble leaves it out.
	ingestFixStatusPatch(t, tdb, feed.CanonicalPatch{
		CVEID: cveID, SourceID: "USN-7003-1", IsWithdrawn: true,
		AffectedPackages: []feed.AffectedPackage{{Ecosystem: "Ubuntu:22.04:LTS", PackageName: "openssl", Fixed: "3.0.2-0ubuntu1.18"}},
	}, merge.SourceOSV)
	ingestFixStatusPatch(t, tdb, redHatFixStatusPatch(cveID, false), merge.SourceRedHat)
	ingestFixStatusPatch(t, tdb, feed.CanonicalPatch{
		CVEID: otherID, SourceID: "USN-7002-1",
		AffectedPackages: []feed.AffectedPackage{{Ecosystem: "Debian:12", PackageName: "curl", Fixed: "7.88.1-10+deb12u8"}},
	}, merge.SourceOSV)

	in, err := tdb.AppStore.FixStatusInput(ctx, cveID)
	if err != nil {
		t.Fatalf("FixStatusInput: %v", err)
	}
	if in == nil {
		t.Fatal("FixStatusInput = nil, want the CVE's input")
	}
	if in.CVEID != cveID {
		t.Errorf("CVEID = %q, want %q", in.CVEID, cveID)
	}
	if in.CVEStatus == nil || *in.CVEStatus != "Published" {
		t.Errorf("CVEStatus = %v, want Published", in.CVEStatus)
	}
	if in.Published == nil || !in.Published.Equal(published) {
		t.Errorf("Published = %v, want %v", in.Published, published)
	}
	if got, want := osvSourceIDs(in), []string{tracker, "USN-7001-1", "USN-7003-1"}; !slices.Equal(got, want) {
		t.Errorf("OSV source IDs = %v, want %v", got, want)
	}
	for _, row := range in.OSVSources {
		var patch feed.CanonicalPatch
		if err := json.Unmarshal(row.NormalizedJSON, &patch); err != nil || len(patch.AffectedPackages) != 1 {
			t.Errorf("OSV row %s: normalized_json %s does not hold its patch (err %v)", row.SourceID, row.NormalizedJSON, err)
		}
		if want := row.SourceID == "USN-7003-1"; patch.IsWithdrawn != want {
			t.Errorf("OSV row %s: is_withdrawn = %v, want %v", row.SourceID, patch.IsWithdrawn, want)
		}
	}
	var enrichment map[string]any
	if err := json.Unmarshal(in.RedHatEnrichment, &enrichment); err != nil || enrichment["affected_release"] == nil {
		t.Errorf("RedHatEnrichment = %s, want the Red Hat enrichment (err %v)", in.RedHatEnrichment, err)
	}
	if len(in.RedHatSources) != 1 || in.RedHatSources[0].SourceID != cveID {
		t.Errorf("RedHatSources = %+v, want the CVE's one Red Hat row", in.RedHatSources)
	}

	var fixes []string
	for _, fs := range in.FirstSeen {
		fixes = append(fixes, fs.Ecosystem+"/"+fs.PackageName+"/"+fs.FixedVersion)
		if fs.FirstSeenAt == nil {
			t.Errorf("first-seen row %s/%s has no first_seen_at, want the time of the merge", fs.Ecosystem, fs.FixedVersion)
		}
	}
	slices.Sort(fixes)
	if want := []string{"Debian:12/openssl/3.0.15-1~deb12u1", "Ubuntu:24.04:LTS/openssl/3.0.13-0ubuntu3.5"}; !slices.Equal(fixes, want) {
		t.Errorf("first-seen fixes = %v, want %v", fixes, want)
	}
}

// TestFixStatusInput_NoDistributionData: a CVE with no OSV, Red Hat or first-seen
// rows gives empty slices and no enrichment.
func TestFixStatusInput_NoDistributionData(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	const cveID = "CVE-2026-6952"
	ingestFixStatusPatch(t, tdb, feed.CanonicalPatch{CVEID: cveID, Status: "Published"}, merge.SourceNVD)

	in, err := tdb.AppStore.FixStatusInput(context.Background(), cveID)
	if err != nil {
		t.Fatalf("FixStatusInput: %v", err)
	}
	if in == nil {
		t.Fatal("FixStatusInput = nil, want the CVE's input")
	}
	if len(in.OSVSources) != 0 || len(in.RedHatSources) != 0 || len(in.FirstSeen) != 0 || in.RedHatEnrichment != nil {
		t.Errorf("input = %+v, want no OSV, Red Hat or first-seen rows and no enrichment", in)
	}
	if in.Published != nil {
		t.Errorf("Published = %v, want nil for a CVE with no date_published", in.Published)
	}
}

// redHatReleases returns the ecosystems of the releases with a Red Hat entry in
// the view built from in.
func redHatReleases(in *fixstatus.Input) []string {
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

// TestFixStatusInput_WithdrawnRedHatRowDropsRedHatEntries: the input carries the
// CVE's Red Hat row with the enrichment the merge stores, and once the row is
// withdrawn the view built from it has no Red Hat entries.
func TestFixStatusInput_WithdrawnRedHatRowDropsRedHatEntries(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	const cveID = "CVE-2026-6953"
	ingestFixStatusPatch(t, tdb, feed.CanonicalPatch{CVEID: cveID, Status: "Published"}, merge.SourceNVD)
	ingestFixStatusPatch(t, tdb, redHatFixStatusPatch(cveID, false), merge.SourceRedHat)

	in, err := tdb.AppStore.FixStatusInput(ctx, cveID)
	if err != nil {
		t.Fatalf("FixStatusInput: %v", err)
	}
	if in == nil || len(in.RedHatEnrichment) == 0 {
		t.Fatalf("live Red Hat row: input = %+v, want the enrichment", in)
	}
	if got, want := redHatReleases(in), []string{"Red Hat:enterprise_linux:9"}; !slices.Equal(got, want) {
		t.Errorf("live Red Hat row: Red Hat releases = %v, want %v", got, want)
	}

	ingestFixStatusPatch(t, tdb, redHatFixStatusPatch(cveID, true), merge.SourceRedHat)
	in, err = tdb.AppStore.FixStatusInput(ctx, cveID)
	if err != nil {
		t.Fatalf("FixStatusInput: %v", err)
	}
	if in == nil {
		t.Fatal("FixStatusInput = nil after the withdrawal, want the CVE's input")
	}
	if len(in.RedHatSources) != 1 {
		t.Fatalf("withdrawn Red Hat row: RedHatSources = %d rows, want 1", len(in.RedHatSources))
	}
	var patch feed.CanonicalPatch
	if err := json.Unmarshal(in.RedHatSources[0].NormalizedJSON, &patch); err != nil || !patch.IsWithdrawn {
		t.Errorf("withdrawn Red Hat row: normalized_json %s, want a withdrawn patch (err %v)", in.RedHatSources[0].NormalizedJSON, err)
	}
	if got := redHatReleases(in); len(got) != 0 {
		t.Errorf("withdrawn Red Hat row: Red Hat releases = %v, want none", got)
	}
}
