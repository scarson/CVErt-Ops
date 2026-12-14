// ABOUTME: Golden file test for the Red Hat adapter using captured list + detail pages.
// ABOUTME: Verifies vendor enrichment (severity, fix state) from real Red Hat API data.
package redhat_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/feed/redhat"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// fetchGolden runs one adapter Fetch against an httptest server that serves the
// captured list and detail pages in testdata/golden.
func fetchGolden(t *testing.T) *feed.FetchResult {
	t.Helper()
	srv, err := testutil.NewRedHatGoldenServer()
	if err != nil {
		t.Fatalf("Red Hat golden server: %v", err)
	}
	srv.CheckAtCleanup(t)

	client := testutil.NewFixtureClient("https://access.redhat.com", srv.Server)

	adapter := redhat.NewUnlimited(client)

	result, err := adapter.Fetch(context.Background(), nil)
	if err != nil {
		t.Fatalf("Fetch failed: %v", err)
	}
	return result
}

func TestFetch_GoldenFiles(t *testing.T) {
	result := fetchGolden(t)

	if len(result.Patches) == 0 {
		t.Fatal("expected non-zero patches from golden Red Hat data")
	}

	// Verify every patch has a CVE ID.
	for i, p := range result.Patches {
		if p.CVEID == "" {
			t.Errorf("patch[%d]: empty CVEID", i)
		}
	}

	// Verify at least one patch has VendorEnrichment.
	var hasEnrichment bool
	for _, p := range result.Patches {
		if p.VendorEnrichment != nil {
			hasEnrichment = true
			// Check sub-fields.
			if p.VendorEnrichment.VendorSeverity != nil && *p.VendorEnrichment.VendorSeverity != "" {
				t.Logf("found VendorSeverity=%q on %s", *p.VendorEnrichment.VendorSeverity, p.CVEID)
			}
			break
		}
	}
	if !hasEnrichment {
		t.Error("expected at least one patch with VendorEnrichment")
	}

	t.Logf("parsed %d Red Hat patches from golden files", len(result.Patches))
}

// TestFetch_GoldenFiles_RedHatReleaseDate checks that affected_release[].release_date
// from captured Red Hat detail pages reaches the enrichment JSON, as Red Hat sent it.
func TestFetch_GoldenFiles_RedHatReleaseDate(t *testing.T) {
	result := fetchGolden(t)

	// Expected values are copied from the fixture files' affected_release entries.
	want := map[string]map[string]string{
		"CVE-2025-14174": {
			"RHSA-2025:23975": "2025-12-24T00:00:00Z",
			"RHSA-2025:23663": "2025-12-18T00:00:00Z",
		},
		"CVE-2026-27962": {
			"RHSA-2026:4942": "2026-03-18T00:00:00Z",
		},
	}

	for _, p := range result.Patches {
		wantDates, ok := want[p.CVEID]
		if !ok {
			continue
		}
		delete(want, p.CVEID)
		if p.VendorEnrichment == nil {
			t.Fatalf("%s: VendorEnrichment is nil", p.CVEID)
		}
		var data struct {
			AffectedRelease []map[string]string `json:"affected_release"`
		}
		if err := json.Unmarshal(p.VendorEnrichment.Data, &data); err != nil {
			t.Fatalf("%s: unmarshal enrichment data: %v", p.CVEID, err)
		}
		if len(data.AffectedRelease) == 0 {
			t.Fatalf("%s: enrichment has no affected_release entries", p.CVEID)
		}
		for _, ar := range data.AffectedRelease {
			if ar["release_date"] == "" {
				t.Errorf("%s: affected_release entry %q has no release_date", p.CVEID, ar["advisory"])
			}
		}
		for advisory, date := range wantDates {
			found := false
			for _, ar := range data.AffectedRelease {
				if ar["advisory"] == advisory {
					found = true
					if ar["release_date"] != date {
						t.Errorf("%s %s: release_date = %q, want %q", p.CVEID, advisory, ar["release_date"], date)
					}
				}
			}
			if !found {
				t.Errorf("%s: no affected_release entry for %s", p.CVEID, advisory)
			}
		}
	}
	for cveID := range want {
		t.Errorf("%s: no patch returned from golden fixture", cveID)
	}
}
