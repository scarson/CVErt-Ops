// ABOUTME: Golden file test for the Red Hat adapter using captured list + detail pages.
// ABOUTME: Verifies vendor enrichment (severity, fix state) from real Red Hat API data.
package redhat_test

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/feed/redhat"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// fetchGolden runs one adapter Fetch from cursor against an httptest server that
// serves the captured list, detail pages and changes.csv rows in testdata/golden.
func fetchGolden(t *testing.T, cursor json.RawMessage) *feed.FetchResult {
	t.Helper()
	srv, err := testutil.NewRedHatGoldenServer()
	if err != nil {
		t.Fatalf("Red Hat golden server: %v", err)
	}
	srv.CheckAtCleanup(t)

	client := testutil.NewRedHatFixtureClient(srv.Server)

	adapter := redhat.NewUnlimited(client)

	result, err := adapter.Fetch(context.Background(), cursor)
	if err != nil {
		t.Fatalf("Fetch failed: %v", err)
	}
	return result
}

func TestFetch_GoldenFiles(t *testing.T) {
	result := fetchGolden(t, nil)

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
	result := fetchGolden(t, nil)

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

// TestFetch_GoldenFiles_Changes checks a pass over rows of the real changes.csv:
// it fetches the CVEs changed since the position, oldest change first.
func TestFetch_GoldenFiles_Changes(t *testing.T) {
	walk := fetchGolden(t, nil)
	if got, want := string(walk.NextCursor), `{"changed_at":"2026-11-24T14:20:11Z","caught_up":true}`; got != want {
		t.Errorf("cursor after the walk = %s, want %s: 48 hours before the newest row", got, want)
	}

	result := fetchGolden(t, json.RawMessage(`{"changed_at":"2026-01-01T00:00:00Z","caught_up":true}`))
	var got []string
	for _, p := range result.Patches {
		got = append(got, p.CVEID)
	}
	if want := []string{"CVE-2026-27962", "CVE-2025-14174", "CVE-2026-3909", "CVE-2025-40110", "CVE-2026-31938"}; !slices.Equal(got, want) {
		t.Errorf("CVEs fetched = %v, want %v", got, want)
	}
	if !result.LastPage {
		t.Error("LastPage = false after the last row")
	}
}

// TestFetch_GoldenFiles_AffectedCPEs checks the affected CPEs of every captured record:
// the releases with a fix, and those package_state gives as affected and not fixed.
func TestFetch_GoldenFiles_AffectedCPEs(t *testing.T) {
	result := fetchGolden(t, nil)

	want := map[string][]string{
		// Its package states are all "Not affected", for firefox, thunderbird and mozjs60.
		"CVE-2025-14174": {
			"cpe:2.3:a:redhat:enterprise_linux:8:*:*:*:*:*:*:*",
			"cpe:2.3:a:redhat:enterprise_linux:9:*:*:*:*:*:*:*",
			"cpe:2.3:a:redhat:rhel_aus:8.2:*:*:*:*:*:*:*",
			"cpe:2.3:a:redhat:rhel_aus:8.4:*:*:*:*:*:*:*",
			"cpe:2.3:a:redhat:rhel_aus:8.6:*:*:*:*:*:*:*",
			"cpe:2.3:a:redhat:rhel_e4s:8.6:*:*:*:*:*:*:*",
			"cpe:2.3:a:redhat:rhel_e4s:8.8:*:*:*:*:*:*:*",
			"cpe:2.3:a:redhat:rhel_e4s:9.0:*:*:*:*:*:*:*",
			"cpe:2.3:a:redhat:rhel_e4s:9.2:*:*:*:*:*:*:*",
			"cpe:2.3:a:redhat:rhel_eus:9.4:*:*:*:*:*:*:*",
			"cpe:2.3:a:redhat:rhel_eus:9.6:*:*:*:*:*:*:*",
			"cpe:2.3:a:redhat:rhel_eus_long_life:8.4:*:*:*:*:*:*:*",
			"cpe:2.3:a:redhat:rhel_tus:8.6:*:*:*:*:*:*:*",
			"cpe:2.3:a:redhat:rhel_tus:8.8:*:*:*:*:*:*:*",
			"cpe:2.3:o:redhat:rhel_els:7:*:*:*:*:*:*:*",
		},
		// "Fix deferred" for releases 8 to 10, "Out of support scope" for 6 and 7.
		"CVE-2025-40110": {
			"cpe:2.3:o:redhat:enterprise_linux:10:*:*:*:*:*:*:*",
			"cpe:2.3:o:redhat:enterprise_linux:6:*:*:*:*:*:*:*",
			"cpe:2.3:o:redhat:enterprise_linux:7:*:*:*:*:*:*:*",
			"cpe:2.3:o:redhat:enterprise_linux:8:*:*:*:*:*:*:*",
			"cpe:2.3:o:redhat:enterprise_linux:9:*:*:*:*:*:*:*",
		},
		// A fix for Quay 3.12, 25 "Affected" states and one "Not affected", for Lightspeed Core.
		"CVE-2026-27962": {
			"cpe:2.3:a:redhat:ansible_automation_platform:2:*:*:*:*:*:*:*",
			"cpe:2.3:a:redhat:openshift_ai:*:*:*:*:*:*:*:*",
			"cpe:2.3:a:redhat:quay:3.12:*:el8:*:*:*:*:*",
			"cpe:2.3:a:redhat:quay:3:*:*:*:*:*:*:*",
			"cpe:2.3:a:redhat:satellite:6:*:*:*:*:*:*:*",
		},
		"CVE-2026-31938": {"cpe:2.3:a:redhat:advanced_cluster_security:4:*:*:*:*:*:*:*"},
		"CVE-2026-3909":  nil,
	}
	if len(result.Patches) != len(want) {
		t.Fatalf("got %d patches, want %d", len(result.Patches), len(want))
	}
	for _, p := range result.Patches {
		var got []string
		for _, cpe := range p.AffectedCPEs {
			got = append(got, cpe.CPENormalized)
		}
		slices.Sort(got)
		if !slices.Equal(got, want[p.CVEID]) {
			t.Errorf("%s: affected CPEs =\n%q\nwant\n%q", p.CVEID, got, want[p.CVEID])
		}
	}
}
