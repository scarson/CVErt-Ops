// ABOUTME: Direct tests for GetCVEVersionRanges: a CVE's vulnerable NVD CPE matches and its CNA affected entries.
// ABOUTME: Data goes in through the merge pipeline; running-on platform CPEs and other CVEs' rows stay out.
package store_test

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestGetCVEVersionRanges(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()

	const cveX, cveY = "CVE-2026-91001", "CVE-2026-91002"
	// cpeMatch (check_test.go) builds a vulnerable match with an exclusive end.
	alpha := cpeMatch("a:alpha:server", "2.0")
	alpha.VersionStartIncluding = "1.0" // a bound, not NULL, so the order below does not depend on NULLS LAST
	// The same CPE again with a later branch, so the order inside one CPE shows:
	// the query sorts by the version bounds after cpe_normalized.
	alphaLater := cpeMatch("a:alpha:server", "3.5")
	alphaLater.VersionStartIncluding = "3.0"
	beta := cpeMatch("a:beta:client", "3.1")
	platform := cpeMatch("o:linux:kernel", "")
	platform.Vulnerable = false // a "running on" platform CPE
	ingestPatch(t, tdb, "nvd", feed.CanonicalPatch{CVEID: cveX, CPEMatches: []feed.CPEMatch{beta, alphaLater, platform, alpha}})
	zetaVersions := []feed.CNAVersion{{Version: "1.0", LessThan: "1.4", Status: "affected", VersionType: "semver"}}
	acmeVersions := []feed.CNAVersion{{Version: "5.0", Status: "affected"}}
	ingestPatch(t, tdb, "mitre", feed.CanonicalPatch{CVEID: cveX, CNAAffected: []feed.CNAAffected{
		{Vendor: "zeta", Product: "tool", DefaultStatus: "unaffected", Versions: zetaVersions},
		{Vendor: "acme", Product: "widget", DefaultStatus: "unaffected", Versions: acmeVersions},
	}})
	other := cpeMatch("a:gamma:daemon", "9.0")
	ingestPatch(t, tdb, "nvd", feed.CanonicalPatch{CVEID: cveY, CPEMatches: []feed.CPEMatch{other}})

	t.Run("vulnerable_matches_only", func(t *testing.T) {
		matches, _, err := tdb.GetCVEVersionRanges(ctx, cveX)
		if err != nil {
			t.Fatalf("GetCVEVersionRanges: %v", err)
		}
		// Ordered by cpe_normalized, then the bounds; the platform match is left out.
		want := []feed.CPEMatch{alpha, alphaLater, beta}
		if len(matches) != len(want) {
			t.Fatalf("got %d matches %+v, want %d", len(matches), matches, len(want))
		}
		for i, m := range matches {
			if m.CveID != cveX || m.CpeNormalized != want[i].CPENormalized || !m.Vulnerable ||
				m.VersionStartIncluding.String != want[i].VersionStartIncluding ||
				m.VersionEndExcluding.String != want[i].VersionEndExcluding {
				t.Errorf("match %d = %+v, want %s from %q ending before %s", i, m, want[i].CPENormalized,
					want[i].VersionStartIncluding, want[i].VersionEndExcluding)
			}
		}
	})
	t.Run("cna_affected", func(t *testing.T) {
		_, cna, err := tdb.GetCVEVersionRanges(ctx, cveX)
		if err != nil {
			t.Fatalf("GetCVEVersionRanges: %v", err)
		}
		// Ordered by vendor, product.
		if len(cna) != 2 || cna[0].Vendor.String != "acme" || cna[0].Product.String != "widget" ||
			cna[1].Vendor.String != "zeta" || cna[1].Product.String != "tool" {
			t.Fatalf("CNA affected = %+v, want acme/widget then zeta/tool", cna)
		}
		for i, wantVersions := range [][]feed.CNAVersion{acmeVersions, zetaVersions} {
			a := cna[i]
			if a.CveID != cveX || a.DefaultStatus.String != "unaffected" {
				t.Errorf("entry %d %+v: want %s and default status unaffected", i, a, cveX)
			}
			var got []feed.CNAVersion
			if err := json.Unmarshal(a.Versions, &got); err != nil {
				t.Fatalf("entry %d versions %s: %v", i, a.Versions, err)
			}
			if !reflect.DeepEqual(got, wantVersions) {
				t.Errorf("entry %d versions = %+v, want %+v", i, got, wantVersions)
			}
		}
	})
	t.Run("other_cve_not_included", func(t *testing.T) {
		matches, cna, err := tdb.GetCVEVersionRanges(ctx, cveY)
		if err != nil {
			t.Fatalf("GetCVEVersionRanges: %v", err)
		}
		if len(matches) != 1 || matches[0].CpeNormalized != other.CPENormalized || len(cna) != 0 {
			t.Errorf("%s: matches %+v, CNA %+v; want only %s and no CNA entries", cveY, matches, cna, other.CPENormalized)
		}
	})
	t.Run("unknown_cve", func(t *testing.T) {
		matches, cna, err := tdb.GetCVEVersionRanges(ctx, "CVE-2026-91099")
		if err != nil {
			t.Fatalf("GetCVEVersionRanges: %v", err)
		}
		if len(matches) != 0 || len(cna) != 0 {
			t.Errorf("unknown CVE: matches %+v, CNA %+v; want none", matches, cna)
		}
	})
}
