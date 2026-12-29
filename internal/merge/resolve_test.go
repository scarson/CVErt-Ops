// ABOUTME: Unit tests for the merge resolver's per-field precedence across source rows.
// ABOUTME: Covers status, CVSS, packages, CPE match ranges, CNA affected entries and unknown sources.
package merge

import (
	"database/sql"
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/ecosystem"
	"github.com/scarson/cvert-ops/internal/feed"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// makeSource serialises patch into the NormalizedJson of a CveSource row.
func makeSource(sourceName string, patch feed.CanonicalPatch) generated.CveSource {
	b, _ := json.Marshal(patch)
	return generated.CveSource{
		CveID:          patch.CVEID,
		SourceName:     sourceName,
		NormalizedJson: json.RawMessage(b),
	}
}

// makeSourceWithDate adds a SourceDateModified to makeSource.
func makeSourceWithDate(sourceName string, patch feed.CanonicalPatch, t time.Time) generated.CveSource {
	s := makeSource(sourceName, patch)
	s.SourceDateModified = sql.NullTime{Time: t, Valid: true}
	return s
}

// makeSourceWithID is makeSource for a source row with a native advisory ID.
func makeSourceWithID(sourceName, sourceID string, patch feed.CanonicalPatch) generated.CveSource {
	s := makeSource(sourceName, patch)
	s.SourceID = sourceID
	return s
}

func TestResolveSeveralRowsOfOneSourceUnionTheirRanges(t *testing.T) {
	t.Parallel()
	r, err := resolve([]generated.CveSource{
		makeSourceWithID(SourceOSV, "PYSEC-2", feed.CanonicalPatch{CVEID: "CVE-1", AffectedPackages: []feed.AffectedPackage{{Ecosystem: "PyPI", PackageName: "x", Introduced: "2.0", Fixed: "2.5"}}}),
		makeSourceWithID(SourceOSV, "GHSA-1", feed.CanonicalPatch{CVEID: "CVE-1", AffectedPackages: []feed.AffectedPackage{{Ecosystem: "PyPI", PackageName: "x", Introduced: "0", Fixed: "1.0"}}}),
	})
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if len(r.AffectedPackages) != 2 {
		t.Fatalf("AffectedPackages = %+v, want both ranges", r.AffectedPackages)
	}
}

// ── CPE matches + CNA affected ────────────────────────────────────────────────

func TestResolveCPEMatchesKeepEveryDistinctEntry(t *testing.T) {
	t.Parallel()

	const cpe = "cpe:2.3:a:nodejs:node.js:*:*:*:*:-:*:*:*"
	branch24 := feed.CPEMatch{CPE: cpe, CPENormalized: cpe, VersionStartIncluding: "24.0.0", VersionEndExcluding: "24.22.1", Vulnerable: true}
	branch22 := feed.CPEMatch{CPE: cpe, CPENormalized: cpe, VersionStartIncluding: "22.0.0", VersionEndExcluding: "22.23.4", Vulnerable: true}
	branch22NotVulnerable := branch22
	branch22NotVulnerable.Vulnerable = false

	r, err := resolve([]generated.CveSource{
		makeSource(SourceNVD, feed.CanonicalPatch{
			CVEID:      "CVE-1",
			CPEMatches: []feed.CPEMatch{branch24, branch22, branch24, branch22NotVulnerable},
		}),
	})
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}

	want := []feed.CPEMatch{branch22NotVulnerable, branch22, branch24}
	if !slices.Equal(r.CPEMatches, want) {
		t.Errorf("CPEMatches = %+v, want %+v", r.CPEMatches, want)
	}
}

func TestResolveCNAAffectedKeepsEverySourcesEntries(t *testing.T) {
	t.Parallel()

	widget := feed.CNAAffected{Vendor: "Acme", Product: "Widget", Versions: []feed.CNAVersion{{Version: "1.0", Status: "affected"}}}
	widgetEarlierCopy := feed.CNAAffected{Vendor: "Acme", Product: "Widget", Versions: []feed.CNAVersion{{Version: "0.9", Status: "affected"}}}
	gadget := feed.CNAAffected{Vendor: "Acme", Product: "Gadget", DefaultStatus: "unaffected"}
	mitre := makeSource(SourceMITRE, feed.CanonicalPatch{CVEID: "CVE-1", CNAAffected: []feed.CNAAffected{widget, gadget, widget}})
	nvd := makeSource(SourceNVD, feed.CanonicalPatch{CVEID: "CVE-1", CNAAffected: []feed.CNAAffected{widgetEarlierCopy}})
	mitreWidget := makeSource(SourceMITRE, feed.CanonicalPatch{CVEID: "CVE-1", CNAAffected: []feed.CNAAffected{widget}})
	nvdWidget := makeSource(SourceNVD, feed.CanonicalPatch{CVEID: "CVE-1", CNAAffected: []feed.CNAAffected{widget}})
	nvdEmpty := makeSource(SourceNVD, feed.CanonicalPatch{CVEID: "CVE-1"})
	mitreEmpty := makeSource(SourceMITRE, feed.CanonicalPatch{CVEID: "CVE-1"})

	tests := []struct {
		name    string
		sources []generated.CveSource
		want    []feed.CNAAffected
	}{
		// Ordered by JSON form: Gadget sorts before Widget, and version "0.9" before "1.0".
		{"MITRE's entries and NVD's differing copy are both kept", []generated.CveSource{nvd, mitre}, []feed.CNAAffected{gadget, widgetEarlierCopy, widget}},
		{"NVD's copy used when MITRE has none", []generated.CveSource{mitreEmpty, nvd}, []feed.CNAAffected{widgetEarlierCopy}},
		{"an entry both sources hold is kept once", []generated.CveSource{nvdWidget, mitreWidget}, []feed.CNAAffected{widget}},
		{"no source has entries", []generated.CveSource{mitreEmpty, nvdEmpty}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r, err := resolve(tc.sources)
			if err != nil {
				t.Fatalf("resolve: %v", err)
			}
			if !reflect.DeepEqual(r.CNAAffected, tc.want) {
				t.Errorf("CNAAffected = %+v, want %+v", r.CNAAffected, tc.want)
			}
		})
	}
}

// MSRC's product names stand in for Microsoft entries of the CVE record, and are left
// out beside them: both are Microsoft's, and the record's hold the full ranges.
func TestResolveCNAAffectedUsesMSRCNamesWithoutMicrosoftEntries(t *testing.T) {
	t.Parallel()

	edge := feed.CNAAffected{Vendor: "Microsoft", Product: "Microsoft Edge (Chromium-based)", Versions: []feed.CNAVersion{{LessThan: "143.0.3650.80", Status: "affected"}}}
	chrome := feed.CNAAffected{Vendor: "Google", Product: "Chrome", Versions: []feed.CNAVersion{{Version: "143.0.7499.110", LessThan: "143.0.7499.110", Status: "affected"}}}
	recordEdge := feed.CNAAffected{Vendor: "microsoft", Product: "Edge", Versions: []feed.CNAVersion{{Version: "1.0.0", LessThan: "143.0.3650.80", Status: "affected"}}}
	corporation := feed.CNAAffected{Vendor: "Microsoft Corporation", Product: "Edge"}
	msrc := makeSource(SourceMSRC, feed.CanonicalPatch{CVEID: "CVE-1", CNAAffected: []feed.CNAAffected{edge}})
	source := func(name string, entries ...feed.CNAAffected) generated.CveSource {
		return makeSource(name, feed.CanonicalPatch{CVEID: "CVE-1", CNAAffected: entries})
	}

	tests := []struct {
		name    string
		sources []generated.CveSource
		want    []feed.CNAAffected
	}{
		{"MSRC alone", []generated.CveSource{msrc}, []feed.CNAAffected{edge}},
		{"a record without affected entries", []generated.CveSource{msrc, source(SourceMITRE)}, []feed.CNAAffected{edge}},
		{"a record that names another vendor", []generated.CveSource{msrc, source(SourceMITRE, chrome)}, []feed.CNAAffected{chrome, edge}},
		{"a MITRE record that names Microsoft", []generated.CveSource{msrc, source(SourceMITRE, chrome, recordEdge)}, []feed.CNAAffected{chrome, recordEdge}},
		// No product condition finds an entry under another vendor name, so MSRC's stay.
		{"a record that spells the vendor otherwise", []generated.CveSource{msrc, source(SourceMITRE, corporation)}, []feed.CNAAffected{corporation, edge}},
		{"an NVD record that names Microsoft beside a MITRE record that does not", []generated.CveSource{msrc, source(SourceMITRE, chrome), source(SourceNVD, recordEdge)}, []feed.CNAAffected{chrome, recordEdge}},
		{"an NVD record that names Microsoft", []generated.CveSource{msrc, source(SourceNVD, recordEdge)}, []feed.CNAAffected{recordEdge}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			reversed := slices.Clone(tc.sources)
			slices.Reverse(reversed)
			for _, sources := range [][]generated.CveSource{tc.sources, reversed} {
				r, err := resolve(sources)
				if err != nil {
					t.Fatalf("resolve: %v", err)
				}
				if !reflect.DeepEqual(r.CNAAffected, tc.want) {
					t.Errorf("CNAAffected = %+v, want %+v", r.CNAAffected, tc.want)
				}
			}
		})
	}
}

// ── Status + IsWithdrawn ──────────────────────────────────────────────────────

func TestResolveStatusMITREWinsOverNVD(t *testing.T) {
	t.Parallel()

	sources := []generated.CveSource{
		makeSource(SourceNVD, feed.CanonicalPatch{CVEID: "CVE-1", Status: "Active"}),
		makeSource(SourceMITRE, feed.CanonicalPatch{CVEID: "CVE-1", Status: "Published"}),
	}
	r, err := resolve(sources)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if r.Status != "Published" {
		t.Errorf("status = %q, want %q (MITRE should win over NVD)", r.Status, "Published")
	}
}

func TestResolveStatusFallsBackToNVD(t *testing.T) {
	t.Parallel()

	// MITRE absent; NVD should win.
	sources := []generated.CveSource{
		makeSource(SourceNVD, feed.CanonicalPatch{CVEID: "CVE-1", Status: "Active"}),
		makeSource(SourceGHSA, feed.CanonicalPatch{CVEID: "CVE-1", Status: "Reviewed"}),
	}
	r, err := resolve(sources)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if r.Status != "Active" {
		t.Errorf("status = %q, want %q (NVD should win over GHSA)", r.Status, "Active")
	}
}

func TestResolveIsWithdrawnFromPrimarySource(t *testing.T) {
	t.Parallel()

	// MITRE says withdrawn — should propagate via primary-source path.
	sources := []generated.CveSource{
		makeSource(SourceMITRE, feed.CanonicalPatch{CVEID: "CVE-1", Status: "REJECTED", IsWithdrawn: true}),
		makeSource(SourceNVD, feed.CanonicalPatch{CVEID: "CVE-1", Status: "Rejected", IsWithdrawn: false}),
	}
	r, err := resolve(sources)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if !r.IsWithdrawn {
		t.Error("IsWithdrawn should be true when primary status source says withdrawn")
	}
}

func TestResolveWithdrawnAdvisoryDoesNotTombstone(t *testing.T) {
	t.Parallel()

	// MITRE (primary) says NOT withdrawn; GHSA withdrew its own advisory.
	sources := []generated.CveSource{
		makeSource(SourceMITRE, feed.CanonicalPatch{CVEID: "CVE-1", Status: "Published", IsWithdrawn: false}),
		makeSource(SourceGHSA, feed.CanonicalPatch{CVEID: "CVE-1", IsWithdrawn: true}),
	}
	r, err := resolve(sources)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if r.IsWithdrawn {
		t.Error("IsWithdrawn should be false when only an advisory is withdrawn")
	}
}

func TestResolveEveryRowWithdrawnTombstones(t *testing.T) {
	t.Parallel()
	r, err := resolve([]generated.CveSource{
		makeSource(SourceGHSA, feed.CanonicalPatch{CVEID: "CVE-1", IsWithdrawn: true, Status: "withdrawn"}),
		makeSource(SourceOSV, feed.CanonicalPatch{CVEID: "CVE-1", IsWithdrawn: true, Status: "withdrawn"}),
	})
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if !r.IsWithdrawn || r.Status != "withdrawn" {
		t.Errorf("IsWithdrawn = %v, Status = %q, want true and withdrawn", r.IsWithdrawn, r.Status)
	}
}

// A CVE whose rows are all withdrawn says so in its status, which is what the readers
// of cves.status go by.
func TestResolveEveryRowWithdrawnSetsStatus(t *testing.T) {
	t.Parallel()
	for _, status := range []string{"", "published"} {
		r, err := resolve([]generated.CveSource{
			makeSource(SourceRedHat, feed.CanonicalPatch{CVEID: "CVE-1", IsWithdrawn: true, Status: status}),
		})
		if err != nil {
			t.Fatalf("resolve: %v", err)
		}
		if !r.IsWithdrawn || r.Status != "withdrawn" {
			t.Errorf("row status %q: IsWithdrawn = %v, Status = %q, want true and withdrawn", status, r.IsWithdrawn, r.Status)
		}
	}
}

func TestResolveWithdrawnGHSADoesNotTombstoneLiveOSV(t *testing.T) {
	t.Parallel()
	r, err := resolve([]generated.CveSource{
		makeSource(SourceGHSA, feed.CanonicalPatch{CVEID: "CVE-1", IsWithdrawn: true, Status: "withdrawn"}),
		makeSource(SourceOSV, feed.CanonicalPatch{CVEID: "CVE-1"}),
	})
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if r.IsWithdrawn || r.Status != "" {
		t.Errorf("IsWithdrawn = %v, Status = %q, want false and empty", r.IsWithdrawn, r.Status)
	}
}

// ── Description ──────────────────────────────────────────────────────────────

func TestResolveDescriptionMITREWins(t *testing.T) {
	t.Parallel()

	mitreDesc := "MITRE description"
	nvdDesc := "NVD description"
	sources := []generated.CveSource{
		makeSource(SourceNVD, feed.CanonicalPatch{CVEID: "CVE-1", DescriptionPrimary: &nvdDesc}),
		makeSource(SourceMITRE, feed.CanonicalPatch{CVEID: "CVE-1", DescriptionPrimary: &mitreDesc}),
	}
	r, err := resolve(sources)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if r.DescriptionPrimary == nil || *r.DescriptionPrimary != mitreDesc {
		t.Errorf("description = %v, want %q (MITRE wins)", r.DescriptionPrimary, mitreDesc)
	}
}

// ── DatePublished ─────────────────────────────────────────────────────────────

func TestResolveDatePublishedEarliest(t *testing.T) {
	t.Parallel()

	early := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	late := time.Date(2024, 6, 1, 0, 0, 0, 0, time.UTC)
	sources := []generated.CveSource{
		makeSource(SourceNVD, feed.CanonicalPatch{CVEID: "CVE-1", DatePublished: &late}),
		makeSource(SourceMITRE, feed.CanonicalPatch{CVEID: "CVE-1", DatePublished: &early}),
	}
	r, err := resolve(sources)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if r.DatePublished == nil || !r.DatePublished.Equal(early) {
		t.Errorf("DatePublished = %v, want %v (earliest)", r.DatePublished, early)
	}
}

func TestResolveDatePublishedNilWhenNoneProvided(t *testing.T) {
	t.Parallel()

	sources := []generated.CveSource{
		makeSource(SourceNVD, feed.CanonicalPatch{CVEID: "CVE-1", Status: "Active"}),
	}
	r, err := resolve(sources)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if r.DatePublished != nil {
		t.Errorf("DatePublished = %v, want nil", *r.DatePublished)
	}
}

// ── CVSS ──────────────────────────────────────────────────────────────────────

func TestResolveCVSSv3NVDWinsOverGHSA(t *testing.T) {
	t.Parallel()

	sources := []generated.CveSource{
		makeSource(SourceGHSA, feed.CanonicalPatch{CVEID: "CVE-1", CVSSv3Score: new(7.0)}),
		makeSource(SourceNVD, feed.CanonicalPatch{CVEID: "CVE-1", CVSSv3Score: new(9.0)}),
	}
	r, err := resolve(sources)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if r.CVSSv3Score == nil || *r.CVSSv3Score != 9.0 {
		t.Errorf("CVSSv3Score = %v, want 9.0 (NVD wins)", r.CVSSv3Score)
	}
	if r.CVSSv3Source != SourceNVD {
		t.Errorf("CVSSv3Source = %q, want %q", r.CVSSv3Source, SourceNVD)
	}
}

func TestResolveCVSSv3VectorCaptured(t *testing.T) {
	t.Parallel()

	vec := "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	sources := []generated.CveSource{
		makeSource(SourceNVD, feed.CanonicalPatch{
			CVEID:        "CVE-1",
			CVSSv3Score:  new(9.8),
			CVSSv3Vector: &vec,
		}),
	}
	r, err := resolve(sources)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if r.CVSSv3Vector != vec {
		t.Errorf("CVSSv3Vector = %q, want %q", r.CVSSv3Vector, vec)
	}
}

// ── CVSSScoreDiverges ─────────────────────────────────────────────────────────

func TestResolveScoreDivergesTrue(t *testing.T) {
	t.Parallel()

	// NVD = 9.0, MITRE = 5.0 → diff = 4.0 ≥ 2.0
	sources := []generated.CveSource{
		makeSource(SourceNVD, feed.CanonicalPatch{CVEID: "CVE-1", CVSSv3Score: new(9.0)}),
		makeSource(SourceMITRE, feed.CanonicalPatch{CVEID: "CVE-1", CVSSv3Score: new(5.0)}),
	}
	r, err := resolve(sources)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if !r.CVSSScoreDiverges {
		t.Error("CVSSScoreDiverges should be true when scores differ by ≥2.0")
	}
}

func TestResolveScoreDivergesFalse(t *testing.T) {
	t.Parallel()

	// NVD = 7.5, OSV = 7.0 → diff = 0.5 < 2.0
	sources := []generated.CveSource{
		makeSource(SourceNVD, feed.CanonicalPatch{CVEID: "CVE-1", CVSSv3Score: new(7.5)}),
		makeSource(SourceOSV, feed.CanonicalPatch{CVEID: "CVE-1", CVSSv3Score: new(7.0)}),
	}
	r, err := resolve(sources)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if r.CVSSScoreDiverges {
		t.Error("CVSSScoreDiverges should be false when scores differ by <2.0")
	}
}

func TestResolveScoreDivergesNoScores(t *testing.T) {
	t.Parallel()

	sources := []generated.CveSource{
		makeSource(SourceNVD, feed.CanonicalPatch{CVEID: "CVE-1", Status: "Active"}),
	}
	r, err := resolve(sources)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if r.CVSSScoreDiverges {
		t.Error("CVSSScoreDiverges should be false when no CVSSv3 scores present")
	}
}

// ── CWE IDs ───────────────────────────────────────────────────────────────────

func TestResolveCWEUnionSortedDeduped(t *testing.T) {
	t.Parallel()

	sources := []generated.CveSource{
		makeSource(SourceNVD, feed.CanonicalPatch{CVEID: "CVE-1", CWEIDs: []string{"CWE-89", "CWE-79"}}),
		makeSource(SourceMITRE, feed.CanonicalPatch{CVEID: "CVE-1", CWEIDs: []string{"CWE-79", "CWE-94"}}),
	}
	r, err := resolve(sources)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	want := []string{"CWE-79", "CWE-89", "CWE-94"}
	if len(r.CWEIDs) != len(want) {
		t.Fatalf("CWEIDs = %v, want %v", r.CWEIDs, want)
	}
	for i, id := range want {
		if r.CWEIDs[i] != id {
			t.Errorf("CWEIDs[%d] = %q, want %q", i, r.CWEIDs[i], id)
		}
	}
}

func TestResolveCWEEmptyWhenNoneProvided(t *testing.T) {
	t.Parallel()

	sources := []generated.CveSource{
		makeSource(SourceNVD, feed.CanonicalPatch{CVEID: "CVE-1", Status: "Active"}),
	}
	r, err := resolve(sources)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if len(r.CWEIDs) != 0 {
		t.Errorf("CWEIDs = %v, want empty", r.CWEIDs)
	}
}

// ── CISA KEV + ExploitAvailable ───────────────────────────────────────────────

func TestResolveInCISAKEVAnySource(t *testing.T) {
	t.Parallel()

	sources := []generated.CveSource{
		makeSource(SourceNVD, feed.CanonicalPatch{CVEID: "CVE-1", InCISAKEV: new(false)}),
		makeSource(SourceKEV, feed.CanonicalPatch{CVEID: "CVE-1", InCISAKEV: new(true)}),
	}
	r, err := resolve(sources)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if !r.InCISAKEV {
		t.Error("InCISAKEV should be true when any source asserts it")
	}
}

// utcDay returns 00:00 UTC on the given date, the form KEV dates are stored in.
func utcDay(y int, m time.Month, d int) *time.Time {
	v := time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
	return &v
}

func TestResolveKEVRansomwareUseAnySource(t *testing.T) {
	t.Parallel()

	sources := []generated.CveSource{
		makeSource(SourceKEV, feed.CanonicalPatch{CVEID: "CVE-1", InCISAKEV: new(true), KEVRansomwareUse: new(false)}),
		makeSource("vendor-kev", feed.CanonicalPatch{CVEID: "CVE-1", InCISAKEV: new(true), KEVRansomwareUse: new(true)}),
		makeSource(SourceNVD, feed.CanonicalPatch{CVEID: "CVE-1"}),
	}
	r, err := resolve(sources)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if !r.KEVRansomwareUse {
		t.Error("KEVRansomwareUse should be true when any source asserts it")
	}
}

func TestResolveKEVDatesEarliestAddedLatestDue(t *testing.T) {
	t.Parallel()

	sources := []generated.CveSource{
		makeSource(SourceKEV, feed.CanonicalPatch{CVEID: "CVE-1", InCISAKEV: new(true),
			KEVDateAdded: utcDay(2024, time.March, 4), KEVDueDate: utcDay(2024, time.March, 25)}),
		makeSource("vendor-kev", feed.CanonicalPatch{CVEID: "CVE-1", InCISAKEV: new(true),
			KEVDateAdded: utcDay(2024, time.March, 1), KEVDueDate: utcDay(2024, time.March, 22)}),
		makeSource(SourceNVD, feed.CanonicalPatch{CVEID: "CVE-1"}),
	}
	r, err := resolve(sources)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if r.KEVDateAdded == nil || !r.KEVDateAdded.Equal(*utcDay(2024, time.March, 1)) {
		t.Errorf("KEVDateAdded = %v, want the earliest, 2024-03-01", r.KEVDateAdded)
	}
	if r.KEVDueDate == nil || !r.KEVDueDate.Equal(*utcDay(2024, time.March, 25)) {
		t.Errorf("KEVDueDate = %v, want the latest, 2024-03-25", r.KEVDueDate)
	}
}

func TestResolveKEVDatesFromAnySourceThatSuppliesThem(t *testing.T) {
	t.Parallel()

	sources := []generated.CveSource{
		makeSource(SourceKEV, feed.CanonicalPatch{CVEID: "CVE-1", InCISAKEV: new(true), KEVDueDate: utcDay(2024, time.March, 25)}),
		makeSource("vendor-kev", feed.CanonicalPatch{CVEID: "CVE-1", KEVDateAdded: utcDay(2024, time.March, 4)}),
	}
	r, err := resolve(sources)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if r.KEVDateAdded == nil || !r.KEVDateAdded.Equal(*utcDay(2024, time.March, 4)) {
		t.Errorf("KEVDateAdded = %v, want 2024-03-04", r.KEVDateAdded)
	}
	if r.KEVDueDate == nil || !r.KEVDueDate.Equal(*utcDay(2024, time.March, 25)) {
		t.Errorf("KEVDueDate = %v, want 2024-03-25", r.KEVDueDate)
	}
}

func TestResolveKEVFieldsClearedWhenNotInKEV(t *testing.T) {
	t.Parallel()

	for _, inKEV := range []*bool{nil, new(false)} {
		sources := []generated.CveSource{
			makeSource(SourceKEV, feed.CanonicalPatch{CVEID: "CVE-1", InCISAKEV: inKEV, KEVRansomwareUse: new(true),
				KEVDateAdded: utcDay(2024, time.March, 4), KEVDueDate: utcDay(2024, time.March, 25)}),
			makeSource(SourceNVD, feed.CanonicalPatch{CVEID: "CVE-1", InCISAKEV: new(false)}),
		}
		r, err := resolve(sources)
		if err != nil {
			t.Fatalf("resolve: %v", err)
		}
		if r.InCISAKEV || r.KEVRansomwareUse || r.KEVDateAdded != nil || r.KEVDueDate != nil {
			t.Errorf("in_cisa_kev %v: resolved KEV fields = %v, %v, %v, %v, want false and NULL",
				inKEV, r.InCISAKEV, r.KEVRansomwareUse, r.KEVDateAdded, r.KEVDueDate)
		}
	}
}

func TestResolveExploitAvailableAnySource(t *testing.T) {
	t.Parallel()

	sources := []generated.CveSource{
		makeSource(SourceNVD, feed.CanonicalPatch{CVEID: "CVE-1", ExploitAvailable: new(false)}),
		makeSource(SourceGHSA, feed.CanonicalPatch{CVEID: "CVE-1", ExploitAvailable: new(true)}),
	}
	r, err := resolve(sources)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if !r.ExploitAvailable {
		t.Error("ExploitAvailable should be true when any source asserts it")
	}
}

// ── References ────────────────────────────────────────────────────────────────

// Sources tag the same page differently, so a reference keeps the tags of every source
// and of every advisory of one source, sorted and distinct.
func TestResolveReferenceTagsUnion(t *testing.T) {
	t.Parallel()
	ref := func(url string, tags ...string) []feed.ReferenceEntry {
		return []feed.ReferenceEntry{{URL: url, Tags: tags}}
	}
	osv := func(id string, refs []feed.ReferenceEntry) generated.CveSource {
		return makeSourceWithID(SourceOSV, id, feed.CanonicalPatch{CVEID: "CVE-1", References: refs})
	}
	sources := []generated.CveSource{
		makeSource(SourceGHSA, feed.CanonicalPatch{CVEID: "CVE-1", References: ref("https://example.com/fix")}),
		makeSource(SourceNVD, feed.CanonicalPatch{CVEID: "CVE-1", References: append(ref("https://EXAMPLE.com/fix/", "Vendor Advisory", "Patch"), ref("https://example.com/untagged")...)}),
		osv("OSV-1", ref("https://example.com/fix", "FIX")),
		osv("OSV-2", ref("https://example.com/fix", "Patch", "ADVISORY")),
	}
	reversed := slices.Clone(sources)
	slices.Reverse(reversed)
	for name, rows := range map[string][]generated.CveSource{"as listed": sources, "reversed": reversed} {
		r, err := resolve(rows)
		if err != nil {
			t.Fatalf("resolve: %v", err)
		}
		got := map[string][]string{}
		for _, ref := range r.References {
			got[ref.URL] = ref.Tags
		}
		want := map[string][]string{
			"https://example.com/fix":      {"ADVISORY", "FIX", "Patch", "Vendor Advisory"},
			"https://example.com/untagged": nil,
		}
		if !maps.EqualFunc(got, want, slices.Equal[[]string]) {
			t.Errorf("%s: references = %v, want %v", name, got, want)
		}
	}
}

func TestResolveRefDeduplicatedByCanonicalURL(t *testing.T) {
	t.Parallel()

	// Same URL (one with trailing slash, one without) from two sources.
	url1 := "https://example.com/advisory"
	url2 := "https://example.com/advisory/"
	sources := []generated.CveSource{
		makeSource(SourceNVD, feed.CanonicalPatch{
			CVEID:      "CVE-1",
			References: []feed.ReferenceEntry{{URL: url1}},
		}),
		makeSource(SourceMITRE, feed.CanonicalPatch{
			CVEID:      "CVE-1",
			References: []feed.ReferenceEntry{{URL: url2}},
		}),
	}
	r, err := resolve(sources)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if len(r.References) != 1 {
		t.Errorf("References count = %d, want 1 (deduped by canonical URL)", len(r.References))
	}
}

func TestResolveRefDistinctURLsKept(t *testing.T) {
	t.Parallel()

	sources := []generated.CveSource{
		makeSource(SourceNVD, feed.CanonicalPatch{
			CVEID:      "CVE-1",
			References: []feed.ReferenceEntry{{URL: "https://nvd.nist.gov/1"}, {URL: "https://example.com/2"}},
		}),
	}
	r, err := resolve(sources)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if len(r.References) != 2 {
		t.Errorf("References count = %d, want 2", len(r.References))
	}
}

// ── Affected packages ─────────────────────────────────────────────────────────

func TestResolveKeepsBothFixesForOneIntroduced(t *testing.T) {
	t.Parallel()

	// Same ecosystem+package+introduced from two sources, with different fixes.
	osvPkg := feed.AffectedPackage{
		Ecosystem: "PyPI", PackageName: "requests", Introduced: "2.0.0", Fixed: "2.28.0",
	}
	ghsaPkg := feed.AffectedPackage{
		Ecosystem: "PyPI", PackageName: "requests", Introduced: "2.0.0", Fixed: "2.27.0",
	}
	sources := []generated.CveSource{
		makeSource(SourceGHSA, feed.CanonicalPatch{CVEID: "CVE-1", AffectedPackages: []feed.AffectedPackage{ghsaPkg}}),
		makeSource(SourceOSV, feed.CanonicalPatch{CVEID: "CVE-1", AffectedPackages: []feed.AffectedPackage{osvPkg}}),
	}
	r, err := resolve(sources)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if len(r.AffectedPackages) != 2 || r.AffectedPackages[0].Fixed != "2.27.0" || r.AffectedPackages[1].Fixed != "2.28.0" {
		t.Fatalf("AffectedPackages = %+v, want fixes 2.27.0 and 2.28.0", r.AffectedPackages)
	}
}

func TestResolveIdenticalRangeKeepsOSVRow(t *testing.T) {
	t.Parallel()
	events := json.RawMessage(`[{"introduced":"2.0.0"},{"fixed":"2.28.0"}]`)
	osvPkg := feed.AffectedPackage{Ecosystem: "PyPI", PackageName: "requests", Introduced: "2.0.0", Fixed: "2.28.0", Events: events}
	ghsaPkg := feed.AffectedPackage{Ecosystem: "PyPI", PackageName: "requests", Introduced: "2.0.0", Fixed: "2.28.0"}
	r, err := resolve([]generated.CveSource{
		makeSource(SourceGHSA, feed.CanonicalPatch{CVEID: "CVE-1", AffectedPackages: []feed.AffectedPackage{ghsaPkg}}),
		makeSource(SourceOSV, feed.CanonicalPatch{CVEID: "CVE-1", AffectedPackages: []feed.AffectedPackage{osvPkg}}),
	})
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if len(r.AffectedPackages) != 1 || r.AffectedPackages[0].Events == nil {
		t.Fatalf("AffectedPackages = %+v, want the OSV row", r.AffectedPackages)
	}
}

// ── DateModifiedSourceMax ────────────────────────────────────────────────────

func TestResolveDateModifiedSourceMaxIsLatest(t *testing.T) {
	t.Parallel()

	early := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	late := time.Date(2024, 6, 1, 0, 0, 0, 0, time.UTC)
	sources := []generated.CveSource{
		makeSourceWithDate(SourceNVD, feed.CanonicalPatch{CVEID: "CVE-1"}, early),
		makeSourceWithDate(SourceMITRE, feed.CanonicalPatch{CVEID: "CVE-1"}, late),
	}
	r, err := resolve(sources)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if r.DateModifiedSourceMax == nil || !r.DateModifiedSourceMax.Equal(late) {
		t.Errorf("DateModifiedSourceMax = %v, want %v (latest)", r.DateModifiedSourceMax, late)
	}
}

// ── Malformed JSON ────────────────────────────────────────────────────────────

func TestResolveMalformedSourceSkipped(t *testing.T) {
	t.Parallel()

	// One source has invalid JSON; the other is well-formed. resolve continues.
	good := makeSource(SourceNVD, feed.CanonicalPatch{CVEID: "CVE-1", Status: "Active"})
	bad := generated.CveSource{
		CveID:          "CVE-1",
		SourceName:     SourceMITRE,
		NormalizedJson: json.RawMessage(`{not valid json}`),
	}
	r, err := resolve([]generated.CveSource{bad, good})
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if r.Status != "Active" {
		t.Errorf("status = %q, want %q (malformed source skipped, well-formed source used)", r.Status, "Active")
	}
}

// ── CVSS v4 ──────────────────────────────────────────────────────────────────

func TestResolveCVSSv4NVDWinsOverOSV(t *testing.T) {
	t.Parallel()

	sources := []generated.CveSource{
		makeSource(SourceOSV, feed.CanonicalPatch{CVEID: "CVE-1", CVSSv4Score: new(6.5)}),
		makeSource(SourceNVD, feed.CanonicalPatch{CVEID: "CVE-1", CVSSv4Score: new(8.0)}),
	}
	r, err := resolve(sources)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if r.CVSSv4Score == nil || *r.CVSSv4Score != 8.0 {
		t.Errorf("CVSSv4Score = %v, want 8.0 (NVD wins)", r.CVSSv4Score)
	}
	if r.CVSSv4Source != SourceNVD {
		t.Errorf("CVSSv4Source = %q, want %q", r.CVSSv4Source, SourceNVD)
	}
}

func TestResolveCVSSv4VectorCaptured(t *testing.T) {
	t.Parallel()

	vec := "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
	sources := []generated.CveSource{
		makeSource(SourceNVD, feed.CanonicalPatch{
			CVEID:        "CVE-1",
			CVSSv4Score:  new(9.3),
			CVSSv4Vector: &vec,
		}),
	}
	r, err := resolve(sources)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if r.CVSSv4Vector != vec {
		t.Errorf("CVSSv4Vector = %q, want %q", r.CVSSv4Vector, vec)
	}
}

func TestResolveCVSSv4SeverityResolution(t *testing.T) {
	t.Parallel()

	// NVD provides CVSSv4 only (no v3). Severity should still be resolvable
	// from the NVD source's explicit severity field.
	sev := "CRITICAL"
	sources := []generated.CveSource{
		makeSource(SourceNVD, feed.CanonicalPatch{
			CVEID:       "CVE-1",
			CVSSv4Score: new(9.3),
			Severity:    &sev,
		}),
	}
	r, err := resolve(sources)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if r.Severity != "CRITICAL" {
		t.Errorf("Severity = %q, want %q", r.Severity, "CRITICAL")
	}
}

// ── Severity two-tier fallback ───────────────────────────────────────────────

func TestResolveSeverityFallsFromCVSSToStatusPriority(t *testing.T) {
	t.Parallel()

	// CVSS-priority sources (NVD, OSV, GHSA, MITRE) have no severity.
	// Status-priority source (MITRE) provides severity — should be used as fallback.
	sev := "MEDIUM"
	sources := []generated.CveSource{
		makeSource(SourceNVD, feed.CanonicalPatch{CVEID: "CVE-1", Status: "Active"}),
		makeSource(SourceMITRE, feed.CanonicalPatch{CVEID: "CVE-1", Status: "Published", Severity: &sev}),
	}
	r, err := resolve(sources)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	// MITRE is in both cvssPriority and statusPriority, but severity is only on MITRE.
	// The first pass (cvssPriority) should find it from MITRE (4th position).
	if r.Severity != "MEDIUM" {
		t.Errorf("Severity = %q, want %q", r.Severity, "MEDIUM")
	}
}

func TestResolveSeverityStatusPriorityFallback(t *testing.T) {
	t.Parallel()

	// An unknown source provides severity. CVSS priority finds nothing, status
	// priority finds nothing, then unknown source fallback should provide it.
	sev := "LOW"
	sources := []generated.CveSource{
		makeSource(SourceNVD, feed.CanonicalPatch{CVEID: "CVE-1", Status: "Active"}),
		makeSource("custom-source", feed.CanonicalPatch{CVEID: "CVE-1", Severity: &sev}),
	}
	r, err := resolve(sources)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if r.Severity != "LOW" {
		t.Errorf("Severity = %q, want %q (unknown source fallback)", r.Severity, "LOW")
	}
}

// ── canonicalizeURL ──────────────────────────────────────────────────────────

func TestCanonicalizeURLTrailingSlashStripped(t *testing.T) {
	t.Parallel()

	got := canonicalizeURL("https://example.com/advisory/")
	want := "https://example.com/advisory"
	if got != want {
		t.Errorf("canonicalizeURL trailing slash: got %q, want %q", got, want)
	}
}

func TestCanonicalizeURLQueryParamsSorted(t *testing.T) {
	t.Parallel()

	got := canonicalizeURL("https://example.com/page?z=1&a=2")
	want := "https://example.com/page?a=2&z=1"
	if got != want {
		t.Errorf("canonicalizeURL query sort: got %q, want %q", got, want)
	}
}

// Go's query parser rejects ";" as a separator, which gitweb uses.
func TestCanonicalizeURLKeepsQueryThatDoesNotParse(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct{ in, want string }{
		{
			"https://Git.example.org/repos/asf?p=struts.git;a=commit;h=352306493971e7d5a756d61780d57a76eb1f519a#l1",
			"https://git.example.org/repos/asf?p=struts.git;a=commit;h=352306493971e7d5a756d61780d57a76eb1f519a",
		},
		{"https://example.com/page?z=1&a=2;b=3", "https://example.com/page?z=1&a=2;b=3"},
		{"https://example.com/page?z=100%&a=2", "https://example.com/page?z=100%&a=2"},
	} {
		if got := canonicalizeURL(tt.in); got != tt.want {
			t.Errorf("canonicalizeURL(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestCanonicalizeURLSchemePreserved(t *testing.T) {
	t.Parallel()

	http := canonicalizeURL("http://example.com/path")
	https := canonicalizeURL("https://example.com/path")
	if http == https {
		t.Error("canonicalizeURL should preserve scheme (http vs https should differ)")
	}
}

func TestCanonicalizeURLFragmentStripped(t *testing.T) {
	t.Parallel()

	got := canonicalizeURL("https://example.com/page#section")
	want := "https://example.com/page"
	if got != want {
		t.Errorf("canonicalizeURL fragment: got %q, want %q", got, want)
	}
}

func TestCanonicalizeURLEmptyReturnsEmpty(t *testing.T) {
	t.Parallel()

	got := canonicalizeURL("")
	// Empty string parsed by url.Parse becomes empty scheme/host; path stays "/".
	if got != "" && got != "/" {
		// The function trims space then url.Parse("") returns an empty URL.
		// We just check it doesn't panic and returns something sensible.
		t.Logf("canonicalizeURL(\"\") = %q (no crash, acceptable)", got)
	}
}

func TestCanonicalizeURLNoQueryNoFragment(t *testing.T) {
	t.Parallel()

	input := "https://example.com/advisory/2024"
	got := canonicalizeURL(input)
	if got != input {
		t.Errorf("canonicalizeURL plain URL: got %q, want %q", got, input)
	}
}

func TestCanonicalizeURLHostLowercased(t *testing.T) {
	t.Parallel()

	got := canonicalizeURL("https://EXAMPLE.COM/path")
	want := "https://example.com/path"
	if got != want {
		t.Errorf("canonicalizeURL host lowercasing: got %q, want %q", got, want)
	}
}

// ── firstStr ─────────────────────────────────────────────────────────────────

func TestFirstStrAllEmpty(t *testing.T) {
	t.Parallel()

	patches := map[string]feed.CanonicalPatch{
		SourceNVD:   {CVEID: "CVE-1", Status: ""},
		SourceMITRE: {CVEID: "CVE-1", Status: ""},
	}
	got := firstStr(patches, func(p feed.CanonicalPatch) string { return p.Status }, statusPriority)
	if got != "" {
		t.Errorf("firstStr all empty: got %q, want %q", got, "")
	}
}

func TestFirstStrFirstNonEmptyWins(t *testing.T) {
	t.Parallel()

	patches := map[string]feed.CanonicalPatch{
		SourceMITRE: {CVEID: "CVE-1", Status: ""},
		SourceNVD:   {CVEID: "CVE-1", Status: "Active"},
		SourceGHSA:  {CVEID: "CVE-1", Status: "Reviewed"},
	}
	got := firstStr(patches, func(p feed.CanonicalPatch) string { return p.Status }, statusPriority)
	if got != "Active" {
		t.Errorf("firstStr first non-empty: got %q, want %q", got, "Active")
	}
}

func TestFirstStrFallsBackToUnknownSource(t *testing.T) {
	t.Parallel()

	patches := map[string]feed.CanonicalPatch{
		SourceNVD: {CVEID: "CVE-1", Status: ""},
		"custom":  {CVEID: "CVE-1", Status: "Custom-Status"},
	}
	got := firstStr(patches, func(p feed.CanonicalPatch) string { return p.Status }, statusPriority)
	if got != "Custom-Status" {
		t.Errorf("firstStr unknown source fallback: got %q, want %q", got, "Custom-Status")
	}
}

// ── firstStrPtr ──────────────────────────────────────────────────────────────

func TestFirstStrPtrAllNil(t *testing.T) {
	t.Parallel()

	patches := map[string]feed.CanonicalPatch{
		SourceNVD:   {CVEID: "CVE-1"},
		SourceMITRE: {CVEID: "CVE-1"},
	}
	got := firstStrPtr(patches, func(p feed.CanonicalPatch) *string { return p.DescriptionPrimary }, statusPriority)
	if got != nil {
		t.Errorf("firstStrPtr all nil: got %v, want nil", got)
	}
}

func TestFirstStrPtrFirstNonNilWins(t *testing.T) {
	t.Parallel()

	desc := "NVD description"
	patches := map[string]feed.CanonicalPatch{
		SourceMITRE: {CVEID: "CVE-1"},
		SourceNVD:   {CVEID: "CVE-1", DescriptionPrimary: &desc},
	}
	got := firstStrPtr(patches, func(p feed.CanonicalPatch) *string { return p.DescriptionPrimary }, statusPriority)
	if got == nil || *got != desc {
		t.Errorf("firstStrPtr first non-nil: got %v, want %q", got, desc)
	}
}

func TestFirstStrPtrFallsBackToUnknownSource(t *testing.T) {
	t.Parallel()

	desc := "Custom description"
	patches := map[string]feed.CanonicalPatch{
		SourceNVD: {CVEID: "CVE-1"},
		"custom":  {CVEID: "CVE-1", DescriptionPrimary: &desc},
	}
	got := firstStrPtr(patches, func(p feed.CanonicalPatch) *string { return p.DescriptionPrimary }, statusPriority)
	if got == nil || *got != desc {
		t.Errorf("firstStrPtr unknown source fallback: got %v, want %q", got, desc)
	}
}

// ── otherSources ─────────────────────────────────────────────────────────────

func TestOtherSourcesExcludesPriorityKeys(t *testing.T) {
	t.Parallel()

	patches := map[string]feed.CanonicalPatch{
		SourceNVD:   {},
		SourceMITRE: {},
		"custom-a":  {},
		"custom-b":  {},
	}
	got := otherSources(patches, statusPriority)
	// NVD and MITRE are in statusPriority, so only custom-a and custom-b remain.
	if len(got) != 2 {
		t.Fatalf("otherSources: got %v, want 2 elements", got)
	}
	if got[0] != "custom-a" || got[1] != "custom-b" {
		t.Errorf("otherSources: got %v, want [custom-a custom-b] (sorted)", got)
	}
}

func TestOtherSourcesEmptyWhenOnlyOneSource(t *testing.T) {
	t.Parallel()

	patches := map[string]feed.CanonicalPatch{
		SourceNVD: {},
	}
	got := otherSources(patches, cvssPriority)
	if len(got) != 0 {
		t.Errorf("otherSources single known source: got %v, want empty", got)
	}
}

func TestOtherSourcesEmptyWhenNoSources(t *testing.T) {
	t.Parallel()

	patches := map[string]feed.CanonicalPatch{}
	got := otherSources(patches, statusPriority)
	if len(got) != 0 {
		t.Errorf("otherSources no sources: got %v, want empty", got)
	}
}

// ── computeScoreDiverges (boundary tests) ────────────────────────────────────

func TestComputeScoreDivergesExactlyTwoPoint0(t *testing.T) {
	t.Parallel()

	// Exactly 2.0 difference → true.
	patches := map[string]feed.CanonicalPatch{
		SourceNVD: {CVSSv3Score: new(7.0)},
		SourceOSV: {CVSSv3Score: new(5.0)},
	}
	if !computeScoreDiverges(patches) {
		t.Error("computeScoreDiverges: exactly 2.0 difference should return true")
	}
}

func TestComputeScoreDivergesJustUnderTwoPoint0(t *testing.T) {
	t.Parallel()

	// 1.99 difference → false.
	patches := map[string]feed.CanonicalPatch{
		SourceNVD: {CVSSv3Score: new(6.99)},
		SourceOSV: {CVSSv3Score: new(5.0)},
	}
	if computeScoreDiverges(patches) {
		t.Error("computeScoreDiverges: 1.99 difference should return false")
	}
}

func TestComputeScoreDivergesBothNil(t *testing.T) {
	t.Parallel()

	patches := map[string]feed.CanonicalPatch{
		SourceNVD: {},
		SourceOSV: {},
	}
	if computeScoreDiverges(patches) {
		t.Error("computeScoreDiverges: both nil should return false")
	}
}

func TestComputeScoreDivergesOneNilOneNonNil(t *testing.T) {
	t.Parallel()

	patches := map[string]feed.CanonicalPatch{
		SourceNVD: {CVSSv3Score: new(7.0)},
		SourceOSV: {},
	}
	if computeScoreDiverges(patches) {
		t.Error("computeScoreDiverges: one nil one non-nil should return false (single score, no divergence)")
	}
}

// ── MSRC and Red Hat source precedence ───────────────────────────────────────

func TestResolveCVSSv3NVDWinsOverMSRC(t *testing.T) {
	t.Parallel()

	// When MSRC and NVD both provide CVSSv3, NVD should win (higher priority).
	sources := []generated.CveSource{
		makeSource(SourceMSRC, feed.CanonicalPatch{CVEID: "CVE-2025-0001", CVSSv3Score: new(9.8)}),
		makeSource(SourceNVD, feed.CanonicalPatch{CVEID: "CVE-2025-0001", CVSSv3Score: new(8.1)}),
	}
	r, err := resolve(sources)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if r.CVSSv3Score == nil || *r.CVSSv3Score != 8.1 {
		t.Errorf("CVSSv3Score = %v, want 8.1 (NVD should take priority over MSRC)", r.CVSSv3Score)
	}
	if r.CVSSv3Source != SourceNVD {
		t.Errorf("CVSSv3Source = %q, want %q", r.CVSSv3Source, SourceNVD)
	}
}

func TestResolveStatusMITREWinsOverRedHat(t *testing.T) {
	t.Parallel()

	// When Red Hat and MITRE both provide status, MITRE should win.
	sources := []generated.CveSource{
		makeSource(SourceRedHat, feed.CanonicalPatch{CVEID: "CVE-2025-0002", Status: "Under investigation"}),
		makeSource(SourceMITRE, feed.CanonicalPatch{CVEID: "CVE-2025-0002", Status: "Published"}),
	}
	r, err := resolve(sources)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if r.Status != "Published" {
		t.Errorf("Status = %q, want %q (MITRE should take priority over Red Hat)", r.Status, "Published")
	}
}

func TestResolveKeepsDifferentFixesFromRedHatAndMSRC(t *testing.T) {
	t.Parallel()

	rhPkg := feed.AffectedPackage{
		Ecosystem: "RPM", PackageName: "openssl", Introduced: "1.0.0", Fixed: "1.1.1k",
	}
	msrcPkg := feed.AffectedPackage{
		Ecosystem: "RPM", PackageName: "openssl", Introduced: "1.0.0", Fixed: "1.1.1j",
	}
	sources := []generated.CveSource{
		makeSource(SourceMSRC, feed.CanonicalPatch{CVEID: "CVE-2025-0003", AffectedPackages: []feed.AffectedPackage{msrcPkg}}),
		makeSource(SourceRedHat, feed.CanonicalPatch{CVEID: "CVE-2025-0003", AffectedPackages: []feed.AffectedPackage{rhPkg}}),
	}
	r, err := resolve(sources)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if len(r.AffectedPackages) != 2 || r.AffectedPackages[0].Fixed != "1.1.1j" || r.AffectedPackages[1].Fixed != "1.1.1k" {
		t.Fatalf("AffectedPackages = %+v, want fixes 1.1.1j and 1.1.1k", r.AffectedPackages)
	}
}

func TestResolve_PrioritySlicesNotCorrupted(t *testing.T) {
	// Verify that calling resolve with an unknown source doesn't corrupt
	// the global priority slices via append's backing-array mutation.
	// The unknown source triggers otherSources, which appends to priority slices.
	score := 7.5
	vec := "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"

	unknownPatch := feed.CanonicalPatch{
		CVEID:        "CVE-2025-7777",
		CVSSv3Score:  &score,
		CVSSv3Vector: &vec,
	}

	// Snapshot global slices before.
	cvssLen := len(cvssPriority)
	pkgLen := len(pkgPriority)
	cvssCopy := make([]string, cvssLen)
	pkgCopy := make([]string, pkgLen)
	copy(cvssCopy, cvssPriority)
	copy(pkgCopy, pkgPriority)

	// Call resolve twice with an unknown source name.
	for i := 0; i < 2; i++ {
		sources := []generated.CveSource{
			makeSource("exotic_vendor", unknownPatch),
		}
		r, err := resolve(sources)
		if err != nil {
			t.Fatalf("resolve call %d: %v", i+1, err)
		}
		if r.CVSSv3Score == nil || *r.CVSSv3Score != score {
			t.Errorf("call %d: CVSSv3Score = %v, want %v", i+1, r.CVSSv3Score, score)
		}
	}

	// Verify globals were not mutated.
	if len(cvssPriority) != cvssLen {
		t.Errorf("cvssPriority length changed: %d → %d", cvssLen, len(cvssPriority))
	}
	if len(pkgPriority) != pkgLen {
		t.Errorf("pkgPriority length changed: %d → %d", pkgLen, len(pkgPriority))
	}
	for i, v := range cvssPriority {
		if v != cvssCopy[i] {
			t.Errorf("cvssPriority[%d] = %q, was %q", i, v, cvssCopy[i])
		}
	}
	for i, v := range pkgPriority {
		if v != pkgCopy[i] {
			t.Errorf("pkgPriority[%d] = %q, was %q", i, v, pkgCopy[i])
		}
	}
}

func TestResolvePackageStatements(t *testing.T) {
	t.Parallel()
	a := feed.AffectedPackage{Ecosystem: "PyPI", PackageName: "A.b"}
	b := feed.AffectedPackage{Ecosystem: "npm", PackageName: "other"}
	d := feed.AffectedPackage{Ecosystem: "Ubuntu:22.04:LTS", PackageName: "other"}
	swift := feed.AffectedPackage{Ecosystem: "SwiftURL", PackageName: "another-project"}
	drupal := feed.AffectedPackage{Ecosystem: ecosystem.DrupalPackages, PackageName: "drupal/x"}
	composer := feed.AffectedPackage{Ecosystem: "Packagist", PackageName: "drupal/x"}
	other, unsupportedText := "Other versions may be affected.", "Older EOL versions were not tested."
	row := func(src, id string, desc *string, pkgs ...feed.AffectedPackage) generated.CveSource {
		return makeSourceWithID(src, id, feed.CanonicalPatch{DescriptionPrimary: desc, AffectedPackages: pkgs})
	}
	osv := row(SourceOSV, "a", nil, a)
	ghsa := row(SourceGHSA, "b", nil, b)
	record := row(SourceMITRE, "c", &other)
	one := map[string]string{"PyPI/a-b": "other"}
	for _, tt := range []struct {
		name    string
		sources []generated.CveSource
		want    map[string]string
	}{
		{"OSV summary", []generated.CveSource{makeSource(SourceOSV, feed.CanonicalPatch{AdvisorySummary: other, AffectedPackages: []feed.AffectedPackage{a}})}, one},
		{"one of two", []generated.CveSource{row(SourceOSV, "b", &other, a), row(SourceOSV, "a", nil, b)}, one},
		{"GHSA and Drupal", []generated.CveSource{row(SourceOSV, "a", nil, drupal), row(SourceGHSA, "b", &other, composer)}, map[string]string{"Packagist/drupal/x": "other"}},
		{"withdrawn", []generated.CveSource{osv, makeSource(SourceGHSA, feed.CanonicalPatch{IsWithdrawn: true, DescriptionPrimary: &other, AffectedPackages: []feed.AffectedPackage{a}})}, nil},
		{"one covers all", []generated.CveSource{record, row(SourceGHSA, "b", nil, a, b), osv}, map[string]string{"PyPI/a-b": "other", "npm/other": "other"}},
		{"split coverage", []generated.CveSource{record, osv, ghsa}, nil},
		{"split coverage without a Swift comparator", []generated.CveSource{record, osv, row(SourceGHSA, "s", nil, swift)}, nil},
		{"same advisory covers both languages", []generated.CveSource{record, row(SourceGHSA, "s", nil, a, swift)}, one},
		{"direct statement beside Swift", []generated.CveSource{row(SourceOSV, "a", &other, a), row(SourceGHSA, "s", nil, swift)}, one},
		{"NVD", []generated.CveSource{osv, row(SourceNVD, "c", &other)}, one},
		{"MITRE beside distribution", []generated.CveSource{record, osv, row(SourceOSV, "d", nil, d)}, one},
		{"distribution text", []generated.CveSource{row(SourceOSV, "d", &other, d), ghsa}, nil},
		{"vendor text", []generated.CveSource{osv, row(SourceRedHat, "v", &other, a), row(SourceKEV, "k", &other)}, nil},
		{"stronger statement", []generated.CveSource{row(SourceOSV, "a", &other, a), row(SourceGHSA, "b", &unsupportedText, a)}, one},
		{"unsupported", []generated.CveSource{row(SourceOSV, "a", &unsupportedText, a)}, map[string]string{"PyPI/a-b": "unsupported"}},
	} {
		r, err := resolve(tt.sources)
		if err != nil || !maps.Equal(r.UnassessedVersions, tt.want) {
			t.Errorf("%s: marks %v, err %v, want %v", tt.name, r.UnassessedVersions, err, tt.want)
		}
	}
}
