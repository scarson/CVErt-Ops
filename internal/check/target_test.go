// ABOUTME: Tests the target block of a version check result: which grouped records match the requested ID,
// ABOUTME: each one's disposition and fix, and when the block says the item's candidates were not all read.
package check

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// runTarget evaluates items against r with the given target.
func runTarget(t *testing.T, items []Item, r *testRows, enrichment map[string]CVEEnrichment, limits Limits, target string) Results {
	t.Helper()
	got, err := evaluateItems(newWorkMeter(context.Background()), items, r.data, feedsWith(true), enrichment, limits, DefaultEPSSThreshold, target)
	if err != nil {
		t.Fatalf("evaluateItems: %v", err)
	}
	return got
}

// listedRecord is the target record a listed advisory gives: its members, as
// the evaluator built them, under the disposition its verdict names.
func listedRecord(a Advisory) TargetRecord {
	return TargetRecord{AdvisoryID: a.AdvisoryID, CVEIDs: a.CVEIDs, Disposition: a.Verdict, Reason: a.Reason,
		FixedVersion: a.FixedVersion, FixMajor: a.FixMajor, FixEcosystem: a.FixEcosystem, Priority: a.Priority}
}

func findListed(t *testing.T, r ItemResult, id string) Advisory {
	t.Helper()
	for _, a := range r.Advisories {
		if a.AdvisoryID == id {
			return a
		}
	}
	t.Fatalf("advisory %s is not listed", id)
	return Advisory{}
}

func TestEvaluateTarget(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2026-0100"
	tracker := func(prefix string) string { return prefix + cve }

	t.Run("each disposition, through the CVE and the tracker records, up to the bound", func(t *testing.T) {
		t.Parallel()
		items := parseItems(npmItem)
		r := rowsFor(t, items).packages("npm", "pkg",
			affectedPkg(cve),
			clearPkg(tracker("DEBIAN-")),
			cannotPkg(tracker("UBUNTU-")),
			withStatus(affectedPkg(tracker("ALPINE-")), "rejected"),
			affectedPkg(tracker("BELL-")),
			// Records that do not match: another CVE, and an ID that names none.
			affectedPkg(cveA), affectedPkg("USN-0100-1"),
		)
		enrichment := map[string]CVEEnrichment{cve: {InCISAKEV: true}}
		res := runTarget(t, items, r, enrichment, DefaultLimits, cve).Results[0]
		if res.Target == nil {
			t.Fatal("target is nil, want a block for the requested target")
		}
		want := &Target{ID: cve, Evaluated: true, Records: []TargetRecord{
			{AdvisoryID: tracker("ALPINE-"), CVEIDs: []string{cve}, Disposition: DispositionRetracted},
			listedRecord(findListed(t, res, tracker("BELL-"))),
			listedRecord(findListed(t, res, cve)),
			{AdvisoryID: tracker("DEBIAN-"), CVEIDs: []string{cve}, Disposition: DispositionNotAffected},
			listedRecord(findListed(t, res, tracker("UBUNTU-"))),
		}}
		if !reflect.DeepEqual(res.Target, want) {
			t.Errorf("target =\n%s\nwant\n%s", jsonOf(t, res.Target), jsonOf(t, want))
		}
		if n := len(res.Target.Records); n != MaxTargetRecords() {
			t.Errorf("the CVE and every tracker record of it gave %d records; MaxTargetRecords() = %d", n, MaxTargetRecords())
		}
		dispositions := map[string]string{}
		for _, rec := range res.Target.Records {
			dispositions[rec.AdvisoryID] = rec.Disposition
		}
		wantDispositions := map[string]string{
			cve: DispositionAffected, tracker("BELL-"): DispositionAffected, tracker("DEBIAN-"): DispositionNotAffected,
			tracker("UBUNTU-"): DispositionCannotEvaluate, tracker("ALPINE-"): DispositionRetracted,
		}
		if !reflect.DeepEqual(dispositions, wantDispositions) {
			t.Errorf("dispositions = %v, want %v", dispositions, wantDispositions)
		}
		affected := res.Target.Records[2]
		if deref(affected.FixedVersion) != "2.0.0" || deref(affected.FixMajor) != "different" || deref(affected.FixEcosystem) != "npm" ||
			deref(affected.Priority) != PriorityKEV {
			t.Errorf("affected record = %s; want fix 2.0.0, different, npm, priority kev", jsonOf(t, affected))
		}
		if cannot := res.Target.Records[4]; deref(cannot.Reason) != ReasonInvalidRange {
			t.Errorf("record that cannot be evaluated has reason %v, want %s", deref(cannot.Reason), ReasonInvalidRange)
		}
	})

	t.Run("a tracker ID matches its own record only", func(t *testing.T) {
		t.Parallel()
		items := parseItems(npmItem)
		r := rowsFor(t, items).packages("npm", "pkg", affectedPkg(cve), affectedPkg(tracker("UBUNTU-")), affectedPkg(tracker("DEBIAN-")))
		res := runTarget(t, items, r, nil, DefaultLimits, tracker("UBUNTU-")).Results[0]
		want := &Target{ID: tracker("UBUNTU-"), Evaluated: true,
			Records: []TargetRecord{listedRecord(findListed(t, res, tracker("UBUNTU-")))}}
		if !reflect.DeepEqual(res.Target, want) {
			t.Errorf("target =\n%s\nwant\n%s", jsonOf(t, res.Target), jsonOf(t, want))
		}
	})

	t.Run("a record with more ranges than are read", func(t *testing.T) {
		t.Parallel()
		items := parseItems(npmItem)
		r := rowsFor(t, items).packages("npm", "pkg", affectedPkg(cve), affectedPkg(cve), affectedPkg(cveA))
		res := runTarget(t, items, r, nil, Limits{ItemRows: 50000, AdvisoryRanges: 1}, cve).Results[0]
		want := &Target{ID: cve, Evaluated: true, Records: []TargetRecord{{
			AdvisoryID: cve, CVEIDs: []string{cve}, Disposition: DispositionCannotEvaluate, Reason: ptr(ReasonTooManyRanges),
		}}}
		if !reflect.DeepEqual(res.Target, want) {
			t.Errorf("target =\n%s\nwant\n%s", jsonOf(t, res.Target), jsonOf(t, want))
		}
		if !reflect.DeepEqual(res.Target.Records[0], listedRecord(findListed(t, res, cve))) {
			t.Errorf("record %s differs from its listed advisory", jsonOf(t, res.Target.Records[0]))
		}
	})

	t.Run("IDs compare exactly", func(t *testing.T) {
		t.Parallel()
		items := parseItems(npmItem)
		r := rowsFor(t, items).packages("npm", "pkg", affectedPkg(cve), affectedPkg(tracker("UBUNTU-")))
		for _, target := range []string{strings.ToLower(cve), "ubuntu-" + cve, cve + " ", "2026-0100"} {
			res := runTarget(t, items, r, nil, DefaultLimits, target).Results[0]
			if want := (&Target{ID: target, Evaluated: true, Records: []TargetRecord{}}); !reflect.DeepEqual(res.Target, want) {
				t.Errorf("target %q = %s, want no record", target, jsonOf(t, res.Target))
			}
		}
	})

	t.Run("no matching record", func(t *testing.T) {
		t.Parallel()
		items := parseItems(npmItem, widgetItem)
		r := rowsFor(t, items).packages("npm", "pkg", affectedPkg(cveA))
		for i, res := range runTarget(t, items, r, nil, DefaultLimits, "GHSA-xxxx-yyyy-zzzz").Results {
			want := &Target{ID: "GHSA-xxxx-yyyy-zzzz", Evaluated: true, Records: []TargetRecord{}}
			if !reflect.DeepEqual(res.Target, want) {
				t.Errorf("item %d: target = %s, want evaluated with no record", i, jsonOf(t, res.Target))
			}
		}
	})

	t.Run("an invalid item and items over their candidate limit are not evaluated", func(t *testing.T) {
		t.Parallel()
		overTotal := npmItem
		overTotal.Name = "big"
		items := parseItems(RawItem{Ecosystem: "npm"}, npmItem, overTotal)
		r := rowsFor(t, items).overflowPackages("npm", "pkg").packages("npm", "big", affectedPkg(cve), clearPkg(cveA))
		got := runTarget(t, items, r, nil, Limits{ItemRows: 1, AdvisoryRanges: 1000}, cve).Results
		for i, wantStatus := range []string{StatusInvalid, StatusCannotEvaluate, StatusCannotEvaluate} {
			res := got[i]
			want := &Target{ID: cve, Records: []TargetRecord{}}
			if res.Status != wantStatus || !reflect.DeepEqual(res.Target, want) {
				t.Errorf("item %d: status %s, target %s; want %s, not evaluated with no record", i, res.Status, jsonOf(t, res.Target), wantStatus)
			}
		}
	})

	t.Run("a record beyond the listed advisories keeps its fix", func(t *testing.T) {
		t.Parallel()
		rows := []PackageRow{pkgAt(cve, "1.0.0", "1.6.0")}
		enrichment := map[string]CVEEnrichment{}
		for i := range maxListedAdvisories {
			id := fmt.Sprintf("CVE-2026-1%03d", i)
			enrichment[id] = CVEEnrichment{InCISAKEV: true}
			rows = append(rows, affectedPkg(id))
		}
		items := parseItems(npmItem)
		r := rowsFor(t, items).packages("npm", "pkg", rows...)
		res := runTarget(t, items, r, enrichment, DefaultLimits, cve).Results[0]
		if !res.AdvisoriesTruncated {
			t.Fatal("advisories not truncated; the test needs the target cut from the listing")
		}
		for _, a := range res.Advisories {
			if a.AdvisoryID == cve {
				t.Fatalf("%s is listed; the test needs it cut from the listing", cve)
			}
		}
		want := &Target{ID: cve, Evaluated: true, Records: []TargetRecord{{
			AdvisoryID: cve, CVEIDs: []string{cve}, Disposition: DispositionAffected,
			FixedVersion: ptr("1.6.0"), FixMajor: ptr("same"), FixEcosystem: ptr("npm"), Priority: ptr(PriorityOther),
		}}}
		if !reflect.DeepEqual(res.Target, want) {
			t.Errorf("target =\n%s\nwant\n%s", jsonOf(t, res.Target), jsonOf(t, want))
		}
	})

	t.Run("CPE rows below the floor, read as a count", func(t *testing.T) {
		t.Parallel()
		items := parseItems(widgetItem)
		r := rowsFor(t, items).cpes("acme", "widget", below(cve, 3), cpeAt(cveA, widgetCPE, "1.0", "2.0"))
		res := runTarget(t, items, r, nil, DefaultLimits, cve).Results[0]
		want := &Target{ID: cve, Evaluated: true, Records: []TargetRecord{
			{AdvisoryID: cve, CVEIDs: []string{cve}, Disposition: DispositionNotAffected},
		}}
		if !reflect.DeepEqual(res.Target, want) {
			t.Errorf("target =\n%s\nwant\n%s", jsonOf(t, res.Target), jsonOf(t, want))
		}
		if res.Counts.NotAffected != 1 {
			t.Errorf("counts = %+v, want the record counted as not affected", res.Counts)
		}
	})

	t.Run("no target requested", func(t *testing.T) {
		t.Parallel()
		items := parseItems(npmItem, RawItem{Ecosystem: "npm"})
		r := rowsFor(t, items).packages("npm", "pkg", affectedPkg(cve))
		for i, res := range runTarget(t, items, r, nil, DefaultLimits, "").Results {
			if res.Target != nil {
				t.Errorf("item %d: target = %s, want none", i, jsonOf(t, res.Target))
			}
			if s := jsonOf(t, res); strings.Contains(s, `"target"`) {
				t.Errorf("item %d: JSON has a target member: %s", i, s)
			}
		}
	})
}

func TestMatchesTarget(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		advisoryID, target string
		want               bool
	}{
		{"CVE-2026-0100", "CVE-2026-0100", true},
		{"UBUNTU-CVE-2026-0100", "CVE-2026-0100", true},
		{"UBUNTU-CVE-2026-0100", "UBUNTU-CVE-2026-0100", true},
		{"CVE-2026-0100", "UBUNTU-CVE-2026-0100", false},
		{"DEBIAN-CVE-2026-0100", "UBUNTU-CVE-2026-0100", false},
		{"openSUSE-SU-2026:0001-1", "openSUSE-SU-2026:0001-1", true},
		{"openSUSE-SU-2026:0001-1", "OPENSUSE-SU-2026:0001-1", false},
		{"USN-8948-1", "CVE-2026-0100", false},
		{"CVE-2026-0100", "cve-2026-0100", false},
	} {
		if got := MatchesTarget(tt.advisoryID, tt.target); got != tt.want {
			t.Errorf("MatchesTarget(%q, %q) = %v, want %v", tt.advisoryID, tt.target, got, tt.want)
		}
	}
	// Every ID that names a CVE matches it: the CVE record and one tracker record
	// per prefix. That is the bound MaxTargetRecords states.
	const cve = "CVE-2026-0100"
	ids := append([]string{cve}, TrackerIDsFor(cve)...)
	for _, id := range ids {
		if !MatchesTarget(id, cve) {
			t.Errorf("MatchesTarget(%q, %q) = false", id, cve)
		}
	}
	if len(ids) != MaxTargetRecords() {
		t.Errorf("%d IDs name %s; MaxTargetRecords() = %d", len(ids), cve, MaxTargetRecords())
	}
}
