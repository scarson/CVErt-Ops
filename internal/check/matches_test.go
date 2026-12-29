// ABOUTME: Tests that Matches lists the advisories Evaluate lists, with the same verdicts and reasons.
// ABOUTME: Also that it cuts no list, leaves out retracted CVEs and refuses rows read for other items.
package check

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestMatches_AgreesWithEvaluate(t *testing.T) {
	t.Parallel()
	items := parseItems(
		RawItem{Ecosystem: "npm", Name: "lodash", Version: "4.17.20"},
		RawItem{Ecosystem: "npm", Name: "lodash", Version: "4.17.21"},
		RawItem{Ecosystem: "npm", Name: "lodash", Version: "banana"},
		RawItem{Purl: "pkg:pypi/Foo_Bar@1.0"},
		RawItem{Ecosystem: "nonsense", Name: "x", Version: "1"},
	)
	cna := func(id, status string) CNARow {
		return CNARow{CVEID: id, Status: status, Versions: []CNAVersion{{Version: "4.17.0", LessThan: "4.17.21", Status: "affected", VersionType: "semver"}}}
	}
	r := rowsFor(t, items).
		packages("npm", "lodash",
			PackageRow{CVEID: "CVE-2026-0001", RangeType: "SEMVER", Introduced: "0", Fixed: "4.17.21"},
			PackageRow{CVEID: "CVE-2026-0002", RangeType: "SEMVER", Introduced: "0", Fixed: "4.0.0"},
			PackageRow{CVEID: "CVE-2026-0002", RangeType: "SEMVER", Introduced: "5.0.0"},
			PackageRow{CVEID: "CVE-2026-0003", RangeType: "GIT", Introduced: "0"},
			PackageRow{CVEID: "CVE-2026-0004", RangeType: "SEMVER", Introduced: "0", Status: "Rejected"},
			PackageRow{CVEID: "CVE-2026-0006", RangeType: "SEMVER", Introduced: "0", Fixed: "4.0.0"}).
		cnaPackage("npm/lodash", cna("CVE-2026-0005", ""), cna("CVE-2026-0006", "")).
		packages("PyPI", "Foo_Bar", PackageRow{CVEID: "CVE-2026-0007", RangeType: "ECOSYSTEM", Introduced: "0", Fixed: "1.0.post1"})

	got, err := Matches(context.Background(), items, r.data)
	if err != nil {
		t.Fatalf("Matches: %v", err)
	}
	evaluated, err := Evaluate(context.Background(), items, r.data, nil, nil)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	for i, res := range evaluated.Results {
		var want []AdvisoryMatch
		for _, adv := range res.Advisories {
			match := AdvisoryMatch{AdvisoryID: adv.AdvisoryID, Verdict: adv.Verdict}
			if adv.Reason != nil {
				match.Reason = *adv.Reason
			}
			want = append(want, match)
		}
		slices.SortFunc(want, func(a, b AdvisoryMatch) int { return strings.Compare(a.AdvisoryID, b.AdvisoryID) })
		if !slices.Equal(got[i], want) {
			t.Errorf("item %d: Matches = %v, Evaluate lists %v", i, got[i], want)
		}
	}

	// The cases above must not agree by all being empty.
	want := []AdvisoryMatch{
		{AdvisoryID: "CVE-2026-0001", Verdict: VerdictAffected},
		{AdvisoryID: "CVE-2026-0003", Verdict: VerdictCannotEvaluate, Reason: ReasonCommitRangesOnly},
		{AdvisoryID: "CVE-2026-0005", Verdict: VerdictAffected},
		{AdvisoryID: "CVE-2026-0006", Verdict: VerdictAffected},
	}
	if !slices.Equal(got[0], want) {
		t.Errorf("lodash 4.17.20 = %v, want %v", got[0], want)
	}
	want = []AdvisoryMatch{
		{AdvisoryID: "CVE-2026-0003", Verdict: VerdictCannotEvaluate, Reason: ReasonCommitRangesOnly},
		{AdvisoryID: "CVE-2026-0005", Verdict: VerdictCannotEvaluate, Reason: ReasonCNACannotClear},
	}
	if !slices.Equal(got[1], want) {
		t.Errorf("lodash 4.17.21 = %v, want %v", got[1], want)
	}
	matched, err := MatchedAdvisories(context.Background(), items, r.data)
	if err != nil {
		t.Fatalf("MatchedAdvisories: %v", err)
	}
	wantIDs := map[string]bool{}
	for _, matches := range got {
		for _, m := range matches {
			wantIDs[m.AdvisoryID] = true
		}
	}
	if !maps.Equal(matched, wantIDs) {
		t.Errorf("MatchedAdvisories = %v, want the advisories that Matches lists, %v", matched, wantIDs)
	}
	if len(got[3]) != 1 || got[4] != nil {
		t.Errorf("PyPI item = %v and refused item = %v, want one match and none", got[3], got[4])
	}
}

func TestMatches_ListIsNotCut(t *testing.T) {
	t.Parallel()
	items := parseItems(RawItem{Ecosystem: "npm", Name: "big", Version: "1.0.0"})
	r := rowsFor(t, items)
	const n = maxListedAdvisories + 50
	for i := range n {
		r.packages("npm", "big", PackageRow{CVEID: fmt.Sprintf("CVE-2026-%04d", i), RangeType: "SEMVER", Introduced: "0"})
	}
	got, err := Matches(context.Background(), items, r.data)
	if err != nil {
		t.Fatalf("Matches: %v", err)
	}
	if len(got[0]) != n {
		t.Errorf("Matches lists %d advisories, want %d", len(got[0]), n)
	}
}

func TestMatches_Refuses(t *testing.T) {
	t.Parallel()
	items := parseItems(RawItem{Ecosystem: "npm", Name: "lodash", Version: "1.0.0"})
	if _, err := Matches(context.Background(), items, Candidates{}); !errors.Is(err, errCandidatesMismatch) {
		t.Errorf("Matches without rows for its keys: %v, want errCandidatesMismatch", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := rowsFor(t, items).packages("npm", "lodash", PackageRow{CVEID: "CVE-2026-0001", RangeType: "SEMVER", Introduced: "0"})
	if _, err := Matches(ctx, items, r.data); !errors.Is(err, context.Canceled) {
		t.Errorf("Matches with a cancelled context: %v, want context.Canceled", err)
	}
	if _, err := MatchedAdvisories(ctx, items, r.data); !errors.Is(err, context.Canceled) {
		t.Errorf("MatchedAdvisories with a cancelled context: %v, want context.Canceled", err)
	}
}

// TestMatchedAdvisories_ManyVersionsOfOnePackage: the rows of a package are grouped once, not
// for each of its versions, and an advisory that one version matches costs the others nothing.
func TestMatchedAdvisories_ManyVersionsOfOnePackage(t *testing.T) {
	const versions, advisories = 500, 1000
	raw := make([]RawItem, versions)
	for i := range raw {
		raw[i] = RawItem{Ecosystem: "npm", Name: "big", Version: fmt.Sprintf("1.0.%d", i)}
	}
	items := parseItems(raw...)
	r := rowsFor(t, items)
	for i := range advisories {
		r.packages("npm", "big", PackageRow{CVEID: fmt.Sprintf("CVE-2026-%04d", i), RangeType: "SEMVER", Introduced: "0"})
	}
	allocs := testing.AllocsPerRun(1, func() {
		got, err := MatchedAdvisories(context.Background(), items, r.data)
		if err != nil || len(got) != advisories {
			t.Fatalf("MatchedAdvisories = %d advisories, %v; want %d", len(got), err, advisories)
		}
	})
	if limit := float64(versions * advisories / 4); allocs > limit {
		t.Errorf("%.0f allocations for %d versions of a package with %d advisories, want at most %.0f", allocs, versions, advisories, limit)
	}
}

// TestItemsByAdvisory: the affected items come first, then the others, each in item order, up
// to the limit, and an affected item has the fix that Evaluate gives.
func TestItemsByAdvisory(t *testing.T) {
	t.Parallel()
	items := parseItems(
		RawItem{Ecosystem: "npm", Name: "widget", Version: "not a version"},
		RawItem{Ecosystem: "npm", Name: "widget", Version: "1.1.0"},
		RawItem{Ecosystem: "npm", Name: "other", Version: "1.0.0"},
		RawItem{Ecosystem: "npm", Name: "widget", Version: "2.0.0"},
		RawItem{Ecosystem: "npm", Name: "widget", Version: "1.0.0"},
		RawItem{Ecosystem: "npm", Name: "widget", Version: "1.2.0"},
	)
	r := rowsFor(t, items).
		packages("npm", "widget",
			PackageRow{CVEID: "CVE-2026-0001", RangeType: "SEMVER", Introduced: "0", Fixed: "1.5.0"},
			PackageRow{CVEID: "CVE-2026-0002", RangeType: "SEMVER", Introduced: "2.0.0"}).
		packages("npm", "other", PackageRow{CVEID: "CVE-2026-0003", RangeType: "SEMVER", Introduced: "5.0.0"})

	unread := ItemMatch{Item: 0, Verdict: VerdictCannotEvaluate, Reason: ReasonInvalidVersion}
	for limit, want := range map[int]map[string]MatchingItems{
		3: {
			"CVE-2026-0001": {Total: 4, First: []ItemMatch{
				{Item: 1, Verdict: VerdictAffected, FixedVersion: "1.5.0"},
				{Item: 4, Verdict: VerdictAffected, FixedVersion: "1.5.0"},
				{Item: 5, Verdict: VerdictAffected, FixedVersion: "1.5.0"},
			}},
			"CVE-2026-0002": {Total: 2, First: []ItemMatch{{Item: 3, Verdict: VerdictAffected}, unread}},
		},
		9: {
			"CVE-2026-0001": {Total: 4, First: []ItemMatch{
				{Item: 1, Verdict: VerdictAffected, FixedVersion: "1.5.0"},
				{Item: 4, Verdict: VerdictAffected, FixedVersion: "1.5.0"},
				{Item: 5, Verdict: VerdictAffected, FixedVersion: "1.5.0"},
				unread,
			}},
			"CVE-2026-0002": {Total: 2, First: []ItemMatch{{Item: 3, Verdict: VerdictAffected}, unread}},
		},
	} {
		got, err := ItemsByAdvisory(context.Background(), items, r.data, limit)
		if err != nil {
			t.Fatalf("ItemsByAdvisory: %v", err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("limit %d: %+v, want %+v", limit, got, want)
		}
	}
}

// endingContext is a context that ends at its Err's call number endsAt, or never when that is 0.
type endingContext struct {
	context.Context
	calls, endsAt int
}

func (c *endingContext) Err() error {
	c.calls++
	if c.endsAt > 0 && c.calls >= c.endsAt {
		return context.Canceled
	}
	return nil
}

// TestItemsByAdvisory_StopsPickingFixes: picking a fix sorts and validates its candidates before
// it asks whether to go on, so the picks that remain when the context ends must not start.
func TestItemsByAdvisory_StopsPickingFixes(t *testing.T) {
	items := parseItems(RawItem{Ecosystem: "npm", Name: "widget", Version: "1.0.0"})
	r := rowsFor(t, items)
	for id := range 50 {
		rows := make([]PackageRow, 40)
		for i := range rows {
			rows[i] = PackageRow{CVEID: fmt.Sprintf("CVE-2026-%04d", id), RangeType: "SEMVER", Introduced: "0", Fixed: fmt.Sprintf("1.%d.0", i+1)}
		}
		r.packages("npm", "widget", rows...)
	}
	allocs := func(endsAt int, wantErr error) float64 {
		return testing.AllocsPerRun(5, func() {
			if _, err := ItemsByAdvisory(&endingContext{Context: context.Background(), endsAt: endsAt}, items, r.data, 10); !errors.Is(err, wantErr) {
				t.Fatalf("ends at call %d: error %v, want %v", endsAt, err, wantErr)
			}
		})
	}
	decide := &endingContext{Context: context.Background()}
	if _, err := Matches(decide, items, r.data); err != nil {
		t.Fatal(err)
	}
	full, stopped, decided := allocs(0, nil), allocs(decide.calls+1, context.Canceled), allocs(decide.calls, context.Canceled)
	if picks := full - decided; picks < 50 || stopped-decided > picks/10 {
		t.Errorf("allocations: %v to decide, %v with every fix, %v when the context ends at the first fix; want few more than to decide", decided, full, stopped)
	}
}
