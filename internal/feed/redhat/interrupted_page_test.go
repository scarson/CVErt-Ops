// ABOUTME: Tests that a page of CVE details keeps what it read when a detail cannot be fetched.
// ABOUTME: Covers the walk and a pass: the shorter page, the page after it, time budgets and pages without a record.
package redhat

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/scarson/cvert-ops/internal/feed"
)

func TestFetch_KeepsTheDetailsBeforeOneThatFails(t *testing.T) {
	t.Parallel()
	ids, csv := numbered(4, noon)
	for name, tt := range map[string]struct {
		start, want Cursor
	}{
		"walk": {Cursor{Page: 1, NextPass: noon}, Cursor{Page: 1, PageRead: 2, NextPass: noon}},
		"pass": {Cursor{ChangedAt: noon.Add(-1), NextPass: noon}, Cursor{ChangedAt: noon.Add(1e9), ChangedCVE: ids[1], NextPass: noon}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := &redHatServer{csv: csv, listed: ids, failing: setOf(ids[2:3])}
			a := adapterFor(t, s)
			a.pageSize = 100
			result, next := mustFetch(t, a, tt.start)
			wantCVEs(t, "shorter page", patchIDs(result), ids[:2]...)
			if result.LastPage || result.Interrupted == nil || !strings.Contains(result.Interrupted.Error(), ids[2]) {
				t.Errorf("last page %v, interrupted by %v; want false and an error that names %s", result.LastPage, result.Interrupted, ids[2])
			}
			if next != tt.want {
				t.Errorf("cursor = %+v, want %+v", next, tt.want)
			}

			// While the detail fails, a run from there has read nothing and cannot move on.
			in, _ := json.Marshal(next)
			if result, err := a.Fetch(t.Context(), in); err == nil || !strings.Contains(err.Error(), ids[2]) {
				t.Errorf("Fetch = %+v, %v; want an error that names %s", result, err, ids[2])
			}

			s.failing, s.details = nil, nil
			result, next = mustFetch(t, a, next)
			wantCVEs(t, "next page", patchIDs(result), ids[2:]...)
			wantCVEs(t, "details requested", s.details, ids[2:]...)
			if !result.LastPage || result.Interrupted != nil || next.PageRead != 0 || next.Page != 0 {
				t.Errorf("last page %v, interrupted by %v, cursor %+v; want the end", result.LastPage, result.Interrupted, next)
			}
		})
	}
}

// Without a record on the page, nothing shows that the API serves any, so the position stays.
func TestFetch_KeepsNothingOfAPageWithoutARecord(t *testing.T) {
	t.Parallel()
	ids, csv := numbered(3, noon)
	for name, start := range map[string]Cursor{"walk": {Page: 1, NextPass: noon}, "pass": {ChangedAt: noon.Add(-1)}} {
		s := &redHatServer{csv: csv, listed: ids, notHeld: setOf(ids[:2]), failing: setOf(ids[2:])}
		in, _ := json.Marshal(start)
		if result, err := adapterFor(t, s).Fetch(t.Context(), in); err == nil || !strings.Contains(err.Error(), ids[2]) {
			t.Errorf("%s: Fetch = %+v, %v; want an error that names %s", name, result, err, ids[2])
		}
	}
}

func TestFetch_PageEndsAtItsTimeBudget(t *testing.T) {
	t.Parallel()
	ids, csv := numbered(4, noon)
	for name, start := range map[string]Cursor{"walk": {Page: 1, NextPass: noon}, "pass": {ChangedAt: noon.Add(-1)}} {
		s := &redHatServer{csv: csv, listed: ids, notHeld: setOf(ids[:1])}
		a := adapterFor(t, s)
		if a.pageBudget != feed.PageBudget {
			t.Errorf("%s: page budget = %v, want %v", name, a.pageBudget, feed.PageBudget)
		}
		a.pageBudget, a.pageSize = 0, 100
		var pages []string
		for cur, done := start, false; !done; {
			var result *feed.FetchResult
			result, cur = mustFetch(t, a, cur)
			pages = append(pages, strings.Join(patchIDs(result), " "))
			done = result.LastPage || len(pages) > len(ids)
		}
		// A page goes on until it has a record.
		if !slices.Equal(pages, ids[1:]) {
			t.Errorf("%s: pages = %q, want one for each of %q", name, pages, ids[1:])
		}
	}
}

// CVEs that the API does not hold can fill the rest of a list page. The walk goes on.
func TestFetch_WalkPassesOverTheRestOfAPage(t *testing.T) {
	t.Parallel()
	ids, _ := numbered(listPageSize, noon)
	s := &redHatServer{listed: ids, notHeld: setOf(ids[60:])}
	result, next := mustFetch(t, adapterFor(t, s), Cursor{Page: 3, PageRead: 60, NextPass: noon})
	if want := (Cursor{Page: 4, NextPass: noon}); len(result.Patches) != 0 || !result.PassedEmpty || result.LastPage || next != want {
		t.Errorf("%d patches, passed empty %v, last page %v, cursor %+v; want none, true, false and %+v", len(result.Patches), result.PassedEmpty, result.LastPage, next, want)
	}

	// The list can have lost entries since the page was read.
	s.listed = ids[:10]
	result, next = mustFetch(t, adapterFor(t, s), Cursor{Page: 3, PageRead: 60, NextPass: noon})
	if !result.LastPage || result.PassedEmpty || !next.CaughtUp {
		t.Errorf("last page %v, passed empty %v, cursor %+v; want the end of the walk", result.LastPage, result.PassedEmpty, next)
	}
}
