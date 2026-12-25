// ABOUTME: Tests that a page of changed advisories keeps what it read when an advisory cannot be fetched.
// ABOUTME: Covers the shorter page, the page after it, the time budget and pages of missing advisories.
package osv

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/testutil/defaultlog"
)

// changedBucket lists n changed advisories, Go/GO-2026-1 and up, and has those in present.
func changedBucket(n int, present ...int) *testBucket {
	key := func(i int) string { return "Go/GO-2026-" + strconv.Itoa(i) }
	var lines []string
	for i := 1; i <= n; i++ {
		lines = append(lines, csvLine(changeBase, key(i)))
	}
	b := newTestBucket(nil, csvLines(lines...))
	for _, i := range present {
		b.addRecord(key(i))
	}
	return b
}

func mustFetchChanges(t *testing.T, a *Adapter, cur Cursor) (*feed.FetchResult, []string, Cursor) {
	t.Helper()
	in, err := json.Marshal(cur)
	if err != nil {
		t.Fatal(err)
	}
	result, err := a.Fetch(t.Context(), in)
	if err != nil {
		t.Fatalf("Fetch(%s): %v", in, err)
	}
	var ids []string
	for _, p := range result.Patches {
		ids = append(ids, p.SourceID)
	}
	return result, ids, decodeCursor(t, result.NextCursor)
}

func TestFetch_KeepsTheAdvisoriesBeforeOneThatFails(t *testing.T) {
	t.Parallel()
	start := Cursor{LastModified: changeBase.Add(-time.Hour)}
	b := changedBucket(4, 1, 2, 3, 4)
	b.status["Go/GO-2026-3"] = http.StatusInternalServerError
	a := newBucketAdapter(t, b, 10)
	result, ids, next := mustFetchChanges(t, a, start)
	if want := []string{"GO-2026-1", "GO-2026-2"}; !slices.Equal(ids, want) || result.LastPage {
		t.Errorf("shorter page = %v, last page %v; want %v and false", ids, result.LastPage, want)
	}
	if result.Interrupted == nil || !strings.Contains(result.Interrupted.Error(), "Go/GO-2026-3") {
		t.Errorf("interrupted by %v, want an error that names GO-2026-3", result.Interrupted)
	}
	if want := (Cursor{LastModified: start.LastModified, Snapshot: changeBase, After: "Go/GO-2026-2"}); next != want {
		t.Errorf("cursor = %+v, want %+v", next, want)
	}

	in, _ := json.Marshal(next)
	if result, err := a.Fetch(t.Context(), in); err == nil {
		t.Errorf("Fetch = %+v while the first advisory fails, want an error", result)
	}

	delete(b.status, "Go/GO-2026-3")
	result, ids, _ = mustFetchChanges(t, a, next)
	if want := []string{"GO-2026-3", "GO-2026-4"}; !slices.Equal(ids, want) || !result.LastPage || result.Interrupted != nil {
		t.Errorf("next page = %v, last page %v, interrupted by %v; want %v, the last", ids, result.LastPage, result.Interrupted, want)
	}
}

// Until a pass has a record, a position in it would hide that the bucket has none.
func TestFetch_KeepsNothingOfAPassWithoutARecord(t *testing.T) {
	defaultlog.Replace(t, slog.DiscardHandler)
	b := changedBucket(3)
	b.status["Go/GO-2026-3"] = http.StatusInternalServerError
	a := newBucketAdapter(t, b, 10)
	a.pageBudget = 0
	in, _ := json.Marshal(Cursor{LastModified: changeBase.Add(-time.Hour)})
	if result, err := a.Fetch(t.Context(), in); err == nil {
		t.Errorf("Fetch = %+v, want an error", result)
	}
}

// A page ends at its time budget. Within a pass that has a record, one of missing advisories
// alone is passed over.
func TestFetch_PageOfChangesEndsAtItsTimeBudget(t *testing.T) {
	defaultlog.Replace(t, slog.DiscardHandler)
	a := newBucketAdapter(t, changedBucket(4, 2, 4), 10)
	if a.pageBudget != feed.PageBudget {
		t.Errorf("page budget = %v, want %v", a.pageBudget, feed.PageBudget)
	}
	a.pageBudget = 0
	cur := Cursor{LastModified: changeBase.Add(-time.Hour)}
	for i, want := range []struct {
		id                string
		passedEmpty, last bool
	}{{"GO-2026-2", false, false}, {"", true, false}, {"GO-2026-4", false, true}} {
		result, ids, next := mustFetchChanges(t, a, cur)
		if got := strings.Join(ids, " "); got != want.id || result.PassedEmpty != want.passedEmpty || result.LastPage != want.last {
			t.Errorf("page %d = %q, passed empty %v, last page %v; want %+v", i+1, got, result.PassedEmpty, result.LastPage, want)
		}
		cur = next
	}
}
