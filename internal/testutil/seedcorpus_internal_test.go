// ABOUTME: Tests of the strict corpus seed core: failing feeds, adapter closing and EPSS checks.
// ABOUTME: Internal to testutil, so they can call the unexported seed functions directly.
package testutil

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/scarson/cvert-ops/internal/feed"
)

// pagedAdapter returns its pages in order, or err on every call, and counts
// Close calls.
type pagedAdapter struct {
	pages  []*feed.FetchResult
	err    error
	calls  int
	closes int
}

func (a *pagedAdapter) Fetch(context.Context, json.RawMessage) (*feed.FetchResult, error) {
	if a.err != nil {
		return nil, a.err
	}
	page := a.pages[a.calls]
	a.calls++
	return page, nil
}

func (a *pagedAdapter) Close() error {
	a.closes++
	return nil
}

func TestFetchAllPatches_ReturnsAdapterErrorAndClosesAdapter(t *testing.T) {
	t.Parallel()
	errFetch := errors.New("fetch failed")
	adapter := &pagedAdapter{err: errFetch}

	_, err := fetchAllPatches(adapter, nil)

	if !errors.Is(err, errFetch) {
		t.Fatalf("fetchAllPatches error = %v, want %v", err, errFetch)
	}
	if adapter.closes != 1 {
		t.Errorf("adapter closed %d times, want 1", adapter.closes)
	}
}

func TestFetchAllPatches_ClosesAdapterAfterLastPage(t *testing.T) {
	t.Parallel()
	adapter := &pagedAdapter{pages: []*feed.FetchResult{
		{Patches: []feed.CanonicalPatch{{CVEID: "CVE-2026-0001"}}, NextCursor: json.RawMessage(`{}`), LastPage: true},
	}}

	patches, err := fetchAllPatches(adapter, nil)

	if err != nil {
		t.Fatalf("fetchAllPatches: %v", err)
	}
	if len(patches) != 1 || patches[0].CVEID != "CVE-2026-0001" {
		t.Errorf("patches = %v, want the one page's patch", patches)
	}
	if adapter.closes != 1 {
		t.Errorf("adapter closed %d times, want 1", adapter.closes)
	}
}

func TestSeedCorpusCore_FailsOnEmptyFeed(t *testing.T) {
	t.Parallel()
	feeds := []corpusFeed{{"feed-without-patches", func(string) ([]feed.CanonicalPatch, error) { return nil, nil }}}

	// The store is nil: the empty feed must fail before anything is ingested.
	_, err := seedCorpus(context.Background(), nil, feeds, t.Logf)

	if err == nil || !strings.Contains(err.Error(), "feed-without-patches") {
		t.Fatalf("seedCorpus error = %v, want one naming the empty feed", err)
	}
}

func TestSeedCorpusCore_ReturnsFetchError(t *testing.T) {
	t.Parallel()
	errFetch := errors.New("fixture unreadable")
	feeds := []corpusFeed{{"broken", func(string) ([]feed.CanonicalPatch, error) { return nil, errFetch }}}

	_, err := seedCorpus(context.Background(), nil, feeds, t.Logf)

	if !errors.Is(err, errFetch) || !strings.Contains(err.Error(), "broken") {
		t.Fatalf("seedCorpus error = %v, want %v naming the broken feed", err, errFetch)
	}
}

func TestApplyEPSSGolden_FailsWithoutFixture(t *testing.T) {
	t.Parallel()

	// The database is nil: the missing fixture must fail before it is used.
	_, err := applyEPSSGolden(context.Background(), nil, t.TempDir())

	if err == nil || !strings.Contains(err.Error(), "scores.csv.gz") {
		t.Fatalf("applyEPSSGolden error = %v, want one naming the missing fixture", err)
	}
}

// TestApplyEPSSGolden_FailsWhenNothingIsScored applies the golden scores to a
// database with no CVEs: the adapter stages every score and updates no CVE, which
// the seed must report as a failure.
func TestApplyEPSSGolden_FailsWhenNothingIsScored(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("requires testcontainer")
	}
	ctx := context.Background()
	db := NewTestDB(t)

	_, err := applyEPSSGolden(ctx, db.DB(), goldenProjectRoot())

	if !errors.Is(err, errNoEPSSScores) {
		t.Fatalf("applyEPSSGolden error = %v, want %v", err, errNoEPSSScores)
	}
	var staged int
	if err := db.DB().QueryRowContext(ctx, "SELECT count(*) FROM epss_staging").Scan(&staged); err != nil {
		t.Fatalf("count staged scores: %v", err)
	}
	if staged != 21 {
		t.Errorf("epss_staging holds %d rows, want the fixture's 21", staged)
	}
}
