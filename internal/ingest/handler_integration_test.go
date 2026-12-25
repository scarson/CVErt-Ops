// ABOUTME: Integration test for the ingest handler that verifies data reaches the database.
// ABOUTME: Uses a real Postgres testcontainer and real merge.Ingest to test the full handler→merge→DB path.
package ingest_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/ingest"
	"github.com/scarson/cvert-ops/internal/merge"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// singlePatchAdapter returns one known patch on the first call, signaling last page.
type singlePatchAdapter struct {
	patch feed.CanonicalPatch
}

func (a *singlePatchAdapter) Fetch(_ context.Context, _ json.RawMessage) (*feed.FetchResult, error) {
	return &feed.FetchResult{
		Patches: []feed.CanonicalPatch{a.patch},
		SourceMeta: feed.SourceMeta{
			SourceName: "nvd",
			FetchedAt:  time.Now().UTC(),
		},
		NextCursor: json.RawMessage(`{"done":true}`),
		LastPage:   true,
	}, nil
}

func TestHandler_Integration_DataReachesDB(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()

	desc := "A test vulnerability for integration testing"
	sev := "HIGH"
	patch := feed.CanonicalPatch{
		CVEID:              "CVE-2024-88801",
		Status:             "published",
		DescriptionPrimary: &desc,
		Severity:           &sev,
	}

	adapter := &singlePatchAdapter{patch: patch}
	factory := func(_ string, _ *http.Client) (feed.Adapter, error) {
		return adapter, nil
	}

	handler := ingest.HandlerWithFactory(tdb.Store, nil, merge.Ingest, factory)

	payload, err := json.Marshal(ingest.Payload{FeedName: "nvd"})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}

	err = handler(ctx, payload)
	if err != nil {
		t.Fatalf("handler returned error: %v", err)
	}

	// Verify the CVE was persisted to the database.
	cve, err := tdb.GetCVE(ctx, "CVE-2024-88801")
	if err != nil {
		t.Fatalf("GetCVE: %v", err)
	}
	if cve == nil {
		t.Fatal("CVE not found in database after handler execution")
	}
	if !cve.DescriptionPrimary.Valid || cve.DescriptionPrimary.String != desc {
		t.Errorf("description = %q, want %q", cve.DescriptionPrimary.String, desc)
	}
	if !cve.Severity.Valid || cve.Severity.String != sev {
		t.Errorf("severity = %q, want %q", cve.Severity.String, sev)
	}
	if !cve.MaterialHash.Valid || cve.MaterialHash.String == "" {
		t.Error("material_hash should be non-empty after merge")
	}

	// Verify the sync cursor advanced (non-nil after successful run).
	state, err := tdb.GetFeedSyncState(ctx, "nvd")
	if err != nil {
		t.Fatalf("GetFeedSyncState: %v", err)
	}
	if state == nil {
		t.Fatal("feed sync state not found after handler execution")
	}
	if state.CursorJSON == nil {
		t.Error("cursor should be non-nil after successful handler run")
	}
	if state.LastSuccessAt == nil {
		t.Error("last_success_at should be set after successful handler run")
	}
	if state.ConsecutiveFailures != 0 {
		t.Errorf("consecutive_failures = %d, want 0", state.ConsecutiveFailures)
	}
}

// pageAdapter serves one page of the osv feed.
type pageAdapter struct {
	patches []feed.CanonicalPatch
}

func (a *pageAdapter) Fetch(_ context.Context, _ json.RawMessage) (*feed.FetchResult, error) {
	return &feed.FetchResult{
		Patches:    a.patches,
		SourceMeta: feed.SourceMeta{SourceName: "osv", FetchedAt: time.Now().UTC()},
		NextCursor: json.RawMessage(`{"done":true}`),
		LastPage:   true,
	}, nil
}

// One record with a value no index can hold must not stop the feed: the records after
// it are merged and the run succeeds. A long ecosystem costs its CVE that entry, and a
// long ID costs the feed that record. The test replaces the default logger, so it does
// not run in parallel.
func TestHandler_Integration_TextTooLongToIndexDoesNotStopTheFeed(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()

	adapter := &pageAdapter{patches: []feed.CanonicalPatch{
		{CVEID: "CVE-2026-88811", SourceID: "OSV-1", AffectedPackages: []feed.AffectedPackage{
			{Ecosystem: testutil.RandomText(t, 4096, 'a', 26), PackageName: "pkg"},
		}},
		{CVEID: "CVE-2026-" + testutil.RandomText(t, 4096, '0', 10), SourceID: "OSV-LONG-CVE-ID"},
		{CVEID: "CVE-2026-88813", SourceID: testutil.RandomText(t, 4096, 'a', 26)},
		{CVEID: "CVE-2026-88812", SourceID: "OSV-2"},
	}}
	handler := ingest.HandlerWithFactory(tdb.Store, nil, merge.Ingest,
		func(string, *http.Client) (feed.Adapter, error) { return adapter, nil })

	runErr := handler(ctx, json.RawMessage(`{"feed_name":"osv"}`))

	state, err := tdb.GetFeedSyncState(ctx, "osv")
	if err != nil || state == nil {
		t.Fatalf("GetFeedSyncState: %v, %v", state, err)
	}
	if runErr != nil || state.LastSuccessAt == nil || state.CursorJSON == nil {
		t.Errorf("run error %v, last success %v, cursor %s, consecutive failures %d, last error %q; want a successful run",
			runErr, state.LastSuccessAt, state.CursorJSON, state.ConsecutiveFailures, state.LastError)
	}
	for _, id := range []string{"CVE-2026-88811", "CVE-2026-88812"} {
		if cve, err := tdb.GetCVE(ctx, id); err != nil || cve == nil {
			t.Errorf("GetCVE(%s) = %v, %v; want the CVE stored", id, cve, err)
		}
	}
	fetchLogs, err := tdb.ListRecentFeedFetchLogs(ctx, "osv", 1)
	if err != nil || len(fetchLogs) != 1 {
		t.Fatalf("ListRecentFeedFetchLogs: %d logs, %v", len(fetchLogs), err)
	}
	if l := fetchLogs[0]; l.Status != "success" || l.ItemsFetched != 4 || l.ItemsUpserted != 2 {
		t.Errorf("fetch log: status %q, fetched %d, upserted %d; want success, 4, 2", l.Status, l.ItemsFetched, l.ItemsUpserted)
	}
	if n := len(logs.JSONRecords(t, "msg", "feed record left out")); n != 2 {
		t.Errorf("logged %d left-out records, want 2", n)
	}
	if n := len(logs.JSONRecords(t, "level", "ERROR")); n != 0 {
		t.Errorf("logged %d errors, want none: %s", n, logs.String())
	}
}
