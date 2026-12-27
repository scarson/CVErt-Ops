// ABOUTME: Tests how a feed run keeps what it read when its source fails, and what the failure costs the feed.
// ABOUTME: Covers shorter pages, pages that pass over an empty part of a source, and the wait before the next run.
package ingest

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
	"github.com/scarson/cvert-ops/internal/testutil/defaultlog"
)

// interruptedPage is a page that a failing request ended after its records.
func interruptedPage(cursor string, reason error, cveIDs ...string) *feed.FetchResult {
	page := deadlineTestPage(cursor, false, cveIDs...)
	page.Interrupted = reason
	return page
}

// passedPage is a page of a part of the source that holds no records.
func passedPage(cursor string) *feed.FetchResult {
	page := deadlineTestPage(cursor, false)
	page.PassedEmpty = true
	return page
}

// pageScript plays the pages of successive Fetch calls, and records their cursors. After
// the last page each call fails with end.
type pageScript struct {
	pages   []*feed.FetchResult
	end     error
	cursors []string
}

func (s *pageScript) Fetch(_ context.Context, cursor json.RawMessage) (*feed.FetchResult, error) {
	s.cursors = append(s.cursors, string(cursor))
	if len(s.cursors) > len(s.pages) {
		return nil, cmp.Or(s.end, errors.New("fetched past the last page"))
	}
	return s.pages[len(s.cursors)-1], nil
}

func backoffOf(state *store.FeedSyncState) time.Duration {
	if state.BackoffUntil == nil {
		return 0
	}
	return state.BackoffUntil.Sub(*state.LastAttemptAt).Round(time.Second)
}

func TestFeedHandler_InterruptedPageIsStoredAndFailsTheRun(t *testing.T) {
	defaultlog.Replace(t, slog.DiscardHandler)
	db := testutil.NewTestDB(t)
	busy := fmt.Errorf("document 3: %w", &feed.BusyError{StatusCode: 429})
	source := &pageScript{pages: []*feed.FetchResult{
		interruptedPage(`{"page": 2}`, busy, "CVE-2026-0001", "CVE-2026-0002"),
		deadlineTestPage(`{"page": 3}`, true, "CVE-2026-0003"),
	}}
	merged := &mockMerge{}
	handler := handlerWithStore(db.Store, db.Store, nil, merged.fn, mockFactory(source), nil, nil)
	payload := json.RawMessage(`{"feed_name":"test-feed"}`)

	if err := handler(t.Context(), payload); !errors.Is(err, busy) {
		t.Fatalf("handler error = %v, want %v", err, busy)
	}
	if n := len(merged.Calls()); n != 2 {
		t.Errorf("merged %d records, want the 2 of the page", n)
	}
	state, log := feedStateAndLatestLog(t, db)
	if cursorPage(t, state.CursorJSON) != 2 || state.LastError != busy.Error() || state.LastSuccessAt != nil {
		t.Errorf("cursor %s, last error %q, last success %v; want page 2, %q and none", state.CursorJSON, state.LastError, state.LastSuccessAt, busy)
	}
	if log.Status != "error" || log.ItemsUpserted != 2 || cursorPage(t, log.CursorAfter) != 2 {
		t.Errorf("fetch log: %s, %d stored, cursor after %s; want error, 2 and page 2", log.Status, log.ItemsUpserted, log.CursorAfter)
	}

	if err := handler(t.Context(), payload); err != nil {
		t.Fatalf("the next run: %v", err)
	}
	if want := []string{"", `{"page": 2}`}; !slices.Equal(source.cursors, want) {
		t.Errorf("cursors read = %q, want %q", source.cursors, want)
	}
	if state, _ := feedStateAndLatestLog(t, db); state.LastSuccessAt == nil || state.ConsecutiveFailures != 0 {
		t.Errorf("after the next run: last success %v, %d failures; want one and none", state.LastSuccessAt, state.ConsecutiveFailures)
	}
}

// The wait before the next run grows with the failures in a row that moved the feed no
// further, and is never shorter than the source asks for.
func TestFeedHandler_WaitAfterAFailure(t *testing.T) {
	defaultlog.Replace(t, slog.DiscardHandler)
	down := errors.New("down")
	unreadable := deadlineTestPage(`{"page": 2}`, false)
	unreadable.Unreadable = feed.UnreadableRecords{Count: 2, Last: down}
	for _, tt := range []struct {
		name         string
		source       pageScript
		wantFailures int32
		wantWait     time.Duration
	}{
		{"no page", pageScript{end: down}, 4, 8 * time.Minute},
		{"a page and an error", pageScript{pages: []*feed.FetchResult{deadlineTestPage(`{"page": 2}`, false, "CVE-2026-0001")}, end: down}, 1, time.Minute},
		{"a part without records and an error", pageScript{pages: []*feed.FetchResult{passedPage(`{"page": 2}`)}, end: down}, 1, time.Minute},
		{"an interrupted page", pageScript{pages: []*feed.FetchResult{interruptedPage(`{"page": 2}`, down, "CVE-2026-0001")}}, 1, time.Minute},
		{"a page that must be read again", pageScript{pages: []*feed.FetchResult{unreadable}, end: down}, 4, 8 * time.Minute},
		{"a source that asks for more", pageScript{end: fmt.Errorf("page 1: %w", &feed.BusyError{StatusCode: 429, RetryAfter: time.Hour})}, 4, time.Hour},
		{"a source that asks for less", pageScript{end: &feed.BusyError{StatusCode: 429, RetryAfter: time.Minute}}, 4, 8 * time.Minute},
	} {
		t.Run(tt.name, func(t *testing.T) {
			db := testutil.NewTestDB(t)
			lastSuccess := time.Now().Add(-24 * time.Hour)
			if err := db.UpsertFeedSyncState(t.Context(), store.FeedSyncState{FeedName: "test-feed", LastSuccessAt: &lastSuccess, ConsecutiveFailures: 3}); err != nil {
				t.Fatal(err)
			}
			handler := handlerWithStore(db.Store, db.Store, nil, (&mockMerge{}).fn, mockFactory(&tt.source), nil, nil)
			if err := handler(t.Context(), json.RawMessage(`{"feed_name":"test-feed"}`)); err == nil {
				t.Fatal("handler succeeded, want an error")
			}
			state, _ := feedStateAndLatestLog(t, db)
			if state.ConsecutiveFailures != tt.wantFailures || backoffOf(state) != tt.wantWait {
				t.Errorf("%d failures in a row, next run after %v; want %d and %v", state.ConsecutiveFailures, backoffOf(state), tt.wantFailures, tt.wantWait)
			}
		})
	}
}

// Runs that each store some pages before their source fails are what a first walk of a
// rate-limited source looks like, so they must not open the breaker that skips runs.
func TestFeedHandler_FailuresWithProgressKeepTheBreakerClosed(t *testing.T) {
	defaultlog.Replace(t, slog.DiscardHandler)
	const runs = feed.DefaultBreakerFailures + 2
	for name, tt := range map[string]struct {
		page        func(run int) *feed.FetchResult
		wantFetches int
	}{
		"progress": {func(run int) *feed.FetchResult {
			return interruptedPage(fmt.Sprintf(`{"page": %d}`, run), errors.New("down"), "CVE-2026-0001")
		}, runs},
		"no progress": {func(int) *feed.FetchResult { return nil }, feed.DefaultBreakerFailures},
	} {
		t.Run(name, func(t *testing.T) {
			db := testutil.NewTestDB(t)
			adapter := &mockAdapter{}
			adapter.fetchFunc = func(context.Context, json.RawMessage) (*feed.FetchResult, error) {
				if page := tt.page(adapter.callCount); page != nil && adapter.callCount <= runs {
					return page, nil
				}
				return nil, errors.New("down")
			}
			handler := handlerWithStore(db.Store, db.Store, nil, (&mockMerge{}).fn, mockFactory(adapter), nil, nil)
			for range runs {
				_ = handler(t.Context(), json.RawMessage(`{"feed_name":"test-feed"}`))
			}
			if adapter.CallCount() != tt.wantFetches {
				t.Errorf("%d fetches in %d runs, want %d", adapter.CallCount(), runs, tt.wantFetches)
			}
		})
	}
}

// Each part of a source without records is saved as soon as it is passed over. The run
// goes on after it only while the cursor moves.
func TestFeedHandler_PassesOverPartsWithoutRecords(t *testing.T) {
	defaultlog.Replace(t, slog.DiscardHandler)
	for _, tt := range []struct {
		name        string
		pages       []*feed.FetchResult
		wantFetches int
		wantCursor  float64
	}{
		{"to the records after them", []*feed.FetchResult{passedPage(`{"page": 2}`), passedPage(`{"page": 3}`), deadlineTestPage(`{"page": 4}`, true, "CVE-2026-0001")}, 3, 4},
		{"to the end of the source", []*feed.FetchResult{passedPage(`{"page": 2}`), deadlineTestPage(`{"page": 3}`, true)}, 2, 3},
		{"not from a cursor that stays", []*feed.FetchResult{passedPage(`{"page": 2}`), passedPage(`{"page": 2}`)}, 2, 2},
		{"not after an empty page that does not say so", []*feed.FetchResult{passedPage(`{"page": 2}`), deadlineTestPage(`{"page": 3}`, false)}, 2, 3},
	} {
		t.Run(tt.name, func(t *testing.T) {
			db := testutil.NewTestDB(t)
			syncStore := &recordingSyncStore{HandlerStore: db.Store}
			source := &pageScript{pages: tt.pages}
			handler := handlerWithStore(syncStore, db.Store, nil, (&mockMerge{}).fn, mockFactory(source), nil, nil)
			if err := handler(t.Context(), json.RawMessage(`{"feed_name":"test-feed"}`)); err != nil {
				t.Fatal(err)
			}
			state, log := feedStateAndLatestLog(t, db)
			if len(source.cursors) != tt.wantFetches || cursorPage(t, state.CursorJSON) != tt.wantCursor || log.Status != "success" {
				t.Errorf("%d fetches, cursor %s, %s; want %d, page %v and success", len(source.cursors), state.CursorJSON, log.Status, tt.wantFetches, tt.wantCursor)
			}
			for i, page := range tt.pages {
				if got := syncStore.States()[i].CursorJSON; string(got) != string(page.NextCursor) {
					t.Errorf("cursor saved after page %d = %s, want %s", i+1, got, page.NextCursor)
				}
			}
		})
	}
}

// A source whose parts without records never end cannot hold a run longer than its job.
func TestFeedHandler_PartsWithoutRecordsEndAtTheTimeLimit(t *testing.T) {
	defaultlog.Replace(t, slog.DiscardHandler)
	db := testutil.NewTestDB(t)
	source := &pageScript{pages: []*feed.FetchResult{passedPage(`{"page": 2}`)}, end: errors.New("fetched after the time limit")}
	handler := handlerWithStore(db.Store, db.Store, nil, (&mockMerge{}).fn, mockFactory(source), nil, nil)
	if err := handler(nearDeadlineContext(t), json.RawMessage(`{"feed_name":"test-feed"}`)); err != nil {
		t.Fatal(err)
	}
	if state, log := feedStateAndLatestLog(t, db); log.Status != "partial" || cursorPage(t, state.CursorJSON) != 2 || state.LastSuccessAt != nil {
		t.Errorf("run %s with cursor %s, last success %v; want partial at page 2, and none", log.Status, state.CursorJSON, state.LastSuccessAt)
	}
}
