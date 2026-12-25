// ABOUTME: Tests that queued runs of a paused feed do nothing unless an admin asked for them.
// ABOUTME: Covers the adapter feeds' handler and the EPSS handler against a real database.
package ingest

import (
	"context"
	"database/sql"
	"encoding/json"
	"testing"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/feed/epss"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestHandlers_PausedFeed(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		feed     string
		paused   bool
		payload  string
		wantRuns int
	}{
		{"adapter feed, scheduled run", "nvd", true, `{"feed_name":"nvd"}`, 0},
		{"adapter feed, run asked for while paused", "nvd", true, `{"feed_name":"nvd","run_paused":true}`, 1},
		{"adapter feed, not paused", "nvd", false, `{"feed_name":"nvd"}`, 1},
		{"epss, scheduled run", "epss", true, `{"feed_name":"epss"}`, 0},
		{"epss, run asked for while paused", "epss", true, `{"feed_name":"epss","run_paused":true}`, 1},
		{"epss, not paused", "epss", false, `{"feed_name":"epss"}`, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			db := testutil.NewTestDB(t)
			ctx := context.Background()
			if tt.paused {
				if _, err := db.PauseFeed(ctx, tt.feed); err != nil {
					t.Fatalf("PauseFeed: %v", err)
				}
			}

			runs := 0
			handler := EPSSHandler(db.Store, func(context.Context, *sql.DB, json.RawMessage) (epss.Result, error) {
				runs++
				return epss.Result{Cursor: json.RawMessage(`{}`)}, nil
			})
			if tt.feed != "epss" {
				adapter := &mockAdapter{fetchFunc: func(context.Context, json.RawMessage) (*feed.FetchResult, error) {
					runs++
					return &feed.FetchResult{NextCursor: json.RawMessage(`{}`), LastPage: true}, nil
				}}
				handler = handlerWithStore(db.Store, db.Store, nil, (&mockMerge{}).fn, mockFactory(adapter), nil, nil)
			}
			if err := handler(ctx, json.RawMessage(tt.payload)); err != nil {
				t.Fatalf("handler: %v", err)
			}

			if runs != tt.wantRuns {
				t.Errorf("feed fetched %d times, want %d", runs, tt.wantRuns)
			}
			logs, err := db.ListRecentFeedFetchLogs(ctx, tt.feed, 10)
			if err != nil {
				t.Fatalf("ListRecentFeedFetchLogs: %v", err)
			}
			if len(logs) != tt.wantRuns {
				t.Errorf("%d fetch log entries, want %d", len(logs), tt.wantRuns)
			}
			state, err := db.GetFeedSyncState(ctx, tt.feed)
			if err != nil {
				t.Fatalf("GetFeedSyncState: %v", err)
			}
			if state == nil {
				t.Fatal("feed has no sync state")
			}
			if gotPaused := state.PausedAt != nil; gotPaused != tt.paused {
				t.Errorf("paused after the run = %v, want %v", gotPaused, tt.paused)
			}
		})
	}
}
