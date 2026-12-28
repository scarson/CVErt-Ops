// ABOUTME: Tests that no GHSA advisory updated while a run reads the last page is missed by the next run.
// ABOUTME: The server filters by its own clock, which differs from this host's, and bounds the requests of each run.
package ghsa

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/testutil/reroute"
)

func TestFetch_NextRunReadsAdvisoryUpdatedDuringTheLastRequest(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		skew time.Duration
	}{
		{"clocks agree", 0},
		{"host clock is an hour ahead", -time.Hour},
		{"host clock is an hour behind", time.Hour},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			now := time.Now().UTC().Add(tt.skew)
			updated := map[string]time.Time{"GHSA-aaaa-aaaa-0001": now.Add(-48 * time.Hour)}
			requests := 0
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests++
				var since time.Time
				if bound := r.URL.Query().Get("updated"); bound != "" {
					var err error
					if since, err = time.Parse(time.RFC3339, strings.TrimPrefix(bound, ">=")); err != nil {
						http.Error(w, "updated", http.StatusUnprocessableEntity)
						return
					}
				}
				var page []string
				for id, at := range updated {
					if !at.Before(since) {
						page = append(page, fmt.Sprintf(`{"ghsa_id":%q,"summary":"ok","updated_at":%q}`, id, at.Format(time.RFC3339)))
					}
				}
				// The advisory changes after its absence from this page is settled.
				if requests == 1 {
					updated["GHSA-aaaa-aaaa-0002"] = now
				}
				w.Header().Set("Date", now.Format(http.TimeFormat))
				_, _ = w.Write([]byte("[" + strings.Join(page, ",") + "]"))
			}))
			defer ts.Close()
			adapter := New(&http.Client{Transport: reroute.To(ts.URL)})

			var cursor json.RawMessage
			var got [][]string
			for run := 1; run <= 3; run++ {
				result, err := adapter.Fetch(context.Background(), cursor)
				if err != nil {
					t.Fatalf("run %d: %v", run, err)
				}
				if !result.LastPage {
					t.Fatalf("run %d did not end after one page", run)
				}
				var ids []string
				for _, p := range result.Patches {
					ids = append(ids, p.SourceID)
				}
				got = append(got, ids)
				cursor = result.NextCursor
			}
			if !slices.Equal(got[0], []string{"GHSA-aaaa-aaaa-0001"}) {
				t.Errorf("first run read %v, want only the first advisory", got[0])
			}
			if !slices.Equal(got[1], []string{"GHSA-aaaa-aaaa-0002"}) {
				t.Errorf("second run read %v, want the advisory updated during the first run's request", got[1])
			}
		})
	}
}
