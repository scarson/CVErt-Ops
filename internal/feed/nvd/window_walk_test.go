// ABOUTME: Tests NVD window paging against a server whose records leave the window between requests.
// ABOUTME: Checks that every record still in the window is read and that the number of requests is bounded.
package nvd

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/time/rate"

	"github.com/scarson/cvert-ops/internal/testutil/defaultlog"
	"github.com/scarson/cvert-ops/internal/testutil/reroute"
)

// windowServer serves one NVD date window in a fixed order. After each response
// it removes the first depart(n) records, as when NVD modifies them and their
// lastModified moves past the window's end; n counts requests from 1.
type windowServer struct {
	remaining []string
	depart    func(n int) int
	requests  int
	timestamp string
}

func newWindowServer(t *testing.T, records int, timestamp time.Time, depart func(n int) int) (*windowServer, *Adapter) {
	t.Helper()
	s := &windowServer{depart: depart, timestamp: timestamp.Format("2006-01-02T15:04:05.000")}
	for i := range records {
		s.remaining = append(s.remaining, fmt.Sprintf("CVE-2024-%05d", i))
	}
	ts := httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(ts.Close)
	return s, &Adapter{
		client:      &http.Client{Transport: reroute.To(ts.URL)},
		rateLimiter: rate.NewLimiter(rate.Inf, 1),
	}
}

func (s *windowServer) serve(w http.ResponseWriter, r *http.Request) {
	s.requests++
	start, err := strconv.Atoi(r.URL.Query().Get("startIndex"))
	if err != nil {
		http.Error(w, "startIndex", http.StatusBadRequest)
		return
	}
	page := s.remaining[min(start, len(s.remaining)):min(start+resultsPerPage, len(s.remaining))]
	vulns := make([]string, len(page))
	for i, id := range page {
		vulns[i] = fmt.Sprintf(`{"cve":{"id":%q,"vulnStatus":"Analyzed"}}`, id)
	}
	body := fmt.Sprintf(`{"totalResults":%d,"timestamp":%q,"vulnerabilities":[%s]}`, len(s.remaining), s.timestamp, strings.Join(vulns, ","))
	s.remaining = s.remaining[min(s.depart(s.requests), len(s.remaining)):]
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(body))
}

func TestFetch_ReadsWindowWhoseRecordsLeave(t *testing.T) {
	t.Parallel()

	windowEnd := time.Date(2024, 6, 1, 12, 0, 0, 0, time.UTC)
	const records = 9000
	tests := []struct {
		name   string
		depart func(n int) int
	}{
		{"none", func(int) int { return 0 }},
		{"one after the first page", func(n int) int {
			if n == 1 {
				return 1
			}
			return 0
		}},
		{"a few after every page", func(int) int { return pageOverlap }},
		{"more than the overlap after the second page", func(n int) int {
			if n == 2 {
				return 1500
			}
			return 0
		}},
		{"more than the overlap after every page", func(int) int { return pageOverlap + 1 }},
		{"most of the window after the third page", func(n int) int {
			if n == 3 {
				return 8000
			}
			return 0
		}},
		{"the whole window after the first page", func(int) int { return records }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			server, adapter := newWindowServer(t, records, windowEnd, tt.depart)
			cursor, err := json.Marshal(Cursor{WindowStart: windowEnd.Add(-48 * time.Hour), WindowEnd: windowEnd})
			if err != nil {
				t.Fatal(err)
			}

			// A request either passes at least resultsPerPage-pageOverlap records or
			// finds that more than pageOverlap have left the window.
			const maxRequests = records/(resultsPerPage-pageOverlap) + 1 + records/(pageOverlap+1)
			read := make(map[string]bool)
			for {
				if server.requests > maxRequests {
					t.Fatalf("%d requests without reaching the end of the window, want at most %d", server.requests, maxRequests)
				}
				result, err := adapter.Fetch(context.Background(), cursor)
				if err != nil {
					t.Fatalf("Fetch: %v", err)
				}
				for _, p := range result.Patches {
					read[p.CVEID] = true
				}
				cursor = result.NextCursor
				if result.LastPage {
					break
				}
			}

			var missed []string
			for _, id := range server.remaining {
				if !read[id] {
					missed = append(missed, id)
				}
			}
			if len(missed) > 0 {
				t.Errorf("walk reported caught up without reading %d records still in the window, from %s to %s",
					len(missed), slices.Min(missed), slices.Max(missed))
			}
		})
	}
}

// A cursor partway through a window that does not say how many records the
// window held cannot show whether any have left, so the window is read again.
func TestParseCursor_OffsetWithoutTotalRestartsWindow(t *testing.T) {
	t.Parallel()
	cur, err := parseCursor(json.RawMessage(`{"window_start":"2024-01-01T00:00:00Z","window_end":"2024-04-30T00:00:00Z","start_index":6000,"caught_up":true}`))
	if err != nil {
		t.Fatalf("parseCursor: %v", err)
	}
	if cur.StartIndex != 0 {
		t.Errorf("StartIndex = %d, want 0", cur.StartIndex)
	}
	if want := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC); !cur.WindowStart.Equal(want) || !cur.CaughtUp {
		t.Errorf("cursor = %+v, want the same window and caught_up", cur)
	}
}

// An early window without records is passed over, but not one whose records are unreadable
// or whose page breaks off: the caller must learn of them.
func TestFetch_StopsAtAWindowItCannotRead(t *testing.T) {
	defaultlog.Replace(t, slog.DiscardHandler)
	for _, tt := range []struct {
		name, vulnerabilities      string
		wantUnreadable, wantServed int
		wantIncomplete             bool
	}{
		{"empty", ``, 0, 3, false},
		{"unreadable records", `{"cve":{}},"text"`, 2, 1, false},
		{"malformed JSON", `{BAD}`, 0, 1, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			served := 0
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				served++
				vulnerabilities := tt.vulnerabilities
				if served == 3 {
					vulnerabilities = `{"cve":{"id":"CVE-2003-0001"}}`
				}
				_, _ = fmt.Fprintf(w, `{"totalResults":2,"timestamp":"2026-06-01T12:00:00.000","vulnerabilities":[%s]}`, vulnerabilities)
			}))
			defer ts.Close()
			adapter := &Adapter{client: &http.Client{Transport: reroute.To(ts.URL)}, rateLimiter: rate.NewLimiter(rate.Inf, 1)}
			result, err := adapter.Fetch(t.Context(), nil)
			if err != nil {
				t.Fatalf("Fetch: %v", err)
			}
			if served != tt.wantServed || result.Unreadable.Count != tt.wantUnreadable || (result.Incomplete != nil) != tt.wantIncomplete {
				t.Errorf("%d requests, %d unreadable, incomplete %v; want %d, %d and %v",
					served, result.Unreadable.Count, result.Incomplete, tt.wantServed, tt.wantUnreadable, tt.wantIncomplete)
			}
		})
	}
}
