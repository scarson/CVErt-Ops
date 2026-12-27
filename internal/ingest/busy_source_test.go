// ABOUTME: Tests feed runs against sources that answer only some requests before they are busy, through each real adapter.
// ABOUTME: Covers how long the source asks to wait, and first walks that finish over several runs with a real database.
package ingest_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/feed/epss"
	"github.com/scarson/cvert-ops/internal/feed/generic"
	"github.com/scarson/cvert-ops/internal/feed/msrc"
	"github.com/scarson/cvert-ops/internal/feed/nvd"
	"github.com/scarson/cvert-ops/internal/ingest"
	"github.com/scarson/cvert-ops/internal/merge"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
	"github.com/scarson/cvert-ops/internal/testutil/defaultlog"
	"github.com/scarson/cvert-ops/internal/testutil/reroute"
)

// limitedSource answers a number of requests and then asks to be left alone for two hours,
// which is longer than any run waits, until it is given more.
type limitedSource struct {
	mu      sync.Mutex
	next    http.HandlerFunc
	allowed int
	served  []string // the paths and queries answered
	refused int
}

func (s *limitedSource) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.allowed == 0 {
		s.refused++
		w.Header().Set("Retry-After", "7200")
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	s.allowed--
	s.served = append(s.served, r.URL.Path)
	s.next(w, r)
}

// allow gives the source n more requests to answer and returns how many it has refused.
func (s *limitedSource) allow(n int) (refused int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.allowed = n
	return s.refused
}

// goodRecords returns what a source with n readable records publishes.
func goodRecords(src recordSource, n int) published {
	p := published{day: 2}
	for i := range n {
		p.records = append(p.records, src.good(recordID(i), p.time()))
	}
	return p
}

// refusableSources returns the sources of recordSources, and those that serve each record at
// an address of its own in ways recordSources does not cover: an MSRC listing of several
// documents, a Red Hat pass over the changed CVEs, and the CSAF index of a custom feed.
func refusableSources() []recordSource {
	csafDoc := func(id, modified string) string {
		return fmt.Sprintf(`{"document":{"title":"T","tracking":{"id":%q,"current_release_date":%q}},"vulnerabilities":[{"cve":%q}]}`, id, modified, id)
	}
	sources := recordSources()
	for _, src := range sources {
		if src.name == "redhat" {
			src.name, src.start = "redhat, changed CVEs", `{"changed_at":"2025-12-01T00:00:00Z","caught_up":true}`
			sources = append(sources, src)
		}
	}
	return append(sources, recordSource{
		name: "msrc, a document for each CVE",
		good: csafDoc,
		serve: func(p published) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				for i, record := range p.records {
					if strings.HasSuffix(r.URL.Path, "changes.csv") {
						_, _ = fmt.Fprintf(w, "\"2026/%s.json\",%q\n", recordID(i), p.time())
					} else if strings.HasSuffix(r.URL.Path, recordID(i)+".json") {
						write(w, record)
					}
				}
			}
		},
		adapter: func(client *http.Client) feed.Adapter { return msrc.New(client) },
	}, recordSource{
		name: "csaf index",
		good: csafDoc,
		serve: func(p published) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				for i, record := range p.records {
					if strings.HasSuffix(r.URL.Path, "/index") {
						_, _ = fmt.Fprintf(w, "%s.json,%s\n", recordID(i), p.time())
					} else if strings.HasSuffix(r.URL.Path, recordID(i)+".json") {
						write(w, record)
					}
				}
			}
		},
		adapter: func(client *http.Client) feed.Adapter {
			return generic.NewAdapter(&generic.Config{
				Name: "test-feed", URL: "https://feed.example.com/csaf/index", Format: "csaf", RateLimit: 1000,
				CSAF: generic.CSAFConfig{Index: "changes_csv"},
			}, client)
		},
	})
}

// Whichever request of a page a busy source refuses, the adapter passes on how long the
// source asks to wait.
func TestAdapters_ReportHowLongABusySourceAsksToWait(t *testing.T) {
	defaultlog.Replace(t, slog.DiscardHandler)
	wantTwoHours := func(t *testing.T, request int, err error) {
		t.Helper()
		if busy, ok := errors.AsType[*feed.BusyError](err); !ok || busy.RetryAfter != 2*time.Hour {
			t.Errorf("request %d refused: error = %v, want a BusyError of two hours", request, err)
		}
	}
	for _, src := range refusableSources() {
		t.Run(src.name, func(t *testing.T) {
			t.Parallel()
			var start json.RawMessage
			if src.start != "" {
				start = json.RawMessage(src.start)
			}
			for allowed := 0; ; allowed++ {
				source := &limitedSource{next: src.serve(goodRecords(src, 2)), allowed: allowed}
				srv := httptest.NewServer(source)
				result, err := src.adapter(&http.Client{Transport: reroute.To(srv.URL)}).Fetch(t.Context(), start)
				srv.Close()
				if source.refused == 0 {
					if err != nil || allowed == 0 {
						t.Errorf("no request refused: error %v after %d requests, want a page", err, allowed)
					}
					return
				}
				if err == nil {
					err = result.Interrupted
				}
				wantTwoHours(t, allowed+1, err)
			}
		})
	}
	t.Run("epss", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(new(limitedSource))
		defer srv.Close()
		_, err := epss.New(&http.Client{Transport: reroute.To(srv.URL)}).Apply(t.Context(), nil, nil)
		wantTwoHours(t, 1, err)
	})
}

// A source that answers three requests of each run is read to its end: each run continues
// where the one before it was refused, with a new adapter as after a restart.
func TestFirstWalk_EndsAlthoughEachRunIsRefused(t *testing.T) {
	defaultlog.Replace(t, slog.DiscardHandler)
	const records = 5
	for _, src := range refusableSources() {
		t.Run(src.name, func(t *testing.T) {
			t.Parallel()
			source := &limitedSource{next: src.serve(goodRecords(src, records))}
			walkInRunsOfThreeRequests(t, source, src.adapter, src.start, records)
		})
	}
}

// walkInRunsOfThreeRequests runs a feed until it succeeds, and checks that every run before
// moved it on, and that each CVE is then stored.
func walkInRunsOfThreeRequests(t *testing.T, source *limitedSource, adapter func(*http.Client) feed.Adapter, start string, wantCVEs int) {
	t.Helper()
	db := testutil.NewTestDB(t)
	if start != "" {
		if err := db.UpsertFeedSyncState(t.Context(), store.FeedSyncState{FeedName: "test-feed", CursorJSON: json.RawMessage(start)}); err != nil {
			t.Fatalf("set the first cursor: %v", err)
		}
	}
	srv := httptest.NewServer(source)
	defer srv.Close()
	handler := ingest.HandlerWithFactory(db.Store, nil, merge.Ingest, func(string, *http.Client) (feed.Adapter, error) {
		return adapter(&http.Client{Transport: reroute.To(srv.URL)}), nil
	})
	var cursors []string
	for run := 1; ; run++ {
		refusedBefore := source.allow(3)
		err := handler(t.Context(), json.RawMessage(`{"feed_name":"test-feed"}`))
		state, log, cves := lastRun(t, db)
		if err == nil {
			if cves != wantCVEs || state.LastSuccessAt == nil {
				t.Errorf("after %d runs: %d CVEs, last success %v; want %d and one", run, cves, state.LastSuccessAt, wantCVEs)
			}
			return
		}
		if refused := source.allow(0) - refusedBefore; refused != 1 {
			t.Errorf("run %d: %d requests refused, want the run to end at the first", run, refused)
		}
		if state.ConsecutiveFailures != 1 || log.Status != "error" || time.Until(*state.BackoffUntil) < 119*time.Minute {
			t.Errorf("run %d: %s, %d failures in a row, next run at %v; want error, 1 and two hours from now", run, log.Status, state.ConsecutiveFailures, state.BackoffUntil)
		}
		if slices.Contains(cursors, string(state.CursorJSON)) {
			t.Fatalf("run %d ended at cursor %s, where an earlier one did", run, state.CursorJSON)
		}
		cursors = append(cursors, string(state.CursorJSON))
	}
}

// NVD has no records in the windows before its oldest change. A first walk asks for each of
// them once, however many runs it takes to pass them.
func TestFirstWalk_NVDKeepsEveryWindowItPassed(t *testing.T) {
	defaultlog.Replace(t, slog.DiscardHandler)
	t.Setenv("NVD_API_KEY", "test-key") // 0.6 seconds between requests in place of 6
	var windows []string
	source := &limitedSource{next: func(w http.ResponseWriter, r *http.Request) {
		windows = append(windows, r.URL.Query().Get("lastModStartDate"))
		end, err := time.Parse("2006-01-02T15:04:05.000", strings.TrimSuffix(r.URL.Query().Get("lastModEndDate"), "Z"))
		if err != nil {
			t.Errorf("lastModEndDate: %v", err)
		}
		if time.Since(end) > 24*time.Hour {
			write(w, `{"totalResults":0,"vulnerabilities":[]}`)
			return
		}
		write(w, `{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2026-0001","lastModified":"2026-01-01T00:00:00Z"}}]}`)
	}}
	begin := time.Now().UTC().AddDate(-2, 0, 0)
	start := fmt.Sprintf(`{"window_start":%q,"window_end":%q}`, begin.Format(time.RFC3339), begin.AddDate(0, 0, 120).Format(time.RFC3339))
	walkInRunsOfThreeRequests(t, source, func(client *http.Client) feed.Adapter { return nvd.New(client) }, start, 1)
	if n := len(slices.Compact(slices.Clone(windows))); n != len(windows) || n != 7 {
		t.Errorf("windows asked for = %q, want 7, each once", windows)
	}
}
