// ABOUTME: Tests that files MSRC lists late, behind the cursor's position, are still downloaded.
// ABOUTME: The server's changes.csv changes between requests; the tests also bound what each run downloads.
package msrc

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"golang.org/x/time/rate"

	"github.com/scarson/cvert-ops/internal/testutil/reroute"
)

// listingServer serves changes.csv from files, a map of path to timestamp that a
// test changes between runs, and minimalCSAFDoc for every CSAF path.
type listingServer struct {
	files map[string]string
	// afterListing runs after each changes.csv response, with n counting from 1.
	afterListing func(n int)
	listings     int
	downloaded   []string
}

func newListingServer(t *testing.T, files map[string]string) (*listingServer, *Adapter) {
	t.Helper()
	s := &listingServer{files: files}
	srv := httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(srv.Close)
	adapter := New(&http.Client{Transport: reroute.To(srv.URL)})
	adapter.rateLimiter = rate.NewLimiter(rate.Inf, 1)
	return s, adapter
}

func (s *listingServer) serve(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/csaf/advisories/")
	if path != "changes.csv" {
		s.downloaded = append(s.downloaded, path)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(minimalCSAFDoc))
		return
	}
	var listing strings.Builder
	for p, timestamp := range s.files {
		fmt.Fprintf(&listing, "%q,%q\n", p, timestamp)
	}
	s.listings++
	if s.afterListing != nil {
		s.afterListing(s.listings)
	}
	w.Header().Set("Content-Type", "text/csv")
	_, _ = w.Write([]byte(listing.String()))
}

// run fetches pages until the last one, as one ingest run does, and returns the
// paths it downloaded and the cursor for the next run.
func (s *listingServer) run(t *testing.T, adapter *Adapter, cursor json.RawMessage, maxPages int) ([]string, json.RawMessage) {
	t.Helper()
	s.downloaded = nil
	for range maxPages {
		result, err := adapter.Fetch(context.Background(), cursor)
		if err != nil {
			t.Fatalf("Fetch: %v", err)
		}
		cursor = result.NextCursor
		if result.LastPage {
			return s.downloaded, cursor
		}
	}
	t.Fatalf("no last page after %d pages", maxPages)
	return nil, nil
}

func TestFetch_DownloadsFilesListedBehindTheCursor(t *testing.T) {
	t.Parallel()

	server, adapter := newListingServer(t, map[string]string{
		"2026/msrc_cve-2026-0001.json": "2026-11-20T08:00:00Z",
		"2026/msrc_cve-2026-0002.json": "2026-12-05T07:59:59Z",
		"2026/msrc_cve-2026-0003.json": "2026-12-05T08:00:00Z",
		"2026/msrc_cve-2026-0008.json": "2026-12-08T08:00:00Z",
	})
	_, cursor := server.run(t, adapter, nil, 1)

	// MSRC stamps a file with the date of its release, so a file listed later the
	// same day can sort before one that is already merged.
	server.files["2026/msrc_cve-2026-0005.json"] = "2026-12-08T08:00:00Z"
	server.files["2026/msrc_cve-2026-0009.json"] = "2026-12-07T08:00:00Z"
	got, cursor := server.run(t, adapter, cursor, 1)

	// The run covers the 72 hours before the newest merged file, and no more.
	// It downloads 0003 and 0008 again: a second revision on one day keeps the
	// timestamp, so the listing cannot show whether they changed.
	want := []string{
		"2026/msrc_cve-2026-0003.json",
		"2026/msrc_cve-2026-0009.json",
		"2026/msrc_cve-2026-0005.json",
		"2026/msrc_cve-2026-0008.json",
	}
	if !slices.Equal(got, want) {
		t.Errorf("second run downloaded %v, want %v", got, want)
	}

	// The window follows the newest file, so files leave it.
	server.files["2026/msrc_cve-2026-0010.json"] = "2026-12-16T08:00:00Z"
	if _, cursor = server.run(t, adapter, cursor, 1); slices.Contains(server.downloaded, "2026/msrc_cve-2026-0001.json") {
		t.Errorf("third run downloaded a file from outside the window: %v", server.downloaded)
	}
	got, _ = server.run(t, adapter, cursor, 1)
	if want := []string{"2026/msrc_cve-2026-0010.json"}; !slices.Equal(got, want) {
		t.Errorf("fourth run downloaded %v, want %v", got, want)
	}
}

// Every run must end, and pass the window, when the window is larger than a page
// and MSRC lists another file behind the cursor before every page.
func TestFetch_ReadsPastAWindowLargerThanAPage(t *testing.T) {
	t.Parallel()

	const inWindow = 7
	files := make(map[string]string)
	for i := range inWindow {
		files[fmt.Sprintf("2026/msrc_cve-2026-05%02d.json", i)] = "2026-12-08T08:00:00Z"
	}
	server, adapter := newListingServer(t, files)
	adapter.pageSize = 2
	_, cursor := server.run(t, adapter, nil, 4)

	server.files["2026/msrc_cve-2026-0900.json"] = "2026-12-09T08:00:00Z"
	first := server.listings
	server.afterListing = func(n int) {
		server.files[fmt.Sprintf("2026/msrc_cve-2026-01%02d.json", n-first)] = "2026-12-08T08:00:00Z"
	}
	// Seven files in the window and one after it are four pages; the files listed
	// behind the cursor add none.
	got, cursor := server.run(t, adapter, cursor, 4)
	if !slices.Contains(got, "2026/msrc_cve-2026-0900.json") {
		t.Errorf("the run ended without downloading the file after the window: %v", got)
	}

	server.afterListing = nil
	listed := len(server.files)
	got, _ = server.run(t, adapter, cursor, listed/adapter.pageSize+1)
	slices.Sort(got)
	if len(slices.Compact(got)) != listed {
		t.Errorf("the next run downloaded %d of the %d files in the window: %v", len(got), listed, got)
	}
}
