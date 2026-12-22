// ABOUTME: Tests the changes.csv parser and the passes over it: order, paging, resuming, overlap and failures.
// ABOUTME: A fake Red Hat server records the CVEs whose details are requested.
package redhat

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/testutil/reroute"
)

var noon = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

// row formats one changes.csv row as Red Hat writes it.
func row(cveID string, at time.Time) string {
	return fmt.Sprintf(`"%s/%s.json","%s"`, cveID[4:8], strings.ToLower(cveID), at.Format("2006-01-02T15:04:05-07:00"))
}

func TestParseChanges(t *testing.T) {
	t.Parallel()
	in := row("CVE-2026-149235", noon) + "\n" +
		row("CVE-2026-78660", noon.Add(-time.Hour)) + "\n" +
		row("CVE-2026-78659", noon.Add(-time.Hour)) + "\r\n" +
		"2007/cve-2007-0001.json,2025-08-22T13:31:45+02:00" // unquoted, another zone, no final newline
	want := []change{
		{time.Date(2025, 8, 22, 11, 31, 45, 0, time.UTC), "CVE-2007-0001"},
		{noon.Add(-time.Hour), "CVE-2026-78659"},
		{noon.Add(-time.Hour), "CVE-2026-78660"},
		{noon, "CVE-2026-149235"},
	}
	// One byte per read: rows are found whatever the read boundaries are.
	got, err := parseChanges(iotest.OneByteReader(strings.NewReader(in)), maxChangesSize)
	if err != nil {
		t.Fatalf("parseChanges: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("parseChanges = %v\nwant %v", got, want)
	}
}

func TestParseChanges_RefusesAFileItCannotReadWhole(t *testing.T) {
	t.Parallel()
	good := row("CVE-2026-0001", noon) + "\n"
	cut := errors.New("connection cut")
	tests := []struct {
		name    string
		in      io.Reader
		maxSize int64
		want    string
	}{
		{"empty", strings.NewReader(""), 1000, "no rows"},
		{"HTML error page", strings.NewReader("<html><body>Sorry</body></html>"), 1000, "row 1: not a CVE"},
		{"header row", strings.NewReader("path,modified\n" + good), 1000, "row 1: not a CVE"},
		{"blank row", strings.NewReader(good + "\n" + good), 1000, "row 2: not a CVE"},
		{"path of no CVE", strings.NewReader(good + `"2026/index.json","2026-12-22T12:00:00+00:00"`), 1000, "row 2: not a CVE"},
		{"path that leaves the directory", strings.NewReader(`"2026/../cve-2026-0001.json","2026-12-22T12:00:00+00:00"`), 1000, "row 1: not a CVE"},
		{"third field", strings.NewReader(`"2026/cve-2026-0001.json","2026-12-22T12:00:00+00:00","x"`), 1000, "row 1: not a CVE"},
		{"time without a zone", strings.NewReader(`"2026/cve-2026-0001.json","2026-12-22T12:00:00"`), 1000, "row 1: parsing time"},
		{"row cut short", strings.NewReader(good + `"2026/cve-2026-0002.json","2026-12-2`), 1000, "row 2: parsing time"},
		{"long row", strings.NewReader(good + strings.Repeat("x", maxChangesLine+1)), 1 << 20, "token too long"},
		{"over the size limit within a row", strings.NewReader(good + good), int64(len(good)) + 10, "too large"},
		{"over the size limit at the end of a row", strings.NewReader(good + good), int64(len(good)), "too large"},
		{"read error within a row", io.MultiReader(strings.NewReader(good+`"2026/`), iotest.ErrReader(cut)), 1000, cut.Error()},
		{"read error after a whole row", io.MultiReader(strings.NewReader(good), iotest.ErrReader(cut)), 1000, cut.Error()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := parseChanges(tt.in, tt.maxSize)
			if err == nil {
				t.Fatalf("parseChanges = %v, want an error", got)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %q, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestParseChanges_AcceptsAFileOfExactlyTheSizeLimit(t *testing.T) {
	t.Parallel()
	in := row("CVE-2026-0001", noon)
	if got, err := parseChanges(strings.NewReader(in), int64(len(in))); err != nil || len(got) != 1 {
		t.Errorf("parseChanges = %v, %v, want one change", got, err)
	}
}

// redHatServer serves changes.csv, an empty CVE list, and details. It records
// the CVEs whose details were requested and counts changes.csv downloads.
type redHatServer struct {
	csv       string
	date      time.Time       // the Date header of changes.csv; the server's own when zero
	notHeld   map[string]bool // answered with 404
	failing   map[string]bool // answered with 500
	details   []string
	downloads int
}

func (s *redHatServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Host == "security.access.redhat.com" && r.URL.Path == "/data/csaf/v2/vex/changes.csv":
		s.downloads++
		if !s.date.IsZero() {
			w.Header().Set("Date", s.date.Format(http.TimeFormat))
		}
		_, _ = io.WriteString(w, s.csv)
	case r.Host == "access.redhat.com" && strings.HasSuffix(r.URL.Path, "/cve.json"):
		_, _ = io.WriteString(w, `[]`)
	case r.Host == "access.redhat.com":
		id := strings.TrimSuffix(r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:], ".json")
		s.details = append(s.details, id)
		switch {
		case s.notHeld[id]:
			w.WriteHeader(http.StatusNotFound)
		case s.failing[id]:
			w.WriteHeader(http.StatusInternalServerError)
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"name": id, "details": []string{"test"}})
		}
	default:
		w.WriteHeader(http.StatusTeapot)
	}
}

// adapterFor returns an adapter, as one run has, whose pages hold two changes.
// Requests are sequential, so the server needs no lock.
func adapterFor(t *testing.T, s *redHatServer) *Adapter {
	t.Helper()
	ts := httptest.NewServer(s)
	t.Cleanup(ts.Close)
	a := newTestAdapter(&http.Client{Transport: reroute.To(ts.URL)})
	a.pageSize = 2
	return a
}

func mustFetch(t *testing.T, a *Adapter, cur Cursor) (*feed.FetchResult, Cursor) {
	t.Helper()
	in, err := json.Marshal(cur)
	if err != nil {
		t.Fatal(err)
	}
	result, err := a.Fetch(context.Background(), in)
	if err != nil {
		t.Fatalf("Fetch(%s): %v", in, err)
	}
	var next Cursor
	if err := json.Unmarshal(result.NextCursor, &next); err != nil {
		t.Fatalf("unmarshal cursor %s: %v", result.NextCursor, err)
	}
	return result, next
}

func wantCVEs(t *testing.T, what string, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s = %v, want %v", what, got, want)
	}
}

func patchIDs(r *feed.FetchResult) []string {
	var ids []string
	for _, p := range r.Patches {
		ids = append(ids, p.CVEID)
	}
	return ids
}

// The walk reads the position of the pass that follows it before its first list
// page, so a change made while it runs is in that pass.
func TestFetch_WalkTakesItsChangePositionBeforeTheFirstPage(t *testing.T) {
	t.Parallel()
	for _, cursor := range []json.RawMessage{
		nil,
		json.RawMessage(`{}`),
		json.RawMessage(`{"after_date":"2026-12-21","page":7,"caught_up":true}`),
	} {
		s := &redHatServer{csv: row("CVE-2026-0002", noon) + "\n" + row("CVE-2026-0001", noon.Add(-time.Hour))}
		result, err := adapterFor(t, s).Fetch(context.Background(), cursor)
		if err != nil {
			t.Fatalf("Fetch(%s): %v", cursor, err)
		}
		var next Cursor
		if err := json.Unmarshal(result.NextCursor, &next); err != nil {
			t.Fatal(err)
		}
		if want := (Cursor{ChangedAt: noon.Add(-changesOverlap), CaughtUp: true}); next != want {
			t.Errorf("Fetch(%s): cursor = %+v, want %+v", cursor, next, want)
		}
		if s.downloads != 1 {
			t.Errorf("Fetch(%s): changes.csv downloads = %d, want 1", cursor, s.downloads)
		}
	}
}

// The walk does not start when changes.csv cannot be read: the changes made
// during it could not be found afterwards.
func TestFetch_WalkNeedsAReadableChangesFile(t *testing.T) {
	t.Parallel()
	s := &redHatServer{csv: "<html></html>"}
	if result, err := adapterFor(t, s).Fetch(context.Background(), nil); err == nil {
		t.Errorf("Fetch = %+v, want an error", result)
	}
}

// A pass merges the changes after its position in (time, CVE ID) order. A page
// can end between two changes with one time, and the pass continues after it,
// in the same run without another download and in a later run with one.
func TestFetch_PassPagesThroughChangesAndResumes(t *testing.T) {
	t.Parallel()
	start := noon.Add(-time.Hour)
	s := &redHatServer{csv: strings.Join([]string{
		row("CVE-2026-0005", noon),
		row("CVE-2026-0004", noon.Add(-time.Minute)),
		row("CVE-2026-0003", noon.Add(-time.Minute)),
		row("CVE-2026-0002", noon.Add(-time.Minute)),
		row("CVE-2026-0001", start),
		row("CVE-2026-0009", start.Add(-time.Second)),
	}, "\n")}
	a := adapterFor(t, s)

	result, cur := mustFetch(t, a, Cursor{ChangedAt: start, CaughtUp: true})
	wantCVEs(t, "page 1", patchIDs(result), "CVE-2026-0001", "CVE-2026-0002")
	want := Cursor{ChangedAt: noon.Add(-time.Minute), ChangedCVE: "CVE-2026-0002", NextPass: noon.Add(-changesOverlap), CaughtUp: true}
	if result.LastPage || cur != want {
		t.Fatalf("after page 1: LastPage %v, cursor %+v, want more pages and %+v", result.LastPage, cur, want)
	}

	result, cur = mustFetch(t, a, cur)
	wantCVEs(t, "page 2", patchIDs(result), "CVE-2026-0003", "CVE-2026-0004")
	if s.downloads != 1 {
		t.Errorf("changes.csv downloads in one run = %d, want 1", s.downloads)
	}

	// The next job resumes in a file that changed: 0002 changed again, and 0008
	// was added late, with a time before the position.
	s.csv = strings.Join([]string{
		row("CVE-2026-0002", noon.Add(3*time.Hour)),
		row("CVE-2026-0005", noon),
		row("CVE-2026-0008", noon.Add(-2*time.Minute)),
	}, "\n")
	result, cur = mustFetch(t, adapterFor(t, s), cur)
	wantCVEs(t, "last page", patchIDs(result), "CVE-2026-0005", "CVE-2026-0002")
	// The next pass starts from the newest change when this pass began, not from
	// the newest now, so it reads 0008.
	if want := (Cursor{ChangedAt: noon.Add(-changesOverlap), CaughtUp: true}); !result.LastPage || cur != want {
		t.Fatalf("after the last page: LastPage %v, cursor %+v, want the last page and %+v", result.LastPage, cur, want)
	}
	result, _ = mustFetch(t, adapterFor(t, s), cur)
	wantCVEs(t, "next pass, page 1", patchIDs(result), "CVE-2026-0008", "CVE-2026-0005")
}

// A page of CVEs the API does not hold gives no patches, and the ingest handler
// ends a run at a page with none, so the page after it is fetched as well.
func TestFetch_PassesOverPagesTheAPIDoesNotHold(t *testing.T) {
	t.Parallel()
	s := &redHatServer{notHeld: map[string]bool{"CVE-2026-0001": true, "CVE-2026-0002": true, "CVE-2026-0003": true, "CVE-2026-0005": true, "CVE-2026-0006": true}}
	var rows []string
	for i := 1; i <= 6; i++ {
		rows = append(rows, row(fmt.Sprintf("CVE-2026-%04d", i), noon.Add(time.Duration(i)*time.Minute)))
	}
	s.csv = strings.Join(rows, "\n")
	a := adapterFor(t, s)
	var logs bytes.Buffer
	a.log = slog.New(slog.NewTextHandler(&logs, nil))

	result, cur := mustFetch(t, a, Cursor{ChangedAt: noon, CaughtUp: true})
	wantCVEs(t, "first Fetch", patchIDs(result), "CVE-2026-0004")
	if result.LastPage || cur.ChangedCVE != "CVE-2026-0004" {
		t.Errorf("LastPage %v, cursor %+v, want more pages after CVE-2026-0004", result.LastPage, cur)
	}
	result, cur = mustFetch(t, a, cur)
	if len(result.Patches) != 0 || !result.LastPage || !cur.NextPass.IsZero() {
		t.Errorf("last Fetch: %d patches, LastPage %v, cursor %+v, want none, the last page and the next pass's start", len(result.Patches), result.LastPage, cur)
	}
	for _, want := range []string{"count=3", "count=2"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("log %q does not give the skipped CVEs' %s", logs.String(), want)
		}
	}
	wantCVEs(t, "details requested", s.details,
		"CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003", "CVE-2026-0004", "CVE-2026-0005", "CVE-2026-0006")
}

// Anything but a 404 on one CVE fails the page, so the cursor stays before it.
func TestFetch_PassFailsOnADetailError(t *testing.T) {
	t.Parallel()
	s := &redHatServer{
		csv:     row("CVE-2026-0002", noon) + "\n" + row("CVE-2026-0001", noon.Add(-time.Minute)),
		failing: map[string]bool{"CVE-2026-0002": true},
	}
	in, _ := json.Marshal(Cursor{ChangedAt: noon.Add(-time.Hour), CaughtUp: true})
	result, err := adapterFor(t, s).Fetch(context.Background(), in)
	if err == nil || !strings.Contains(err.Error(), "detail CVE-2026-0002 HTTP 500") {
		t.Errorf("Fetch = %+v, %v, want an error naming CVE-2026-0002", result, err)
	}
}

func TestFetch_PassFailsOnAMalformedChangesFile(t *testing.T) {
	t.Parallel()
	s := &redHatServer{csv: row("CVE-2026-0001", noon) + "\nnot a row"}
	in, _ := json.Marshal(Cursor{ChangedAt: noon.Add(-time.Hour), CaughtUp: true})
	result, err := adapterFor(t, s).Fetch(context.Background(), in)
	if err == nil || !strings.Contains(err.Error(), "changes.csv: row 2") {
		t.Errorf("Fetch = %+v, %v, want an error naming row 2", result, err)
	}
	wantCVEs(t, "details requested", s.details)
}

// A row dated after the server's clock is fetched, and does not move the next
// pass past changes that are still to come.
func TestFetch_FutureRowDoesNotMoveTheNextPass(t *testing.T) {
	t.Parallel()
	s := &redHatServer{csv: row("CVE-2026-0001", noon.AddDate(1, 0, 0)), date: noon}
	result, cur := mustFetch(t, adapterFor(t, s), Cursor{ChangedAt: noon.Add(-time.Hour), CaughtUp: true})
	wantCVEs(t, "patches", patchIDs(result), "CVE-2026-0001")
	if want := noon.Add(-changesOverlap); !cur.ChangedAt.Equal(want) {
		t.Errorf("next pass starts at %v, want %v", cur.ChangedAt, want)
	}
}

// A pass with nothing to fetch still ends with a position, and the adapter's
// next pass reads changes.csv again.
func TestFetch_PassWithNothingToFetchKeepsAPosition(t *testing.T) {
	t.Parallel()
	s := &redHatServer{csv: row("CVE-2026-0001", noon)}
	a := adapterFor(t, s)
	result, cur := mustFetch(t, a, Cursor{ChangedAt: noon.Add(time.Hour), CaughtUp: true})
	if want := (Cursor{ChangedAt: noon.Add(-changesOverlap), CaughtUp: true}); len(result.Patches) != 0 || !result.LastPage || cur != want {
		t.Errorf("%d patches, LastPage %v, cursor %+v, want none, the last page and %+v", len(result.Patches), result.LastPage, cur, want)
	}

	s.csv = row("CVE-2026-0002", noon.Add(time.Hour)) + "\n" + s.csv
	result, _ = mustFetch(t, a, cur)
	wantCVEs(t, "next pass", patchIDs(result), "CVE-2026-0001", "CVE-2026-0002")
}
