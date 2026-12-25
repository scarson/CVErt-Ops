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
		row("CVE-2026-0003", noon)[:len(row("CVE-2026-0003", noon))-len(`+00:00"`)] + "\"\n" + // no zone: UTC
		"2007/cve-2007-0001.json,2025-08-22T13:31:45+02:00" // unquoted, another zone, no final newline
	want := []change{
		{time.Date(2025, 8, 22, 11, 31, 45, 0, time.UTC), "CVE-2007-0001"},
		{noon.Add(-time.Hour), "CVE-2026-78659"},
		{noon.Add(-time.Hour), "CVE-2026-78660"},
		{noon, "CVE-2026-0003"},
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
		{"text before the path", strings.NewReader(`x"2026/cve-2026-0001.json","2026-12-22T12:00:00+00:00"`), 1000, "row 1: not a CVE"},
		{"third field", strings.NewReader(`"2026/cve-2026-0001.json","2026-12-22T12:00:00+00:00","x"`), 1000, "row 1: not a CVE"},
		{"path the error quotes", strings.NewReader(`"index.txt","2026-12-22T12:00:00+00:00"`), 1000, `"\"index.txt\",\"2026-12-22T12:00:00+00:00\""`},
		{"unreadable time", strings.NewReader(`"2026/cve-2026-0001.json","yesterday"`), 1000, "row 1: not a CVE"},
		{"row cut short", strings.NewReader(good + `"2026/cve-2026-0002.json","2026-12-2`), 1000, "row 2: not a CVE"},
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

// redHatServer serves changes.csv, one list page, and details. It records the
// CVEs whose details were requested and counts changes.csv downloads.
type redHatServer struct {
	csv       string
	listed    []string          // the CVEs on every list page
	date      time.Time         // the Date header of changes.csv; a day after noon when zero
	notHeld   map[string]bool   // answered with 404
	failing   map[string]bool   // answered with 500
	names     map[string]string // the name in the detail, when it is not the CVE asked for
	bodies    map[string]string // the whole answer for a detail, when it is another one
	details   []string
	downloads int
}

func (s *redHatServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Host == "security.access.redhat.com" && r.URL.Path == "/data/csaf/v2/vex/changes.csv":
		s.downloads++
		date := s.date
		if date.IsZero() {
			date = noon.AddDate(0, 0, 1)
		}
		w.Header().Set("Date", date.Format(http.TimeFormat))
		_, _ = io.WriteString(w, s.csv)
	case r.Host == "access.redhat.com" && strings.HasSuffix(r.URL.Path, "/cve.json"):
		entries := []map[string]string{}
		for _, id := range s.listed {
			entries = append(entries, map[string]string{"CVE": id})
		}
		_ = json.NewEncoder(w).Encode(entries)
	case r.Host == "access.redhat.com":
		id := strings.TrimSuffix(r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:], ".json")
		s.details = append(s.details, id)
		switch {
		case s.notHeld[id]:
			w.WriteHeader(http.StatusNotFound)
		case s.failing[id]:
			w.WriteHeader(http.StatusInternalServerError)
		default:
			if body, ok := s.bodies[id]; ok {
				_, _ = io.WriteString(w, body)
				return
			}
			name := id
			if other, ok := s.names[id]; ok {
				name = other
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"name": name, "details": []string{"test"}})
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
	a.log = slog.New(slog.DiscardHandler)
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
		s := &redHatServer{
			csv:    row("CVE-2026-0002", noon) + "\n" + row("CVE-2026-0001", noon.Add(-time.Hour)),
			listed: []string{"CVE-2026-0001"},
		}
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

// A cursor with no position in changes.csv starts at list page 1, whatever page
// it names, and the walk is not caught up until its last page.
func TestFetch_CursorWithoutAChangePositionStartsAtPageOne(t *testing.T) {
	t.Parallel()
	ids, _ := numbered(listPageSize, noon)
	s := &redHatServer{csv: row("CVE-2026-0001", noon), listed: ids}
	result, err := adapterFor(t, s).Fetch(context.Background(), json.RawMessage(`{"after_date":"2026-12-21","page":7,"caught_up":true}`))
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	var next Cursor
	if err := json.Unmarshal(result.NextCursor, &next); err != nil {
		t.Fatal(err)
	}
	if want := (Cursor{Page: 2, NextPass: noon.Add(-changesOverlap)}); next != want || result.LastPage {
		t.Errorf("cursor = %+v, LastPage %v, want %+v and more pages", next, result.LastPage, want)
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

// Changes that the API does not hold are passed over within a page.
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

// numbered returns the CVE IDs CVE-2026-1000 and up, and the changes.csv rows
// that list them as changed one second apart, the first at start.
func numbered(n int, start time.Time) (ids []string, csv string) {
	var rows []string
	for i := range n {
		id := fmt.Sprintf("CVE-2026-%d", 1000+i)
		ids = append(ids, id)
		rows = append(rows, row(id, start.Add(time.Duration(i)*time.Second)))
	}
	return ids, strings.Join(rows, "\n")
}

func setOf(ids []string) map[string]bool {
	set := make(map[string]bool, len(ids))
	for _, id := range ids {
		set[id] = true
	}
	return set
}

// A pass that asks for 100 or more CVEs and gets no record fails, so its
// position stays: an API that answers 404 for everything is broken, and the pass
// would otherwise leave those changes behind as merged.
func TestFetch_PassFailsWhenTheAPIHoldsNoneOfItsCVEs(t *testing.T) {
	t.Parallel()
	pass := Cursor{ChangedAt: noon, CaughtUp: true}
	tests := []struct {
		name      string
		changes   int
		held      int // how many of the last changes the API holds
		wantError string
		wantAsked int
	}{
		{"99 and no record", 99, 0, "", 99},
		{"100 and no record", 100, 0, "404 for all 100 ", 100},
		{"a record after more than 100 without", 270, 1, "", 270},
		{"more than one Fetch passes over", maxNotHeldPerFetch + 200, 0, fmt.Sprintf("404 for all %d ", maxNotHeldPerFetch), maxNotHeldPerFetch},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ids, csv := numbered(tt.changes, noon)
			s := &redHatServer{csv: csv, notHeld: setOf(ids[:tt.changes-tt.held])}
			a := adapterFor(t, s)
			a.pageSize = changesPageSize
			in, _ := json.Marshal(pass)
			result, err := a.Fetch(context.Background(), in)
			if tt.wantError == "" {
				if err != nil {
					t.Fatalf("Fetch: %v", err)
				}
				if len(result.Patches) != tt.held || !result.LastPage {
					t.Errorf("%d patches, LastPage %v, want %d and the last page", len(result.Patches), result.LastPage, tt.held)
				}
			} else if err == nil || !strings.Contains(err.Error(), tt.wantError) {
				t.Errorf("Fetch = %+v, %v, want an error containing %q", result, err, tt.wantError)
			}
			if len(s.details) != tt.wantAsked {
				t.Errorf("details requested = %d, want %d", len(s.details), tt.wantAsked)
			}
		})
	}
}

// A pass that has already merged a record can meet a run of CVEs the API does not
// hold that is longer than one job has time for. Fetch returns partway through
// it with the position moved on, so the pass always gets past the run.
func TestFetch_PassMovesThroughALongRunTheAPIDoesNotHold(t *testing.T) {
	t.Parallel()
	const run = maxNotHeldPerFetch + 150
	ids, csv := numbered(1+run+1, noon)
	// The first CVE listed is not held: one record on the page is enough.
	s := &redHatServer{csv: csv, notHeld: setOf(ids[1 : 1+run]), listed: ids[1+run-1:]}
	a := adapterFor(t, s)
	a.pageSize = 1
	result, cur := mustFetch(t, a, Cursor{ChangedAt: noon, CaughtUp: true})
	wantCVEs(t, "page 1", patchIDs(result), ids[0])

	a.pageSize = changesPageSize
	result, cur = mustFetch(t, a, cur)
	if len(result.Patches) != 0 || result.LastPage || !result.PassedEmpty || cur.ChangedCVE != ids[maxNotHeldPerFetch] {
		t.Fatalf("within the run: %d patches, LastPage %v, cursor %+v, want none, more pages and a position at %s", len(result.Patches), result.LastPage, cur, ids[maxNotHeldPerFetch])
	}
	result, _ = mustFetch(t, adapterFor(t, s), cur)
	wantCVEs(t, "after the run", patchIDs(result), ids[1+run])
	if !result.LastPage {
		t.Error("LastPage = false after the last change")
	}
}

// The API can stop serving records after a pass has merged some. A long run of
// 404s then ends the pass's position where it was, whether or not the run
// reaches the last change. A list entry without a CVE ID cannot be asked for, and says
// nothing about that.
func TestFetch_PassFailsWhenTheAPIStopsServingRecords(t *testing.T) {
	t.Parallel()
	for _, changes := range []int{minNotHeldToFail, maxNotHeldPerFetch + 1} {
		ids, csv := numbered(changes, noon)
		s := &redHatServer{csv: csv, notHeld: setOf(ids), listed: append([]string{""}, ids[:3]...)}
		a := adapterFor(t, s)
		a.pageSize = changesPageSize
		in, _ := json.Marshal(Cursor{ChangedAt: noon.Add(-time.Second), ChangedCVE: "CVE-2026-0001", NextPass: noon, CaughtUp: true})
		result, err := a.Fetch(context.Background(), in)
		if err == nil || !strings.Contains(err.Error(), "404 for all 3 CVEs on list page 1") {
			t.Errorf("%d changes: Fetch = %+v, %v, want an error saying the listed CVEs answer 404", changes, result, err)
		}
	}
}

// The list names CVEs the API holds, so a full list page of 404s fails the walk
// at that page. Passed over, it would end the walk with those CVEs missing.
func TestFetch_WalkFailsWhenAFullPageHasNoRecords(t *testing.T) {
	t.Parallel()
	ids, _ := numbered(listPageSize, noon)
	for held := range 2 {
		s := &redHatServer{listed: ids, notHeld: setOf(ids[held:])}
		result, err := adapterFor(t, s).Fetch(context.Background(), walkCursor(3))
		switch {
		case held == 0 && (err == nil || !strings.Contains(err.Error(), "404 for all 100 CVEs on list page 3")):
			t.Errorf("no record: Fetch = %+v, %v, want an error naming list page 3", result, err)
		case held == 1 && (err != nil || len(result.Patches) != 1):
			t.Errorf("one record: Fetch = %+v, %v, want one patch", result, err)
		}
	}
}

// An empty first list page would end the walk with nothing stored, and no later
// run would walk again. A later empty page is the end of the list.
func TestFetch_WalkFailsOnAnEmptyFirstPage(t *testing.T) {
	t.Parallel()
	s := &redHatServer{csv: row("CVE-2026-0001", noon)}
	if result, err := adapterFor(t, s).Fetch(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "list page 1 is empty") {
		t.Errorf("page 1: Fetch = %+v, %v, want an error", result, err)
	}
	result, err := adapterFor(t, s).Fetch(context.Background(), walkCursor(2))
	if err != nil || !result.LastPage {
		t.Errorf("page 2: Fetch = %+v, %v, want the last page", result, err)
	}
}

// A detail that names no CVE is not a CVE record: merged, it would be stored
// under an empty CVE ID.
func TestFetch_FailsOnADetailWithoutAName(t *testing.T) {
	t.Parallel()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/cve.json") {
			_, _ = io.WriteString(w, `[{"CVE":"CVE-2026-0001"}]`)
			return
		}
		_, _ = io.WriteString(w, `{"message":"try later"}`)
	}))
	defer ts.Close()
	result, err := newTestAdapter(&http.Client{Transport: reroute.To(ts.URL)}).Fetch(context.Background(), walkCursor(1))
	if err == nil || !strings.Contains(err.Error(), "detail CVE-2026-0001 has no name") {
		t.Errorf("Fetch = %+v, %v, want an error naming CVE-2026-0001", result, err)
	}
}

// Anything but a 404 on one CVE ends the page, so the cursor stays before it.
func TestFetch_PassFailsOnADetailError(t *testing.T) {
	t.Parallel()
	s := &redHatServer{
		csv:     row("CVE-2026-0002", noon) + "\n" + row("CVE-2026-0001", noon.Add(-time.Minute)),
		failing: map[string]bool{"CVE-2026-0002": true},
	}
	result, next := mustFetch(t, adapterFor(t, s), Cursor{ChangedAt: noon.Add(-time.Hour), CaughtUp: true})
	if err := result.Interrupted; err == nil || !strings.Contains(err.Error(), "detail CVE-2026-0002 HTTP 500") {
		t.Errorf("page interrupted by %v, want an error naming CVE-2026-0002", err)
	}
	if next.ChangedCVE != "CVE-2026-0001" {
		t.Errorf("cursor = %+v, want one at CVE-2026-0001", next)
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

// A page whose only details are unreadable is returned, not passed over as one that the API
// does not hold, and its position is kept.
func TestFetch_PassReturnsAPageOfUnreadableDetails(t *testing.T) {
	t.Parallel()
	s := &redHatServer{
		csv:   row("CVE-2026-0003", noon.Add(time.Minute)) + "\n" + row("CVE-2026-0002", noon) + "\n" + row("CVE-2026-0001", noon) + "\n",
		names: map[string]string{"CVE-2026-0001": "RHSA-1", "CVE-2026-0002": "CVE-2026-2x"},
	}
	result, next := mustFetch(t, adapterFor(t, s), Cursor{ChangedAt: noon.Add(-time.Hour)})
	if len(result.Patches) != 0 || result.Unreadable.Count != 2 || result.LastPage || next.ChangedCVE != "CVE-2026-0002" {
		t.Errorf("%d patches, %d unreadable, last page %v, cursor %+v; want the 2 unreadable ones and a position after them",
			len(result.Patches), result.Unreadable.Count, result.LastPage, next)
	}
}

// The API is asked for no more details once the page has too many unreadable ones.
func TestFetch_StopsAtTooManyUnreadableDetails(t *testing.T) {
	t.Parallel()
	ids, csv := numbered(30, noon)
	names := map[string]string{}
	for _, id := range ids {
		names[id] = "RHSA-1"
	}
	for name, cur := range map[string]Cursor{"walk": {}, "pass": {ChangedAt: noon.Add(-time.Hour)}} {
		s := &redHatServer{csv: csv, listed: ids, names: names}
		a := adapterFor(t, s)
		a.pageSize = 100
		result, _ := mustFetch(t, a, cur)
		if result.Unreadable.Count != feed.MaxLeftOutRecords+1 || len(s.details) != feed.MaxLeftOutRecords+1 {
			t.Errorf("%s: %d unreadable of %d details asked for, want 11 of 11", name, result.Unreadable.Count, len(s.details))
		}
	}
}

// One detail of another form costs the feed that CVE. Failing on it would keep the walk, or a
// pass, at its page for as long as Red Hat serves it so.
func TestFetch_DetailOfAnotherFormIsUnreadable(t *testing.T) {
	t.Parallel()
	ids, csv := numbered(3, noon)
	for what, body := range map[string]string{
		"a list":       `["CVE-2026-0002"]`,
		"a bad field":  `{"threat_severity": {"text": "Low"}, "name": "` + ids[1] + `"}`,
		"a bad number": `{"name": 1e999}`,
	} {
		for name, cur := range map[string]Cursor{"walk": {}, "pass": {ChangedAt: noon.Add(-time.Hour)}} {
			a := adapterFor(t, &redHatServer{csv: csv, listed: ids, bodies: map[string]string{ids[1]: body}})
			a.pageSize = 100
			result, _ := mustFetch(t, a, cur)
			if result.Unreadable.Count != 1 || len(result.Patches) != 2 {
				t.Errorf("%s, %s: %d unreadable, %d patches; want 1 and the other 2", name, what, result.Unreadable.Count, len(result.Patches))
			}
		}
	}
}

// An API that answers a listed CVE with something else than 404 serves records, readable or not,
// so a pass goes on past a long run of 404s.
func TestFetch_DetailOfAnotherFormShowsThatTheAPIServesRecords(t *testing.T) {
	t.Parallel()
	ids, csv := numbered(minNotHeldToFail, noon)
	s := &redHatServer{csv: csv, notHeld: setOf(ids), listed: []string{"CVE-2026-0009"}, bodies: map[string]string{"CVE-2026-0009": `[]`}}
	a := adapterFor(t, s)
	a.pageSize = changesPageSize
	result, _ := mustFetch(t, a, Cursor{ChangedAt: noon.Add(-time.Second), ChangedCVE: "CVE-2026-0001", NextPass: noon, CaughtUp: true})
	if !result.LastPage || len(s.details) != minNotHeldToFail+1 {
		t.Errorf("last page %v after %d details, want the end of the pass after the listed CVE's", result.LastPage, len(s.details))
	}
}

// Red Hat's edge cache can hold a detail as one JSON string with the record's JSON in it
// (CVE-2026-157637 on 2026-12-25). It is the same record.
func TestFetch_ReadsADetailServedAsAString(t *testing.T) {
	t.Parallel()
	const record = `{"name": "CVE-2026-0001", "details": ["a \"quoted\" text"]}`
	quoted, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	s := &redHatServer{listed: []string{"CVE-2026-0001"}, bodies: map[string]string{"CVE-2026-0001": string(quoted)}}
	result, _ := mustFetch(t, adapterFor(t, s), Cursor{Page: 1, NextPass: noon})
	wantCVEs(t, "page", patchIDs(result), "CVE-2026-0001")
	if len(result.Patches) == 1 && string(result.Patches[0].RawPayload) != record {
		t.Errorf("raw payload = %s, want the record's own JSON", result.Patches[0].RawPayload)
	}
}

// A detail that is no JSON at all, or a text in place of the record, can be the answer of a
// server in trouble, so the page is read again.
func TestFetch_FailsOnADetailThatIsNotJSON(t *testing.T) {
	t.Parallel()
	for _, body := range []string{`{"name": "CVE-2026-0001"`, `<html>`, `"try later"`, `""`, ``} {
		s := &redHatServer{listed: []string{"CVE-2026-0001"}, bodies: map[string]string{"CVE-2026-0001": body}}
		if result, err := adapterFor(t, s).Fetch(context.Background(), walkCursor(1)); err == nil {
			t.Errorf("detail %q: Fetch = %+v, want an error", body, result)
		}
	}
}
