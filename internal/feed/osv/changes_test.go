// ABOUTME: Tests for OSV runs: a first backfill over the ecosystem archives, and incremental runs driven by modified_id.csv.
// ABOUTME: A fake bucket counts requests per path, so tests pin which downloads each kind of run makes.
package osv

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/time/rate"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/testutil/defaultlog"
)

// testBucket stands in for the osv-vulnerabilities bucket: ecosystems.txt, an
// <ecosystem>/all.zip for each ecosystem in it, modified_id.csv, and one JSON
// object per record under <ecosystem>/<id>.json.
type testBucket struct {
	mu       sync.Mutex
	archives map[string][]byte // ecosystem → its all.zip
	csv      string
	records  map[string][]byte // "<ecosystem>/<id>" → advisory JSON
	status   map[string]int    // "<ecosystem>/<id>" → forced HTTP status
	requests map[string]int    // request path without the leading "/" → count
}

func newTestBucket(archives map[string][]byte, csv string) *testBucket {
	return &testBucket{archives: archives, csv: csv, records: map[string][]byte{}, status: map[string]int{}, requests: map[string]int{}}
}

func (b *testBucket) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/")
	b.mu.Lock()
	b.requests[path]++
	csv := b.csv
	ecosystems := slices.Sorted(maps.Keys(b.archives))
	archive := b.archives[strings.TrimSuffix(path, "/all.zip")]
	key := strings.TrimSuffix(path, ".json")
	rec, ok := b.records[key]
	status := b.status[key]
	b.mu.Unlock()

	switch {
	case path == "ecosystems.txt":
		_, _ = w.Write([]byte(strings.Join(ecosystems, "\n") + "\n"))
	case strings.HasSuffix(path, "/all.zip") && archive != nil:
		_, _ = w.Write(archive)
	case path == "modified_id.csv":
		_, _ = w.Write([]byte(csv))
	case status != 0:
		w.WriteHeader(status)
	case ok:
		_, _ = w.Write(rec)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (b *testBucket) setArchives(archives map[string][]byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.archives = archives
}

func (b *testBucket) setCSV(csv string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.csv = csv
}

// addRecord serves a minimal advisory whose ID is the key's last segment.
func (b *testBucket) addRecord(key string) {
	id := key[strings.LastIndex(key, "/")+1:]
	b.mu.Lock()
	defer b.mu.Unlock()
	b.records[key] = minimalOSVAdvisoryJSON(id, nil)
}

func (b *testBucket) count(path string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.requests[path]
}

// recordFetches counts requests for single records.
func (b *testBucket) recordFetches() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for p, c := range b.requests {
		if !strings.HasSuffix(p, "all.zip") && p != "modified_id.csv" && p != "ecosystems.txt" {
			n += c
		}
	}
	return n
}

// newBucketAdapter returns an adapter for one process that reads the bucket,
// with rate limits lifted so tests do not wait.
func newBucketAdapter(t *testing.T, b *testBucket, pageSize int) *Adapter {
	t.Helper()
	ts := httptest.NewServer(b)
	t.Cleanup(ts.Close)
	a := newTestAdapter(ts)
	a.pager.RateLimiter = rate.NewLimiter(rate.Inf, 1)
	a.listLimiter = rate.NewLimiter(rate.Inf, 1)
	a.recordLimiter = rate.NewLimiter(rate.Inf, 1)
	a.pager.PageSize = pageSize
	t.Cleanup(func() { _ = a.pager.Close() })
	return a
}

// csvLines builds modified_id.csv content, newest first as OSV publishes it.
func csvLines(lines ...string) string {
	return strings.Join(lines, "\n") + "\n"
}

func csvLine(t time.Time, key string) string {
	return t.Format(time.RFC3339Nano) + "," + key
}

func decodeCursor(t *testing.T, raw json.RawMessage) Cursor {
	t.Helper()
	var c Cursor
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatalf("unmarshal cursor %s: %v", raw, err)
	}
	return c
}

func fetchIDs(t *testing.T, a *Adapter, cursor json.RawMessage) ([]string, json.RawMessage, bool) {
	t.Helper()
	r, err := a.Fetch(context.Background(), cursor)
	if err != nil {
		t.Fatalf("Fetch(%s): %v", cursor, err)
	}
	ids := make([]string, 0, len(r.Patches))
	for _, p := range r.Patches {
		ids = append(ids, p.SourceID)
	}
	return ids, r.NextCursor, r.LastPage
}

var changeBase = time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)

// backfillCSV is a modified_id.csv for tests that only exercise a backfill,
// which reads its first line.
var backfillCSV = csvLines(csvLine(changeBase, "Go/GHSA-xxxx-xxxx-xxxx"))

// A first backfill reads the newest time in modified_id.csv, then pages the
// archive of each ecosystem in turn. When the last archive is read, the cursor
// becomes that time less rescanWindow, so the next run fetches only what changed
// since.
func TestFetch_Backfill_EndsAtNewestChangeLessRescanWindow(t *testing.T) {
	t.Parallel()
	b := newTestBucket(ecosystemArchives(t, "Go/GO-2026-1", "npm/GHSA-aaaa-0001", "npm/GHSA-aaaa-0002", "npm/GHSA-aaaa-0003"),
		csvLines(csvLine(changeBase, "npm/GHSA-aaaa-0003"), csvLine(changeBase.Add(-time.Hour), "npm/GHSA-aaaa-0001")))
	a := newBucketAdapter(t, b, 2)

	var cursor json.RawMessage
	for i, want := range []struct {
		ids   []string
		after string
	}{
		{[]string{"GO-2026-1"}, "npm/"},
		{[]string{"GHSA-aaaa-0001", "GHSA-aaaa-0002"}, "npm/GHSA-aaaa-0002"},
	} {
		ids, next, last := fetchIDs(t, a, cursor)
		if !slices.Equal(ids, want.ids) || last {
			t.Fatalf("page %d = %v (last %v), want %v and more to come", i+1, ids, last, want.ids)
		}
		if mid := decodeCursor(t, next); !mid.LastModified.IsZero() || !mid.Snapshot.Equal(changeBase) || mid.After != want.after {
			t.Errorf("cursor after page %d = %s, want zero last_modified, snapshot %v, after %q", i+1, next, changeBase, want.after)
		}
		cursor = next
	}
	ids, cursor, last := fetchIDs(t, a, cursor)
	if want := []string{"GHSA-aaaa-0003"}; !slices.Equal(ids, want) || !last {
		t.Fatalf("page 3 = %v (last %v), want %v on the last page", ids, last, want)
	}
	final := decodeCursor(t, cursor)
	if want := changeBase.Add(-rescanWindow); !final.LastModified.Equal(want) || !final.Snapshot.IsZero() || final.After != "" {
		t.Errorf("final cursor = %s, want only last_modified %v", cursor, want)
	}
	if got := b.count("modified_id.csv"); got != 1 {
		t.Errorf("modified_id.csv requests = %d, want 1", got)
	}
	for _, archive := range []string{"Go/all.zip", "npm/all.zip"} {
		if got := b.count(archive); got != 1 {
			t.Errorf("%s requests = %d, want 1: an archive is kept until it is read", archive, got)
		}
	}
	if got := b.count("all.zip"); got != 0 {
		t.Errorf("all.zip requests = %d, want 0", got)
	}
	if got := b.recordFetches(); got != 0 {
		t.Errorf("record fetches = %d, want 0 during a backfill", got)
	}
}

// Another process, which holds no archive, downloads the one the cursor is in
// and continues after the last advisory read, although the archive has changed.
func TestFetch_Backfill_ResumesInAnotherProcess(t *testing.T) {
	t.Parallel()
	b := newTestBucket(ecosystemArchives(t, "Go/GO-2026-1", "npm/GHSA-aaaa-0001", "npm/GHSA-aaaa-0003"), backfillCSV)
	first := newBucketAdapter(t, b, 1)
	_, cursor, _ := fetchIDs(t, first, nil)
	_, cursor, _ = fetchIDs(t, first, cursor)

	b.setArchives(ecosystemArchives(t, "Go/GO-2026-1", "npm/GHSA-aaaa-0002", "npm/GHSA-aaaa-0003"))
	ids, _, _ := fetchIDs(t, newBucketAdapter(t, b, 10), cursor)
	if want := []string{"GHSA-aaaa-0002", "GHSA-aaaa-0003"}; !slices.Equal(ids, want) {
		t.Errorf("resumed page = %v, want %v", ids, want)
	}
	if got := b.count("Go/all.zip"); got != 1 {
		t.Errorf("Go/all.zip requests = %d, want 1: its advisories were read", got)
	}
}

// The last advisories of an archive can be gone when another process resumes in
// it. The page is then empty, and the backfill goes on with the next ecosystem.
func TestFetch_Backfill_ResumesPastTheEndOfAnArchive(t *testing.T) {
	t.Parallel()
	b := newTestBucket(ecosystemArchives(t, "Go/GO-2026-1", "npm/GHSA-aaaa-0001"), backfillCSV)
	cursor, _ := json.Marshal(Cursor{Snapshot: changeBase, After: "Go/GO-2026-7"})
	a := newBucketAdapter(t, b, 10)
	page, err := a.Fetch(t.Context(), cursor)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if len(page.Patches) != 0 || page.LastPage || !page.PassedEmpty {
		t.Errorf("page = %d patches, last %v, passed empty %v; want an empty page that the run goes on after",
			len(page.Patches), page.LastPage, page.PassedEmpty)
	}
	if ids, _, last := fetchIDs(t, a, page.NextCursor); !slices.Equal(ids, []string{"GHSA-aaaa-0001"}) || !last {
		t.Errorf("next page = %v (last %v), want npm's advisory on the last page", ids, last)
	}
}

// The ecosystem a backfill stopped in can be gone from ecosystems.txt, too.
func TestFetch_Backfill_EcosystemNoLongerListed(t *testing.T) {
	t.Parallel()
	b := newTestBucket(ecosystemArchives(t, "Go/GO-2026-1", "npm/GHSA-aaaa-0001"), backfillCSV)
	for _, tt := range []struct {
		after    string
		want     []string
		wantLast bool
	}{
		{"Hex/VULN-2026-9", []string{"GHSA-aaaa-0001"}, true},
		{"opam/OSEC-2026-1", []string{}, true},
	} {
		cursor, _ := json.Marshal(Cursor{Snapshot: changeBase, After: tt.after})
		ids, next, last := fetchIDs(t, newBucketAdapter(t, b, 10), cursor)
		if !slices.Equal(ids, tt.want) || last != tt.wantLast {
			t.Errorf("after %s: page = %v (last %v), want %v (last %v)", tt.after, ids, last, tt.want, tt.wantLast)
		}
		if got := decodeCursor(t, next); !got.LastModified.Equal(changeBase.Add(-rescanWindow)) {
			t.Errorf("after %s: cursor = %s, want the end of the backfill", tt.after, next)
		}
	}
}

// An archive kept from one backfill is not read by another: advisories that
// changed between them are at or before the later snapshot, so no incremental
// run would fetch them.
func TestFetch_Backfill_KeptArchiveBelongsToOneSnapshot(t *testing.T) {
	t.Parallel()
	b := newTestBucket(ecosystemArchives(t, "npm/GHSA-aaaa-0001", "npm/GHSA-aaaa-0002"), backfillCSV)
	a := newBucketAdapter(t, b, 1)
	fetchIDs(t, a, nil)

	b.setArchives(ecosystemArchives(t, "npm/GHSA-aaaa-0001", "npm/GHSA-aaaa-0002", "npm/GHSA-aaaa-0003"))
	a.pager.PageSize = 10
	cursor, _ := json.Marshal(Cursor{Snapshot: changeBase.Add(time.Hour), After: "npm/GHSA-aaaa-0001"})
	ids, _, _ := fetchIDs(t, a, cursor)
	if want := []string{"GHSA-aaaa-0002", "GHSA-aaaa-0003"}; !slices.Equal(ids, want) {
		t.Errorf("page = %v, want %v from the current archive", ids, want)
	}
}

// Another process can finish a backfill. The archive kept here is then released.
func TestFetch_Incremental_ReleasesKeptArchive(t *testing.T) {
	t.Parallel()
	b := newTestBucket(ecosystemArchives(t, "npm/GHSA-aaaa-0001", "npm/GHSA-aaaa-0002"), backfillCSV)
	a := newBucketAdapter(t, b, 1)
	fetchIDs(t, a, nil)
	cursor, _ := json.Marshal(Cursor{LastModified: changeBase})
	fetchIDs(t, a, cursor)

	resumed, _ := json.Marshal(Cursor{Snapshot: changeBase, After: "npm/GHSA-aaaa-0001"})
	fetchIDs(t, a, resumed)
	if got := b.count("npm/all.zip"); got != 2 {
		t.Errorf("npm/all.zip requests = %d, want 2: the first download was not released", got)
	}
}

// A position that names no ecosystem cannot be placed among the archives. Read
// as one, it would pass over every ecosystem that sorts before it.
func TestFetch_Backfill_PositionWithoutEcosystem(t *testing.T) {
	t.Parallel()
	b := newTestBucket(ecosystemArchives(t, "Go/GO-2026-1"), backfillCSV)
	cursor, _ := json.Marshal(Cursor{Snapshot: changeBase, After: "GHSA-aaaa-0002.json"})
	if _, err := newBucketAdapter(t, b, 10).Fetch(t.Context(), cursor); err == nil || !strings.Contains(err.Error(), "GHSA-aaaa-0002.json") {
		t.Fatalf("Fetch error = %v, want one naming the position", err)
	}
}

// A bucket whose ecosystems.txt lists nothing to import is not an empty feed.
func TestFetch_Backfill_NoEcosystems(t *testing.T) {
	t.Parallel()
	for _, archives := range []map[string][]byte{nil, ecosystemArchives(t, "Wolfi/CGA-2222-46jc-4hmg")} {
		b := newTestBucket(archives, backfillCSV)
		if _, err := newBucketAdapter(t, b, 10).Fetch(t.Context(), nil); err == nil || !strings.Contains(err.Error(), "ecosystems.txt") {
			t.Errorf("%d archives: Fetch error = %v, want one naming ecosystems.txt", len(archives), err)
		}
	}
}

// Neither kind of run reads the advisories of ecosystems that are not imported.
func TestFetch_EcosystemsNotImported(t *testing.T) {
	t.Parallel()
	b := newTestBucket(ecosystemArchives(t, "Chainguard/CGA-1", "Go/GO-2026-1", "MinimOS/MINI-1", "Wolfi/CGA-1", "[EMPTY]/OSV-2026-2"),
		csvLines(
			csvLine(changeBase, "Wolfi/CGA-1"),
			csvLine(changeBase.Add(-time.Minute), "Chainguard/CGA-1"),
			csvLine(changeBase.Add(-2*time.Minute), "MinimOS/MINI-1"),
			csvLine(changeBase.Add(-3*time.Minute), "Go/GO-2026-1"),
		))
	for _, k := range []string{"Wolfi/CGA-1", "Chainguard/CGA-1", "MinimOS/MINI-1", "Go/GO-2026-1"} {
		b.addRecord(k)
	}
	a := newBucketAdapter(t, b, 10)
	var backfilled []string
	var cursor json.RawMessage
	for last := false; !last; {
		var ids []string
		ids, cursor, last = fetchIDs(t, a, cursor)
		backfilled = append(backfilled, ids...)
	}
	if want := []string{"GO-2026-1", "OSV-2026-2"}; !slices.Equal(backfilled, want) {
		t.Errorf("backfill read %v, want %v", backfilled, want)
	}
	if ids, _, _ := fetchIDs(t, a, cursor); !slices.Equal(ids, []string{"GO-2026-1"}) {
		t.Errorf("incremental run read %v, want GO-2026-1", ids)
	}
	for _, skipped := range []string{"Chainguard", "MinimOS", "Wolfi"} {
		if got := b.count(skipped + "/all.zip"); got != 0 {
			t.Errorf("%s/all.zip requests = %d, want 0", skipped, got)
		}
	}
	if got := b.recordFetches(); got != 1 {
		t.Errorf("record fetches = %d, want 1", got)
	}
}

// An incremental run with N changed records fetches those N records one by one
// and never downloads all.zip.
func TestFetch_Incremental_FetchesOnlyChangedRecords(t *testing.T) {
	t.Parallel()
	cursorTime := changeBase.Add(-3 * time.Hour)
	b := newTestBucket(nil, csvLines(
		csvLine(changeBase, "PyPI/PYSEC-2026-3"),
		csvLine(changeBase.Add(-time.Hour), "[EMPTY]/OSV-2026-2"),
		csvLine(changeBase.Add(-2*time.Hour), "Go/GO-2026-1"),
		csvLine(cursorTime, "Go/GO-2026-0"),
		csvLine(changeBase.Add(-4*time.Hour), "npm/GHSA-old0-old0-old0"),
	))
	for _, k := range []string{"PyPI/PYSEC-2026-3", "[EMPTY]/OSV-2026-2", "Go/GO-2026-1", "Go/GO-2026-0", "npm/GHSA-old0-old0-old0"} {
		b.addRecord(k)
	}
	cursor, _ := json.Marshal(Cursor{LastModified: cursorTime})

	a := newBucketAdapter(t, b, 10)
	ids, next, last := fetchIDs(t, a, cursor)
	if want := []string{"GO-2026-1", "PYSEC-2026-3", "OSV-2026-2"}; !slices.Equal(ids, want) {
		t.Fatalf("patches = %v, want %v in key order", ids, want)
	}
	if !last {
		t.Error("a run that fetched every changed record is not marked as the last page")
	}
	if got := b.recordFetches(); got != 3 {
		t.Errorf("record fetches = %d, want 3, one per changed record", got)
	}
	if got := b.count("all.zip"); got != 0 {
		t.Errorf("all.zip requests = %d, want 0 on an incremental run", got)
	}
	if got := b.count("[EMPTY]/OSV-2026-2.json"); got != 1 {
		t.Errorf("requests for [EMPTY]/OSV-2026-2.json = %d, want 1: the ecosystem directory must survive escaping", got)
	}
	if final := decodeCursor(t, next); !final.LastModified.Equal(changeBase.Add(-rescanWindow)) || !final.Snapshot.IsZero() {
		t.Errorf("final cursor = %s, want only last_modified %v", next, changeBase.Add(-rescanWindow))
	}
}

// modified_id.csv is newest first, so an incremental run stops reading at the
// first line at or before its cursor and never reads the rest of the file.
func TestFetch_Incremental_StopsReadingAtCursor(t *testing.T) {
	t.Parallel()
	cursorTime := changeBase.Add(-time.Hour)
	b := newTestBucket(nil, csvLines(
		csvLine(changeBase, "Go/GO-2026-1"),
		csvLine(cursorTime, "Go/GO-2026-0"),
		"not a csv line at all",
	))
	b.addRecord("Go/GO-2026-1")
	cursor, _ := json.Marshal(Cursor{LastModified: cursorTime})

	a := newBucketAdapter(t, b, 10)
	ids, _, _ := fetchIDs(t, a, cursor)
	if want := []string{"GO-2026-1"}; !slices.Equal(ids, want) {
		t.Fatalf("patches = %v, want %v", ids, want)
	}
}

// A malformed line among the changes is an error, not a silent skip: the file's
// order is what lets a run stop early, and a line without a time breaks it.
func TestFetch_Incremental_MalformedLine(t *testing.T) {
	t.Parallel()
	b := newTestBucket(nil, csvLines(csvLine(changeBase, "Go/GO-2026-1"), "yesterday,Go/GO-2026-0"))
	cursor, _ := json.Marshal(Cursor{LastModified: changeBase.Add(-24 * time.Hour)})

	a := newBucketAdapter(t, b, 10)
	if _, err := a.Fetch(context.Background(), cursor); err == nil {
		t.Fatal("Fetch accepted a modified_id.csv line without a valid time")
	}
}

// Nothing changed since the cursor: no record fetches, and the cursor stays.
func TestFetch_Incremental_NothingNew(t *testing.T) {
	t.Parallel()
	b := newTestBucket(nil, csvLines(csvLine(changeBase, "Go/GO-2026-1")))
	cursor, _ := json.Marshal(Cursor{LastModified: changeBase})

	a := newBucketAdapter(t, b, 10)
	ids, next, last := fetchIDs(t, a, cursor)
	if len(ids) != 0 || !last {
		t.Fatalf("patches = %v (last %v), want none on the last page", ids, last)
	}
	if got := decodeCursor(t, next); !got.LastModified.Equal(changeBase) {
		t.Errorf("cursor = %s, want last_modified unchanged at %v", next, changeBase)
	}
	if got := b.recordFetches(); got != 0 {
		t.Errorf("record fetches = %d, want 0", got)
	}
}

// An incremental pass larger than one job resumes in key order. Records that
// change again, or appear, after the pass began are left to the next pass,
// which starts from the pass's snapshot less rescanWindow.
func TestFetch_Incremental_PagesResumeAcrossJobs(t *testing.T) {
	t.Parallel()
	cursorTime := changeBase.Add(-5 * time.Hour)
	b := newTestBucket(nil, csvLines(
		csvLine(changeBase, "Go/GO-2026-A"),
		csvLine(changeBase.Add(-2*time.Hour), "Go/GO-2026-B"),
		csvLine(changeBase.Add(-3*time.Hour), "Go/GO-2026-C"),
		csvLine(cursorTime, "Go/GO-2026-Z"),
	))
	for _, k := range []string{"Go/GO-2026-A", "Go/GO-2026-B", "Go/GO-2026-C", "Go/GO-2026-E"} {
		b.addRecord(k)
	}
	cursor, _ := json.Marshal(Cursor{LastModified: cursorTime})

	job1 := newBucketAdapter(t, b, 2)
	ids, next, last := fetchIDs(t, job1, cursor)
	if want := []string{"GO-2026-A", "GO-2026-B"}; !slices.Equal(ids, want) || last {
		t.Fatalf("page 1 = %v (last %v), want %v and more to come", ids, last, want)
	}
	mid := decodeCursor(t, next)
	if !mid.LastModified.Equal(cursorTime) || !mid.Snapshot.Equal(changeBase) || mid.After != "Go/GO-2026-B" {
		t.Errorf("mid-pass cursor = %s, want the pass baseline, snapshot %v and after Go/GO-2026-B", next, changeBase)
	}

	// Between jobs, A changes again and E is added, both after the snapshot.
	later := changeBase.Add(time.Hour)
	b.setCSV(csvLines(
		csvLine(later, "Go/GO-2026-E"),
		csvLine(later, "Go/GO-2026-A"),
		csvLine(changeBase.Add(-2*time.Hour), "Go/GO-2026-B"),
		csvLine(changeBase.Add(-3*time.Hour), "Go/GO-2026-C"),
		csvLine(cursorTime, "Go/GO-2026-Z"),
	))
	job2 := newBucketAdapter(t, b, 2)
	ids, next, last = fetchIDs(t, job2, next)
	if want := []string{"GO-2026-C"}; !slices.Equal(ids, want) || !last {
		t.Fatalf("resumed page = %v (last %v), want %v on the last page", ids, last, want)
	}
	if final := decodeCursor(t, next); !final.LastModified.Equal(changeBase.Add(-rescanWindow)) {
		t.Errorf("final cursor = %s, want last_modified %v", next, changeBase.Add(-rescanWindow))
	}

	job3 := newBucketAdapter(t, b, 10)
	ids, _, _ = fetchIDs(t, job3, next)
	if want := []string{"GO-2026-A", "GO-2026-E"}; !slices.Equal(ids, want) {
		t.Fatalf("next pass = %v, want the records changed after the snapshot %v", ids, want)
	}
}

// A record listed in modified_id.csv but gone from the bucket is skipped; any
// other failed fetch fails the run so the page is retried.
func TestFetch_Incremental_RecordFetchFailures(t *testing.T) {
	t.Parallel()
	cursor, _ := json.Marshal(Cursor{LastModified: changeBase.Add(-time.Hour)})
	csv := csvLines(csvLine(changeBase, "Go/GO-2026-1"), csvLine(changeBase, "Go/GO-2026-2"))

	t.Run("not found is skipped", func(t *testing.T) {
		b := newTestBucket(nil, csv)
		b.addRecord("Go/GO-2026-2")
		ids, _, _ := fetchIDs(t, newBucketAdapter(t, b, 10), cursor)
		if want := []string{"GO-2026-2"}; !slices.Equal(ids, want) {
			t.Fatalf("patches = %v, want %v", ids, want)
		}
	})

	t.Run("server error fails the run", func(t *testing.T) {
		b := newTestBucket(nil, csv)
		b.addRecord("Go/GO-2026-2")
		b.status["Go/GO-2026-1"] = http.StatusServiceUnavailable
		// With so little of the job left, Fetch does not wait for the source.
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		_, err := newBucketAdapter(t, b, 10).Fetch(ctx, cursor)
		if err == nil || !strings.Contains(err.Error(), fmt.Sprint(http.StatusServiceUnavailable)) {
			t.Fatalf("Fetch error = %v, want one naming status 503", err)
		}
	})
}

// Listed advisories that are missing are passed over, but a bucket that has none of many is
// another layout than the adapter reads.
func TestFetch_Incremental_BucketWithoutTheListedAdvisories(t *testing.T) {
	defaultlog.Replace(t, slog.DiscardHandler)
	cursor, _ := json.Marshal(Cursor{LastModified: changeBase.Add(-time.Hour)})
	for _, tt := range []struct {
		name             string
		missing, present int
		wantError        bool
	}{
		{"ten missing", 10, 0, false},
		{"eleven missing", 11, 0, true},
		{"eleven missing and one there", 11, 1, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b := newTestBucket(nil, "")
			var lines []string
			for i := range tt.missing + tt.present {
				key := fmt.Sprintf("Go/GO-2026-%02d", i)
				lines = append(lines, csvLine(changeBase, key))
				if i >= tt.missing {
					b.addRecord(key)
				}
			}
			b.setCSV(csvLines(lines...))
			result, err := newBucketAdapter(t, b, 100).Fetch(t.Context(), cursor)
			if (err != nil) != tt.wantError {
				t.Fatalf("Fetch error = %v, want one: %v", err, tt.wantError)
			}
			if err == nil && (len(result.Patches) != tt.present || result.Unreadable.Count != 0) {
				t.Errorf("%d patches, %d unreadable; want %d and 0", len(result.Patches), result.Unreadable.Count, tt.present)
			}
		})
	}
}

// The rule holds for a pass that found nothing at all. After a page with records the bucket is
// known to serve them, and a pass has a fixed end: failed there, it would ask for the same
// missing advisories on every run, whatever else changes.
func TestFetch_Incremental_PassEndsAtMissingAdvisories(t *testing.T) {
	var logged bytes.Buffer
	defaultlog.Replace(t, slog.NewTextHandler(&logged, nil))
	b := newTestBucket(nil, "")
	lines := []string{csvLine(changeBase, "Go/GO-2026-01"), csvLine(changeBase, "Go/GO-2026-02")}
	b.addRecord("Go/GO-2026-01")
	b.addRecord("Go/GO-2026-02")
	for i := range 20 {
		lines = append(lines, csvLine(changeBase, fmt.Sprintf("npm/MAL-2026-%02d", i)))
	}
	b.setCSV(csvLines(lines...))
	cursor, _ := json.Marshal(Cursor{LastModified: changeBase.Add(-time.Hour)})
	a := newBucketAdapter(t, b, 2)
	first, err := a.Fetch(t.Context(), cursor)
	if err != nil || len(first.Patches) != 2 || first.LastPage {
		t.Fatalf("first page = %+v, %v; want 2 patches and another page", first, err)
	}
	second, err := a.Fetch(t.Context(), first.NextCursor)
	if err != nil || len(second.Patches) != 0 || !second.LastPage {
		t.Fatalf("second page = %+v, %v; want the end of the pass", second, err)
	}
	if next := decodeCursor(t, second.NextCursor); !next.Snapshot.IsZero() || next.After != "" {
		t.Errorf("cursor = %+v, want one between passes", next)
	}
	if n := strings.Count(logged.String(), "\n"); n != feed.MaxLeftOutRecords+2 || !strings.Contains(logged.String(), "count=20") {
		t.Errorf("log of %d lines, want 11 advisories and the count:\n%s", n, logged.String())
	}
}
