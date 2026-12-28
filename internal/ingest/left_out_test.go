// ABOUTME: Tests feed runs with records that cannot be stored, through the real merge and a real database.
// ABOUTME: Covers which runs go on, the limit above which a run fails, and what an operator sees.
package ingest

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/feed/epss"
	"github.com/scarson/cvert-ops/internal/merge"
	"github.com/scarson/cvert-ops/internal/metrics"
	"github.com/scarson/cvert-ops/internal/testutil"
	"github.com/scarson/cvert-ops/internal/worker"
)

// recordPages serves pages of records, the first for an empty cursor and page n for
// {"page":n}, as a feed does that continues from the cursor it is given.
type recordPages []*feed.FetchResult

func (p recordPages) Fetch(_ context.Context, cursor json.RawMessage) (*feed.FetchResult, error) {
	cur := struct {
		Page int `json:"page"`
	}{Page: 1}
	if len(cursor) > 0 {
		if err := json.Unmarshal(cursor, &cur); err != nil {
			return nil, err
		}
	}
	return p[cur.Page-1], nil
}

// newRecordPages builds the pages. In a page, '+' is a record the database stores and '-'
// one it refuses: its source ID holds a null character.
func newRecordPages(pages ...string) recordPages {
	out := make(recordPages, len(pages))
	for i, records := range pages {
		result := deadlineTestPage(fmt.Sprintf(`{"page":%d}`, min(i+2, len(pages))), i == len(pages)-1)
		for j, r := range records {
			id := fmt.Sprintf("CVE-2026-%d%03d", i+1, j)
			patch := feed.CanonicalPatch{CVEID: id, SourceID: "ADV-" + id}
			if r == '-' {
				patch.SourceID += "\x00" + strings.Repeat("text of the record ", 20)
			}
			result.Patches = append(result.Patches, patch)
		}
		out[i] = result
	}
	return out
}

func leftOutHandler(db *testutil.TestDB, adapter feed.Adapter, mergeFn MergeFunc) worker.Handler {
	return handlerWithStore(db.Store, db.Store, nil, mergeFn, mockFactory(adapter), nil, nil)
}

var testFeedJob = json.RawMessage(`{"feed_name":"test-feed"}`)

// leftOutCount reads a counter that the whole process shares, so its tests do not run in
// parallel.
func leftOutCount(reason string) float64 {
	return promtestutil.ToFloat64(metrics.FeedRecordsLeftOutTotal.WithLabelValues("test-feed", reason))
}

func storedCVEs(t *testing.T, db *testutil.TestDB) int {
	t.Helper()
	var n int
	if err := db.DB().QueryRowContext(context.Background(), "SELECT count(*) FROM cves").Scan(&n); err != nil {
		t.Fatalf("count cves: %v", err)
	}
	return n
}

// A refused record costs the feed that record: the ones after it are stored, on its page
// and the next, and the run succeeds. A feed that sends the record again has it refused
// again, without any effect of the earlier runs, and stored once its data is good.
func TestFeedHandler_RefusedRecordIsLeftOut(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	db := testutil.NewTestDB(t)
	pages := newRecordPages("+-+", "+")
	handler := leftOutHandler(db, pages, merge.Ingest)

	for run := 1; run <= 2; run++ {
		if _, err := db.DB().ExecContext(t.Context(), "UPDATE feed_sync_state SET cursor_json = NULL"); err != nil {
			t.Fatalf("clear cursor: %v", err)
		}
		logs.Reset()
		counted := leftOutCount("refused")
		if err := handler(t.Context(), testFeedJob); err != nil {
			t.Fatalf("run %d: %v", run, err)
		}
		state, log := feedStateAndLatestLog(t, db)
		if state.LastSuccessAt == nil || state.ConsecutiveFailures != 0 || cursorPage(t, state.CursorJSON) != 2 {
			t.Errorf("run %d: last success %v, %d failures, cursor %s; want a success at page 2",
				run, state.LastSuccessAt, state.ConsecutiveFailures, state.CursorJSON)
		}
		if log.Status != "success" || log.ItemsFetched != 4 || log.ItemsUpserted != 3 ||
			log.ErrorSummary != "1 record left out: its data cannot be stored" {
			t.Errorf("run %d: fetch log %q, fetched %d, upserted %d, summary %q", run, log.Status, log.ItemsFetched, log.ItemsUpserted, log.ErrorSummary)
		}
		if n := storedCVEs(t, db); n != 3 {
			t.Errorf("run %d: %d CVEs stored, want 3", run, n)
		}
		if got := leftOutCount("refused") - counted; got != 1 {
			t.Errorf("run %d: counter grew by %v, want 1", run, got)
		}

		warnings := logs.JSONRecords(t, "msg", "feed record left out")
		if len(warnings) != 1 {
			t.Fatalf("run %d: %d warnings, want 1: %s", run, len(warnings), logs)
		}
		w := warnings[0]
		if w["level"] != "WARN" || w["feed"] != "test-feed" || w["cve_id"] != "CVE-2026-1001" ||
			!strings.Contains(fmt.Sprint(w["error"]), "SQLSTATE 22021") {
			t.Errorf("run %d: warning %v", run, w)
		}
		if id := fmt.Sprint(w["source_id"]); !strings.HasPrefix(id, "ADV-CVE-2026-1001") || len(id) > 70 {
			t.Errorf("run %d: source_id %q, want the start of it", run, id)
		}
		if n := len(logs.JSONRecords(t, "level", "ERROR")); n != 0 {
			t.Errorf("run %d: %d errors logged, want none: %s", run, n, logs)
		}
	}

	pages[0].Patches[1].SourceID = "ADV-REPAIRED"
	if _, err := db.DB().ExecContext(t.Context(), "UPDATE feed_sync_state SET cursor_json = NULL"); err != nil {
		t.Fatalf("clear cursor: %v", err)
	}
	if err := handler(t.Context(), testFeedJob); err != nil {
		t.Fatalf("run with the repaired record: %v", err)
	}
	if _, log := feedStateAndLatestLog(t, db); log.ErrorSummary != "" || storedCVEs(t, db) != 4 {
		t.Errorf("after the repair: summary %q, %d CVEs; want none left out and 4", log.ErrorSummary, storedCVEs(t, db))
	}
}

// A run that leaves out many records, or most of the ones it read, points at a defect: it
// fails, and the cursor returns to the page of the first of them, so that a later run
// reads them all again.
func TestFeedHandler_LimitOfRecordsLeftOut(t *testing.T) {
	good := strings.Repeat("+", 30)
	ten := strings.Repeat("-", feed.MaxLeftOutRecords)
	for _, tc := range []struct {
		name       string
		pages      []string
		wantFail   bool
		wantCursor float64 // the page the next run reads, 0 for a feed's start
		wantStored int
	}{
		{name: "one record, refused", pages: []string{"-"}, wantCursor: 1},
		{name: "two records, both refused", pages: []string{"--"}, wantFail: true},
		{name: "half refused", pages: []string{"+-+-"}, wantCursor: 1, wantStored: 2},
		{name: "more than half refused", pages: []string{"-+--+"}, wantFail: true, wantStored: 2},
		{name: "at the limit", pages: []string{good, ten, "+"}, wantCursor: 3, wantStored: 31},
		{name: "over the limit on one page", pages: []string{good, ten + "-+", "+"}, wantFail: true, wantCursor: 2, wantStored: 30},
		{name: "over the limit after several pages", pages: []string{good, "+-", "+" + ten, "+"}, wantFail: true, wantCursor: 2, wantStored: 32},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
			db := testutil.NewTestDB(t)
			handler := leftOutHandler(db, newRecordPages(tc.pages...), merge.Ingest)
			counted := leftOutCount("refused")

			err := handler(t.Context(), testFeedJob)

			state, log := feedStateAndLatestLog(t, db)
			cursor := 0.0
			if state.CursorJSON != nil {
				cursor = cursorPage(t, state.CursorJSON)
			}
			if cursor != tc.wantCursor {
				t.Errorf("cursor %s, want page %v", state.CursorJSON, tc.wantCursor)
			}
			if n := storedCVEs(t, db); n != tc.wantStored {
				t.Errorf("%d CVEs stored, want %d", n, tc.wantStored)
			}
			counted = leftOutCount("refused") - counted
			if !tc.wantFail {
				if err != nil || log.Status != "success" || state.LastSuccessAt == nil || !strings.Contains(log.ErrorSummary, "left out") || counted == 0 {
					t.Errorf("run error %v, fetch log %q with summary %q, last success %v, counter +%v; want a success that names the records left out",
						err, log.Status, log.ErrorSummary, state.LastSuccessAt, counted)
				}
				return
			}
			refused := new(merge.RefusedError)
			if !errors.As(err, &refused) || log.Status != "error" || log.ErrorSummary != err.Error() || state.LastError != err.Error() ||
				state.ConsecutiveFailures != 1 || state.LastSuccessAt != nil || state.BackoffUntil == nil {
				t.Errorf("run error %v, fetch log %q with summary %q, state %+v; want a failed run", err, log.Status, log.ErrorSummary, state)
			}
			if len(log.ErrorSummary) > 400 || strings.Contains(logs.String(), strings.Repeat("text of the record ", 3)) {
				t.Errorf("the failure or the log quotes the record: %q", log.ErrorSummary)
			}
			if counted != 0 {
				t.Errorf("counter grew by %v, want 0: the next run reads the records again", counted)
			}
		})
	}
}

// With the defect repaired, the run after a failed one stores every record that the failed
// one refused.
func TestFeedHandler_RunAfterTheLimitStoresWhatWasRefused(t *testing.T) {
	testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	db := testutil.NewTestDB(t)
	pages := newRecordPages("+++", "+++---+++", "+++------+++", "++----++", "+")
	if err := leftOutHandler(db, pages, merge.Ingest)(t.Context(), testFeedJob); err == nil {
		t.Fatal("the run with 13 refused records succeeded")
	}
	repaired := newRecordPages("+++", "+++++++++", "++++++++++++", "++++++++", "+")
	if err := leftOutHandler(db, repaired, merge.Ingest)(t.Context(), testFeedJob); err != nil {
		t.Fatalf("run after the repair: %v", err)
	}
	if n := storedCVEs(t, db); n != 33 {
		t.Errorf("%d CVEs stored, want all 33", n)
	}
}

// A failure that is not the record's own ends the run at that record, as a full disk would.
func TestFeedHandler_DatabaseFailureEndsTheRun(t *testing.T) {
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	db := testutil.NewTestDB(t)
	if _, err := db.DB().ExecContext(t.Context(), `
		CREATE FUNCTION disk_full() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'no space left on device' USING ERRCODE = '53100'; END $$;
		CREATE TRIGGER disk_full BEFORE INSERT ON cves FOR EACH ROW WHEN (NEW.cve_id = 'CVE-2026-1001') EXECUTE FUNCTION disk_full()`); err != nil {
		t.Fatalf("create trigger: %v", err)
	}
	err := leftOutHandler(db, newRecordPages("+++"), merge.Ingest)(t.Context(), testFeedJob)
	state, log := feedStateAndLatestLog(t, db)
	if err == nil || !strings.Contains(err.Error(), "53100") || log.Status != "error" || state.CursorJSON != nil {
		t.Errorf("run error %v, fetch log %q, cursor %s; want a failure that keeps the cursor", err, log.Status, state.CursorJSON)
	}
	if n := storedCVEs(t, db); n != 1 {
		t.Errorf("%d CVEs stored, want the one before the failure", n)
	}
	if n := len(logs.JSONRecords(t, "msg", "feed record left out")); n != 0 {
		t.Errorf("%d records left out, want none", n)
	}
}

// The job deadline turns an interrupted run into a partial one, but not a run over the
// limit: its records must be read again.
func TestFeedHandler_LimitHoldsAtTheDeadline(t *testing.T) {
	testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	db := testutil.NewTestDB(t)
	ctx, expire := newExpiringJobContext(t)
	refused := 0
	mergeFn := func(_ context.Context, s merge.Store, patch feed.CanonicalPatch, source string) error {
		err := merge.Ingest(context.Background(), s, patch, source)
		if err != nil {
			if refused++; refused > feed.MaxLeftOutRecords {
				expire()
			}
		}
		return err
	}
	pages := newRecordPages(strings.Repeat("+", 20), strings.Repeat("-", 11), "+")
	if err := leftOutHandler(db, pages, mergeFn)(ctx, testFeedJob); err == nil {
		t.Error("the run succeeded, want a failure")
	}
	if state, log := feedStateAndLatestLog(t, db); log.Status != "error" || cursorPage(t, state.CursorJSON) != 2 {
		t.Errorf("fetch log %q, cursor %s; want an error at page 2", log.Status, state.CursorJSON)
	}
}

// When another failure ends a run whose refused records already point at a defect, that
// failure is reported, and the cursor still returns to before those records.
func TestFeedHandler_OtherFailureAfterManyRefusedRecords(t *testing.T) {
	testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	db := testutil.NewTestDB(t)
	pages := newRecordPages("+", "--", "+")
	upstreamDown := errors.New("upstream down")
	adapter := &mockAdapter{fetchFunc: func(ctx context.Context, cursor json.RawMessage) (*feed.FetchResult, error) {
		if string(cursor) == `{"page":3}` {
			return nil, upstreamDown
		}
		return pages.Fetch(ctx, cursor)
	}}
	if err := leftOutHandler(db, adapter, merge.Ingest)(t.Context(), testFeedJob); !errors.Is(err, upstreamDown) {
		t.Errorf("run error %v, want %v", err, upstreamDown)
	}
	if state, _ := feedStateAndLatestLog(t, db); state.CursorJSON != nil {
		t.Errorf("cursor %s, want the start of the run", state.CursorJSON)
	}
}

// failingOnce fails the first fetch of the page that cursor names.
func failingOnce(pages recordPages, cursor string) *mockAdapter {
	failed := false
	return &mockAdapter{fetchFunc: func(ctx context.Context, c json.RawMessage) (*feed.FetchResult, error) {
		if !failed && strings.ReplaceAll(string(c), " ", "") == cursor {
			failed = true
			return nil, errors.New("upstream down")
		}
		return pages.Fetch(ctx, c)
	}}
}

// A failed run keeps the pages it completed, so nothing reads their refused records again:
// it reports them. Those of the page it did not complete are left to the next run.
func TestFeedHandler_FailedRunReportsTheRecordsItPassed(t *testing.T) {
	testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	db := testutil.NewTestDB(t)
	pages := newRecordPages("+-+", "+-+")
	pages[0].MalformedIDs = 3
	pages[1].MalformedIDs = 5
	diskFull := errors.New("no space left on device")
	mergeFn := func(ctx context.Context, s merge.Store, patch feed.CanonicalPatch, source string) error {
		if patch.CVEID == "CVE-2026-2002" && diskFull != nil {
			return diskFull
		}
		return merge.Ingest(ctx, s, patch, source)
	}
	handler := leftOutHandler(db, pages, mergeFn)

	refused, malformed := leftOutCount("refused"), leftOutCount("malformed_id")
	if err := handler(t.Context(), testFeedJob); !errors.Is(err, diskFull) {
		t.Fatalf("run error %v, want %v", err, diskFull)
	}
	state, log := feedStateAndLatestLog(t, db)
	want := state.LastError + "; 4 records left out: data that cannot be stored (1), malformed CVE ID (3)"
	if log.Status != "error" || log.ErrorSummary != want || cursorPage(t, state.CursorJSON) != 2 {
		t.Errorf("fetch log %q with summary %q, cursor %s; want an error at page 2 with %q", log.Status, log.ErrorSummary, state.CursorJSON, want)
	}
	if r, m := leftOutCount("refused")-refused, leftOutCount("malformed_id")-malformed; r != 1 || m != 3 {
		t.Errorf("counters grew by %v refused and %v malformed, want 1 and 3", r, m)
	}

	diskFull = nil
	if err := handler(t.Context(), testFeedJob); err != nil {
		t.Fatalf("second run: %v", err)
	}
	if r, m := leftOutCount("refused")-refused, leftOutCount("malformed_id")-malformed; r != 2 || m != 8 {
		t.Errorf("counters grew by %v refused and %v malformed over both runs, want each record once: 2 and 8", r, m)
	}
}

// A run that continues an earlier one reads only the rest of the feed, so its few records
// say nothing about the feed. Were it held to the rule for small runs, a source that keeps
// two bad records on its last page could stop the feed for good after one failed fetch.
func TestFeedHandler_ContinuedRunIsNotASmallRun(t *testing.T) {
	testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	db := testutil.NewTestDB(t)
	handler := leftOutHandler(db, failingOnce(newRecordPages("++++", "+--"), `{"page":2}`), merge.Ingest)
	if err := handler(t.Context(), testFeedJob); err == nil {
		t.Fatal("the run with a failed fetch succeeded")
	}
	if err := handler(t.Context(), testFeedJob); err != nil {
		t.Fatalf("run from page 2: %v", err)
	}
	if state, log := feedStateAndLatestLog(t, db); log.Status != "success" || log.ErrorSummary != "2 records left out: their data cannot be stored" || state.LastSuccessAt == nil {
		t.Errorf("fetch log %q with summary %q, want a success with 2 records left out", log.Status, log.ErrorSummary)
	}

	// The next run starts where that success ended, so it stands for itself, and so does
	// each run after its failure.
	for run := 3; run <= 5; run++ {
		if err := handler(t.Context(), testFeedJob); err == nil {
			t.Fatalf("run %d of 3 records with 2 refused succeeded", run)
		}
		if state, _ := feedStateAndLatestLog(t, db); cursorPage(t, state.CursorJSON) != 2 || state.ConsecutiveFailures != int32(run-2) {
			t.Errorf("run %d: cursor %s, %d failures; want page 2 and %d", run, state.CursorJSON, state.ConsecutiveFailures, run-2)
		}
	}
}

// The fetch log keeps a success only for its retention period. A feed that has succeeded
// and has no such entry left is held to the rule for small runs.
func TestFeedHandler_SmallRunWithoutALoggedSuccess(t *testing.T) {
	testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	db := testutil.NewTestDB(t)
	if err := leftOutHandler(db, newRecordPages("+", "+"), merge.Ingest)(t.Context(), testFeedJob); err != nil {
		t.Fatalf("first run: %v", err)
	}
	if _, err := db.DB().ExecContext(t.Context(), "DELETE FROM feed_fetch_log"); err != nil {
		t.Fatalf("clear fetch log: %v", err)
	}
	if err := leftOutHandler(db, newRecordPages("+", "--"), merge.Ingest)(t.Context(), testFeedJob); err == nil {
		t.Error("the run of 2 refused records succeeded")
	}
}

// A small run that fails returns to its own start and not to a page in the middle, or the
// run after it would count as one that continues, and would pass over the records.
func TestFeedHandler_SmallRunFailsUntilItsCauseIsRepaired(t *testing.T) {
	testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	db := testutil.NewTestDB(t)
	handler := leftOutHandler(db, newRecordPages("+", "--", "-"), merge.Ingest)
	counted := leftOutCount("refused")
	for run := 1; run <= 3; run++ {
		if err := handler(t.Context(), testFeedJob); err == nil {
			t.Fatalf("run %d succeeded", run)
		}
		if state, _ := feedStateAndLatestLog(t, db); state.CursorJSON != nil || state.LastSuccessAt != nil {
			t.Errorf("run %d: cursor %s, last success %v; want the feed's start and none", run, state.CursorJSON, state.LastSuccessAt)
		}
	}
	if got := leftOutCount("refused") - counted; got != 0 {
		t.Errorf("counter grew by %v, want 0", got)
	}
	if err := leftOutHandler(db, newRecordPages("+", "++", "+"), merge.Ingest)(t.Context(), testFeedJob); err != nil {
		t.Fatalf("run after the repair: %v", err)
	}
	if n := storedCVEs(t, db); n != 4 {
		t.Errorf("%d CVEs stored, want all 4", n)
	}
}

// The process can end at any point of a run. The cursor saved after a page is not past the
// refused records while they are most of what the run read.
func TestFeedHandler_SavedCursorOfAnInterruptedRun(t *testing.T) {
	testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	db := testutil.NewTestDB(t)
	saved := &recordingSyncStore{HandlerStore: db.Store}
	handler := handlerWithStore(saved, db.Store, nil, merge.Ingest, mockFactory(newRecordPages("+-", "--", "+++", "+")), nil, nil)
	if err := handler(t.Context(), testFeedJob); err != nil {
		t.Fatalf("handler: %v", err)
	}
	var cursors []string
	for _, state := range saved.States() {
		cursors = append(cursors, string(state.CursorJSON))
	}
	if got, want := strings.Join(cursors, " "), `{"page":2}  {"page":4} {"page":4} {"page":4}`; got != want {
		t.Errorf("saved cursors %q, want %q", got, want)
	}
}

// A page that the job deadline interrupts is read again, so its refused records are not
// reported twice.
func TestFeedHandler_InterruptedPageIsNotReported(t *testing.T) {
	testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	db := testutil.NewTestDB(t)
	ctx, expire := newExpiringJobContext(t)
	mergeFn := func(jobCtx context.Context, s merge.Store, patch feed.CanonicalPatch, source string) error {
		if patch.CVEID == "CVE-2026-2002" {
			expire()
			return jobCtx.Err()
		}
		return merge.Ingest(context.Background(), s, patch, source)
	}
	counted := leftOutCount("refused")
	if err := leftOutHandler(db, newRecordPages("+-+", "+-+", "+"), mergeFn)(ctx, testFeedJob); err != nil {
		t.Fatalf("handler: %v", err)
	}
	state, log := feedStateAndLatestLog(t, db)
	if log.Status != "partial" || log.ErrorSummary != "1 record left out: its data cannot be stored" || cursorPage(t, state.CursorJSON) != 2 {
		t.Errorf("fetch log %q with summary %q, cursor %s; want a partial run up to page 2 with 1 record left out", log.Status, log.ErrorSummary, state.CursorJSON)
	}
	if got := leftOutCount("refused") - counted; got != 1 {
		t.Errorf("counter grew by %v, want 1", got)
	}
}

// Records an adapter left out for a malformed CVE ID are reported beside the refused ones,
// and any number of them lets the run succeed: what a custom feed calls a CVE is up to it.
func TestFeedHandler_ReportsMalformedIDs(t *testing.T) {
	testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	for _, tc := range []struct {
		page      string
		malformed int
		want      string
	}{
		{"++", 1, "1 record left out: malformed CVE ID"},
		{"++", 40, "40 records left out: malformed CVE ID"},
		{"++-", 40, "41 records left out: data that cannot be stored (1), malformed CVE ID (40)"},
	} {
		db := testutil.NewTestDB(t)
		pages := newRecordPages(tc.page)
		pages[0].MalformedIDs = tc.malformed
		counted := leftOutCount("malformed_id")
		if err := leftOutHandler(db, pages, merge.Ingest)(t.Context(), testFeedJob); err != nil {
			t.Fatalf("page %q: %v", tc.page, err)
		}
		if _, log := feedStateAndLatestLog(t, db); log.Status != "success" || log.ErrorSummary != tc.want {
			t.Errorf("page %q: fetch log %q with summary %q, want success with %q", tc.page, log.Status, log.ErrorSummary, tc.want)
		}
		if got := leftOutCount("malformed_id") - counted; got != float64(tc.malformed) {
			t.Errorf("page %q: counter grew by %v, want %d", tc.page, got, tc.malformed)
		}
	}
}

// A run that stops at the job time limit reports what it left out, and the next one starts
// its own count.
func TestFeedHandler_PartialRunReportsRecordsLeftOut(t *testing.T) {
	testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	db := testutil.NewTestDB(t)
	ctx, cancel := context.WithTimeout(t.Context(), pageReserve-time.Second)
	defer cancel()
	page := strings.Repeat("-", 8) + strings.Repeat("+", 9)
	handler := leftOutHandler(db, newRecordPages(page, page, "+"), merge.Ingest)
	for run := 2; run <= 3; run++ {
		if err := handler(ctx, testFeedJob); err != nil {
			t.Fatalf("handler: %v", err)
		}
		state, log := feedStateAndLatestLog(t, db)
		if log.Status != "partial" || log.ErrorSummary != "8 records left out: their data cannot be stored" || cursorPage(t, state.CursorJSON) != float64(run) {
			t.Errorf("fetch log %q with summary %q, cursor %s; want a partial run up to page %d", log.Status, log.ErrorSummary, state.CursorJSON, run)
		}
	}
}

// An EPSS run reports the rows it left out as a feed run does its records.
func TestEPSSHandler_ReportsRowsLeftOut(t *testing.T) {
	testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	db := testutil.NewTestDB(t)
	count := metrics.FeedRecordsLeftOutTotal.WithLabelValues("epss", metrics.LeftOutRefused)
	counted := promtestutil.ToFloat64(count)
	apply := func(context.Context, *sql.DB, json.RawMessage) (epss.Result, error) {
		return epss.Result{Cursor: json.RawMessage(`{}`), LeftOut: 3}, nil
	}
	if err := EPSSHandler(db.Store, apply)(t.Context(), nil); err != nil {
		t.Fatalf("handler: %v", err)
	}
	logs, err := db.ListRecentFeedFetchLogs(t.Context(), "epss", 1)
	if err != nil || len(logs) != 1 {
		t.Fatalf("ListRecentFeedFetchLogs = %d logs, error %v", len(logs), err)
	}
	if logs[0].Status != "success" || logs[0].ErrorSummary != "3 records left out: their data cannot be stored" {
		t.Errorf("fetch log %q with summary %q", logs[0].Status, logs[0].ErrorSummary)
	}
	if got := promtestutil.ToFloat64(count) - counted; got != 3 {
		t.Errorf("counter grew by %v, want 3", got)
	}
}

// addUnreadable adds n records that the page's adapter could not read.
func addUnreadable(page *feed.FetchResult, n int) {
	for range n {
		page.Unreadable.Add(slog.New(slog.DiscardHandler), "skipped", errors.New("no such field"))
	}
}

// Unreadable and refused records share one limit, and the cursor returns to the first page
// that has either.
func TestFeedHandler_UnreadableRecordsCountWithRefusedOnes(t *testing.T) {
	testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	good := strings.Repeat("+", 15)
	for _, tc := range []struct {
		name        string
		pages       []string
		unreadable  []int // on each page
		wantFail    string
		wantSummary string
		wantCursor  float64
		wantStored  int
	}{
		{
			name: "at the limit", pages: []string{good, good + "-----", "+"}, unreadable: []int{0, 5, 0},
			wantSummary: "10 records left out: data that cannot be stored (5), data that cannot be read (5)", wantCursor: 3, wantStored: 31,
		},
		{
			name: "over the limit, the unreadable ones first", pages: []string{good, "++", "+-----+", "+"}, unreadable: []int{0, 6, 0, 0},
			wantFail: "11 records cannot be read or stored and 18 were stored", wantCursor: 2, wantStored: 18,
		},
		{
			name: "over the limit, the refused ones first", pages: []string{good, "+-----+", "++", "+"}, unreadable: []int{0, 0, 6, 0},
			wantFail: "11 records cannot be read or stored and 19 were stored", wantCursor: 2, wantStored: 19,
		},
		{
			name: "all unreadable, over the limit on a page with good ones", pages: []string{good, good, "+"}, unreadable: []int{0, 11, 0},
			wantFail: "11 records cannot be read and 30 were stored", wantCursor: 2, wantStored: 30,
		},
		{
			name: "one unreadable record alone", pages: []string{""}, unreadable: []int{1},
			wantSummary: "1 record left out: its data cannot be read", wantCursor: 1,
		},
		{
			name: "more than stored in a small run", pages: []string{"+"}, unreadable: []int{2},
			wantFail: "2 records cannot be read and 1 were stored", wantStored: 1,
		},
		{
			name: "a page of unreadable records only", pages: []string{"+", "", "++"}, unreadable: []int{0, 2, 0},
			wantSummary: "2 records left out: their data cannot be read", wantCursor: 3, wantStored: 3,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := testutil.NewTestDB(t)
			pages := newRecordPages(tc.pages...)
			for i, n := range tc.unreadable {
				addUnreadable(pages[i], n)
			}
			err := leftOutHandler(db, pages, merge.Ingest)(t.Context(), testFeedJob)
			state, log := feedStateAndLatestLog(t, db)
			if tc.wantFail == "" && (err != nil || log.Status != "success" || log.ErrorSummary != tc.wantSummary) {
				t.Errorf("run error %v, fetch log %q with summary %q; want a success with %q", err, log.Status, log.ErrorSummary, tc.wantSummary)
			}
			if tc.wantFail != "" && (err == nil || !strings.HasPrefix(err.Error(), tc.wantFail) || log.Status != "error") {
				t.Errorf("run error %v, fetch log %q; want a failure with %q", err, log.Status, tc.wantFail)
			}
			cursor := 0.0
			if state.CursorJSON != nil {
				cursor = cursorPage(t, state.CursorJSON)
			}
			if n := storedCVEs(t, db); cursor != tc.wantCursor || n != tc.wantStored {
				t.Errorf("cursor at page %v, %d CVEs stored; want page %v and %d", cursor, n, tc.wantCursor, tc.wantStored)
			}
		})
	}
}

// A page that was not read to its end keeps the cursor that reads it, after a page that was,
// and its records left out are not reported: the next run reads them again.
func TestFeedHandler_IncompletePageIsReadAgain(t *testing.T) {
	testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	db := testutil.NewTestDB(t)
	pages := newRecordPages("++", "+", "+")
	addUnreadable(pages[0], 1)
	addUnreadable(pages[1], 1)
	pages[1].Incomplete = errors.New("the page breaks off")
	counted := leftOutCount("unreadable")
	err := leftOutHandler(db, pages, merge.Ingest)(t.Context(), testFeedJob)
	state, log := feedStateAndLatestLog(t, db)
	if !errors.Is(err, pages[1].Incomplete) || log.Status != "error" || cursorPage(t, state.CursorJSON) != 2 || state.LastSuccessAt != nil {
		t.Errorf("run error %v, fetch log %q, cursor %s; want a failure at page 2", err, log.Status, state.CursorJSON)
	}
	if !strings.HasSuffix(log.ErrorSummary, "; 1 record left out: its data cannot be read") || storedCVEs(t, db) != 3 {
		t.Errorf("summary %q, %d CVEs; want the record left out on page 1, and 3 CVEs", log.ErrorSummary, storedCVEs(t, db))
	}
	if got := leftOutCount("unreadable") - counted; got != 1 {
		t.Errorf("counter grew by %v, want 1", got)
	}
}

// A page that is not read to its end can also bring the run over its limit. The cursor then
// returns to the first record left out, on an earlier page, and none of them is reported as
// passed over. While the page stays as it is, each run ends in the same place, and once it is
// whole a run goes through to the end.
func TestFeedHandler_IncompletePageOverTheLimit(t *testing.T) {
	testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	db := testutil.NewTestDB(t)
	served := func() recordPages { return newRecordPages("+", strings.Repeat("+", 15), "+++", "+") }
	pages := served()
	addUnreadable(pages[1], 5)
	addUnreadable(pages[2], 6)
	pages[2].Incomplete = errors.New("the page breaks off")
	counted := leftOutCount("unreadable")
	for range 2 {
		err := leftOutHandler(db, pages, merge.Ingest)(t.Context(), testFeedJob)
		if err == nil || !strings.HasPrefix(err.Error(), "11 records cannot be read") {
			t.Fatalf("run error %v, want one about 11 records", err)
		}
		state, _ := feedStateAndLatestLog(t, db)
		if cursorPage(t, state.CursorJSON) != 2 || state.LastSuccessAt != nil {
			t.Errorf("cursor %s, last success %v; want page 2 and none", state.CursorJSON, state.LastSuccessAt)
		}
	}
	if n := storedCVEs(t, db); n != 19 {
		t.Errorf("%d CVEs stored, want the 19 that can be read", n)
	}
	if got := leftOutCount("unreadable") - counted; got != 0 {
		t.Errorf("counter grew by %v, want 0", got)
	}

	if err := leftOutHandler(db, served(), merge.Ingest)(t.Context(), testFeedJob); err != nil {
		t.Fatalf("run after the repair: %v", err)
	}
	if state, log := feedStateAndLatestLog(t, db); state.LastSuccessAt == nil || log.ErrorSummary != "" || storedCVEs(t, db) != 20 {
		t.Errorf("last success %v, summary %q, %d CVEs; want a success with all 20", state.LastSuccessAt, log.ErrorSummary, storedCVEs(t, db))
	}
}
