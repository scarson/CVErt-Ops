// ABOUTME: Tests for the bulk CVE helpers: IngestCVEs through merge, ApplyEPSSScores through the
// ABOUTME: EPSS adapter, and SetModifiedCanonical, each checked against a real test database.
package testutil_test

import (
	"context"
	"fmt"
	"math"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// failRecorder is a testing.TB that records failures instead of failing the
// real test. Its Fatalf, Fatal and FailNow stop the calling goroutine with
// runtime.Goexit, as testing.T does. Helper does nothing; every other method goes
// to the real t.
type failRecorder struct {
	testing.TB
	mu      sync.Mutex
	errors  []string
	fatals  []string
	failNow int
}

func (r *failRecorder) Helper() {}

func (r *failRecorder) record(list *[]string, msg string) {
	r.mu.Lock()
	*list = append(*list, msg)
	r.mu.Unlock()
}

func (r *failRecorder) Error(args ...any) { r.record(&r.errors, fmt.Sprint(args...)) }
func (r *failRecorder) Errorf(format string, args ...any) {
	r.record(&r.errors, fmt.Sprintf(format, args...))
}
func (r *failRecorder) Fail() { r.record(&r.errors, "Fail") }

func (r *failRecorder) Fatal(args ...any) {
	r.record(&r.fatals, fmt.Sprint(args...))
	r.FailNow()
}

func (r *failRecorder) Fatalf(format string, args ...any) {
	r.record(&r.fatals, fmt.Sprintf(format, args...))
	r.FailNow()
}

// FailNow records, releasing the lock first, then stops the goroutine.
func (r *failRecorder) FailNow() {
	r.mu.Lock()
	r.failNow++
	r.mu.Unlock()
	runtime.Goexit()
}

// runFailing runs call in its own goroutine with a failRecorder, waits for it
// to finish or stop, and reports whether it returned normally.
func runFailing(t *testing.T, call func(tb testing.TB)) (rec *failRecorder, returned bool) {
	t.Helper()
	rec = &failRecorder{TB: t}
	done := make(chan struct{})
	go func() {
		defer close(done)
		call(rec)
		returned = true
	}()
	<-done
	return rec, returned
}

// mustStop requires that the call stopped with exactly one fatal containing want.
// It reports with Errorf, so the database checks after it still run.
func mustStop(t *testing.T, rec *failRecorder, returned bool, want string) {
	t.Helper()
	if returned {
		t.Error("the helper returned normally, want it stopped by a fatal")
	}
	if len(rec.fatals) != 1 || !strings.Contains(rec.fatals[0], want) {
		t.Errorf("fatals %q, want exactly one containing %q", rec.fatals, want)
	}
}

func ptr[T any](v T) *T { return &v }

func countCVEs(t *testing.T, ctx context.Context, tdb *testutil.TestDB) int {
	t.Helper()
	var n int
	if err := tdb.DB().QueryRowContext(ctx, "SELECT count(*) FROM cves").Scan(&n); err != nil {
		t.Fatalf("count cves: %v", err)
	}
	return n
}

// scoredSpecs builds n specs CVE-<year>-<100000+i>, shaped like the look-back
// fixture (Published, CVSS 8.0, one published date) with its own description.
func scoredSpecs(year, n int, published time.Time) []testutil.CVESpec {
	specs := make([]testutil.CVESpec, n)
	for i := range specs {
		specs[i] = testutil.CVESpec{
			ID:          fmt.Sprintf("CVE-%d-%d", year, 100000+i),
			Status:      "Published",
			Description: "bulk fixture",
			CVSSv3:      ptr(8.0),
			Published:   &published,
		}
	}
	return specs
}

func TestIngestCVEs_StoresEachSpecThroughMerge(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	tdb := testutil.NewTestDB(t)
	published := time.Date(2026, 3, 1, 10, 0, 0, 123000, time.UTC)

	tdb.IngestCVEs(t, ctx, "nvd", []testutil.CVESpec{
		{ID: "CVE-2030-1001", Status: "Published", Description: "every field", Severity: "high", CVSSv3: ptr(7.5), Published: &published},
		{ID: "CVE-2030-1002", Status: "Analyzed", Description: "status and description only"},
		{ID: "CVE-2030-1003", Severity: "low"},
	})

	full := tdb.MustGetCVE(t, ctx, "CVE-2030-1001")
	if full.Status.String != "Published" || full.DescriptionPrimary.String != "every field" || full.Severity.String != "high" {
		t.Errorf("CVE-2030-1001: status %v, description %v, severity %v", full.Status, full.DescriptionPrimary, full.Severity)
	}
	if !full.CvssV3Score.Valid || full.CvssV3Score.Float64 != 7.5 {
		t.Errorf("CVE-2030-1001: cvss_v3_score %v, want 7.5", full.CvssV3Score)
	}
	if !full.DatePublished.Valid || !full.DatePublished.Time.Equal(published) {
		t.Errorf("CVE-2030-1001: date_published %v, want %v", full.DatePublished, published)
	}
	partial := tdb.MustGetCVE(t, ctx, "CVE-2030-1002")
	if partial.Status.String != "Analyzed" || partial.DescriptionPrimary.String != "status and description only" {
		t.Errorf("CVE-2030-1002: status %v, description %v", partial.Status, partial.DescriptionPrimary)
	}
	if partial.Severity.Valid || partial.CvssV3Score.Valid || partial.DatePublished.Valid {
		t.Errorf("CVE-2030-1002: severity %v, cvss %v, published %v, want all NULL", partial.Severity, partial.CvssV3Score, partial.DatePublished)
	}
	sevOnly := tdb.MustGetCVE(t, ctx, "CVE-2030-1003")
	if sevOnly.Severity.String != "low" || sevOnly.Status.Valid || sevOnly.DescriptionPrimary.Valid || sevOnly.CvssV3Score.Valid || sevOnly.DatePublished.Valid {
		t.Errorf("CVE-2030-1003: severity %v, status %v, description %v, cvss %v, published %v; want low and four NULLs",
			sevOnly.Severity, sevOnly.Status, sevOnly.DescriptionPrimary, sevOnly.CvssV3Score, sevOnly.DatePublished)
	}

	for _, id := range []string{"CVE-2030-1001", "CVE-2030-1002", "CVE-2030-1003"} {
		if c := tdb.MustGetCVE(t, ctx, id); c.MaterialHash.String == "" {
			t.Errorf("%s: empty material_hash, want the merge's hash", id)
		}
		var sources, indexed int
		if err := tdb.DB().QueryRowContext(ctx,
			`SELECT (SELECT count(*) FROM cve_sources WHERE cve_id = $1 AND source_name = 'nvd'),
			        (SELECT count(*) FROM cve_search_index WHERE cve_id = $1)`, id).Scan(&sources, &indexed); err != nil {
			t.Fatalf("%s: read child rows: %v", id, err)
		}
		if sources != 1 || indexed != 1 {
			t.Errorf("%s: %d cve_sources rows for nvd and %d cve_search_index rows, want 1 and 1", id, sources, indexed)
		}
	}
}

// TestIngestCVEs_SameSpecsGiveTheSameRows ingests one set of specs into three
// databases. The eight workers interleave differently each time; the rows must
// not depend on it.
func TestIngestCVEs_SameSpecsGiveTheSameRows(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	published := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	specs := scoredSpecs(2031, 300, published)
	for i := range specs {
		switch i % 3 {
		case 1:
			specs[i].Severity = "medium"
			specs[i].CVSSv3 = nil
		case 2:
			specs[i].Status = ""
			specs[i].Published = nil
		}
	}

	tables := []string{"cves", "cve_sources", "cve_search_index", "cve_raw_payloads"}
	wantRows := map[string]int{"cves": 300, "cve_sources": 300, "cve_search_index": 300, "cve_raw_payloads": 0}
	var first map[string][]string
	for run := range 3 {
		tdb := testutil.NewTestDB(t)
		tdb.IngestCVEs(t, ctx, "nvd", specs)
		got := make(map[string][]string, len(tables))
		for _, table := range tables {
			got[table] = tableRows(t, tdb.DB(), table, generatedColumns[table])
			if n := len(got[table]); n != wantRows[table] {
				t.Errorf("run %d: %s has %d rows, want %d", run, table, n, wantRows[table])
			}
		}
		if first == nil {
			first = got
			continue
		}
		for _, table := range tables {
			if !slices.Equal(got[table], first[table]) {
				t.Errorf("run %d: %s rows differ from run 0", run, table)
			}
		}
	}
}

func TestIngestCVEs_RefusesBeforeWriting(t *testing.T) {
	t.Parallel()
	valid := testutil.CVESpec{ID: "CVE-2030-2001", Status: "Published"}
	tests := []struct {
		name   string
		source string
		specs  []testutil.CVESpec
		want   string
	}{
		{"malformed ID", "nvd", []testutil.CVESpec{valid, {ID: "CVE-EPSSCAP-000001"}}, "CVE-EPSSCAP-000001"},
		{"repeated ID", "nvd", []testutil.CVESpec{valid, valid}, "repeated"},
		{"empty source", "", []testutil.CVESpec{valid}, "source"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			tdb := testutil.NewTestDB(t)
			rec, returned := runFailing(t, func(tb testing.TB) { tdb.IngestCVEs(tb, ctx, tt.source, tt.specs) })
			mustStop(t, rec, returned, tt.want)
			if n := countCVEs(t, ctx, tdb); n != 0 {
				t.Errorf("%d cves rows after a refused call, want 0: the valid spec was ingested too", n)
			}
		})
	}
}

func TestIngestCVEs_ReportsEveryIngestError(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	specs := scoredSpecs(2030, 20, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))

	rec, returned := runFailing(t, func(tb testing.TB) { tdb.IngestCVEs(tb, cancelled, "nvd", specs) })
	if returned {
		t.Fatal("IngestCVEs returned normally with every ingest failing")
	}
	if len(rec.errors) != len(specs) {
		t.Errorf("%d errors reported, want %d: %q", len(rec.errors), len(specs), rec.errors)
	}
	for _, s := range specs {
		want := "merge.Ingest(" + s.ID + ")"
		n := 0
		for _, e := range rec.errors {
			if strings.Contains(e, want) {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%s is named in %d errors, want exactly 1", want, n)
		}
	}
	if rec.failNow != 1 || len(rec.fatals) != 0 {
		t.Errorf("FailNow called %d times with fatals %q, want once after the errors", rec.failNow, rec.fatals)
	}
}

var scoreDate = time.Date(2026, 11, 9, 12, 55, 0, 0, time.UTC)

func TestApplyEPSSScores_ScoresExistingCVEsExactly(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	tdb := testutil.NewTestDB(t)
	tdb.IngestCVEs(t, ctx, "nvd", []testutil.CVESpec{{ID: "CVE-2032-1"}, {ID: "CVE-2032-2"}, {ID: "CVE-2032-3"}})

	// An exact zero must be stored as 0, not NULL: the api caller tells them apart.
	scores := map[string]float64{"CVE-2032-1": 0.12345678901234, "CVE-2032-2": 0.9, "CVE-2032-3": 0}
	tdb.ApplyEPSSScores(t, ctx, scoreDate, scores)
	updated := map[string]time.Time{}
	for id, want := range scores {
		c := tdb.MustGetCVE(t, ctx, id)
		if !c.EpssScore.Valid || c.EpssScore.Float64 != want {
			t.Errorf("%s: epss_score %v, want exactly %v", id, c.EpssScore, want)
		}
		if !c.DateEpssUpdated.Valid {
			t.Errorf("%s: date_epss_updated NULL after scoring", id)
		}
		updated[id] = c.DateEpssUpdated.Time
	}

	// The same scores again change nothing.
	tdb.ApplyEPSSScores(t, ctx, scoreDate, scores)
	for id := range scores {
		if c := tdb.MustGetCVE(t, ctx, id); !c.DateEpssUpdated.Time.Equal(updated[id]) {
			t.Errorf("%s: date_epss_updated moved from %v to %v on an unchanged score", id, updated[id], c.DateEpssUpdated.Time)
		}
	}

	tdb.ApplyEPSSScores(t, ctx, scoreDate, map[string]float64{"CVE-2032-1": 0.5})
	if c := tdb.MustGetCVE(t, ctx, "CVE-2032-1"); c.EpssScore.Float64 != 0.5 {
		t.Errorf("CVE-2032-1: epss_score %v after a changed score, want 0.5", c.EpssScore)
	}
}

func TestApplyEPSSScores_RefusesBeforeApplying(t *testing.T) {
	t.Parallel()
	const companion = "CVE-2032-10"
	tooLong := "CVE-2026-" + strings.Repeat("1", 56) // 65 bytes
	tests := []struct {
		name  string
		id    string
		score float64
	}{
		{"malformed ID", "CVE-EPSS-BAD", 0.5},
		{"ID over 64 bytes", tooLong, 0.5},
		{"NaN", "CVE-2032-11", math.NaN()},
		{"above 1", "CVE-2032-11", 1.5},
		{"below 0", "CVE-2032-11", -0.1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			tdb := testutil.NewTestDB(t)
			tdb.IngestCVEs(t, ctx, "nvd", []testutil.CVESpec{{ID: companion}})
			tdb.ApplyEPSSScores(t, ctx, scoreDate, map[string]float64{companion: 0.25})
			before := tdb.MustGetCVE(t, ctx, companion)

			rec, returned := runFailing(t, func(tb testing.TB) {
				tdb.ApplyEPSSScores(tb, ctx, scoreDate, map[string]float64{companion: 0.75, tt.id: tt.score})
			})
			mustStop(t, rec, returned, "invalid input")

			after := tdb.MustGetCVE(t, ctx, companion)
			if after.EpssScore.Float64 != 0.25 || !after.DateEpssUpdated.Time.Equal(before.DateEpssUpdated.Time) {
				t.Errorf("companion score %v at %v after a refused call, want 0.25 at %v: the file was applied",
					after.EpssScore, after.DateEpssUpdated.Time, before.DateEpssUpdated.Time)
			}
			var staged int
			if err := tdb.DB().QueryRowContext(ctx, "SELECT count(*) FROM epss_staging").Scan(&staged); err != nil {
				t.Fatal(err)
			}
			if staged != 0 {
				t.Errorf("%d epss_staging rows after a refused call, want 0", staged)
			}
		})
	}
}

func TestApplyEPSSScores_FailsOnAScoreThatWasNotStored(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	tdb := testutil.NewTestDB(t)
	const missing = "CVE-2033-777"

	rec, returned := runFailing(t, func(tb testing.TB) {
		tdb.ApplyEPSSScores(tb, ctx, scoreDate, map[string]float64{missing: 0.4})
	})
	mustStop(t, rec, returned, missing+": no CVE row")

	// The adapter staged it, which is why the helper fails.
	var score float64
	var asOf time.Time
	if err := tdb.DB().QueryRowContext(ctx, "SELECT epss_score, as_of_date FROM epss_staging WHERE cve_id = $1", missing).Scan(&score, &asOf); err != nil {
		t.Fatalf("read staged score: %v", err)
	}
	// as_of_date is a date column: compare the calendar date.
	if score != 0.4 || asOf.UTC().Format(time.DateOnly) != "2026-11-09" {
		t.Errorf("staged %v as of %v, want 0.4 as of 2026-11-09", score, asOf)
	}
}

func TestSetModifiedCanonical_SetsOneColumnAndNothingElse(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	tdb := testutil.NewTestDB(t)
	tdb.IngestCVEs(t, ctx, "nvd", []testutil.CVESpec{{ID: "CVE-2034-1", Severity: "high"}, {ID: "CVE-2034-2", Severity: "low"}})
	tdb.ApplyEPSSScores(t, ctx, scoreDate, map[string]float64{"CVE-2034-1": 0.3, "CVE-2034-2": 0.6})
	before := map[string]*struct{ modified, epss, inputs time.Time }{}
	for _, id := range []string{"CVE-2034-1", "CVE-2034-2"} {
		c := tdb.MustGetCVE(t, ctx, id)
		if !c.DateEpssUpdated.Valid || !c.DateMatchInputsChanged.Valid {
			t.Fatalf("%s: date_epss_updated %v, date_match_inputs_changed %v; want both set before the update", id, c.DateEpssUpdated, c.DateMatchInputsChanged)
		}
		before[id] = &struct{ modified, epss, inputs time.Time }{c.DateModifiedCanonical, c.DateEpssUpdated.Time, c.DateMatchInputsChanged.Time}
	}

	at := time.Date(2026, 1, 2, 3, 4, 5, 123456000, time.UTC)
	tdb.SetModifiedCanonical(t, ctx, []string{"CVE-2034-1"}, at)

	first := tdb.MustGetCVE(t, ctx, "CVE-2034-1")
	if !first.DateModifiedCanonical.Equal(at) {
		t.Errorf("CVE-2034-1: date_modified_canonical %v, want %v", first.DateModifiedCanonical, at)
	}
	second := tdb.MustGetCVE(t, ctx, "CVE-2034-2")
	if !second.DateModifiedCanonical.Equal(before["CVE-2034-2"].modified) {
		t.Errorf("CVE-2034-2: date_modified_canonical moved to %v, want it unchanged", second.DateModifiedCanonical)
	}
	for id, c := range map[string]time.Time{"CVE-2034-1": first.DateEpssUpdated.Time, "CVE-2034-2": second.DateEpssUpdated.Time} {
		if !c.Equal(before[id].epss) {
			t.Errorf("%s: date_epss_updated moved from %v to %v", id, before[id].epss, c)
		}
	}
	for id, c := range map[string]time.Time{"CVE-2034-1": first.DateMatchInputsChanged.Time, "CVE-2034-2": second.DateMatchInputsChanged.Time} {
		if !c.Equal(before[id].inputs) {
			t.Errorf("%s: date_match_inputs_changed moved from %v to %v", id, before[id].inputs, c)
		}
	}
}

// TestSetModifiedCanonical_SetsSeveralAtOnce covers the digest's use: many CVEs
// set to one time in one call, with others left alone.
func TestSetModifiedCanonical_SetsSeveralAtOnce(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	tdb := testutil.NewTestDB(t)
	tdb.IngestCVEs(t, ctx, "nvd", []testutil.CVESpec{{ID: "CVE-2034-21"}, {ID: "CVE-2034-22"}, {ID: "CVE-2034-23"}})
	tdb.ApplyEPSSScores(t, ctx, scoreDate, map[string]float64{"CVE-2034-21": 0.1, "CVE-2034-22": 0.2, "CVE-2034-23": 0.3})
	before := map[string]*struct{ modified, epss, inputs time.Time }{}
	for _, id := range []string{"CVE-2034-21", "CVE-2034-22", "CVE-2034-23"} {
		c := tdb.MustGetCVE(t, ctx, id)
		before[id] = &struct{ modified, epss, inputs time.Time }{c.DateModifiedCanonical, c.DateEpssUpdated.Time, c.DateMatchInputsChanged.Time}
	}

	at := time.Date(2026, 5, 6, 7, 8, 9, 654321000, time.UTC)
	tdb.SetModifiedCanonical(t, ctx, []string{"CVE-2034-21", "CVE-2034-22"}, at)

	for _, id := range []string{"CVE-2034-21", "CVE-2034-22", "CVE-2034-23"} {
		c := tdb.MustGetCVE(t, ctx, id)
		want := at
		if id == "CVE-2034-23" {
			want = before[id].modified
		}
		if !c.DateModifiedCanonical.Equal(want) {
			t.Errorf("%s: date_modified_canonical %v, want %v", id, c.DateModifiedCanonical, want)
		}
		if !c.DateEpssUpdated.Time.Equal(before[id].epss) || !c.DateMatchInputsChanged.Time.Equal(before[id].inputs) {
			t.Errorf("%s: date_epss_updated %v, date_match_inputs_changed %v; want both unchanged (%v, %v)",
				id, c.DateEpssUpdated.Time, c.DateMatchInputsChanged.Time, before[id].epss, before[id].inputs)
		}
	}
}

func TestSetModifiedCanonical_FailsAndChangesNothing(t *testing.T) {
	t.Parallel()
	const existing = "CVE-2034-10"
	tests := []struct {
		name string
		ids  []string
		want string
	}{
		{"missing CVE", []string{existing, "CVE-2034-404"}, "CVE-2034-404"},
		{"repeated ID", []string{existing, existing}, "repeated"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			tdb := testutil.NewTestDB(t)
			tdb.IngestCVEs(t, ctx, "nvd", []testutil.CVESpec{{ID: existing}})
			before := tdb.MustGetCVE(t, ctx, existing).DateModifiedCanonical

			rec, returned := runFailing(t, func(tb testing.TB) {
				tdb.SetModifiedCanonical(tb, ctx, tt.ids, time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC))
			})
			mustStop(t, rec, returned, tt.want)
			if after := tdb.MustGetCVE(t, ctx, existing).DateModifiedCanonical; !after.Equal(before) {
				t.Errorf("%s: date_modified_canonical moved from %v to %v after a failed call", existing, before, after)
			}
		})
	}
}
