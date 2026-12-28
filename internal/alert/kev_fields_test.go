// ABOUTME: Integration tests for rules on the CISA KEV fields: the date boundary at 00:00 UTC,
// ABOUTME: CVEs with no KEV dates, the seeded KEV corpus, and a due-date correction re-checked by the batch run.
package alert_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/merge"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// TestKEVFields_DateComparisons checks rules on kev_date_added and kev_due_date
// against a CVE whose dates are stored at 00:00 UTC: gte and eq the same instant
// match, gt does not. A CVE with no KEV dates matches no date comparison, as a
// CVE with no date_published matches none on date_published.
func TestKEVFields_DateComparisons(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ev := newTestEvaluator(t, tdb)
	ctx := context.Background()
	orgID := tdb.MustCreateOrg(t, ctx, "alert evaluator").ID

	const (
		cveKEV   = "CVE-2026-95001" // added 2026-12-01, due 2026-12-22
		cveNoKEV = "CVE-2026-95002" // no KEV dates, no date_published
	)
	added := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	due := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	inKEV := true
	tdb.MustIngest(t, ctx, feed.CanonicalPatch{
		CVEID: cveKEV, InCISAKEV: &inKEV, KEVDateAdded: &added, KEVDueDate: &due,
	}, merge.SourceKEV)
	tdb.IngestCVEs(t, ctx, "nvd", []testutil.CVESpec{{ID: cveNoKEV, Status: "Published", Severity: "HIGH"}})

	rule := func(field, op, value string) string {
		return `[{"field":"` + field + `","operator":"` + op + `","value":"` + value + `"}]`
	}
	tests := []struct {
		field, op, value string
		want             []string
	}{
		{"kev_date_added", "gte", "2026-12-01T00:00:00Z", []string{cveKEV}},
		{"kev_date_added", "gt", "2026-12-01T00:00:00Z", nil},
		{"kev_date_added", "eq", "2026-12-01T00:00:00Z", []string{cveKEV}},
		{"kev_date_added", "lte", "2026-12-01T00:00:00Z", []string{cveKEV}},
		{"kev_date_added", "lt", "2026-12-01T00:00:00Z", nil},
		{"kev_date_added", "neq", "2026-12-01T00:00:00Z", nil},
		{"kev_date_added", "neq", "2020-01-01T00:00:00Z", []string{cveKEV}},
		{"kev_date_added", "lt", "2030-01-01T00:00:00Z", []string{cveKEV}},
		{"kev_due_date", "gte", "2026-12-22T00:00:00Z", []string{cveKEV}},
		{"kev_due_date", "gt", "2026-12-22T00:00:00Z", nil},
		{"kev_due_date", "lt", "2026-12-23T00:00:00Z", []string{cveKEV}},
		{"kev_due_date", "neq", "2020-01-01T00:00:00Z", []string{cveKEV}},
		// Neither seeded CVE has date_published: no comparison matches a null date.
		{"date_published", "lt", "2030-01-01T00:00:00Z", nil},
		{"date_published", "neq", "2020-01-01T00:00:00Z", nil},
	}
	for _, tt := range tests {
		t.Run(tt.field+" "+tt.op+" "+tt.value, func(t *testing.T) {
			got := activationMatches(t, ctx, tdb, ev, orgID, "and", rule(tt.field, tt.op, tt.value))
			if !slices.Equal(got, tt.want) {
				t.Errorf("%s %s %s: matched %v, want %v", tt.field, tt.op, tt.value, got, tt.want)
			}
		})
	}
}

// TestKEVFields_DueDateCorrectionRechecksThroughBatch: CISA correcting only a
// KEV record's due date changes a rule match input but not material_hash or
// date_modified_canonical. The next batch run finds the CVE through
// date_match_inputs_changed: a rule whose due-date boundary the correction
// crosses fires once, and a rule that already matched does not fire again.
func TestKEVFields_DueDateCorrectionRechecksThroughBatch(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRecheckFixture(t)
	const cveID = "CVE-2021-44228" // in the KEV golden catalogue, due 2021-12-24
	patch := testutil.GoldenPatch(t, "kev", cveID)
	if err := merge.Ingest(ctx, f.tdb.Store, patch, merge.SourceKEV); err != nil {
		t.Fatalf("merge.Ingest: %v", err)
	}
	dueRule := f.activeRule(t, ctx, `[{"field":"kev_due_date","operator":"gte","value":"2022-01-01T00:00:00Z"}]`)
	kevRule := f.activeRule(t, ctx, `[{"field":"in_cisa_kev","operator":"eq","value":true}]`)

	if err := f.evaluator.EvaluateBatch(ctx); err != nil {
		t.Fatalf("first EvaluateBatch: %v", err)
	}
	if n := countAlertEvents(t, f.db, dueRule.ID, cveID); n != 0 {
		t.Fatalf("due-date rule: %d events while the CVE is due 2021-12-24, want 0", n)
	}
	if n, sent := countAlertEvents(t, f.db, kevRule.ID, cveID), f.fanouts(kevRule.ID, cveID); n != 1 || sent != 1 {
		t.Fatalf("KEV rule: %d events, %d notifications, want 1 and 1", n, sent)
	}
	cursor := getCursorSince(t, f.db, "alert:batch")
	if cursor.IsZero() {
		t.Fatal("batch cursor is zero after the first run")
	}
	ageCorpus(t, ctx, f.db)

	// The correction moves the due date to 2022-01-07, merged without the
	// realtime evaluation the ingest handler would run.
	before, err := f.tdb.GetCVEChangeHashes(ctx, cveID)
	if err != nil {
		t.Fatalf("GetCVEChangeHashes: %v", err)
	}
	corrected := patch.KEVDueDate.AddDate(0, 0, 14)
	patch.KEVDueDate = &corrected
	if err := merge.Ingest(ctx, f.tdb.Store, patch, merge.SourceKEV); err != nil {
		t.Fatalf("merge.Ingest of the corrected due date: %v", err)
	}
	after, err := f.tdb.GetCVEChangeHashes(ctx, cveID)
	if err != nil {
		t.Fatalf("GetCVEChangeHashes: %v", err)
	}
	requireMatchInputsOnlyChange(t, before, after)
	// Only date_match_inputs_changed can bring the CVE into the next run.
	if modified := dateModified(t, ctx, f.db, cveID); !modified.Before(cursor.Add(-2 * time.Minute)) {
		t.Fatalf("date_modified_canonical %v is inside the batch rescan window of cursor %v", modified, cursor)
	}

	if err := f.evaluator.EvaluateBatch(ctx); err != nil {
		t.Fatalf("second EvaluateBatch: %v", err)
	}
	if n := countAlertEventsAt(t, f.db, dueRule.ID, cveID, after.Material); n != 1 {
		t.Errorf("due-date rule: %d events at the current material_hash after the batch run, want 1", n)
	}
	if n := f.fanouts(dueRule.ID, cveID); n != 1 {
		t.Errorf("due-date rule: %d notifications, want 1", n)
	}
	if n, sent := countAlertEvents(t, f.db, kevRule.ID, cveID), f.fanouts(kevRule.ID, cveID); n != 1 || sent != 1 {
		t.Errorf("KEV rule: %d events, %d notifications, want 1 and 1 (its match did not change)", n, sent)
	}
}

// TestKEVFields_SeededCorpus checks rules on the KEV fields against the KEV records
// of the seeded corpus: the ransomware rule matches exactly the five records with
// known ransomware campaign use, and kev_date_added matches the stored calendar date.
func TestKEVFields_SeededCorpus(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewCorpusDB(t)
	ev := newTestEvaluator(t, tdb)
	ctx := context.Background()
	orgID := tdb.MustCreateOrg(t, ctx, "alert evaluator").ID

	tests := []struct {
		name, conditions string
		want             []string // sorted by CVE ID text
	}{
		{
			"KEV with ransomware use",
			`[{"field":"in_cisa_kev","operator":"eq","value":true},{"field":"kev_ransomware_use","operator":"eq","value":true}]`,
			[]string{"CVE-2017-5638", "CVE-2018-7600", "CVE-2021-44228", "CVE-2024-23897", "CVE-2024-27198"},
		},
		{
			"KEV without ransomware use",
			`[{"field":"in_cisa_kev","operator":"eq","value":true},{"field":"kev_ransomware_use","operator":"eq","value":false}]`,
			[]string{"CVE-2022-46169", "CVE-2023-23752", "CVE-2025-14174", "CVE-2026-21510", "CVE-2026-3909"},
		},
		{
			"added on 2021-11-03",
			`[{"field":"kev_date_added","operator":"eq","value":"2021-11-03T00:00:00Z"}]`,
			[]string{"CVE-2017-5638", "CVE-2018-7600"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := activationMatches(t, ctx, tdb, ev, orgID, "and", tt.conditions)
			if !slices.Equal(got, tt.want) {
				t.Errorf("%s: matched %v, want %v", tt.name, got, tt.want)
			}
		})
	}
}
