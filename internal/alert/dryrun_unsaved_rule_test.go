// ABOUTME: Integration test for the dry-run of an unsaved rule: a compiled rule with no rule ID.
// ABOUTME: Checks it returns the rule's matches and writes no alert_events or alert_rule_runs rows.
package alert_test

import (
	"context"
	"database/sql"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/alert"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// countRows returns the number of rows in table, which the caller names as a constant.
func countRows(t *testing.T, db *sql.DB, table string) int {
	t.Helper()
	var n int
	//nolint:gosec // G202: table is a constant from the test, never input.
	if err := db.QueryRowContext(context.Background(), "SELECT COUNT(*) FROM "+table).Scan(&n); err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	return n
}

func TestDryRunRule_UnsavedRuleWritesNoAlertEvents(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	// The look-back window is the 365 days before lookbackNow: from 2025-04-01. One
	// match falls inside it and one before it, so the whole-corpus count (2) and the
	// look-back count (1) differ; the low CVE in the window matches neither.
	const (
		cveInWindow     = "CVE-2025-90011"
		cveBeforeWindow = "CVE-2025-90012"
		cveLow          = "CVE-2025-90013"
	)
	ingestTargetedCVE(t, ctx, tdb, cveInWindow, "CRITICAL", time.Date(2025, 10, 1, 0, 0, 0, 0, time.UTC))
	ingestTargetedCVE(t, ctx, tdb, cveBeforeWindow, "HIGH", time.Date(2025, 3, 1, 0, 0, 0, 0, time.UTC))
	ingestTargetedCVE(t, ctx, tdb, cveLow, "LOW", time.Date(2025, 12, 1, 0, 0, 0, 0, time.UTC))
	ev := newTestEvaluator(t, tdb)
	ev.SetClock(func() time.Time { return lookbackNow })
	orgID := tdb.MustCreateOrg(t, ctx, "alert evaluator").ID

	// A saved rule's activation writes events first, so the counts start above zero.
	activated := activationMatches(t, ctx, tdb, ev, orgID, "and", criticalOrHigh)
	if len(activated) == 0 {
		t.Fatal("activation of the saved rule matched nothing; want critical and high CVEs")
	}
	if want := []string{cveInWindow, cveBeforeWindow}; !slices.Equal(activated, want) { // sorted by CVE ID text
		t.Fatalf("activation of the saved rule matched %v, want %v", activated, want)
	}

	compiled := compileRule(t, "and", criticalOrHigh, orgID, nil)
	if compiled.RuleID != uuid.Nil {
		t.Fatalf("compiled RuleID = %s, want uuid.Nil for an unsaved rule", compiled.RuleID)
	}
	for _, opts := range []alert.DryRunOptions{{}, {LookbackDays: lookbackDays}} {
		eventsBefore := countRows(t, tdb.DB(), "alert_events")
		runsBefore := countRows(t, tdb.DB(), "alert_rule_runs")

		result, err := ev.DryRunRule(ctx, compiled, orgID, opts)
		if err != nil || result == nil {
			t.Fatalf("DryRunRule(%+v): %+v, %v", opts, result, err)
		}
		if result.Partial || result.MatchCount != len(activated) || len(result.SampleCVEs) == 0 {
			t.Errorf("DryRunRule(%+v): partial %v, %d matches, samples %v; want %d matches",
				opts, result.Partial, result.MatchCount, result.SampleCVEs, len(activated))
		}
		if opts.LookbackDays > 0 && (result.Lookback == nil || result.Lookback.Counts == nil || result.Lookback.Counts.Total == 0) {
			t.Errorf("DryRunRule(%+v): Lookback = %+v, want matches counted", opts, result.Lookback)
		} else if opts.LookbackDays > 0 && result.Lookback.Counts.Total != 1 {
			t.Errorf("DryRunRule(%+v): look-back counted %d matches, want 1 (only %s matches in the window)",
				opts, result.Lookback.Counts.Total, cveInWindow)
		}

		if got := countRows(t, tdb.DB(), "alert_events"); got != eventsBefore {
			t.Errorf("DryRunRule(%+v): alert_events went from %d to %d rows, want no change", opts, eventsBefore, got)
		}
		if got := countRows(t, tdb.DB(), "alert_rule_runs"); got != runsBefore {
			t.Errorf("DryRunRule(%+v): alert_rule_runs went from %d to %d rows, want no change", opts, runsBefore, got)
		}
	}
}
