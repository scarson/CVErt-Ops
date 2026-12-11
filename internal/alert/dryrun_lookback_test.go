// ABOUTME: Integration tests for the dry-run look-back over the seeded corpus: window counts, regex post-filters, the candidate cap.
// ABOUTME: Also covers the dry-run's org scope for watchlists under the restricted app role, and its statement time limit.
package alert_test

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/scarson/cvert-ops/internal/alert"
	"github.com/scarson/cvert-ops/internal/alert/dsl"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// lookbackNow is the fixed clock of the look-back tests. The seeded corpus has
// critical and high CVEs published inside the 365-day window that ends here, before
// it, and after it (CVE-2026-111497, published 2026-10-22).
var lookbackNow = time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)

const lookbackDays = 365

// criticalOrHigh is a rule condition that matches by severity alone.
const criticalOrHigh = `[{"field":"severity","operator":"in","value":["critical","high"]}]`

// corpusRow is a cves row as the tests read it directly, apart from the evaluator.
type corpusRow struct {
	cveID       string
	published   sql.NullTime
	severity    sql.NullString
	kev         bool
	description string
}

// criticalOrHighRows reads the critical and high CVEs that are not rejected or
// withdrawn: the CVEs criticalOrHigh matches.
func criticalOrHighRows(t *testing.T, db *sql.DB) []corpusRow {
	t.Helper()
	rows, err := db.QueryContext(context.Background(), `
		SELECT cve_id, date_published, severity, in_cisa_kev, COALESCE(description_primary, '')
		FROM cves
		WHERE lower(severity) IN ('critical', 'high')
		  AND COALESCE(lower(status), '') NOT IN ('rejected', 'withdrawn')`)
	if err != nil {
		t.Fatalf("read critical and high CVEs: %v", err)
	}
	defer rows.Close() //nolint:errcheck
	var got []corpusRow
	for rows.Next() {
		var r corpusRow
		if err := rows.Scan(&r.cveID, &r.published, &r.severity, &r.kev, &r.description); err != nil {
			t.Fatalf("scan CVE row: %v", err)
		}
		got = append(got, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate CVE rows: %v", err)
	}
	return got
}

// windowSplit divides rows into those published in [since, now] and those outside it.
func windowSplit(rows []corpusRow, since, now time.Time) (in, out []corpusRow) {
	for _, r := range rows {
		if r.published.Valid && !r.published.Time.Before(since) && !r.published.Time.After(now) {
			in = append(in, r)
		} else {
			out = append(out, r)
		}
	}
	return in, out
}

// checkLookbackCounts compares counts with the totals, severity buckets, KEV count
// and samples of the rows in the window.
func checkLookbackCounts(t *testing.T, counts *alert.LookbackCounts, inWindow []corpusRow) {
	t.Helper()
	if counts == nil {
		t.Fatal("Lookback.Counts = nil, want counts")
	}
	var wantSeverity alert.SeverityCounts
	wantKEV := 0
	for _, r := range inWindow {
		switch strings.ToLower(r.severity.String) {
		case "critical":
			wantSeverity.Critical++
		case "high":
			wantSeverity.High++
		default:
			t.Fatalf("%s: severity %q is neither critical nor high", r.cveID, r.severity.String)
		}
		if r.kev {
			wantKEV++
		}
	}
	newestFirst := slices.Clone(inWindow)
	slices.SortFunc(newestFirst, func(a, b corpusRow) int {
		if c := b.published.Time.Compare(a.published.Time); c != 0 {
			return c
		}
		return cmp.Compare(b.cveID, a.cveID)
	})
	wantSamples := []string{}
	for _, r := range newestFirst[:min(len(newestFirst), 10)] {
		wantSamples = append(wantSamples, r.cveID)
	}

	if counts.Total != len(inWindow) {
		t.Errorf("Total = %d, want %d", counts.Total, len(inWindow))
	}
	if counts.BySeverity != wantSeverity {
		t.Errorf("BySeverity = %+v, want %+v", counts.BySeverity, wantSeverity)
	}
	if counts.InCISAKEV != wantKEV {
		t.Errorf("InCISAKEV = %d, want %d", counts.InCISAKEV, wantKEV)
	}
	if !slices.Equal(counts.Samples, wantSamples) {
		t.Errorf("Samples = %v, want %v", counts.Samples, wantSamples)
	}
	weekTotal := 0
	for _, w := range counts.PerWeek {
		weekTotal += w.Count
	}
	if weekTotal != len(inWindow) {
		t.Errorf("PerWeek counts sum to %d, want %d", weekTotal, len(inWindow))
	}
}

func TestDryRunLookback_SeededCorpus(t *testing.T) {
	// Not parallel: the NVD golden fixtures set an environment variable.
	tdb := testutil.NewTestDB(t)
	testutil.SeedCorpus(t, tdb)
	ev := newTestEvaluator(t, tdb)
	ev.SetClock(func() time.Time { return lookbackNow })
	ctx := context.Background()
	orgID := createTestOrg(t, tdb.DB())

	since := lookbackNow.Add(-lookbackDays * 24 * time.Hour)
	matching := criticalOrHighRows(t, tdb.DB())
	inWindow, outside := windowSplit(matching, since, lookbackNow)
	// The window must exclude matches on both sides, or the test would not show it is applied.
	var before, after int
	for _, r := range outside {
		if r.published.Valid && r.published.Time.Before(since) {
			before++
		}
		if r.published.Valid && r.published.Time.After(lookbackNow) {
			after++
		}
	}
	if len(inWindow) == 0 || before == 0 || after == 0 {
		t.Fatalf("seeded corpus: %d critical/high CVEs in the window, %d before it, %d after it; want each > 0",
			len(inWindow), before, after)
	}

	t.Run("counts the matches published in the window", func(t *testing.T) {
		rule := mustRule(t, ctx, tdb.Store, orgID, "and", criticalOrHigh, nil)
		result, err := ev.DryRun(ctx, rule.ID, orgID, alert.DryRunOptions{LookbackDays: lookbackDays})
		if err != nil || result == nil {
			t.Fatalf("DryRun: %+v, %v", result, err)
		}
		if result.Partial || result.MatchCount != len(matching) {
			t.Errorf("whole corpus: partial %v, %d matches, want %d", result.Partial, result.MatchCount, len(matching))
		}
		lb := result.Lookback
		if lb == nil {
			t.Fatal("Lookback = nil, want a look-back block")
		}
		if lb.Days != lookbackDays || !lb.Since.Equal(since) || lb.Basis != alert.LookbackBasis || lb.Partial {
			t.Errorf("Lookback = days %d, since %s, basis %q, partial %v; want %d, %s, %q, false",
				lb.Days, lb.Since, lb.Basis, lb.Partial, lookbackDays, since, alert.LookbackBasis)
		}
		checkLookbackCounts(t, lb.Counts, inWindow)
		if n := countAllAlertEventsForRule(t, tdb.DB(), rule.ID); n != 0 {
			t.Errorf("DryRun wrote %d alert_events, want 0", n)
		}
	})

	t.Run("the look-back leaves the whole-corpus part unchanged", func(t *testing.T) {
		rule := mustRule(t, ctx, tdb.Store, orgID, "and", criticalOrHigh, nil)
		with, err := ev.DryRun(ctx, rule.ID, orgID, alert.DryRunOptions{LookbackDays: lookbackDays})
		if err != nil || with == nil {
			t.Fatalf("DryRun with a look-back: %+v, %v", with, err)
		}
		without, err := ev.DryRun(ctx, rule.ID, orgID, alert.DryRunOptions{})
		if err != nil || without == nil {
			t.Fatalf("DryRun without a look-back: %+v, %v", without, err)
		}
		if without.Lookback != nil {
			t.Errorf("Lookback = %+v with no look-back requested, want nil", without.Lookback)
		}
		if with.MatchCount != without.MatchCount || with.CandidatesEvaluated != without.CandidatesEvaluated ||
			with.Partial != without.Partial || !slices.Equal(with.SampleCVEs, without.SampleCVEs) {
			t.Errorf("whole corpus with a look-back %+v, without %+v; want the same", *with, *without)
		}
		if len(without.SampleCVEs) == 0 {
			t.Error("SampleCVEs is empty; want the rule's matches")
		}
	})

	t.Run("regex post-filters exclude rows from the counts", func(t *testing.T) {
		// Severity selects the candidates; the regex keeps the Chrome CVEs.
		const chromeConds = `[
			{"field":"severity","operator":"in","value":["critical","high"]},
			{"field":"description_primary","operator":"regex","value":"google chrome"}
		]`
		var chrome, rejectedByRegex []corpusRow
		for _, r := range inWindow {
			if strings.Contains(strings.ToLower(r.description), "google chrome") {
				chrome = append(chrome, r)
			} else {
				rejectedByRegex = append(rejectedByRegex, r)
			}
		}
		if len(chrome) == 0 || len(rejectedByRegex) == 0 {
			t.Fatalf("seeded corpus: %d Chrome and %d other critical/high CVEs in the window; want each > 0",
				len(chrome), len(rejectedByRegex))
		}

		rule := mustRule(t, ctx, tdb.Store, orgID, "and", chromeConds, nil)
		result, err := ev.DryRun(ctx, rule.ID, orgID, alert.DryRunOptions{LookbackDays: lookbackDays})
		if err != nil || result == nil || result.Lookback == nil {
			t.Fatalf("DryRun: %+v, %v", result, err)
		}
		checkLookbackCounts(t, result.Lookback.Counts, chrome)
	})
}

// TestDryRunLookback_CandidateCap checks the look-back query fails closed on its own:
// over the cap it reports partial with no counts, and it still counts when only the
// whole-corpus query is over the cap.
func TestDryRunLookback_CandidateCap(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping candidateCap test in short mode (inserts 5100 rows)")
	}
	tdb := testutil.NewTestDB(t)
	ev := newTestEvaluator(t, tdb)
	ev.SetClock(func() time.Time { return lookbackNow })
	ctx := context.Background()
	orgID := createTestOrg(t, tdb.DB())

	// 5,100 CVEs with no date_published, which the look-back never counts.
	bulkInsertCVEs(t, tdb.DB(), "CVE-LBCAP", 5100, 8.0)
	rule := mustRule(t, ctx, tdb.Store, orgID, "and", `[{"field":"cvss_v3_score","operator":"gte","value":1.0}]`, nil)
	setPublished := func(pattern string) {
		t.Helper()
		if _, err := tdb.DB().ExecContext(ctx,
			`UPDATE cves SET date_published = $2 WHERE cve_id LIKE $1`,
			pattern, lookbackNow.Add(-24*time.Hour)); err != nil {
			t.Fatalf("set date_published: %v", err)
		}
	}
	dryRun := func(opts alert.DryRunOptions) *alert.DryRunResult {
		t.Helper()
		result, err := ev.DryRun(ctx, rule.ID, orgID, opts)
		if err != nil || result == nil {
			t.Fatalf("DryRun(%+v): %+v, %v", opts, result, err)
		}
		return result
	}
	wantWholeCorpus := alert.DryRunResult{Partial: true, CandidatesEvaluated: 5001}
	checkWholeCorpus := func(got *alert.DryRunResult) {
		t.Helper()
		whole := *got
		whole.Lookback = nil
		if whole.Partial != wantWholeCorpus.Partial || whole.CandidatesEvaluated != wantWholeCorpus.CandidatesEvaluated ||
			whole.MatchCount != 0 || len(whole.SampleCVEs) != 0 {
			t.Errorf("whole corpus = %+v, want %+v", whole, wantWholeCorpus)
		}
	}

	// Ten CVEs in the window: the whole corpus is over the cap, the look-back is not.
	setPublished("CVE-LBCAP-00000_")
	result := dryRun(alert.DryRunOptions{LookbackDays: 30})
	checkWholeCorpus(result)
	if result.Lookback == nil || result.Lookback.Partial || result.Lookback.Counts == nil ||
		result.Lookback.Counts.Total != 10 {
		t.Fatalf("Lookback = %+v, want 10 matches counted", result.Lookback)
	}

	// Every CVE in the window: the look-back is over the cap too, and reports no counts.
	setPublished("CVE-LBCAP-%")
	result = dryRun(alert.DryRunOptions{LookbackDays: 30})
	checkWholeCorpus(result)
	if result.Lookback == nil {
		t.Fatal("Lookback = nil, want a partial look-back block")
	}
	wantSince := lookbackNow.Add(-30 * 24 * time.Hour)
	if !result.Lookback.Partial || result.Lookback.Counts != nil || result.Lookback.Days != 30 ||
		!result.Lookback.Since.Equal(wantSince) || result.Lookback.Basis != alert.LookbackBasis {
		t.Errorf("Lookback = %+v, want partial with no counts, days 30, since %s", *result.Lookback, wantSince)
	}
	checkWholeCorpus(dryRun(alert.DryRunOptions{}))
}

// newAppRoleEvaluator returns an Evaluator connected as the restricted application
// role, which row-level security applies to.
func newAppRoleEvaluator(tdb *testutil.TestDB) *alert.Evaluator {
	return alert.New(tdb.AppStore.DB(), tdb.AppStore, alert.NewRuleCache(),
		slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})), 0)
}

// compileRule parses and compiles a rule as the API does for an unsaved rule: with no
// rule ID.
func compileRule(t *testing.T, logic, conditions string, orgID uuid.UUID, watchlistIDs []uuid.UUID) *dsl.CompiledRule {
	t.Helper()
	rule, err := dsl.Parse([]byte(`{"logic":"` + logic + `","conditions":` + conditions + `}`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	compiled, err := dsl.Compile(rule, uuid.Nil, 1, orgID, watchlistIDs)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	return compiled
}

// TestDryRunRule_OtherOrgWatchlistMatchesNothing checks a dry-run, run as the
// application role, reads watchlist items of the caller's org only: a rule bound to
// another org's watchlist matches nothing through it, whichever org it was compiled
// for, while the owning org's dry-run of the same rule matches the listed CVEs.
func TestDryRunRule_OtherOrgWatchlistMatchesNothing(t *testing.T) {
	// Not parallel: the NVD golden fixtures set an environment variable.
	tdb := testutil.NewTestDB(t)
	testutil.SeedCorpus(t, tdb)
	ctx := context.Background()
	ownerOrg := createTestOrg(t, tdb.DB())
	callerOrg := createTestOrg(t, tdb.DB())

	listed := []string{"CVE-2017-5638", "CVE-2021-44228"}
	wl, err := tdb.CreateWatchlist(ctx, ownerOrg, uuid.NullUUID{}, "owner list", sql.NullString{})
	if err != nil {
		t.Fatalf("CreateWatchlist: %v", err)
	}
	var items []store.CreateWatchlistItemParams
	for _, id := range listed {
		items = append(items, store.CreateWatchlistItemParams{ItemType: "cve", CveID: &id})
	}
	if _, err := tdb.ReplaceWatchlistItems(ctx, ownerOrg, wl.ID, items); err != nil {
		t.Fatalf("ReplaceWatchlistItems: %v", err)
	}

	ev := newAppRoleEvaluator(tdb)
	opts := alert.DryRunOptions{LookbackDays: 10 * 365}
	ev.SetClock(func() time.Time { return lookbackNow })
	run := func(compiled *dsl.CompiledRule, orgID uuid.UUID) *alert.DryRunResult {
		t.Helper()
		result, err := ev.DryRunRule(ctx, compiled, orgID, opts)
		if err != nil || result == nil {
			t.Fatalf("DryRunRule: %+v, %v", result, err)
		}
		return result
	}

	ownerRule := compileRule(t, "and", criticalOrHigh, ownerOrg, []uuid.UUID{wl.ID})
	owned := run(ownerRule, ownerOrg)
	got := slices.Sorted(slices.Values(owned.SampleCVEs))
	if owned.MatchCount != len(listed) || !slices.Equal(got, listed) {
		t.Fatalf("owning org: %d matches %v, want %v", owned.MatchCount, got, listed)
	}
	if owned.Lookback == nil || owned.Lookback.Counts == nil || owned.Lookback.Counts.Total != len(listed) {
		t.Fatalf("owning org: Lookback = %+v, want %d matches counted", owned.Lookback, len(listed))
	}

	// Compiled for the owning org, the rule's SQL names that org; row-level security
	// alone keeps the caller's dry-run from reading the watchlist.
	// Compiled for the caller's org, as the unsaved dry-run endpoint compiles it.
	for name, compiled := range map[string]*dsl.CompiledRule{
		"compiled for the owning org":   ownerRule,
		"compiled for the caller's org": compileRule(t, "and", criticalOrHigh, callerOrg, []uuid.UUID{wl.ID}),
	} {
		t.Run(name, func(t *testing.T) {
			result := run(compiled, callerOrg)
			if result.MatchCount != 0 || len(result.SampleCVEs) != 0 {
				t.Errorf("caller's org: %d matches %v, want none", result.MatchCount, result.SampleCVEs)
			}
			if result.Lookback == nil || result.Lookback.Counts == nil || result.Lookback.Counts.Total != 0 {
				t.Errorf("caller's org: Lookback = %+v, want 0 matches counted", result.Lookback)
			}
		})
	}
}

// TestDryRunRule_RefusesNegativeLookback checks a negative look-back is an error, not
// an empty look-back block.
func TestDryRunRule_RefusesNegativeLookback(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	orgID := createTestOrg(t, tdb.DB())
	ev := newAppRoleEvaluator(tdb)

	compiled := compileRule(t, "and", criticalOrHigh, orgID, nil)
	result, err := ev.DryRunRule(ctx, compiled, orgID, alert.DryRunOptions{LookbackDays: -1})
	if err == nil {
		t.Fatalf("DryRunRule with LookbackDays -1: %+v, want an error", result)
	}
}

// TestDryRunRule_StatementTimeoutIsTheTimeLimit checks a dry-run query that runs past
// the dry-run's statement timeout returns ErrDryRunTimeLimit. Another transaction
// holds an exclusive lock on cves, so the dry-run's candidate query waits until the
// 10-second statement timeout cancels it.
func TestDryRunRule_StatementTimeoutIsTheTimeLimit(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	orgID := createTestOrg(t, tdb.DB())
	ev := newAppRoleEvaluator(tdb)

	lock, err := tdb.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin lock tx: %v", err)
	}
	defer lock.Rollback() //nolint:errcheck
	if _, err := lock.ExecContext(ctx, "LOCK TABLE cves IN ACCESS EXCLUSIVE MODE"); err != nil {
		t.Fatalf("lock cves: %v", err)
	}

	compiled := compileRule(t, "and", criticalOrHigh, orgID, nil)
	_, err = ev.DryRunRule(ctx, compiled, orgID, alert.DryRunOptions{})
	if !errors.Is(err, alert.ErrDryRunTimeLimit) {
		t.Fatalf("DryRunRule: got %v, want ErrDryRunTimeLimit", err)
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "57014" {
		t.Errorf("DryRunRule: got %v, want the PostgreSQL query_canceled error kept in the chain", err)
	}
}
