// ABOUTME: Integration tests for the dry-run look-back over the seeded corpus: window counts, regex post-filters, the candidate cap.
// ABOUTME: Also covers the dry-run's org scope for watchlists under the restricted app role, its statement time limit, and when it reads its clock.
package alert_test

import (
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/scarson/cvert-ops/internal/alert"
	"github.com/scarson/cvert-ops/internal/alert/dsl"
	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/merge"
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
		// since is Tuesday 2025-04-01 and now Wednesday 2026-04-01, so the weeks run from
		// Monday 2025-03-31 to Monday 2026-03-30: 364 days apart, 53 weeks.
		wantFirst := time.Date(2025, 3, 31, 0, 0, 0, 0, time.UTC)
		wantLast := time.Date(2026, 3, 30, 0, 0, 0, 0, time.UTC)
		if weeks := lb.Counts.PerWeek; len(weeks) != 53 ||
			!weeks[0].WeekStart.Equal(wantFirst) || !weeks[len(weeks)-1].WeekStart.Equal(wantLast) {
			first, last := time.Time{}, time.Time{}
			if len(weeks) > 0 {
				first, last = weeks[0].WeekStart, weeks[len(weeks)-1].WeekStart
			}
			t.Errorf("PerWeek: %d weeks from %s to %s, want 53 from %s to %s",
				len(weeks), first, last, wantFirst, wantLast)
		}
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

// ingestScoredCVEs ingests count CVEs, CVE-<year>-<100000 + i>, through the merge
// pipeline as NVD records with a CVSS v3 score of 8.0 and the given date_published.
// Eight workers ingest them concurrently; each CVE is a separate merge.
func ingestScoredCVEs(t *testing.T, ctx context.Context, tdb *testutil.TestDB, year, count int, published time.Time) {
	t.Helper()
	next := make(chan int)
	errs := make(chan error, count)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for i := range next {
				id := fmt.Sprintf("CVE-%d-%d", year, 100000+i)
				desc := "candidate cap fixture"
				score := 8.0
				pub := published
				if err := merge.Ingest(ctx, tdb.Store, feed.CanonicalPatch{
					CVEID: id, SourceID: id, Status: "Published", DescriptionPrimary: &desc,
					CVSSv3Score: &score, DatePublished: &pub,
				}, "nvd"); err != nil {
					errs <- fmt.Errorf("merge.Ingest(%s): %w", id, err)
				}
			}
		})
	}
	for i := range count {
		next <- i
	}
	close(next)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

// capLogLine is the part of a candidate-cap warning the cap test reads.
type capLogLine struct {
	Msg    string `json:"msg"`
	RuleID string `json:"rule_id"`
	OrgID  string `json:"org_id"`
	Path   string `json:"path"`
}

// TestDryRunLookback_CandidateCap checks the look-back query fails closed on its own:
// over the cap it reports partial with no counts, and it still counts when only the
// whole-corpus query is over the cap. CVEs published after now do not count toward the
// look-back's cap. Each cap warning names the org and the query.
func TestDryRunLookback_CandidateCap(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping candidateCap test in short mode (ingests 5,002 CVEs)")
	}
	tdb := testutil.NewTestDB(t)
	var logBuf bytes.Buffer
	ev := alert.New(tdb.DB(), tdb.Store, alert.NewRuleCache(),
		slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn})), 0)
	ev.SetClock(func() time.Time { return lookbackNow })
	ctx := context.Background()
	orgID := createTestOrg(t, tdb.DB())

	// A 30-day look-back holds the 10 CVEs published a day before now. A 150-day one
	// holds those and 4,990 more: 5,000, the cap. One CVE published after now raises
	// the CVEs published since the 150-day window's start to 5,001. A 365-day look-back
	// holds 5,001 published by now.
	ingestScoredCVEs(t, ctx, tdb, 2026, 10, lookbackNow.Add(-24*time.Hour))
	ingestScoredCVEs(t, ctx, tdb, 2025, 4990, lookbackNow.Add(-100*24*time.Hour))
	ingestScoredCVEs(t, ctx, tdb, 2027, 1, lookbackNow.Add(10*24*time.Hour))
	ingestScoredCVEs(t, ctx, tdb, 2024, 1, lookbackNow.Add(-300*24*time.Hour))
	rule := mustRule(t, ctx, tdb.Store, orgID, "and", `[{"field":"cvss_v3_score","operator":"gte","value":1.0}]`, nil)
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
	result := dryRun(alert.DryRunOptions{LookbackDays: 30})
	checkWholeCorpus(result)
	if result.Lookback == nil || result.Lookback.Partial || result.Lookback.Counts == nil ||
		result.Lookback.Counts.Total != 10 {
		t.Fatalf("Lookback = %+v, want 10 matches counted", result.Lookback)
	}

	// The cap's 5,000 CVEs in the window, and one published after now: the look-back is
	// at the cap, not over it, and counts only the CVEs in the window.
	result = dryRun(alert.DryRunOptions{LookbackDays: 150})
	checkWholeCorpus(result)
	if result.Lookback == nil || result.Lookback.Partial || result.Lookback.Counts == nil ||
		result.Lookback.Counts.Total != 5000 {
		t.Fatalf("Lookback = %+v, want 5000 matches counted", result.Lookback)
	}

	// Every CVE in the window: the look-back is over the cap too, and reports no counts.
	result = dryRun(alert.DryRunOptions{LookbackDays: 365})
	checkWholeCorpus(result)
	if result.Lookback == nil {
		t.Fatal("Lookback = nil, want a partial look-back block")
	}
	wantSince := lookbackNow.Add(-365 * 24 * time.Hour)
	if !result.Lookback.Partial || result.Lookback.Counts != nil || result.Lookback.Days != 365 ||
		!result.Lookback.Since.Equal(wantSince) || result.Lookback.Basis != alert.LookbackBasis {
		t.Errorf("Lookback = %+v, want partial with no counts, days 365, since %s", *result.Lookback, wantSince)
	}
	checkWholeCorpus(dryRun(alert.DryRunOptions{}))

	// One warning per query over the cap, attributed to the rule, the org and the query.
	var paths []string
	for line := range bytes.Lines(logBuf.Bytes()) {
		var entry capLogLine
		if err := json.Unmarshal(line, &entry); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		if !strings.Contains(entry.Msg, "candidate cap") {
			continue
		}
		if entry.RuleID != rule.ID.String() || entry.OrgID != orgID.String() {
			t.Errorf("cap warning names rule %q, org %q; want %s, %s", entry.RuleID, entry.OrgID, rule.ID, orgID)
		}
		paths = append(paths, entry.Path)
	}
	if want := []string{"dry_run", "dry_run", "dry_run", "dry_run_lookback", "dry_run"}; !slices.Equal(paths, want) {
		t.Errorf("cap warnings for paths %v, want %v", paths, want)
	}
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
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	// The two listed CVEs, and a critical CVE in the look-back window that is not
	// listed: a dry-run that ignored the watchlist would count it.
	ingestTargetedCVE(t, ctx, tdb, "CVE-2017-5638", "CRITICAL", time.Date(2017, 3, 11, 0, 0, 0, 0, time.UTC))
	ingestTargetedCVE(t, ctx, tdb, "CVE-2021-44228", "CRITICAL", time.Date(2021, 12, 10, 0, 0, 0, 0, time.UTC))
	ingestTargetedCVE(t, ctx, tdb, "CVE-2025-90001", "CRITICAL", time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC))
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

	for name, compiled := range map[string]*dsl.CompiledRule{
		// The rule's SQL names the owning org; row-level security alone keeps the
		// caller's dry-run from reading the watchlist.
		"compiled for the owning org": ownerRule,
		// As the unsaved dry-run endpoint compiles it.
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
// statement timeout, set to 50 ms here, cancels it. The call runs under a 30-second
// context, so a dry-run that does not apply its timeout fails instead of hanging.
func TestDryRunRule_StatementTimeoutIsTheTimeLimit(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	orgID := createTestOrg(t, tdb.DB())
	ev := newAppRoleEvaluator(tdb)
	ev.SetDryRunTimeoutMS(50)

	lock, err := tdb.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin lock tx: %v", err)
	}
	defer lock.Rollback() //nolint:errcheck
	if _, err := lock.ExecContext(ctx, "LOCK TABLE cves IN ACCESS EXCLUSIVE MODE"); err != nil {
		t.Fatalf("lock cves: %v", err)
	}

	compiled := compileRule(t, "and", criticalOrHigh, orgID, nil)
	runCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	_, err = ev.DryRunRule(runCtx, compiled, orgID, alert.DryRunOptions{})
	if !errors.Is(err, alert.ErrDryRunTimeLimit) {
		t.Fatalf("DryRunRule: got %v, want ErrDryRunTimeLimit", err)
	}
	if !strings.HasPrefix(err.Error(), "dry-run: ") {
		t.Errorf("DryRunRule error %q, want it labelled \"dry-run: \"", err)
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "57014" {
		t.Errorf("DryRunRule: got %v, want the PostgreSQL query_canceled error kept in the chain", err)
	}
}

// TestDryRunRule_ReadsClockBeforeQueries checks a dry-run reads its clock once, before
// its first query, so the look-back window ends at the time of the request and not
// after the whole-corpus query. Another transaction holds an exclusive lock on cves,
// so the dry-run's candidate query waits; the clock must be read while it waits.
func TestDryRunRule_ReadsClockBeforeQueries(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	orgID := createTestOrg(t, tdb.DB())
	ev := newAppRoleEvaluator(tdb)

	var calls int
	var mu sync.Mutex
	clockRead := make(chan struct{})
	ev.SetClock(func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		calls++
		if calls == 1 {
			close(clockRead)
		}
		return lookbackNow
	})

	lock, err := tdb.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin lock tx: %v", err)
	}
	defer lock.Rollback() //nolint:errcheck
	if _, err := lock.ExecContext(ctx, "LOCK TABLE cves IN ACCESS EXCLUSIVE MODE"); err != nil {
		t.Fatalf("lock cves: %v", err)
	}

	type outcome struct {
		result *alert.DryRunResult
		err    error
	}
	done := make(chan outcome, 1)
	compiled := compileRule(t, "and", criticalOrHigh, orgID, nil)
	go func() {
		result, err := ev.DryRunRule(ctx, compiled, orgID, alert.DryRunOptions{LookbackDays: lookbackDays})
		done <- outcome{result, err}
	}()

	select {
	case <-clockRead:
	case out := <-done:
		t.Fatalf("DryRunRule returned (%+v, %v) without reading its clock while its query waited", out.result, out.err)
	case <-time.After(30 * time.Second):
		t.Fatal("DryRunRule did not read its clock while its query waited")
	}
	if err := lock.Rollback(); err != nil {
		t.Fatalf("release lock: %v", err)
	}

	out := <-done
	if out.err != nil || out.result == nil || out.result.Lookback == nil {
		t.Fatalf("DryRunRule: %+v, %v; want a result with a look-back block", out.result, out.err)
	}
	mu.Lock()
	defer mu.Unlock()
	if calls != 1 {
		t.Errorf("clock read %d times, want once", calls)
	}
}
