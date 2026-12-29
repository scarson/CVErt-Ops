// ABOUTME: Tests of a pass of the batch and EPSS evaluators over the changed CVEs that takes several runs.
// ABOUTME: Covers the job's time limit, a cancelled job, the slice a run works for, and where the next run starts.
package alert_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/alert"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
	"github.com/scarson/cvert-ops/internal/worker"
)

// endableContext is a job's context that end finishes with the given error, as the worker
// pool's time limit does with context.DeadlineExceeded.
type endableContext struct {
	context.Context
	mu   sync.Mutex
	done chan struct{}
	err  error
}

func newEndableContext() *endableContext {
	return &endableContext{Context: context.Background(), done: make(chan struct{})}
}

func (c *endableContext) Done() <-chan struct{} { return c.done }

func (c *endableContext) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

func (c *endableContext) end(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err == nil {
		c.err = err
		close(c.done)
	}
}

// jobEndingAtRuleStore ends the job's context when a match of rule is about to be recorded,
// each time such a record is called while endWith is set.
type jobEndingAtRuleStore struct {
	store.AlertRuleStore
	rule    uuid.UUID
	job     *endableContext
	endWith error
}

func (s *jobEndingAtRuleStore) RecordAlertEvent(ctx context.Context, orgID, ruleID uuid.UUID, cveID, materialHash string, payload json.RawMessage, recheck *store.AlertRecheck) (uuid.UUID, bool, error) {
	if ruleID == s.rule && s.endWith != nil {
		s.job.end(s.endWith)
		<-ctx.Done()
	}
	return s.AlertRuleStore.RecordAlertEvent(ctx, orgID, ruleID, cveID, materialHash, payload, recheck)
}

// passFixture is a corpus of CVEs that all match n active rules, in the order the batch
// evaluator takes the rules.
type passFixture struct {
	tdb   *testutil.TestDB
	orgID uuid.UUID
	rules []uuid.UUID
}

func newPassFixture(t *testing.T, ctx context.Context, rules int, cveIDs ...string) *passFixture {
	t.Helper()
	tdb := testutil.NewTestDB(t)
	f := &passFixture{tdb: tdb, orgID: tdb.MustCreateOrg(t, ctx, "batch pass").ID}
	for _, id := range cveIDs {
		ingestAnalyzed(t, ctx, tdb, id, "batch pass", 9.0)
	}
	for range rules {
		rule := mustRule(t, ctx, tdb.Store, f.orgID, "and", highScoreCondition, nil)
		activateRule(t, ctx, tdb.Store, f.orgID, rule.ID)
		f.rules = append(f.rules, rule.ID)
	}
	slices.SortFunc(f.rules, func(a, b uuid.UUID) int { return strings.Compare(a.String(), b.String()) })
	return f
}

// runBatchJob runs one batch run and reports whether the job is to continue in another run.
func runBatchJob(t *testing.T, ev *alert.Evaluator, ctx context.Context) (continues bool) {
	t.Helper()
	err := ev.EvaluateBatch(ctx)
	if err == nil {
		return false
	}
	if err.Error() != worker.ContinueWith(nil).Error() {
		t.Fatalf("EvaluateBatch: %v", err)
	}
	return true
}

func runCount(t *testing.T, ctx context.Context, db *sql.DB, ruleID uuid.UUID, status string) int {
	t.Helper()
	var n int
	if err := db.QueryRowContext(ctx,
		`SELECT count(*) FROM alert_rule_runs WHERE rule_id = $1 AND status = $2`, ruleID, status).Scan(&n); err != nil {
		t.Fatalf("count runs: %v", err)
	}
	return n
}

// TestEvaluateBatch_JobTimeLimit ends the job's context while the second of three rules is
// evaluated. The run's outcome is stored all the same. The next run evaluates the third
// rule without repeating the first, and ends the pass: a rule was not evaluated, so the
// cursor stays and the pass counts as one held run.
func TestEvaluateBatch_JobTimeLimit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const cveID = "CVE-2026-51001"
	f := newPassFixture(t, ctx, 3, cveID)
	db := f.tdb.DB()

	job := newEndableContext()
	st := &jobEndingAtRuleStore{AlertRuleStore: f.tdb.Store, rule: f.rules[1], job: job, endWith: context.DeadlineExceeded}
	ev, logBuf := newLoggedEvaluator(f.tdb, st)

	if !runBatchJob(t, ev, job) {
		t.Fatal("the run that reached the job's time limit ended the pass")
	}
	if c, e := runCount(t, ctx, db, f.rules[0], "complete"), runCount(t, ctx, db, f.rules[1], "error"); c != 1 || e != 1 {
		t.Errorf("run rows: %d complete for the evaluated rule, %d failed for the rule cut off; want 1 and 1", c, e)
	}
	if n := countAlertEvents(t, db, f.rules[2], cveID); n != 0 {
		t.Fatalf("%d events for the third rule, want 0: the context had ended", n)
	}

	st.endWith = nil
	if runBatchJob(t, ev, ctx) {
		t.Fatal("the second run did not end the pass")
	}
	if n := countAlertEvents(t, db, f.rules[2], cveID); n != 1 {
		t.Errorf("%d events for the third rule after the second run, want 1", n)
	}
	if n := countRuns(t, db, f.rules[0]); n != 1 {
		t.Errorf("the first rule was evaluated %d times in the pass, want once", n)
	}
	if n := getCursorHeldRuns(t, db, "alert:batch"); n != 1 {
		t.Errorf("held_runs = %d, want 1", n)
	}
	if !getCursorSince(t, db, "alert:batch").IsZero() {
		t.Error("the cursor advanced past CVEs that a rule did not evaluate")
	}
	if !strings.Contains(logBuf.String(), context.DeadlineExceeded.Error()) {
		t.Errorf("the rule cut off is not logged: %q", logBuf.String())
	}

	// The next pass evaluates every rule, and moves the cursor.
	if runBatchJob(t, ev, ctx) {
		t.Fatal("the third run did not end its pass")
	}
	if n := countAlertEvents(t, db, f.rules[1], cveID); n != 1 {
		t.Errorf("%d events for the second rule after the next pass, want 1", n)
	}
	if getCursorSince(t, db, "alert:batch").IsZero() || getCursorHeldRuns(t, db, "alert:batch") != 0 {
		t.Error("the cursor did not advance after a pass in which every rule was evaluated")
	}
}

// TestEvaluateBatch_JobTimeLimitBeforeListChange: the rule after the one that used up the
// job's time has a changed list of versions, whose candidates need a read of its open events.
func TestEvaluateBatch_JobTimeLimitBeforeListChange(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newPassFixture(t, ctx, 3, "CVE-2026-51001")
	ingestVersionCVEs(t, ctx, f.tdb)
	list := watchlistOf(t, ctx, f.tdb, f.orgID, verWidget("1.0.0"))
	if _, _, err := f.tdb.UpdateAlertRule(ctx, f.orgID, f.rules[2], func(r *store.AlertRuleRow) error {
		r.WatchlistIds, r.Conditions = []uuid.UUID{list}, json.RawMessage(everyCVECondition)
		return nil
	}); err != nil {
		t.Fatalf("UpdateAlertRule: %v", err)
	}
	job := newEndableContext()
	st := &jobEndingAtRuleStore{AlertRuleStore: f.tdb.Store, rule: f.rules[1], job: job, endWith: context.DeadlineExceeded}
	ev, _ := newLoggedEvaluator(f.tdb, st)

	if !runBatchJob(t, ev, job) {
		t.Fatal("the run that reached the job's time limit ended the pass")
	}
	st.endWith = nil
	if runBatchJob(t, ev, ctx) {
		t.Fatal("the second run did not end the pass")
	}
	if n := countRuns(t, f.tdb.DB(), f.rules[0]); n != 1 {
		t.Errorf("the first rule was evaluated %d times in the pass, want once", n)
	}
	if n := countAlertEvents(t, f.tdb.DB(), f.rules[2], cveVerBelow2); n != 1 {
		t.Errorf("%d events for the third rule after the second run, want 1", n)
	}
}

// jobEndingAtOpenEventsStore ends the job's context when the open events of rule are read:
// after a successful read, or before it, which then fails.
type jobEndingAtOpenEventsStore struct {
	store.AlertRuleStore
	rule  uuid.UUID
	job   *endableContext
	after bool
}

func (s *jobEndingAtOpenEventsStore) GetOpenAlertEvents(ctx context.Context, ruleID, orgID uuid.UUID, cveIDs []string) ([]store.AlertEventMatch, error) {
	if ruleID == s.rule && !s.after {
		s.job.end(context.DeadlineExceeded)
	}
	events, err := s.AlertRuleStore.GetOpenAlertEvents(ctx, ruleID, orgID, cveIDs)
	if ruleID == s.rule && s.after {
		s.job.end(context.DeadlineExceeded)
	}
	return events, err
}

// TestEvaluateBatch_JobTimeLimitAtCandidates: the job's time ends while the candidates of the
// second rule are read. The first rule did its part, so the second is no failure and has its
// turn in the next run.
func TestEvaluateBatch_JobTimeLimitAtCandidates(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		firstItem store.CreateWatchlistItemParams
		after     bool
	}{
		"after the read":                   {verWidget("1.0.0"), true},
		"the first rule had candidates":    {verWidget("1.0.0"), false},
		"the first rule had no candidate":  {versionItem("npm", "ver-unknown", "1.0.0"), false},
		"no candidate, and after the read": {versionItem("npm", "ver-unknown", "1.0.0"), true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newPassFixture(t, ctx, 2)
			ingestVersionCVEs(t, ctx, f.tdb)
			ageCorpus(t, ctx, f.tdb.DB())
			first, _ := newLoggedEvaluator(f.tdb, f.tdb.Store)
			runBatchJob(t, first, ctx) // moves the cursor past the corpus
			for i, item := range []store.CreateWatchlistItemParams{tc.firstItem, verWidget("1.0.0")} {
				list := watchlistOf(t, ctx, f.tdb, f.orgID, item)
				if _, _, err := f.tdb.UpdateAlertRule(ctx, f.orgID, f.rules[i], func(r *store.AlertRuleRow) error {
					r.WatchlistIds, r.Conditions = []uuid.UUID{list}, json.RawMessage(everyCVECondition)
					return nil
				}); err != nil {
					t.Fatalf("UpdateAlertRule: %v", err)
				}
			}
			job := newEndableContext()
			ev, logBuf := newLoggedEvaluator(f.tdb, &jobEndingAtOpenEventsStore{AlertRuleStore: f.tdb.Store, rule: f.rules[1], job: job, after: tc.after})
			if !runBatchJob(t, ev, job) {
				t.Fatal("the run that reached the job's time limit ended the pass")
			}
			if logBuf.Len() > 0 {
				t.Errorf("the run logged a failure: %s", logBuf)
			}
			if runBatchJob(t, first, ctx) {
				t.Fatal("the second run did not end the pass")
			}
			if n := countAlertEvents(t, f.tdb.DB(), f.rules[1], cveVerBelow2); n != 1 {
				t.Errorf("%d events for the second rule after the second run, want 1", n)
			}
		})
	}
}

// TestEvaluateBatch_JobAlwaysReachesTimeLimit has one rule use up every run it is evaluated
// in. The other rules are evaluated in each pass, and the cursor advances once the limit on
// held runs is reached.
func TestEvaluateBatch_JobAlwaysReachesTimeLimit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const cveID = "CVE-2026-51002"
	f := newPassFixture(t, ctx, 3, cveID)
	db := f.tdb.DB()

	st := &jobEndingAtRuleStore{AlertRuleStore: f.tdb.Store, rule: f.rules[0], endWith: context.DeadlineExceeded}
	ev, logBuf := newLoggedEvaluator(f.tdb, st)
	run := 0
	for ; run < 100; run++ {
		st.job = newEndableContext()
		if !runBatchJob(t, ev, st.job) && !getCursorSince(t, db, "alert:batch").IsZero() {
			break
		}
	}
	if run == 100 {
		t.Fatal("the cursor did not advance in 100 runs")
	}
	for _, rule := range f.rules[1:] {
		if n := countAlertEvents(t, db, rule, cveID); n != 1 {
			t.Errorf("%d events for a rule after the one that uses up the time, want 1", n)
		}
	}
	if !strings.Contains(logBuf.String(), "did not evaluate") || !strings.Contains(logBuf.String(), f.rules[0].String()) {
		t.Errorf("the CVEs passed without evaluation are not logged with their rule: %q", logBuf.String())
	}
}

// TestEvaluateBatch_CancelledJobIsNoHeldRun cancels the job's context while a rule is
// evaluated, which says nothing about the rule: the next run evaluates it again, and no run
// counts as held.
func TestEvaluateBatch_CancelledJobIsNoHeldRun(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const cveID = "CVE-2026-51003"
	f := newPassFixture(t, ctx, 3, cveID)
	db := f.tdb.DB()

	job := newEndableContext()
	st := &jobEndingAtRuleStore{AlertRuleStore: f.tdb.Store, rule: f.rules[1], job: job, endWith: context.Canceled}
	ev, _ := newLoggedEvaluator(f.tdb, st)
	if err := ev.EvaluateBatch(job); !errors.Is(err, context.Canceled) {
		t.Fatalf("EvaluateBatch = %v, want %v", err, context.Canceled)
	}

	st.endWith = nil
	if runBatchJob(t, ev, ctx) {
		t.Fatal("the second run did not end the pass")
	}
	for i, rule := range f.rules {
		if n := countAlertEvents(t, db, rule, cveID); n != 1 {
			t.Errorf("rule %d: %d events, want 1", i, n)
		}
	}
	if n := countRuns(t, db, f.rules[0]); n != 1 {
		t.Errorf("the first rule was evaluated %d times, want once: its evaluation had ended", n)
	}
	if n := getCursorHeldRuns(t, db, "alert:batch"); n != 0 {
		t.Errorf("held_runs = %d, want 0", n)
	}
	if getCursorSince(t, db, "alert:batch").IsZero() {
		t.Error("the cursor did not advance although every rule was evaluated")
	}
}

// lastSuccessSet reports whether the scheduler sees a finished run of the batch evaluator.
func lastSuccessSet(t *testing.T, ctx context.Context, db *sql.DB) bool {
	t.Helper()
	var at sql.NullTime
	if err := db.QueryRowContext(ctx,
		`SELECT last_success_at FROM feed_sync_state WHERE feed_name = 'alert:batch'`).Scan(&at); err != nil {
		t.Fatalf("read last_success_at: %v", err)
	}
	return at.Valid
}

// TestEvaluateBatch_PassTakesSeveralRuns gives each run time for one chunk of one CVE. Each
// rule evaluates each CVE exactly once in the pass, the cursor moves to the start of the
// pass, and a change made during the pass is evaluated by the next one, also for a CVE and a
// rule that the pass had already evaluated.
func TestEvaluateBatch_PassTakesSeveralRuns(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cves := []string{"CVE-2026-51010", "CVE-2026-51011", "CVE-2026-51012"}
	f := newPassFixture(t, ctx, 2, cves...)
	db := f.tdb.DB()
	const changed = "CVE-2026-51009" // sorts before the CVEs of the pass
	ingestAnalyzed(t, ctx, f.tdb, changed, "does not match", 2.0)

	ev, _ := newLoggedEvaluator(f.tdb, f.tdb.Store)
	ev.SetChunkSize(1)
	ev.SetRunSlice(0)

	started := time.Now()
	runs := 1
	for ; runBatchJob(t, ev, ctx); runs++ {
		if runs > 20 {
			t.Fatal("the pass did not end in 20 runs")
		}
		if lastSuccessSet(t, ctx, db) {
			t.Fatal("a run that did not end the pass is recorded as the evaluator's last success")
		}
		if runs == 1 {
			if n := countAllAlertEventsForRule(t, db, f.rules[0]) + countAllAlertEventsForRule(t, db, f.rules[1]); n != 0 {
				t.Fatalf("%d events after the first run, want 0: it evaluated only %s", n, changed)
			}
		}
		if runs == 3 {
			ingestAnalyzed(t, ctx, f.tdb, changed, "matches", 9.0)
		}
	}
	if runs != 8 {
		t.Errorf("the pass took %d runs, want 8: one for each of 4 CVEs and 2 rules", runs)
	}
	for _, rule := range f.rules {
		var candidates int
		if err := db.QueryRowContext(ctx,
			`SELECT sum(candidates_evaluated) FROM alert_rule_runs WHERE rule_id = $1`, rule).Scan(&candidates); err != nil {
			t.Fatalf("read runs: %v", err)
		}
		if candidates != 4 {
			t.Errorf("a rule evaluated %d candidates in the pass, want 4", candidates)
		}
		for _, id := range cves {
			if n := countAlertEvents(t, db, rule, id); n != 1 {
				t.Errorf("%s: %d events, want 1", id, n)
			}
		}
	}
	since := getCursorSince(t, db, "alert:batch")
	if since.Before(started.Add(-time.Second)) || since.After(started.Add(time.Since(started)/2)) {
		t.Errorf("cursor = %s, want the start of the pass, %s", since, started)
	}
	if !lastSuccessSet(t, ctx, db) {
		t.Error("the finished pass is not recorded as the evaluator's last success")
	}
	if n := countAlertEvents(t, db, f.rules[0], changed); n != 0 {
		t.Fatalf("the first rule has %d events for the CVE changed after it evaluated it, want 0 before the next pass", n)
	}

	for runBatchJob(t, ev, ctx) {
	}
	for i, rule := range f.rules {
		if n := countAlertEvents(t, db, rule, changed); n != 1 {
			t.Errorf("rule %d: %d events for the CVE changed during the first pass, want 1", i, n)
		}
	}
}

// TestEvaluateBatch_FailureInEarlierRunOfPass fails one rule in the first run of a pass
// that takes several. The run that ends the pass must keep the cursor.
func TestEvaluateBatch_FailureInEarlierRunOfPass(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const cveID = "CVE-2026-51020"
	f := newPassFixture(t, ctx, 3, cveID)
	db := f.tdb.DB()

	st := &eventRecordFailingStore{AlertRuleStore: f.tdb.Store, ruleID: f.rules[0], failuresLeft: 1}
	ev, _ := newLoggedEvaluator(f.tdb, st)
	ev.SetRunSlice(0)
	for runBatchJob(t, ev, ctx) {
	}
	if n := getCursorHeldRuns(t, db, "alert:batch"); n != 1 {
		t.Errorf("held_runs = %d, want 1", n)
	}
	if !getCursorSince(t, db, "alert:batch").IsZero() {
		t.Fatal("the cursor advanced past a CVE that the failed rule did not evaluate")
	}
	for runBatchJob(t, ev, ctx) {
	}
	if n := countAlertEvents(t, db, f.rules[0], cveID); n != 1 {
		t.Errorf("%d events for the rule that failed once, want 1", n)
	}
	if getCursorSince(t, db, "alert:batch").IsZero() {
		t.Error("the cursor did not advance after a pass without a failure")
	}
}
