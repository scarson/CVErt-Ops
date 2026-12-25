// ABOUTME: Tests that a rule edited meanwhile is not set to status 'error' for the state it had before.
// ABOUTME: Covers the sweep of activating rules with no job and the marking of a rule that does not compile.
package alert_test

import (
	"context"
	"testing"

	"github.com/scarson/cvert-ops/internal/alert"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// TestSweepZombieActivations_RuleEnabledAgainDuringSweep saves a rule the sweep has found,
// with its activation job, in a transaction that ends while the sweep waits for the rule.
// The sweep leaves the rule to its job.
func TestSweepZombieActivations_RuleEnabledAgainDuringSweep(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	tdb := testutil.NewTestDB(t)
	orgID := tdb.MustCreateOrg(t, ctx, "alert evaluator").ID
	ruleID := newActivatingRule(t, ctx, tdb.AppStore, orgID, matchesHigh)
	if _, err := tdb.DB().ExecContext(ctx, `UPDATE alert_rules SET updated_at = now() - interval '20 minutes' WHERE id = $1`, ruleID); err != nil {
		t.Fatalf("age the rule: %v", err)
	}

	tx, err := tdb.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	if _, err := tx.ExecContext(ctx, `UPDATE alert_rules SET status = 'activating', updated_at = now() WHERE id = $1`, ruleID); err != nil {
		t.Fatalf("save the rule: %v", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO job_queue (queue, lock_key, payload) VALUES ('alert_activation', $1, '{}')`, alert.ActivationLockKey(ruleID)); err != nil {
		t.Fatalf("enqueue its activation: %v", err)
	}

	ev, _ := newLoggedEvaluator(tdb, tdb.AppStore)
	var sweepErr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		sweepErr = ev.SweepZombieActivations(ctx)
	}()
	tdb.WaitForLockWait(t, ctx, "alert_rules", done)
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
	<-done
	if sweepErr != nil {
		t.Fatalf("SweepZombieActivations: %v", sweepErr)
	}
	if s := getRuleStatus(t, tdb.DB(), ruleID); s != "activating" {
		t.Errorf("rule status = %q, want activating", s)
	}
}

// editAfterListStore runs afterList once the evaluator has listed the active rules.
type editAfterListStore struct {
	store.AlertRuleStore
	afterList func()
}

func (s *editAfterListStore) ListActiveRulesForEvaluation(ctx context.Context) ([]store.ActiveRuleRow, error) {
	rules, err := s.AlertRuleStore.ListActiveRulesForEvaluation(ctx)
	s.afterList()
	return rules, err
}

func (s *editAfterListStore) ListActiveRulesForEPSS(ctx context.Context) ([]store.ActiveRuleRow, error) {
	rules, err := s.AlertRuleStore.ListActiveRulesForEPSS(ctx)
	s.afterList()
	return rules, err
}

// TestEvaluator_UncompilableRuleEditedMeanwhile lists an active rule whose conditions do not
// compile. The rule becomes 'error' if it still has them when the evaluator comes to it,
// and keeps its status if they were repaired or the rule was disabled since the listing.
func TestEvaluator_UncompilableRuleEditedMeanwhile(t *testing.T) {
	t.Parallel()
	paths := map[string]func(*alert.Evaluator, context.Context) error{
		"realtime": func(ev *alert.Evaluator, ctx context.Context) error { return ev.EvaluateRealtime(ctx, highScoreCVE) },
		"batch":    (*alert.Evaluator).EvaluateBatch,
		"epss":     (*alert.Evaluator).EvaluateEPSS,
	}
	for _, tt := range []struct {
		name string
		edit func(t *testing.T, ctx context.Context, f *midScanFixture)
		want string
	}{
		{"not edited", func(*testing.T, context.Context, *midScanFixture) {}, "error"},
		{"renamed", func(t *testing.T, ctx context.Context, f *midScanFixture) {
			f.edit(t, ctx, func(rule *store.AlertRuleRow) { rule.Name = "renamed" })
		}, "error"},
		{"repaired", func(t *testing.T, ctx context.Context, f *midScanFixture) {
			f.edit(t, ctx, setConditions(matchesHigh))
		}, "active"},
		{"disabled", func(t *testing.T, ctx context.Context, f *midScanFixture) {
			f.setStatus(t, ctx, "disabled")
		}, "disabled"},
	} {
		for path, evaluate := range paths {
			t.Run(tt.name+"_"+path, func(t *testing.T) {
				t.Parallel()
				ctx := context.Background()
				f := newMidScanFixture(t, ctx)
				if path == "epss" {
					f.tdb.ApplyEPSSScores(t, ctx, lookbackNow, map[string]float64{highScoreCVE: 0.9})
				}
				f.edit(t, ctx, func(rule *store.AlertRuleRow) {
					setConditions(doesNotDecode)(rule)
					rule.HasEpssCondition = path == "epss"
					rule.Status = "active"
				})
				ev, logBuf := newLoggedEvaluator(f.tdb, &editAfterListStore{
					AlertRuleStore: f.tdb.AppStore, afterList: func() { tt.edit(t, ctx, f) },
				})
				if err := evaluate(ev, ctx); err != nil {
					t.Fatalf("evaluate: %v", err)
				}
				assertOneErrorLine(t, logBuf, "compile rule for "+path, f.ruleID)
				f.assertStatus(t, tt.want)
			})
		}
	}
}
