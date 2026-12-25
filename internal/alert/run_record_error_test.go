// ABOUTME: Tests that a rule run whose alert_rule_runs row cannot be written is logged.
// ABOUTME: Covers the realtime and batch paths, for the row's insert and for its completion.
package alert_test

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/alert"
	"github.com/scarson/cvert-ops/internal/store"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// runWriteFailingStore uses the real store but fails InsertAlertRuleRun with insertErr and
// UpdateAlertRuleRun with updateErr when they are set.
type runWriteFailingStore struct {
	store.AlertRuleStore
	insertErr, updateErr error
}

func (s *runWriteFailingStore) InsertAlertRuleRun(ctx context.Context, ruleID, orgID uuid.UUID, path string) (*generated.AlertRuleRun, error) {
	if s.insertErr != nil {
		return nil, s.insertErr
	}
	return s.AlertRuleStore.InsertAlertRuleRun(ctx, ruleID, orgID, path)
}

func (s *runWriteFailingStore) UpdateAlertRuleRun(ctx context.Context, id uuid.UUID, status string, candidates, matches int32, errorMsg *string) error {
	if s.updateErr != nil {
		return s.updateErr
	}
	return s.AlertRuleStore.UpdateAlertRuleRun(ctx, id, status, candidates, matches, errorMsg)
}

// TestEvaluator_RunRecordErrorIsLogged checks that a failed write of a run's row is logged
// once with its rule, path and cause, and that the evaluation still succeeds and records
// its match.
func TestEvaluator_RunRecordErrorIsLogged(t *testing.T) {
	t.Parallel()
	const cveID = "CVE-2026-50090"
	errWrite := errors.New("simulated run write failure")
	paths := map[string]func(*alert.Evaluator, context.Context) error{
		"realtime": func(ev *alert.Evaluator, ctx context.Context) error { return ev.EvaluateRealtime(ctx, cveID) },
		"batch":    (*alert.Evaluator).EvaluateBatch,
	}
	writes := map[string]struct {
		insertErr, updateErr error
		wantRuns             int // rows left in alert_rule_runs
	}{
		"insert": {insertErr: errWrite},
		"update": {updateErr: errWrite, wantRuns: 1},
	}
	for path, evaluate := range paths {
		for write, tc := range writes {
			t.Run(path+"_"+write, func(t *testing.T) {
				t.Parallel()
				tdb := testutil.NewTestDB(t)
				ctx := context.Background()
				orgID := tdb.MustCreateOrg(t, ctx, "run record").ID
				ingestCritical(t, ctx, tdb, cveID)
				rule := mustRule(t, ctx, tdb.Store, orgID, "and", criticalSeverityCondition, nil)
				activateRule(t, ctx, tdb.Store, orgID, rule.ID)

				ev, logBuf := newLoggedEvaluator(tdb, &runWriteFailingStore{
					AlertRuleStore: tdb.Store, insertErr: tc.insertErr, updateErr: tc.updateErr,
				})
				if err := evaluate(ev, ctx); err != nil {
					t.Fatalf("evaluate: %v", err)
				}
				assertOneErrorLine(t, logBuf, "record rule run", rule.ID, "path="+path, errWrite.Error())
				if n := countAlertEvents(t, tdb.DB(), rule.ID, cveID); n != 1 {
					t.Errorf("alert events = %d, want 1", n)
				}
				if n := countRuns(t, tdb.DB(), rule.ID); n != tc.wantRuns {
					t.Errorf("run rows = %d, want %d", n, tc.wantRuns)
				}
			})
		}
	}
}
