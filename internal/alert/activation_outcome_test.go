// ABOUTME: Tests that an activation scan records its outcome when the job's context has ended.
// ABOUTME: Covers the run row and the rule's status, and the log of an outcome write that fails.
package alert_test

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/store"
)

// jobEndingStore ends the job's context, as the worker pool does at the job's time limit,
// after the rule was read (atRead), before the first page of events is written (atPage) or
// before the run row is completed (atRunRow).
type jobEndingStore struct {
	store.AlertRuleStore
	endJob                   context.CancelFunc
	atRead, atPage, atRunRow bool
}

func (s *jobEndingStore) GetAlertRule(ctx context.Context, orgID, id uuid.UUID) (*store.AlertRuleRow, error) {
	rule, err := s.AlertRuleStore.GetAlertRule(ctx, orgID, id)
	if s.atRead {
		s.endJob()
	}
	return rule, err
}

func (s *jobEndingStore) RecordActivationAlertEvents(ctx context.Context, orgID, ruleID uuid.UUID, matches []store.AlertEventMatch) (int64, error) {
	if s.atPage {
		s.endJob()
	}
	return s.AlertRuleStore.RecordActivationAlertEvents(ctx, orgID, ruleID, matches)
}

func (s *jobEndingStore) UpdateAlertRuleRun(ctx context.Context, id uuid.UUID, status string, candidates, matches int32, errorMsg *string) error {
	if s.atRunRow {
		s.endJob()
	}
	return s.AlertRuleStore.UpdateAlertRuleRun(ctx, id, status, candidates, matches, errorMsg)
}

// TestEvaluateActivation_RecordsOutcomeAfterJobContextEnds checks the writes that end a scan
// whose job reached its time limit: a stopped scan completes its run row as failed and
// leaves the rule activating, a finished scan activates the rule, and a rule that does not
// compile becomes 'error'.
func TestEvaluateActivation_RecordsOutcomeAfterJobContextEnds(t *testing.T) {
	t.Parallel()

	newFixture := func(t *testing.T, st *jobEndingStore) (*midScanFixture, context.Context) {
		t.Helper()
		f := newMidScanFixture(t, context.Background())
		st.AlertRuleStore = f.tdb.AppStore
		jobCtx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		st.endJob = cancel
		return f, jobCtx
	}

	t.Run("during the scan", func(t *testing.T) {
		t.Parallel()
		st := &jobEndingStore{atPage: true}
		f, jobCtx := newFixture(t, st)
		if err := f.evaluator(st).EvaluateActivation(jobCtx, f.ruleID, f.orgID); !errors.Is(err, context.Canceled) {
			t.Fatalf("scan error = %v, want %v", err, context.Canceled)
		}
		if s := getLatestRunStatus(t, f.tdb.DB(), f.ruleID); s != "error" {
			t.Errorf("run status = %q, want error", s)
		}
		f.assertStatus(t, "activating")
	})

	t.Run("after the scan", func(t *testing.T) {
		t.Parallel()
		st := &jobEndingStore{atRunRow: true}
		f, jobCtx := newFixture(t, st)
		if err := f.evaluator(st).EvaluateActivation(jobCtx, f.ruleID, f.orgID); err != nil {
			t.Fatalf("EvaluateActivation: %v", err)
		}
		if s := getLatestRunStatus(t, f.tdb.DB(), f.ruleID); s != "complete" {
			t.Errorf("run status = %q, want complete", s)
		}
		f.assertStatus(t, "active")
	})

	t.Run("conditions that do not compile", func(t *testing.T) {
		t.Parallel()
		st := &jobEndingStore{atRead: true}
		f, jobCtx := newFixture(t, st)
		f.edit(t, context.Background(), setConditions(doesNotDecode))
		if err := f.evaluator(st).EvaluateActivation(jobCtx, f.ruleID, f.orgID); err == nil {
			t.Fatal("scan of conditions that do not compile succeeded")
		}
		f.assertStatus(t, "error")
	})
}

// finishFailingStore fails the write of the rule's status that ends an activation.
type finishFailingStore struct {
	store.AlertRuleStore
	err error
}

func (s *finishFailingStore) SetAlertRuleStatusIfUnchanged(context.Context, *store.AlertRuleRow, string) (bool, error) {
	return false, s.err
}

// TestEvaluateActivation_FailedOutcomeWriteIsLogged checks an outcome write that fails for
// a reason of its own. A run row left incomplete does not keep the rule from becoming
// active. A rule whose 'error' was not stored is left activating for the next attempt.
func TestEvaluateActivation_FailedOutcomeWriteIsLogged(t *testing.T) {
	t.Parallel()
	errWrite := errors.New("simulated outcome write failure")
	ctx := context.Background()

	t.Run("run row", func(t *testing.T) {
		t.Parallel()
		f := newMidScanFixture(t, ctx)
		ev, logBuf := newLoggedEvaluator(f.tdb, &runWriteFailingStore{AlertRuleStore: f.tdb.Store, updateErr: errWrite})
		if err := ev.EvaluateActivation(ctx, f.ruleID, f.orgID); err != nil {
			t.Fatalf("EvaluateActivation: %v", err)
		}
		assertOneErrorLine(t, logBuf, "record rule run", f.ruleID, "path=activation", errWrite.Error())
		f.assertStatus(t, "active")
	})

	t.Run("status of a rule that does not compile", func(t *testing.T) {
		t.Parallel()
		f := newMidScanFixture(t, ctx)
		f.edit(t, ctx, setConditions(doesNotDecode))
		ev, logBuf := newLoggedEvaluator(f.tdb, &finishFailingStore{AlertRuleStore: f.tdb.Store, err: errWrite})
		if err := ev.EvaluateActivation(ctx, f.ruleID, f.orgID); err == nil {
			t.Fatal("scan of conditions that do not compile succeeded")
		}
		assertOneErrorLine(t, logBuf, "set uncompilable rule to error", f.ruleID, errWrite.Error())
		f.assertStatus(t, "activating")
	})
}
