// ABOUTME: Tests which activation scan may move a rule out of 'activating' when the rule is edited during the scan.
// ABOUTME: The edits run through the rule store during the scan's first page write, so their timing is fixed.
package alert_test

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/alert"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

const (
	highScoreCVE  = "CVE-2098-7101"
	lowScoreCVE   = "CVE-2098-7102"
	matchesHigh   = `[{"field":"cvss_v3_score","operator":"gte","value":7.0}]`
	matchesLow    = `[{"field":"cvss_v3_score","operator":"lte","value":4.0}]`
	doesNotDecode = `{"not": "a condition list"}`
)

// midScanStore runs duringScan once, before the first page of events is written and after
// the page's candidates were read. An error from it fails that page write, and with it
// the scan.
type midScanStore struct {
	store.AlertRuleStore
	duringScan func() error
	ran        bool
}

func (s *midScanStore) RecordActivationAlertEvents(ctx context.Context, orgID, ruleID uuid.UUID, matches []store.AlertEventMatch) (int64, error) {
	if !s.ran {
		s.ran = true
		if err := s.duringScan(); err != nil {
			return 0, err
		}
	}
	return s.AlertRuleStore.RecordActivationAlertEvents(ctx, orgID, ruleID, matches)
}

// midScanFixture is an activating rule for high scores in a corpus of one high-scoring and
// one low-scoring CVE.
type midScanFixture struct {
	tdb    *testutil.TestDB
	orgID  uuid.UUID
	ruleID uuid.UUID
	ev     *alert.Evaluator // with no hook in its store
	disp   *mockDispatcher
}

func newMidScanFixture(t *testing.T, ctx context.Context) *midScanFixture {
	t.Helper()
	tdb := testutil.NewTestDB(t)
	orgID := tdb.MustCreateOrg(t, ctx, "alert evaluator").ID
	ingestAnalyzed(t, ctx, tdb, highScoreCVE, "high score", 9.0)
	ingestAnalyzed(t, ctx, tdb, lowScoreCVE, "low score", 3.0)
	f := &midScanFixture{tdb: tdb, orgID: orgID, disp: newMockDispatcher(t, tdb)}
	f.ruleID = newActivatingRule(t, ctx, tdb.AppStore, orgID, matchesHigh)
	f.ev = f.evaluator(tdb.AppStore)
	return f
}

func (f *midScanFixture) evaluator(st store.AlertRuleStore) *alert.Evaluator {
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	ev := alert.New(f.tdb.AppStore.DB(), st, alert.NewRuleCache(), log, 0)
	ev.SetDispatcher(f.disp)
	return ev
}

// scan runs one activation scan with duringScan run once during it.
func (f *midScanFixture) scan(t *testing.T, ctx context.Context, duringScan func() error) error {
	t.Helper()
	st := &midScanStore{AlertRuleStore: f.tdb.AppStore, duringScan: duringScan}
	err := f.evaluator(st).EvaluateActivation(ctx, f.ruleID, f.orgID)
	if !st.ran {
		t.Fatal("the scan wrote no page, so nothing ran during it")
	}
	return err
}

// edit stores one edit of the rule, as one PATCH does.
func (f *midScanFixture) edit(t *testing.T, ctx context.Context, change func(rule *store.AlertRuleRow)) {
	t.Helper()
	_, after, err := f.tdb.AppStore.UpdateAlertRule(ctx, f.orgID, f.ruleID, func(rule *store.AlertRuleRow) error {
		change(rule)
		return nil
	})
	if err != nil || after == nil {
		t.Fatalf("edit rule = %v, %v; want the edited rule", after, err)
	}
}

func (f *midScanFixture) setStatus(t *testing.T, ctx context.Context, status string) {
	t.Helper()
	f.edit(t, ctx, func(rule *store.AlertRuleRow) { rule.Status = status })
}

// redefine disables the rule, changes its definition and enables it again, which is how
// the API lets a user change the definition of an activating rule.
func (f *midScanFixture) redefine(t *testing.T, ctx context.Context, change func(rule *store.AlertRuleRow)) {
	t.Helper()
	f.setStatus(t, ctx, "disabled")
	f.edit(t, ctx, change)
	f.setStatus(t, ctx, "activating")
}

func (f *midScanFixture) assertStatus(t *testing.T, want string) {
	t.Helper()
	if got := getRuleStatus(t, f.tdb.DB(), f.ruleID); got != want {
		t.Fatalf("rule status = %q, want %q", got, want)
	}
}

func setConditions(conditions string) func(rule *store.AlertRuleRow) {
	return func(rule *store.AlertRuleRow) { rule.Conditions = json.RawMessage(conditions) }
}

// TestEvaluateActivation_RuleRedefinedDuringScan changes each part of a rule's definition
// while the rule is scanned. That scan leaves the rule activating, and the next scan, of
// the definition the rule has then, activates it.
func TestEvaluateActivation_RuleRedefinedDuringScan(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		change func(rule *store.AlertRuleRow)
	}{
		{"conditions", setConditions(matchesLow)},
		{"logic", func(rule *store.AlertRuleRow) { rule.Logic = "or" }},
		{"watchlists", func(rule *store.AlertRuleRow) { rule.WatchlistIds = []uuid.UUID{uuid.New()} }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newMidScanFixture(t, ctx)

			if err := f.scan(t, ctx, func() error {
				f.redefine(t, ctx, tt.change)
				return nil
			}); err != nil {
				t.Fatalf("scan of the former definition: %v", err)
			}
			f.assertStatus(t, "activating")

			if err := f.ev.EvaluateActivation(ctx, f.ruleID, f.orgID); err != nil {
				t.Fatalf("scan of the present definition: %v", err)
			}
			f.assertStatus(t, "active")
		})
	}
}

// TestEvaluateActivation_RedefinedRuleHasBaseline checks the events of a rule whose
// conditions changed during its first scan. The CVE that matches the present conditions has
// a suppressed event, so evaluating it again sends nothing. The event the first scan
// recorded for the former conditions stays open until its CVE is evaluated again, as an
// event of an active rule does when the rule's conditions change.
func TestEvaluateActivation_RedefinedRuleHasBaseline(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newMidScanFixture(t, ctx)
	ageCorpus(t, ctx, f.tdb.DB()) // a CVE that changed lately is evaluated again as the scan ends

	if err := f.scan(t, ctx, func() error {
		f.redefine(t, ctx, setConditions(matchesLow))
		return nil
	}); err != nil {
		t.Fatalf("first scan: %v", err)
	}
	if err := f.ev.EvaluateActivation(ctx, f.ruleID, f.orgID); err != nil {
		t.Fatalf("second scan: %v", err)
	}

	for _, cveID := range []string{highScoreCVE, lowScoreCVE} {
		if n := countAlertEvents(t, f.tdb.DB(), f.ruleID, cveID); n != 1 {
			t.Fatalf("%s: %d events after both scans, want 1", cveID, n)
		}
		assertEventOpen(t, f.tdb.DB(), f.ruleID, cveID)
		if !getSuppressDelivery(t, f.tdb.DB(), f.ruleID, cveID) {
			t.Errorf("%s: suppress_delivery = false, want true for a scan's event", cveID)
		}
	}

	for _, cveID := range []string{highScoreCVE, lowScoreCVE} {
		if err := f.ev.EvaluateRealtime(ctx, cveID); err != nil {
			t.Fatalf("EvaluateRealtime(%s): %v", cveID, err)
		}
		if n := f.disp.fanoutsFor(f.ruleID, cveID); n != 0 {
			t.Errorf("%s: %d fan-outs, want 0", cveID, n)
		}
	}
	if getMatchState(t, f.tdb.DB(), f.ruleID, highScoreCVE) {
		t.Errorf("the event for %s is open after an evaluation that does not match it", highScoreCVE)
	}
	assertEventOpen(t, f.tdb.DB(), f.ruleID, lowScoreCVE)
}

// TestEvaluateActivation_FailedScanOfFormerDefinition checks that a scan that fails, on a
// page write or because its conditions do not compile, does not mark a rule 'error' that
// was redefined during it.
func TestEvaluateActivation_FailedScanOfFormerDefinition(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("page write", func(t *testing.T) {
		t.Parallel()
		f := newMidScanFixture(t, ctx)
		errPage := errors.New("simulated page failure")
		if err := f.scan(t, ctx, func() error {
			f.redefine(t, ctx, setConditions(matchesLow))
			return errPage
		}); !errors.Is(err, errPage) {
			t.Fatalf("scan error = %v, want %v", err, errPage)
		}
		f.assertStatus(t, "activating")
	})

	t.Run("conditions that do not compile", func(t *testing.T) {
		t.Parallel()
		f := newMidScanFixture(t, ctx)
		f.edit(t, ctx, setConditions(doesNotDecode))
		st := &editAfterReadStore{AlertRuleStore: f.tdb.AppStore, afterRead: func() {
			f.redefine(t, ctx, setConditions(matchesLow))
		}}
		if err := f.evaluator(st).EvaluateActivation(ctx, f.ruleID, f.orgID); err == nil || !strings.Contains(err.Error(), "compile rule") {
			t.Fatalf("scan error = %v, want a compile error", err)
		}
		f.assertStatus(t, "activating")
	})
}

// editAfterReadStore runs afterRead once the scan has read the rule.
type editAfterReadStore struct {
	store.AlertRuleStore
	afterRead func()
}

func (s *editAfterReadStore) GetAlertRule(ctx context.Context, orgID, id uuid.UUID) (*store.AlertRuleRow, error) {
	rule, err := s.AlertRuleStore.GetAlertRule(ctx, orgID, id)
	s.afterRead()
	return rule, err
}

// TestEvaluateActivation_UncompilableRuleBecomesError checks that a rule that still has the
// conditions that did not compile is marked 'error'.
func TestEvaluateActivation_UncompilableRuleBecomesError(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newMidScanFixture(t, ctx)
	f.edit(t, ctx, setConditions(doesNotDecode))
	if err := f.ev.EvaluateActivation(ctx, f.ruleID, f.orgID); err == nil || !strings.Contains(err.Error(), "compile rule") {
		t.Fatalf("scan error = %v, want a compile error", err)
	}
	f.assertStatus(t, "error")
}

// TestEvaluateActivation_SameDefinitionDuringScan checks that a scan activates a rule whose
// definition is the one it read, whatever else changed while it ran.
func TestEvaluateActivation_SameDefinitionDuringScan(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name       string
		duringScan func(t *testing.T, ctx context.Context, f *midScanFixture)
	}{
		{"unchanged", func(*testing.T, context.Context, *midScanFixture) {}},
		{"renamed", func(t *testing.T, ctx context.Context, f *midScanFixture) {
			f.edit(t, ctx, func(rule *store.AlertRuleRow) { rule.Name = "renamed during the scan" })
		}},
		{"disabled and enabled again", func(t *testing.T, ctx context.Context, f *midScanFixture) {
			f.setStatus(t, ctx, "disabled")
			f.setStatus(t, ctx, "activating")
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newMidScanFixture(t, ctx)
			if err := f.scan(t, ctx, func() error {
				tt.duringScan(t, ctx, f)
				return nil
			}); err != nil {
				t.Fatalf("scan: %v", err)
			}
			f.assertStatus(t, "active")
			if n := countAlertEvents(t, f.tdb.DB(), f.ruleID, highScoreCVE); n != 1 {
				t.Errorf("%d events for %s, want 1", n, highScoreCVE)
			}
		})
	}
}

// TestEvaluateActivation_RuleDisabledDuringScan checks that neither a finished nor a failed
// scan changes the status of a rule disabled while it ran.
func TestEvaluateActivation_RuleDisabledDuringScan(t *testing.T) {
	t.Parallel()
	errPage := errors.New("simulated page failure")
	for _, tt := range []struct {
		name    string
		pageErr error
	}{{"finished scan", nil}, {"failed scan", errPage}} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newMidScanFixture(t, ctx)
			if err := f.scan(t, ctx, func() error {
				f.setStatus(t, ctx, "disabled")
				return tt.pageErr
			}); !errors.Is(err, tt.pageErr) {
				t.Fatalf("scan error = %v, want %v", err, tt.pageErr)
			}
			f.assertStatus(t, "disabled")
		})
	}
}

// TestEvaluateActivation_SkipsRuleNotActivating checks that a job whose rule another scan
// has already activated, or the user has disabled, does not scan the corpus.
func TestEvaluateActivation_SkipsRuleNotActivating(t *testing.T) {
	t.Parallel()
	for _, status := range []string{"active", "disabled", "draft", "error"} {
		t.Run(status, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newMidScanFixture(t, ctx)
			f.setStatus(t, ctx, status)
			if err := f.ev.EvaluateActivation(ctx, f.ruleID, f.orgID); err != nil {
				t.Fatalf("EvaluateActivation: %v", err)
			}
			f.assertStatus(t, status)
			if n := countRuns(t, f.tdb.DB(), f.ruleID); n != 0 {
				t.Errorf("%d runs recorded, want 0", n)
			}
		})
	}
}

// TestEvaluateActivation_TwoScansOfOneRule runs a scan of the rule's present definition to
// its end while a scan of its former definition is under way, as two workers would. The
// first scan's end, finished or failed, leaves the rule as the second scan set it.
func TestEvaluateActivation_TwoScansOfOneRule(t *testing.T) {
	t.Parallel()
	errPage := errors.New("simulated page failure")
	for _, tt := range []struct {
		name    string
		pageErr error
	}{{"finished scan", nil}, {"failed scan", errPage}} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newMidScanFixture(t, ctx)
			if err := f.scan(t, ctx, func() error {
				f.redefine(t, ctx, setConditions(matchesLow))
				if err := f.ev.EvaluateActivation(ctx, f.ruleID, f.orgID); err != nil {
					t.Fatalf("scan of the present definition: %v", err)
				}
				f.assertStatus(t, "active")
				return tt.pageErr
			}); !errors.Is(err, tt.pageErr) {
				t.Fatalf("scan error = %v, want %v", err, tt.pageErr)
			}
			f.assertStatus(t, "active")
			if n := countAlertEvents(t, f.tdb.DB(), f.ruleID, lowScoreCVE); n != 1 {
				t.Errorf("%d events for %s, want 1", n, lowScoreCVE)
			}
		})
	}
}
