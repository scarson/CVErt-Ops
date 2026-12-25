// ABOUTME: Tests that the activation scan writes each page's matched events with one store call.
// ABOUTME: Covers the page write's skip of a CVE that late-binding renames after the candidate read.
package alert_test

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/alert"
	"github.com/scarson/cvert-ops/internal/merge"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// pageCountingStore counts the activation scan's writes and can run a hook before the
// first page write, after the page's candidates were read.
type pageCountingStore struct {
	store.AlertRuleStore
	beforeFirstPage func()
	once            sync.Once
	pageWrites      atomic.Int32
	eventRecords    atomic.Int32
}

func (s *pageCountingStore) RecordActivationAlertEvents(ctx context.Context, orgID, ruleID uuid.UUID, matches []store.AlertEventMatch) (int64, error) {
	if s.beforeFirstPage != nil {
		s.once.Do(s.beforeFirstPage)
	}
	s.pageWrites.Add(1)
	return s.AlertRuleStore.RecordActivationAlertEvents(ctx, orgID, ruleID, matches)
}

func (s *pageCountingStore) RecordAlertEvent(ctx context.Context, orgID, ruleID uuid.UUID, cveID, materialHash string, payload json.RawMessage, recheck *store.AlertRecheck) (uuid.UUID, bool, error) {
	s.eventRecords.Add(1)
	return s.AlertRuleStore.RecordAlertEvent(ctx, orgID, ruleID, cveID, materialHash, payload, recheck)
}

// newActivatingRule creates a rule in the 'activating' state, as the API does before it
// enqueues the activation job.
func newActivatingRule(t *testing.T, ctx context.Context, st store.AlertRuleStore, orgID uuid.UUID, conditions string) uuid.UUID {
	t.Helper()
	rule := mustRule(t, ctx, st, orgID, "and", conditions, nil)
	if err := st.SetAlertRuleStatus(ctx, orgID, rule.ID, "activating"); err != nil {
		t.Fatalf("set rule activating: %v", err)
	}
	return rule.ID
}

// TestEvaluateActivation_WritesEachPageOnce runs an activation over more than one page
// of CVEs and checks that each page with matches is written by one call, with no
// per-event records.
func TestEvaluateActivation_WritesEachPageOnce(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	orgID := tdb.MustCreateOrg(t, ctx, "alert evaluator").ID

	// Two full pages and part of a third, all matching.
	const total = 2*1000 + 5
	ingestScoredCVEs(t, ctx, tdb, 2025, total, lookbackNow)
	ageCorpus(t, ctx, tdb.DB()) // a CVE that changed lately is written again as the scan ends
	const cvssCond = `[{"field":"cvss_v3_score","operator":"gte","value":7.0}]`
	ruleID := newActivatingRule(t, ctx, tdb.Store, orgID, cvssCond)

	st := &pageCountingStore{AlertRuleStore: tdb.Store}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	ev := alert.New(tdb.DB(), st, alert.NewRuleCache(), log, 0)
	if err := ev.EvaluateActivation(ctx, ruleID, orgID); err != nil {
		t.Fatalf("EvaluateActivation: %v", err)
	}

	if n := st.pageWrites.Load(); n != 3 {
		t.Errorf("page writes = %d, want 3", n)
	}
	if n := st.eventRecords.Load(); n != 0 {
		t.Errorf("per-event records = %d, want 0", n)
	}
	var events, suppressed int
	if err := tdb.DB().QueryRowContext(ctx,
		`SELECT count(*), count(*) FILTER (WHERE suppress_delivery AND last_match_state) FROM alert_events WHERE rule_id = $1`,
		ruleID).Scan(&events, &suppressed); err != nil {
		t.Fatalf("count events: %v", err)
	}
	if events != total || suppressed != total {
		t.Errorf("events = %d (%d open and suppressed), want %d", events, suppressed, total)
	}
	if s := getRuleStatus(t, tdb.DB(), ruleID); s != "active" {
		t.Errorf("rule status = %q, want active", s)
	}
}

// TestEvaluateActivation_SkipsCVERenamedAfterCandidateRead renames a matched CVE between
// the page's candidate read and its write. No event may be recorded under the old ID,
// which no longer exists and so could never resolve.
func TestEvaluateActivation_SkipsCVERenamedAfterCandidateRead(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	const native, cve, other = "GHSA-late-activation", "CVE-2026-40101", "CVE-2026-40102"
	for _, id := range []string{native, other} {
		if err := merge.Ingest(ctx, tdb.Store, kevPatch(id, id), "osv"); err != nil {
			t.Fatalf("merge.Ingest %s: %v", id, err)
		}
	}
	orgID := tdb.MustCreateOrg(t, ctx, "alert evaluator").ID
	ruleID := newActivatingRule(t, ctx, tdb.AppStore, orgID, kevCondition)

	renamed := false
	st := &pageCountingStore{AlertRuleStore: tdb.AppStore, beforeFirstPage: func() {
		if err := merge.Ingest(ctx, tdb.Store, kevPatch(cve, native), "osv"); err != nil {
			t.Errorf("merge.Ingest (promotion): %v", err)
			return
		}
		renamed = true
	}}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	ev := alert.New(tdb.AppStore.DB(), st, alert.NewRuleCache(), log, 0)
	if err := ev.EvaluateActivation(ctx, ruleID, orgID); err != nil {
		t.Fatalf("EvaluateActivation: %v", err)
	}

	if !renamed {
		t.Fatal("the activation scan never wrote a page, so the rename did not run")
	}
	if n := countAlertEvents(t, tdb.DB(), ruleID, native); n != 0 {
		t.Errorf("%d events recorded under a renamed CVE", n)
	}
	if n := countAlertEvents(t, tdb.DB(), ruleID, other); n != 1 {
		t.Errorf("%d events for %s, which was not renamed, want 1", n, other)
	}
}

// TestEvaluateActivation_PageWriteFailureLeavesRuleActivating checks that a failed page
// write fails the run and leaves the rule 'activating', neither active with a partial
// baseline nor in 'error', and that the job's next attempt then activates it.
func TestEvaluateActivation_PageWriteFailureLeavesRuleActivating(t *testing.T) {
	t.Parallel()
	tdb := testutil.NewTestDB(t)
	ctx := context.Background()
	orgID := tdb.MustCreateOrg(t, ctx, "alert evaluator").ID
	ingestAnalyzed(t, ctx, tdb, "CVE-2099-7001", "page failure", 9.0)
	const cvssCond = `[{"field":"cvss_v3_score","operator":"gte","value":7.0}]`
	ruleID := newActivatingRule(t, ctx, tdb.Store, orgID, cvssCond)

	st := &failingPageStore{AlertRuleStore: tdb.Store}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	ev := alert.New(tdb.DB(), st, alert.NewRuleCache(), log, 0)
	err := ev.EvaluateActivation(ctx, ruleID, orgID)
	if err == nil {
		t.Fatal("EvaluateActivation succeeded although the page write failed")
	}
	if want := "simulated page failure"; !strings.Contains(err.Error(), want) {
		t.Errorf("error %q does not mention %q", err, want)
	}
	if s := getRuleStatus(t, tdb.DB(), ruleID); s != "activating" {
		t.Errorf("rule status = %q, want activating", s)
	}
	// The run counts the failed page's candidates and matches.
	if s := getLatestRunStatus(t, tdb.DB(), ruleID); s != "error" {
		t.Errorf("run status = %q, want error", s)
	}
	if candidates, matches := latestRunCounts(t, tdb.DB(), ruleID); candidates != 1 || matches != 1 {
		t.Errorf("run candidates_evaluated %d, matches_found %d; want 1 and 1", candidates, matches)
	}

	if err := alert.New(tdb.DB(), tdb.Store, alert.NewRuleCache(), log, 0).EvaluateActivation(ctx, ruleID, orgID); err != nil {
		t.Fatalf("next attempt: %v", err)
	}
	if s := getRuleStatus(t, tdb.DB(), ruleID); s != "active" {
		t.Errorf("rule status after the next attempt = %q, want active", s)
	}
	if n := countAlertEvents(t, tdb.DB(), ruleID, "CVE-2099-7001"); n != 1 {
		t.Errorf("%d events after the next attempt, want 1", n)
	}
}

// failingPageStore fails every activation page write.
type failingPageStore struct {
	store.AlertRuleStore
}

func (s *failingPageStore) RecordActivationAlertEvents(context.Context, uuid.UUID, uuid.UUID, []store.AlertEventMatch) (int64, error) {
	return 0, errors.New("simulated page failure")
}
