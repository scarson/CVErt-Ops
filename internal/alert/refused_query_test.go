// ABOUTME: Integration tests for a rule whose query the database refuses when a match is judged again at its write.
// ABOUTME: The rule must go to status=error, and must not hold the cursor of a batch pass, whatever part of the pass it is in.
package alert_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// criticalOrLongSearch matches a critical CVE. Its search text is refused by a connection of
// refusingStore.
var criticalOrLongSearch = `[{"field":"severity","operator":"eq","value":"critical"},{"field":"fts_query","operator":"matches","value":"` +
	strings.Repeat("a1 ", 1000) + `"}]`

// refusingStore returns a store on tdb whose connections refuse the query of
// criticalOrLongSearch, which tdb's own connections run. An evaluator with this store selects
// the matches and is refused when the write judges them again.
func refusingStore(t *testing.T, tdb *testutil.TestDB) *store.Store {
	t.Helper()
	cfg, err := pgxpool.ParseConfig(tdb.URL)
	if err != nil {
		t.Fatalf("parse the database URL: %v", err)
	}
	cfg.ConnConfig.DefaultQueryExecMode = store.DefaultQueryExecMode
	cfg.ConnConfig.RuntimeParams["max_stack_depth"] = "100kB"
	pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
	if err != nil {
		t.Fatalf("open the pool: %v", err)
	}
	t.Cleanup(pool.Close)
	return store.New(pool)
}

// requireStoppedRule checks that the rule is in error and that the batch cursor moved without
// a held pass.
func requireStoppedRule(t *testing.T, tdb *testutil.TestDB, ruleID uuid.UUID, cursorBefore time.Time) {
	t.Helper()
	if s := getRuleStatus(t, tdb.DB(), ruleID); s != "error" {
		t.Errorf("status = %q, want error", s)
	}
	if held := getCursorHeldRuns(t, tdb.DB(), "alert:batch"); held != 0 {
		t.Errorf("held_runs = %d, want 0", held)
	}
	if since := getCursorSince(t, tdb.DB(), "alert:batch"); !since.After(cursorBefore) {
		t.Errorf("cursor = %s, want it after %s", since, cursorBefore)
	}
}

// TestRefusedQuery_WhenJudgedAgain refuses the rule's query in the transaction that writes a
// fire, a page of fires of a suspended org, or a resolution.
func TestRefusedQuery_WhenJudgedAgain(t *testing.T) {
	t.Parallel()
	const cveID = "CVE-2026-52001"
	published := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	for _, path := range []string{"batch", "realtime"} {
		for _, write := range []string{"fire", "suspended org", "resolution"} {
			t.Run(path+" "+write, func(t *testing.T) {
				t.Parallel()
				ctx := context.Background()
				tdb := testutil.NewTestDB(t)
				orgID := tdb.MustCreateOrg(t, ctx, "refused at the write").ID
				rule := mustRule(t, ctx, tdb.Store, orgID, "or", criticalOrLongSearch, nil)
				activateRule(t, ctx, tdb.Store, orgID, rule.ID)
				ingestTargetedCVE(t, ctx, tdb, cveID, "CRITICAL", published)

				var before time.Time
				wantEvents := 0
				switch write {
				case "suspended org":
					if _, err := tdb.DB().ExecContext(ctx, "UPDATE organizations SET suspended_at = now() WHERE id = $1", orgID); err != nil {
						t.Fatalf("suspend the org: %v", err)
					}
				case "resolution":
					ev, _ := newLoggedEvaluator(tdb, tdb.Store)
					if err := ev.EvaluateBatch(ctx); err != nil {
						t.Fatalf("fire: %v", err)
					}
					before, wantEvents = getCursorSince(t, tdb.DB(), "alert:batch"), 1
					ingestTargetedCVE(t, ctx, tdb, cveID, "LOW", published)
				}

				ev, _ := newLoggedEvaluator(tdb, refusingStore(t, tdb))
				var err error
				if path == "batch" {
					err = ev.EvaluateBatch(ctx)
				} else {
					err = ev.EvaluateRealtime(ctx, cveID)
				}
				if err != nil {
					t.Fatal(err)
				}
				if path == "batch" {
					requireStoppedRule(t, tdb, rule.ID, before)
				} else if s := getRuleStatus(t, tdb.DB(), rule.ID); s != "error" {
					t.Errorf("status = %q, want error", s)
				}
				if n := countRuleEvents(t, ctx, tdb, rule.ID); n != wantEvents {
					t.Errorf("%d alert events, want %d", n, wantEvents)
				}
			})
		}
	}
}

// TestRefusedQuery_AfterFailureInEarlierRunOfPass fails the rule's resolve in the first run of
// a pass, which counts it as failed, and refuses its query in the second. The pass must not
// hold the cursor for a rule that no later pass evaluates.
func TestRefusedQuery_AfterFailureInEarlierRunOfPass(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const resolving, firing = "CVE-2026-52010", "CVE-2026-52011" // in the order of the pass
	published := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	tdb := testutil.NewTestDB(t)
	orgID := tdb.MustCreateOrg(t, ctx, "refused in a later run").ID
	rule := mustRule(t, ctx, tdb.Store, orgID, "or", criticalOrLongSearch, nil)
	activateRule(t, ctx, tdb.Store, orgID, rule.ID)
	ingestTargetedCVE(t, ctx, tdb, resolving, "CRITICAL", published)
	ev, _ := newLoggedEvaluator(tdb, tdb.Store)
	if err := ev.EvaluateBatch(ctx); err != nil {
		t.Fatalf("fire: %v", err)
	}
	before := getCursorSince(t, tdb.DB(), "alert:batch")
	ingestTargetedCVE(t, ctx, tdb, resolving, "LOW", published)
	ingestTargetedCVE(t, ctx, tdb, firing, "CRITICAL", published)

	st := &resolveFailingStore{AlertRuleStore: refusingStore(t, tdb), cveID: resolving}
	st.failuresLeft.Store(1)
	ev, _ = newLoggedEvaluator(tdb, st)
	ev.SetChunkSize(1)
	ev.SetRunSlice(0)
	if !runBatchJob(t, ev, ctx) {
		t.Fatal("the pass ended in one run, want the second CVE left to another")
	}
	if s := getRuleStatus(t, tdb.DB(), rule.ID); s != "active" {
		t.Fatalf("status after the first run = %q, want active", s)
	}
	for runBatchJob(t, ev, ctx) {
	}
	requireStoppedRule(t, tdb, rule.ID, before)
}

// refusedAtTimeLimitStore ends the job at its time limit as the database refuses a write.
type refusedAtTimeLimitStore struct {
	store.AlertRuleStore
	job *endableContext
}

func (s *refusedAtTimeLimitStore) RecordAlertEvent(ctx context.Context, orgID, ruleID uuid.UUID, cveID, materialHash string, payload json.RawMessage, recheck *store.AlertRecheck) (uuid.UUID, bool, error) {
	id, suppressed, err := s.AlertRuleStore.RecordAlertEvent(ctx, orgID, ruleID, cveID, materialHash, payload, recheck)
	s.job.end(context.DeadlineExceeded)
	return id, suppressed, err
}

// TestRefusedQuery_AtJobTimeLimit refuses the query just before the job's time ends: the rule's
// status is stored all the same.
func TestRefusedQuery_AtJobTimeLimit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tdb := testutil.NewTestDB(t)
	orgID := tdb.MustCreateOrg(t, ctx, "refused at the time limit").ID
	rule := mustRule(t, ctx, tdb.Store, orgID, "or", criticalOrLongSearch, nil)
	activateRule(t, ctx, tdb.Store, orgID, rule.ID)
	ingestTargetedCVE(t, ctx, tdb, "CVE-2026-52020", "CRITICAL", time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))

	job := newEndableContext()
	ev, _ := newLoggedEvaluator(tdb, &refusedAtTimeLimitStore{AlertRuleStore: refusingStore(t, tdb), job: job})
	if err := ev.EvaluateBatch(job); err != nil {
		t.Fatal(err)
	}
	requireStoppedRule(t, tdb, rule.ID, time.Time{})
}
