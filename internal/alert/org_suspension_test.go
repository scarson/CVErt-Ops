// ABOUTME: Tests that alert evaluation keeps evaluating a suspended org's rules on the realtime, batch
// ABOUTME: and EPSS paths but records fires with delivery suppressed and fans nothing out, until unsuspend.
package alert_test

import (
	"context"
	"database/sql"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/testutil"
)

// setSuspended sets or clears organizations.suspended_at for orgID.
func setSuspended(t *testing.T, db *sql.DB, orgID uuid.UUID, suspended bool) {
	t.Helper()
	query := `UPDATE organizations SET suspended_at = now() WHERE id = $1`
	if !suspended {
		query = `UPDATE organizations SET suspended_at = NULL WHERE id = $1`
	}
	if _, err := db.ExecContext(context.Background(), query, orgID); err != nil {
		t.Fatalf("set suspended=%v: %v", suspended, err)
	}
}

// fanoutKey identifies a fan-out by rule and CVE.
type fanoutKey struct {
	ruleID uuid.UUID
	cveID  string
}

// fanoutRecorder counts Fanout and FanoutResolution calls by rule and CVE.
type fanoutRecorder struct {
	mu          sync.Mutex
	fires       map[fanoutKey]int
	resolutions map[fanoutKey]int
}

func newFanoutRecorder() *fanoutRecorder {
	return &fanoutRecorder{fires: map[fanoutKey]int{}, resolutions: map[fanoutKey]int{}}
}

func (r *fanoutRecorder) Fanout(_ context.Context, _, ruleID uuid.UUID, cveID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.fires[fanoutKey{ruleID, cveID}]++
	return nil
}

func (r *fanoutRecorder) FanoutResolution(_ context.Context, _, ruleID uuid.UUID, cveID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.resolutions[fanoutKey{ruleID, cveID}]++
	return nil
}

func (r *fanoutRecorder) counts(ruleID uuid.UUID, cveID string) (fires, resolutions int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.fires[fanoutKey{ruleID, cveID}], r.resolutions[fanoutKey{ruleID, cveID}]
}

func TestEvaluation_SuspendedOrgRecordsSuppressedEvents(t *testing.T) {
	tdb := testutil.NewTestDB(t)
	ev := newTestEvaluator(t, tdb)
	rec := newFanoutRecorder()
	ev.SetDispatcher(rec)
	ctx := context.Background()
	suspendedOrg := createTestOrg(t, tdb.DB())
	activeOrg := createTestOrg(t, tdb.DB())

	const cvssCondition = `[{"field":"cvss_v3_score","operator":"gte","value":7.0}]`
	const epssCondition = `[{"field":"epss_score","operator":"gte","value":0.9}]`

	// assertSuppressed fails unless the suspended org's rule recorded one open, suppressed
	// event for cveID and fanned nothing out, and the active org's rule recorded one
	// unsuppressed event and fanned it out.
	assertSuppressed := func(t *testing.T, cveID string, suspendedRule, activeRule uuid.UUID) {
		t.Helper()
		if n := countAlertEvents(t, tdb.DB(), suspendedRule, cveID); n != 1 {
			t.Fatalf("suspended org's rule: want 1 event, got %d", n)
		}
		if !getSuppressDelivery(t, tdb.DB(), suspendedRule, cveID) {
			t.Errorf("suspended org's event: suppress_delivery = false, want true")
		}
		if fires, _ := rec.counts(suspendedRule, cveID); fires != 0 {
			t.Errorf("suspended org's rule: %d fan-outs, want 0", fires)
		}
		if n := countAlertEvents(t, tdb.DB(), activeRule, cveID); n != 1 {
			t.Fatalf("active org's rule: want 1 event, got %d", n)
		}
		if getSuppressDelivery(t, tdb.DB(), activeRule, cveID) {
			t.Errorf("active org's event: suppress_delivery = true, want false")
		}
		if fires, _ := rec.counts(activeRule, cveID); fires != 1 {
			t.Errorf("active org's rule: %d fan-outs, want 1", fires)
		}
	}

	t.Run("Realtime", func(t *testing.T) {
		setSuspended(t, tdb.DB(), suspendedOrg, true)
		cveID := "CVE-SUSP-RT-001"
		score := 9.0
		insertCVE(t, tdb.DB(), cveID, "Analyzed", "suspension realtime", &score, "susp-rt-1")
		suspendedRule := mustRule(t, ctx, tdb.Store, suspendedOrg, "and", cvssCondition, nil)
		activateRule(t, ctx, tdb.Store, suspendedOrg, suspendedRule.ID)
		activeRule := mustRule(t, ctx, tdb.Store, activeOrg, "and", cvssCondition, nil)
		activateRule(t, ctx, tdb.Store, activeOrg, activeRule.ID)

		if err := ev.EvaluateRealtime(ctx, cveID); err != nil {
			t.Fatalf("EvaluateRealtime: %v", err)
		}
		assertSuppressed(t, cveID, suspendedRule.ID, activeRule.ID)
	})

	t.Run("Batch", func(t *testing.T) {
		setSuspended(t, tdb.DB(), suspendedOrg, true)
		cveID := "CVE-SUSP-BATCH-001"
		score := 9.0
		insertCVE(t, tdb.DB(), cveID, "Analyzed", "suspension batch", &score, "susp-batch-1")
		suspendedRule := mustRule(t, ctx, tdb.Store, suspendedOrg, "and", cvssCondition, nil)
		activateRule(t, ctx, tdb.Store, suspendedOrg, suspendedRule.ID)
		activeRule := mustRule(t, ctx, tdb.Store, activeOrg, "and", cvssCondition, nil)
		activateRule(t, ctx, tdb.Store, activeOrg, activeRule.ID)

		if err := ev.EvaluateBatch(ctx); err != nil {
			t.Fatalf("EvaluateBatch: %v", err)
		}
		assertSuppressed(t, cveID, suspendedRule.ID, activeRule.ID)
	})

	t.Run("EPSS", func(t *testing.T) {
		setSuspended(t, tdb.DB(), suspendedOrg, true)
		cveID := "CVE-SUSP-EPSS-001"
		score := 5.0
		epss := 0.95
		insertCVEWithEPSS(t, tdb.DB(), cveID, "Analyzed", "suspension epss", &score, &epss, "susp-epss-1")
		suspendedRule := mustEPSSRule(t, ctx, tdb.Store, suspendedOrg, "and", epssCondition, true)
		activateRule(t, ctx, tdb.Store, suspendedOrg, suspendedRule.ID)
		activeRule := mustEPSSRule(t, ctx, tdb.Store, activeOrg, "and", epssCondition, true)
		activateRule(t, ctx, tdb.Store, activeOrg, activeRule.ID)

		if err := ev.EvaluateEPSS(ctx); err != nil {
			t.Fatalf("EvaluateEPSS: %v", err)
		}
		assertSuppressed(t, cveID, suspendedRule.ID, activeRule.ID)
	})

	t.Run("ResolutionDuringSuspensionSendsNothing", func(t *testing.T) {
		setSuspended(t, tdb.DB(), suspendedOrg, false)
		cveID := "CVE-SUSP-RES-001"
		score := 9.0
		insertCVE(t, tdb.DB(), cveID, "Analyzed", "suspension resolution", &score, "susp-res-1")
		rule := mustRule(t, ctx, tdb.Store, suspendedOrg, "and", cvssCondition, nil)
		activateRule(t, ctx, tdb.Store, suspendedOrg, rule.ID)
		if err := ev.EvaluateRealtime(ctx, cveID); err != nil {
			t.Fatalf("EvaluateRealtime before suspend: %v", err)
		}
		if fires, _ := rec.counts(rule.ID, cveID); fires != 1 {
			t.Fatalf("before suspend: %d fan-outs, want 1", fires)
		}

		setSuspended(t, tdb.DB(), suspendedOrg, true)
		low := 4.0
		insertCVE(t, tdb.DB(), cveID, "Analyzed", "suspension resolution", &low, "susp-res-2")
		if err := ev.EvaluateRealtime(ctx, cveID); err != nil {
			t.Fatalf("EvaluateRealtime while suspended: %v", err)
		}
		if getMatchState(t, tdb.DB(), rule.ID, cveID) {
			t.Errorf("event still matching after the CVE stopped matching, want resolved")
		}
		if _, resolutions := rec.counts(rule.ID, cveID); resolutions != 0 {
			t.Errorf("resolution while suspended: %d resolution fan-outs, want 0", resolutions)
		}
	})

	t.Run("UnsuspendFansOutAgain", func(t *testing.T) {
		setSuspended(t, tdb.DB(), suspendedOrg, false)
		cveID := "CVE-SUSP-AFTER-001"
		score := 9.0
		insertCVE(t, tdb.DB(), cveID, "Analyzed", "after unsuspend", &score, "susp-after-1")
		rule := mustRule(t, ctx, tdb.Store, suspendedOrg, "and", cvssCondition, nil)
		activateRule(t, ctx, tdb.Store, suspendedOrg, rule.ID)

		if err := ev.EvaluateRealtime(ctx, cveID); err != nil {
			t.Fatalf("EvaluateRealtime: %v", err)
		}
		if getSuppressDelivery(t, tdb.DB(), rule.ID, cveID) {
			t.Errorf("after unsuspend: suppress_delivery = true, want false")
		}
		if fires, _ := rec.counts(rule.ID, cveID); fires != 1 {
			t.Errorf("after unsuspend: %d fan-outs, want 1", fires)
		}
	})
}
