// ABOUTME: Tests that alert evaluation skips the rules of a suspended org on the realtime, batch and
// ABOUTME: EPSS paths, while another org's rule still matches, and resumes after unsuspend.
package alert_test

import (
	"context"
	"database/sql"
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

func TestEvaluation_SkipsSuspendedOrg(t *testing.T) {
	tdb := testutil.NewTestDB(t)
	ev := newTestEvaluator(t, tdb)
	ctx := context.Background()
	suspendedOrg := createTestOrg(t, tdb.DB())
	activeOrg := createTestOrg(t, tdb.DB())
	setSuspended(t, tdb.DB(), suspendedOrg, true)

	const cvssCondition = `[{"field":"cvss_v3_score","operator":"gte","value":7.0}]`
	const epssCondition = `[{"field":"epss_score","operator":"gte","value":0.9}]`

	t.Run("Realtime", func(t *testing.T) {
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
		if n := countAlertEvents(t, tdb.DB(), activeRule.ID, cveID); n != 1 {
			t.Fatalf("active org's rule: want 1 event, got %d", n)
		}
		if n := countAlertEvents(t, tdb.DB(), suspendedRule.ID, cveID); n != 0 {
			t.Fatalf("suspended org's rule: want 0 events, got %d", n)
		}
		if n := countRuns(t, tdb.DB(), suspendedRule.ID); n != 0 {
			t.Fatalf("suspended org's rule: want 0 runs, got %d", n)
		}

		setSuspended(t, tdb.DB(), suspendedOrg, false)
		t.Cleanup(func() { setSuspended(t, tdb.DB(), suspendedOrg, true) })
		if err := ev.EvaluateRealtime(ctx, cveID); err != nil {
			t.Fatalf("EvaluateRealtime after unsuspend: %v", err)
		}
		if n := countAlertEvents(t, tdb.DB(), suspendedRule.ID, cveID); n != 1 {
			t.Fatalf("after unsuspend: want 1 event, got %d", n)
		}
	})

	t.Run("Batch", func(t *testing.T) {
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
		if n := countAlertEvents(t, tdb.DB(), activeRule.ID, cveID); n != 1 {
			t.Fatalf("active org's rule: want 1 event, got %d", n)
		}
		if n := countAlertEvents(t, tdb.DB(), suspendedRule.ID, cveID); n != 0 {
			t.Fatalf("suspended org's rule: want 0 events, got %d", n)
		}
	})

	t.Run("EPSS", func(t *testing.T) {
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
		if n := countAlertEvents(t, tdb.DB(), activeRule.ID, cveID); n != 1 {
			t.Fatalf("active org's rule: want 1 event, got %d", n)
		}
		if n := countAlertEvents(t, tdb.DB(), suspendedRule.ID, cveID); n != 0 {
			t.Fatalf("suspended org's rule: want 0 events, got %d", n)
		}
	})
}
