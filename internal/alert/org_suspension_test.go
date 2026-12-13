// ABOUTME: Tests that a suspended org's rules are still evaluated on the realtime, batch and EPSS paths,
// ABOUTME: with fires and resolutions recorded but no delivery queued, and that the same rule delivers again after unsuspend.
package alert_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"testing"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/merge"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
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

// eventStates returns how many of the rule's events for cveID are open, and how many
// have delivery suppressed.
func eventStates(t *testing.T, db *sql.DB, ruleID uuid.UUID, cveID string) (open, suppressed int) {
	t.Helper()
	if err := db.QueryRowContext(context.Background(),
		`SELECT COUNT(*) FILTER (WHERE last_match_state), COUNT(*) FILTER (WHERE suppress_delivery)
		 FROM alert_events WHERE rule_id = $1 AND cve_id = $2`, ruleID, cveID).Scan(&open, &suppressed); err != nil {
		t.Fatalf("read event states: %v", err)
	}
	return open, suppressed
}

// eventFireState returns the ID, times_fired and feed_seq of the rule's one event for cveID.
func eventFireState(t *testing.T, db *sql.DB, ruleID uuid.UUID, cveID string) (id uuid.UUID, timesFired int, feedSeq int64) {
	t.Helper()
	if err := db.QueryRowContext(context.Background(),
		`SELECT id, times_fired, feed_seq FROM alert_events WHERE rule_id = $1 AND cve_id = $2`, ruleID, cveID).
		Scan(&id, &timesFired, &feedSeq); err != nil {
		t.Fatalf("read event fire state: %v", err)
	}
	return id, timesFired, feedSeq
}

// queuedCVEs returns the CVE IDs in the rule's deliveries of kind ("alert" or "resolution"),
// one entry per queued snapshot.
func queuedCVEs(t *testing.T, db *sql.DB, ruleID uuid.UUID, kind string) []string {
	t.Helper()
	rows, err := db.QueryContext(context.Background(),
		`SELECT payload FROM notification_deliveries WHERE rule_id = $1 AND kind = $2`, ruleID, kind)
	if err != nil {
		t.Fatalf("query deliveries: %v", err)
	}
	defer rows.Close() //nolint:errcheck
	var ids []string
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			t.Fatalf("scan delivery: %v", err)
		}
		var items []struct {
			CVEID string `json:"cve_id"`
		}
		if err := json.Unmarshal(raw, &items); err != nil {
			t.Fatalf("unmarshal delivery payload %s: %v", raw, err)
		}
		for _, it := range items {
			ids = append(ids, it.CVEID)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate deliveries: %v", err)
	}
	return ids
}

func TestSuspendedOrg_RealtimeRecordsWithoutDelivery(t *testing.T) {
	f := newResolutionFixture(t)
	ctx := context.Background()
	db := f.tdb.DB()
	rule := f.activeBoundRule(t, ctx, highScoreCondition)

	// Before suspension: a fire queues an alert delivery.
	const pre = "CVE-2026-91001"
	f.ingestScore(t, ctx, pre, 9.0)
	f.runRealtime(t, ctx, pre)
	if got := queuedCVEs(t, db, rule.ID, "alert"); !slices.Equal(got, []string{pre}) {
		t.Fatalf("before suspension: alert deliveries %v, want [%s]", got, pre)
	}

	setSuspended(t, db, f.orgID, true)

	// A fire while suspended is recorded, open and suppressed, and queues nothing.
	const during = "CVE-2026-91002"
	f.ingestScore(t, ctx, during, 9.0)
	f.runRealtime(t, ctx, during)
	if open, suppressed := eventStates(t, db, rule.ID, during); open != 1 || suppressed != 1 {
		t.Fatalf("fire while suspended: open=%d suppressed=%d, want 1 and 1", open, suppressed)
	}

	// A resolution while suspended is recorded and queues no resolution notification,
	// for an event from before the suspension and for one from during it.
	f.ingestScore(t, ctx, pre, 4.0)
	f.runRealtime(t, ctx, pre)
	f.ingestScore(t, ctx, during, 4.0)
	f.runRealtime(t, ctx, during)
	for _, cve := range []string{pre, during} {
		if open, _ := eventStates(t, db, rule.ID, cve); open != 0 {
			t.Errorf("%s after it stopped matching while suspended: %d open events, want 0", cve, open)
		}
	}

	// A CVE that matches again at the same material hash while suspended reopens its
	// event, still suppressed, and moves it to a new feed position.
	idBefore, timesBefore, seqBefore := eventFireState(t, db, rule.ID, during)
	f.ingestScore(t, ctx, during, 9.0)
	f.runRealtime(t, ctx, during)
	if open, suppressed := eventStates(t, db, rule.ID, during); open != 1 || suppressed != 1 {
		t.Fatalf("reopen while suspended: open=%d suppressed=%d, want 1 and 1 (one event)", open, suppressed)
	}
	idAfter, timesAfter, seqAfter := eventFireState(t, db, rule.ID, during)
	if idAfter != idBefore || timesAfter != timesBefore+1 || seqAfter <= seqBefore {
		t.Errorf("reopen while suspended: id %v->%v times_fired %d->%d feed_seq %d->%d, want same id, +1, advanced",
			idBefore, idAfter, timesBefore, timesAfter, seqBefore, seqAfter)
	}

	if got := queuedCVEs(t, db, rule.ID, "alert"); !slices.Equal(got, []string{pre}) {
		t.Errorf("alert deliveries after the suspension period: %v, want only [%s] from before it", got, pre)
	}
	if got := queuedCVEs(t, db, rule.ID, "resolution"); len(got) != 0 {
		t.Errorf("resolution deliveries queued while suspended: %v, want none", got)
	}

	setSuspended(t, db, f.orgID, false)

	// An event recorded while suspended keeps delivery suppressed: its resolution after
	// unsuspend sends nothing.
	f.ingestScore(t, ctx, during, 4.0)
	f.runRealtime(t, ctx, during)
	if open, _ := eventStates(t, db, rule.ID, during); open != 0 {
		t.Errorf("suspended-era event after it stopped matching: %d open, want 0", open)
	}
	if got := queuedCVEs(t, db, rule.ID, "resolution"); len(got) != 0 {
		t.Errorf("resolution of a suspended-era event queued %v, want none", got)
	}

	// The same rule delivers again: a new fire, and a fire of the pre-suspension CVE.
	const after = "CVE-2026-91003"
	f.ingestScore(t, ctx, after, 9.0)
	f.runRealtime(t, ctx, after)
	f.ingestScore(t, ctx, pre, 9.9)
	f.runRealtime(t, ctx, pre)
	got := queuedCVEs(t, db, rule.ID, "alert")
	slices.Sort(got)
	if want := []string{pre, pre, after}; !slices.Equal(got, want) {
		t.Errorf("alert deliveries after unsuspend: %v, want %v", got, want)
	}
	if open, suppressed := eventStates(t, db, rule.ID, after); open != 1 || suppressed != 0 {
		t.Errorf("fire after unsuspend: open=%d suppressed=%d, want 1 and 0", open, suppressed)
	}
}

func TestSuspendedOrg_BatchRecordsWithoutDelivery(t *testing.T) {
	f := newResolutionFixture(t)
	ctx := context.Background()
	db := f.tdb.DB()
	rule := f.activeBoundRule(t, ctx, highScoreCondition)

	setSuspended(t, db, f.orgID, true)
	const during = "CVE-2026-92001"
	f.ingestScore(t, ctx, during, 9.0)
	f.runBatch(t, ctx)
	if open, suppressed := eventStates(t, db, rule.ID, during); open != 1 || suppressed != 1 {
		t.Fatalf("batch fire while suspended: open=%d suppressed=%d, want 1 and 1", open, suppressed)
	}
	if got := queuedCVEs(t, db, rule.ID, "alert"); len(got) != 0 {
		t.Fatalf("batch while suspended queued alert deliveries %v, want none", got)
	}

	setSuspended(t, db, f.orgID, false)
	const after = "CVE-2026-92002"
	f.ingestScore(t, ctx, after, 9.0)
	f.runBatch(t, ctx)
	if got := queuedCVEs(t, db, rule.ID, "alert"); !slices.Equal(got, []string{after}) {
		t.Errorf("batch after unsuspend: alert deliveries %v, want [%s]", got, after)
	}
}

func TestSuspendedOrg_EPSSRecordsWithoutDelivery(t *testing.T) {
	f := newResolutionFixture(t)
	ctx := context.Background()
	db := f.tdb.DB()
	rule := mustEPSSRule(t, ctx, f.tdb.Store, f.orgID, "and", `[{"field":"epss_score","operator":"gte","value":0.9}]`, true)
	f.bindChannel(t, ctx, rule.ID)
	activateRule(t, ctx, f.tdb.Store, f.orgID, rule.ID)

	// setEPSS writes the score with the EPSS adapter's per-CVE update statement.
	setEPSS := func(cveID string, score float64) {
		t.Helper()
		if err := merge.Ingest(ctx, f.tdb.Store, feed.CanonicalPatch{CVEID: cveID, Status: "Analyzed"}, "nvd"); err != nil {
			t.Fatalf("merge.Ingest(%s): %v", cveID, err)
		}
		if err := generated.New(db).UpdateCVEEPSS(ctx, generated.UpdateCVEEPSSParams{
			CveID:     cveID,
			EpssScore: sql.NullFloat64{Float64: score, Valid: true},
		}); err != nil {
			t.Fatalf("UpdateCVEEPSS(%s): %v", cveID, err)
		}
	}

	setSuspended(t, db, f.orgID, true)
	const during = "CVE-2026-93001"
	setEPSS(during, 0.95)
	if err := f.ev.EvaluateEPSS(ctx); err != nil {
		t.Fatalf("EvaluateEPSS: %v", err)
	}
	if open, suppressed := eventStates(t, db, rule.ID, during); open != 1 || suppressed != 1 {
		t.Fatalf("EPSS fire while suspended: open=%d suppressed=%d, want 1 and 1", open, suppressed)
	}
	if got := queuedCVEs(t, db, rule.ID, "alert"); len(got) != 0 {
		t.Fatalf("EPSS while suspended queued alert deliveries %v, want none", got)
	}

	// After unsuspend, the same rule delivers a new EPSS match.
	setSuspended(t, db, f.orgID, false)
	const after = "CVE-2026-93002"
	setEPSS(after, 0.97)
	if err := f.ev.EvaluateEPSS(ctx); err != nil {
		t.Fatalf("EvaluateEPSS after unsuspend: %v", err)
	}
	if got := queuedCVEs(t, db, rule.ID, "alert"); !slices.Equal(got, []string{after}) {
		t.Errorf("EPSS after unsuspend: alert deliveries %v, want [%s]", got, after)
	}
}
