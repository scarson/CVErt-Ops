// ABOUTME: End-to-end tests of orphan recovery with the real Dispatcher and Worker: a lost fan-out is sent once with its stored payload.
// ABOUTME: Also covers fires recovery must not send (resolved, superseded), writer interleavings forced with locks and trigger gates, and the cursor traversal across passes.
package notify_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/alert"
	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/merge"
	"github.com/scarson/cvert-ops/internal/notify"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// newRecoveryWorker returns a delivery worker whose recovery passes fan out through a
// real Dispatcher with debounceSeconds, and the capture of everything the worker logs.
func newRecoveryWorker(t *testing.T, s *testutil.TestDB, debounceSeconds int) (*notify.Worker, *notify.LogCapture) {
	t.Helper()
	w := newTestWorker(s, receiverClient(t), resolutionWorkerConfig)
	w.SetDispatcher(notify.NewDispatcher(s.Store, debounceSeconds))
	return w, notify.CaptureLog(w)
}

// assertNoErrorLogged checks that the worker logged no error.
func assertNoErrorLogged(t *testing.T, logs *notify.LogCapture) {
	t.Helper()
	if out := logs.String(); strings.Contains(out, "level=ERROR") {
		t.Errorf("worker logged an error:\n%s", out)
	}
}

// setDeliveryCreatedAt sets the delivery's created_at to at.
func setDeliveryCreatedAt(t *testing.T, s *testutil.TestDB, ctx context.Context, id uuid.UUID, at time.Time) {
	t.Helper()
	res, err := s.DB().ExecContext(ctx, `UPDATE notification_deliveries SET created_at = $1 WHERE id = $2`, at, id)
	if err != nil {
		t.Fatalf("set created_at of delivery %s: %v", id, err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		t.Fatalf("set created_at of %d deliveries (%v), want 1", n, err)
	}
}

// snapshotField decodes a delivery payload entry and returns its field key.
func snapshotField(t *testing.T, entry json.RawMessage, key string) any {
	t.Helper()
	var snap map[string]any
	if err := json.Unmarshal(entry, &snap); err != nil {
		t.Fatalf("decode payload entry %s: %v", entry, err)
	}
	return snap[key]
}

// TestRecovery_LostFanoutRecoveredOnceWithFiredPayload records a fire whose own fan-out
// is lost, then changes the CVE. One recovery pass delivers the payload stored at the
// fire, with the fire-time score, and claims it; a second pass writes nothing.
func TestRecovery_LostFanoutRecoveredOnceWithFiredPayload(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "RecoveryLostOrg")
	chanID, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "RecoveryLostChan")
	rule := mustCreateActiveBoundRule(t, s, ctx, org.ID, "RecoveryLostRule", chanID)
	const cveID = "CVE-2025-0301"
	const firedScore, changedScore = 9.8, 4.3
	ingestCVE(t, s, ctx, cveID, "Analyzed", firedScore, false)
	eventID, payload := mustRecordFire(t, s, ctx, org.ID, rule.ID, cveID)
	ageAlertEvents(t, s, ctx, eventID)

	// The CVE changes after the fire: a new CVSS v3 score.
	ingestCVE(t, s, ctx, cveID, "Analyzed", changedScore, false)
	if changed, err := s.GetCVESnapshot(ctx, cveID); err != nil || changed == nil || changed.CvssV3Score.Float64 != changedScore {
		t.Fatalf("GetCVESnapshot(%s) after the change = %+v, %v; want cvss_v3_score %v", cveID, changed, err, changedScore)
	}

	w, logs := newRecoveryWorker(t, s, 0)
	w.RunRecoveryOnce(ctx)
	assertBatchEntries(t, s, ctx, rule.ID, chanID, payload)
	if got := snapshotField(t, alertBatchEntries(t, s, ctx, rule.ID, chanID)[0], "cvss_v3_score"); got != firedScore {
		t.Errorf("recovered cvss_v3_score = %v, want the fire-time %v, not the changed %v", got, firedScore, changedScore)
	}
	if p := storedFanoutPayload(t, s, ctx, eventID); p != nil {
		t.Errorf("fanout_payload = %s after recovery, want null (claimed)", p)
	}

	w.RunRecoveryOnce(ctx)
	assertBatchEntries(t, s, ctx, rule.ID, chanID, payload)
	if n := ruleDeliveryCount(t, s, ctx, rule.ID); n != 1 {
		t.Errorf("rule has %d deliveries after the second pass, want the one recovery wrote", n)
	}
	assertNoErrorLogged(t, logs)
}

// TestRecovery_LateAppendLeavesOneEntry fans an event out by appending it to an open
// debounce batch that an earlier event of the rule opened. The batch keeps its
// created_at, here ten minutes before the event's fire time, which is ten minutes before
// now: no delivery on the rule was created after the event fired. Two recovery passes
// leave the batch with exactly one entry for the event's CVE, since its fan-out claimed
// its payload. An owed event on another rule (the control) is sent by the first pass.
func TestRecovery_LateAppendLeavesOneEntry(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "RecoveryLateAppendOrg")
	chanID, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "RecoveryLateAppendChan")
	rule := mustCreateActiveBoundRule(t, s, ctx, org.ID, "RecoveryLateAppendRule", chanID)
	const openerCVE, eventCVE = "CVE-2025-0311", "CVE-2025-0312"
	ingestCVE(t, s, ctx, openerCVE, "Analyzed", 9.8, false)
	ingestCVE(t, s, ctx, eventCVE, "Analyzed", 7.5, false)

	// The opener's fan-out opens the batch; the event's own fan-out appends to it.
	d := notify.NewDispatcher(s.Store, 300)
	openerID, openerPayload := mustRecordFire(t, s, ctx, org.ID, rule.ID, openerCVE)
	if err := d.Fanout(ctx, org.ID, openerID); err != nil {
		t.Fatalf("Fanout (opener): %v", err)
	}
	batchID := deliveryForRule(t, s, ctx, rule.ID)
	eventID, eventPayload := mustRecordFire(t, s, ctx, org.ID, rule.ID, eventCVE)
	if err := d.Fanout(ctx, org.ID, eventID); err != nil {
		t.Fatalf("Fanout (event): %v", err)
	}
	if id := deliveryForRule(t, s, ctx, rule.ID); id != batchID {
		t.Fatalf("the event's fan-out wrote delivery %s, want an append to batch %s", id, batchID)
	}
	assertBatchEntries(t, s, ctx, rule.ID, chanID, openerPayload, eventPayload)

	// T is ten minutes before the database's now(), read once, which puts the event past
	// the recovery bound; the batch was created ten minutes before T.
	fireTime := databaseNow(t, s, ctx).Add(-10 * time.Minute)
	setFireTimes(t, s, ctx, fireTime, eventID)
	setDeliveryCreatedAt(t, s, ctx, batchID, fireTime.Add(-10*time.Minute))

	// The control: an owed event on another active, bound rule, aged past the bound.
	controlChan, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "RecoveryLateAppendControlChan")
	controlRule := mustCreateActiveBoundRule(t, s, ctx, org.ID, "RecoveryLateAppendControlRule", controlChan)
	const controlCVE = "CVE-2025-0313"
	ingestCVE(t, s, ctx, controlCVE, "Analyzed", 8.1, false)
	controlID, controlPayload := mustRecordFire(t, s, ctx, org.ID, controlRule.ID, controlCVE)
	ageAlertEvents(t, s, ctx, controlID)

	w, logs := newRecoveryWorker(t, s, 300)
	w.RunRecoveryOnce(ctx)
	assertBatchEntries(t, s, ctx, controlRule.ID, controlChan, controlPayload)
	w.RunRecoveryOnce(ctx)
	if id := deliveryForRule(t, s, ctx, rule.ID); id != batchID {
		t.Errorf("rule's delivery after recovery is %s, want batch %s", id, batchID)
	}
	assertBatchEntries(t, s, ctx, rule.ID, chanID, openerPayload, eventPayload)
	assertNoErrorLogged(t, logs)
}

// TestRecovery_EPSSOnlyRuleAfterNonEPSSChange loses the fan-out of a fire of a rule whose
// only condition is on the EPSS score. The fire comes from the evaluator's EPSS path, the
// only path that evaluates such a rule, run with no dispatcher, so the fire's own fan-out
// never runs and its payload stays on the event. The CVE's severity then changes and its
// EPSS score does not, so no evaluation of that rule would select the CVE and fire again.
// Recovery sends the fire with the payload stored when it fired.
func TestRecovery_EPSSOnlyRuleAfterNonEPSSChange(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "RecoveryEPSSOrg")
	chanID, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "RecoveryEPSSChan")
	rule := mustActivateAndBind(t, s, ctx, org.ID,
		mustCreateAlertRuleWhere(t, s, ctx, org.ID, "RecoveryEPSSRule", `[{"field":"epss_score","operator":"gte","value":0.5}]`),
		chanID)

	const cveID = "CVE-2025-0321"
	const epssScore = 0.7
	ingestSeverity := func(severity string) {
		t.Helper()
		score := 7.5
		if err := merge.Ingest(ctx, s.Store, feed.CanonicalPatch{
			CVEID:       cveID,
			Status:      "Analyzed",
			Severity:    &severity,
			CVSSv3Score: &score,
		}, "nvd"); err != nil {
			t.Fatalf("merge.Ingest(%s, severity %s): %v", cveID, severity, err)
		}
	}
	ingestSeverity("HIGH")
	applyEPSSScore(t, s, ctx, cveID, epssScore)
	payload := mustSnapshotPayload(t, s, ctx, cveID)

	// The EPSS path fires the rule. With no dispatcher, the fire's own fan-out never runs.
	var evalLog bytes.Buffer
	evaluator := alert.New(s.AppStore.DB(), s.AppStore, alert.NewRuleCache(), slog.New(slog.NewTextHandler(&evalLog, nil)), 0)
	if err := evaluator.EvaluateEPSS(ctx); err != nil {
		t.Fatalf("EvaluateEPSS: %v", err)
	}
	if out := evalLog.String(); strings.Contains(out, "level=ERROR") {
		t.Errorf("evaluator logged an error:\n%s", out)
	}
	var eventID uuid.UUID
	if err := s.DB().QueryRowContext(ctx,
		`SELECT id FROM alert_events WHERE rule_id = $1 AND cve_id = $2 AND last_match_state`, rule.ID, cveID).Scan(&eventID); err != nil {
		t.Fatalf("read the open event of the EPSS-only rule for %s after EvaluateEPSS: %v", cveID, err)
	}
	assertPayloadEqual(t, s, ctx, eventID, payload, "event after the EPSS path's fire")
	ageAlertEvents(t, s, ctx, eventID)

	// A change that leaves the EPSS score alone: a new severity.
	ingestSeverity("CRITICAL")
	if changed, err := s.GetCVESnapshot(ctx, cveID); err != nil || changed == nil ||
		changed.Severity.String != "CRITICAL" || !changed.EpssScore.Valid || changed.EpssScore.Float64 != epssScore {
		t.Fatalf("GetCVESnapshot(%s) after the change = %+v, %v; want severity CRITICAL and epss_score %v", cveID, changed, err, epssScore)
	}

	w, logs := newRecoveryWorker(t, s, 0)
	w.RunRecoveryOnce(ctx)
	assertBatchEntries(t, s, ctx, rule.ID, chanID, payload)
	entry := alertBatchEntries(t, s, ctx, rule.ID, chanID)[0]
	if got := snapshotField(t, entry, "severity"); got != "HIGH" {
		t.Errorf("recovered severity = %v, want the fire-time HIGH", got)
	}
	if got := snapshotField(t, entry, "epss_score"); got != epssScore {
		t.Errorf("recovered epss_score = %v, want %v", got, epssScore)
	}
	if p := storedFanoutPayload(t, s, ctx, eventID); p != nil {
		t.Errorf("fanout_payload = %s after recovery, want null (claimed)", p)
	}
	assertNoErrorLogged(t, logs)
}

// TestRecovery_SuspendResolveUnsuspend is the documented end of the recovery guarantee.
// A fire's own fan-out finds the org suspended and leaves the payload; the event resolves
// while the org is suspended. After unsuspend, the recovery scan leaves the resolved
// event out and returns an owed open event of another rule (the control), a recovery pass
// sends only the control, and retention deletes the resolved event by age.
func TestRecovery_SuspendResolveUnsuspend(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "RecoverySuspendResolveOrg")
	chanID, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "RecoverySuspendResolveChan")
	rule := mustCreateActiveBoundRule(t, s, ctx, org.ID, "RecoverySuspendResolveRule", chanID)
	controlChan, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "RecoverySuspendResolveControlChan")
	controlRule := mustCreateActiveBoundRule(t, s, ctx, org.ID, "RecoverySuspendResolveControlRule", controlChan)
	const cveID, controlCVE = "CVE-2025-0331", "CVE-2025-0332"
	ingestCVE(t, s, ctx, cveID, "Analyzed", 9.8, false)
	ingestCVE(t, s, ctx, controlCVE, "Analyzed", 7.5, false)
	eventID, payload := mustRecordFire(t, s, ctx, org.ID, rule.ID, cveID)

	// 1. The fire's own fan-out, through the real dispatcher, finds the org suspended: it
	// writes no delivery and leaves the payload.
	setOrgSuspended(t, s, org.ID, true)
	if err := notify.NewDispatcher(s.Store, 0).Fanout(ctx, org.ID, eventID); err != nil {
		t.Fatalf("Fanout while suspended: %v", err)
	}
	if n := ruleDeliveryCount(t, s, ctx, rule.ID); n != 0 {
		t.Fatalf("fan-out while suspended wrote %d deliveries, want none", n)
	}
	assertPayloadEqual(t, s, ctx, eventID, payload, "after the fan-out while suspended")

	// 2. The event resolves while the org is suspended.
	if notifyResolution, err := s.ResolveAlertEvent(ctx, rule.ID, org.ID, cveID, nil, nil); err != nil || notifyResolution {
		t.Fatalf("ResolveAlertEvent while suspended = %v, %v; want no resolution to send", notifyResolution, err)
	}
	if open, _ := alertEventFlags(t, s, ctx, eventID); open {
		t.Fatalf("event %s is open after the resolve, want resolved", eventID)
	}
	assertPayloadEqual(t, s, ctx, eventID, payload, "after the resolve")

	// 3. After unsuspend, age the event and the control. The control fired two hours
	// after it, so a retention cutoff between them leaves the control.
	setOrgSuspended(t, s, org.ID, false)
	controlID, controlPayload := mustRecordFire(t, s, ctx, org.ID, controlRule.ID, controlCVE)
	ageAlertEvents(t, s, ctx, eventID)
	setFireTimes(t, s, ctx, agedFireTime.Add(2*time.Hour), controlID)

	// 4. The scan returns the control and not the resolved event; a recovery pass sends
	// only the control.
	got := orphanedEvents(t, s, ctx)
	if orgID, ok := got[controlID]; !ok || orgID != org.ID {
		t.Errorf("owed control event %s: returned %v with org %s, want returned with org %s", controlID, ok, orgID, org.ID)
	}
	if _, ok := got[eventID]; ok {
		t.Errorf("resolved event %s with a leftover payload returned for recovery", eventID)
	}
	w, logs := newRecoveryWorker(t, s, 0)
	w.RunRecoveryOnce(ctx)
	if n := ruleDeliveryCount(t, s, ctx, rule.ID); n != 0 {
		t.Errorf("recovery wrote %d deliveries for the resolved event's rule, want none", n)
	}
	assertBatchEntries(t, s, ctx, controlRule.ID, controlChan, controlPayload)
	assertNoErrorLogged(t, logs)

	// 5. Retention with a cutoff after the resolution deletes the resolved event, whatever its
	// payload.
	cutoff := agedFireTime.Add(time.Hour)
	if n, err := s.CleanupAlertEvents(ctx, []uuid.UUID{org.ID}, cutoff, 100); err != nil || n != 1 {
		t.Fatalf("CleanupAlertEvents = %d, %v; want the resolved event deleted", n, err)
	}
	var left []uuid.UUID
	rows, err := s.DB().QueryContext(ctx, `SELECT id FROM alert_events WHERE org_id = $1`, org.ID)
	if err != nil {
		t.Fatalf("read alert events: %v", err)
	}
	defer rows.Close() //nolint:errcheck
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			t.Fatalf("scan alert event: %v", err)
		}
		left = append(left, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read alert events: %v", err)
	}
	if len(left) != 1 || left[0] != controlID {
		t.Errorf("alert events after retention = %v, want only the control %s", left, controlID)
	}
}

// queueAheadOfWriterBSQL takes an org's feed lock, as LockAlertEventFeed does. Its text
// names it, so a lock wait can be matched to it.
const queueAheadOfWriterBSQL = `SELECT pg_advisory_xact_lock(1178944836, hashtext($1::uuid::text)) /* queued ahead of writer B */`

// TestRecovery_SupersededWithInvertedTransactionOrder is supersession without time order,
// with writer B's transaction started before writer A's recording statement. A holds the
// org's feed lock and reopens a resolved event at the CVE's older hash with payload P_A,
// an unsuppressed fire whose fan-out is then lost. B waits on the feed lock, records a
// fire at the CVE's newer, current hash after A commits, and finds the org suspended by
// a suspension that waited on A's share lock on the org row: B's fire is suppressed and
// retires P_A. After unsuspend, with A's and B's fire times set to one value, a recovery
// pass sends nothing for A and sends an owed event of another rule (the control).
func TestRecovery_SupersededWithInvertedTransactionOrder(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "RecoverySupersededOrg")
	chanID, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "RecoverySupersededChan")
	rule := mustCreateActiveBoundRule(t, s, ctx, org.ID, "RecoverySupersededRule", chanID)
	controlChan, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "RecoverySupersededControlChan")
	controlRule := mustCreateActiveBoundRule(t, s, ctx, org.ID, "RecoverySupersededControlRule", controlChan)
	const cveID, controlCVE = "CVE-2025-0341", "CVE-2025-0342"

	// A's event: fired and resolved at the CVE's first version, hash h1, with its payload
	// left over. The EPSS score then changes, which keeps h1, so P_A, the payload A
	// records, differs from the leftover one.
	ingestCVE(t, s, ctx, cveID, "Analyzed", 5.0, false)
	olderHash := mustCurrentHash(t, s, ctx, cveID)
	idA, leftover := mustRecordFire(t, s, ctx, org.ID, rule.ID, cveID)
	if _, err := s.ResolveAlertEvent(ctx, rule.ID, org.ID, cveID, nil, nil); err != nil {
		t.Fatalf("ResolveAlertEvent (seed): %v", err)
	}
	applyEPSSScore(t, s, ctx, cveID, 0.4)
	if h := mustCurrentHash(t, s, ctx, cveID); h != olderHash {
		t.Fatalf("material_hash after the EPSS change = %s, want %s unchanged", h, olderHash)
	}
	payloadA := mustSnapshotPayload(t, s, ctx, cveID)
	if string(payloadA) == string(leftover) {
		t.Fatalf("P_A %s equals the leftover payload, want them to differ", payloadA)
	}
	// The CVE's newer, current version, which B fires at.
	ingestCVE(t, s, ctx, cveID, "Analyzed", 7.0, false)
	currentHash := mustCurrentHash(t, s, ctx, cveID)
	if currentHash == olderHash {
		t.Fatalf("material_hash did not change with the CVSS score: %s", currentHash)
	}
	payloadB := mustSnapshotPayload(t, s, ctx, cveID)

	ingestCVE(t, s, ctx, controlCVE, "Analyzed", 7.5, false)
	controlID, controlPayload := mustRecordFire(t, s, ctx, org.ID, controlRule.ID, controlCVE)

	// The gate stops a statement that updates alert_events after its update, before its
	// transaction commits.
	// At peak the test holds 4 s.DB() connections, pgxpool's floor: the gate, the feed queue, the org-row holder or later the suspension, and the lock-wait poll.
	installGate(t, ctx, s, "hold_after_event_update", "AFTER UPDATE", "alert_events")
	gate := holdGate(t, s)
	orgHolder := mustBegin(t, s.DB())
	mustExec(t, orgHolder, `UPDATE organizations SET tier = tier WHERE id = $1`, org.ID)
	feedQueue := mustBegin(t, s.DB())
	release := func() {
		_ = orgHolder.Rollback()
		_ = gate.Rollback()
		_ = feedQueue.Rollback()
	}
	type fire struct {
		id         uuid.UUID
		suppressed bool
	}
	record := func(hash string, payload json.RawMessage) func(context.Context) (fire, error) {
		return func(ctx context.Context) (fire, error) {
			id, suppressed, err := s.AppStore.RecordAlertEvent(ctx, org.ID, rule.ID, cveID, hash, payload, nil)
			return fire{id, suppressed}, err
		}
	}

	// 1. A takes the feed lock and waits on the org row, held by an unrelated update,
	// before its recording statement.
	resA, doneA := startHeldCall(t, ctx, release, record(olderHash, payloadA))
	s.WaitForLockWait(t, ctx, "GetOrgSuspendedForShare", doneA)

	// A test transaction queues on the feed lock ahead of B. It takes the lock when A
	// commits, and B waits behind it until the suspension has committed, so B reads the
	// committed suspension whichever of B and the suspension the database wakes first.
	resQueue, doneQueue := startHeldCall(t, ctx, release, func(ctx context.Context) (struct{}, error) {
		_, err := feedQueue.ExecContext(ctx, queueAheadOfWriterBSQL, org.ID)
		return struct{}{}, err
	})
	s.WaitForLockWait(t, ctx, "queued ahead of writer B", doneQueue)

	// 2. B, a fire at the current hash, starts its transaction and waits on the feed lock.
	resB, doneB := startHeldCall(t, ctx, release, record(currentHash, payloadB))
	s.WaitForLockWait(t, ctx, "LockAlertEventFeed", doneB)

	// 3. Release the org row: A reads the org as active, takes its share lock on the org
	// row, reopens its event, and stops at the gate.
	mustCommit(t, orgHolder)
	s.WaitForLockWait(t, ctx, "RecordAlertEvent", doneA)

	// 4. The suspension waits on A's share lock on the org row.
	resSuspend, doneSuspend := startHeldCall(t, ctx, release, func(ctx context.Context) (struct{}, error) {
		_, err := s.DB().ExecContext(ctx, `UPDATE organizations SET suspended_at = now() WHERE id = $1`, org.ID)
		return struct{}{}, err
	})
	s.WaitForLockWait(t, ctx, "UPDATE organizations SET suspended_at", doneSuspend)

	// 5. Release A. It commits, then the suspension commits, then B reads the org.
	mustCommit(t, gate)
	if a := <-resA; a.err != nil || a.val.id != idA || a.val.suppressed {
		t.Fatalf("writer A = %+v, %v; want the unsuppressed reopen of %s", a.val, a.err, idA)
	}
	if q := <-resQueue; q.err != nil {
		t.Fatalf("feed lock queued ahead of B: %v", q.err)
	}
	if r := <-resSuspend; r.err != nil {
		t.Fatalf("suspend: %v", r.err)
	}
	s.WaitForLockWait(t, ctx, "LockAlertEventFeed", doneB)
	if open, suppressed := alertEventFlags(t, s, ctx, idA); !open || suppressed {
		t.Fatalf("A's event after A committed: open %v, suppressed %v; want open with delivery enabled", open, suppressed)
	}
	assertPayloadEqual(t, s, ctx, idA, payloadA, "A's event after A committed")
	mustCommit(t, feedQueue)
	b := <-resB
	if b.err != nil || b.val.id == uuid.Nil {
		t.Fatalf("writer B = %+v, %v; want a new event", b.val, b.err)
	}
	idB := b.val.id

	// Right after B commits: B read the org as suspended, so its fire is suppressed with
	// no payload, and as a fire at the current hash it retired P_A.
	if !b.val.suppressed {
		t.Errorf("writer B read the org as active, want suspended")
	}
	if _, suppressed := alertEventFlags(t, s, ctx, idB); !suppressed {
		t.Errorf("B's event %s has delivery enabled, want suppressed", idB)
	}
	if p := storedFanoutPayload(t, s, ctx, idB); p != nil {
		t.Errorf("B's event %s has fan-out payload %s, want none", idB, p)
	}
	if p := storedFanoutPayload(t, s, ctx, idA); p != nil {
		t.Errorf("A's event %s has fan-out payload %s after B's fire, want null (superseded)", idA, p)
	}

	// After unsuspend, A's and B's fire times tie at one fixed time before the recovery
	// bound, and the control is aged too.
	setOrgSuspended(t, s, org.ID, false)
	setFireTimes(t, s, ctx, agedFireTime, idA, idB, controlID)
	var tied bool
	if err := s.DB().QueryRowContext(ctx,
		`SELECT a.last_fired_at = b.last_fired_at FROM alert_events a, alert_events b WHERE a.id = $1 AND b.id = $2`,
		idA, idB).Scan(&tied); err != nil || !tied {
		t.Fatalf("A's and B's last_fired_at tie = %v, %v; want tied", tied, err)
	}

	w, logs := newRecoveryWorker(t, s, 0)
	w.RunRecoveryOnce(ctx)
	if n := ruleDeliveryCount(t, s, ctx, rule.ID); n != 0 {
		t.Errorf("recovery wrote %d deliveries for the superseded fire's rule, want none", n)
	}
	assertBatchEntries(t, s, ctx, controlRule.ID, controlChan, controlPayload)
	assertNoErrorLogged(t, logs)
}

// owedFire is an event recorded for a traversal test whose fan-out is owed, with the rule
// and channel its delivery goes to.
type owedFire struct {
	orgID, id      uuid.UUID
	ruleID, chanID uuid.UUID
	payload        json.RawMessage
	firedAt        time.Time // the event's first_fired_at and last_fired_at
}

// newBoundRule creates a webhook channel and an active rule bound to it, named after
// name, and returns their IDs.
func newBoundRule(t *testing.T, s *testutil.TestDB, ctx context.Context, orgID uuid.UUID, name string) (ruleID, chanID uuid.UUID) {
	t.Helper()
	chanID, _ = mustCreateNotificationChannel(t, s, ctx, orgID, name+"Chan")
	return mustCreateActiveBoundRule(t, s, ctx, orgID, name+"Rule", chanID).ID, chanID
}

// recordOwedFire ingests cveID, records a fire of the rule for it with its payload, and
// sets the event's first_fired_at and last_fired_at to firedAt.
func recordOwedFire(t *testing.T, s *testutil.TestDB, ctx context.Context, orgID, ruleID, chanID uuid.UUID, cveID string, firedAt time.Time) owedFire {
	t.Helper()
	ingestCVE(t, s, ctx, cveID, "Analyzed", 9.8, false)
	id, payload := mustRecordFire(t, s, ctx, orgID, ruleID, cveID)
	setFireTimes(t, s, ctx, firedAt, id)
	return owedFire{orgID: orgID, id: id, ruleID: ruleID, chanID: chanID, payload: payload, firedAt: firedAt}
}

// assertTraversalAt checks that w's recovery traversal is active with its cursor at f.
func assertTraversalAt(t *testing.T, w *notify.Worker, f owedFire, when string) {
	t.Helper()
	got := notify.RecoveryTraversal(w)
	if !got.Active || !got.CursorTime.Equal(f.firedAt) || got.CursorID != f.id {
		t.Errorf("%s: traversal %+v, want active with its cursor at event %s fired at %v", when, got, f.id, f.firedAt)
	}
}

// assertTraversalInactive checks that w has no recovery traversal active, so its next
// pass starts one.
func assertTraversalInactive(t *testing.T, w *notify.Worker, when string) {
	t.Helper()
	if got := notify.RecoveryTraversal(w); got.Active {
		t.Errorf("%s: traversal %+v is active, want inactive", when, got)
	}
}

// databaseNow reads the database's now() once. A traversal test sets each event's fire
// times to a fixed offset from it.
func databaseNow(t *testing.T, s *testutil.TestDB, ctx context.Context) time.Time {
	t.Helper()
	var now time.Time
	if err := s.DB().QueryRowContext(ctx, `SELECT now()`).Scan(&now); err != nil {
		t.Fatalf("read the database's now(): %v", err)
	}
	return now
}

// deliveryRefusal is the error a refuseDeliveriesTo trigger raises.
const deliveryRefusal = "test: delivery to channel refused"

// refuseDeliveriesTo installs a test trigger that raises for every delivery write to
// chanID, so each fan-out of an event whose rule is bound to it fails and keeps the
// event's payload. It returns a function that drops the trigger.
func refuseDeliveriesTo(t *testing.T, ctx context.Context, s *testutil.TestDB, chanID uuid.UUID) (drop func()) {
	t.Helper()
	return installTrigger(t, ctx, s, "refuse_channel_delivery", "BEFORE INSERT", "notification_deliveries", "FOR EACH ROW",
		fmt.Sprintf(`IF NEW.channel_id = '%s'::uuid THEN
			RAISE EXCEPTION '%s';
		END IF;
		RETURN NEW;`, chanID, deliveryRefusal))
}

// runRecoveryPass runs one recovery pass of w with a fresh log capture, and returns what
// that pass logged.
func runRecoveryPass(ctx context.Context, w *notify.Worker) *notify.LogCapture {
	logs := notify.CaptureLog(w)
	w.RunRecoveryOnce(ctx)
	return logs
}

// fanoutFailureLogged reports whether the pass logged a failed fan-out of f.
func fanoutFailureLogged(logs *notify.LogCapture, f owedFire) bool {
	return logs.Logged(slog.LevelError, "recovery fanout", "org_id="+f.orgID.String(), "event_id="+f.id.String())
}

// assertRecovered checks that f's channel holds exactly f's payload and that f's payload
// was claimed.
func assertRecovered(t *testing.T, s *testutil.TestDB, ctx context.Context, f owedFire, when string) {
	t.Helper()
	if p := storedFanoutPayload(t, s, ctx, f.id); p != nil {
		t.Errorf("%s: event %s still owes payload %s, want it claimed", when, f.id, p)
	}
	assertBatchEntries(t, s, ctx, f.ruleID, f.chanID, f.payload)
}

// assertStillOwed checks that f keeps its payload and that f's channel has no alert entry.
func assertStillOwed(t *testing.T, s *testutil.TestDB, ctx context.Context, f owedFire, when string) {
	t.Helper()
	assertPayloadEqual(t, s, ctx, f.id, f.payload, when)
	if got := alertBatchEntries(t, s, ctx, f.ruleID, f.chanID); len(got) != 0 {
		t.Errorf("%s: channel %s of event %s holds alert entries %s, want none", when, f.chanID, f.id, got)
	}
}

// pageCall is the arguments of one call of a recovery pass to its page source.
type pageCall struct {
	cursorTime time.Time
	cursorID   uuid.UUID
	bound      time.Time
	limit      int
}

// recordPages makes w's recovery passes read their pages from the store's
// OrphanedAlertEvents through a wrapper that records the arguments of every call. When
// failCall is positive, that call, counted from 1, returns failErr instead. Only the
// goroutine running the recovery passes calls the wrapper, so the record needs no lock.
func recordPages(w *notify.Worker, s *testutil.TestDB, failCall int, failErr error) *[]pageCall {
	calls := &[]pageCall{}
	notify.SetOrphanPage(w, func(ctx context.Context, cursorTime time.Time, cursorID uuid.UUID, bound time.Time, limit int) ([]generated.OrphanedAlertEventsRow, error) {
		*calls = append(*calls, pageCall{cursorTime: cursorTime, cursorID: cursorID, bound: bound, limit: limit})
		if len(*calls) == failCall {
			return nil, failErr
		}
		return s.OrphanedAlertEvents(ctx, cursorTime, cursorID, bound, limit)
	})
	return calls
}

// TestRecovery_ContinuesPastFailingPage fills the first page with two events whose
// fan-outs fail. The next pass reads past them and sends the event behind them.
func TestRecovery_ContinuesPastFailingPage(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	anchor := databaseNow(t, s, ctx)
	org := s.MustCreateOrg(t, ctx, "TraversalFailingPageOrg")
	r1, c1 := newBoundRule(t, s, ctx, org.ID, "TraversalFailingPageR1")
	r2, c2 := newBoundRule(t, s, ctx, org.ID, "TraversalFailingPageR2")
	f1 := recordOwedFire(t, s, ctx, org.ID, r1, c1, "CVE-2025-0401", anchor.Add(-60*time.Minute))
	f2 := recordOwedFire(t, s, ctx, org.ID, r1, c1, "CVE-2025-0402", anchor.Add(-59*time.Minute))
	e3 := recordOwedFire(t, s, ctx, org.ID, r2, c2, "CVE-2025-0403", anchor.Add(-58*time.Minute))
	refuseDeliveriesTo(t, ctx, s, c1)

	w, _ := newRecoveryWorker(t, s, 0)
	notify.SetRecoveryPageSize(w, 2)

	logs := runRecoveryPass(ctx, w)
	for _, f := range []owedFire{f1, f2} {
		if !fanoutFailureLogged(logs, f) {
			t.Errorf("pass 1 logged no fan-out failure for event %s:\n%s", f.id, logs)
		}
	}
	for _, f := range []owedFire{f1, f2, e3} {
		assertStillOwed(t, s, ctx, f, "after pass 1")
	}
	assertTraversalAt(t, w, f2, "after pass 1")

	logs = runRecoveryPass(ctx, w)
	assertNoErrorLogged(t, logs)
	assertStillOwed(t, s, ctx, f1, "after pass 2")
	assertStillOwed(t, s, ctx, f2, "after pass 2")
	assertRecovered(t, s, ctx, e3, "after pass 2")
	assertTraversalInactive(t, w, "after pass 2")
}

// TestRecovery_ShortPageRestarts ends a traversal at a short page. The next traversal
// starts again from the beginning and sends an event whose fan-out failed in the first.
func TestRecovery_ShortPageRestarts(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	anchor := databaseNow(t, s, ctx)
	org := s.MustCreateOrg(t, ctx, "TraversalShortPageOrg")
	r1, c1 := newBoundRule(t, s, ctx, org.ID, "TraversalShortPageR1")
	r2, c2 := newBoundRule(t, s, ctx, org.ID, "TraversalShortPageR2")
	r3, c3 := newBoundRule(t, s, ctx, org.ID, "TraversalShortPageR3")
	e1 := recordOwedFire(t, s, ctx, org.ID, r1, c1, "CVE-2025-0411", anchor.Add(-60*time.Minute))
	e2 := recordOwedFire(t, s, ctx, org.ID, r2, c2, "CVE-2025-0412", anchor.Add(-59*time.Minute))
	e3 := recordOwedFire(t, s, ctx, org.ID, r3, c3, "CVE-2025-0413", anchor.Add(-58*time.Minute))
	drop := refuseDeliveriesTo(t, ctx, s, c1)

	w, _ := newRecoveryWorker(t, s, 0)
	notify.SetRecoveryPageSize(w, 2)

	logs := runRecoveryPass(ctx, w)
	if !fanoutFailureLogged(logs, e1) {
		t.Errorf("pass 1 logged no fan-out failure for event %s:\n%s", e1.id, logs)
	}
	assertStillOwed(t, s, ctx, e1, "after pass 1")
	assertStillOwed(t, s, ctx, e3, "after pass 1")
	assertRecovered(t, s, ctx, e2, "after pass 1")
	assertTraversalAt(t, w, e2, "after pass 1")

	logs = runRecoveryPass(ctx, w)
	assertNoErrorLogged(t, logs)
	assertStillOwed(t, s, ctx, e1, "after pass 2")
	assertRecovered(t, s, ctx, e3, "after pass 2")
	assertTraversalInactive(t, w, "after pass 2")

	drop()
	logs = runRecoveryPass(ctx, w)
	assertNoErrorLogged(t, logs)
	assertRecovered(t, s, ctx, e1, "after pass 3")
	assertTraversalInactive(t, w, "after pass 3")
}

// TestRecovery_UnsuspendedOrgBehindCursorRecoveredNextTraversal suspends the org of the
// oldest event, so the traversal's cursor passes it. After unsuspend the traversal goes
// on from its cursor, and the next traversal sends the event.
func TestRecovery_UnsuspendedOrgBehindCursorRecoveredNextTraversal(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	anchor := databaseNow(t, s, ctx)
	orgX := s.MustCreateOrg(t, ctx, "TraversalSuspendedOrgX")
	orgY := s.MustCreateOrg(t, ctx, "TraversalSuspendedOrgY")
	r1, c1 := newBoundRule(t, s, ctx, orgX.ID, "TraversalSuspendedR1")
	r2, c2 := newBoundRule(t, s, ctx, orgY.ID, "TraversalSuspendedR2")
	r3, c3 := newBoundRule(t, s, ctx, orgY.ID, "TraversalSuspendedR3")
	e1 := recordOwedFire(t, s, ctx, orgX.ID, r1, c1, "CVE-2025-0421", anchor.Add(-60*time.Minute))
	e2 := recordOwedFire(t, s, ctx, orgY.ID, r2, c2, "CVE-2025-0422", anchor.Add(-59*time.Minute))
	e3 := recordOwedFire(t, s, ctx, orgY.ID, r3, c3, "CVE-2025-0423", anchor.Add(-58*time.Minute))
	setOrgSuspended(t, s, orgX.ID, true)

	w, _ := newRecoveryWorker(t, s, 0)
	notify.SetRecoveryPageSize(w, 1)

	logs := runRecoveryPass(ctx, w)
	assertNoErrorLogged(t, logs)
	assertStillOwed(t, s, ctx, e1, "after pass 1")
	assertStillOwed(t, s, ctx, e3, "after pass 1")
	assertRecovered(t, s, ctx, e2, "after pass 1")
	assertTraversalAt(t, w, e2, "after pass 1")

	setOrgSuspended(t, s, orgX.ID, false)

	logs = runRecoveryPass(ctx, w)
	assertNoErrorLogged(t, logs)
	assertStillOwed(t, s, ctx, e1, "after pass 2")
	assertRecovered(t, s, ctx, e3, "after pass 2")
	assertTraversalAt(t, w, e3, "after pass 2")

	logs = runRecoveryPass(ctx, w)
	assertNoErrorLogged(t, logs)
	assertStillOwed(t, s, ctx, e1, "after pass 3")
	assertTraversalInactive(t, w, "after pass 3")

	logs = runRecoveryPass(ctx, w)
	assertNoErrorLogged(t, logs)
	assertTraversalAt(t, w, e1, "after pass 4")
	assertRecovered(t, s, ctx, e1, "after pass 4")
	assertRecovered(t, s, ctx, e2, "after pass 4")
	assertRecovered(t, s, ctx, e3, "after pass 4")
}

// TestRecovery_SupersededWhileSuspendedBehindCursor suspends org X, which owns the two
// oldest events, so the traversal's cursor passes them. While X is suspended, the CVE of
// the oldest event changes, and a fire of its rule at the new, current hash is suppressed
// and retires the older payload. After unsuspend the traversal goes on from its cursor,
// and the next traversal sends X's other event (the control) and nothing for the
// superseded one.
func TestRecovery_SupersededWhileSuspendedBehindCursor(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	anchor := databaseNow(t, s, ctx)
	orgX := s.MustCreateOrg(t, ctx, "TraversalSupersededOrgX")
	orgY := s.MustCreateOrg(t, ctx, "TraversalSupersededOrgY")
	r1, c1 := newBoundRule(t, s, ctx, orgX.ID, "TraversalSupersededR1")
	rCtl, cCtl := newBoundRule(t, s, ctx, orgX.ID, "TraversalSupersededControl")
	r2, c2 := newBoundRule(t, s, ctx, orgY.ID, "TraversalSupersededR2")
	const supersededCVE = "CVE-2025-0461"
	superseded := recordOwedFire(t, s, ctx, orgX.ID, r1, c1, supersededCVE, anchor.Add(-61*time.Minute))
	control := recordOwedFire(t, s, ctx, orgX.ID, rCtl, cCtl, "CVE-2025-0462", anchor.Add(-60*time.Minute))
	e2 := recordOwedFire(t, s, ctx, orgY.ID, r2, c2, "CVE-2025-0463", anchor.Add(-59*time.Minute))
	setOrgSuspended(t, s, orgX.ID, true)

	w, _ := newRecoveryWorker(t, s, 0)
	notify.SetRecoveryPageSize(w, 1)

	logs := runRecoveryPass(ctx, w)
	assertNoErrorLogged(t, logs)
	assertStillOwed(t, s, ctx, superseded, "after pass 1")
	assertStillOwed(t, s, ctx, control, "after pass 1")
	assertRecovered(t, s, ctx, e2, "after pass 1")
	assertTraversalAt(t, w, e2, "after pass 1")

	// While X is suspended, the CVE changes and the rule fires at its new, current hash.
	// The fire is suppressed and retires the older payload.
	olderHash := mustCurrentHash(t, s, ctx, supersededCVE)
	ingestCVE(t, s, ctx, supersededCVE, "Analyzed", 5.0, false)
	currentHash := mustCurrentHash(t, s, ctx, supersededCVE)
	if currentHash == olderHash {
		t.Fatalf("material_hash did not change with the CVSS score: %s", currentHash)
	}
	newID, suppressed, err := s.RecordAlertEvent(ctx, orgX.ID, r1, supersededCVE, currentHash, mustSnapshotPayload(t, s, ctx, supersededCVE), nil)
	if err != nil || newID == uuid.Nil || newID == superseded.id || !suppressed {
		t.Fatalf("RecordAlertEvent at the current hash = %v, suppressed %v, %v; want a new suppressed event", newID, suppressed, err)
	}
	if p := storedFanoutPayload(t, s, ctx, superseded.id); p != nil {
		t.Errorf("superseded event %s still owes payload %s after the fire at the current hash, want null", superseded.id, p)
	}
	setOrgSuspended(t, s, orgX.ID, false)

	logs = runRecoveryPass(ctx, w)
	assertNoErrorLogged(t, logs)
	assertStillOwed(t, s, ctx, control, "after pass 2")
	assertTraversalInactive(t, w, "after pass 2")

	logs = runRecoveryPass(ctx, w)
	assertNoErrorLogged(t, logs)
	assertRecovered(t, s, ctx, control, "after pass 3")
	assertTraversalAt(t, w, control, "after pass 3")

	logs = runRecoveryPass(ctx, w)
	assertNoErrorLogged(t, logs)
	assertTraversalInactive(t, w, "after pass 4")
	if n := ruleDeliveryCount(t, s, ctx, r1); n != 0 {
		t.Errorf("rule of the superseded event has %d deliveries after pass 4, want none", n)
	}
	assertRecovered(t, s, ctx, control, "after pass 4")
	assertRecovered(t, s, ctx, e2, "after pass 4")
}

// TestRecovery_KeepsBoundForWholeTraversal gives the first traversal a bound an hour
// before the database's now(), and later traversals the store's bound. Events that fired
// between the two bounds are left to the next traversal, so a traversal ends even while
// newer events keep firing.
func TestRecovery_KeepsBoundForWholeTraversal(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	anchor := databaseNow(t, s, ctx)
	firstBound := anchor.Add(-time.Hour)
	org := s.MustCreateOrg(t, ctx, "TraversalBoundOrg")
	fire := func(name, cveID string, offset time.Duration) owedFire {
		t.Helper()
		ruleID, chanID := newBoundRule(t, s, ctx, org.ID, name)
		return recordOwedFire(t, s, ctx, org.ID, ruleID, chanID, cveID, anchor.Add(offset))
	}
	// O1 and O2 fired before the first bound; N1, N2 and N3 between the two bounds.
	o1 := fire("TraversalBoundO1", "CVE-2025-0431", -121*time.Minute)
	o2 := fire("TraversalBoundO2", "CVE-2025-0432", -120*time.Minute)
	n1 := fire("TraversalBoundN1", "CVE-2025-0433", -32*time.Minute)
	n2 := fire("TraversalBoundN2", "CVE-2025-0434", -31*time.Minute)
	n3 := fire("TraversalBoundN3", "CVE-2025-0435", -30*time.Minute)

	w, _ := newRecoveryWorker(t, s, 0)
	notify.SetRecoveryPageSize(w, 1)
	// The bound source returns firstBound on its first call and the store's bound after,
	// recording each store bound it returns.
	var boundCalls int
	var storeBounds []time.Time
	notify.SetRecoveryBound(w, func(ctx context.Context) (time.Time, error) {
		boundCalls++
		if boundCalls == 1 {
			return firstBound, nil
		}
		b, err := s.AlertRecoveryBound(ctx)
		if err == nil {
			storeBounds = append(storeBounds, b)
		}
		return b, err
	})
	pages := recordPages(w, s, 0, nil)

	logs := runRecoveryPass(ctx, w)
	assertNoErrorLogged(t, logs)
	for _, f := range []owedFire{o2, n1, n2, n3} {
		assertStillOwed(t, s, ctx, f, "after pass 1")
	}
	assertRecovered(t, s, ctx, o1, "after pass 1")
	assertTraversalAt(t, w, o1, "after pass 1")
	if got := notify.RecoveryTraversal(w).Bound; !got.Equal(firstBound) {
		t.Errorf("after pass 1: traversal bound %v, want the first bound %v", got, firstBound)
	}

	logs = runRecoveryPass(ctx, w)
	assertNoErrorLogged(t, logs)
	for _, f := range []owedFire{n1, n2, n3} {
		assertStillOwed(t, s, ctx, f, "after pass 2")
	}
	assertRecovered(t, s, ctx, o2, "after pass 2")
	assertTraversalAt(t, w, o2, "after pass 2")
	if got := notify.RecoveryTraversal(w).Bound; !got.Equal(firstBound) {
		t.Errorf("after pass 2: traversal bound %v, want the first bound %v", got, firstBound)
	}

	logs = runRecoveryPass(ctx, w)
	assertNoErrorLogged(t, logs)
	for _, f := range []owedFire{n1, n2, n3} {
		assertStillOwed(t, s, ctx, f, "after pass 3")
	}
	// The stored bound of an inactive traversal is unspecified, so it is not checked.
	assertTraversalInactive(t, w, "after pass 3")

	logs = runRecoveryPass(ctx, w)
	assertNoErrorLogged(t, logs)
	assertStillOwed(t, s, ctx, n2, "after pass 4")
	assertStillOwed(t, s, ctx, n3, "after pass 4")
	assertRecovered(t, s, ctx, n1, "after pass 4")
	assertTraversalAt(t, w, n1, "after pass 4")

	// Every pass read one page. Passes 1 to 3 passed the first bound, and pass 4 the
	// store's bound, read by the traversal it started.
	if len(*pages) != 4 {
		t.Fatalf("the passes read %d pages %+v, want one per pass", len(*pages), *pages)
	}
	for i, call := range (*pages)[:3] {
		if !call.bound.Equal(firstBound) {
			t.Errorf("pass %d read its page with bound %v, want the first traversal's %v", i+1, call.bound, firstBound)
		}
	}
	if boundCalls != 2 {
		t.Errorf("the bound source was called %d times, want twice: by pass 1 and by pass 4", boundCalls)
	}
	if len(storeBounds) != 1 {
		t.Fatalf("the store's bound was read %d times %v, want once, by pass 4", len(storeBounds), storeBounds)
	}
	if got := (*pages)[3].bound; !got.Equal(storeBounds[0]) {
		t.Errorf("pass 4 read its page with bound %v, want the store's bound %v", got, storeBounds[0])
	}
}

// TestRecovery_BoundReadErrorLeavesTraversalInactive fails the first read of the bound.
// The pass logs it and reads no page; the next pass starts a traversal and sends the
// event.
func TestRecovery_BoundReadErrorLeavesTraversalInactive(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	anchor := databaseNow(t, s, ctx)
	org := s.MustCreateOrg(t, ctx, "TraversalBoundErrorOrg")
	r1, c1 := newBoundRule(t, s, ctx, org.ID, "TraversalBoundErrorR1")
	e := recordOwedFire(t, s, ctx, org.ID, r1, c1, "CVE-2025-0441", anchor.Add(-60*time.Minute))

	w, _ := newRecoveryWorker(t, s, 0)
	const boundRefusal = "test: bound read refused"
	var boundCalls int
	notify.SetRecoveryBound(w, func(ctx context.Context) (time.Time, error) {
		boundCalls++
		if boundCalls == 1 {
			return time.Time{}, errors.New(boundRefusal)
		}
		return s.AlertRecoveryBound(ctx)
	})
	pages := recordPages(w, s, 0, nil)

	logs := runRecoveryPass(ctx, w)
	if !logs.Logged(slog.LevelError, "orphaned event recovery bound", `err="`+boundRefusal+`"`) {
		t.Errorf("pass 1 did not log the bound read error:\n%s", logs)
	}
	if len(*pages) != 0 {
		t.Errorf("pass 1 read pages %+v after the bound read failed, want none", *pages)
	}
	assertStillOwed(t, s, ctx, e, "after pass 1")
	assertTraversalInactive(t, w, "after pass 1")

	logs = runRecoveryPass(ctx, w)
	assertNoErrorLogged(t, logs)
	assertRecovered(t, s, ctx, e, "after pass 2")
}

// TestRecovery_PageReadErrorKeepsCursor fails the second page read. The pass logs it, and
// the next pass reads on from where the traversal was, without retrying the event whose
// fan-out failed before the error.
func TestRecovery_PageReadErrorKeepsCursor(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	anchor := databaseNow(t, s, ctx)
	org := s.MustCreateOrg(t, ctx, "TraversalPageErrorOrg")
	r1, c1 := newBoundRule(t, s, ctx, org.ID, "TraversalPageErrorR1")
	r2, c2 := newBoundRule(t, s, ctx, org.ID, "TraversalPageErrorR2")
	r3, c3 := newBoundRule(t, s, ctx, org.ID, "TraversalPageErrorR3")
	f1 := recordOwedFire(t, s, ctx, org.ID, r1, c1, "CVE-2025-0451", anchor.Add(-60*time.Minute))
	e2 := recordOwedFire(t, s, ctx, org.ID, r2, c2, "CVE-2025-0452", anchor.Add(-59*time.Minute))
	e3 := recordOwedFire(t, s, ctx, org.ID, r3, c3, "CVE-2025-0453", anchor.Add(-58*time.Minute))
	refuseDeliveriesTo(t, ctx, s, c1)

	w, _ := newRecoveryWorker(t, s, 0)
	notify.SetRecoveryPageSize(w, 2)
	const pageRefusal = "test: page read refused"
	recordPages(w, s, 2, errors.New(pageRefusal))

	logs := runRecoveryPass(ctx, w)
	if !fanoutFailureLogged(logs, f1) {
		t.Errorf("pass 1 logged no fan-out failure for event %s:\n%s", f1.id, logs)
	}
	assertStillOwed(t, s, ctx, f1, "after pass 1")
	assertStillOwed(t, s, ctx, e3, "after pass 1")
	assertRecovered(t, s, ctx, e2, "after pass 1")
	assertTraversalAt(t, w, e2, "after pass 1")
	afterPass1 := notify.RecoveryTraversal(w)

	logs = runRecoveryPass(ctx, w)
	if !logs.Logged(slog.LevelError, "orphaned event scan", `err="`+pageRefusal+`"`) {
		t.Errorf("pass 2 did not log the page read error:\n%s", logs)
	}
	if fanoutFailureLogged(logs, f1) {
		t.Errorf("pass 2 attempted event %s after its page read failed:\n%s", f1.id, logs)
	}
	assertStillOwed(t, s, ctx, f1, "after pass 2")
	assertStillOwed(t, s, ctx, e3, "after pass 2")
	if got := notify.RecoveryTraversal(w); got.Active != afterPass1.Active || !got.Bound.Equal(afterPass1.Bound) ||
		!got.CursorTime.Equal(afterPass1.CursorTime) || got.CursorID != afterPass1.CursorID {
		t.Errorf("after pass 2: traversal %+v, want the state after pass 1 %+v", got, afterPass1)
	}

	logs = runRecoveryPass(ctx, w)
	assertNoErrorLogged(t, logs)
	assertStillOwed(t, s, ctx, f1, "after pass 3")
	assertRecovered(t, s, ctx, e3, "after pass 3")
	assertTraversalInactive(t, w, "after pass 3")
}
