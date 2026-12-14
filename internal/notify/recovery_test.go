// ABOUTME: End-to-end tests of orphan recovery with the real Dispatcher and Worker: a lost fan-out is sent once with its stored payload.
// ABOUTME: Also covers fires recovery must not send (resolved, superseded) and forces writer interleavings with locks and trigger gates.
package notify_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/merge"
	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// recoveryWorkerConfig is a delivery worker configuration for recovery passes; the tests
// run no delivery claims.
var recoveryWorkerConfig = notify.WorkerConfig{
	ClaimBatchSize:      10,
	MaxAttempts:         3,
	BackoffBaseSeconds:  1,
	MaxConcurrentPerOrg: 4,
}

// newRecoveryWorker returns a delivery worker whose recovery passes fan out through a
// real Dispatcher with debounceSeconds, and the capture of everything the worker logs.
func newRecoveryWorker(t *testing.T, s *testutil.TestDB, debounceSeconds int) (*notify.Worker, *notify.LogCapture) {
	t.Helper()
	w := newTestWorker(s, plainHTTPClient(), recoveryWorkerConfig)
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

// mustOneDelivery returns the ID of the rule's only delivery, failing the test unless it
// has exactly one.
func mustOneDelivery(t *testing.T, s *testutil.TestDB, ctx context.Context, ruleID uuid.UUID) uuid.UUID {
	t.Helper()
	if n := ruleDeliveryCount(t, s, ctx, ruleID); n != 1 {
		t.Fatalf("rule %s has %d deliveries, want one", ruleID, n)
	}
	var id uuid.UUID
	if err := s.DB().QueryRowContext(ctx, `SELECT id FROM notification_deliveries WHERE rule_id = $1`, ruleID).Scan(&id); err != nil {
		t.Fatalf("read the delivery of rule %s: %v", ruleID, err)
	}
	return id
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

// callResult is what one call started by startHeldCall returned.
type callResult[T any] struct {
	val T
	err error
}

// startHeldCall runs call in a goroutine with a 30-second deadline, for a test that holds
// a lock the call will wait on. It returns a channel that receives the result and one
// that is closed when the call returns. Its cleanup calls release, which must free every
// lock the test holds, and then waits for the call, so a failing test leaves no statement
// running; registered after mustBegin, it runs before mustBegin's rollback.
func startHeldCall[T any](t *testing.T, ctx context.Context, release func(), call func(context.Context) (T, error)) (<-chan callResult[T], <-chan struct{}) {
	t.Helper()
	callCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	res := make(chan callResult[T], 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer cancel()
		val, err := call(callCtx)
		res <- callResult[T]{val, err}
	}()
	t.Cleanup(func() {
		release()
		<-done
	})
	return res, done
}

// mustBegin begins a transaction on db and rolls it back at the end of the test.
func mustBegin(t *testing.T, db *sql.DB) *sql.Tx {
	t.Helper()
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	t.Cleanup(func() { _ = tx.Rollback() })
	return tx
}

func mustExec(t *testing.T, tx *sql.Tx, query string, args ...any) {
	t.Helper()
	if _, err := tx.ExecContext(context.Background(), query, args...); err != nil {
		t.Fatalf("exec %q: %v", query, err)
	}
}

func mustCommit(t *testing.T, tx *sql.Tx) {
	t.Helper()
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
}

// gateLockKey is the advisory lock the gate triggers of these tests wait on. Advisory
// locks are local to a database, and each test has its own.
const gateLockKey = 7340052

// installGate creates a statement-level trigger named test_<name> on table, firing at
// when (for example "AFTER UPDATE"), whose function waits on gateLockKey. While the test
// holds the lock (holdGate), a statement that fires the trigger stops there with the
// locks its transaction has taken so far. The trigger is dropped at the end of the test.
func installGate(t *testing.T, ctx context.Context, s *testutil.TestDB, name, when, table string) {
	t.Helper()
	installTrigger(t, ctx, s, name, when, table, "FOR EACH STATEMENT",
		fmt.Sprintf("PERFORM pg_advisory_xact_lock(%d);\nRETURN NULL;", gateLockKey))
}

// holdGate takes gateLockKey in a transaction of the test and returns it. Committing or
// rolling it back releases the gate.
func holdGate(t *testing.T, s *testutil.TestDB) *sql.Tx {
	t.Helper()
	gate := mustBegin(t, s.DB())
	mustExec(t, gate, "SELECT pg_advisory_xact_lock($1)", gateLockKey)
	return gate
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
// its payload.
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
	batchID := mustOneDelivery(t, s, ctx, rule.ID)
	eventID, eventPayload := mustRecordFire(t, s, ctx, org.ID, rule.ID, eventCVE)
	if err := d.Fanout(ctx, org.ID, eventID); err != nil {
		t.Fatalf("Fanout (event): %v", err)
	}
	if id := mustOneDelivery(t, s, ctx, rule.ID); id != batchID {
		t.Fatalf("the event's fan-out wrote delivery %s, want an append to batch %s", id, batchID)
	}
	assertBatchEntries(t, s, ctx, rule.ID, chanID, openerPayload, eventPayload)

	// T is ten minutes before the database's now(), read once, which puts the event past
	// the recovery bound; the batch was created ten minutes before T.
	var fireTime time.Time
	if err := s.DB().QueryRowContext(ctx, `SELECT now() - interval '10 minutes'`).Scan(&fireTime); err != nil {
		t.Fatalf("read the fire time: %v", err)
	}
	setFireTimes(t, s, ctx, fireTime, eventID)
	setDeliveryCreatedAt(t, s, ctx, batchID, fireTime.Add(-10*time.Minute))

	w, logs := newRecoveryWorker(t, s, 300)
	w.RunRecoveryOnce(ctx)
	w.RunRecoveryOnce(ctx)
	if id := mustOneDelivery(t, s, ctx, rule.ID); id != batchID {
		t.Errorf("rule's delivery after recovery is %s, want batch %s", id, batchID)
	}
	assertBatchEntries(t, s, ctx, rule.ID, chanID, openerPayload, eventPayload)
	assertNoErrorLogged(t, logs)
}

// TestRecovery_EPSSOnlyRuleAfterNonEPSSChange loses the fan-out of a fire of a rule whose
// only condition is on the EPSS score. The CVE's severity then changes and its EPSS score
// does not, so no evaluation of that rule would select the CVE and fire again. Recovery
// sends the fire with the payload stored when it fired.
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
	eventID, payload := mustRecordFire(t, s, ctx, org.ID, rule.ID, cveID)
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
	if notifyResolution, err := s.ResolveAlertEvent(ctx, rule.ID, org.ID, cveID); err != nil || notifyResolution {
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

	// 5. Retention with a cutoff after the fire deletes the resolved event, whatever its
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
	if _, err := s.ResolveAlertEvent(ctx, rule.ID, org.ID, cveID); err != nil {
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
			id, suppressed, err := s.AppStore.RecordAlertEvent(ctx, org.ID, rule.ID, cveID, hash, payload)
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
