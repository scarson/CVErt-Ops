// ABOUTME: Integration tests for bounded-batch retention cleanup queries.
// ABOUTME: Verifies each table's cleanup respects cutoff, batch size, filters, and rows held by concurrent writers.
package store_test

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
	"github.com/scarson/cvert-ops/internal/testutil"
)

func TestCleanupCveRawPayloads(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	now := time.Now().UTC()
	oldTime := now.Add(-100 * 24 * time.Hour)
	recentTime := now.Add(-10 * 24 * time.Hour)

	// Insert old and recent rows.
	for _, ts := range []time.Time{oldTime, oldTime, recentTime} {
		if _, err := db.Pool().Exec(ctx,
			`INSERT INTO cve_raw_payloads (cve_id, source_name, payload, ingested_at)
			 VALUES ($1, $2, $3, $4)`,
			"CVE-2024-0001", "nvd", `{}`, ts,
		); err != nil {
			t.Fatalf("seed cve_raw_payloads: %v", err)
		}
	}

	cutoff := now.Add(-50 * 24 * time.Hour)
	n, err := db.CleanupCveRawPayloads(ctx, cutoff, 100)
	if err != nil {
		t.Fatalf("CleanupCveRawPayloads: %v", err)
	}
	if n != 2 {
		t.Errorf("deleted = %d, want 2", n)
	}

	// Recent row should survive.
	var remaining int
	if err := db.DB().QueryRowContext(ctx,
		"SELECT COUNT(*) FROM cve_raw_payloads",
	).Scan(&remaining); err != nil {
		t.Fatalf("count remaining: %v", err)
	}
	if remaining != 1 {
		t.Errorf("remaining = %d, want 1", remaining)
	}
}

func TestCleanupFeedFetchLog(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	now := time.Now().UTC()
	oldTime := now.Add(-100 * 24 * time.Hour)
	recentTime := now.Add(-10 * 24 * time.Hour)

	for _, ts := range []time.Time{oldTime, recentTime} {
		if _, err := db.Pool().Exec(ctx,
			`INSERT INTO feed_fetch_log (feed_name, started_at, status, items_fetched, items_upserted)
			 VALUES ($1, $2, $3, $4, $5)`,
			"nvd", ts, "success", 10, 5,
		); err != nil {
			t.Fatalf("seed feed_fetch_log: %v", err)
		}
	}

	cutoff := now.Add(-50 * 24 * time.Hour)
	n, err := db.CleanupFeedFetchLog(ctx, cutoff, 100)
	if err != nil {
		t.Fatalf("CleanupFeedFetchLog: %v", err)
	}
	if n != 1 {
		t.Errorf("deleted = %d, want 1", n)
	}
}

func TestCleanupAlertEvents_OrgFilter(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	now := time.Now().UTC()
	oldTime := now.Add(-400 * 24 * time.Hour)

	// Create two orgs with alert rules.
	org1 := db.MustCreateOrg(t, ctx, "RetentionOrg1")
	org2 := db.MustCreateOrg(t, ctx, "RetentionOrg2")

	// Create alert rules (FK requirement).
	var ruleID1, ruleID2 uuid.UUID
	if err := db.Pool().QueryRow(ctx,
		`INSERT INTO alert_rules (org_id, name, logic, conditions, status)
		 VALUES ($1, 'rule1', 'and', '[]'::jsonb, 'active') RETURNING id`,
		org1.ID,
	).Scan(&ruleID1); err != nil {
		t.Fatalf("create rule1: %v", err)
	}
	if err := db.Pool().QueryRow(ctx,
		`INSERT INTO alert_rules (org_id, name, logic, conditions, status)
		 VALUES ($1, 'rule2', 'and', '[]'::jsonb, 'active') RETURNING id`,
		org2.ID,
	).Scan(&ruleID2); err != nil {
		t.Fatalf("create rule2: %v", err)
	}

	// Insert old events for both orgs.
	for _, p := range []struct {
		orgID  uuid.UUID
		ruleID uuid.UUID
		cveID  string
	}{
		{org1.ID, ruleID1, "CVE-2024-0001"},
		{org2.ID, ruleID2, "CVE-2024-0002"},
	} {
		if _, err := db.Pool().Exec(ctx,
			`INSERT INTO alert_events (org_id, rule_id, cve_id, material_hash, first_fired_at, last_fired_at, last_match_state, resolved_at, feed_seq)
			 VALUES ($1, $2, $3, $4, $5, $5, false, $5, nextval('alert_event_feed_seq'))`,
			p.orgID, p.ruleID, p.cveID, "hash1", oldTime,
		); err != nil {
			t.Fatalf("seed alert_events: %v", err)
		}
	}

	// Cleanup only org1.
	cutoff := now.Add(-365 * 24 * time.Hour)
	n, err := db.CleanupAlertEvents(ctx, []uuid.UUID{org1.ID}, cutoff, 100)
	if err != nil {
		t.Fatalf("CleanupAlertEvents: %v", err)
	}
	if n != 1 {
		t.Errorf("deleted = %d, want 1 (only org1)", n)
	}

	// org2's event should survive.
	var remaining int
	if err := db.DB().QueryRowContext(ctx,
		"SELECT COUNT(*) FROM alert_events WHERE org_id = $1", org2.ID,
	).Scan(&remaining); err != nil {
		t.Fatalf("count remaining: %v", err)
	}
	if remaining != 1 {
		t.Errorf("org2 remaining = %d, want 1", remaining)
	}
}

// TestCleanupAlertEvents_AgesFromResolution keeps an event that last fired before the cutoff
// but resolved after it, and deletes one that also resolved before the cutoff.
func TestCleanupAlertEvents_AgesFromResolution(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	now := time.Now().UTC()
	oldTime := now.Add(-400 * 24 * time.Hour)
	org := db.MustCreateOrg(t, ctx, "RetentionReopenOrg")

	var ruleID uuid.UUID
	if err := db.Pool().QueryRow(ctx,
		`INSERT INTO alert_rules (org_id, name, logic, conditions, status)
		 VALUES ($1, 'rule', 'and', '[]'::jsonb, 'active') RETURNING id`,
		org.ID,
	).Scan(&ruleID); err != nil {
		t.Fatalf("create rule: %v", err)
	}

	for _, e := range []struct {
		cveID    string
		resolved time.Time
	}{
		{"CVE-2024-0003", now.Add(-time.Hour)},
		{"CVE-2024-0004", oldTime},
	} {
		if _, err := db.Pool().Exec(ctx,
			`INSERT INTO alert_events (org_id, rule_id, cve_id, material_hash, first_fired_at, last_fired_at, last_match_state, resolved_at, feed_seq)
			 VALUES ($1, $2, $3, 'hash1', $4, $4, false, $5, nextval('alert_event_feed_seq'))`,
			org.ID, ruleID, e.cveID, oldTime, e.resolved,
		); err != nil {
			t.Fatalf("seed alert_events: %v", err)
		}
	}

	cutoff := now.Add(-365 * 24 * time.Hour)
	n, err := db.CleanupAlertEvents(ctx, []uuid.UUID{org.ID}, cutoff, 100)
	if err != nil {
		t.Fatalf("CleanupAlertEvents: %v", err)
	}
	if n != 1 {
		t.Errorf("deleted = %d, want 1 (only the event that resolved before the cutoff)", n)
	}

	var remaining string
	if err := db.DB().QueryRowContext(ctx,
		"SELECT cve_id FROM alert_events WHERE org_id = $1", org.ID,
	).Scan(&remaining); err != nil {
		t.Fatalf("read remaining event: %v", err)
	}
	if remaining != "CVE-2024-0003" {
		t.Errorf("remaining event = %s, want CVE-2024-0003 (resolved after the cutoff)", remaining)
	}
}

// seedResolvedAlertEvent inserts a resolved event (last_match_state false) of org that fired
// and resolved at firedAt, under a rule of its own, and returns the event's ID.
func seedResolvedAlertEvent(t *testing.T, db *testutil.TestDB, orgID uuid.UUID, cveID string, firedAt time.Time) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	var ruleID uuid.UUID
	if err := db.Pool().QueryRow(ctx,
		`INSERT INTO alert_rules (org_id, name, logic, conditions, status)
		 VALUES ($1, $2, 'and', '[]'::jsonb, 'active') RETURNING id`,
		orgID, "rule-"+cveID,
	).Scan(&ruleID); err != nil {
		t.Fatalf("create rule: %v", err)
	}
	var id uuid.UUID
	if err := db.Pool().QueryRow(ctx,
		`INSERT INTO alert_events (org_id, rule_id, cve_id, material_hash, first_fired_at, last_fired_at, last_match_state, resolved_at, feed_seq)
		 VALUES ($1, $2, $3, 'hash1', $4, $4, false, $4, nextval('alert_event_feed_seq')) RETURNING id`,
		orgID, ruleID, cveID, firedAt,
	).Scan(&id); err != nil {
		t.Fatalf("seed alert_events: %v", err)
	}
	return id
}

// reopenAlertEventSQL reopens an event: it marks it open, clears the time it resolved and
// moves its last fire to now, the columns of a reopen that retention reads and these tests
// assert.
const reopenAlertEventSQL = `UPDATE alert_events SET last_match_state = true, resolved_at = NULL, last_fired_at = now()
	WHERE id = $1 RETURNING last_fired_at`

// TestCleanupAlertEvents_SkipsEventHeldByWriter holds one expired event's row lock in an
// open reopen transaction. Cleanup must not wait on it: it deletes the other expired
// event, leaves the held one, and the reopen commits.
func TestCleanupAlertEvents_SkipsEventHeldByWriter(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	now := time.Now().UTC()
	oldTime := now.Add(-400 * 24 * time.Hour)
	org := db.MustCreateOrg(t, ctx, "RetentionHeldOrg")
	heldID := seedResolvedAlertEvent(t, db, org.ID, "CVE-2024-0005", oldTime)
	freeID := seedResolvedAlertEvent(t, db, org.ID, "CVE-2024-0006", oldTime)

	// mustBegin rolls the writer back at cleanup if the test fails before it commits.
	writer := mustBegin(t, db.DB())
	mustExec(t, writer, "SET LOCAL app.bypass_rls = 'on'")
	var reopenedAt time.Time
	if err := writer.QueryRowContext(ctx, reopenAlertEventSQL, heldID).Scan(&reopenedAt); err != nil {
		t.Fatalf("reopen held event: %v", err)
	}

	cleanupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cutoff := now.Add(-365 * 24 * time.Hour)
	n, err := db.AppStore.CleanupAlertEvents(cleanupCtx, []uuid.UUID{org.ID}, cutoff, 100)
	if err != nil {
		t.Fatalf("CleanupAlertEvents while a writer holds an event: %v", err)
	}
	if n != 1 {
		t.Errorf("deleted = %d, want 1 (only the event no writer holds)", n)
	}
	mustCommit(t, writer)

	var freeRemaining int
	if err := db.DB().QueryRowContext(ctx,
		"SELECT COUNT(*) FROM alert_events WHERE id = $1", freeID,
	).Scan(&freeRemaining); err != nil {
		t.Fatalf("count free event: %v", err)
	}
	if freeRemaining != 0 {
		t.Errorf("event no writer held remains, want it deleted")
	}

	var open bool
	var lastFired time.Time
	if err := db.DB().QueryRowContext(ctx,
		"SELECT last_match_state, last_fired_at FROM alert_events WHERE id = $1", heldID,
	).Scan(&open, &lastFired); err != nil {
		t.Fatalf("read held event: %v", err)
	}
	if !open || !lastFired.Equal(reopenedAt) {
		t.Errorf("held event: open = %v, last_fired_at = %v, want open with last_fired_at %v", open, lastFired, reopenedAt)
	}
}

// cleanupGateLockKey is the advisory lock the test trigger below waits on.
const cleanupGateLockKey = 7340021

// TestCleanupAlertEvents_KeepsEventReopenedAfterSnapshot reopens an expired event and
// commits after the cleanup statement has taken its snapshot. A statement-level BEFORE
// DELETE trigger holds the statement on an advisory lock the test owns, so the reopen
// lands between the snapshot and the statement's first row read. Cleanup must keep the
// reopened event.
func TestCleanupAlertEvents_KeepsEventReopenedAfterSnapshot(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	now := time.Now().UTC()
	oldTime := now.Add(-400 * 24 * time.Hour)
	org := db.MustCreateOrg(t, ctx, "RetentionReopenRaceOrg")
	eventID := seedResolvedAlertEvent(t, db, org.ID, "CVE-2024-0007", oldTime)

	if _, err := db.DB().ExecContext(ctx, fmt.Sprintf(`
		CREATE FUNCTION test_wait_for_cleanup_gate() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			PERFORM pg_advisory_xact_lock(%d);
			RETURN NULL;
		END
		$$`, cleanupGateLockKey)); err != nil {
		t.Fatalf("create gate function: %v", err)
	}
	if _, err := db.DB().ExecContext(ctx, `
		CREATE TRIGGER test_cleanup_gate BEFORE DELETE ON alert_events
		FOR EACH STATEMENT EXECUTE FUNCTION test_wait_for_cleanup_gate()`); err != nil {
		t.Fatalf("create gate trigger: %v", err)
	}
	t.Cleanup(func() {
		if _, err := db.DB().ExecContext(context.Background(), `DROP TRIGGER test_cleanup_gate ON alert_events`); err != nil {
			t.Errorf("drop gate trigger: %v", err)
		}
		if _, err := db.DB().ExecContext(context.Background(), `DROP FUNCTION test_wait_for_cleanup_gate()`); err != nil {
			t.Errorf("drop gate function: %v", err)
		}
	})

	gate := mustBegin(t, db.DB())
	mustExec(t, gate, "SELECT pg_advisory_xact_lock($1)", cleanupGateLockKey)

	type cleanupResult struct {
		n   int64
		err error
	}
	cleanupCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cutoff := now.Add(-365 * 24 * time.Hour)
	result := make(chan cleanupResult, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		n, err := db.AppStore.CleanupAlertEvents(cleanupCtx, []uuid.UUID{org.ID}, cutoff, 100)
		result <- cleanupResult{n, err}
	}()
	// Runs before mustBegin's rollback: releases the gate so the cleanup statement can
	// finish, then waits for it, so a failing test leaves no statement running.
	t.Cleanup(func() {
		_ = gate.Rollback()
		<-done
	})

	db.WaitForLockWait(t, ctx, "DELETE FROM alert_events ae USING doomed", done)

	reopenCtx, cancelReopen := context.WithTimeout(ctx, 10*time.Second)
	defer cancelReopen()
	reopen, err := db.DB().BeginTx(reopenCtx, nil)
	if err != nil {
		t.Fatalf("begin reopen: %v", err)
	}
	if _, err := reopen.ExecContext(reopenCtx, "SET LOCAL app.bypass_rls = 'on'"); err != nil {
		_ = reopen.Rollback()
		t.Fatalf("bypass rls: %v", err)
	}
	var reopenedAt time.Time
	if err := reopen.QueryRowContext(reopenCtx, reopenAlertEventSQL, eventID).Scan(&reopenedAt); err != nil {
		_ = reopen.Rollback()
		t.Fatalf("reopen event: %v", err)
	}
	if err := reopen.Commit(); err != nil {
		t.Fatalf("commit reopen: %v", err)
	}

	mustCommit(t, gate)
	res := <-result
	if res.err != nil {
		t.Fatalf("CleanupAlertEvents: %v", res.err)
	}
	if res.n != 0 {
		t.Errorf("deleted = %d, want 0 (the only expired event was reopened)", res.n)
	}

	var open bool
	var lastFired time.Time
	if err := db.DB().QueryRowContext(ctx,
		"SELECT last_match_state, last_fired_at FROM alert_events WHERE id = $1", eventID,
	).Scan(&open, &lastFired); err != nil {
		t.Fatalf("read reopened event: %v", err)
	}
	if !open || !lastFired.Equal(reopenedAt) {
		t.Errorf("reopened event: open = %v, last_fired_at = %v, want open with last_fired_at %v", open, lastFired, reopenedAt)
	}
}

// retentionFiredAt is the fixed fire time that the fan-out retention tests give their
// expired events, and retentionCutoff a fixed cutoff after it.
var (
	retentionFiredAt = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	retentionCutoff  = time.Date(2021, 1, 1, 0, 0, 0, 0, time.UTC)
)

// setAlertEventsFiredAt sets the first and last fire times of the events, and the time that
// the resolved ones closed, to firedAt.
func setAlertEventsFiredAt(t *testing.T, db *testutil.TestDB, firedAt time.Time, ids ...uuid.UUID) {
	t.Helper()
	if _, err := db.DB().ExecContext(context.Background(),
		`UPDATE alert_events SET first_fired_at = $1, last_fired_at = $1,
		        resolved_at = CASE WHEN last_match_state THEN NULL ELSE $1::timestamptz END
		 WHERE id = ANY($2::uuid[])`,
		firedAt, ids); err != nil {
		t.Fatalf("set fire times of alert events: %v", err)
	}
}

// alertEventExists reports whether the event is still stored.
func alertEventExists(t *testing.T, db *testutil.TestDB, id uuid.UUID) bool {
	t.Helper()
	var n int
	if err := db.DB().QueryRowContext(context.Background(),
		"SELECT COUNT(*) FROM alert_events WHERE id = $1", id).Scan(&n); err != nil {
		t.Fatalf("count alert event %s: %v", id, err)
	}
	return n == 1
}

// mustCleanupAlertEvents runs CleanupAlertEvents for org as the application role,
// failing the test on an error, and returns the number of events deleted.
func mustCleanupAlertEvents(t *testing.T, ctx context.Context, db *testutil.TestDB, orgID uuid.UUID, cutoff time.Time) int64 {
	t.Helper()
	n, err := db.AppStore.CleanupAlertEvents(ctx, []uuid.UUID{orgID}, cutoff, 100)
	if err != nil {
		t.Fatalf("CleanupAlertEvents: %v", err)
	}
	return n
}

// TestCleanupAlertEvents_KeepsOwedOpenEvent uses events of CVEs that are not in cves, which
// nothing can resolve. It keeps an expired open event whose fan-out is owed and deletes an
// expired open event with no payload. Once a fan-out claims the kept event's payload, a
// cleanup with the same cutoff deletes it.
func TestCleanupAlertEvents_KeepsOwedOpenEvent(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	f := newFanoutFixture(t, ctx, db, "RetentionOwed", 1)
	const owedCVE, controlCVE = "CVE-2024-73101", "CVE-2024-73102"
	p := fanoutPayloadFor(t, owedCVE, 0.41)
	owed := f.fire(t, ctx, db, owedCVE, "h", p)
	// A fire recorded while the org is suspended stores no payload.
	control := mustRecordMatch(t, ctx, db, f.orgID, f.ruleID, controlCVE, "h", true)
	assertOwed(t, db, owed, p, "precondition: the owed event")
	assertOwed(t, db, control, nil, "precondition: the control event")
	setAlertEventsFiredAt(t, db, retentionFiredAt, owed, control)

	if n := mustCleanupAlertEvents(t, ctx, db, f.orgID, retentionCutoff); n != 1 {
		t.Errorf("first cleanup deleted = %d, want 1 (only the event with no payload)", n)
	}
	if alertEventExists(t, db, control) {
		t.Error("expired open event with no payload remains, want it deleted")
	}
	if !alertEventExists(t, db, owed) {
		t.Fatal("expired open event whose fan-out is owed was deleted, want it kept")
	}
	assertOwed(t, db, owed, p, "owed event after the first cleanup")

	if !f.fanOut(t, ctx, db, owed, false) {
		t.Fatal("fan-out of the kept event returned false, want true")
	}
	assertAlertBatch(t, db, f.ruleID, f.channels[0], []json.RawMessage{p}, "fan-out of the kept event")
	assertOwed(t, db, owed, nil, "kept event after its fan-out")

	if n := mustCleanupAlertEvents(t, ctx, db, f.orgID, retentionCutoff); n != 1 {
		t.Errorf("cleanup after the fan-out deleted = %d, want 1", n)
	}
	if alertEventExists(t, db, owed) {
		t.Error("event whose payload was claimed remains after cleanup, want it deleted")
	}
}

// TestCleanupAlertEvents_DeletesResolvedEventWithLeftoverPayload deletes an expired
// resolved event whose payload no fan-out claimed: recovery does not send a resolved
// event's payload, so it does not keep the event.
func TestCleanupAlertEvents_DeletesResolvedEventWithLeftoverPayload(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	f := newFanoutFixture(t, ctx, db, "RetentionLeftover", 1)
	const cveID = "CVE-2024-73111"
	p := fanoutPayloadFor(t, cveID, 0.42)
	ev := f.fire(t, ctx, db, cveID, "h", p)
	f.resolve(t, ctx, db, cveID)
	if e := readAlertEventState(t, db, ev); e.LastMatchState {
		t.Fatal("precondition: event is open, want resolved")
	}
	assertFanoutPayload(t, db, ev, p, "precondition: the resolved event's leftover payload")
	setAlertEventsFiredAt(t, db, retentionFiredAt, ev)

	if n := mustCleanupAlertEvents(t, ctx, db, f.orgID, retentionCutoff); n != 1 {
		t.Errorf("deleted = %d, want 1 (the expired resolved event)", n)
	}
	if alertEventExists(t, db, ev) {
		t.Error("expired resolved event with a leftover payload remains, want it deleted")
	}
}

// TestCleanupAlertEvents_KeepsEventWhosePayloadBecomesOwedAfterSnapshot reopens an
// expired resolved event through RecordAlertEvent, with a payload, and commits after the
// cleanup statement has taken its snapshot: a statement-level BEFORE DELETE gate holds
// the statement before it reads a row. The cutoff is later than any time the reopen can
// record and the CVE is not in cves, so the reopened event is still expired and only its
// owed payload keeps it. Once a fan-out claims that payload, a cleanup with the same cutoff deletes it.
func TestCleanupAlertEvents_KeepsEventWhosePayloadBecomesOwedAfterSnapshot(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	f := newFanoutFixture(t, ctx, db, "RetentionOwedRace", 1)
	const cveID = "CVE-2024-73121"
	cutoff := time.Date(2200, 1, 1, 0, 0, 0, 0, time.UTC)
	// A fire recorded while the org is suspended stores no payload.
	ev := mustRecordMatch(t, ctx, db, f.orgID, f.ruleID, cveID, "h", true)
	f.resolve(t, ctx, db, cveID)
	setAlertEventsFiredAt(t, db, retentionFiredAt, ev)
	if e := readAlertEventState(t, db, ev); e.LastMatchState {
		t.Fatal("precondition: event is open, want resolved")
	}
	assertFanoutPayload(t, db, ev, nil, "precondition: the resolved event has no payload")

	installGate(t, ctx, db, "cleanup_owed_gate", "BEFORE DELETE", "alert_events", "")
	gate := holdGate(t, db)
	result, done := startHeldCall(t, ctx, func() { _ = gate.Rollback() }, func(ctx context.Context) (int64, error) {
		return db.AppStore.CleanupAlertEvents(ctx, []uuid.UUID{f.orgID}, cutoff, 100)
	})
	db.WaitForLockWait(t, ctx, "CleanupResolvedAlertEvents", done)

	p := fanoutPayloadFor(t, cveID, 0.43)
	if reopened := f.fire(t, ctx, db, cveID, "h", p); reopened != ev {
		t.Fatalf("reopen recorded event %s, want the resolved event %s", reopened, ev)
	}
	var expired bool
	if err := db.DB().QueryRowContext(ctx,
		`SELECT first_fired_at < $2 AND last_fired_at < $2 FROM alert_events WHERE id = $1`,
		ev, cutoff).Scan(&expired); err != nil {
		t.Fatalf("read reopened event's age: %v", err)
	}
	if !expired {
		t.Fatalf("precondition: the reopened event's fire times are not before the cutoff %v", cutoff)
	}

	mustCommit(t, gate)
	res := <-result
	if res.err != nil {
		t.Fatalf("CleanupAlertEvents: %v", res.err)
	}
	if res.val != 0 {
		t.Errorf("deleted = %d, want 0 (the only expired event was reopened with an owed payload)", res.val)
	}
	if !alertEventExists(t, db, ev) {
		t.Fatal("event reopened with an owed payload after the cleanup's snapshot was deleted, want it kept")
	}
	assertOwed(t, db, ev, p, "reopened event after the gated cleanup")

	if !f.fanOut(t, ctx, db, ev, false) {
		t.Fatal("fan-out of the reopened event returned false, want true")
	}
	assertAlertBatch(t, db, f.ruleID, f.channels[0], []json.RawMessage{p}, "fan-out of the reopened event")
	if n := mustCleanupAlertEvents(t, ctx, db, f.orgID, cutoff); n != 1 {
		t.Errorf("cleanup after the fan-out deleted = %d, want 1", n)
	}
	if alertEventExists(t, db, ev) {
		t.Error("reopened event whose payload was claimed remains after cleanup, want it deleted")
	}
}

func TestCleanupNotificationDeliveries_OrgFilter(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	now := time.Now().UTC()
	oldTime := now.Add(-100 * 24 * time.Hour)

	org1 := db.MustCreateOrg(t, ctx, "NotifRetOrg1")
	org2 := db.MustCreateOrg(t, ctx, "NotifRetOrg2")

	// Create alert rules and channels (FK requirements).
	var ruleID1, ruleID2 uuid.UUID
	var chanID1, chanID2 uuid.UUID
	for _, p := range []struct {
		orgID  uuid.UUID
		ruleID *uuid.UUID
		chanID *uuid.UUID
	}{
		{org1.ID, &ruleID1, &chanID1},
		{org2.ID, &ruleID2, &chanID2},
	} {
		if err := db.Pool().QueryRow(ctx,
			`INSERT INTO alert_rules (org_id, name, logic, conditions, status)
			 VALUES ($1, 'rule', 'and', '[]'::jsonb, 'active') RETURNING id`,
			p.orgID,
		).Scan(p.ruleID); err != nil {
			t.Fatalf("create rule: %v", err)
		}
		if err := db.Pool().QueryRow(ctx,
			`INSERT INTO notification_channels (org_id, name, type, config)
			 VALUES ($1, 'chan', 'webhook', '{"url":"http://example.com"}') RETURNING id`,
			p.orgID,
		).Scan(p.chanID); err != nil {
			t.Fatalf("create channel: %v", err)
		}
	}

	// Insert old deliveries for both orgs.
	if _, err := db.Pool().Exec(ctx,
		`INSERT INTO notification_deliveries (org_id, rule_id, channel_id, payload, created_at, kind, status)
		 VALUES ($1, $2, $3, '[]', $4, 'alert', 'succeeded')`,
		org1.ID, ruleID1, chanID1, oldTime,
	); err != nil {
		t.Fatalf("seed delivery org1: %v", err)
	}
	if _, err := db.Pool().Exec(ctx,
		`INSERT INTO notification_deliveries (org_id, rule_id, channel_id, payload, created_at, kind, status)
		 VALUES ($1, $2, $3, '[]', $4, 'alert', 'succeeded')`,
		org2.ID, ruleID2, chanID2, oldTime,
	); err != nil {
		t.Fatalf("seed delivery org2: %v", err)
	}

	// Cleanup only org1.
	cutoff := now.Add(-50 * 24 * time.Hour)
	n, err := db.CleanupNotificationDeliveries(ctx, []uuid.UUID{org1.ID}, cutoff, 100)
	if err != nil {
		t.Fatalf("CleanupNotificationDeliveries: %v", err)
	}
	if n != 1 {
		t.Errorf("deleted = %d, want 1 (only org1)", n)
	}

	// org2's delivery should survive.
	var remaining int
	if err := db.DB().QueryRowContext(ctx,
		"SELECT COUNT(*) FROM notification_deliveries WHERE org_id = $1", org2.ID,
	).Scan(&remaining); err != nil {
		t.Fatalf("count remaining: %v", err)
	}
	if remaining != 1 {
		t.Errorf("org2 remaining = %d, want 1", remaining)
	}
}

func TestCleanupAuditLog_OrgFilter(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	now := time.Now().UTC()
	oldTime := now.Add(-400 * 24 * time.Hour)
	recentTime := now.Add(-10 * 24 * time.Hour)

	org1 := db.MustCreateOrg(t, ctx, "AuditRetOrg1")
	org2 := db.MustCreateOrg(t, ctx, "AuditRetOrg2")

	// Insert old entries for both orgs + one recent entry for org1.
	for _, p := range []struct {
		orgID uuid.UUID
		ts    time.Time
	}{
		{org1.ID, oldTime},
		{org1.ID, recentTime},
		{org2.ID, oldTime},
	} {
		if _, err := db.Pool().Exec(ctx,
			`INSERT INTO audit_log (org_id, actor_email, action, entity_type, entity_id, success)
			 VALUES ($1, 'test@example.com', 'create', 'alert_rule', 'ent-1', true)`,
			p.orgID,
		); err != nil {
			t.Fatalf("seed audit_log: %v", err)
		}
		// Update created_at to the desired timestamp (DEFAULT is now()).
		if _, err := db.Pool().Exec(ctx,
			`UPDATE audit_log SET created_at = $1 WHERE org_id = $2 AND created_at = (
				SELECT MAX(created_at) FROM audit_log WHERE org_id = $2
			)`, p.ts, p.orgID,
		); err != nil {
			t.Fatalf("update audit_log created_at: %v", err)
		}
	}

	// Cleanup only org1.
	cutoff := now.Add(-365 * 24 * time.Hour)
	n, err := db.CleanupAuditLog(ctx, []uuid.UUID{org1.ID}, cutoff, 100)
	if err != nil {
		t.Fatalf("CleanupAuditLog: %v", err)
	}
	if n != 1 {
		t.Errorf("deleted = %d, want 1 (only org1 old entry)", n)
	}

	// org1 recent entry should survive.
	var org1Remaining int
	if err := db.DB().QueryRowContext(ctx,
		"SELECT COUNT(*) FROM audit_log WHERE org_id = $1", org1.ID,
	).Scan(&org1Remaining); err != nil {
		t.Fatalf("count org1: %v", err)
	}
	if org1Remaining != 1 {
		t.Errorf("org1 remaining = %d, want 1 (recent entry)", org1Remaining)
	}

	// org2's entry should survive (not in cleanup org list).
	var org2Remaining int
	if err := db.DB().QueryRowContext(ctx,
		"SELECT COUNT(*) FROM audit_log WHERE org_id = $1", org2.ID,
	).Scan(&org2Remaining); err != nil {
		t.Fatalf("count org2: %v", err)
	}
	if org2Remaining != 1 {
		t.Errorf("org2 remaining = %d, want 1", org2Remaining)
	}
}

func TestCleanupJobQueue_StatusFilter(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	now := time.Now().UTC()
	oldTime := now.Add(-48 * time.Hour)

	// Insert jobs with various statuses and old finished_at.
	for _, status := range []string{"succeeded", "dead", "pending", "running"} {
		finishedAt := interface{}(nil)
		if status == "succeeded" || status == "dead" {
			finishedAt = oldTime
		}
		if _, err := db.Pool().Exec(ctx,
			`INSERT INTO job_queue (queue, priority, payload, status, finished_at)
			 VALUES ($1, $2, $3, $4, $5)`,
			"test_queue", 0, `{}`, status, finishedAt,
		); err != nil {
			t.Fatalf("seed job %s: %v", status, err)
		}
	}

	cutoff := now.Add(-24 * time.Hour)
	n, err := db.CleanupJobQueue(ctx, cutoff, 100)
	if err != nil {
		t.Fatalf("CleanupJobQueue: %v", err)
	}
	if n != 2 {
		t.Errorf("deleted = %d, want 2 (succeeded + dead)", n)
	}

	// pending and running should survive.
	var remaining int
	if err := db.DB().QueryRowContext(ctx,
		"SELECT COUNT(*) FROM job_queue WHERE queue = 'test_queue'",
	).Scan(&remaining); err != nil {
		t.Fatalf("count remaining: %v", err)
	}
	if remaining != 2 {
		t.Errorf("remaining = %d, want 2 (pending + running)", remaining)
	}
}

func TestCleanupRefreshTokens_GraceWindow(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	now := time.Now().UTC()

	// Create a user (FK requirement).
	var userID uuid.UUID
	if err := db.Pool().QueryRow(ctx,
		`INSERT INTO users (email, display_name, password_hash)
		 VALUES ($1, $2, $3) RETURNING id`,
		"retention-test@example.com", "RetTest", "not-real-hash",
	).Scan(&userID); err != nil {
		t.Fatalf("create user: %v", err)
	}

	// Insert tokens: expired 30s ago (within grace), expired 90s ago (past grace).
	jti30s := uuid.New()
	jti90s := uuid.New()
	createSessionWithTokenExpiring(t, ctx, db, userID, jti30s, now.Add(-30*time.Second), now)
	createSessionWithTokenExpiring(t, ctx, db, userID, jti90s, now.Add(-90*time.Second), now)

	// Grace window = 60s, so cutoff = now - 60s.
	cutoff := now.Add(-60 * time.Second)
	n, err := db.CleanupRefreshTokens(ctx, cutoff, 100)
	if err != nil {
		t.Fatalf("CleanupRefreshTokens: %v", err)
	}
	if n != 1 {
		t.Errorf("deleted = %d, want 1 (only token expired 90s ago)", n)
	}

	// Token expired 30s ago should survive (within grace).
	var remaining int
	if err := db.DB().QueryRowContext(ctx,
		"SELECT COUNT(*) FROM refresh_tokens WHERE user_id = $1", userID,
	).Scan(&remaining); err != nil {
		t.Fatalf("count remaining: %v", err)
	}
	if remaining != 1 {
		t.Errorf("remaining = %d, want 1", remaining)
	}
}

func TestCleanupAIRequestLog(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	now := time.Now().UTC()
	org := db.MustCreateOrg(t, ctx, "AILogRetOrg")

	// Insert old and recent request log entries.
	if _, err := db.Pool().Exec(ctx,
		`INSERT INTO ai_request_log (org_id, user_id, feature, input_hash, prompt_version, model, cache_hit, latency_ms, status, created_at)
		 VALUES ($1, $1, 'nl_search', 'old', 'v1', 'mock', false, 100, 'success', $2)`,
		org.ID, now.Add(-100*24*time.Hour),
	); err != nil {
		t.Fatalf("seed old log: %v", err)
	}
	if _, err := db.Pool().Exec(ctx,
		`INSERT INTO ai_request_log (org_id, user_id, feature, input_hash, prompt_version, model, cache_hit, latency_ms, status, created_at)
		 VALUES ($1, $1, 'nl_search', 'recent', 'v1', 'mock', false, 100, 'success', $2)`,
		org.ID, now.Add(-10*24*time.Hour),
	); err != nil {
		t.Fatalf("seed recent log: %v", err)
	}

	cutoff := now.Add(-90 * 24 * time.Hour)
	n, err := db.CleanupAIRequestLogBatch(ctx, cutoff, 100)
	if err != nil {
		t.Fatalf("CleanupAIRequestLogBatch: %v", err)
	}
	if n != 1 {
		t.Errorf("deleted = %d, want 1", n)
	}
}

func TestCleanupAICache_TTL(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	now := time.Now().UTC()
	org := db.MustCreateOrg(t, ctx, "AICacheRetOrg")

	// Insert expired and non-expired cache entries.
	if _, err := db.Pool().Exec(ctx,
		`INSERT INTO ai_cache (org_id, feature, prompt_version, input_hash, response, expires_at)
		 VALUES ($1, 'nl_search', 'v1', 'expired', '"cached"', $2)`,
		org.ID, now.Add(-1*time.Hour),
	); err != nil {
		t.Fatalf("seed expired cache: %v", err)
	}
	if _, err := db.Pool().Exec(ctx,
		`INSERT INTO ai_cache (org_id, feature, prompt_version, input_hash, response, expires_at)
		 VALUES ($1, 'nl_search', 'v1', 'valid', '"cached"', $2)`,
		org.ID, now.Add(1*time.Hour),
	); err != nil {
		t.Fatalf("seed valid cache: %v", err)
	}

	n, err := db.CleanupAICacheBatch(ctx, now, 100)
	if err != nil {
		t.Fatalf("CleanupAICacheBatch: %v", err)
	}
	if n != 1 {
		t.Errorf("deleted = %d, want 1 (only expired)", n)
	}
}

func TestCleanupAIUsageCounters_DailyOnly(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	now := time.Now().UTC()
	org := db.MustCreateOrg(t, ctx, "AIUsageRetOrg")

	oldDate := now.AddDate(0, 0, -100)
	recentDate := now.AddDate(0, 0, -10)

	// Insert old and recent daily rows.
	if _, err := db.Pool().Exec(ctx,
		`INSERT INTO ai_usage_counters (org_id, feature, date, count)
		 VALUES ($1, 'nl_search', $2, 5)`,
		org.ID, oldDate.Format("2006-01-02"),
	); err != nil {
		t.Fatalf("seed old usage: %v", err)
	}
	if _, err := db.Pool().Exec(ctx,
		`INSERT INTO ai_usage_counters (org_id, feature, date, count)
		 VALUES ($1, 'nl_search', $2, 3)`,
		org.ID, recentDate.Format("2006-01-02"),
	); err != nil {
		t.Fatalf("seed recent usage: %v", err)
	}

	cutoff := now.AddDate(0, 0, -90)
	n, err := db.AppStore.CleanupAIUsageCounters(ctx, cutoff, 100)
	if err != nil {
		t.Fatalf("CleanupAIUsageCounters: %v", err)
	}
	if n != 1 {
		t.Errorf("deleted = %d, want 1 (only old daily row)", n)
	}

	// Recent row should survive.
	var remaining int
	if err := db.DB().QueryRowContext(ctx,
		"SELECT COUNT(*) FROM ai_usage_counters WHERE org_id = $1", org.ID,
	).Scan(&remaining); err != nil {
		t.Fatalf("count remaining: %v", err)
	}
	if remaining != 1 {
		t.Errorf("remaining = %d, want 1", remaining)
	}
}

func TestCleanupSecurityEvents(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	now := time.Now().UTC()
	oldTime := now.Add(-100 * 24 * time.Hour)
	recentTime := now.Add(-10 * 24 * time.Hour)

	for _, ts := range []time.Time{oldTime, oldTime, recentTime} {
		if _, err := db.Pool().Exec(ctx,
			`INSERT INTO security_events (event_type, severity, created_at)
			 VALUES ($1, $2, $3)`,
			"auth.login_failed", "info", ts,
		); err != nil {
			t.Fatalf("seed security_events: %v", err)
		}
	}

	cutoff := now.Add(-50 * 24 * time.Hour)
	n, err := db.AppStore.CleanupSecurityEvents(ctx, cutoff, 100)
	if err != nil {
		t.Fatalf("CleanupSecurityEvents: %v", err)
	}
	if n != 2 {
		t.Errorf("deleted = %d, want 2", n)
	}

	// Recent event should survive.
	var remaining int
	if err := db.DB().QueryRowContext(ctx,
		"SELECT COUNT(*) FROM security_events",
	).Scan(&remaining); err != nil {
		t.Fatalf("count remaining: %v", err)
	}
	if remaining != 1 {
		t.Errorf("remaining = %d, want 1", remaining)
	}
}

func TestCleanup_BatchSizeLimit(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	now := time.Now().UTC()
	oldTime := now.Add(-100 * 24 * time.Hour)

	// Insert 20 old rows.
	for i := 0; i < 20; i++ {
		if _, err := db.Pool().Exec(ctx,
			`INSERT INTO cve_raw_payloads (cve_id, source_name, payload, ingested_at)
			 VALUES ($1, $2, $3, $4)`,
			"CVE-2024-BATCH", "nvd", `{}`, oldTime.Add(time.Duration(i)*time.Second),
		); err != nil {
			t.Fatalf("seed batch row %d: %v", i, err)
		}
	}

	cutoff := now.Add(-50 * 24 * time.Hour)

	// First call: batch_size=5, should delete exactly 5.
	n, err := db.CleanupCveRawPayloads(ctx, cutoff, 5)
	if err != nil {
		t.Fatalf("batch 1: %v", err)
	}
	if n != 5 {
		t.Errorf("batch 1 deleted = %d, want 5", n)
	}

	// Second call: should delete another 5.
	n, err = db.CleanupCveRawPayloads(ctx, cutoff, 5)
	if err != nil {
		t.Fatalf("batch 2: %v", err)
	}
	if n != 5 {
		t.Errorf("batch 2 deleted = %d, want 5", n)
	}

	// Verify 10 remain.
	var remaining int
	if err := db.DB().QueryRowContext(ctx,
		"SELECT COUNT(*) FROM cve_raw_payloads WHERE cve_id = 'CVE-2024-BATCH'",
	).Scan(&remaining); err != nil {
		t.Fatalf("count remaining: %v", err)
	}
	if remaining != 10 {
		t.Errorf("remaining = %d, want 10", remaining)
	}
}

func TestHasPendingOrRunningJob(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	lockKey := "cleanup:retention"

	// No job — should return false.
	has, err := db.HasPendingOrRunningJob(ctx, lockKey)
	if err != nil {
		t.Fatalf("HasPendingOrRunningJob: %v", err)
	}
	if has {
		t.Error("expected false with no jobs")
	}

	// Insert a pending job with the lock key.
	if _, err := db.Pool().Exec(ctx,
		`INSERT INTO job_queue (queue, priority, payload, lock_key, status)
		 VALUES ('retention_cleanup', 0, '{}', $1, 'pending')`,
		lockKey,
	); err != nil {
		t.Fatalf("seed pending job: %v", err)
	}

	has, err = db.HasPendingOrRunningJob(ctx, lockKey)
	if err != nil {
		t.Fatalf("HasPendingOrRunningJob: %v", err)
	}
	if !has {
		t.Error("expected true with pending job")
	}
}

// seedWatchlistItem inserts a watchlist item with explicit timestamps and returns its ID.
// A nil deletedAt seeds a live item; cveID and pkg select the item type.
func seedWatchlistItem(t *testing.T, db *testutil.TestDB, watchlistID, orgID uuid.UUID, cveID, pkg string, createdAt time.Time, deletedAt *time.Time) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	var err error
	if cveID != "" {
		err = db.Pool().QueryRow(context.Background(),
			`INSERT INTO watchlist_items (watchlist_id, org_id, item_type, cve_id, created_at, deleted_at)
			 VALUES ($1, $2, 'cve', $3, $4, $5) RETURNING id`,
			watchlistID, orgID, cveID, createdAt, deletedAt,
		).Scan(&id)
	} else {
		err = db.Pool().QueryRow(context.Background(),
			`INSERT INTO watchlist_items (watchlist_id, org_id, item_type, ecosystem, package_name, created_at, deleted_at)
			 VALUES ($1, $2, 'package', 'npm', $3, $4, $5) RETURNING id`,
			watchlistID, orgID, pkg, createdAt, deletedAt,
		).Scan(&id)
	}
	if err != nil {
		t.Fatalf("seed watchlist item: %v", err)
	}
	return id
}

// TestCleanupWatchlistItems_RemovedBeforeCutoff runs as cvert_ops_app, the role the
// retention worker connects as, so it also checks that the role may DELETE.
func TestCleanupWatchlistItems_RemovedBeforeCutoff(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	now := time.Now().UTC()
	longAgo := now.Add(-100 * 24 * time.Hour)
	removedOld := now.Add(-40 * 24 * time.Hour)
	removedRecent := now.Add(-5 * 24 * time.Hour)

	org := db.MustCreateOrg(t, ctx, "WatchlistItemRetOrg")
	wl, err := db.CreateWatchlist(ctx, org.ID, uuid.NullUUID{}, "retention", sql.NullString{})
	if err != nil {
		t.Fatalf("create watchlist: %v", err)
	}

	seedWatchlistItem(t, db, wl.ID, org.ID, "CVE-2024-0001", "", longAgo, &removedOld)
	seedWatchlistItem(t, db, wl.ID, org.ID, "", "left-pad", longAgo, &removedOld)
	recentID := seedWatchlistItem(t, db, wl.ID, org.ID, "CVE-2024-0002", "", longAgo, &removedRecent)
	liveID := seedWatchlistItem(t, db, wl.ID, org.ID, "CVE-2024-0003", "", longAgo, nil)

	cutoff := now.Add(-30 * 24 * time.Hour)

	// Batch size bounds each call.
	n, err := db.AppStore.CleanupWatchlistItems(ctx, cutoff, 1)
	if err != nil {
		t.Fatalf("CleanupWatchlistItems: %v", err)
	}
	if n != 1 {
		t.Errorf("first batch deleted = %d, want 1", n)
	}
	n, err = db.AppStore.CleanupWatchlistItems(ctx, cutoff, 100)
	if err != nil {
		t.Fatalf("CleanupWatchlistItems: %v", err)
	}
	if n != 1 {
		t.Errorf("second batch deleted = %d, want 1", n)
	}

	rows, err := db.Pool().Query(ctx, `SELECT id FROM watchlist_items WHERE org_id = $1`, org.ID)
	if err != nil {
		t.Fatalf("list remaining: %v", err)
	}
	defer rows.Close()
	remaining := map[uuid.UUID]bool{}
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			t.Fatalf("scan: %v", err)
		}
		remaining[id] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows: %v", err)
	}
	if len(remaining) != 2 || !remaining[recentID] || !remaining[liveID] {
		t.Errorf("remaining = %v, want only the recently removed item %s and the live item %s", remaining, recentID, liveID)
	}
}

// TestCleanupDBSCChallenges_ExpiredBeforeCutoff checks that only challenges that
// expired before the cutoff are deleted, used or not, and that their session stays.
func TestCleanupDBSCChallenges_ExpiredBeforeCutoff(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	now := testNow()
	user := db.MustCreateUser(t, ctx, "retention-challenges@example.com", "RetChallenges", "", 0)
	sessionID := insertSessionWithoutToken(t, ctx, db, user.ID, now.Add(-time.Hour))

	expiredLongAgo := insertChallenge(t, ctx, db, sessionID, "refresh", now.Add(-time.Hour), testRefreshChallengeTTL)
	expiredJustBefore := insertChallenge(t, ctx, db, sessionID, "registration", now.Add(-time.Minute-time.Microsecond), time.Minute)
	expiresAtCutoff := insertChallenge(t, ctx, db, sessionID, "refresh", now.Add(-testRefreshChallengeTTL), testRefreshChallengeTTL)
	unexpired := insertChallenge(t, ctx, db, sessionID, "registration", now, time.Minute)
	usedExpired := insertChallenge(t, ctx, db, sessionID, "refresh", now.Add(-time.Hour), time.Minute)
	if _, err := db.DB().ExecContext(ctx, `UPDATE dbsc_challenges SET used_at = $2 WHERE challenge_hash = $1`,
		hashChallenge(usedExpired), now.Add(-time.Hour+time.Second)); err != nil {
		t.Fatalf("mark challenge used: %v", err)
	}
	requireChallengeUsed(t, ctx, db, usedExpired, now.Add(-time.Hour+time.Second))

	n, err := db.CleanupDBSCChallenges(ctx, now, 100)
	if err != nil {
		t.Fatalf("CleanupDBSCChallenges: %v", err)
	}
	if n != 3 {
		t.Errorf("deleted = %d, want 3 (the challenges that expired before the cutoff)", n)
	}
	requireChallengeAbsent(t, ctx, db, expiredLongAgo)
	requireChallengeAbsent(t, ctx, db, expiredJustBefore)
	requireChallengeAbsent(t, ctx, db, usedExpired)
	requireChallengeStored(t, ctx, db, expiresAtCutoff, sessionID, "refresh", now.Add(-testRefreshChallengeTTL), testRefreshChallengeTTL)
	requireChallengeStored(t, ctx, db, unexpired, sessionID, "registration", now, time.Minute)
	if got := countRows(t, ctx, db, `SELECT count(*) FROM browser_sessions WHERE id = $1`, sessionID); got != 1 {
		t.Errorf("session rows = %d, want 1 (challenge cleanup never deletes a session)", got)
	}
}

// TestCleanupDBSCChallenges_BatchSizeLimit checks that one call deletes at most
// batchSize challenges and that repeated calls delete the rest.
func TestCleanupDBSCChallenges_BatchSizeLimit(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	now := testNow()
	user := db.MustCreateUser(t, ctx, "retention-challenge-batch@example.com", "RetChallengeBatch", "", 0)
	sessionID := insertSessionWithoutToken(t, ctx, db, user.ID, now.Add(-time.Hour))
	for i := 0; i < 3; i++ {
		insertChallenge(t, ctx, db, sessionID, "refresh", now.Add(-time.Hour+time.Duration(i)*time.Second), time.Minute)
	}

	for i, want := range []int64{2, 1, 0} {
		n, err := db.CleanupDBSCChallenges(ctx, now, 2)
		if err != nil {
			t.Fatalf("batch %d: %v", i+1, err)
		}
		if n != want {
			t.Errorf("batch %d deleted = %d, want %d", i+1, n, want)
		}
	}
}

// TestCleanupBrowserSessions_EndedOrIdleBeforeCutoff checks that a session is deleted,
// with its challenges and refresh tokens, only when it ended (or, never ended, went
// idle) before the cutoff and none of its refresh tokens expires at or after the cutoff.
func TestCleanupBrowserSessions_EndedOrIdleBeforeCutoff(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	now := testNow()
	cutoff := now.Add(-24 * time.Hour)
	tenDaysAgo := now.Add(-10 * 24 * time.Hour)
	user := db.MustCreateUser(t, ctx, "retention-sessions@example.com", "RetSessions", "", 0)

	// Ended nine days ago; its only token expired eight days ago.
	endedLongAgo := createSessionWithTokenExpiring(t, ctx, db, user.ID, uuid.New(), now.Add(-8*24*time.Hour), tenDaysAgo)
	markSessionEnded(t, ctx, db, endedLongAgo, now.Add(-9*24*time.Hour))
	insertChallenge(t, ctx, db, endedLongAgo, "refresh", tenDaysAgo, testRefreshChallengeTTL)

	// Never ended; went idle three days ago, when its only token expired.
	idleLongAgo := createSessionWithTokenExpiring(t, ctx, db, user.ID, uuid.New(), tenDaysAgo.Add(testRefreshTTL), tenDaysAgo)

	// Ended within the last 24 hours, and exactly at the cutoff.
	endedRecently := insertSessionWithoutToken(t, ctx, db, user.ID, now.Add(-2*24*time.Hour))
	markSessionEnded(t, ctx, db, endedRecently, now.Add(-23*time.Hour))
	endedAtCutoff := insertSessionWithoutToken(t, ctx, db, user.ID, now.Add(-2*24*time.Hour))
	markSessionEnded(t, ctx, db, endedAtCutoff, cutoff)

	// Ended 1 µs before the cutoff, and ended before the cutoff while its idle expiry is
	// still ahead: an ended session counts from when it ended.
	endedJustBeforeCutoff := insertSessionWithoutToken(t, ctx, db, user.ID, now.Add(-2*24*time.Hour))
	markSessionEnded(t, ctx, db, endedJustBeforeCutoff, cutoff.Add(-time.Microsecond))
	endedIdleAhead := insertSessionWithoutToken(t, ctx, db, user.ID, now.Add(-2*24*time.Hour))
	markSessionEnded(t, ctx, db, endedIdleAhead, cutoff.Add(-time.Hour))
	if row := loadSession(t, ctx, db, endedIdleAhead); !row.IdleExpiresAt.After(now) {
		t.Fatalf("idle expiry of the ended session = %v, want after %v", row.IdleExpiresAt, now)
	}

	// Live.
	live, liveJTI := createSessionWithToken(t, ctx, db, user.ID, now)

	// Confirmed and never ended, with no refresh token and its idle expiry ahead.
	confirmedNoToken := insertSessionWithoutToken(t, ctx, db, user.ID, now.Add(-time.Hour))
	markSessionConfirmed(t, ctx, db, confirmedNoToken, now.Add(-time.Hour))

	// Ended nine days ago, but a refresh token of its chain has not expired, or
	// expires exactly at the cutoff. The first was ended by logout, which retires its
	// token (used, naming itself as its replacement) without shortening its expiry.
	endedWithLiveTokenJTI := uuid.New()
	endedWithLiveToken := createSessionWithTokenExpiring(t, ctx, db, user.ID, endedWithLiveTokenJTI, now.Add(time.Hour), tenDaysAgo)
	if err := db.EndBrowserSession(ctx, endedWithLiveToken, "logout", now.Add(-9*24*time.Hour)); err != nil {
		t.Fatalf("EndBrowserSession: %v", err)
	}
	if got := countRows(t, ctx, db, `SELECT count(*) FROM refresh_tokens WHERE jti = $1 AND used_at IS NOT NULL`, endedWithLiveTokenJTI); got != 1 {
		t.Fatalf("retired refresh token rows = %d, want 1 (logout retires the token)", got)
	}
	endedWithTokenAtCutoff := createSessionWithTokenExpiring(t, ctx, db, user.ID, uuid.New(), cutoff, tenDaysAgo)
	markSessionEnded(t, ctx, db, endedWithTokenAtCutoff, now.Add(-9*24*time.Hour))

	n, err := db.CleanupBrowserSessions(ctx, cutoff, 100)
	if err != nil {
		t.Fatalf("CleanupBrowserSessions: %v", err)
	}
	if n != 4 {
		t.Errorf("deleted = %d, want 4 (the sessions that ended before the cutoff with no unexpired token, and the one idle long ago)", n)
	}

	for _, c := range []struct {
		name string
		id   uuid.UUID
		want int
	}{
		{"ended long ago", endedLongAgo, 0},
		{"idle long ago", idleLongAgo, 0},
		{"ended within 24 hours", endedRecently, 1},
		{"ended at the cutoff", endedAtCutoff, 1},
		{"ended 1 µs before the cutoff", endedJustBeforeCutoff, 0},
		{"ended before the cutoff, idle expiry ahead", endedIdleAhead, 0},
		{"live", live, 1},
		{"confirmed, never ended, no refresh token, idle expiry ahead", confirmedNoToken, 1},
		{"ended long ago by logout with an unexpired, retired refresh token", endedWithLiveToken, 1},
		{"ended long ago with a refresh token expiring at the cutoff", endedWithTokenAtCutoff, 1},
	} {
		if got := countRows(t, ctx, db, `SELECT count(*) FROM browser_sessions WHERE id = $1`, c.id); got != c.want {
			t.Errorf("%s: session rows = %d, want %d", c.name, got, c.want)
		}
	}

	for _, id := range []uuid.UUID{endedLongAgo, idleLongAgo} {
		if got := countRows(t, ctx, db, `SELECT count(*) FROM refresh_tokens WHERE session_id = $1`, id); got != 0 {
			t.Errorf("refresh tokens of deleted session %v = %d, want 0", id, got)
		}
		if got := countRows(t, ctx, db, `SELECT count(*) FROM dbsc_challenges WHERE session_id = $1`, id); got != 0 {
			t.Errorf("challenges of deleted session %v = %d, want 0", id, got)
		}
	}
	if got := countRows(t, ctx, db, `SELECT count(*) FROM refresh_tokens WHERE jti = $1`, liveJTI); got != 1 {
		t.Errorf("refresh token of the live session: rows = %d, want 1", got)
	}
}

// TestCleanupBrowserSessions_BatchSizeLimit checks that one call deletes at most
// batchSize sessions and that repeated calls delete the rest.
func TestCleanupBrowserSessions_BatchSizeLimit(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	now := testNow()
	user := db.MustCreateUser(t, ctx, "retention-session-batch@example.com", "RetSessionBatch", "", 0)
	for i := 0; i < 3; i++ {
		sessionID := insertSessionWithoutToken(t, ctx, db, user.ID, now.Add(-10*24*time.Hour))
		markSessionEnded(t, ctx, db, sessionID, now.Add(-9*24*time.Hour+time.Duration(i)*time.Second))
	}

	for i, want := range []int64{2, 1, 0} {
		n, err := db.CleanupBrowserSessions(ctx, now.Add(-24*time.Hour), 2)
		if err != nil {
			t.Fatalf("batch %d: %v", i+1, err)
		}
		if n != want {
			t.Errorf("batch %d deleted = %d, want %d", i+1, n, want)
		}
	}
}

// ruleRunIDs returns the IDs of the rule runs left, read with the superuser store.
func ruleRunIDs(t *testing.T, ctx context.Context, db *testutil.TestDB) map[uuid.UUID]bool {
	t.Helper()
	var ids []uuid.UUID
	if err := db.Pool().QueryRow(ctx, "SELECT COALESCE(array_agg(id), '{}') FROM alert_rule_runs").Scan(&ids); err != nil {
		t.Fatalf("read rule runs: %v", err)
	}
	left := make(map[uuid.UUID]bool, len(ids))
	for _, id := range ids {
		left[id] = true
	}
	return left
}

// TestCleanupAlertRuleRuns_StartedBeforeCutoff cleans as the app role, which row-level
// security binds: the runs of every org go by the time they started, whatever their
// status, and whether or not their rule or org still exists.
func TestCleanupAlertRuleRuns_StartedBeforeCutoff(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	org := db.MustCreateOrg(t, ctx, "RuleRunOrg")
	rule := db.MustCreateAlertRule(t, ctx, org.ID, "LiveRule")
	deletedRule := db.MustCreateAlertRule(t, ctx, org.ID, "DeletedRule")
	if err := db.SoftDeleteAlertRule(ctx, org.ID, deletedRule.ID); err != nil {
		t.Fatalf("SoftDeleteAlertRule: %v", err)
	}
	deletedOrg := db.MustCreateOrg(t, ctx, "DeletedRuleRunOrg")
	orphanRule := db.MustCreateAlertRule(t, ctx, deletedOrg.ID, "RuleOfDeletedOrg")
	if _, err := db.DB().ExecContext(ctx, `UPDATE organizations SET deleted_at = now() WHERE id = $1`, deletedOrg.ID); err != nil {
		t.Fatalf("delete org: %v", err)
	}

	cutoff := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	before, after := cutoff.Add(-time.Microsecond), cutoff.Add(time.Microsecond)
	expired, kept := map[string]uuid.UUID{}, map[string]uuid.UUID{}
	for _, status := range []string{"complete", "partial", "error", "running"} {
		expired[status] = db.MustRecordRuleRun(t, ctx, org.ID, rule.ID, status, before)
		kept[status] = db.MustRecordRuleRun(t, ctx, org.ID, rule.ID, status, after)
	}
	kept["started at the cutoff"] = db.MustRecordRuleRun(t, ctx, org.ID, rule.ID, "complete", cutoff)
	expired["deleted rule"] = db.MustRecordRuleRun(t, ctx, org.ID, deletedRule.ID, "complete", before)
	kept["deleted rule"] = db.MustRecordRuleRun(t, ctx, org.ID, deletedRule.ID, "complete", after)
	expired["deleted org"] = db.MustRecordRuleRun(t, ctx, deletedOrg.ID, orphanRule.ID, "complete", before)
	kept["deleted org"] = db.MustRecordRuleRun(t, ctx, deletedOrg.ID, orphanRule.ID, "complete", after)

	n, err := db.AppStore.CleanupAlertRuleRuns(ctx, cutoff, 100)
	if err != nil {
		t.Fatalf("CleanupAlertRuleRuns: %v", err)
	}
	if n != int64(len(expired)) {
		t.Errorf("deleted = %d, want %d", n, len(expired))
	}
	left := ruleRunIDs(t, ctx, db)
	for name, id := range expired {
		if left[id] {
			t.Errorf("%s: the run started before the cutoff was kept", name)
		}
	}
	for name, id := range kept {
		if !left[id] {
			t.Errorf("%s: the run not started before the cutoff was deleted", name)
		}
	}

	// A process that records the outcome of a deleted run gets no error and no row.
	interrupted := expired["running"]
	if err := db.AppStore.UpdateAlertRuleRun(ctx, interrupted, "complete", 1, 0, nil); err != nil {
		t.Errorf("UpdateAlertRuleRun of a deleted run: %v", err)
	}
	if ruleRunIDs(t, ctx, db)[interrupted] {
		t.Error("recording the outcome of a deleted run brought its row back")
	}
}

// TestCleanupAlertRuleRuns_OldestFirstInBatches deletes at most a batch at a time, the
// oldest runs first.
func TestCleanupAlertRuleRuns_OldestFirstInBatches(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	org := db.MustCreateOrg(t, ctx, "RuleRunBatchOrg")
	rule := db.MustCreateAlertRule(t, ctx, org.ID, "BatchRule")

	cutoff := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	runs := make([]uuid.UUID, 5) // runs[i] is the i-th oldest, inserted newest first
	for i := len(runs) - 1; i >= 0; i-- {
		runs[i] = db.MustRecordRuleRun(t, ctx, org.ID, rule.ID, "complete", cutoff.Add(time.Duration(i-len(runs))*time.Hour))
	}
	deleted := 0
	for _, want := range []int64{2, 2, 1, 0} {
		n, err := db.AppStore.CleanupAlertRuleRuns(ctx, cutoff, 2)
		if err != nil {
			t.Fatalf("CleanupAlertRuleRuns: %v", err)
		}
		if n != want {
			t.Fatalf("batch deleted %d runs, want %d", n, want)
		}
		deleted += int(n)
		left := ruleRunIDs(t, ctx, db)
		for i, id := range runs {
			if left[id] != (i >= deleted) {
				t.Errorf("after %d deletions the run at place %d by age is there: %v, want %v", deleted, i, left[id], i >= deleted)
			}
		}
	}
}

// TestCleanupAlertRuleRuns_ReportsFailure requires an error from a cleanup that could not
// run: a count of 0 without one means that no expired run is left.
func TestCleanupAlertRuleRuns_ReportsFailure(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	if _, err := db.DB().ExecContext(t.Context(), "REVOKE DELETE ON alert_rule_runs FROM cvert_ops_app"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if n, err := db.AppStore.CleanupAlertRuleRuns(t.Context(), time.Now(), 10); err == nil || !strings.Contains(err.Error(), "cleanup alert_rule_runs") {
		t.Errorf("cleanup without the right to delete = %d, %v, want an error that names the cleanup", n, err)
	}
}

// explainedExec runs a statement sent with ExecContext under EXPLAIN ANALYZE and keeps its
// plan. It reports no affected rows.
type explainedExec struct {
	*sql.Tx
	plan []byte
}

func (e *explainedExec) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return driver.RowsAffected(0), e.QueryRowContext(ctx, "EXPLAIN (ANALYZE, FORMAT JSON) "+query, args...).Scan(&e.plan)
}

// rowsFoundInIndex returns how many rows of a plan a condition that contains cond found in the
// index. It fails the test if the plan reads the whole table.
func rowsFoundInIndex(t *testing.T, plan []byte, table, index, cond string) (found float64) {
	t.Helper()
	type node struct {
		Type     string  `json:"Node Type"`
		Relation string  `json:"Relation Name"`
		Index    string  `json:"Index Name"`
		Cond     string  `json:"Index Cond"`
		Rows     float64 `json:"Actual Rows"`
		Loops    float64 `json:"Actual Loops"`
		Plans    []node  `json:"Plans"`
	}
	var plans []struct{ Plan node }
	if err := json.Unmarshal(plan, &plans); err != nil || len(plans) != 1 {
		t.Fatalf("parse plan: %v\n%s", err, plan)
	}
	var check func(n node)
	check = func(n node) {
		if n.Type == "Seq Scan" && n.Relation == table {
			t.Error("the cleanup reads the whole table")
		}
		if n.Index == index && strings.Contains(n.Cond, cond) {
			found += n.Rows * n.Loops
		}
		for _, child := range n.Plans {
			check(child)
		}
	}
	check(plans[0].Plan)
	return found
}

// TestCleanupAlertRuleRuns_ReadsOnlyTheRunsItDeletes explains the cleanup as the app role
// over a month of runs, one day of which has expired. It must find the runs through the
// index on started_at and read no more than a batch of them, however many have expired. The
// runs lie scattered over the table, as they do once vacuumed space is used again.
func TestCleanupAlertRuleRuns_ReadsOnlyTheRunsItDeletes(t *testing.T) {
	t.Parallel()
	db := testutil.NewTestDB(t)
	ctx := context.Background()
	org := db.MustCreateOrg(t, ctx, "RuleRunPlanOrg")
	rule := db.MustCreateAlertRule(t, ctx, org.ID, "PlanRule")

	const days, perDay = 31, 1000
	start := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	// One statement: as many calls of the store method would take most of the test's time.
	if _, err := db.DB().ExecContext(ctx, `
		INSERT INTO alert_rule_runs (rule_id, org_id, path, status, started_at, finished_at)
		SELECT $1, $2, 'batch', 'complete', s, s
		FROM (SELECT $3::timestamptz + n * interval '1 day' / $4::int AS s FROM generate_series(0, $5::int - 1) n ORDER BY md5(n::text)) runs`,
		rule.ID, org.ID, start, perDay, days*perDay); err != nil {
		t.Fatalf("seed rule runs: %v", err)
	}
	if _, err := db.DB().ExecContext(ctx, "ANALYZE alert_rule_runs"); err != nil {
		t.Fatalf("analyze: %v", err)
	}

	for _, tc := range []struct {
		name      string
		batchSize int32
		want      float64
	}{
		{"more expired than a batch", 100, 100},
		{"fewer expired than a batch", 10000, perDay},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := db.AppStore.DB().BeginTx(ctx, nil)
			if err != nil {
				t.Fatalf("begin: %v", err)
			}
			defer func() { _ = tx.Rollback() }()
			if _, err := tx.ExecContext(ctx, "SET LOCAL app.bypass_rls = 'on'"); err != nil {
				t.Fatalf("set bypass_rls: %v", err)
			}
			explained := &explainedExec{Tx: tx}
			if _, err := generated.New(explained).CleanupAlertRuleRuns(ctx, generated.CleanupAlertRuleRunsParams{
				Cutoff: start.AddDate(0, 0, 1), BatchSize: tc.batchSize,
			}); err != nil {
				t.Fatalf("explain: %v", err)
			}
			found := rowsFoundInIndex(t, explained.plan, "alert_rule_runs", "alert_rule_runs_started_at_idx", "started_at <")
			if found != tc.want {
				t.Errorf("the index on started_at gave %v runs, want the %v to delete", found, tc.want)
			}
			if t.Failed() {
				t.Logf("plan: %s", explained.plan)
			}
		})
	}
}
