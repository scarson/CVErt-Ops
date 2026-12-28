// ABOUTME: Integration tests for store/notification_delivery.go — delivery job queue operations.
// ABOUTME: Uses testutil.NewTestDB; each test runs in its own container (t.Parallel).
package store_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/scarson/cvert-ops/internal/store"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// mustUpsertDelivery is a test helper that calls UpsertDelivery or fatals.
func mustUpsertDelivery(t *testing.T, s *testutil.TestDB, ctx context.Context, orgID, ruleID, chanID uuid.UUID, payload []byte, debounceSeconds int) {
	t.Helper()
	if err := s.UpsertDelivery(ctx, orgID, ruleID, chanID, payload, debounceSeconds); err != nil {
		t.Fatalf("UpsertDelivery: %v", err)
	}
}

// setupDeliveryFixture creates an org, alert rule, and notification channel for delivery tests.
// Returns orgID, ruleID, channelID.
func setupDeliveryFixture(t *testing.T, s *testutil.TestDB, ctx context.Context, orgSuffix string) (uuid.UUID, uuid.UUID, uuid.UUID) {
	t.Helper()
	org := s.MustCreateOrg(t, ctx, "NDOrg"+orgSuffix)
	rule := s.MustCreateAlertRule(t, ctx, org.ID, "NDRule"+orgSuffix)
	chanID, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "NDChan"+orgSuffix)
	return org.ID, rule.ID, chanID
}

// getDeliveryStatus reads the status of a delivery row by ID via raw SQL.
func getDeliveryStatus(t *testing.T, s *testutil.TestDB, ctx context.Context, id uuid.UUID) string {
	t.Helper()
	var status string
	row := s.DB().QueryRowContext(ctx, `SELECT status FROM notification_deliveries WHERE id=$1`, id)
	if err := row.Scan(&status); err != nil {
		t.Fatalf("getDeliveryStatus(%v): %v", id, err)
	}
	return status
}

// getAttemptCount reads the attempt_count of a delivery row by ID via raw SQL.
func getAttemptCount(t *testing.T, s *testutil.TestDB, ctx context.Context, id uuid.UUID) int {
	t.Helper()
	var count int
	row := s.DB().QueryRowContext(ctx, `SELECT attempt_count FROM notification_deliveries WHERE id=$1`, id)
	if err := row.Scan(&count); err != nil {
		t.Fatalf("getAttemptCount(%v): %v", id, err)
	}
	return count
}

// getPayloadLength returns the number of elements in the JSONB payload array for a delivery row.
func getPayloadLength(t *testing.T, s *testutil.TestDB, ctx context.Context, ruleID, chanID uuid.UUID) int {
	t.Helper()
	var raw []byte
	row := s.DB().QueryRowContext(ctx,
		`SELECT payload FROM notification_deliveries WHERE rule_id=$1 AND channel_id=$2 AND status='pending'`,
		ruleID, chanID)
	if err := row.Scan(&raw); err != nil {
		t.Fatalf("getPayloadLength: %v", err)
	}
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		t.Fatalf("getPayloadLength unmarshal: %v", err)
	}
	return len(items)
}

// resetAnyProcessingDelivery is a stuck-delivery threshold that selects every
// processing delivery, including one whose updated_at is ahead of now() because
// the database clock stepped backward.
const resetAnyProcessingDelivery = -time.Minute

// claimDeliveries claims every delivery written to be sent now, which atomically
// marks them processing.
func claimDeliveries(t *testing.T, s *testutil.TestDB, ctx context.Context) []store.ClaimedDelivery {
	t.Helper()
	var claimed []store.ClaimedDelivery
	s.ClaimUntilDeliveriesAttempted(t, ctx, func() {
		batch, err := s.ClaimPendingDeliveries(ctx, 10)
		if err != nil {
			t.Fatalf("ClaimPendingDeliveries: %v", err)
		}
		claimed = append(claimed, batch...)
	})
	return claimed
}

// claimAndMarkProcessing claims pending deliveries (which atomically marks them
// processing) and returns the claims, which the fenced delivery writes take.
func claimAndMarkProcessing(t *testing.T, s *testutil.TestDB, ctx context.Context) []store.ClaimedDelivery {
	t.Helper()
	claimed := claimDeliveries(t, s, ctx)
	if len(claimed) == 0 {
		t.Fatal("expected at least 1 claimed delivery, got 0")
	}
	return claimed
}

// mustCompleteDelivery completes a delivery under claim and fails the test unless
// the write updated the row.
func mustCompleteDelivery(t *testing.T, s *testutil.TestDB, ctx context.Context, claim store.ClaimedDelivery) {
	t.Helper()
	owned, err := s.CompleteDelivery(ctx, claim)
	if err != nil {
		t.Fatalf("CompleteDelivery: %v", err)
	}
	if !owned {
		t.Fatal("CompleteDelivery: owned = false, want true (the claim is current)")
	}
}

// mustRetryDelivery retries a delivery under claim and fails the test unless the
// write updated the row.
func mustRetryDelivery(t *testing.T, s *testutil.TestDB, ctx context.Context, claim store.ClaimedDelivery, backoffSeconds int, failure store.DeliveryFailure) {
	t.Helper()
	owned, err := s.RetryDelivery(ctx, claim, backoffSeconds, failure)
	if err != nil {
		t.Fatalf("RetryDelivery: %v", err)
	}
	if !owned {
		t.Fatal("RetryDelivery: owned = false, want true (the claim is current)")
	}
}

// mustExhaustDelivery marks a delivery failed under claim and fails the test unless
// the write updated the row.
func mustExhaustDelivery(t *testing.T, s *testutil.TestDB, ctx context.Context, claim store.ClaimedDelivery, failure store.DeliveryFailure) {
	t.Helper()
	owned, err := s.ExhaustDelivery(ctx, claim, failure)
	if err != nil {
		t.Fatalf("ExhaustDelivery: %v", err)
	}
	if !owned {
		t.Fatal("ExhaustDelivery: owned = false, want true (the claim is current)")
	}
}

func TestUpsertDelivery_CreatesThenDebounces(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID, ruleID, chanID := setupDeliveryFixture(t, s, ctx, "1")

	snapshot1 := []byte(`{"cve_id":"CVE-2024-0001"}`)
	snapshot2 := []byte(`{"cve_id":"CVE-2024-0002"}`)

	// First upsert: creates a new pending row.
	mustUpsertDelivery(t, s, ctx, orgID, ruleID, chanID, snapshot1, 0)

	count := s.CountPendingDeliveries(t, ctx, ruleID, chanID)
	if count != 1 {
		t.Fatalf("after first upsert: got %d pending rows, want 1", count)
	}

	// Second upsert for the same rule+channel: must debounce into the same row.
	mustUpsertDelivery(t, s, ctx, orgID, ruleID, chanID, snapshot2, 0)

	count = s.CountPendingDeliveries(t, ctx, ruleID, chanID)
	if count != 1 {
		t.Fatalf("after second upsert: got %d pending rows, want 1 (debounce)", count)
	}

	// Payload must contain both snapshots.
	payloadLen := getPayloadLength(t, s, ctx, ruleID, chanID)
	if payloadLen != 2 {
		t.Errorf("payload length = %d, want 2 (one per upsert)", payloadLen)
	}
}

// TestClaimAndMarkProcessing_DeliveryAheadOfDatabaseClock covers a delivery whose
// send_after is later than the next transaction's now(), the state left by the
// database clock stepping backward between the two transactions.
func TestClaimAndMarkProcessing_DeliveryAheadOfDatabaseClock(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID, ruleID, chanID := setupDeliveryFixture(t, s, ctx, "ClockAhead")
	mustUpsertDelivery(t, s, ctx, orgID, ruleID, chanID, []byte(`{"cve_id":"CVE-2025-8001"}`), 0)
	if _, err := s.DB().ExecContext(ctx,
		`UPDATE notification_deliveries SET send_after = now() + interval '300 milliseconds' WHERE rule_id = $1`,
		ruleID); err != nil {
		t.Fatalf("move send_after ahead of the database clock: %v", err)
	}

	if ids := claimAndMarkProcessing(t, s, ctx); len(ids) != 1 {
		t.Errorf("claimed deliveries = %d, want 1", len(ids))
	}
}

func TestClaimPendingDeliveries_SkipsNotReady(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID, ruleID, chanID := setupDeliveryFixture(t, s, ctx, "2")

	// Upsert with a 120s debounce: send_after is in the future, should not be claimed.
	mustUpsertDelivery(t, s, ctx, orgID, ruleID, chanID, []byte(`{"cve_id":"CVE-2024-0010"}`), 120)

	notReady, err := s.ClaimPendingDeliveries(ctx, 10)
	if err != nil {
		t.Fatalf("ClaimPendingDeliveries (not ready): %v", err)
	}
	if len(notReady) != 0 {
		t.Errorf("expected 0 claimed (debounce not expired), got %d", len(notReady))
	}

	// Set up a second fixture for the ready case (different rule+channel to avoid debounce conflict).
	orgID2, ruleID2, chanID2 := setupDeliveryFixture(t, s, ctx, "2b")
	mustUpsertDelivery(t, s, ctx, orgID2, ruleID2, chanID2, []byte(`{"cve_id":"CVE-2024-0011"}`), 0)

	ready := claimDeliveries(t, s, ctx)
	if len(ready) != 1 {
		t.Errorf("expected 1 claimed delivery, got %d", len(ready))
	}
	if ready[0].RuleID.UUID != ruleID2 {
		t.Errorf("claimed wrong delivery: ruleID=%v, want %v", ready[0].RuleID.UUID, ruleID2)
	}
	// Verify payload is present.
	if len(ready[0].Payload) == 0 {
		t.Error("claimed delivery has empty payload")
	}
}

func TestCompleteDelivery(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID, ruleID, chanID := setupDeliveryFixture(t, s, ctx, "3")
	mustUpsertDelivery(t, s, ctx, orgID, ruleID, chanID, []byte(`{"cve_id":"CVE-2024-0020"}`), 0)

	claimed := claimAndMarkProcessing(t, s, ctx)

	mustCompleteDelivery(t, s, ctx, claimed[0])

	status := getDeliveryStatus(t, s, ctx, claimed[0].ID)
	if status != "succeeded" {
		t.Errorf("status = %q, want succeeded", status)
	}
}

func TestRetryDelivery_IncreasesAttemptCount(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID, ruleID, chanID := setupDeliveryFixture(t, s, ctx, "4")
	mustUpsertDelivery(t, s, ctx, orgID, ruleID, chanID, []byte(`{"cve_id":"CVE-2024-0030"}`), 0)

	claimed := claimAndMarkProcessing(t, s, ctx)

	mustRetryDelivery(t, s, ctx, claimed[0], 5, store.DeliveryFailure{Detail: "connection refused", ForOrg: "connection refused"})

	status := getDeliveryStatus(t, s, ctx, claimed[0].ID)
	if status != "pending" {
		t.Errorf("status = %q, want pending", status)
	}

	attempts := getAttemptCount(t, s, ctx, claimed[0].ID)
	if attempts != 1 {
		t.Errorf("attempt_count = %d, want 1", attempts)
	}
}

func TestExhaustDelivery_SetsFailed(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID, ruleID, chanID := setupDeliveryFixture(t, s, ctx, "5")
	mustUpsertDelivery(t, s, ctx, orgID, ruleID, chanID, []byte(`{"cve_id":"CVE-2024-0040"}`), 0)

	claimed := claimAndMarkProcessing(t, s, ctx)

	initialAttempts := getAttemptCount(t, s, ctx, claimed[0].ID)

	mustExhaustDelivery(t, s, ctx, claimed[0], store.DeliveryFailure{Detail: "max retries exceeded", ForOrg: "max retries exceeded"})

	status := getDeliveryStatus(t, s, ctx, claimed[0].ID)
	if status != "failed" {
		t.Errorf("status = %q, want failed", status)
	}

	attempts := getAttemptCount(t, s, ctx, claimed[0].ID)
	if attempts != initialAttempts+1 {
		t.Errorf("attempt_count = %d, want %d", attempts, initialAttempts+1)
	}
}

func TestExhaustDelivery_OrgQueriesReturnOrgError(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID, ruleID, chanID := setupDeliveryFixture(t, s, ctx, "OrgErr")
	mustUpsertDelivery(t, s, ctx, orgID, ruleID, chanID, []byte(`{"cve_id":"CVE-2024-0041"}`), 0)
	claimed := claimAndMarkProcessing(t, s, ctx)

	failure := store.DeliveryFailure{
		Detail: "webhook POST: dial tcp 10.1.2.3:443: ip: 10.1.2.3 not found in allowlist",
		ForOrg: "delivery failed, cause withheld",
	}
	mustExhaustDelivery(t, s, ctx, claimed[0], failure)

	var detail string
	if err := s.DB().QueryRowContext(ctx,
		"SELECT last_error FROM notification_deliveries WHERE id=$1", claimed[0].ID).Scan(&detail); err != nil {
		t.Fatalf("scan last_error: %v", err)
	}
	if detail != failure.Detail {
		t.Errorf("last_error = %q, want %q", detail, failure.Detail)
	}

	d, err := s.GetDelivery(ctx, claimed[0].ID, orgID)
	if err != nil || d == nil {
		t.Fatalf("GetDelivery: %v, %v", d, err)
	}
	if d.LastErrorForOrg.String != failure.ForOrg {
		t.Errorf("GetDelivery LastErrorForOrg = %q, want %q", d.LastErrorForOrg.String, failure.ForOrg)
	}

	rows, err := s.ListDeliveries(ctx, orgID, uuid.Nil, uuid.Nil, "", time.Now().Add(24*time.Hour), uuid.Nil, 10)
	if err != nil {
		t.Fatalf("ListDeliveries: %v", err)
	}
	if len(rows) != 1 || rows[0].LastErrorForOrg.String != failure.ForOrg {
		t.Errorf("ListDeliveries = %+v, want one row with LastErrorForOrg %q", rows, failure.ForOrg)
	}
}

func TestExhaustDelivery_RejectsDetailWithoutOrgError(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID, ruleID, chanID := setupDeliveryFixture(t, s, ctx, "OrgErrPair")
	mustUpsertDelivery(t, s, ctx, orgID, ruleID, chanID, []byte(`{"cve_id":"CVE-2024-0042"}`), 0)
	claimed := claimAndMarkProcessing(t, s, ctx)

	// The CHECK constraint keeps last_error and last_error_for_org set together.
	if _, err := s.ExhaustDelivery(ctx, claimed[0], store.DeliveryFailure{Detail: "connection refused"}); err == nil {
		t.Fatal("ExhaustDelivery with no org error succeeded, want a check violation")
	}
}

func TestResetStuckDeliveries(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID, ruleID, chanID := setupDeliveryFixture(t, s, ctx, "6")
	mustUpsertDelivery(t, s, ctx, orgID, ruleID, chanID, []byte(`{"cve_id":"CVE-2024-0050"}`), 0)

	claimed := claimAndMarkProcessing(t, s, ctx)

	status := getDeliveryStatus(t, s, ctx, claimed[0].ID)
	if status != "processing" {
		t.Fatalf("expected processing after mark, got %q", status)
	}

	// A threshold below zero makes every processing row qualify.
	if err := s.ResetStuckDeliveries(ctx, resetAnyProcessingDelivery); err != nil {
		t.Fatalf("ResetStuckDeliveries: %v", err)
	}

	status = getDeliveryStatus(t, s, ctx, claimed[0].ID)
	if status != "pending" {
		t.Errorf("status after reset = %q, want pending", status)
	}
}

func TestReplayDelivery_ResetsFailedToZero(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID, ruleID, chanID := setupDeliveryFixture(t, s, ctx, "7")
	mustUpsertDelivery(t, s, ctx, orgID, ruleID, chanID, []byte(`{"cve_id":"CVE-2024-0060"}`), 0)

	claimed := claimAndMarkProcessing(t, s, ctx)

	// Exhaust the delivery to get it into status=failed.
	mustExhaustDelivery(t, s, ctx, claimed[0], store.DeliveryFailure{Detail: "permanent failure", ForOrg: "permanent failure"})

	status := getDeliveryStatus(t, s, ctx, claimed[0].ID)
	if status != "failed" {
		t.Fatalf("expected failed after exhaust, got %q", status)
	}

	// Replay: must reset to pending with attempt_count=0.
	if _, err := s.ReplayDelivery(ctx, claimed[0].ID, orgID); err != nil {
		t.Fatalf("ReplayDelivery: %v", err)
	}

	status = getDeliveryStatus(t, s, ctx, claimed[0].ID)
	if status != "pending" {
		t.Errorf("status after replay = %q, want pending", status)
	}

	attempts := getAttemptCount(t, s, ctx, claimed[0].ID)
	if attempts != 0 {
		t.Errorf("attempt_count after replay = %d, want 0", attempts)
	}
}

// orphanAgedFireTime is a fire time well before orphan recovery's bound, set on events a
// recovery scan must not skip for their age.
var orphanAgedFireTime = time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)

// agePastRecoveryBound sets first_fired_at and last_fired_at of each event to
// orphanAgedFireTime, so a recovery scan treats them as past its bound.
func agePastRecoveryBound(t *testing.T, s *testutil.TestDB, ctx context.Context, eventIDs ...uuid.UUID) {
	t.Helper()
	setFireTimes(t, s, ctx, orphanAgedFireTime, eventIDs...)
}

// setFireTimes sets first_fired_at and last_fired_at of each event to at.
func setFireTimes(t *testing.T, s *testutil.TestDB, ctx context.Context, at time.Time, eventIDs ...uuid.UUID) {
	t.Helper()
	res, err := s.DB().ExecContext(ctx,
		`UPDATE alert_events SET first_fired_at = $1, last_fired_at = $1 WHERE id = ANY($2::uuid[])`,
		at, pq.Array(eventIDs))
	if err != nil {
		t.Fatalf("set alert event fire times: %v", err)
	}
	if n, err := res.RowsAffected(); err != nil || n != int64(len(eventIDs)) {
		t.Fatalf("set fire times of %d alert events (%v), want %d", n, err, len(eventIDs))
	}
}

// orphanedEvents runs the recovery scan from the zero cursor with the database's now()
// as its bound, and returns the org ID of each event it returns, by event ID.
func orphanedEvents(t *testing.T, s *testutil.TestDB, ctx context.Context) map[uuid.UUID]uuid.UUID {
	t.Helper()
	var bound time.Time
	if err := s.DB().QueryRowContext(ctx, `SELECT now()`).Scan(&bound); err != nil {
		t.Fatalf("read now(): %v", err)
	}
	return orphanedBefore(t, s, ctx, bound)
}

// orphanedBefore runs the recovery scan from the zero cursor with bound, and returns the
// org ID of each event it returns, by event ID.
func orphanedBefore(t *testing.T, s *testutil.TestDB, ctx context.Context, bound time.Time) map[uuid.UUID]uuid.UUID {
	t.Helper()
	rows := orphanPage(t, s, ctx, time.Time{}, uuid.Nil, bound, 100)
	got := make(map[uuid.UUID]uuid.UUID, len(rows))
	for _, row := range rows {
		got[row.ID] = row.OrgID
	}
	return got
}

// orphanPage runs one page of the recovery scan, failing the test on an error.
func orphanPage(t *testing.T, s *testutil.TestDB, ctx context.Context, cursorTime time.Time, cursorID uuid.UUID, bound time.Time, limit int) []generated.OrphanedAlertEventsRow {
	t.Helper()
	rows, err := s.OrphanedAlertEvents(ctx, cursorTime, cursorID, bound, limit)
	if err != nil {
		t.Fatalf("OrphanedAlertEvents: %v", err)
	}
	return rows
}

// mustFanOutNow claims the event's payload with FanOutAlertEvent and no debounce, so its
// deliveries are due at once, and fails the test unless the call claimed it.
func mustFanOutNow(t *testing.T, s *testutil.TestDB, ctx context.Context, orgID, eventID uuid.UUID) {
	t.Helper()
	claimed, err := s.FanOutAlertEvent(ctx, orgID, eventID, false, 0)
	if err != nil || !claimed {
		t.Fatalf("FanOutAlertEvent(%s) = %v, %v, want claimed", eventID, claimed, err)
	}
}

// TestOrphanedAlertEvents returns an open event whose payload is owed and that fired
// before the bound. Once its payload is claimed, and also once the delivery the claim
// wrote has succeeded, the event is not returned.
func TestOrphanedAlertEvents(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	f := newFanoutFixture(t, ctx, s, "Orphan8", 1)
	const cveID = "CVE-2024-0070"
	eventID := f.fire(t, ctx, s, cveID, "h", fanoutPayloadFor(t, cveID, 0.1))
	agePastRecoveryBound(t, s, ctx, eventID)

	// With its payload owed, the event must appear in orphaned results.
	if orgID, ok := orphanedEvents(t, s, ctx)[eventID]; !ok || orgID != f.orgID {
		t.Errorf("owed event %s: returned %v with org %s, want returned with org %s", eventID, ok, orgID, f.orgID)
	}

	// The fan-out claims the payload: the event must NOT appear in orphaned results.
	mustFanOutNow(t, s, ctx, f.orgID, eventID)
	if _, ok := orphanedEvents(t, s, ctx)[eventID]; ok {
		t.Errorf("event %s returned for recovery after its payload was claimed", eventID)
	}

	// Its delivery succeeds: the event still must NOT appear.
	claimed := claimAndMarkProcessing(t, s, ctx)
	mustCompleteDelivery(t, s, ctx, claimed[0])
	if _, ok := orphanedEvents(t, s, ctx)[eventID]; ok {
		t.Errorf("event %s returned for recovery after its delivery succeeded", eventID)
	}
}

// TestOrphanedAlertEvents_ReopenedEventWithoutNewDelivery covers a reopen whose fan-out
// was lost: the original fire's succeeded delivery, older than the reopen, must not count
// for it. The reopen stores its own payload, which is owed.
func TestOrphanedAlertEvents_ReopenedEventWithoutNewDelivery(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	f := newFanoutFixture(t, ctx, s, "OrphReopen", 1)
	const cveID = "CVE-2024-0071"
	firstPayload, reopenPayload := fanoutPayloadFor(t, cveID, 0.1), fanoutPayloadFor(t, cveID, 0.2)

	// The original fire is fanned out and its delivery succeeds.
	eventID := f.fire(t, ctx, s, cveID, "h", firstPayload)
	mustFanOutNow(t, s, ctx, f.orgID, eventID)
	claimed := claimAndMarkProcessing(t, s, ctx)
	mustCompleteDelivery(t, s, ctx, claimed[0])

	// The event resolves and reopens; the reopen's fan-out is lost.
	f.resolve(t, ctx, s, cveID)
	if reopened := f.fire(t, ctx, s, cveID, "h", reopenPayload); reopened != eventID {
		t.Fatalf("reopen returned event %s, want %s", reopened, eventID)
	}
	agePastRecoveryBound(t, s, ctx, eventID)
	// The succeeded delivery predates the reopen's fire.
	if _, err := s.DB().ExecContext(ctx,
		`UPDATE notification_deliveries SET created_at = $1::timestamptz - interval '2 hours' WHERE org_id = $2 AND rule_id = $3`,
		orphanAgedFireTime, f.orgID, f.ruleID); err != nil {
		t.Fatalf("backdate original delivery: %v", err)
	}
	assertFanoutPayload(t, s, eventID, reopenPayload, "reopened event")

	if _, ok := orphanedEvents(t, s, ctx)[eventID]; !ok {
		t.Errorf("reopened event %s missing from orphaned results", eventID)
	}
}

// TestOrphanedAlertEvents_ResolutionDeliveryIsNotProofOfAlert covers an alert that never
// got a delivery row while another CVE on the same rule got a resolution notification.
func TestOrphanedAlertEvents_ResolutionDeliveryIsNotProofOfAlert(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	f := newFanoutFixture(t, ctx, s, "OrphanResolution", 1)
	const orphanCVE = "CVE-2024-0071"
	eventID := f.fire(t, ctx, s, orphanCVE, "h", fanoutPayloadFor(t, orphanCVE, 0.1))
	agePastRecoveryBound(t, s, ctx, eventID)

	if err := s.UpsertResolutionDelivery(ctx, f.orgID, f.ruleID, f.channels[0], []byte(`{"cve_id":"CVE-2024-0072"}`), 0); err != nil {
		t.Fatalf("UpsertResolutionDelivery: %v", err)
	}

	if _, ok := orphanedEvents(t, s, ctx)[eventID]; !ok {
		t.Errorf("%s missing from orphaned results: a resolution delivery does not show the alert was sent", orphanCVE)
	}
}

// TestOrphanedAlertEvents_FailedOrCancelledDeliveryIsNotOrphan covers events whose
// fan-out did create a delivery that later failed or was cancelled: recovery is for a
// fan-out that was lost, and a failed delivery is re-sent only by replay or admin
// retry. The claim set those events' payloads to null, so the delivery's status no
// longer matters. An event whose fan-out never ran is still recovered.
func TestOrphanedAlertEvents_FailedOrCancelledDeliveryIsNotOrphan(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	failed := newFanoutFixture(t, ctx, s, "OrphanFailed", 1)
	failedEvent := failed.fire(t, ctx, s, "CVE-2024-0073", "h", fanoutPayloadFor(t, "CVE-2024-0073", 0.1))
	agePastRecoveryBound(t, s, ctx, failedEvent)
	mustFanOutNow(t, s, ctx, failed.orgID, failedEvent)
	claimed := claimAndMarkProcessing(t, s, ctx)
	if len(claimed) != 1 {
		t.Fatalf("claimed %d deliveries, want 1", len(claimed))
	}
	mustExhaustDelivery(t, s, ctx, claimed[0], store.DeliveryFailure{
		Detail: "webhook POST: unexpected status 429", ForOrg: "webhook POST: unexpected status 429",
	})
	if got := getDeliveryStatus(t, s, ctx, claimed[0].ID); got != "failed" {
		t.Fatalf("failed fixture's delivery status = %q, want failed", got)
	}

	cancelled := newFanoutFixture(t, ctx, s, "OrphanCancelled", 1)
	cancelledEvent := cancelled.fire(t, ctx, s, "CVE-2024-0074", "h", fanoutPayloadFor(t, "CVE-2024-0074", 0.1))
	agePastRecoveryBound(t, s, ctx, cancelledEvent)
	mustFanOutNow(t, s, ctx, cancelled.orgID, cancelledEvent)
	if res, err := s.DB().ExecContext(ctx,
		`UPDATE notification_deliveries SET status = 'cancelled', batch_open = false WHERE rule_id = $1`, cancelled.ruleID); err != nil {
		t.Fatalf("cancel delivery: %v", err)
	} else if n, _ := res.RowsAffected(); n != 1 {
		t.Fatalf("cancelled %d deliveries, want 1", n)
	}

	lost := newFanoutFixture(t, ctx, s, "OrphanLost", 1)
	lostEvent := lost.fire(t, ctx, s, "CVE-2024-0075", "h", fanoutPayloadFor(t, "CVE-2024-0075", 0.1))
	agePastRecoveryBound(t, s, ctx, lostEvent)

	got := orphanedEvents(t, s, ctx)
	if _, ok := got[failedEvent]; ok {
		t.Error("event whose delivery failed is in orphaned results; recovery would send it again")
	}
	if _, ok := got[cancelledEvent]; ok {
		t.Error("event whose delivery was cancelled is in orphaned results; recovery would send it again")
	}
	if _, ok := got[lostEvent]; !ok {
		t.Errorf("event whose fan-out never ran missing from orphaned results %v", got)
	}
}

// pendingPayloadLengths returns each pending delivery's payload length for the rule, by kind.
func pendingPayloadLengths(t *testing.T, s *testutil.TestDB, ctx context.Context, ruleID uuid.UUID) map[string][]int {
	t.Helper()
	rows, err := s.DB().QueryContext(ctx,
		`SELECT kind, jsonb_array_length(payload) FROM notification_deliveries
		 WHERE rule_id = $1 AND status = 'pending' ORDER BY created_at`, ruleID)
	if err != nil {
		t.Fatalf("query pending deliveries: %v", err)
	}
	defer rows.Close() //nolint:errcheck
	lengths := make(map[string][]int)
	for rows.Next() {
		var kind string
		var length int
		if err := rows.Scan(&kind, &length); err != nil {
			t.Fatalf("scan pending delivery: %v", err)
		}
		lengths[kind] = append(lengths[kind], length)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate pending deliveries: %v", err)
	}
	return lengths
}

func TestUpsertResolutionDelivery_BatchesApartFromAlerts(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID, ruleID, chanID := setupDeliveryFixture(t, s, ctx, "ResolutionBatch")
	mustUpsertDelivery(t, s, ctx, orgID, ruleID, chanID, []byte(`{"cve_id":"CVE-2024-0080"}`), 300)
	for _, payload := range []string{`{"cve_id":"CVE-2024-0081"}`, `{"cve_id":"CVE-2024-0082"}`} {
		if err := s.UpsertResolutionDelivery(ctx, orgID, ruleID, chanID, []byte(payload), 300); err != nil {
			t.Fatalf("UpsertResolutionDelivery: %v", err)
		}
	}

	lengths := pendingPayloadLengths(t, s, ctx, ruleID)
	if got := lengths["alert"]; !slices.Equal(got, []int{1}) {
		t.Errorf("alert batches = %v, want one batch of 1", got)
	}
	if got := lengths["resolution"]; !slices.Equal(got, []int{2}) {
		t.Errorf("resolution batches = %v, want one batch of 2", got)
	}
}

func TestUpsertResolutionDelivery_ClaimClosesBatch(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID, ruleID, chanID := setupDeliveryFixture(t, s, ctx, "ResolutionClaim")
	if err := s.UpsertResolutionDelivery(ctx, orgID, ruleID, chanID, []byte(`{"cve_id":"CVE-2024-0083"}`), 0); err != nil {
		t.Fatalf("UpsertResolutionDelivery: %v", err)
	}

	claimed := claimDeliveries(t, s, ctx)
	if len(claimed) != 1 || claimed[0].Kind != "resolution" {
		t.Fatalf("claimed = %+v, want one delivery of kind resolution", claimed)
	}

	if err := s.UpsertResolutionDelivery(ctx, orgID, ruleID, chanID, []byte(`{"cve_id":"CVE-2024-0084"}`), 300); err != nil {
		t.Fatalf("UpsertResolutionDelivery after claim: %v", err)
	}
	if got := pendingPayloadLengths(t, s, ctx, ruleID)["resolution"]; !slices.Equal(got, []int{1}) {
		t.Errorf("resolution batches after claim = %v, want a new batch of 1", got)
	}
}

func TestResolutionDelivery_RequiresRule(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID, _, chanID := setupDeliveryFixture(t, s, ctx, "ResolutionRule")
	_, err := s.DB().ExecContext(ctx,
		`INSERT INTO notification_deliveries (org_id, channel_id, kind, payload) VALUES ($1, $2, 'resolution', '[]')`,
		orgID, chanID)
	if err == nil {
		t.Fatal("insert of a resolution delivery with no rule succeeded, want a check constraint error")
	}
}

func TestListDeliveries_FilterByStatus(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	// One org; two independent rule+channel pairs so each UpsertDelivery gets its own row.
	orgID, ruleID1, chanID1 := setupDeliveryFixture(t, s, ctx, "9a")
	rule2 := s.MustCreateAlertRule(t, ctx, orgID, "NDRule9b")
	chanID2, _ := mustCreateNotificationChannel(t, s, ctx, orgID, "NDChan9b")
	ruleID2 := rule2.ID

	// Row 1: will be left as pending.
	mustUpsertDelivery(t, s, ctx, orgID, ruleID1, chanID1, []byte(`{"cve_id":"CVE-2024-0080"}`), 0)
	// Row 2: will be claimed and completed → succeeded.
	mustUpsertDelivery(t, s, ctx, orgID, ruleID2, chanID2, []byte(`{"cve_id":"CVE-2024-0081"}`), 0)

	// Claim and complete only the second delivery.
	claimed := claimDeliveries(t, s, ctx)
	// Find the one for ruleID2.
	var claim2 *store.ClaimedDelivery
	for i := range claimed {
		if claimed[i].RuleID.UUID == ruleID2 {
			claim2 = &claimed[i]
		}
	}
	if claim2 == nil {
		t.Fatal("could not find claimed delivery for ruleID2")
	}
	// ClaimPendingDeliveries already marked the row as processing.
	mustCompleteDelivery(t, s, ctx, *claim2)

	// Keyset pagination sentinel: use a far-future cursor so all rows qualify.
	cursor := time.Now().Add(24 * time.Hour)

	// Filter by status=succeeded: only the completed row.
	succeeded, err := s.ListDeliveries(ctx, orgID, uuid.Nil, uuid.Nil, "succeeded", cursor, uuid.Nil, 10)
	if err != nil {
		t.Fatalf("ListDeliveries(succeeded): %v", err)
	}
	if len(succeeded) != 1 {
		t.Errorf("ListDeliveries(succeeded): got %d rows, want 1", len(succeeded))
	}
	if len(succeeded) > 0 && succeeded[0].Status != "succeeded" {
		t.Errorf("ListDeliveries(succeeded): status = %q, want succeeded", succeeded[0].Status)
	}

	// No status filter: both rows returned.
	all, err := s.ListDeliveries(ctx, orgID, uuid.Nil, uuid.Nil, "", cursor, uuid.Nil, 10)
	if err != nil {
		t.Fatalf("ListDeliveries(all): %v", err)
	}
	if len(all) != 2 {
		t.Errorf("ListDeliveries(all): got %d rows, want 2", len(all))
	}
}

func TestGetDelivery(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID, ruleID, chanID := setupDeliveryFixture(t, s, ctx, "10")
	mustUpsertDelivery(t, s, ctx, orgID, ruleID, chanID, []byte(`{"cve_id":"CVE-2024-0090"}`), 0)

	// Retrieve the delivery ID via raw SQL.
	var id uuid.UUID
	row := s.DB().QueryRowContext(ctx,
		`SELECT id FROM notification_deliveries WHERE rule_id=$1 AND channel_id=$2 AND status='pending'`,
		ruleID, chanID)
	if err := row.Scan(&id); err != nil {
		t.Fatalf("scan delivery id: %v", err)
	}

	// GetDelivery with correct org must return the row.
	delivery, err := s.GetDelivery(ctx, id, orgID)
	if err != nil {
		t.Fatalf("GetDelivery: %v", err)
	}
	if delivery == nil {
		t.Fatal("GetDelivery returned nil for existing delivery")
	}
	if delivery.ID != id {
		t.Errorf("GetDelivery ID = %v, want %v", delivery.ID, id)
	}
	if delivery.RuleID.UUID != ruleID {
		t.Errorf("GetDelivery RuleID = %v, want %v", delivery.RuleID.UUID, ruleID)
	}

	// GetDelivery with a random UUID must return nil (not found).
	notFound, err := s.GetDelivery(ctx, uuid.New(), orgID)
	if err != nil {
		t.Fatalf("GetDelivery(not found): %v", err)
	}
	if notFound != nil {
		t.Error("GetDelivery with unknown ID should return nil")
	}
}

func TestListDeliveries_CrossOrgIsolation(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID1, ruleID, chanID := setupDeliveryFixture(t, s, ctx, "XO1a")
	org2 := s.MustCreateOrg(t, ctx, "NDOrgXO1b")
	orgID2 := org2.ID

	mustUpsertDelivery(t, s, ctx, orgID1, ruleID, chanID, []byte(`{"cve_id":"CVE-2024-XO1"}`), 0)

	cursor := time.Now().Add(24 * time.Hour)

	// org1 sees its delivery.
	rows, err := s.ListDeliveries(ctx, orgID1, uuid.Nil, uuid.Nil, "", cursor, uuid.Nil, 10)
	if err != nil {
		t.Fatalf("ListDeliveries(org1): %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("org1 should see 1 delivery, got %d", len(rows))
	}

	// org2 must not see org1's deliveries.
	rows, err = s.ListDeliveries(ctx, orgID2, uuid.Nil, uuid.Nil, "", cursor, uuid.Nil, 10)
	if err != nil {
		t.Fatalf("ListDeliveries(wrong org): %v", err)
	}
	if len(rows) != 0 {
		t.Errorf("expected 0 deliveries for wrong org, got %d", len(rows))
	}
}

func TestGetDelivery_CrossOrgIsolation(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID1, ruleID, chanID := setupDeliveryFixture(t, s, ctx, "XO2a")
	org2 := s.MustCreateOrg(t, ctx, "NDOrgXO2b")
	orgID2 := org2.ID

	mustUpsertDelivery(t, s, ctx, orgID1, ruleID, chanID, []byte(`{"cve_id":"CVE-2024-XO2"}`), 0)

	// Get delivery ID via raw SQL.
	var deliveryID uuid.UUID
	row := s.DB().QueryRowContext(ctx,
		`SELECT id FROM notification_deliveries WHERE rule_id=$1 AND channel_id=$2 AND status='pending'`,
		ruleID, chanID)
	if err := row.Scan(&deliveryID); err != nil {
		t.Fatalf("scan delivery id: %v", err)
	}

	// org1 sees its delivery.
	d, err := s.GetDelivery(ctx, deliveryID, orgID1)
	if err != nil {
		t.Fatalf("GetDelivery(org1): %v", err)
	}
	if d == nil {
		t.Fatal("GetDelivery(org1) returned nil for existing delivery")
	}

	// org2 must not see org1's delivery.
	d, err = s.GetDelivery(ctx, deliveryID, orgID2)
	if err != nil {
		t.Fatalf("GetDelivery(wrong org): %v", err)
	}
	if d != nil {
		t.Error("GetDelivery with wrong org should return nil")
	}
}

func TestReplayDelivery_CrossOrgIsolation(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID1, ruleID, chanID := setupDeliveryFixture(t, s, ctx, "XO3a")
	org2 := s.MustCreateOrg(t, ctx, "NDOrgXO3b")
	orgID2 := org2.ID

	mustUpsertDelivery(t, s, ctx, orgID1, ruleID, chanID, []byte(`{"cve_id":"CVE-2024-XO3"}`), 0)

	claimed := claimAndMarkProcessing(t, s, ctx)
	mustExhaustDelivery(t, s, ctx, claimed[0], store.DeliveryFailure{Detail: "permanent failure", ForOrg: "permanent failure"})

	// org2 attempts to replay org1's delivery — should be a no-op.
	if _, err := s.ReplayDelivery(ctx, claimed[0].ID, orgID2); err != nil {
		t.Fatalf("ReplayDelivery(wrong org): %v", err)
	}

	// Delivery must still be failed (not replayed).
	status := getDeliveryStatus(t, s, ctx, claimed[0].ID)
	if status != "failed" {
		t.Errorf("delivery should still be failed after cross-org replay, got %q", status)
	}

	// org1 can replay its own delivery.
	if _, err := s.ReplayDelivery(ctx, claimed[0].ID, orgID1); err != nil {
		t.Fatalf("ReplayDelivery(org1): %v", err)
	}
	status = getDeliveryStatus(t, s, ctx, claimed[0].ID)
	if status != "pending" {
		t.Errorf("status after org1 replay = %q, want pending", status)
	}
}

func TestReplayDelivery_NoOpFromPending(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID, ruleID, chanID := setupDeliveryFixture(t, s, ctx, "RPNoOp1")
	mustUpsertDelivery(t, s, ctx, orgID, ruleID, chanID, []byte(`{"cve_id":"CVE-2024-RPNOOP"}`), 0)

	// Get delivery ID.
	var deliveryID uuid.UUID
	row := s.DB().QueryRowContext(ctx,
		`SELECT id FROM notification_deliveries WHERE rule_id=$1 AND channel_id=$2 AND status='pending'`,
		ruleID, chanID)
	if err := row.Scan(&deliveryID); err != nil {
		t.Fatalf("scan delivery id: %v", err)
	}

	// Replay from pending status should be a no-op (SQL guard: WHERE status IN ('failed', 'cancelled')).
	if _, err := s.ReplayDelivery(ctx, deliveryID, orgID); err != nil {
		t.Fatalf("ReplayDelivery(pending): %v", err)
	}

	// Status should still be pending (unchanged).
	status := getDeliveryStatus(t, s, ctx, deliveryID)
	if status != "pending" {
		t.Errorf("status after replay from pending = %q, want pending", status)
	}
}

func TestReplayDelivery_NoOpFromSucceeded(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID, ruleID, chanID := setupDeliveryFixture(t, s, ctx, "RPNoOp2")
	mustUpsertDelivery(t, s, ctx, orgID, ruleID, chanID, []byte(`{"cve_id":"CVE-2024-RPNOOP2"}`), 0)

	claimed := claimAndMarkProcessing(t, s, ctx)
	mustCompleteDelivery(t, s, ctx, claimed[0])

	// Replay from succeeded status should be a no-op.
	if _, err := s.ReplayDelivery(ctx, claimed[0].ID, orgID); err != nil {
		t.Fatalf("ReplayDelivery(succeeded): %v", err)
	}

	status := getDeliveryStatus(t, s, ctx, claimed[0].ID)
	if status != "succeeded" {
		t.Errorf("status after replay from succeeded = %q, want succeeded", status)
	}
}

func TestRetryDelivery_EmptyLastError(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID, ruleID, chanID := setupDeliveryFixture(t, s, ctx, "RetryEmpty")
	mustUpsertDelivery(t, s, ctx, orgID, ruleID, chanID, []byte(`{"cve_id":"CVE-2024-RETEMPTY"}`), 0)

	claimed := claimAndMarkProcessing(t, s, ctx)

	// Retry with empty lastError — should not error.
	mustRetryDelivery(t, s, ctx, claimed[0], 5, store.DeliveryFailure{})

	status := getDeliveryStatus(t, s, ctx, claimed[0].ID)
	if status != "pending" {
		t.Errorf("status after retry = %q, want pending", status)
	}
}

func TestResetStuckDeliveries_RecentlyUpdatedSurvives(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID, ruleID, chanID := setupDeliveryFixture(t, s, ctx, "StuckRecent")
	mustUpsertDelivery(t, s, ctx, orgID, ruleID, chanID, []byte(`{"cve_id":"CVE-2024-STUCKRECENT"}`), 0)

	claimed := claimAndMarkProcessing(t, s, ctx)

	// Reset with a 1-hour threshold: recently-updated rows should NOT be reset.
	if err := s.ResetStuckDeliveries(ctx, 1*time.Hour); err != nil {
		t.Fatalf("ResetStuckDeliveries(1h): %v", err)
	}

	// Should still be processing (not reset).
	status := getDeliveryStatus(t, s, ctx, claimed[0].ID)
	if status != "processing" {
		t.Errorf("recently-updated delivery should survive 1h reset, got %q", status)
	}
}

func TestListDeliveries_FilterByRuleAndChannel(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID, ruleID1, chanID1 := setupDeliveryFixture(t, s, ctx, "FilterRC1")
	rule2 := s.MustCreateAlertRule(t, ctx, orgID, "FilterRule2")
	chanID2, _ := mustCreateNotificationChannel(t, s, ctx, orgID, "FilterChan2")

	mustUpsertDelivery(t, s, ctx, orgID, ruleID1, chanID1, []byte(`{"cve_id":"CVE-2024-F1"}`), 0)
	mustUpsertDelivery(t, s, ctx, orgID, rule2.ID, chanID2, []byte(`{"cve_id":"CVE-2024-F2"}`), 0)

	cursor := time.Now().Add(24 * time.Hour)

	// Filter by ruleID1: should return only the first delivery.
	byRule, err := s.ListDeliveries(ctx, orgID, ruleID1, uuid.Nil, "", cursor, uuid.Nil, 10)
	if err != nil {
		t.Fatalf("ListDeliveries(by rule): %v", err)
	}
	if len(byRule) != 1 {
		t.Errorf("filter by ruleID1: got %d rows, want 1", len(byRule))
	}

	// Filter by chanID2: should return only the second delivery.
	byChan, err := s.ListDeliveries(ctx, orgID, uuid.Nil, chanID2, "", cursor, uuid.Nil, 10)
	if err != nil {
		t.Fatalf("ListDeliveries(by channel): %v", err)
	}
	if len(byChan) != 1 {
		t.Errorf("filter by chanID2: got %d rows, want 1", len(byChan))
	}

	// Filter by both ruleID1 + chanID2: should return 0 (no match).
	byBoth, err := s.ListDeliveries(ctx, orgID, ruleID1, chanID2, "", cursor, uuid.Nil, 10)
	if err != nil {
		t.Fatalf("ListDeliveries(mismatched rule+channel): %v", err)
	}
	if len(byBoth) != 0 {
		t.Errorf("mismatched rule+channel filter: got %d rows, want 0", len(byBoth))
	}
}

func TestOrphanedAlertEvents_SuppressedAndNonMatchingExcluded(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	f := newFanoutFixture(t, ctx, s, "OrphFilter", 1)

	// A suppressed event: recorded while the org is suspended, so it stores no payload.
	s.SetOrgSuspended(t, ctx, f.orgID, true)
	suppressed := mustRecordFire(t, ctx, s, f.orgID, f.ruleID, "CVE-SUPPRESS-1", "h", fanoutPayloadFor(t, "CVE-SUPPRESS-1", 0.1))
	if suppressed.ID == uuid.Nil || !suppressed.Suppressed {
		t.Fatalf("fire while suspended = %+v, want a suppressed event", suppressed)
	}
	s.SetOrgSuspended(t, ctx, f.orgID, false)
	assertFanoutPayload(t, s, suppressed.ID, nil, "suppressed event")

	// A non-matching (resolved) event with a leftover payload: recorded, then resolved.
	nonMatching := f.fire(t, ctx, s, "CVE-NOMATCH-1", "h", fanoutPayloadFor(t, "CVE-NOMATCH-1", 0.1))
	f.resolve(t, ctx, s, "CVE-NOMATCH-1")
	if e := readAlertEventState(t, s, nonMatching); e.LastMatchState {
		t.Fatalf("event %s is open after the resolve, want resolved", nonMatching)
	}
	if readFanoutPayload(t, s, nonMatching) == nil {
		t.Fatalf("resolved event %s has no payload, want its leftover payload", nonMatching)
	}

	// An eligible control: an open event whose payload is owed.
	control := f.fire(t, ctx, s, "CVE-CONTROL-1", "h", fanoutPayloadFor(t, "CVE-CONTROL-1", 0.1))
	agePastRecoveryBound(t, s, ctx, suppressed.ID, nonMatching, control)

	got := orphanedEvents(t, s, ctx)
	if _, ok := got[suppressed.ID]; ok {
		t.Error("suppressed events should be excluded from orphaned results")
	}
	if _, ok := got[nonMatching]; ok {
		t.Error("non-matching events (last_match_state=false) should be excluded from orphaned results")
	}
	if _, ok := got[control]; !ok {
		t.Errorf("owed open control event missing from orphaned results %v", got)
	}
}

func TestInsertDigestDelivery(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "DigestDelivOrg")
	report := mustCreateScheduledReport(t, s, ctx, org.ID, "DigestReport")
	chanID, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "DigestChan")

	payload := json.RawMessage(`[{"cve_id":"CVE-2025-0001","severity":"HIGH"}]`)
	if err := s.InsertDigestDelivery(ctx, org.ID, report.ID, chanID, payload); err != nil {
		t.Fatalf("InsertDigestDelivery: %v", err)
	}

	// Verify a delivery row was created with kind='digest'.
	var kind, status string
	var reportID *uuid.UUID
	row := s.DB().QueryRowContext(ctx,
		`SELECT kind, status, report_id FROM notification_deliveries WHERE channel_id=$1 AND report_id=$2`,
		chanID, report.ID)
	if err := row.Scan(&kind, &status, &reportID); err != nil {
		t.Fatalf("scan digest delivery row: %v", err)
	}
	if kind != "digest" {
		t.Errorf("kind = %q, want digest", kind)
	}
	if status != "pending" {
		t.Errorf("status = %q, want pending", status)
	}
	if reportID == nil || *reportID != report.ID {
		t.Errorf("report_id = %v, want %v", reportID, report.ID)
	}

	// The next digest for the same report and channel gets its own row while the
	// first is still pending, so neither digest's payload is lost.
	if err := s.InsertDigestDelivery(ctx, org.ID, report.ID, chanID, payload); err != nil {
		t.Fatalf("InsertDigestDelivery (second digest): %v", err)
	}

	var count int
	countRow := s.DB().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM notification_deliveries WHERE channel_id=$1 AND report_id=$2 AND status='pending'`,
		chanID, report.ID)
	if err := countRow.Scan(&count); err != nil {
		t.Fatalf("count digest deliveries: %v", err)
	}
	if count != 2 {
		t.Errorf("pending digest delivery rows = %d, want 2", count)
	}
}

// TestRetryDigestDelivery_NewerDigestPending covers a digest delivery that fails
// while the next digest for the same report and channel is already pending. The
// retry must return the failed delivery to pending rather than leave it stuck in
// processing.
func TestRetryDigestDelivery_NewerDigestPending(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "DigestRetryOrg")
	report := mustCreateScheduledReport(t, s, ctx, org.ID, "DigestRetryReport")
	chanID, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "DigestRetryChan")

	payload := json.RawMessage(`[{"cve_id":"CVE-2025-0001","severity":"HIGH"}]`)
	if err := s.InsertDigestDelivery(ctx, org.ID, report.ID, chanID, payload); err != nil {
		t.Fatalf("InsertDigestDelivery (first digest): %v", err)
	}
	claimed := claimDeliveries(t, s, ctx)
	var first *store.ClaimedDelivery
	for i := range claimed {
		if claimed[i].ReportID.Valid && claimed[i].ReportID.UUID == report.ID {
			first = &claimed[i]
		}
	}
	if first == nil {
		t.Fatal("first digest delivery was not claimed")
	}

	if err := s.InsertDigestDelivery(ctx, org.ID, report.ID, chanID, payload); err != nil {
		t.Fatalf("InsertDigestDelivery (second digest): %v", err)
	}
	failure := store.DeliveryFailure{Detail: "smtp unavailable", ForOrg: "smtp unavailable"}
	mustRetryDelivery(t, s, ctx, *first, 60, failure)

	var status string
	if err := s.DB().QueryRowContext(ctx,
		`SELECT status FROM notification_deliveries WHERE id = $1`, first.ID).Scan(&status); err != nil {
		t.Fatalf("scan first digest status: %v", err)
	}
	if status != "pending" {
		t.Errorf("first digest status = %q, want pending", status)
	}
}

// countAlertDeliveries counts the deliveries for a (rule_id, channel_id) pair in the given status.
func countAlertDeliveries(t *testing.T, s *testutil.TestDB, ctx context.Context, ruleID, chanID uuid.UUID, status string) int {
	t.Helper()
	var count int
	row := s.DB().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM notification_deliveries WHERE rule_id=$1 AND channel_id=$2 AND status=$3`,
		ruleID, chanID, status)
	if err := row.Scan(&count); err != nil {
		t.Fatalf("countAlertDeliveries: %v", err)
	}
	return count
}

// assertPendingAlertCVEs checks that the pending deliveries for a (rule_id, channel_id)
// pair hold exactly the given CVE IDs, across all of their payloads.
func assertPendingAlertCVEs(t *testing.T, s *testutil.TestDB, ctx context.Context, ruleID, chanID uuid.UUID, want ...string) {
	t.Helper()
	rows, err := s.DB().QueryContext(ctx, `
		SELECT elem->>'cve_id'
		FROM notification_deliveries nd, jsonb_array_elements(nd.payload) AS elem
		WHERE nd.rule_id=$1 AND nd.channel_id=$2 AND nd.status='pending'
		ORDER BY 1`, ruleID, chanID)
	if err != nil {
		t.Fatalf("assertPendingAlertCVEs: %v", err)
	}
	defer rows.Close() //nolint:errcheck
	var got []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatalf("assertPendingAlertCVEs scan: %v", err)
		}
		got = append(got, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("assertPendingAlertCVEs rows: %v", err)
	}
	if !slices.Equal(got, want) {
		t.Errorf("pending CVEs = %v, want %v", got, want)
	}
}

// TestRetryAlertDelivery_NewerBatchPending covers an alert delivery that fails
// while a newer batch for the same rule and channel is already pending. The newer
// batch was inserted while the first one was in flight. The retry must return the
// failed CVE to pending rather than leave it stuck in processing.
func TestRetryAlertDelivery_NewerBatchPending(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID, ruleID, chanID := setupDeliveryFixture(t, s, ctx, "RetryBatch")
	mustUpsertDelivery(t, s, ctx, orgID, ruleID, chanID, []byte(`{"cve_id":"CVE-2025-1001"}`), 0)
	claimed := claimAndMarkProcessing(t, s, ctx)
	mustUpsertDelivery(t, s, ctx, orgID, ruleID, chanID, []byte(`{"cve_id":"CVE-2025-1002"}`), 0)

	failure := store.DeliveryFailure{Detail: "connection refused", ForOrg: "connection refused"}
	mustRetryDelivery(t, s, ctx, claimed[0], 60, failure)

	if n := countAlertDeliveries(t, s, ctx, ruleID, chanID, "processing"); n != 0 {
		t.Errorf("processing deliveries = %d, want 0", n)
	}
	assertPendingAlertCVEs(t, s, ctx, ruleID, chanID, "CVE-2025-1001", "CVE-2025-1002")
}

// TestUpsertDelivery_SkipsRetryingBatch covers a CVE that matches while an earlier
// batch for the same rule and channel waits out a retry backoff. The CVE must start
// its own batch, so it neither shortens the backoff nor inherits the attempt count.
func TestUpsertDelivery_SkipsRetryingBatch(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID, ruleID, chanID := setupDeliveryFixture(t, s, ctx, "RetryingBatch")
	mustUpsertDelivery(t, s, ctx, orgID, ruleID, chanID, []byte(`{"cve_id":"CVE-2025-7001"}`), 0)
	claimed := claimAndMarkProcessing(t, s, ctx)
	failure := store.DeliveryFailure{Detail: "connection refused", ForOrg: "connection refused"}
	mustRetryDelivery(t, s, ctx, claimed[0], 3600, failure)

	mustUpsertDelivery(t, s, ctx, orgID, ruleID, chanID, []byte(`{"cve_id":"CVE-2025-7002"}`), 0)

	if n := countAlertDeliveries(t, s, ctx, ruleID, chanID, "pending"); n != 2 {
		t.Fatalf("pending deliveries = %d, want 2 (retrying batch and a fresh one)", n)
	}
	var payload []byte
	var backoffLeft float64
	if err := s.DB().QueryRowContext(ctx,
		`SELECT payload, EXTRACT(EPOCH FROM send_after - now()) FROM notification_deliveries WHERE id=$1`,
		claimed[0].ID).Scan(&payload, &backoffLeft); err != nil {
		t.Fatalf("read retrying batch: %v", err)
	}
	if string(payload) != `[{"cve_id": "CVE-2025-7001"}]` {
		t.Errorf("retrying batch payload = %s, want only CVE-2025-7001", payload)
	}
	if backoffLeft < 3000 {
		t.Errorf("retrying batch backoff left = %.0fs, want about 3600s", backoffLeft)
	}
}

// TestResetStuckDeliveries_NewerAlertBatchPending covers a stuck alert delivery
// whose rule and channel already have a newer pending batch. Recovery must reset
// it, and must still reset the stuck deliveries of other rules and channels.
func TestResetStuckDeliveries_NewerAlertBatchPending(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID, ruleID, chanID := setupDeliveryFixture(t, s, ctx, "StuckBatch")
	otherOrgID, otherRuleID, otherChanID := setupDeliveryFixture(t, s, ctx, "StuckOther")
	mustUpsertDelivery(t, s, ctx, orgID, ruleID, chanID, []byte(`{"cve_id":"CVE-2025-2001"}`), 0)
	mustUpsertDelivery(t, s, ctx, otherOrgID, otherRuleID, otherChanID, []byte(`{"cve_id":"CVE-2025-2003"}`), 0)
	claimAndMarkProcessing(t, s, ctx)
	mustUpsertDelivery(t, s, ctx, orgID, ruleID, chanID, []byte(`{"cve_id":"CVE-2025-2002"}`), 0)

	if err := s.ResetStuckDeliveries(ctx, resetAnyProcessingDelivery); err != nil {
		t.Fatalf("ResetStuckDeliveries: %v", err)
	}

	if n := countAlertDeliveries(t, s, ctx, ruleID, chanID, "processing"); n != 0 {
		t.Errorf("processing deliveries = %d, want 0", n)
	}
	if n := countAlertDeliveries(t, s, ctx, otherRuleID, otherChanID, "processing"); n != 0 {
		t.Errorf("processing deliveries for the other rule = %d, want 0", n)
	}
	assertPendingAlertCVEs(t, s, ctx, ruleID, chanID, "CVE-2025-2001", "CVE-2025-2002")
	assertPendingAlertCVEs(t, s, ctx, otherRuleID, otherChanID, "CVE-2025-2003")
}

// TestResetStuckDeliveries_TwoAlertBatchesStuck covers two stuck alert deliveries
// for the same rule and channel: the second batch was claimed while the first was
// still in flight. Recovery resets both in one statement.
func TestResetStuckDeliveries_TwoAlertBatchesStuck(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID, ruleID, chanID := setupDeliveryFixture(t, s, ctx, "StuckTwo")
	mustUpsertDelivery(t, s, ctx, orgID, ruleID, chanID, []byte(`{"cve_id":"CVE-2025-3001"}`), 0)
	claimAndMarkProcessing(t, s, ctx)
	mustUpsertDelivery(t, s, ctx, orgID, ruleID, chanID, []byte(`{"cve_id":"CVE-2025-3002"}`), 0)
	claimAndMarkProcessing(t, s, ctx)

	if err := s.ResetStuckDeliveries(ctx, resetAnyProcessingDelivery); err != nil {
		t.Fatalf("ResetStuckDeliveries: %v", err)
	}

	if n := countAlertDeliveries(t, s, ctx, ruleID, chanID, "processing"); n != 0 {
		t.Errorf("processing deliveries = %d, want 0", n)
	}
	assertPendingAlertCVEs(t, s, ctx, ruleID, chanID, "CVE-2025-3001", "CVE-2025-3002")
}

// TestReplayAlertDelivery_NewerBatchPending covers replaying a failed alert
// delivery while a newer batch for the same rule and channel is pending.
func TestReplayAlertDelivery_NewerBatchPending(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID, ruleID, chanID := setupDeliveryFixture(t, s, ctx, "ReplayBatch")
	mustUpsertDelivery(t, s, ctx, orgID, ruleID, chanID, []byte(`{"cve_id":"CVE-2025-4001"}`), 0)
	claimed := claimAndMarkProcessing(t, s, ctx)
	failure := store.DeliveryFailure{Detail: "permanent failure", ForOrg: "permanent failure"}
	mustExhaustDelivery(t, s, ctx, claimed[0], failure)
	mustUpsertDelivery(t, s, ctx, orgID, ruleID, chanID, []byte(`{"cve_id":"CVE-2025-4002"}`), 0)

	if _, err := s.ReplayDelivery(ctx, claimed[0].ID, orgID); err != nil {
		t.Fatalf("ReplayDelivery: %v", err)
	}

	if n := countAlertDeliveries(t, s, ctx, ruleID, chanID, "failed"); n != 0 {
		t.Errorf("failed deliveries = %d, want 0", n)
	}
	assertPendingAlertCVEs(t, s, ctx, ruleID, chanID, "CVE-2025-4001", "CVE-2025-4002")
}

func TestDigestCVEs(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	since := time.Now().Add(-1 * time.Hour)

	// Ingest stamps each CVE as modified now, inside the period.
	s.IngestCVEs(t, ctx, "nvd", []testutil.CVESpec{
		// Critical: should match with and without the severity filter.
		{ID: "CVE-2025-1001", Status: "published", Severity: "critical", Description: "Critical vuln", CVSSv3: new(9.8)},
		// Low: should match only without the severity filter.
		{ID: "CVE-2025-1002", Status: "published", Severity: "low", Description: "Low vuln", CVSSv3: new(2.0)},
		// Critical but old: should NOT match (before since).
		{ID: "CVE-2025-1003", Status: "published", Severity: "critical", Description: "Old critical vuln", CVSSv3: new(9.5)},
	})
	s.SetModifiedCanonical(t, ctx, []string{"CVE-2025-1003"}, time.Now().Add(-2*time.Hour))

	// Test 1: No severity filter — should return 1001 and 1002 (not 1003, too old).
	all, err := s.DigestCVEs(ctx, store.DigestQuery{Since: since})
	if err != nil {
		t.Fatalf("DigestCVEs(all): %v", err)
	}
	found1001, found1002, found1003 := false, false, false
	for _, row := range all {
		switch row.CveID {
		case "CVE-2025-1001":
			found1001 = true
		case "CVE-2025-1002":
			found1002 = true
		case "CVE-2025-1003":
			found1003 = true
		}
	}
	if !found1001 {
		t.Error("DigestCVEs(all): expected CVE-2025-1001")
	}
	if !found1002 {
		t.Error("DigestCVEs(all): expected CVE-2025-1002")
	}
	if found1003 {
		t.Error("DigestCVEs(all): should not include CVE-2025-1003 (too old)")
	}

	// Test 2: Severity filter [critical, high] — only 1001 should match.
	filtered, err := s.DigestCVEs(ctx, store.DigestQuery{Since: since, Severities: []string{"critical", "high"}})
	if err != nil {
		t.Fatalf("DigestCVEs(critical,high): %v", err)
	}
	for _, row := range filtered {
		if row.CveID == "CVE-2025-1002" {
			t.Error("DigestCVEs(critical,high): should not include low-severity CVE-2025-1002")
		}
	}
	found1001 = false
	for _, row := range filtered {
		if row.CveID == "CVE-2025-1001" {
			found1001 = true
		}
	}
	if !found1001 {
		t.Error("DigestCVEs(critical,high): expected CVE-2025-1001")
	}
}

func TestDigestCVEs_ExcludesRejectedAndWithdrawn(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	since := time.Now().Add(-1 * time.Hour)
	s.IngestCVEs(t, ctx, "nvd", []testutil.CVESpec{
		{ID: "CVE-2025-1101", Status: "rejected", Severity: "critical", Description: "Rejected vuln"},
		{ID: "CVE-2025-1102", Status: "withdrawn", Severity: "high", Description: "Withdrawn vuln"},
		// The control: a published CVE is included.
		{ID: "CVE-2025-1103", Status: "published", Severity: "critical", Description: "Published vuln"},
	})

	rows, err := s.DigestCVEs(ctx, store.DigestQuery{Since: since})
	if err != nil {
		t.Fatalf("DigestCVEs: %v", err)
	}

	foundRejected, foundWithdrawn, foundPublished := false, false, false
	for _, row := range rows {
		switch row.CveID {
		case "CVE-2025-1101":
			foundRejected = true
		case "CVE-2025-1102":
			foundWithdrawn = true
		case "CVE-2025-1103":
			foundPublished = true
		}
	}
	if foundRejected {
		t.Error("rejected CVE should be excluded from DigestCVEs")
	}
	if foundWithdrawn {
		t.Error("withdrawn CVE should be excluded from DigestCVEs")
	}
	if !foundPublished {
		t.Error("published CVE should be included in DigestCVEs")
	}
}

// TestDigestCVEs_StatusFilter verifies the filter reads statuses as feeds send them:
// NVD sends "Rejected" and MITRE "REJECTED", and a CVE known only from a feed with
// no status, such as CISA KEV, has none.
func TestDigestCVEs_StatusFilter(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	cases := []struct {
		cveID  string
		source string
		status string // empty: the feed sends none, and the CVE's status is NULL
		want   bool
	}{
		{"CVE-2025-1201", "kev", "", true},
		{"CVE-2025-1202", "nvd", "Analyzed", true},
		{"CVE-2025-1203", "nvd", "Rejected", false},
		{"CVE-2025-1204", "mitre", "REJECTED", false},
		{"CVE-2025-1205", "nvd", "Withdrawn", false},
	}
	for _, tc := range cases {
		s.IngestCVEs(t, ctx, tc.source, []testutil.CVESpec{
			{ID: tc.cveID, Status: tc.status, Severity: "critical", Description: "status filter"},
		})
	}

	rows, err := s.DigestCVEs(ctx, store.DigestQuery{Since: time.Now().Add(-time.Hour)})
	if err != nil {
		t.Fatalf("DigestCVEs: %v", err)
	}
	found := map[string]bool{}
	for _, row := range rows {
		found[row.CveID] = true
	}
	for _, tc := range cases {
		if found[tc.cveID] != tc.want {
			t.Errorf("%s (%s status %q): in digest = %v, want %v", tc.cveID, tc.source, tc.status, found[tc.cveID], tc.want)
		}
	}
}

// TestDigestCVEs_SeverityMatchesStoredCase verifies a threshold, which is lowercase,
// filters and ranks values as feeds store them: NVD and MITRE uppercase, and a custom feed
// in whatever case its source sends.
func TestDigestCVEs_SeverityMatchesStoredCase(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	for _, tc := range []struct {
		cveID    string
		source   string
		severity string
		score    float64
	}{
		{"CVE-2025-1301", "nvd", "HIGH", 8.9},
		{"CVE-2025-1302", "mitre", "CRITICAL", 9.0},
		{"CVE-2025-1303", "custom-feed", "critical", 9.5},
		{"CVE-2025-1304", "nvd", "LOW", 2.0},
	} {
		s.IngestCVEs(t, ctx, tc.source, []testutil.CVESpec{{ID: tc.cveID, Severity: tc.severity, CVSSv3: &tc.score}})
	}

	rows, err := s.DigestCVEs(ctx, store.DigestQuery{Since: time.Now().Add(-time.Hour), Severities: []string{"critical", "high"}})
	if err != nil {
		t.Fatalf("DigestCVEs: %v", err)
	}
	var got []string
	for _, row := range rows {
		got = append(got, row.CveID)
	}
	want := []string{"CVE-2025-1303", "CVE-2025-1302", "CVE-2025-1301"}
	if !slices.Equal(got, want) {
		t.Fatalf("digest = %v, want %v", got, want)
	}
}

func TestDigestCVEs_ExcludesSentVersions(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	since := time.Now().Add(-1 * time.Hour)
	stampA := time.Now().Add(-10 * time.Minute).Truncate(time.Microsecond)
	stampB := time.Now().Add(-5 * time.Minute).Truncate(time.Microsecond)
	s.SeedTestCVE(t, "CVE-2025-SENT-A", "high", &testutil.SeedCVEOpts{DateModifiedCanonical: &stampA})
	s.SeedTestCVE(t, "CVE-2025-SENT-B", "high", &testutil.SeedCVEOpts{DateModifiedCanonical: &stampB})

	// A's current version was sent; B was sent at an earlier version only.
	sent := []store.DigestSentCVE{
		{CVEID: "CVE-2025-SENT-A", DateModifiedCanonical: stampA},
		{CVEID: "CVE-2025-SENT-B", DateModifiedCanonical: stampB.Add(-time.Minute)},
	}
	rows, err := s.DigestCVEs(ctx, store.DigestQuery{Since: since, Sent: sent})
	if err != nil {
		t.Fatalf("DigestCVEs: %v", err)
	}

	var gotB *store.DigestCVEsRow
	for i, row := range rows {
		switch row.CveID {
		case "CVE-2025-SENT-A":
			t.Error("CVE-2025-SENT-A: its current version was already sent and should be excluded")
		case "CVE-2025-SENT-B":
			gotB = &rows[i]
		}
	}
	if gotB == nil {
		t.Fatal("CVE-2025-SENT-B: a version other than the sent one should be included")
	}
	if !gotB.DateModifiedCanonical.Equal(stampB) {
		t.Errorf("CVE-2025-SENT-B date_modified_canonical = %v, want %v", gotB.DateModifiedCanonical, stampB)
	}
}

func TestDigestCVEs_SortOrder(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	since := time.Now().Add(-1 * time.Hour)

	// Ingest CVEs with different severities to verify sort order:
	// critical > high > medium > low, with CVSS v3 tiebreaker.
	cves := []testutil.CVESpec{
		{ID: "CVE-2025-1401", Status: "published", Severity: "low", Description: "Sort test", CVSSv3: new(2.0)},
		{ID: "CVE-2025-1402", Status: "published", Severity: "medium", Description: "Sort test", CVSSv3: new(5.0)},
		{ID: "CVE-2025-1403", Status: "published", Severity: "critical", Description: "Sort test", CVSSv3: new(9.0)},
		{ID: "CVE-2025-1404", Status: "published", Severity: "critical", Description: "Sort test", CVSSv3: new(10.0)},
		{ID: "CVE-2025-1405", Status: "published", Severity: "high", Description: "Sort test", CVSSv3: new(7.5)},
	}
	s.IngestCVEs(t, ctx, "nvd", cves)

	rows, err := s.DigestCVEs(ctx, store.DigestQuery{Since: since})
	if err != nil {
		t.Fatalf("DigestCVEs: %v", err)
	}

	// Extract just the sort-test CVEs in order.
	var sortIDs []string
	for _, row := range rows {
		for _, c := range cves {
			if row.CveID == c.ID {
				sortIDs = append(sortIDs, row.CveID)
			}
		}
	}

	// Expected order: critical (10.0) > critical (9.0) > high (7.5) > medium (5.0) > low (2.0)
	expected := []string{
		"CVE-2025-1404",
		"CVE-2025-1403",
		"CVE-2025-1405",
		"CVE-2025-1402",
		"CVE-2025-1401",
	}
	if len(sortIDs) != len(expected) {
		t.Fatalf("expected %d sort-test CVEs, got %d: %v", len(expected), len(sortIDs), sortIDs)
	}
	for i, id := range sortIDs {
		if id != expected[i] {
			t.Errorf("position %d: got %s, want %s", i, id, expected[i])
		}
	}
}

// TestDigestCVEs_TotalCountBeyondLimit checks that each row reports how many CVEs
// matched before the row limit cut the result, counting only CVEs the result
// itself could include.
func TestDigestCVEs_TotalCountBeyondLimit(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	since := time.Now().Add(-1 * time.Hour)
	stamp := time.Now().Add(-10 * time.Minute).Truncate(time.Microsecond)
	specs := []testutil.CVESpec{
		{ID: "CVE-2025-20500", Status: "published", Severity: "low"},
		{ID: "CVE-2025-20501", Status: "rejected", Severity: "high"},
		{ID: "CVE-2025-20502", Status: "published", Severity: "high"},
	}
	for i := range 500 {
		specs = append(specs, testutil.CVESpec{ID: fmt.Sprintf("CVE-2025-20%03d", i), Status: "published", Severity: "high"})
	}
	s.IngestCVEs(t, ctx, "nvd", specs)
	ids := make([]string, len(specs))
	for i, spec := range specs {
		ids[i] = spec.ID
	}
	s.SetModifiedCanonical(t, ctx, ids, stamp)
	sent := []store.DigestSentCVE{{CVEID: "CVE-2025-20502", DateModifiedCanonical: stamp}}

	cases := []struct {
		name       string
		severities []string
		wantRows   int
		wantTotal  int64
	}{
		{"all severities", nil, 500, 501},
		{"high and above", []string{"critical", "high"}, 500, 500},
		{"low only", []string{"low"}, 1, 1},
	}
	for _, tc := range cases {
		rows, err := s.DigestCVEs(ctx, store.DigestQuery{Since: since, Severities: tc.severities, Sent: sent})
		if err != nil {
			t.Fatalf("%s: DigestCVEs: %v", tc.name, err)
		}
		if len(rows) != tc.wantRows {
			t.Errorf("%s: got %d rows, want %d", tc.name, len(rows), tc.wantRows)
		}
		for _, row := range rows {
			if row.TotalCount != tc.wantTotal {
				t.Errorf("%s: %s total_count = %d, want %d", tc.name, row.CveID, row.TotalCount, tc.wantTotal)
				break
			}
		}
	}
}

// reclaimStuckDelivery returns every processing delivery to pending, as stuck-delivery
// recovery does, and claims the delivery with id again, so the earlier claim is stale.
func reclaimStuckDelivery(t *testing.T, s *testutil.TestDB, ctx context.Context, id uuid.UUID) store.ClaimedDelivery {
	t.Helper()
	if err := s.ResetStuckDeliveries(ctx, resetAnyProcessingDelivery); err != nil {
		t.Fatalf("ResetStuckDeliveries: %v", err)
	}
	return s.ClaimDeliveryWhenDue(t, ctx, id)
}

// TestClaimDeliveryWhenDue_DeliveryAheadOfDatabaseClock covers a delivery whose
// send_after is later than the next transaction's now(), the state left by the
// database clock stepping backward between the two transactions.
func TestClaimDeliveryWhenDue_DeliveryAheadOfDatabaseClock(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID, ruleID, chanID := setupDeliveryFixture(t, s, ctx, "WhenDue")
	mustUpsertDelivery(t, s, ctx, orgID, ruleID, chanID, []byte(`{"cve_id":"CVE-2025-9001"}`), 0)
	var id uuid.UUID
	if err := s.DB().QueryRowContext(ctx,
		`UPDATE notification_deliveries SET send_after = now() + interval '300 milliseconds'
		 WHERE channel_id = $1 RETURNING id`, chanID).Scan(&id); err != nil {
		t.Fatalf("move send_after ahead of the database clock: %v", err)
	}

	claim := s.ClaimDeliveryWhenDue(t, ctx, id)
	if claim.ID != id {
		t.Errorf("claimed delivery %v, want %v", claim.ID, id)
	}
	if st := readDeliveryState(t, s, ctx, id); st.status != "processing" || !st.lastAttemptedAt.Equal(claim.ClaimedAt) {
		t.Errorf("delivery = %+v, want processing under the claim %v", st, claim.ClaimedAt)
	}
}

// deliveryState is the part of a delivery row that the fenced writes change.
type deliveryState struct {
	status          string
	attemptCount    int
	lastAttemptedAt time.Time
	chunksSent      int
	destination     sql.NullString
	accepted        string // the recipients the mail server took the message for, as a Postgres array
	refused         string // the recipients it refused
	delivered       bool
	lastError       string
	lastErrorForOrg string
}

// readDeliveryState reads the part of a delivery that deliveryState holds.
func readDeliveryState(t *testing.T, s *testutil.TestDB, ctx context.Context, id uuid.UUID) deliveryState {
	t.Helper()
	var st deliveryState
	var lastAttempted sql.NullTime
	if err := s.DB().QueryRowContext(ctx,
		`SELECT status, attempt_count, last_attempted_at, chunks_sent, chunks_destination,
		        recipients_accepted::text, recipients_refused::text, delivered_at IS NOT NULL,
		        COALESCE(last_error, ''), COALESCE(last_error_for_org, '')
		 FROM notification_deliveries WHERE id = $1`, id).
		Scan(&st.status, &st.attemptCount, &lastAttempted, &st.chunksSent, &st.destination,
			&st.accepted, &st.refused, &st.delivered, &st.lastError, &st.lastErrorForOrg); err != nil {
		t.Fatalf("read delivery %v: %v", id, err)
	}
	st.lastAttemptedAt = lastAttempted.Time
	return st
}

// claimOneDelivery writes one alert delivery for a new fixture and claims it.
func claimOneDelivery(t *testing.T, s *testutil.TestDB, ctx context.Context, suffix string) store.ClaimedDelivery {
	t.Helper()
	orgID, ruleID, chanID := setupDeliveryFixture(t, s, ctx, suffix)
	mustUpsertDelivery(t, s, ctx, orgID, ruleID, chanID, []byte(`{"cve_id":"CVE-2025-9001"}`), 0)
	claimed := claimAndMarkProcessing(t, s, ctx)
	if len(claimed) != 1 {
		t.Fatalf("claimed %d deliveries, want 1", len(claimed))
	}
	return claimed[0]
}

// mustSendChunks begins a chunked delivery to destination under claim and records
// chunks 1 through n as sent, failing the test unless every write owns the row.
func mustSendChunks(t *testing.T, s *testutil.TestDB, ctx context.Context, claim store.ClaimedDelivery, destination string, n int) {
	t.Helper()
	alreadySent, owned, err := s.BeginChunkedDelivery(ctx, claim, destination)
	if err != nil || !owned {
		t.Fatalf("BeginChunkedDelivery = (%d, %v, %v), want owned", alreadySent, owned, err)
	}
	for sent := alreadySent + 1; sent <= n; sent++ {
		owned, err := s.RecordChunkSent(ctx, claim, destination, sent)
		if err != nil || !owned {
			t.Fatalf("RecordChunkSent(%d) = (%v, %v), want owned", sent, owned, err)
		}
	}
}

func TestClaimPendingDeliveries_ClaimedAtIsStoredAttemptTime(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	first := claimOneDelivery(t, s, ctx, "ClaimedAt")
	if stored := readDeliveryState(t, s, ctx, first.ID).lastAttemptedAt; !first.ClaimedAt.Equal(stored) {
		t.Errorf("ClaimedAt = %v, want the stored last_attempted_at %v", first.ClaimedAt, stored)
	}

	second := reclaimStuckDelivery(t, s, ctx, first.ID)
	if second.ClaimedAt.Equal(first.ClaimedAt) {
		t.Errorf("second claim ClaimedAt = %v, the same as the first claim's; want a different value", second.ClaimedAt)
	}
	if stored := readDeliveryState(t, s, ctx, first.ID).lastAttemptedAt; !second.ClaimedAt.Equal(stored) {
		t.Errorf("second claim ClaimedAt = %v, want the stored last_attempted_at %v", second.ClaimedAt, stored)
	}
}

// fencedDeliveryWrites are the terminal writes the worker makes under its claim, the
// return to pending, the record of an email's recipients, and the claim renewal before a
// chunk or an email is sent.
var fencedDeliveryWrites = []struct {
	name  string
	write func(ctx context.Context, s *testutil.TestDB, claim store.ClaimedDelivery) (bool, error)
}{
	{"complete", func(ctx context.Context, s *testutil.TestDB, claim store.ClaimedDelivery) (bool, error) {
		return s.CompleteDelivery(ctx, claim)
	}},
	{"retry", func(ctx context.Context, s *testutil.TestDB, claim store.ClaimedDelivery) (bool, error) {
		return s.RetryDelivery(ctx, claim, 60, store.DeliveryFailure{Detail: "connection refused", ForOrg: "connection refused"})
	}},
	{"exhaust", func(ctx context.Context, s *testutil.TestDB, claim store.ClaimedDelivery) (bool, error) {
		return s.ExhaustDelivery(ctx, claim, store.DeliveryFailure{Detail: "permanent failure", ForOrg: "permanent failure"})
	}},
	{"release", func(ctx context.Context, s *testutil.TestDB, claim store.ClaimedDelivery) (bool, error) {
		return s.ReleaseDelivery(ctx, claim, 5)
	}},
	{"record recipients", func(ctx context.Context, s *testutil.TestDB, claim store.ClaimedDelivery) (bool, error) {
		return s.RecordEmailRecipients(ctx, claim, []string{"a@example.com"}, []string{"b@example.com"})
	}},
	{"renew", func(ctx context.Context, s *testutil.TestDB, claim store.ClaimedDelivery) (bool, error) {
		return s.RenewDeliveryClaim(ctx, claim)
	}},
}

// TestFencedDeliveryWrites_StaleClaim covers a worker that finishes a delivery after
// stuck-delivery recovery returned it to pending and another worker claimed it. The
// late write must leave the row to the current claim.
func TestFencedDeliveryWrites_StaleClaim(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	// The subtests run one after another: each resets every processing delivery in
	// the shared database.
	for _, w := range fencedDeliveryWrites {
		t.Run(w.name, func(t *testing.T) {
			stale := claimOneDelivery(t, s, ctx, "Stale"+w.name)
			current := reclaimStuckDelivery(t, s, ctx, stale.ID)
			before := readDeliveryState(t, s, ctx, stale.ID)

			owned, err := w.write(ctx, s, stale)
			if err != nil {
				t.Fatalf("write with a stale claim: %v", err)
			}
			if owned {
				t.Error("write with a stale claim: owned = true, want false")
			}
			after := readDeliveryState(t, s, ctx, stale.ID)
			if after != before {
				t.Errorf("write with a stale claim changed the row: %+v, want %+v", after, before)
			}
			if after.status != "processing" || !after.lastAttemptedAt.Equal(current.ClaimedAt) {
				t.Errorf("write with a stale claim: row = %+v, want processing under the current claim %v", after, current.ClaimedAt)
			}
		})
	}
}

// TestFencedDeliveryWrites_NotProcessing covers a second terminal write under a claim
// whose delivery already succeeded.
func TestFencedDeliveryWrites_NotProcessing(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	// The subtests run one after another: each claims every due delivery in the
	// shared database.
	for _, w := range fencedDeliveryWrites {
		t.Run(w.name, func(t *testing.T) {
			claim := claimOneDelivery(t, s, ctx, "Done"+w.name)
			mustCompleteDelivery(t, s, ctx, claim)
			before := readDeliveryState(t, s, ctx, claim.ID)

			owned, err := w.write(ctx, s, claim)
			if err != nil {
				t.Fatalf("write on a succeeded delivery: %v", err)
			}
			if owned {
				t.Error("write on a succeeded delivery: owned = true, want false")
			}
			if after := readDeliveryState(t, s, ctx, claim.ID); after != before {
				t.Errorf("write on a succeeded delivery changed the row: %+v, want %+v", after, before)
			}
		})
	}
}

// mustRecordRecipients records an email's recipients under claim and fails the test unless
// the write updated the row.
func mustRecordRecipients(t *testing.T, s *testutil.TestDB, ctx context.Context, claim store.ClaimedDelivery, accepted, refused []string) {
	t.Helper()
	owned, err := s.RecordEmailRecipients(ctx, claim, accepted, refused)
	if err != nil || !owned {
		t.Fatalf("RecordEmailRecipients = (%v, %v), want (true, nil)", owned, err)
	}
}

// TestRecordEmailRecipients_KeptForTheRetry checks that the answers of every attempt add up
// and reach the claim of the next one, after a failure and after stuck-delivery recovery.
func TestRecordEmailRecipients_KeptForTheRetry(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	first := claimOneDelivery(t, s, ctx, "RecipientsKept")
	if len(first.RecipientsAccepted)+len(first.RecipientsRefused) != 0 {
		t.Errorf("first claim = %v accepted, %v refused, want none", first.RecipientsAccepted, first.RecipientsRefused)
	}
	mustRecordRecipients(t, s, ctx, first, []string{"a@example.com"}, nil)
	mustRetryDelivery(t, s, ctx, first, 0, store.DeliveryFailure{Detail: "d", ForOrg: "o"})

	second := s.ClaimDeliveryWhenDue(t, ctx, first.ID)
	mustRecordRecipients(t, s, ctx, second, []string{"c@example.com"}, []string{`"b, b"@example.com`})
	third := reclaimStuckDelivery(t, s, ctx, first.ID)
	if want := []string{"a@example.com", "c@example.com"}; !slices.Equal(third.RecipientsAccepted, want) {
		t.Errorf("accepted = %v, want %v", third.RecipientsAccepted, want)
	}
	if want := []string{`"b, b"@example.com`}; !slices.Equal(third.RecipientsRefused, want) {
		t.Errorf("refused = %v, want %v", third.RecipientsRefused, want)
	}
}

// TestDeliveryEnd_EmailRecipients checks how a delivery ends depending on whether its
// message reached anybody.
func TestDeliveryEnd_EmailRecipients(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	last := store.DeliveryFailure{Detail: "refused by the server", ForOrg: "refused"}
	reached := []string{"a@example.com"}

	// The subtests run one after another: each claims every due delivery in the shared
	// database.
	for _, tc := range []struct {
		name          string
		accepted      []string
		end           func(claim store.ClaimedDelivery) (bool, error)
		wantStatus    string
		wantDelivered bool
		wantAttempts  int
		wantError     string
		wantForOrg    string
	}{
		{"no further attempt, somebody reached", reached, func(c store.ClaimedDelivery) (bool, error) { return s.ExhaustDelivery(ctx, c, last) },
			"succeeded", true, 2, last.Detail, last.ForOrg},
		{"no further attempt, nobody reached", nil, func(c store.ClaimedDelivery) (bool, error) { return s.ExhaustDelivery(ctx, c, last) },
			"failed", false, 2, last.Detail, last.ForOrg},
		{"everybody reached", reached, func(c store.ClaimedDelivery) (bool, error) { return s.CompleteDelivery(ctx, c) },
			"succeeded", true, 1, "", ""},
		{"webhook accepted", nil, func(c store.ClaimedDelivery) (bool, error) { return s.CompleteDelivery(ctx, c) },
			"succeeded", true, 1, "first", "first for org"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claim := claimOneDelivery(t, s, ctx, "End"+tc.name)
			mustRetryDelivery(t, s, ctx, claim, 0, store.DeliveryFailure{Detail: "first", ForOrg: "first for org"})
			claim = s.ClaimDeliveryWhenDue(t, ctx, claim.ID)
			mustRecordRecipients(t, s, ctx, claim, tc.accepted, []string{"b@example.com"})
			if owned, err := tc.end(claim); err != nil || !owned {
				t.Fatalf("end = (%v, %v), want (true, nil)", owned, err)
			}
			st := readDeliveryState(t, s, ctx, claim.ID)
			if st.status != tc.wantStatus || st.delivered != tc.wantDelivered || st.attemptCount != tc.wantAttempts ||
				st.lastError != tc.wantError || st.lastErrorForOrg != tc.wantForOrg {
				t.Errorf("delivery = %+v, want %+v", st, tc)
			}
		})
	}
}

// TestSendAgain_AsksAboutRefusedRecipients checks that every way to send a failed delivery
// again forgets who was refused.
func TestSendAgain_AsksAboutRefusedRecipients(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for name, again := range map[string]func(s *testutil.TestDB, claim store.ClaimedDelivery) error{
		"replay": func(s *testutil.TestDB, c store.ClaimedDelivery) error {
			_, err := s.ReplayDelivery(ctx, c.ID, c.OrgID)
			return err
		},
		"admin": func(s *testutil.TestDB, c store.ClaimedDelivery) error {
			_, err := s.AdminRetryDelivery(ctx, c.ID)
			return err
		},
		"bulk": func(s *testutil.TestDB, _ store.ClaimedDelivery) error {
			_, err := s.AdminBulkRetryFailed(ctx, 10, nil)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := testutil.NewTestDB(t)
			claim := claimOneDelivery(t, s, ctx, "Again"+name)
			mustRecordRecipients(t, s, ctx, claim, nil, []string{"b@example.com"})
			mustExhaustDelivery(t, s, ctx, claim, store.DeliveryFailure{Detail: "refused", ForOrg: "refused"})
			if err := again(s, claim); err != nil {
				t.Fatal(err)
			}
			if st := readDeliveryState(t, s, ctx, claim.ID); st.status != "pending" || st.refused != "{}" {
				t.Errorf("delivery = %+v, want pending with no refused recipient", st)
			}
		})
	}
}

func TestBeginChunkedDelivery_FreshDelivery(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	claim := claimOneDelivery(t, s, ctx, "ChunkFresh")
	alreadySent, owned, err := s.BeginChunkedDelivery(ctx, claim, "dest-a")
	if err != nil || !owned || alreadySent != 0 {
		t.Fatalf("BeginChunkedDelivery = (%d, %v, %v), want (0, true, nil)", alreadySent, owned, err)
	}
	st := readDeliveryState(t, s, ctx, claim.ID)
	if st.chunksSent != 0 || st.destination.String != "dest-a" {
		t.Errorf("progress = %d chunks to %v, want 0 chunks to dest-a", st.chunksSent, st.destination)
	}
}

// TestBeginChunkedDelivery_RetryResumesAtSameDestination covers a delivery that
// failed after two chunks and is claimed again for the same destination.
func TestBeginChunkedDelivery_RetryResumesAtSameDestination(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	first := claimOneDelivery(t, s, ctx, "ChunkResume")
	mustSendChunks(t, s, ctx, first, "dest-a", 2)
	mustRetryDelivery(t, s, ctx, first, 0, store.DeliveryFailure{Detail: "chunk 3 of 5: timeout", ForOrg: "chunk 3 of 5: timeout"})
	if st := readDeliveryState(t, s, ctx, first.ID); st.chunksSent != 2 || st.destination.String != "dest-a" {
		t.Fatalf("progress after retry = %d chunks to %v, want 2 chunks to dest-a", st.chunksSent, st.destination)
	}

	second := s.ClaimDeliveryWhenDue(t, ctx, first.ID)
	alreadySent, owned, err := s.BeginChunkedDelivery(ctx, second, "dest-a")
	if err != nil || !owned || alreadySent != 2 {
		t.Errorf("BeginChunkedDelivery on the retry = (%d, %v, %v), want (2, true, nil)", alreadySent, owned, err)
	}
}

// TestBeginChunkedDelivery_StuckResetResumesAtSameDestination covers a delivery
// returned to pending by stuck-delivery recovery after one chunk.
func TestBeginChunkedDelivery_StuckResetResumesAtSameDestination(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	first := claimOneDelivery(t, s, ctx, "ChunkStuck")
	mustSendChunks(t, s, ctx, first, "dest-a", 1)
	second := reclaimStuckDelivery(t, s, ctx, first.ID)

	alreadySent, owned, err := s.BeginChunkedDelivery(ctx, second, "dest-a")
	if err != nil || !owned || alreadySent != 1 {
		t.Errorf("BeginChunkedDelivery after stuck reset = (%d, %v, %v), want (1, true, nil)", alreadySent, owned, err)
	}
}

// TestBeginChunkedDelivery_DestinationChangedRestarts covers a retry after the
// channel's format or URL changed: the chunks counted went somewhere else.
func TestBeginChunkedDelivery_DestinationChangedRestarts(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	first := claimOneDelivery(t, s, ctx, "ChunkMoved")
	mustSendChunks(t, s, ctx, first, "dest-a", 2)
	second := reclaimStuckDelivery(t, s, ctx, first.ID)

	alreadySent, owned, err := s.BeginChunkedDelivery(ctx, second, "dest-b")
	if err != nil || !owned || alreadySent != 0 {
		t.Fatalf("BeginChunkedDelivery to a changed destination = (%d, %v, %v), want (0, true, nil)", alreadySent, owned, err)
	}
	if st := readDeliveryState(t, s, ctx, first.ID); st.chunksSent != 0 || st.destination.String != "dest-b" {
		t.Errorf("progress = %d chunks to %v, want 0 chunks to dest-b", st.chunksSent, st.destination)
	}
}

func TestBeginChunkedDelivery_StaleClaim(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	stale := claimOneDelivery(t, s, ctx, "ChunkBeginStale")
	reclaimStuckDelivery(t, s, ctx, stale.ID)
	before := readDeliveryState(t, s, ctx, stale.ID)

	_, owned, err := s.BeginChunkedDelivery(ctx, stale, "dest-a")
	if err != nil || owned {
		t.Errorf("BeginChunkedDelivery with a stale claim = (owned %v, %v), want (false, nil)", owned, err)
	}
	if after := readDeliveryState(t, s, ctx, stale.ID); after != before {
		t.Errorf("BeginChunkedDelivery with a stale claim changed the row: %+v, want %+v", after, before)
	}
}

func TestRecordChunkSent_RefusesMismatchedProgress(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	claim := claimOneDelivery(t, s, ctx, "ChunkRecord")
	mustSendChunks(t, s, ctx, claim, "dest-a", 1)

	cases := []struct {
		name        string
		destination string
		sent        int
	}{
		{"skips a chunk", "dest-a", 3},
		{"repeats a chunk", "dest-a", 1},
		{"other destination", "dest-b", 2},
	}
	for _, tc := range cases {
		owned, err := s.RecordChunkSent(ctx, claim, tc.destination, tc.sent)
		if err != nil || owned {
			t.Errorf("%s: RecordChunkSent(%q, %d) = (%v, %v), want (false, nil)", tc.name, tc.destination, tc.sent, owned, err)
		}
	}
	if st := readDeliveryState(t, s, ctx, claim.ID); st.chunksSent != 1 || st.destination.String != "dest-a" {
		t.Errorf("progress = %d chunks to %v, want 1 chunk to dest-a", st.chunksSent, st.destination)
	}

	if _, err := s.RecordChunkSent(ctx, claim, "dest-a", 0); err == nil {
		t.Error("RecordChunkSent(0): got nil error, want an error (chunks are numbered from 1)")
	}
}

func TestRecordChunkSent_StaleClaim(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	stale := claimOneDelivery(t, s, ctx, "ChunkRecordStale")
	mustSendChunks(t, s, ctx, stale, "dest-a", 1)
	reclaimStuckDelivery(t, s, ctx, stale.ID)

	owned, err := s.RecordChunkSent(ctx, stale, "dest-a", 2)
	if err != nil || owned {
		t.Errorf("RecordChunkSent with a stale claim = (%v, %v), want (false, nil)", owned, err)
	}
	if st := readDeliveryState(t, s, ctx, stale.ID); st.chunksSent != 1 {
		t.Errorf("chunks_sent = %d, want 1", st.chunksSent)
	}
}

// TestChunkProgress_KeepsDeliveryFromStuckReset covers a long chunked delivery: each
// progress write refreshes updated_at, so stuck-delivery recovery leaves it alone.
func TestChunkProgress_KeepsDeliveryFromStuckReset(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	claim := claimOneDelivery(t, s, ctx, "ChunkKeepAlive")
	ageDelivery := func() {
		t.Helper()
		if _, err := s.DB().ExecContext(ctx,
			`UPDATE notification_deliveries SET updated_at = now() - interval '1 hour' WHERE id = $1`, claim.ID); err != nil {
			t.Fatalf("age delivery: %v", err)
		}
	}
	assertNotReset := func(step string) {
		t.Helper()
		if err := s.ResetStuckDeliveries(ctx, 30*time.Minute); err != nil {
			t.Fatalf("ResetStuckDeliveries: %v", err)
		}
		if st := readDeliveryState(t, s, ctx, claim.ID); st.status != "processing" {
			t.Errorf("after %s: status = %q, want processing (updated_at refreshed)", step, st.status)
		}
	}

	ageDelivery()
	if _, owned, err := s.BeginChunkedDelivery(ctx, claim, "dest-a"); err != nil || !owned {
		t.Fatalf("BeginChunkedDelivery = (%v, %v), want owned", owned, err)
	}
	assertNotReset("BeginChunkedDelivery")

	ageDelivery()
	if owned, err := s.RecordChunkSent(ctx, claim, "dest-a", 1); err != nil || !owned {
		t.Fatalf("RecordChunkSent = (%v, %v), want owned", owned, err)
	}
	assertNotReset("RecordChunkSent")
}

// TestRenewDeliveryClaim_RefreshesUpdatedAtUnderCurrentClaim covers the renewal before
// each chunk is sent: under the current claim it refreshes updated_at and changes
// nothing else, so stuck-delivery recovery leaves the delivery alone; under a stale
// claim it is refused and leaves updated_at as it was.
func TestRenewDeliveryClaim_RefreshesUpdatedAtUnderCurrentClaim(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	ageDelivery := func(id uuid.UUID) {
		t.Helper()
		if _, err := s.DB().ExecContext(ctx,
			`UPDATE notification_deliveries SET updated_at = now() - interval '1 hour' WHERE id = $1`, id); err != nil {
			t.Fatalf("age delivery: %v", err)
		}
	}
	updatedAgo := func(id uuid.UUID) time.Duration {
		t.Helper()
		var seconds float64
		if err := s.DB().QueryRowContext(ctx,
			`SELECT EXTRACT(EPOCH FROM now() - updated_at)::float8 FROM notification_deliveries WHERE id = $1`, id).
			Scan(&seconds); err != nil {
			t.Fatalf("read updated_at: %v", err)
		}
		return time.Duration(seconds * float64(time.Second))
	}

	stale := claimOneDelivery(t, s, ctx, "RenewClaim")
	mustSendChunks(t, s, ctx, stale, "dest-a", 1)
	current := reclaimStuckDelivery(t, s, ctx, stale.ID)

	ageDelivery(current.ID)
	owned, err := s.RenewDeliveryClaim(ctx, stale)
	if err != nil || owned {
		t.Errorf("RenewDeliveryClaim with a stale claim = (%v, %v), want (false, nil)", owned, err)
	}
	if ago := updatedAgo(current.ID); ago < 59*time.Minute {
		t.Errorf("after a refused renewal updated_at is %v old, want the hour it was aged by", ago)
	}

	before := readDeliveryState(t, s, ctx, current.ID)
	owned, err = s.RenewDeliveryClaim(ctx, current)
	if err != nil || !owned {
		t.Fatalf("RenewDeliveryClaim with the current claim = (%v, %v), want (true, nil)", owned, err)
	}
	if ago := updatedAgo(current.ID); ago > time.Minute {
		t.Errorf("after renewal updated_at is %v old, want refreshed", ago)
	}
	if after := readDeliveryState(t, s, ctx, current.ID); after != before {
		t.Errorf("renewal changed the row: %+v, want %+v", after, before)
	}
	if err := s.ResetStuckDeliveries(ctx, 30*time.Minute); err != nil {
		t.Fatalf("ResetStuckDeliveries: %v", err)
	}
	if st := readDeliveryState(t, s, ctx, current.ID); st.status != "processing" {
		t.Errorf("after renewal and a stuck reset: status = %q, want processing", st.status)
	}
}

// releasedDelivery is the part of a delivery row that ReleaseDelivery must change or keep.
type releasedDelivery struct {
	status          string
	batchOpen       bool
	attemptCount    int
	chunksSent      int
	destination     sql.NullString
	lastError       sql.NullString
	lastErrorForOrg sql.NullString
	delaySeconds    float64 // send_after - updated_at, both set by one statement
}

func readReleasedDelivery(t *testing.T, s *testutil.TestDB, ctx context.Context, id uuid.UUID) releasedDelivery {
	t.Helper()
	var st releasedDelivery
	if err := s.DB().QueryRowContext(ctx,
		`SELECT status, batch_open, attempt_count, chunks_sent, chunks_destination, last_error,
		        last_error_for_org, EXTRACT(EPOCH FROM send_after - updated_at)::float8
		 FROM notification_deliveries WHERE id = $1`, id).
		Scan(&st.status, &st.batchOpen, &st.attemptCount, &st.chunksSent, &st.destination,
			&st.lastError, &st.lastErrorForOrg, &st.delaySeconds); err != nil {
		t.Fatalf("read delivery %v: %v", id, err)
	}
	return st
}

// TestReleaseDelivery_KeepsProgressAttemptsAndError covers a delivery returned to
// pending without an attempt counted: a chunked delivery that used its time budget,
// or one whose org had no free delivery slot. Progress, the attempt count and the
// previous attempt's error are kept, and the delivery is due after the delay.
func TestReleaseDelivery_KeepsProgressAttemptsAndError(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	first := claimOneDelivery(t, s, ctx, "Release")
	mustSendChunks(t, s, ctx, first, "dest-a", 1)
	failure := store.DeliveryFailure{Detail: "chunk 2 of 3: timeout", ForOrg: "chunk 2 of 3: timeout"}
	mustRetryDelivery(t, s, ctx, first, 0, failure)
	second := s.ClaimDeliveryWhenDue(t, ctx, first.ID)
	mustSendChunks(t, s, ctx, second, "dest-a", 2)

	owned, err := s.ReleaseDelivery(ctx, second, 5)
	if err != nil || !owned {
		t.Fatalf("ReleaseDelivery = (%v, %v), want (true, nil)", owned, err)
	}
	want := releasedDelivery{
		status:          "pending",
		attemptCount:    1,
		chunksSent:      2,
		destination:     sql.NullString{String: "dest-a", Valid: true},
		lastError:       sql.NullString{String: failure.Detail, Valid: true},
		lastErrorForOrg: sql.NullString{String: failure.ForOrg, Valid: true},
		delaySeconds:    5,
	}
	if got := readReleasedDelivery(t, s, ctx, first.ID); got != want {
		t.Errorf("after release: %+v, want %+v", got, want)
	}

	// The 5s delay is checked above; the next claim need not wait it out.
	if _, err := s.DB().ExecContext(ctx,
		"UPDATE notification_deliveries SET send_after = now() - interval '1 minute' WHERE id = $1", first.ID); err != nil {
		t.Fatalf("make delivery due: %v", err)
	}
	third := s.ClaimDeliveryWhenDue(t, ctx, first.ID)
	alreadySent, owned, err := s.BeginChunkedDelivery(ctx, third, "dest-a")
	if err != nil || !owned || alreadySent != 2 {
		t.Errorf("BeginChunkedDelivery after release = (%d, %v, %v), want (2, true, nil)", alreadySent, owned, err)
	}
}

// TestReleaseDelivery_NegativeDelayIsNow covers a delay below zero: the delivery is
// due at once, not in the past.
func TestReleaseDelivery_NegativeDelayIsNow(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	claim := claimOneDelivery(t, s, ctx, "ReleaseNegative")
	if owned, err := s.ReleaseDelivery(ctx, claim, -30); err != nil || !owned {
		t.Fatalf("ReleaseDelivery = (%v, %v), want (true, nil)", owned, err)
	}
	if st := readReleasedDelivery(t, s, ctx, claim.ID); st.status != "pending" || st.delaySeconds != 0 {
		t.Errorf("after release: status %q, send_after %.3fs after updated_at; want pending, 0s", st.status, st.delaySeconds)
	}
}

// TestReplayDelivery_ResetsChunkProgress covers a manual replay, which sends every
// chunk again.
func TestReplayDelivery_ResetsChunkProgress(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	claim := claimOneDelivery(t, s, ctx, "ChunkReplay")
	mustSendChunks(t, s, ctx, claim, "dest-a", 2)
	mustExhaustDelivery(t, s, ctx, claim, store.DeliveryFailure{Detail: "permanent failure", ForOrg: "permanent failure"})

	if _, err := s.ReplayDelivery(ctx, claim.ID, claim.OrgID); err != nil {
		t.Fatalf("ReplayDelivery: %v", err)
	}
	st := readDeliveryState(t, s, ctx, claim.ID)
	if st.status != "pending" || st.chunksSent != 0 || st.destination.Valid {
		t.Errorf("after replay: %+v, want pending with 0 chunks and no destination", st)
	}
}

// TestRetryDelivery_BackoffAboveInt32Range covers a backoff too large for the int32
// parameter: it must schedule the retry far in the future, not wrap into the past. Where
// int has 32 bits no backoff is larger, and the test uses the largest there is.
func TestRetryDelivery_BackoffAboveInt32Range(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	claim := claimOneDelivery(t, s, ctx, "BackoffWrap")
	backoffSeconds := math.MaxInt32
	if strconv.IntSize > 32 {
		backoffSeconds += 10
	}
	mustRetryDelivery(t, s, ctx, claim, backoffSeconds, store.DeliveryFailure{Detail: "connection refused", ForOrg: "connection refused"})

	var backoffLeft float64
	if err := s.DB().QueryRowContext(ctx,
		`SELECT EXTRACT(EPOCH FROM send_after - now()) FROM notification_deliveries WHERE id = $1`,
		claim.ID).Scan(&backoffLeft); err != nil {
		t.Fatalf("read send_after: %v", err)
	}
	const tenYears = 10 * 365 * 24 * 60 * 60
	if backoffLeft < tenYears {
		t.Errorf("send_after is %.0fs from now, want more than ten years", backoffLeft)
	}
}

// TestChunkedDelivery_RejectsEmptyDestination covers a caller that passes no
// destination: progress must always name where the chunks went.
func TestChunkedDelivery_RejectsEmptyDestination(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	claim := claimOneDelivery(t, s, ctx, "ChunkNoDest")
	if _, _, err := s.BeginChunkedDelivery(ctx, claim, ""); err == nil {
		t.Error("BeginChunkedDelivery with an empty destination: got nil error, want an error")
	}
	mustSendChunks(t, s, ctx, claim, "dest-a", 0)
	if _, err := s.RecordChunkSent(ctx, claim, "", 1); err == nil {
		t.Error("RecordChunkSent with an empty destination: got nil error, want an error")
	}
	if st := readDeliveryState(t, s, ctx, claim.ID); st.chunksSent != 0 || st.destination.String != "dest-a" {
		t.Errorf("progress = %d chunks to %v, want 0 chunks to dest-a", st.chunksSent, st.destination)
	}
}

// TestOrphanedAlertEvents_SkipsSupersededEvent checks that recovery leaves out an event
// whose CVE has fired again for the rule at its newer, current material hash. That fire
// retires the older event's payload, here a fire recorded with delivery suppressed while
// the org was suspended, so recovery does not send the older version.
func TestOrphanedAlertEvents_SkipsSupersededEvent(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	f := newFanoutFixture(t, ctx, s, "superseded", 1)
	const cveID = "CVE-2024-0092"
	v := newCVEVersions(t, s, cveID)
	older := f.fire(t, ctx, s, cveID, v.at(5.0), fanoutPayloadFor(t, cveID, 0.1))
	agePastRecoveryBound(t, s, ctx, older)

	if _, ok := orphanedEvents(t, s, ctx)[older]; !ok {
		t.Fatalf("owed event not returned for recovery")
	}

	// The CVE fires again at a newer hash, recorded with delivery suppressed.
	newerHash := v.at(6.0)
	s.SetOrgSuspended(t, ctx, f.orgID, true)
	newer := mustRecordFire(t, ctx, s, f.orgID, f.ruleID, cveID, newerHash, fanoutPayloadFor(t, cveID, 0.2))
	if newer.ID == uuid.Nil || !newer.Suppressed {
		t.Fatalf("newer fire = %+v, want a suppressed event", newer)
	}
	s.SetOrgSuspended(t, ctx, f.orgID, false)
	agePastRecoveryBound(t, s, ctx, newer.ID)
	assertFanoutPayload(t, s, older, nil, "superseded event")

	got := orphanedEvents(t, s, ctx)
	if _, ok := got[older]; ok {
		t.Errorf("superseded event returned for recovery")
	}
	if _, ok := got[newer.ID]; ok {
		t.Errorf("suppressed newer event returned for recovery")
	}
}

// TestOrphanedAlertEvents_SkipsSuspendedOrg checks that recovery leaves a suspended
// org's events out of its scan: the fan-out claim refuses a suspended org, so recovery
// leaves the payload owed until the org is unsuspended, and then returns the event.
func TestOrphanedAlertEvents_SkipsSuspendedOrg(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	f := newFanoutFixture(t, ctx, s, "susp", 1)
	orgID := f.orgID
	eventID := f.fire(t, ctx, s, "CVE-2024-0091", "h", fanoutPayloadFor(t, "CVE-2024-0091", 0.1))
	agePastRecoveryBound(t, s, ctx, eventID)

	isOrphaned := func() bool {
		t.Helper()
		_, ok := orphanedEvents(t, s, ctx)[eventID]
		return ok
	}

	if _, err := s.DB().ExecContext(ctx, `UPDATE organizations SET suspended_at = now() WHERE id = $1`, orgID); err != nil {
		t.Fatalf("suspend: %v", err)
	}
	if isOrphaned() {
		t.Errorf("suspended org's event returned for recovery")
	}

	if _, err := s.DB().ExecContext(ctx, `UPDATE organizations SET suspended_at = NULL WHERE id = $1`, orgID); err != nil {
		t.Fatalf("unsuspend: %v", err)
	}
	if !isOrphaned() {
		t.Errorf("after unsuspend: event not returned for recovery")
	}
}

// orphanScanBound is the bound the recovery scan tests pass: an hour after
// orphanAgedFireTime, so an event aged to that time fired before it.
var orphanScanBound = orphanAgedFireTime.Add(time.Hour)

// alertDelivery is one alert delivery of a rule.
type alertDelivery struct {
	ID      uuid.UUID
	Status  string
	Entries []json.RawMessage
}

// ruleAlertDeliveries returns the rule's alert deliveries in every status, oldest first.
func ruleAlertDeliveries(t *testing.T, s *testutil.TestDB, ctx context.Context, ruleID uuid.UUID) []alertDelivery {
	t.Helper()
	rows, err := s.DB().QueryContext(ctx, `
		SELECT id, status, payload FROM notification_deliveries
		WHERE rule_id = $1 AND kind = 'alert' ORDER BY created_at, id`, ruleID)
	if err != nil {
		t.Fatalf("read alert deliveries: %v", err)
	}
	defer func() { _ = rows.Close() }()
	var deliveries []alertDelivery
	for rows.Next() {
		var d alertDelivery
		var raw []byte
		if err := rows.Scan(&d.ID, &d.Status, &raw); err != nil {
			t.Fatalf("scan alert delivery: %v", err)
		}
		if err := json.Unmarshal(raw, &d.Entries); err != nil {
			t.Fatalf("decode alert delivery payload %s: %v", raw, err)
		}
		deliveries = append(deliveries, d)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read alert deliveries: %v", err)
	}
	return deliveries
}

// mustOneAlertDelivery returns the rule's one alert delivery, failing the test if the
// rule has another number of them.
func mustOneAlertDelivery(t *testing.T, s *testutil.TestDB, ctx context.Context, ruleID uuid.UUID, msg string) alertDelivery {
	t.Helper()
	deliveries := ruleAlertDeliveries(t, s, ctx, ruleID)
	if len(deliveries) != 1 {
		t.Fatalf("%s: rule %s has alert deliveries %+v, want one", msg, ruleID, deliveries)
	}
	return deliveries[0]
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

// TestAlertRecoveryBound checks the newest fire time orphan recovery reads: the
// database's now() minus five minutes. now() is fixed for a transaction, so the query
// and now() are read in one transaction and compared exactly.
func TestAlertRecoveryBound(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	t.Run("five minutes before now", func(t *testing.T) {
		tx, err := s.DB().BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("begin: %v", err)
		}
		defer func() { _ = tx.Rollback() }()
		bound, err := generated.New(tx).AlertRecoveryBound(ctx)
		if err != nil {
			t.Fatalf("AlertRecoveryBound query: %v", err)
		}
		var now time.Time
		if err := tx.QueryRowContext(ctx, `SELECT now()`).Scan(&now); err != nil {
			t.Fatalf("read now(): %v", err)
		}
		if want := now.Add(-5 * time.Minute); !bound.Equal(want) {
			t.Errorf("bound = %v, want now() %v minus five minutes, %v", bound, now, want)
		}
	})

	t.Run("store method", func(t *testing.T) {
		bound, err := s.AlertRecoveryBound(ctx)
		if err != nil {
			t.Fatalf("Store.AlertRecoveryBound: %v", err)
		}
		if bound.IsZero() {
			t.Error("Store.AlertRecoveryBound returned the zero time")
		}
	})
}

// TestOrphanedAlertEvents_ScanExclusions checks in one database which events the
// recovery scan returns. It returns an open event whose payload is owed and that fired
// before the bound (the control), and such an event on a rule that has a delivery created
// after the event fired: deliveries are not part of the condition (case 4). It leaves out
// an event that fired at or after the bound, a resolved event with a leftover payload, a
// suspended org's owed event, and two events whose fan-out claimed their payload: one
// whose delivery retention then deleted (case 2), and one appended to a batch created ten
// minutes before it fired (case 1). Each case has its own org and rule, so no case's
// deliveries are on another case's rule.
func TestOrphanedAlertEvents_ScanExclusions(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	fired := orphanAgedFireTime

	// Case 2: the fan-out ran, its delivery succeeded, and retention deleted the delivery.
	// Its delivery is claimed before any other case writes one: ClaimDeliveryWhenDue
	// leaves any other due delivery it claims in processing, which would change the
	// other cases' deliveries.
	retained := newFanoutFixture(t, ctx, s, "ScanRetained", 1)
	retainedEvent := retained.fire(t, ctx, s, "CVE-2024-0101", "h", fanoutPayloadFor(t, "CVE-2024-0101", 0.1))
	mustFanOutNow(t, s, ctx, retained.orgID, retainedEvent)
	retainedDelivery := mustOneAlertDelivery(t, s, ctx, retained.ruleID, "case 2 fan-out")
	mustCompleteDelivery(t, s, ctx, s.ClaimDeliveryWhenDue(t, ctx, retainedDelivery.ID))
	setFireTimes(t, s, ctx, fired, retainedEvent)
	setDeliveryCreatedAt(t, s, ctx, retainedDelivery.ID, fired.Add(time.Second))
	if n, err := s.CleanupNotificationDeliveries(ctx, []uuid.UUID{retained.orgID}, orphanScanBound, 100); err != nil || n != 1 {
		t.Fatalf("CleanupNotificationDeliveries = %d, %v, want 1 deleted", n, err)
	}
	assertNoDeliveries(t, s, retained.ruleID, "case 2 after retention")

	// Case 1: an earlier event on another CVE opens a batch, the event's fan-out appends
	// to it, and the batch was created ten minutes before the event fired.
	appended := newFanoutFixture(t, ctx, s, "ScanAppended", 1)
	openerPayload := fanoutPayloadFor(t, "CVE-2024-0102", 0.1)
	opener := appended.fire(t, ctx, s, "CVE-2024-0102", "h", openerPayload)
	mustFanOutNow(t, s, ctx, appended.orgID, opener)
	appendedPayload := fanoutPayloadFor(t, "CVE-2024-0103", 0.2)
	appendedEvent := appended.fire(t, ctx, s, "CVE-2024-0103", "h", appendedPayload)
	mustFanOutNow(t, s, ctx, appended.orgID, appendedEvent)
	batch := mustOneAlertDelivery(t, s, ctx, appended.ruleID, "case 1 fan-outs")
	if want := canonicalEntries(t, []json.RawMessage{openerPayload, appendedPayload}); !slices.Equal(canonicalEntries(t, batch.Entries), want) {
		t.Fatalf("case 1 batch entries %s, want %s", canonicalEntries(t, batch.Entries), want)
	}
	setFireTimes(t, s, ctx, fired, appendedEvent)
	setDeliveryCreatedAt(t, s, ctx, batch.ID, fired.Add(-10*time.Minute))

	// Case 4: a lost event, and a delivery on its rule, from another event's fan-out,
	// created a minute after the lost event fired.
	busy := newFanoutFixture(t, ctx, s, "ScanBusyRule", 1)
	lostEvent := busy.fire(t, ctx, s, "CVE-2024-0104", "h", fanoutPayloadFor(t, "CVE-2024-0104", 0.1))
	other := busy.fire(t, ctx, s, "CVE-2024-0105", "h", fanoutPayloadFor(t, "CVE-2024-0105", 0.1))
	mustFanOutNow(t, s, ctx, busy.orgID, other)
	otherDelivery := mustOneAlertDelivery(t, s, ctx, busy.ruleID, "case 4 fan-out")
	setFireTimes(t, s, ctx, fired, lostEvent)
	setDeliveryCreatedAt(t, s, ctx, otherDelivery.ID, fired.Add(time.Minute))

	// The control: an owed open event of an active org that fired before the bound.
	control := newFanoutFixture(t, ctx, s, "ScanControl", 1)
	controlEvent := control.fire(t, ctx, s, "CVE-2024-0106", "h", fanoutPayloadFor(t, "CVE-2024-0106", 0.1))
	setFireTimes(t, s, ctx, fired, controlEvent)

	// Owed open events that fired after the bound and at it.
	young := newFanoutFixture(t, ctx, s, "ScanYoung", 1)
	youngEvent := young.fire(t, ctx, s, "CVE-2024-0107", "h", fanoutPayloadFor(t, "CVE-2024-0107", 0.1))
	atBoundEvent := young.fire(t, ctx, s, "CVE-2024-0108", "h", fanoutPayloadFor(t, "CVE-2024-0108", 0.1))
	setFireTimes(t, s, ctx, orphanScanBound.Add(time.Minute), youngEvent)
	setFireTimes(t, s, ctx, orphanScanBound, atBoundEvent)

	// A resolved event whose payload is left over.
	resolved := newFanoutFixture(t, ctx, s, "ScanResolved", 1)
	resolvedEvent := resolved.fire(t, ctx, s, "CVE-2024-0109", "h", fanoutPayloadFor(t, "CVE-2024-0109", 0.1))
	resolved.resolve(t, ctx, s, "CVE-2024-0109")
	if e := readAlertEventState(t, s, resolvedEvent); e.LastMatchState {
		t.Fatalf("event %s is open after the resolve, want resolved", resolvedEvent)
	}
	if readFanoutPayload(t, s, resolvedEvent) == nil {
		t.Fatalf("resolved event %s has no payload, want its leftover payload", resolvedEvent)
	}
	setFireTimes(t, s, ctx, fired, resolvedEvent)

	// A suspended org's owed open event, recorded while the org was active.
	suspended := newFanoutFixture(t, ctx, s, "ScanSuspended", 1)
	suspendedEvent := suspended.fire(t, ctx, s, "CVE-2024-0110", "h", fanoutPayloadFor(t, "CVE-2024-0110", 0.1))
	setFireTimes(t, s, ctx, fired, suspendedEvent)
	s.SetOrgSuspended(t, ctx, suspended.orgID, true)
	if readFanoutPayload(t, s, suspendedEvent) == nil {
		t.Fatalf("suspended org's event %s has no payload, want it owed", suspendedEvent)
	}

	got := orphanedBefore(t, s, ctx, orphanScanBound)
	for _, want := range []struct {
		name  string
		id    uuid.UUID
		orgID uuid.UUID
	}{
		{"owed open event (control)", controlEvent, control.orgID},
		{"lost event on a rule with a later delivery (case 4)", lostEvent, busy.orgID},
	} {
		if orgID, ok := got[want.id]; !ok || orgID != want.orgID {
			t.Errorf("%s %s: returned %v with org %s, want returned with org %s", want.name, want.id, ok, orgID, want.orgID)
		}
	}
	for _, left := range []struct {
		name string
		id   uuid.UUID
	}{
		{"event that fired after the bound", youngEvent},
		{"event that fired at the bound", atBoundEvent},
		{"resolved event with a leftover payload", resolvedEvent},
		{"suspended org's event", suspendedEvent},
		{"fanned-out event whose delivery retention deleted (case 2)", retainedEvent},
		{"fanned-out event appended to a batch created before it fired (case 1)", appendedEvent},
	} {
		if _, ok := got[left.id]; ok {
			t.Errorf("%s %s returned for recovery", left.name, left.id)
		}
	}
}

// TestOrphanedAlertEvents_PagesWithEqualTimestamps pages through four owed events: three
// with one last_fired_at, and one that fired an hour earlier and has the highest ID of
// the four. The scan orders by (last_fired_at, id): the earlier event comes first despite
// its ID, the tied events follow in ID order, and a page that ends inside the tie
// continues from the last row's ID.
func TestOrphanedAlertEvents_PagesWithEqualTimestamps(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	f := newFanoutFixture(t, ctx, s, "ScanPages", 1)
	var ids []uuid.UUID
	for _, cveID := range []string{"CVE-2024-0111", "CVE-2024-0112", "CVE-2024-0113", "CVE-2024-0114"} {
		ids = append(ids, f.fire(t, ctx, s, cveID, "h", fanoutPayloadFor(t, cveID, 0.1)))
	}
	slices.SortFunc(ids, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })
	tied, earliest := ids[:3], ids[3]
	earlierTime := orphanAgedFireTime.Add(-time.Hour)
	setFireTimes(t, s, ctx, orphanAgedFireTime, tied...)
	setFireTimes(t, s, ctx, earlierTime, earliest)

	type orphan struct {
		id    uuid.UUID
		fired time.Time
	}
	assertPage := func(rows []generated.OrphanedAlertEventsRow, want []orphan, page string) {
		t.Helper()
		if len(rows) != len(want) {
			t.Fatalf("%s returned %+v, want %+v", page, rows, want)
		}
		for i, row := range rows {
			if row.ID != want[i].id || row.OrgID != f.orgID || !row.LastFiredAt.Equal(want[i].fired) {
				t.Fatalf("%s row %d = %+v, want event %s of org %s fired at %v", page, i, row, want[i].id, f.orgID, want[i].fired)
			}
		}
	}
	first := orphanPage(t, s, ctx, time.Time{}, uuid.Nil, orphanScanBound, 2)
	assertPage(first, []orphan{{earliest, earlierTime}, {tied[0], orphanAgedFireTime}}, "first page")
	second := orphanPage(t, s, ctx, first[1].LastFiredAt, first[1].ID, orphanScanBound, 2)
	assertPage(second, []orphan{{tied[1], orphanAgedFireTime}, {tied[2], orphanAgedFireTime}}, "second page")
	third := orphanPage(t, s, ctx, second[1].LastFiredAt, second[1].ID, orphanScanBound, 2)
	assertPage(third, nil, "third page")
}

// TestOrphanedAlertEvents_LateAppendBoundary is the late-append boundary case. An event's
// transaction starts at T-2s and waits on locks, and its recording statement starts at T,
// which is the event's fire time. Its fan-out appends it to an open debounce batch created
// at T-61s, which lies between one minute before the transaction start (T-62s) and one
// minute before the statement start (T-60s), and the batch then succeeds. A scan that
// hides an event when a delivery on its rule was created at or after a minute before its
// fire time sends this event again; the scan leaves it out, because its fan-out claimed
// its payload. The timeline is set from fixed timestamps, since clock readings from
// different transactions can tie or step back, and nothing stores the transaction start.
func TestOrphanedAlertEvents_LateAppendBoundary(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	f := newFanoutFixture(t, ctx, s, "LateAppend", 1)

	// 1. The fan-out of an earlier event on another CVE of the rule opens a batch on the
	// rule's channel.
	openerPayload := fanoutPayloadFor(t, "CVE-2024-0121", 0.1)
	opener := f.fire(t, ctx, s, "CVE-2024-0121", "h", openerPayload)
	mustFanOutNow(t, s, ctx, f.orgID, opener)
	batchID := mustOneAlertDelivery(t, s, ctx, f.ruleID, "opening fan-out").ID

	// 2. The event under test is recorded with its payload, and its fan-out appends it to
	// that batch.
	eventPayload := fanoutPayloadFor(t, "CVE-2024-0122", 0.2)
	eventID := f.fire(t, ctx, s, "CVE-2024-0122", "h", eventPayload)
	mustFanOutNow(t, s, ctx, f.orgID, eventID)
	batch := mustOneAlertDelivery(t, s, ctx, f.ruleID, "appending fan-out")
	if batch.ID != batchID {
		t.Fatalf("appending fan-out wrote delivery %s, want batch %s", batch.ID, batchID)
	}
	if want := canonicalEntries(t, []json.RawMessage{openerPayload, eventPayload}); !slices.Equal(canonicalEntries(t, batch.Entries), want) {
		t.Fatalf("batch entries %s, want %s", canonicalEntries(t, batch.Entries), want)
	}

	// 3. The timeline. T is ten minutes before the database's now(), read once, which also
	// puts the event before the recovery bound.
	var fireTime time.Time
	if err := s.DB().QueryRowContext(ctx, `SELECT now() - interval '10 minutes'`).Scan(&fireTime); err != nil {
		t.Fatalf("read the fire time: %v", err)
	}
	txStart := fireTime.Add(-2 * time.Second)
	setFireTimes(t, s, ctx, fireTime, eventID)
	setDeliveryCreatedAt(t, s, ctx, batchID, fireTime.Add(-61*time.Second))

	// 4. The stored batch lies on both sides of the boundary: after one minute before the
	// transaction start, and before one minute before the fire time.
	var afterTxStartMinute, beforeFireMinute bool
	if err := s.DB().QueryRowContext(ctx, `
		SELECT nd.created_at > $3::timestamptz - interval '1 minute',
		       nd.created_at < ae.last_fired_at - interval '1 minute'
		FROM notification_deliveries nd, alert_events ae
		WHERE nd.id = $1 AND ae.id = $2`, batchID, eventID, txStart).Scan(&afterTxStartMinute, &beforeFireMinute); err != nil {
		t.Fatalf("read the stored timeline: %v", err)
	}
	if !afterTxStartMinute || !beforeFireMinute {
		t.Fatalf("batch created_at after (T-2s)-1min = %v, before last_fired_at-1min = %v, want both", afterTxStartMinute, beforeFireMinute)
	}

	// 5. The batch succeeds, and it is the rule's only delivery.
	claim := s.ClaimDeliveryWhenDue(t, ctx, batchID)
	if claim.ID != batchID {
		t.Fatalf("claimed delivery %s, want batch %s", claim.ID, batchID)
	}
	mustCompleteDelivery(t, s, ctx, claim)
	if d := mustOneAlertDelivery(t, s, ctx, f.ruleID, "after the batch succeeded"); d.ID != batchID || d.Status != "succeeded" {
		t.Fatalf("rule's delivery %s is %s, want batch %s succeeded", d.ID, d.Status, batchID)
	}
	if deliveries := ruleDeliveryCount(t, s, f.ruleID); deliveries != 1 {
		t.Fatalf("rule has %d deliveries, want only the batch", deliveries)
	}

	// 6. The scan leaves the event out. The control is an owed open event of another org
	// with the same fire time.
	control := newFanoutFixture(t, ctx, s, "LateAppendControl", 1)
	controlEvent := control.fire(t, ctx, s, "CVE-2024-0123", "h", fanoutPayloadFor(t, "CVE-2024-0123", 0.1))
	setFireTimes(t, s, ctx, fireTime, controlEvent)
	got := orphanedBefore(t, s, ctx, fireTime.Add(5*time.Minute))
	if _, ok := got[eventID]; ok {
		t.Errorf("event %s, appended to a batch that succeeded, returned for recovery", eventID)
	}
	if orgID, ok := got[controlEvent]; !ok || orgID != control.orgID {
		t.Errorf("owed control event %s: returned %v with org %s, want returned with org %s", controlEvent, ok, orgID, control.orgID)
	}
}
