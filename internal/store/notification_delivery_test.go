// ABOUTME: Integration tests for store/notification_delivery.go — delivery job queue operations.
// ABOUTME: Uses testutil.NewTestDB; each test runs in its own container (t.Parallel).
package store_test

import (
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
	"github.com/scarson/cvert-ops/internal/store"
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
	rule := mustCreateAlertRule(t, s, ctx, org.ID, "NDRule"+orgSuffix)
	chanID, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "NDChan"+orgSuffix)
	return org.ID, rule.ID, chanID
}

// countPendingDeliveries counts pending delivery rows for a (rule_id, channel_id) pair via raw SQL.
func countPendingDeliveries(t *testing.T, s *testutil.TestDB, ctx context.Context, ruleID, chanID uuid.UUID) int {
	t.Helper()
	var count int
	row := s.DB().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM notification_deliveries WHERE rule_id=$1 AND channel_id=$2 AND status='pending'`,
		ruleID, chanID)
	if err := row.Scan(&count); err != nil {
		t.Fatalf("countPendingDeliveries: %v", err)
	}
	return count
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

	count := countPendingDeliveries(t, s, ctx, ruleID, chanID)
	if count != 1 {
		t.Fatalf("after first upsert: got %d pending rows, want 1", count)
	}

	// Second upsert for the same rule+channel: must debounce into the same row.
	mustUpsertDelivery(t, s, ctx, orgID, ruleID, chanID, snapshot2, 0)

	count = countPendingDeliveries(t, s, ctx, ruleID, chanID)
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
	if err := s.ReplayDelivery(ctx, claimed[0].ID, orgID); err != nil {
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

// insertAlertEventBackdated inserts an alert_event with custom fire times via
// raw SQL so that OrphanedAlertEvents (which checks last_fired_at < now() - 5 min)
// can see it in tests.
func insertAlertEventBackdated(t *testing.T, s *testutil.TestDB, ctx context.Context, orgID, ruleID uuid.UUID, cveID string, backdateDuration time.Duration) {
	t.Helper()
	// RLS on alert_events requires app.org_id or bypass_rls. The superuser pool
	// in TestDB bypasses RLS via withBypassTx; for raw SQL we use the same
	// bypass_rls trick in a transaction.
	tx, err := s.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("insertAlertEventBackdated: begin tx: %v", err)
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.ExecContext(ctx, "SET LOCAL app.bypass_rls = 'on'"); err != nil {
		t.Fatalf("insertAlertEventBackdated: set bypass_rls: %v", err)
	}
	// Use a unique material_hash per call to avoid UNIQUE constraint conflicts.
	materialHash := uuid.New().String()
	// Pass seconds as an integer to avoid Go duration string format incompatibility
	// with PostgreSQL interval parsing (e.g., "10m0s" is not accepted by Postgres).
	backdateSeconds := int(backdateDuration.Seconds())
	_, err = tx.ExecContext(ctx, `
		INSERT INTO alert_events (org_id, rule_id, cve_id, material_hash, last_match_state, suppress_delivery, first_fired_at, last_fired_at, feed_seq)
		VALUES ($1, $2, $3, $4, true, false, now() - ($5 * interval '1 second'), now() - ($5 * interval '1 second'), nextval('alert_event_feed_seq'))`,
		orgID, ruleID, cveID, materialHash, backdateSeconds,
	)
	if err != nil {
		t.Fatalf("insertAlertEventBackdated: insert: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("insertAlertEventBackdated: commit: %v", err)
	}
}

func TestOrphanedAlertEvents(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID, ruleID, chanID := setupDeliveryFixture(t, s, ctx, "8")

	// Insert an alert_event that fired 10 minutes ago (exceeds the 5-minute threshold).
	insertAlertEventBackdated(t, s, ctx, orgID, ruleID, "CVE-2024-0070", 10*time.Minute)

	// Without a delivery row, the event must appear in orphaned results.
	orphaned, err := s.OrphanedAlertEvents(ctx, 10)
	if err != nil {
		t.Fatalf("OrphanedAlertEvents (no delivery): %v", err)
	}
	found := false
	for _, row := range orphaned {
		if row.OrgID == orgID && row.RuleID == ruleID && row.CveID == "CVE-2024-0070" {
			found = true
		}
	}
	if !found {
		t.Errorf("expected CVE-2024-0070 in orphaned results, got %v", orphaned)
	}

	// Create a succeeded delivery row for the same rule+org to satisfy the orphan check.
	mustUpsertDelivery(t, s, ctx, orgID, ruleID, chanID, []byte(`{"cve_id":"CVE-2024-0070"}`), 0)
	claimed := claimAndMarkProcessing(t, s, ctx)
	mustCompleteDelivery(t, s, ctx, claimed[0])

	// With a succeeded delivery row, the event must NOT appear in orphaned results.
	orphaned2, err := s.OrphanedAlertEvents(ctx, 10)
	if err != nil {
		t.Fatalf("OrphanedAlertEvents (with delivery): %v", err)
	}
	for _, row := range orphaned2 {
		if row.OrgID == orgID && row.RuleID == ruleID && row.CveID == "CVE-2024-0070" {
			t.Errorf("CVE-2024-0070 should not be in orphaned results after delivery exists")
		}
	}
}

// TestOrphanedAlertEvents_ReopenedEventWithoutNewDelivery covers a reopen whose fan-out
// was lost: the delivery from the original fire must not count for the later reopen.
func TestOrphanedAlertEvents_ReopenedEventWithoutNewDelivery(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID, ruleID, chanID := setupDeliveryFixture(t, s, ctx, "OrphReopen")
	const cveID = "CVE-2024-0071"

	insertAlertEventBackdated(t, s, ctx, orgID, ruleID, cveID, 2*time.Hour)
	mustUpsertDelivery(t, s, ctx, orgID, ruleID, chanID, []byte(`{"cve_id":"CVE-2024-0071"}`), 0)
	if _, err := s.DB().ExecContext(ctx,
		`UPDATE notification_deliveries SET created_at = now() - interval '2 hours' WHERE org_id = $1 AND rule_id = $2`,
		orgID, ruleID); err != nil {
		t.Fatalf("backdate original delivery: %v", err)
	}
	if _, err := s.DB().ExecContext(ctx,
		`UPDATE alert_events SET last_fired_at = now() - interval '10 minutes', times_fired = 2 WHERE org_id = $1 AND cve_id = $2`,
		orgID, cveID); err != nil {
		t.Fatalf("mark event reopened: %v", err)
	}

	orphaned, err := s.OrphanedAlertEvents(ctx, 10)
	if err != nil {
		t.Fatalf("OrphanedAlertEvents: %v", err)
	}
	for _, row := range orphaned {
		if row.OrgID == orgID && row.RuleID == ruleID && row.CveID == cveID {
			return
		}
	}
	t.Errorf("expected %s in orphaned results, got %v", cveID, orphaned)
}

// TestOrphanedAlertEvents_ResolutionDeliveryIsNotProofOfAlert covers an alert that never
// got a delivery row while another CVE on the same rule got a resolution notification.
func TestOrphanedAlertEvents_ResolutionDeliveryIsNotProofOfAlert(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID, ruleID, chanID := setupDeliveryFixture(t, s, ctx, "OrphanResolution")
	const orphanCVE = "CVE-2024-0071"
	insertAlertEventBackdated(t, s, ctx, orgID, ruleID, orphanCVE, 10*time.Minute)

	if err := s.UpsertResolutionDelivery(ctx, orgID, ruleID, chanID, []byte(`{"cve_id":"CVE-2024-0072"}`), 0); err != nil {
		t.Fatalf("UpsertResolutionDelivery: %v", err)
	}

	orphaned, err := s.OrphanedAlertEvents(ctx, 10)
	if err != nil {
		t.Fatalf("OrphanedAlertEvents: %v", err)
	}
	found := false
	for _, row := range orphaned {
		if row.RuleID == ruleID && row.CveID == orphanCVE {
			found = true
		}
	}
	if !found {
		t.Errorf("%s missing from orphaned results %v: a resolution delivery does not show the alert was sent", orphanCVE, orphaned)
	}
}

// TestOrphanedAlertEvents_FailedOrCancelledDeliveryIsNotOrphan covers events whose
// fan-out did create a delivery that later failed or was cancelled: recovery is for a
// fan-out that was lost, and a failed delivery is re-sent only by replay or admin
// retry. An event with no delivery at all is still recovered.
func TestOrphanedAlertEvents_FailedOrCancelledDeliveryIsNotOrphan(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	failedOrg, failedRule, failedChan := setupDeliveryFixture(t, s, ctx, "OrphanFailed")
	insertAlertEventBackdated(t, s, ctx, failedOrg, failedRule, "CVE-2024-0073", 10*time.Minute)
	mustUpsertDelivery(t, s, ctx, failedOrg, failedRule, failedChan, []byte(`{"cve_id":"CVE-2024-0073"}`), 0)
	claimed := claimAndMarkProcessing(t, s, ctx)
	if len(claimed) != 1 {
		t.Fatalf("claimed %d deliveries, want 1", len(claimed))
	}
	mustExhaustDelivery(t, s, ctx, claimed[0], store.DeliveryFailure{
		Detail: "webhook POST: unexpected status 429", ForOrg: "webhook POST: unexpected status 429",
	})

	cancelledOrg, cancelledRule, cancelledChan := setupDeliveryFixture(t, s, ctx, "OrphanCancelled")
	insertAlertEventBackdated(t, s, ctx, cancelledOrg, cancelledRule, "CVE-2024-0074", 10*time.Minute)
	mustUpsertDelivery(t, s, ctx, cancelledOrg, cancelledRule, cancelledChan, []byte(`{"cve_id":"CVE-2024-0074"}`), 0)
	if _, err := s.DB().ExecContext(ctx,
		`UPDATE notification_deliveries SET status = 'cancelled', batch_open = false WHERE rule_id = $1`, cancelledRule); err != nil {
		t.Fatalf("cancel delivery: %v", err)
	}

	lostOrg, lostRule, _ := setupDeliveryFixture(t, s, ctx, "OrphanLost")
	insertAlertEventBackdated(t, s, ctx, lostOrg, lostRule, "CVE-2024-0075", 10*time.Minute)

	orphaned, err := s.OrphanedAlertEvents(ctx, 10)
	if err != nil {
		t.Fatalf("OrphanedAlertEvents: %v", err)
	}
	got := map[uuid.UUID]bool{}
	for _, row := range orphaned {
		got[row.RuleID] = true
	}
	if got[failedRule] {
		t.Error("event whose delivery failed is in orphaned results; recovery would send it again")
	}
	if got[cancelledRule] {
		t.Error("event whose delivery was cancelled is in orphaned results; recovery would send it again")
	}
	if !got[lostRule] {
		t.Errorf("event with no delivery missing from orphaned results %v", orphaned)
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
	rule2 := mustCreateAlertRule(t, s, ctx, orgID, "NDRule9b")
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
	if err := s.ReplayDelivery(ctx, claimed[0].ID, orgID2); err != nil {
		t.Fatalf("ReplayDelivery(wrong org): %v", err)
	}

	// Delivery must still be failed (not replayed).
	status := getDeliveryStatus(t, s, ctx, claimed[0].ID)
	if status != "failed" {
		t.Errorf("delivery should still be failed after cross-org replay, got %q", status)
	}

	// org1 can replay its own delivery.
	if err := s.ReplayDelivery(ctx, claimed[0].ID, orgID1); err != nil {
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
	if err := s.ReplayDelivery(ctx, deliveryID, orgID); err != nil {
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
	if err := s.ReplayDelivery(ctx, claimed[0].ID, orgID); err != nil {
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
	rule2 := mustCreateAlertRule(t, s, ctx, orgID, "FilterRule2")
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

	orgID, ruleID, _ := setupDeliveryFixture(t, s, ctx, "OrphFilter")

	// Insert a suppressed event (suppress_delivery=true) backdated.
	tx, err := s.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.ExecContext(ctx, "SET LOCAL app.bypass_rls = 'on'"); err != nil {
		t.Fatalf("set bypass_rls: %v", err)
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO alert_events (org_id, rule_id, cve_id, material_hash, last_match_state, suppress_delivery, first_fired_at, last_fired_at, feed_seq)
		VALUES ($1, $2, 'CVE-SUPPRESS-1', $3, true, true, now() - interval '15 minutes', now() - interval '15 minutes', nextval('alert_event_feed_seq'))`,
		orgID, ruleID, uuid.New().String())
	if err != nil {
		t.Fatalf("insert suppressed event: %v", err)
	}
	// Insert a non-matching event (last_match_state=false) backdated.
	_, err = tx.ExecContext(ctx, `
		INSERT INTO alert_events (org_id, rule_id, cve_id, material_hash, last_match_state, suppress_delivery, first_fired_at, last_fired_at, feed_seq)
		VALUES ($1, $2, 'CVE-NOMATCH-1', $3, false, false, now() - interval '15 minutes', now() - interval '15 minutes', nextval('alert_event_feed_seq'))`,
		orgID, ruleID, uuid.New().String())
	if err != nil {
		t.Fatalf("insert non-matching event: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}

	orphaned, err := s.OrphanedAlertEvents(ctx, 10)
	if err != nil {
		t.Fatalf("OrphanedAlertEvents: %v", err)
	}

	for _, row := range orphaned {
		if row.CveID == "CVE-SUPPRESS-1" {
			t.Error("suppressed events should be excluded from orphaned results")
		}
		if row.CveID == "CVE-NOMATCH-1" {
			t.Error("non-matching events (last_match_state=false) should be excluded from orphaned results")
		}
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

	if err := s.ReplayDelivery(ctx, claimed[0].ID, orgID); err != nil {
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

	db := s.DB()

	// Insert CVEs with different severities and timestamps.
	since := time.Now().Add(-1 * time.Hour)

	// CVE-2025-D001: critical, modified recently — should match.
	_, err := db.ExecContext(ctx, `
		INSERT INTO cves (cve_id, status, severity, description_primary, cvss_v3_score, material_hash, date_modified_canonical)
		VALUES ($1, 'published', 'critical', 'Critical vuln', 9.8, $2, $3)
		ON CONFLICT (cve_id) DO UPDATE SET
			severity = EXCLUDED.severity,
			date_modified_canonical = EXCLUDED.date_modified_canonical`,
		"CVE-2025-D001", uuid.New().String(), time.Now())
	if err != nil {
		t.Fatalf("insert CVE-2025-D001: %v", err)
	}

	// CVE-2025-D002: low, modified recently — should match only without severity filter.
	_, err = db.ExecContext(ctx, `
		INSERT INTO cves (cve_id, status, severity, description_primary, cvss_v3_score, material_hash, date_modified_canonical)
		VALUES ($1, 'published', 'low', 'Low vuln', 2.0, $2, $3)
		ON CONFLICT (cve_id) DO UPDATE SET
			severity = EXCLUDED.severity,
			date_modified_canonical = EXCLUDED.date_modified_canonical`,
		"CVE-2025-D002", uuid.New().String(), time.Now())
	if err != nil {
		t.Fatalf("insert CVE-2025-D002: %v", err)
	}

	// CVE-2025-D003: critical but old — should NOT match (before since).
	_, err = db.ExecContext(ctx, `
		INSERT INTO cves (cve_id, status, severity, description_primary, cvss_v3_score, material_hash, date_modified_canonical)
		VALUES ($1, 'published', 'critical', 'Old critical vuln', 9.5, $2, $3)
		ON CONFLICT (cve_id) DO UPDATE SET
			severity = EXCLUDED.severity,
			date_modified_canonical = EXCLUDED.date_modified_canonical`,
		"CVE-2025-D003", uuid.New().String(), time.Now().Add(-2*time.Hour))
	if err != nil {
		t.Fatalf("insert CVE-2025-D003: %v", err)
	}

	// Test 1: No severity filter — should return D001 and D002 (not D003, too old).
	all, err := s.DigestCVEs(ctx, since, nil, nil)
	if err != nil {
		t.Fatalf("DigestCVEs(all): %v", err)
	}
	foundD001, foundD002, foundD003 := false, false, false
	for _, row := range all {
		switch row.CveID {
		case "CVE-2025-D001":
			foundD001 = true
		case "CVE-2025-D002":
			foundD002 = true
		case "CVE-2025-D003":
			foundD003 = true
		}
	}
	if !foundD001 {
		t.Error("DigestCVEs(all): expected CVE-2025-D001")
	}
	if !foundD002 {
		t.Error("DigestCVEs(all): expected CVE-2025-D002")
	}
	if foundD003 {
		t.Error("DigestCVEs(all): should not include CVE-2025-D003 (too old)")
	}

	// Test 2: Severity filter [critical, high] — only D001 should match.
	filtered, err := s.DigestCVEs(ctx, since, []string{"critical", "high"}, nil)
	if err != nil {
		t.Fatalf("DigestCVEs(critical,high): %v", err)
	}
	for _, row := range filtered {
		if row.CveID == "CVE-2025-D002" {
			t.Error("DigestCVEs(critical,high): should not include low-severity CVE-2025-D002")
		}
	}
	foundD001 = false
	for _, row := range filtered {
		if row.CveID == "CVE-2025-D001" {
			foundD001 = true
		}
	}
	if !foundD001 {
		t.Error("DigestCVEs(critical,high): expected CVE-2025-D001")
	}
}

func TestDigestCVEs_ExcludesRejectedAndWithdrawn(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	db := s.DB()
	since := time.Now().Add(-1 * time.Hour)

	// Rejected CVE — must be excluded.
	_, err := db.ExecContext(ctx, `
		INSERT INTO cves (cve_id, status, severity, description_primary, material_hash, date_modified_canonical)
		VALUES ($1, 'rejected', 'critical', 'Rejected vuln', $2, $3)
		ON CONFLICT (cve_id) DO UPDATE SET status = EXCLUDED.status, date_modified_canonical = EXCLUDED.date_modified_canonical`,
		"CVE-2025-REJ1", uuid.New().String(), time.Now())
	if err != nil {
		t.Fatalf("insert rejected CVE: %v", err)
	}

	// Withdrawn CVE — must be excluded.
	_, err = db.ExecContext(ctx, `
		INSERT INTO cves (cve_id, status, severity, description_primary, material_hash, date_modified_canonical)
		VALUES ($1, 'withdrawn', 'high', 'Withdrawn vuln', $2, $3)
		ON CONFLICT (cve_id) DO UPDATE SET status = EXCLUDED.status, date_modified_canonical = EXCLUDED.date_modified_canonical`,
		"CVE-2025-WITH1", uuid.New().String(), time.Now())
	if err != nil {
		t.Fatalf("insert withdrawn CVE: %v", err)
	}

	// Published CVE — should be included as control.
	_, err = db.ExecContext(ctx, `
		INSERT INTO cves (cve_id, status, severity, description_primary, material_hash, date_modified_canonical)
		VALUES ($1, 'published', 'critical', 'Published vuln', $2, $3)
		ON CONFLICT (cve_id) DO UPDATE SET status = EXCLUDED.status, date_modified_canonical = EXCLUDED.date_modified_canonical`,
		"CVE-2025-PUB1", uuid.New().String(), time.Now())
	if err != nil {
		t.Fatalf("insert published CVE: %v", err)
	}

	rows, err := s.DigestCVEs(ctx, since, nil, nil)
	if err != nil {
		t.Fatalf("DigestCVEs: %v", err)
	}

	foundRejected, foundWithdrawn, foundPublished := false, false, false
	for _, row := range rows {
		switch row.CveID {
		case "CVE-2025-REJ1":
			foundRejected = true
		case "CVE-2025-WITH1":
			foundWithdrawn = true
		case "CVE-2025-PUB1":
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
		status any
		want   bool
	}{
		{"CVE-2025-NOSTATUS", nil, true},
		{"CVE-2025-ANALYZED", "Analyzed", true},
		{"CVE-2025-NVDREJ", "Rejected", false},
		{"CVE-2025-MITREREJ", "REJECTED", false},
		{"CVE-2025-WITHDRAWN", "Withdrawn", false},
	}
	for _, tc := range cases {
		_, err := s.DB().ExecContext(ctx, `
			INSERT INTO cves (cve_id, status, severity, description_primary, material_hash, date_modified_canonical)
			VALUES ($1, $2, 'critical', 'status filter', $3, now())`,
			tc.cveID, tc.status, uuid.New().String())
		if err != nil {
			t.Fatalf("insert %s: %v", tc.cveID, err)
		}
	}

	rows, err := s.DigestCVEs(ctx, time.Now().Add(-time.Hour), nil, nil)
	if err != nil {
		t.Fatalf("DigestCVEs: %v", err)
	}
	found := map[string]bool{}
	for _, row := range rows {
		found[row.CveID] = true
	}
	for _, tc := range cases {
		if found[tc.cveID] != tc.want {
			t.Errorf("%s (status %v): in digest = %v, want %v", tc.cveID, tc.status, found[tc.cveID], tc.want)
		}
	}
}

// TestDigestCVEs_SeverityMatchesStoredCase verifies a threshold, which is lowercase,
// filters and ranks values as feeds store them: NVD and MITRE uppercase, GHSA lowercase.
func TestDigestCVEs_SeverityMatchesStoredCase(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	for _, tc := range []struct {
		cveID    string
		severity string
		score    float64
	}{
		{"CVE-2025-HIGH", "HIGH", 8.9},
		{"CVE-2025-CRIT", "CRITICAL", 9.0},
		{"CVE-2025-GHSA", "critical", 9.5},
		{"CVE-2025-LOW", "LOW", 2.0},
	} {
		_, err := s.DB().ExecContext(ctx, `
			INSERT INTO cves (cve_id, severity, cvss_v3_score, material_hash, date_modified_canonical)
			VALUES ($1, $2, $3, $4, now())`,
			tc.cveID, tc.severity, tc.score, uuid.New().String())
		if err != nil {
			t.Fatalf("insert %s: %v", tc.cveID, err)
		}
	}

	rows, err := s.DigestCVEs(ctx, time.Now().Add(-time.Hour), []string{"critical", "high"}, nil)
	if err != nil {
		t.Fatalf("DigestCVEs: %v", err)
	}
	var got []string
	for _, row := range rows {
		got = append(got, row.CveID)
	}
	want := []string{"CVE-2025-GHSA", "CVE-2025-CRIT", "CVE-2025-HIGH"}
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
	rows, err := s.DigestCVEs(ctx, since, nil, sent)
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

	db := s.DB()
	since := time.Now().Add(-1 * time.Hour)

	// Insert CVEs with different severities to verify sort order:
	// critical > high > medium > low, with CVSS v3 tiebreaker.
	cves := []struct {
		id       string
		severity string
		cvss     float64
	}{
		{"CVE-2025-SORT-LOW", "low", 2.0},
		{"CVE-2025-SORT-MED", "medium", 5.0},
		{"CVE-2025-SORT-CRIT1", "critical", 9.0},
		{"CVE-2025-SORT-CRIT2", "critical", 10.0},
		{"CVE-2025-SORT-HIGH", "high", 7.5},
	}
	for _, c := range cves {
		_, err := db.ExecContext(ctx, `
			INSERT INTO cves (cve_id, status, severity, description_primary, cvss_v3_score, material_hash, date_modified_canonical)
			VALUES ($1, 'published', $2, 'Sort test', $3, $4, $5)
			ON CONFLICT (cve_id) DO UPDATE SET
				severity = EXCLUDED.severity,
				cvss_v3_score = EXCLUDED.cvss_v3_score,
				date_modified_canonical = EXCLUDED.date_modified_canonical`,
			c.id, c.severity, c.cvss, uuid.New().String(), time.Now())
		if err != nil {
			t.Fatalf("insert %s: %v", c.id, err)
		}
	}

	rows, err := s.DigestCVEs(ctx, since, nil, nil)
	if err != nil {
		t.Fatalf("DigestCVEs: %v", err)
	}

	// Extract just the sort-test CVEs in order.
	var sortIDs []string
	for _, row := range rows {
		for _, c := range cves {
			if row.CveID == c.id {
				sortIDs = append(sortIDs, row.CveID)
			}
		}
	}

	// Expected order: CRIT2 (10.0) > CRIT1 (9.0) > HIGH (7.5) > MED (5.0) > LOW (2.0)
	expected := []string{
		"CVE-2025-SORT-CRIT2",
		"CVE-2025-SORT-CRIT1",
		"CVE-2025-SORT-HIGH",
		"CVE-2025-SORT-MED",
		"CVE-2025-SORT-LOW",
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
	for i := range 500 {
		s.SeedTestCVE(t, fmt.Sprintf("CVE-2025-TOTAL-%04d", i), "high", &testutil.SeedCVEOpts{DateModifiedCanonical: &stamp})
	}
	s.SeedTestCVE(t, "CVE-2025-TOTAL-LOW", "low", &testutil.SeedCVEOpts{DateModifiedCanonical: &stamp})
	s.SeedTestCVE(t, "CVE-2025-TOTAL-REJECTED", "high", &testutil.SeedCVEOpts{Status: "rejected", DateModifiedCanonical: &stamp})
	s.SeedTestCVE(t, "CVE-2025-TOTAL-SENT", "high", &testutil.SeedCVEOpts{DateModifiedCanonical: &stamp})
	sent := []store.DigestSentCVE{{CVEID: "CVE-2025-TOTAL-SENT", DateModifiedCanonical: stamp}}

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
		rows, err := s.DigestCVEs(ctx, since, tc.severities, sent)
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
}

// readDeliveryState reads a delivery's status, attempt count, claim time and chunk progress.
func readDeliveryState(t *testing.T, s *testutil.TestDB, ctx context.Context, id uuid.UUID) deliveryState {
	t.Helper()
	var st deliveryState
	var lastAttempted sql.NullTime
	if err := s.DB().QueryRowContext(ctx,
		`SELECT status, attempt_count, last_attempted_at, chunks_sent, chunks_destination
		 FROM notification_deliveries WHERE id = $1`, id).
		Scan(&st.status, &st.attemptCount, &lastAttempted, &st.chunksSent, &st.destination); err != nil {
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
// return to pending, and the claim renewal before a chunk is sent.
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

	if err := s.ReplayDelivery(ctx, claim.ID, claim.OrgID); err != nil {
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
// whose CVE has fired again for the rule at a newer material hash. Recovery builds its
// payload from the CVE's current row, so fanning the older event out would send the
// newer version, which may have been recorded with delivery suppressed (while the org
// was suspended) or has fanned out through its own event.
func TestOrphanedAlertEvents_SkipsSupersededEvent(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID, ruleID, _ := setupDeliveryFixture(t, s, ctx, "superseded")
	insertAlertEventBackdated(t, s, ctx, orgID, ruleID, "CVE-2024-0092", 10*time.Minute)

	isOrphaned := func() bool {
		t.Helper()
		orphaned, err := s.OrphanedAlertEvents(ctx, 100)
		if err != nil {
			t.Fatalf("OrphanedAlertEvents: %v", err)
		}
		for _, row := range orphaned {
			if row.OrgID == orgID && row.RuleID == ruleID && row.CveID == "CVE-2024-0092" {
				return true
			}
		}
		return false
	}
	if !isOrphaned() {
		t.Fatalf("event without a delivery not returned for recovery")
	}

	// The CVE fires again at a newer hash, recorded with delivery suppressed.
	if _, err := s.DB().ExecContext(ctx, `
		INSERT INTO alert_events (org_id, rule_id, cve_id, material_hash, last_match_state, suppress_delivery, first_fired_at, last_fired_at, feed_seq)
		VALUES ($1, $2, 'CVE-2024-0092', 'newer-hash', true, true, now() - interval '1 minute', now() - interval '1 minute', nextval('alert_event_feed_seq'))`,
		orgID, ruleID); err != nil {
		t.Fatalf("insert newer event: %v", err)
	}
	if isOrphaned() {
		t.Errorf("superseded event returned for recovery")
	}
}

// TestOrphanedAlertEvents_SkipsSuspendedOrg checks that recovery leaves a suspended
// org's events alone: its deliveries are held pending, and re-fanning an event into a
// held open batch on every recovery pass would append it again each time.
func TestOrphanedAlertEvents_SkipsSuspendedOrg(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID, ruleID, _ := setupDeliveryFixture(t, s, ctx, "susp")
	insertAlertEventBackdated(t, s, ctx, orgID, ruleID, "CVE-2024-0091", 10*time.Minute)

	isOrphaned := func() bool {
		t.Helper()
		orphaned, err := s.OrphanedAlertEvents(ctx, 100)
		if err != nil {
			t.Fatalf("OrphanedAlertEvents: %v", err)
		}
		for _, row := range orphaned {
			if row.OrgID == orgID && row.RuleID == ruleID && row.CveID == "CVE-2024-0091" {
				return true
			}
		}
		return false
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
