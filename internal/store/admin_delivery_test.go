// ABOUTME: Integration tests for store/admin_delivery.go — site admin retries of failed deliveries.
// ABOUTME: Uses testutil.NewTestDB and the delivery helpers in notification_delivery_test.go.
package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// TestAdminRetryAlertDelivery_NewerBatchPending covers an admin retry of a failed
// alert delivery while a newer batch for the same rule and channel is pending.
func TestAdminRetryAlertDelivery_NewerBatchPending(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID, ruleID, chanID := setupDeliveryFixture(t, s, ctx, "AdminRetryBatch")
	mustUpsertDelivery(t, s, ctx, orgID, ruleID, chanID, []byte(`{"cve_id":"CVE-2025-5001"}`), 0)
	claimed := claimAndMarkProcessing(t, s, ctx)
	failure := store.DeliveryFailure{Detail: "permanent failure", ForOrg: "permanent failure"}
	mustExhaustDelivery(t, s, ctx, claimed[0], failure)
	mustUpsertDelivery(t, s, ctx, orgID, ruleID, chanID, []byte(`{"cve_id":"CVE-2025-5002"}`), 0)

	n, err := s.AdminRetryDelivery(ctx, claimed[0].ID)
	if err != nil {
		t.Fatalf("AdminRetryDelivery: %v", err)
	}
	if n != 1 {
		t.Errorf("AdminRetryDelivery rows = %d, want 1", n)
	}

	if n := countAlertDeliveries(t, s, ctx, ruleID, chanID, "failed"); n != 0 {
		t.Errorf("failed deliveries = %d, want 0", n)
	}
	assertPendingAlertCVEs(t, s, ctx, ruleID, chanID, "CVE-2025-5001", "CVE-2025-5002")
}

// TestAdminBulkRetryFailed_TwoAlertBatchesFailed covers a bulk retry of two failed
// alert deliveries for the same rule and channel, which one statement returns to
// pending together.
func TestAdminBulkRetryFailed_TwoAlertBatchesFailed(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	orgID, ruleID, chanID := setupDeliveryFixture(t, s, ctx, "AdminBulkBatch")
	failure := store.DeliveryFailure{Detail: "permanent failure", ForOrg: "permanent failure"}
	for _, cveID := range []string{"CVE-2025-6001", "CVE-2025-6002"} {
		mustUpsertDelivery(t, s, ctx, orgID, ruleID, chanID, []byte(`{"cve_id":"`+cveID+`"}`), 0)
		claimed := claimAndMarkProcessing(t, s, ctx)
		mustExhaustDelivery(t, s, ctx, claimed[0], failure)
	}

	n, err := s.AdminBulkRetryFailed(ctx, 10, nil)
	if err != nil {
		t.Fatalf("AdminBulkRetryFailed: %v", err)
	}
	if n != 2 {
		t.Errorf("AdminBulkRetryFailed rows = %d, want 2", n)
	}

	if n := countAlertDeliveries(t, s, ctx, ruleID, chanID, "failed"); n != 0 {
		t.Errorf("failed deliveries = %d, want 0", n)
	}
	assertPendingAlertCVEs(t, s, ctx, ruleID, chanID, "CVE-2025-6001", "CVE-2025-6002")
}

// TestAdminRetryDelivery_ResetsChunkProgress covers an admin retry of a delivery that
// failed partway through its chunks: the retry sends every chunk again.
func TestAdminRetryDelivery_ResetsChunkProgress(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	claim := claimOneDelivery(t, s, ctx, "AdminRetryChunks")
	mustSendChunks(t, s, ctx, claim, "dest-a", 2)
	mustExhaustDelivery(t, s, ctx, claim, store.DeliveryFailure{Detail: "permanent failure", ForOrg: "permanent failure"})

	if n, err := s.AdminRetryDelivery(ctx, claim.ID); err != nil || n != 1 {
		t.Fatalf("AdminRetryDelivery = (%d, %v), want (1, nil)", n, err)
	}
	st := readDeliveryState(t, s, ctx, claim.ID)
	if st.status != "pending" || st.chunksSent != 0 || st.destination.Valid {
		t.Errorf("after admin retry: %+v, want pending with 0 chunks and no destination", st)
	}
}

// TestAdminBulkRetryFailed_LeavesProcessingDelivery covers a bulk retry while a
// delivery is processing under a claim: it is not failed, so the retry leaves its
// claim and chunk progress alone.
func TestAdminBulkRetryFailed_LeavesProcessingDelivery(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	claim := claimOneDelivery(t, s, ctx, "AdminBulkProcessing")
	mustSendChunks(t, s, ctx, claim, "dest-a", 2)

	if n, err := s.AdminBulkRetryFailed(ctx, 10, nil); err != nil || n != 0 {
		t.Fatalf("AdminBulkRetryFailed = (%d, %v), want (0, nil)", n, err)
	}
	assertClaimKept(t, s, ctx, claim)
}

// TestAdminBulkRetryFailed_SkipsDeliveryClaimedMeanwhile covers a bulk retry that reads
// a delivery as failed while another transaction, not yet committed, has moved it to
// processing with chunk progress (the state a concurrent retry and a worker's claim
// leave). The bulk retry waits for that transaction's row lock, re-reads the row once
// it commits, and must leave the claim and its progress alone.
func TestAdminBulkRetryFailed_SkipsDeliveryClaimedMeanwhile(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	claim := claimOneDelivery(t, s, ctx, "AdminBulkClaimedMeanwhile")
	mustSendChunks(t, s, ctx, claim, "dest-a", 2)
	mustExhaustDelivery(t, s, ctx, claim, store.DeliveryFailure{Detail: "permanent failure", ForOrg: "permanent failure"})

	tx, err := s.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after commit
	if _, err := tx.ExecContext(ctx,
		`UPDATE notification_deliveries SET status = 'processing', last_attempted_at = $2, updated_at = now() WHERE id = $1`,
		claim.ID, claim.ClaimedAt); err != nil {
		t.Fatalf("move delivery to processing: %v", err)
	}

	type bulkResult struct {
		n   int64
		err error
	}
	done := make(chan bulkResult, 1)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		n, err := s.AdminBulkRetryFailed(ctx, 10, nil)
		done <- bulkResult{n, err}
	}()
	s.WaitForLockWait(t, ctx, "AdminBulkRetryFailed", finished)
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}

	select {
	case r := <-done:
		if r.err != nil || r.n != 0 {
			t.Errorf("AdminBulkRetryFailed = (%d, %v), want (0, nil)", r.n, r.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("AdminBulkRetryFailed did not return after the other transaction committed")
	}
	assertClaimKept(t, s, ctx, claim)
}

// assertClaimKept checks that the delivery is still processing under claim with the two
// chunks sent to dest-a.
func assertClaimKept(t *testing.T, s *testutil.TestDB, ctx context.Context, claim store.ClaimedDelivery) {
	t.Helper()
	st := readDeliveryState(t, s, ctx, claim.ID)
	if st.status != "processing" || !st.lastAttemptedAt.Equal(claim.ClaimedAt) || st.chunksSent != 2 || st.destination.String != "dest-a" {
		t.Errorf("delivery = %+v, want processing under the claim at %v with 2 chunks sent to dest-a", st, claim.ClaimedAt)
	}
}

// TestAdminBulkRetryFailed_ResetsChunkProgress covers a bulk retry of a delivery that
// failed partway through its chunks.
func TestAdminBulkRetryFailed_ResetsChunkProgress(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	claim := claimOneDelivery(t, s, ctx, "AdminBulkChunks")
	mustSendChunks(t, s, ctx, claim, "dest-a", 2)
	mustExhaustDelivery(t, s, ctx, claim, store.DeliveryFailure{Detail: "permanent failure", ForOrg: "permanent failure"})

	if n, err := s.AdminBulkRetryFailed(ctx, 10, nil); err != nil || n != 1 {
		t.Fatalf("AdminBulkRetryFailed = (%d, %v), want (1, nil)", n, err)
	}
	st := readDeliveryState(t, s, ctx, claim.ID)
	if st.status != "pending" || st.chunksSent != 0 || st.destination.Valid {
		t.Errorf("after bulk retry: %+v, want pending with 0 chunks and no destination", st)
	}
}

// TestCleanupNotificationDeliveries_SkipsDeliveryRetriedMeanwhile covers retention
// cleanup that selects an old failed delivery while another transaction, not yet
// committed, retries it back to pending (an admin retry). The cleanup waits for that
// row lock, re-reads the row once it commits, and must not delete the pending delivery.
func TestCleanupNotificationDeliveries_SkipsDeliveryRetriedMeanwhile(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	claim := claimOneDelivery(t, s, ctx, "CleanupRetriedMeanwhile")
	mustExhaustDelivery(t, s, ctx, claim, store.DeliveryFailure{Detail: "permanent failure", ForOrg: "permanent failure"})
	if _, err := s.DB().ExecContext(ctx,
		`UPDATE notification_deliveries SET created_at = now() - interval '100 days' WHERE id = $1`, claim.ID); err != nil {
		t.Fatalf("age delivery: %v", err)
	}

	tx, err := s.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after commit
	if _, err := tx.ExecContext(ctx,
		`UPDATE notification_deliveries SET status = 'pending', updated_at = now() WHERE id = $1`, claim.ID); err != nil {
		t.Fatalf("retry delivery: %v", err)
	}

	type cleanupResult struct {
		n   int64
		err error
	}
	done := make(chan cleanupResult, 1)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		n, err := s.CleanupNotificationDeliveries(ctx, []uuid.UUID{claim.OrgID}, time.Now().Add(-90*24*time.Hour), 100)
		done <- cleanupResult{n, err}
	}()
	s.WaitForLockWait(t, ctx, "CleanupNotificationDeliveries", finished)
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}

	select {
	case r := <-done:
		if r.err != nil || r.n != 0 {
			t.Errorf("CleanupNotificationDeliveries = (%d, %v), want (0, nil)", r.n, r.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("CleanupNotificationDeliveries did not return after the other transaction committed")
	}
	if st := readDeliveryState(t, s, ctx, claim.ID); st.status != "pending" {
		t.Errorf("retried delivery status = %q, want pending (not deleted)", st.status)
	}
}

// TestAdminRetryDelivery_EventOnlyWithARetry retries a failed delivery twice: the second call
// finds it pending, changes nothing and stores no event.
func TestAdminRetryDelivery_EventOnlyWithARetry(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	claim := claimOneDelivery(t, s, ctx, "AdminRetryEvent")
	mustExhaustDelivery(t, s, ctx, claim, store.DeliveryFailure{Detail: "permanent failure", ForOrg: "permanent failure"})

	event := store.InsertSecurityEventParams{EventType: "admin.delivery_retried", Severity: "info"}
	for _, want := range []int64{1, 0} {
		if n, err := s.AdminRetryDelivery(ctx, claim.ID, event); err != nil || n != want {
			t.Errorf("AdminRetryDelivery = (%d, %v), want (%d, nil)", n, err, want)
		}
	}
	events, err := s.ListSecurityEvents(ctx, event.EventType, "", "", nil, nil, nil, nil, 10)
	if err != nil || len(events) != 1 {
		t.Errorf("events = %v, %v, want one", events, err)
	}
}
