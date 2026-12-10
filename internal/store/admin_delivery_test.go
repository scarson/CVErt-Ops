// ABOUTME: Integration tests for store/admin_delivery.go — site admin retries of failed deliveries.
// ABOUTME: Uses testutil.NewTestDB and the delivery helpers in notification_delivery_test.go.
package store_test

import (
	"context"
	"testing"
	"time"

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

	n, err := s.AdminBulkRetryFailed(ctx, 10)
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

	if n, err := s.AdminBulkRetryFailed(ctx, 10); err != nil || n != 0 {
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
	go func() {
		n, err := s.AdminBulkRetryFailed(ctx, 10)
		done <- bulkResult{n, err}
	}()
	waitForLockWait(t, s, ctx, "AdminBulkRetryFailed")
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

// waitForLockWait returns once a statement of this test's database whose text holds
// queryName is waiting for a lock, failing the test after ten seconds.
func waitForLockWait(t *testing.T, s *testutil.TestDB, ctx context.Context, queryName string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var waiting int
		if err := s.DB().QueryRowContext(ctx,
			`SELECT count(*) FROM pg_stat_activity
			 WHERE datname = current_database() AND pid <> pg_backend_pid()
			   AND wait_event_type = 'Lock' AND position($1 in query) > 0`, queryName).Scan(&waiting); err != nil {
			t.Fatalf("read lock waits: %v", err)
		}
		if waiting > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no %s statement waited for a lock within 10s", queryName)
		}
		time.Sleep(10 * time.Millisecond)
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

	if n, err := s.AdminBulkRetryFailed(ctx, 10); err != nil || n != 1 {
		t.Fatalf("AdminBulkRetryFailed = (%d, %v), want (1, nil)", n, err)
	}
	st := readDeliveryState(t, s, ctx, claim.ID)
	if st.status != "pending" || st.chunksSent != 0 || st.destination.Valid {
		t.Errorf("after bulk retry: %+v, want pending with 0 chunks and no destination", st)
	}
}
