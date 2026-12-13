// ABOUTME: Integration tests that the delivery worker cancels a suspended org's claimed deliveries
// ABOUTME: without sending them, even with the org's slots full, and sends again after unsuspend.
package notify_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// setOrgSuspended sets or clears organizations.suspended_at for orgID.
func setOrgSuspended(t *testing.T, s *testutil.TestDB, orgID uuid.UUID, suspended bool) {
	t.Helper()
	query := `UPDATE organizations SET suspended_at = now() WHERE id = $1`
	if !suspended {
		query = `UPDATE organizations SET suspended_at = NULL WHERE id = $1`
	}
	if _, err := s.DB().ExecContext(context.Background(), query, orgID); err != nil {
		t.Fatalf("set suspended=%v: %v", suspended, err)
	}
}

func TestWorker_CancelsSuspendedOrgDeliveries(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	org := s.MustCreateOrg(t, ctx, "SuspendedDeliveryOrg")
	cfg, _ := json.Marshal(map[string]string{"url": srv.URL})
	ch, _, err := notify.CreateChannel(s, ctx, org.ID, "SuspendedChan", "webhook", json.RawMessage(cfg))
	if err != nil {
		t.Fatalf("CreateNotificationChannel: %v", err)
	}
	queue := func(name string) uuid.UUID {
		t.Helper()
		rule := mustCreateAlertRule(t, s, ctx, org.ID, name)
		if err := s.BindChannelToRule(ctx, rule.ID, ch.ID, org.ID); err != nil {
			t.Fatalf("BindChannelToRule: %v", err)
		}
		if err := s.UpsertDelivery(ctx, org.ID, rule.ID, ch.ID, json.RawMessage(`{"cve_id":"CVE-2025-9070"}`), 0); err != nil {
			t.Fatalf("UpsertDelivery: %v", err)
		}
		id := deliveryForRule(t, s, ctx, rule.ID)
		if _, err := s.DB().ExecContext(ctx,
			"UPDATE notification_deliveries SET send_after = now() - interval '1 minute' WHERE id = $1", id); err != nil {
			t.Fatalf("make delivery due: %v", err)
		}
		return id
	}
	first := queue("SuspendedFirst")
	second := queue("SuspendedSecond")
	// The second delivery has a recorded attempt and chunk progress, which cancelling keeps.
	if _, err := s.DB().ExecContext(ctx,
		`UPDATE notification_deliveries SET attempt_count = 2, chunks_sent = 1, chunks_destination = 'slack:x'
		 WHERE id = $1`, second); err != nil {
		t.Fatalf("set progress: %v", err)
	}

	setOrgSuspended(t, s, org.ID, true)
	// One slot per org and both deliveries in one claim: the second is cancelled even
	// though the org's only slot is not free for it.
	w := newTestWorker(s, plainHTTPClient(), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         3,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 1,
	})
	w.RunOnce(ctx)

	if n := hits.Load(); n != 0 {
		t.Fatalf("receiver got %d requests from a suspended org, want 0", n)
	}
	for _, tc := range []struct {
		id           uuid.UUID
		wantAttempts int
		wantChunks   int
		wantDest     sql.NullString
	}{
		{first, 0, 0, sql.NullString{}},
		{second, 2, 1, sql.NullString{String: "slack:x", Valid: true}},
	} {
		var status string
		var attempts, chunks int
		var dest, lastError, lastErrorForOrg sql.NullString
		var batchOpen bool
		if err := s.DB().QueryRowContext(ctx,
			`SELECT status, attempt_count, chunks_sent, chunks_destination, last_error, last_error_for_org, batch_open
			 FROM notification_deliveries WHERE id = $1`, tc.id).
			Scan(&status, &attempts, &chunks, &dest, &lastError, &lastErrorForOrg, &batchOpen); err != nil {
			t.Fatalf("read delivery: %v", err)
		}
		if status != "cancelled" {
			t.Errorf("delivery %v: status = %q, want cancelled", tc.id, status)
		}
		if attempts != tc.wantAttempts || chunks != tc.wantChunks || dest != tc.wantDest {
			t.Errorf("delivery %v: attempts=%d chunks=%d dest=%v, want %d %d %v",
				tc.id, attempts, chunks, dest, tc.wantAttempts, tc.wantChunks, tc.wantDest)
		}
		if lastError.String != "organization suspended" || lastErrorForOrg.String != "organization suspended" {
			t.Errorf("delivery %v: errors = %q / %q, want \"organization suspended\" for both",
				tc.id, lastError.String, lastErrorForOrg.String)
		}
		if batchOpen {
			t.Errorf("delivery %v: batch_open = true, want false", tc.id)
		}
	}

	// After unsuspend, a new delivery is sent.
	setOrgSuspended(t, s, org.ID, false)
	third := queue("SuspendedThird")
	w.RunOnce(ctx)
	var status string
	if err := s.DB().QueryRowContext(ctx,
		"SELECT status FROM notification_deliveries WHERE id = $1", third).Scan(&status); err != nil {
		t.Fatalf("read delivery: %v", err)
	}
	if status != "succeeded" || hits.Load() != 1 {
		t.Errorf("after unsuspend: status = %q, hits = %d, want succeeded and 1", status, hits.Load())
	}
}

func TestDigest_SuspendedOrgReportAdvancesWithoutDelivery(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "SuspendedDigestOrg")
	chanID, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "SuspendedDigestChan")
	report, err := s.CreateScheduledReport(ctx, org.ID, store.CreateScheduledReportParams{
		Name:          "SuspendedDigestReport",
		ScheduledTime: "10:00:00",
		Timezone:      "UTC",
		NextRunAt:     time.Now().Add(-1 * time.Hour),
		SendOnEmpty:   true,
		Status:        "active",
	})
	if err != nil {
		t.Fatalf("CreateScheduledReport: %v", err)
	}
	if err := s.BindChannelToReport(ctx, org.ID, report.ID, chanID); err != nil {
		t.Fatalf("BindChannelToReport: %v", err)
	}

	setOrgSuspended(t, s, org.ID, true)
	w := newTestWorker(s, plainHTTPClient(), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         3,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 4,
	})
	w.RunDigestOnce(ctx)

	countDeliveries := func() int {
		t.Helper()
		var n int
		if err := s.DB().QueryRowContext(ctx,
			"SELECT COUNT(*) FROM notification_deliveries WHERE report_id = $1", report.ID).Scan(&n); err != nil {
			t.Fatalf("count deliveries: %v", err)
		}
		return n
	}
	if n := countDeliveries(); n != 0 {
		t.Fatalf("suspended org's digest inserted %d deliveries, want 0", n)
	}
	var nextRunAt time.Time
	var lastRunAt sql.NullTime
	if err := s.DB().QueryRowContext(ctx,
		"SELECT next_run_at, last_run_at FROM scheduled_reports WHERE id = $1", report.ID).
		Scan(&nextRunAt, &lastRunAt); err != nil {
		t.Fatalf("read report: %v", err)
	}
	if !nextRunAt.After(time.Now()) || !lastRunAt.Valid {
		t.Fatalf("skipped report not advanced: next_run_at=%v last_run_at=%v", nextRunAt, lastRunAt)
	}

	// After unsuspend, the next due run sends.
	setOrgSuspended(t, s, org.ID, false)
	if _, err := s.DB().ExecContext(ctx,
		"UPDATE scheduled_reports SET next_run_at = now() - interval '1 hour' WHERE id = $1", report.ID); err != nil {
		t.Fatalf("make report due: %v", err)
	}
	w.RunDigestOnce(ctx)
	if n := countDeliveries(); n != 1 {
		t.Fatalf("after unsuspend: %d deliveries, want 1", n)
	}
}
