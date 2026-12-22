// ABOUTME: Integration tests that the delivery worker holds a suspended org's deliveries pending and sends
// ABOUTME: them after unsuspend, and that a suspended org's due digest is advanced without sending.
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

func TestWorker_HoldsSuspendedOrgDeliveries(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	// newReceiver returns a webhook receiver and a count of the requests it got.
	newReceiver := func() (*httptest.Server, *atomic.Int32) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(srv.Close)
		return srv, &hits
	}
	// queue creates a rule bound to a webhook channel of orgID and a due delivery for it.
	queue := func(orgID uuid.UUID, url, name string) uuid.UUID {
		t.Helper()
		cfg, _ := json.Marshal(map[string]string{"url": url})
		ch, _, err := notify.CreateChannel(s, ctx, orgID, name+"Chan", "webhook", json.RawMessage(cfg))
		if err != nil {
			t.Fatalf("CreateNotificationChannel: %v", err)
		}
		rule := mustCreateAlertRule(t, s, ctx, orgID, name)
		if _, err := s.BindChannelToRule(ctx, rule.ID, ch.ID, orgID); err != nil {
			t.Fatalf("BindChannelToRule: %v", err)
		}
		if err := s.UpsertDelivery(ctx, orgID, rule.ID, ch.ID, json.RawMessage(`{"cve_id":"CVE-2025-9070"}`), 0); err != nil {
			t.Fatalf("UpsertDelivery: %v", err)
		}
		id := deliveryForRule(t, s, ctx, rule.ID)
		if _, err := s.DB().ExecContext(ctx,
			"UPDATE notification_deliveries SET send_after = now() - interval '1 minute' WHERE id = $1", id); err != nil {
			t.Fatalf("make delivery due: %v", err)
		}
		return id
	}
	readDelivery := func(id uuid.UUID) (status string, attempts int, lastError sql.NullString) {
		t.Helper()
		if err := s.DB().QueryRowContext(ctx,
			"SELECT status, attempt_count, last_error FROM notification_deliveries WHERE id = $1", id).
			Scan(&status, &attempts, &lastError); err != nil {
			t.Fatalf("read delivery: %v", err)
		}
		return status, attempts, lastError
	}

	suspendedSrv, suspendedHits := newReceiver()
	otherSrv, otherHits := newReceiver()
	suspendedOrg := s.MustCreateOrg(t, ctx, "HeldDeliveryOrg")
	otherOrg := s.MustCreateOrg(t, ctx, "UnsuspendedDeliveryOrg")
	held := []uuid.UUID{
		queue(suspendedOrg.ID, suspendedSrv.URL, "HeldFirst"),
		queue(suspendedOrg.ID, suspendedSrv.URL, "HeldSecond"),
	}
	other := queue(otherOrg.ID, otherSrv.URL, "NotHeld")

	setOrgSuspended(t, s, suspendedOrg.ID, true)
	w := newTestWorker(s, plainHTTPClient(t), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         3,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 4,
	})
	w.RunOnce(ctx)

	if n := suspendedHits.Load(); n != 0 {
		t.Fatalf("suspended org's receiver got %d requests, want 0", n)
	}
	for _, id := range held {
		status, attempts, lastError := readDelivery(id)
		if status != "pending" || attempts != 0 || lastError.Valid {
			t.Errorf("held delivery %v: status=%q attempts=%d last_error=%v, want pending, 0, none",
				id, status, attempts, lastError)
		}
	}
	// The other org's delivery in the same claim is sent.
	if status, _, _ := readDelivery(other); status != "succeeded" || otherHits.Load() != 1 {
		t.Errorf("other org's delivery: status=%q hits=%d, want succeeded and 1", status, otherHits.Load())
	}

	// After unsuspend, the held deliveries are sent.
	setOrgSuspended(t, s, suspendedOrg.ID, false)
	w.RunOnce(ctx)
	for _, id := range held {
		if status, _, _ := readDelivery(id); status != "succeeded" {
			t.Errorf("held delivery %v after unsuspend: status=%q, want succeeded", id, status)
		}
	}
	if n := suspendedHits.Load(); n != 2 {
		t.Errorf("suspended org's receiver after unsuspend: %d requests, want 2", n)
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
	if _, err := s.BindChannelToReport(ctx, org.ID, report.ID, chanID); err != nil {
		t.Fatalf("BindChannelToReport: %v", err)
	}
	// The report has existed for a day, and sent a version in its last run. A CVE changed
	// 10 minutes ago falls in the run the suspension skips, outside the 2-minute re-scan
	// window before that run's cursor.
	const skipped, after = "CVE-2026-94001", "CVE-2026-94002"
	if _, err := s.DB().ExecContext(ctx,
		`UPDATE scheduled_reports SET created_at = now() - interval '1 day',
		        rescan_sent_cves = '[{"cve_id":"CVE-2026-94000","date_modified_canonical":"2026-12-01T00:00:00Z"}]'
		 WHERE id = $1`, report.ID); err != nil {
		t.Fatalf("age report: %v", err)
	}
	ingestCVE(t, s, ctx, skipped, "Analyzed", 9.0, false)
	if _, err := s.DB().ExecContext(ctx,
		`UPDATE cves SET date_modified_canonical = now() - interval '10 minutes' WHERE cve_id = $1`, skipped); err != nil {
		t.Fatalf("age CVE: %v", err)
	}

	setOrgSuspended(t, s, org.ID, true)
	w := newTestWorker(s, plainHTTPClient(t), notify.WorkerConfig{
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
	var sentJSON string
	if err := s.DB().QueryRowContext(ctx,
		"SELECT next_run_at, last_run_at, rescan_sent_cves::text FROM scheduled_reports WHERE id = $1", report.ID).
		Scan(&nextRunAt, &lastRunAt, &sentJSON); err != nil {
		t.Fatalf("read report: %v", err)
	}
	if !nextRunAt.After(time.Now()) || !lastRunAt.Valid {
		t.Fatalf("skipped report not advanced: next_run_at=%v last_run_at=%v", nextRunAt, lastRunAt)
	}
	if sentJSON != "[]" {
		t.Errorf("skipped report's sent versions = %s, want []", sentJSON)
	}

	// After unsuspend, the next due run sends the CVE changed after the skipped run, and
	// not the one the skipped run would have sent.
	ingestCVE(t, s, ctx, after, "Analyzed", 9.0, false)
	setOrgSuspended(t, s, org.ID, false)
	if _, err := s.DB().ExecContext(ctx,
		"UPDATE scheduled_reports SET next_run_at = now() - interval '1 hour' WHERE id = $1", report.ID); err != nil {
		t.Fatalf("make report due: %v", err)
	}
	w.RunDigestOnce(ctx)
	if n := countDeliveries(); n != 1 {
		t.Fatalf("after unsuspend: %d deliveries, want 1", n)
	}
	var payload []byte
	if err := s.DB().QueryRowContext(ctx,
		"SELECT payload FROM notification_deliveries WHERE report_id = $1", report.ID).Scan(&payload); err != nil {
		t.Fatalf("read digest payload: %v", err)
	}
	var digest struct {
		CVEs []struct {
			CVEID string `json:"cve_id"`
		} `json:"cves"`
	}
	if err := json.Unmarshal(payload, &digest); err != nil {
		t.Fatalf("unmarshal digest payload %s: %v", payload, err)
	}
	var ids []string
	for _, c := range digest.CVEs {
		ids = append(ids, c.CVEID)
	}
	if len(ids) != 1 || ids[0] != after {
		t.Errorf("first digest after unsuspend = %v, want [%s] only", ids, after)
	}
}
