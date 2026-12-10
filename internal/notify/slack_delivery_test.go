// ABOUTME: In-package tests of Slack delivery: every Worker shares the process-wide pacer, and a
// ABOUTME: claim already lost when chunked delivery begins sends nothing and writes no result.
package notify

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// TestNewWorker_SharesSlackPacer checks that Workers in one process pace Slack messages
// on the same pacer, so two Workers cannot both send to one URL in the same second.
func TestNewWorker_SharesSlackPacer(t *testing.T) {
	t.Parallel()
	first := NewWorker(nil, nil, WorkerConfig{}, SmtpConfig{}, "")
	second := NewWorker(nil, nil, WorkerConfig{}, SmtpConfig{}, "")
	if first.pacer != slackPacer || second.pacer != slackPacer {
		t.Errorf("Worker pacers = %p, %p; want both slackPacer (%p)", first.pacer, second.pacer, slackPacer)
	}
}

// claimOnlyDelivery claims the database's one pending delivery, repeating the claim
// because send_after and the claim's now() are read in separate transactions from a
// clock that can step backward.
func claimOnlyDelivery(t *testing.T, s *testutil.TestDB, ctx context.Context) store.ClaimedDelivery {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		batch, err := s.ClaimPendingDeliveries(ctx, 10)
		if err != nil {
			t.Fatalf("ClaimPendingDeliveries: %v", err)
		}
		if len(batch) == 1 {
			return batch[0]
		}
		if len(batch) > 1 {
			t.Fatalf("claimed %d deliveries, want 1", len(batch))
		}
		if time.Now().After(deadline) {
			t.Fatal("delivery not claimed within 10s")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestDeliver_SlackClaimLostBeforeBegin covers a worker whose claim was taken by
// another (after a stuck reset) before it began the chunked delivery: it sends nothing
// and writes neither chunk progress nor a result over the new claim.
func TestDeliver_SlackClaimLostBeforeBegin(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	org := s.MustCreateOrg(t, ctx, "SlackClaimLostBeforeBeginOrg")
	rule, err := s.CreateAlertRule(ctx, org.ID, store.CreateAlertRuleParams{
		Name:       "SlackClaimLostBeforeBeginRule",
		Logic:      "and",
		Conditions: json.RawMessage(`[{"field":"severity","operator":"eq","value":"critical"}]`),
		Status:     "draft",
	})
	if err != nil {
		t.Fatalf("CreateAlertRule: %v", err)
	}
	cfg, _ := json.Marshal(map[string]string{"url": srv.URL, "format": WebhookFormatSlack})
	ch, _, err := s.CreateNotificationChannel(ctx, org.ID, "SlackClaimLostBeforeBeginChan", "webhook", cfg)
	if err != nil {
		t.Fatalf("CreateNotificationChannel: %v", err)
	}
	if err := s.BindChannelToRule(ctx, rule.ID, ch.ID, org.ID); err != nil {
		t.Fatalf("BindChannelToRule: %v", err)
	}
	if err := s.UpsertDelivery(ctx, org.ID, rule.ID, ch.ID, []byte(`{"cve_id":"CVE-2025-9040"}`), 0); err != nil {
		t.Fatalf("UpsertDelivery: %v", err)
	}

	// The first claim goes stale: stuck-delivery recovery returns the row to pending
	// and another worker claims it.
	stale := claimOnlyDelivery(t, s, ctx)
	if err := s.ResetStuckDeliveries(ctx, -time.Minute); err != nil {
		t.Fatalf("ResetStuckDeliveries: %v", err)
	}
	current := claimOnlyDelivery(t, s, ctx)

	w := NewWorker(s.Store, &http.Client{Timeout: 5 * time.Second}, WorkerConfig{MaxAttempts: 3, BackoffBaseSeconds: 1}, SmtpConfig{}, "")
	w.pacer = newDestinationPacer(time.Second, &recordingClock{})
	w.deliver(ctx, stale)

	if n := requests.Load(); n != 0 {
		t.Errorf("requests = %d, want 0", n)
	}
	var status string
	var attemptCount int
	var lastAttemptedAt time.Time
	var destination, lastError sql.NullString
	if err := s.DB().QueryRowContext(ctx,
		`SELECT status, attempt_count, last_attempted_at, chunks_destination, last_error
		 FROM notification_deliveries WHERE id = $1`, stale.ID).
		Scan(&status, &attemptCount, &lastAttemptedAt, &destination, &lastError); err != nil {
		t.Fatalf("read delivery: %v", err)
	}
	if status != "processing" || attemptCount != 0 || destination.Valid || lastError.Valid {
		t.Errorf("delivery = status %q, attempt_count %d, chunks_destination %v, last_error %v; want processing, 0, NULL, NULL",
			status, attemptCount, destination, lastError)
	}
	if !lastAttemptedAt.Equal(current.ClaimedAt) {
		t.Errorf("last_attempted_at = %v, want the current claim's %v", lastAttemptedAt, current.ClaimedAt)
	}
}
