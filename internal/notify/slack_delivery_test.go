// ABOUTME: In-package tests of Slack delivery: every Worker shares the process-wide pacer, and a
// ABOUTME: claim already lost when chunked delivery begins sends nothing and writes no result.
package notify

import (
	"context"
	"database/sql"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// TestNewWorker_SharesSlackPacer checks that Workers in one process pace Slack messages
// on the same pacer, so two Workers cannot both send to one URL in the same second.
func TestNewWorker_SharesSlackPacer(t *testing.T) {
	t.Parallel()
	first := NewWorker(nil, nil, WorkerConfig{MaxConcurrentPerOrg: 1}, FixedSMTP(SmtpConfig{}), "", SecretKeys)
	second := NewWorker(nil, nil, WorkerConfig{MaxConcurrentPerOrg: 1}, FixedSMTP(SmtpConfig{}), "", SecretKeys)
	if first.pacer != slackPacer || second.pacer != slackPacer {
		t.Errorf("Worker pacers = %p, %p; want both slackPacer (%p)", first.pacer, second.pacer, slackPacer)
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
	ch, _, err := CreateChannel(s, ctx, org.ID, "SlackClaimLostBeforeBeginChan", "webhook", cfg)
	if err != nil {
		t.Fatalf("CreateNotificationChannel: %v", err)
	}
	if _, err := s.BindChannelToRule(ctx, rule.ID, ch.ID, org.ID); err != nil {
		t.Fatalf("BindChannelToRule: %v", err)
	}
	if err := s.UpsertDelivery(ctx, org.ID, rule.ID, ch.ID, []byte(`{"cve_id":"CVE-2025-9040"}`), 0); err != nil {
		t.Fatalf("UpsertDelivery: %v", err)
	}

	var id uuid.UUID
	if err := s.DB().QueryRowContext(ctx,
		"SELECT id FROM notification_deliveries WHERE rule_id = $1", rule.ID).Scan(&id); err != nil {
		t.Fatalf("read delivery id: %v", err)
	}

	// The first claim goes stale: stuck-delivery recovery returns the row to pending
	// and another worker claims it.
	stale := s.ClaimDeliveryWhenDue(t, ctx, id)
	if err := s.ResetStuckDeliveries(ctx, -time.Minute); err != nil {
		t.Fatalf("ResetStuckDeliveries: %v", err)
	}
	current := s.ClaimDeliveryWhenDue(t, ctx, id)

	w := NewWorker(s.Store, &http.Client{Timeout: 5 * time.Second}, WorkerConfig{MaxAttempts: 3, BackoffBaseSeconds: 1, MaxConcurrentPerOrg: 1}, FixedSMTP(SmtpConfig{}), "", SecretKeys)
	w.pacer = newDestinationPacer(time.Second, NewSteppingClock(pacerTestStart, 0))
	logs := CaptureLog(w)
	w.deliver(ctx, stale)

	if !logs.Logged(slog.LevelWarn, "delivery no longer processing under this claim; result not recorded",
		"id="+stale.ID.String(), `result="sending stopped"`) {
		t.Errorf("no warning that sending stopped under the lost claim; log:\n%s", logs)
	}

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
