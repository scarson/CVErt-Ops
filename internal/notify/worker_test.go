// ABOUTME: Integration tests for the delivery worker: claim, retry, exhaustion, per-org semaphore.
// ABOUTME: Uses testutil.NewTestDB; each test runs against a real Postgres testcontainer.
package notify_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/retention"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// newTestWorker creates a Worker with default test SmtpConfig and empty externalURL.
func newTestWorker(s *testutil.TestDB, client *http.Client, cfg notify.WorkerConfig) *notify.Worker {
	return notify.NewWorker(s.Store, client, cfg, notify.FixedSMTP(notify.SmtpConfig{}), "", notify.SecretKeys)
}

// runClaimUntilAttempted runs the worker's claim tick until every delivery written
// to be sent now has been attempted.
func runClaimUntilAttempted(t *testing.T, s *testutil.TestDB, ctx context.Context, w *notify.Worker) {
	t.Helper()
	s.ClaimUntilDeliveriesAttempted(t, ctx, func() { w.RunOnce(ctx) })
}

// TestRunClaimUntilAttempted_DeliveryAheadOfDatabaseClock covers a delivery whose
// send_after is later than the next transaction's now(), the state left by the
// database clock stepping backward between the two transactions.
func TestRunClaimUntilAttempted_DeliveryAheadOfDatabaseClock(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	recv := newWebhookReceiver(t, nil)

	org := s.MustCreateOrg(t, ctx, "WorkerClockAheadOrg")
	rule := mustCreateAlertRule(t, s, ctx, org.ID, "WorkerClockAheadRule")
	cfg, _ := json.Marshal(map[string]string{"url": recv.URL})
	chanRow, _, err := notify.CreateChannel(s, ctx, org.ID, "WorkerClockAheadChan", "webhook", json.RawMessage(cfg))
	if err != nil {
		t.Fatalf("CreateNotificationChannel: %v", err)
	}
	if _, err := s.BindChannelToRule(ctx, rule.ID, chanRow.ID, org.ID); err != nil {
		t.Fatalf("BindChannelToRule: %v", err)
	}
	payload, _ := json.Marshal(map[string]string{"cve_id": "CVE-2025-9011"})
	if err := s.UpsertDelivery(ctx, org.ID, rule.ID, chanRow.ID, payload, 0); err != nil {
		t.Fatalf("UpsertDelivery: %v", err)
	}
	if _, err := s.DB().ExecContext(ctx,
		"UPDATE notification_deliveries SET send_after = now() + interval '300 milliseconds' WHERE channel_id = $1",
		chanRow.ID); err != nil {
		t.Fatalf("move send_after ahead of the database clock: %v", err)
	}

	w := newTestWorker(s, receiverClient(t, recv.URL), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         3,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 4,
	})
	runClaimUntilAttempted(t, s, ctx, w)

	var status string
	if err := s.DB().QueryRowContext(ctx,
		"SELECT status FROM notification_deliveries WHERE channel_id=$1", chanRow.ID).Scan(&status); err != nil {
		t.Fatalf("scan delivery row: %v", err)
	}
	if status != "succeeded" {
		t.Errorf("delivery status = %q, want %q", status, "succeeded")
	}
}

func TestWorker_ClaimsAndDeliversPendingRow(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	recv := newWebhookReceiver(t, nil)

	org := s.MustCreateOrg(t, ctx, "WorkerDeliverOrg")
	rule := mustCreateAlertRule(t, s, ctx, org.ID, "WorkerDeliverRule")

	// Create a channel pointing at the test server.
	cfg, _ := json.Marshal(map[string]string{"url": recv.URL})
	chanRow, _, err := notify.CreateChannel(s, ctx, org.ID, "WorkerDeliverChan", "webhook", json.RawMessage(cfg))
	if err != nil {
		t.Fatalf("CreateNotificationChannel: %v", err)
	}
	chanID := chanRow.ID

	// Bind channel to rule and create a pending delivery with debounce=0 (immediately claimable).
	if _, err := s.BindChannelToRule(ctx, rule.ID, chanID, org.ID); err != nil {
		t.Fatalf("BindChannelToRule: %v", err)
	}
	payload, _ := json.Marshal(map[string]string{"cve_id": "CVE-2025-9001"})
	if err := s.UpsertDelivery(ctx, org.ID, rule.ID, chanID, payload, 0); err != nil {
		t.Fatalf("UpsertDelivery: %v", err)
	}

	w := newTestWorker(s, receiverClient(t, recv.URL), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         3,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 4,
	})
	runClaimUntilAttempted(t, s, ctx, w)

	// The test server must have received exactly one call.
	if n := len(recv.received()); n != 1 {
		t.Errorf("webhook calls = %d, want 1", n)
	}

	// The delivery row must be marked succeeded.
	var status string
	var attemptCount int32
	if err := s.DB().QueryRowContext(ctx,
		"SELECT status, attempt_count FROM notification_deliveries WHERE channel_id=$1",
		chanID).Scan(&status, &attemptCount); err != nil {
		t.Fatalf("scan delivery row: %v", err)
	}
	if status != "succeeded" {
		t.Errorf("delivery status = %q, want %q", status, "succeeded")
	}
}

func TestWorker_RetryOnNon2xx(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	// Server always returns 500.
	recv := newWebhookReceiver(t, answerEvery(http.StatusInternalServerError))

	org := s.MustCreateOrg(t, ctx, "WorkerRetryOrg")
	rule := mustCreateAlertRule(t, s, ctx, org.ID, "WorkerRetryRule")

	cfg, _ := json.Marshal(map[string]string{"url": recv.URL})
	chanRow, _, err := notify.CreateChannel(s, ctx, org.ID, "WorkerRetryChan", "webhook", json.RawMessage(cfg))
	if err != nil {
		t.Fatalf("CreateNotificationChannel: %v", err)
	}
	chanID := chanRow.ID

	if _, err := s.BindChannelToRule(ctx, rule.ID, chanID, org.ID); err != nil {
		t.Fatalf("BindChannelToRule: %v", err)
	}
	payload, _ := json.Marshal(map[string]string{"cve_id": "CVE-2025-9002"})
	if err := s.UpsertDelivery(ctx, org.ID, rule.ID, chanID, payload, 0); err != nil {
		t.Fatalf("UpsertDelivery: %v", err)
	}

	w := newTestWorker(s, receiverClient(t, recv.URL), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         3,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 4,
	})
	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)
	assertLogged(t, logs, slog.LevelWarn, "delivery failed",
		"err="+strconv.Quote("webhook POST: unexpected status 500"), "attempt=1")

	// After one failed attempt the row should be requeued (pending) with attempt_count=1.
	var status string
	var attemptCount int32
	if err := s.DB().QueryRowContext(ctx,
		"SELECT status, attempt_count FROM notification_deliveries WHERE channel_id=$1",
		chanID).Scan(&status, &attemptCount); err != nil {
		t.Fatalf("scan delivery row: %v", err)
	}
	if status != "pending" {
		t.Errorf("delivery status = %q, want %q", status, "pending")
	}
	if attemptCount != 1 {
		t.Errorf("attempt_count = %d, want 1", attemptCount)
	}

	// The receiver answered, so org members see the same text as site admins.
	lastError, lastErrorForOrg := scanDeliveryErrors(t, s, ctx, chanID)
	if !strings.Contains(lastError, "unexpected status 500") || lastErrorForOrg != lastError {
		t.Errorf("last_error = %q, last_error_for_org = %q, want both to report status 500", lastError, lastErrorForOrg)
	}
}

// scanDeliveryErrors returns last_error and last_error_for_org for the channel's delivery.
func scanDeliveryErrors(t *testing.T, s *testutil.TestDB, ctx context.Context, chanID uuid.UUID) (string, string) {
	t.Helper()
	var lastError, lastErrorForOrg sql.NullString
	if err := s.DB().QueryRowContext(ctx,
		"SELECT last_error, last_error_for_org FROM notification_deliveries WHERE channel_id=$1",
		chanID).Scan(&lastError, &lastErrorForOrg); err != nil {
		t.Fatalf("scan delivery errors: %v", err)
	}
	return lastError.String, lastErrorForOrg.String
}

// TestWorker_RefusedDestinationWithheldFromOrg verifies that the address in a
// refused dial reaches last_error (site admins) but not last_error_for_org.
func TestWorker_RefusedDestinationWithheldFromOrg(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	recv := newWebhookReceiver(t, nil)

	org := s.MustCreateOrg(t, ctx, "WorkerRefusedOrg")
	rule := mustCreateAlertRule(t, s, ctx, org.ID, "WorkerRefusedRule")
	cfg, _ := json.Marshal(map[string]string{"url": recv.URL})
	chanRow, _, err := notify.CreateChannel(s, ctx, org.ID, "WorkerRefusedChan", "webhook", json.RawMessage(cfg))
	if err != nil {
		t.Fatalf("CreateNotificationChannel: %v", err)
	}
	if _, err := s.BindChannelToRule(ctx, rule.ID, chanRow.ID, org.ID); err != nil {
		t.Fatalf("BindChannelToRule: %v", err)
	}
	payload, _ := json.Marshal(map[string]string{"cve_id": "CVE-2025-9010"})
	if err := s.UpsertDelivery(ctx, org.ID, rule.ID, chanRow.ID, payload, 0); err != nil {
		t.Fatalf("UpsertDelivery: %v", err)
	}

	// The production client refuses the loopback receiver at dial time.
	client, err := notify.BuildSafeClient(notify.PrivateDestinations{})
	if err != nil {
		t.Fatalf("BuildSafeClient: %v", err)
	}
	w := newTestWorker(s, client, notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         3,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 4,
	})
	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)

	lastError, lastErrorForOrg := scanDeliveryErrors(t, s, ctx, chanRow.ID)
	if !strings.Contains(lastError, "127.0.0.1") {
		t.Errorf("last_error = %q, want the refused address for site admins", lastError)
	}
	assertLogged(t, logs, slog.LevelWarn, "delivery failed", "err="+strconv.Quote(lastError), "attempt=1")
	if lastErrorForOrg != notify.ErrCauseWithheld.Error() {
		t.Errorf("last_error_for_org = %q, want %q", lastErrorForOrg, notify.ErrCauseWithheld.Error())
	}
}

// TestWorker_FailedDeliveryErrorHidesURLPath checks that a delivery failing before any
// answer records and logs the webhook URL only by scheme and host: the path of a Slack
// incoming-webhook URL is its credential.
func TestWorker_FailedDeliveryErrorHidesURLPath(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	port := closedPort(t)
	const secret = "xoxSecretToken"
	chanID := queueDeliveryForStoredConfig(t, s, ctx, "WorkerHiddenPath", "webhook",
		`{"url":"http://127.0.0.1:`+port+`/services/T0000/B0000/`+secret+`"}`)

	w := newTestWorker(s, receiverClient(t, "http://127.0.0.1:"+port), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         3,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 4,
	})
	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)

	masked := "http://127.0.0.1:" + port + "/***"
	lastError, lastErrorForOrg := scanDeliveryErrors(t, s, ctx, chanID)
	if !strings.Contains(lastError, masked) || strings.Contains(lastError, secret) {
		t.Errorf("last_error = %q, want the URL as %s and no path", lastError, masked)
	}
	if lastErrorForOrg != notify.ErrCauseWithheld.Error() {
		t.Errorf("last_error_for_org = %q, want %q", lastErrorForOrg, notify.ErrCauseWithheld.Error())
	}
	if !logs.Logged(slog.LevelWarn, "delivery failed", "attempt=1") || !strings.Contains(logs.String(), masked) {
		t.Errorf("no warning of the failed delivery naming %s; log:\n%s", masked, logs)
	}
	if strings.Contains(logs.String(), secret) {
		t.Errorf("log holds the URL path:\n%s", logs)
	}
}

// TestWorker_MalformedRedirectLocationHidesURLPath verifies that a receiver answering 3xx
// with a Location that does not parse and echoes the request path cannot put the path
// in last_error or the log.
func TestWorker_MalformedRedirectLocationHidesURLPath(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	// One delivery per Location shape, all attempted by one claim.
	chanIDs := map[string]uuid.UUID{}
	var receiverURLs []string
	for name, location := range malformedLocations {
		srv := redirectEchoingPath(t, location)
		receiverURLs = append(receiverURLs, srv.URL)
		chanIDs[name] = queueDeliveryForStoredConfig(t, s, ctx, "WorkerRedirectEcho"+name, "webhook",
			`{"url":"`+srv.URL+`/services/T0/B0/secret"}`)
	}

	w := newTestWorker(s, receiverClient(t, receiverURLs...), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         3,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 4,
	})
	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)

	for name, chanID := range chanIDs {
		lastError, _ := scanDeliveryErrors(t, s, ctx, chanID)
		if !strings.HasSuffix(lastError, malformedLocationDiagnostic) {
			t.Errorf("%s Location: last_error = %q, want it to end with %q", name, lastError, malformedLocationDiagnostic)
		}
		for _, leaked := range []string{"secret", "services/", "%zz"} {
			if strings.Contains(lastError, leaked) {
				t.Errorf("%s Location: last_error = %q holds %q", name, lastError, leaked)
			}
		}
	}
	for _, leaked := range []string{"secret", "services/", "%zz"} {
		if strings.Contains(logs.String(), leaked) {
			t.Errorf("log holds %q:\n%s", leaked, logs)
		}
	}
	if !logs.Logged(slog.LevelWarn, "delivery failed", "attempt=1") {
		t.Errorf("no warning of the failed delivery; log:\n%s", logs)
	}
}

func TestWorker_ExhaustsAfterMaxAttempts(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	// Server always returns 502.
	recv := newWebhookReceiver(t, answerEvery(http.StatusBadGateway))

	org := s.MustCreateOrg(t, ctx, "WorkerExhaustOrg")
	rule := mustCreateAlertRule(t, s, ctx, org.ID, "WorkerExhaustRule")

	cfg, _ := json.Marshal(map[string]string{"url": recv.URL})
	chanRow, _, err := notify.CreateChannel(s, ctx, org.ID, "WorkerExhaustChan", "webhook", json.RawMessage(cfg))
	if err != nil {
		t.Fatalf("CreateNotificationChannel: %v", err)
	}
	chanID := chanRow.ID

	if _, err := s.BindChannelToRule(ctx, rule.ID, chanID, org.ID); err != nil {
		t.Fatalf("BindChannelToRule: %v", err)
	}
	payload, _ := json.Marshal(map[string]string{"cve_id": "CVE-2025-9003"})
	if err := s.UpsertDelivery(ctx, org.ID, rule.ID, chanID, payload, 0); err != nil {
		t.Fatalf("UpsertDelivery: %v", err)
	}

	// Pre-seed attempt_count=3 so the next failure hits the MaxAttempts=4 limit.
	if _, err := s.DB().ExecContext(ctx,
		"UPDATE notification_deliveries SET attempt_count=3 WHERE channel_id=$1",
		chanID); err != nil {
		t.Fatalf("pre-seed attempt_count: %v", err)
	}

	w := newTestWorker(s, receiverClient(t, recv.URL), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         4,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 4,
	})
	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)
	assertLogged(t, logs, slog.LevelWarn, "delivery failed",
		"err="+strconv.Quote("webhook POST: unexpected status 502"), "attempt=4")

	// With attempt_count starting at 3, nextAttempt=4 >= MaxAttempts=4, so must be exhausted.
	var status string
	if err := s.DB().QueryRowContext(ctx,
		"SELECT status FROM notification_deliveries WHERE channel_id=$1",
		chanID).Scan(&status); err != nil {
		t.Fatalf("scan delivery row: %v", err)
	}
	if status != "failed" {
		t.Errorf("delivery status = %q, want %q", status, "failed")
	}
}

func TestWorker_ExhaustsIfChannelDeleted(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "WorkerDeletedChanOrg")
	rule := mustCreateAlertRule(t, s, ctx, org.ID, "WorkerDeletedChanRule")
	chanID, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "WorkerDeletedChanCh")

	if _, err := s.BindChannelToRule(ctx, rule.ID, chanID, org.ID); err != nil {
		t.Fatalf("BindChannelToRule: %v", err)
	}
	payload, _ := json.Marshal(map[string]string{"cve_id": "CVE-2025-9004"})
	if err := s.UpsertDelivery(ctx, org.ID, rule.ID, chanID, payload, 0); err != nil {
		t.Fatalf("UpsertDelivery: %v", err)
	}
	// Soft-delete the channel so GetNotificationChannelForDelivery returns nil.
	if err := s.SoftDeleteNotificationChannel(ctx, org.ID, chanID); err != nil {
		t.Fatalf("SoftDeleteNotificationChannel: %v", err)
	}

	w := newTestWorker(s, receiverClient(t), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         4,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 5,
	})
	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)

	var id uuid.UUID
	var status string
	if err := s.DB().QueryRowContext(ctx,
		"SELECT id, status FROM notification_deliveries WHERE channel_id=$1",
		chanID).Scan(&id, &status); err != nil {
		t.Fatalf("scan delivery row: %v", err)
	}
	if status != "failed" {
		t.Errorf("deleted-channel delivery status = %q, want %q", status, "failed")
	}
	// Deleting a channel that has deliveries queued is no fault of the worker's.
	assertLogged(t, logs, slog.LevelInfo, "delivery failed: its channel was deleted",
		"id="+id.String(), "channel_id="+chanID.String())
	if strings.Contains(logs.String(), " level="+slog.LevelError.String()+" ") {
		t.Errorf("worker logged an error for a deleted channel:\n%s", logs)
	}
}

// TestWorker_ChannelLookupErrorIsLogged makes the channel lookup itself fail, by renaming
// a column it selects, and checks that the worker logs the error with its cause, as the
// failed attempt that it is.
func TestWorker_ChannelLookupErrorIsLogged(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	chanID := queueDeliveryForStoredConfig(t, s, ctx, "WorkerLookupError", "webhook", `{"url":"https://example.com/hook"}`)
	if _, err := s.DB().ExecContext(ctx,
		"ALTER TABLE notification_channels RENAME COLUMN signing_secret_enc TO signing_secret_renamed"); err != nil {
		t.Fatalf("rename channel column: %v", err)
	}

	w := newTestWorker(s, receiverClient(t), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         4,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 5,
	})
	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)

	lastError, _ := scanDeliveryErrors(t, s, ctx, chanID)
	assertLogged(t, logs, slog.LevelWarn, "delivery failed", "type=unknown", "err="+strconv.Quote(lastError), "attempt=1")
	if !strings.Contains(logs.String(), "signing_secret_enc") {
		t.Errorf("log does not give the lookup's cause:\n%s", logs)
	}
}

func TestWorker_ExhaustsUnknownChannelType(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "WorkerUnknownTypeOrg")
	rule := mustCreateAlertRule(t, s, ctx, org.ID, "WorkerUnknownTypeRule")

	// Create a valid channel, then change the type to an unsupported value via raw SQL
	// (the DB CHECK constraint rejects unknown types at insert time).
	cfg, _ := json.Marshal(map[string]string{"url": "https://example.com"})
	chanRow, _, err := notify.CreateChannel(s, ctx, org.ID, "WorkerUnknownChan", "webhook", json.RawMessage(cfg))
	if err != nil {
		t.Fatalf("CreateNotificationChannel: %v", err)
	}
	chanID := chanRow.ID
	if _, err := s.DB().ExecContext(ctx,
		"ALTER TABLE notification_channels DROP CONSTRAINT IF EXISTS notification_channels_type_check"); err != nil {
		t.Fatalf("drop type check: %v", err)
	}
	if _, err := s.DB().ExecContext(ctx,
		"UPDATE notification_channels SET type = 'sms' WHERE id = $1", chanID); err != nil {
		t.Fatalf("update type to sms: %v", err)
	}

	if _, err := s.BindChannelToRule(ctx, rule.ID, chanID, org.ID); err != nil {
		t.Fatalf("BindChannelToRule: %v", err)
	}
	payload, _ := json.Marshal(map[string]string{"cve_id": "CVE-2025-9005"})
	if err := s.UpsertDelivery(ctx, org.ID, rule.ID, chanID, payload, 0); err != nil {
		t.Fatalf("UpsertDelivery: %v", err)
	}

	w := newTestWorker(s, receiverClient(t), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         4,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 4,
	})
	runClaimUntilAttempted(t, s, ctx, w)

	// Unknown channel type should be exhausted immediately.
	var status string
	var lastError *string
	if err := s.DB().QueryRowContext(ctx,
		"SELECT status, last_error FROM notification_deliveries WHERE channel_id=$1",
		chanID).Scan(&status, &lastError); err != nil {
		t.Fatalf("scan delivery row: %v", err)
	}
	if status != "failed" {
		t.Errorf("unknown-type delivery status = %q, want %q", status, "failed")
	}
	if lastError == nil || *lastError == "" {
		t.Error("expected last_error to contain unsupported channel type message")
	}
	// The message names only the channel's own type, so org members see it too.
	if _, forOrg := scanDeliveryErrors(t, s, ctx, chanID); forOrg != *lastError {
		t.Errorf("last_error_for_org = %q, want %q", forOrg, *lastError)
	}
}

func TestWorker_EmailChannel_InvalidSMTP(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "WorkerEmailOrg")
	rule := mustCreateAlertRule(t, s, ctx, org.ID, "WorkerEmailRule")

	// Create an email channel with recipients.
	emailCfg, _ := json.Marshal(map[string]any{
		"recipients": []string{"test@example.com"},
	})
	chanRow, _, err := notify.CreateChannel(s, ctx, org.ID, "WorkerEmailChan", "email", json.RawMessage(emailCfg))
	if err != nil {
		t.Fatalf("CreateNotificationChannel: %v", err)
	}
	chanID := chanRow.ID

	if _, err := s.BindChannelToRule(ctx, rule.ID, chanID, org.ID); err != nil {
		t.Fatalf("BindChannelToRule: %v", err)
	}

	// UpsertDelivery wraps the payload in jsonb_build_array, so pass a single snapshot object.
	payload, _ := json.Marshal(map[string]any{
		"cve_id":              "CVE-2025-9010",
		"severity":            "HIGH",
		"cvss_v3_score":       8.1,
		"description_primary": "Test vulnerability",
		"exploit_available":   false,
		"in_cisa_kev":         false,
	})
	if err := s.UpsertDelivery(ctx, org.ID, rule.ID, chanID, payload, 0); err != nil {
		t.Fatalf("UpsertDelivery: %v", err)
	}

	// Use an SMTP port nothing listens on — delivery should retry (not exhaust).
	port := closedPort(t)
	portNum, err := strconv.Atoi(port)
	if err != nil {
		t.Fatalf("closed port %q: %v", port, err)
	}
	w := notify.NewWorker(s.Store, receiverClient(t), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         3,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 4,
	}, notify.FixedSMTP(notify.SmtpConfig{
		Host: "127.0.0.1",
		Port: portNum,
		From: "test@example.com",
	}), "https://cvert.example.com", notify.SecretKeys)
	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)
	lastError, _ := scanDeliveryErrors(t, s, ctx, chanID)
	assertLogged(t, logs, slog.LevelWarn, "delivery failed", "type=email", "err="+strconv.Quote(lastError), "attempt=1")
	if !strings.Contains(lastError, "dial tcp 127.0.0.1:"+port+":") {
		t.Errorf("last_error = %q, want a failed dial to the SMTP address 127.0.0.1:%s", lastError, port)
	}

	// Connection failure is transient — should be retried (pending with attempt_count=1).
	var status string
	var attemptCount int32
	if err := s.DB().QueryRowContext(ctx,
		"SELECT status, attempt_count FROM notification_deliveries WHERE channel_id=$1",
		chanID).Scan(&status, &attemptCount); err != nil {
		t.Fatalf("scan delivery row: %v", err)
	}
	if status != "pending" {
		t.Errorf("email delivery status = %q, want %q (retry on SMTP failure)", status, "pending")
	}
	if attemptCount != 1 {
		t.Errorf("attempt_count = %d, want 1", attemptCount)
	}
}

// TestWorker_EmailUsesCurrentSMTP changes the mail server after the worker is built: the
// next email must go to the changed one.
func TestWorker_EmailUsesCurrentSMTP(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	chanID := queueDeliveryForStoredConfig(t, s, ctx, "CurrentSMTP", "email", `{"recipients":["test@example.com"]}`)

	port := closedPort(t)
	portNum, err := strconv.Atoi(port)
	if err != nil {
		t.Fatalf("closed port %q: %v", port, err)
	}
	var current atomic.Pointer[notify.SmtpConfig]
	current.Store(&notify.SmtpConfig{Host: "startup-smtp.invalid", Port: 25, From: "test@example.com"})
	w := notify.NewWorker(s.Store, receiverClient(t), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         3,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 4,
	}, func() notify.SmtpConfig { return *current.Load() }, "https://cvert.example.com", notify.SecretKeys)
	current.Store(&notify.SmtpConfig{Host: "127.0.0.1", Port: portNum, From: "test@example.com"})

	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)
	lastError, _ := scanDeliveryErrors(t, s, ctx, chanID)
	assertLogged(t, logs, slog.LevelWarn, "delivery failed", "type=email", "err="+strconv.Quote(lastError), "attempt=1")
	if !strings.Contains(lastError, "dial tcp 127.0.0.1:"+port+":") {
		t.Errorf("last_error = %q, want a failed dial to the current SMTP address 127.0.0.1:%s", lastError, port)
	}
}

// queueDeliveryForStoredConfig stores a channel with config exactly as given (no API
// validation, as for a row written before validation existed), binds it to a new
// rule, and queues one alert delivery to it. It returns the channel ID.
func queueDeliveryForStoredConfig(t *testing.T, s *testutil.TestDB, ctx context.Context, name, chanType, config string) uuid.UUID {
	t.Helper()
	org := s.MustCreateOrg(t, ctx, name+"Org")
	rule := mustCreateAlertRule(t, s, ctx, org.ID, name+"Rule")
	chanRow, _, err := notify.CreateChannel(s, ctx, org.ID, name+"Chan", chanType, json.RawMessage(config))
	if err != nil {
		t.Fatalf("CreateNotificationChannel: %v", err)
	}
	if _, err := s.BindChannelToRule(ctx, rule.ID, chanRow.ID, org.ID); err != nil {
		t.Fatalf("BindChannelToRule: %v", err)
	}
	payload := json.RawMessage(`{"cve_id":"CVE-2025-9012","severity":"HIGH","description_primary":"Test vulnerability"}`)
	if err := s.UpsertDelivery(ctx, org.ID, rule.ID, chanRow.ID, payload, 0); err != nil {
		t.Fatalf("UpsertDelivery: %v", err)
	}
	return chanRow.ID
}

// assertConfigFailure checks that the channel's delivery failed permanently on its
// first attempt with a reason containing wantReason, shown to org members as well, and
// that the worker logged the reason.
func assertConfigFailure(t *testing.T, s *testutil.TestDB, ctx context.Context, logs *notify.LogCapture, chanID uuid.UUID, wantReason string) {
	t.Helper()
	var status string
	if err := s.DB().QueryRowContext(ctx,
		"SELECT status FROM notification_deliveries WHERE channel_id=$1",
		chanID).Scan(&status); err != nil {
		t.Fatalf("scan delivery row: %v", err)
	}
	if status != "failed" {
		t.Errorf("delivery status = %q, want %q (config errors are permanent)", status, "failed")
	}
	lastError, lastErrorForOrg := scanDeliveryErrors(t, s, ctx, chanID)
	if !strings.Contains(lastError, wantReason) {
		t.Errorf("last_error = %q, want it to contain %q", lastError, wantReason)
	}
	// A config error describes the org's own channel, so org members see it too.
	if lastErrorForOrg != lastError {
		t.Errorf("last_error_for_org = %q, want %q", lastErrorForOrg, lastError)
	}
	assertLogged(t, logs, slog.LevelWarn, "permanent delivery failure", "err="+strconv.Quote(lastError))
}

// TestWorker_EmailConfigCaseVariantFailsPermanently covers a stored email config whose
// recipients key differs only in case: delivery refuses it instead of sending to it.
func TestWorker_EmailConfigCaseVariantFailsPermanently(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	// A local listener stands in for the SMTP server and counts connection attempts.
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close() //nolint:errcheck
	var smtpConns atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			smtpConns.Add(1)
			conn.Close() //nolint:errcheck,gosec // G104: test listener only counts connections
		}
	}()

	chanID := queueDeliveryForStoredConfig(t, s, ctx, "WorkerEmailCaseVariant", "email",
		`{"Recipients":["a@example.com"]}`)

	w := notify.NewWorker(s.Store, receiverClient(t), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         3,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 4,
	}, notify.FixedSMTP(notify.SmtpConfig{
		Host: "127.0.0.1",
		Port: ln.Addr().(*net.TCPAddr).Port,
		From: "test@example.com",
	}), "https://cvert.example.com", notify.SecretKeys)
	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)

	if n := smtpConns.Load(); n != 0 {
		t.Errorf("SMTP connections = %d, want 0", n)
	}
	assertConfigFailure(t, s, ctx, logs, chanID, "parse email config")
}

// TestWorker_WebhookHeaderNotStringFailsPermanently covers a stored webhook config with a
// custom header value that is not a string: delivery refuses it instead of sending the
// header empty.
func TestWorker_WebhookHeaderNotStringFailsPermanently(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	recv := newWebhookReceiver(t, nil)

	chanID := queueDeliveryForStoredConfig(t, s, ctx, "WorkerWebhookHeaderType", "webhook",
		`{"url":"`+recv.URL+`","custom_headers":{"X-A":1}}`)

	w := newTestWorker(s, receiverClient(t, recv.URL), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         3,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 4,
	})
	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)

	if n := len(recv.received()); n != 0 {
		t.Errorf("webhook calls = %d, want 0", n)
	}
	assertConfigFailure(t, s, ctx, logs, chanID, "parse webhook config")
}

// TestWorker_WebhookBlankURLFailsPermanently covers a stored webhook config whose url is
// blank: delivery fails at once instead of retrying a request that cannot be built.
func TestWorker_WebhookBlankURLFailsPermanently(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	chanID := queueDeliveryForStoredConfig(t, s, ctx, "WorkerWebhookBlankURL", "webhook", `{"url":"  "}`)

	w := newTestWorker(s, receiverClient(t), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         3,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 4,
	})
	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)

	assertConfigFailure(t, s, ctx, logs, chanID, "webhook config must include a non-empty url")
}

// TestWorker_WebhookReservedHeaderFailsPermanently covers a stored webhook config that
// sets a header delivery computes itself: delivery refuses it and sends nothing.
func TestWorker_WebhookReservedHeaderFailsPermanently(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	recv := newWebhookReceiver(t, nil)

	chanID := queueDeliveryForStoredConfig(t, s, ctx, "WorkerWebhookReservedHeader", "webhook",
		`{"url":"`+recv.URL+`","custom_headers":{"X-CVErt-Timestamp":"0"}}`)

	w := newTestWorker(s, receiverClient(t, recv.URL), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         3,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 4,
	})
	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)

	if n := len(recv.received()); n != 0 {
		t.Errorf("webhook calls = %d, want 0", n)
	}
	assertConfigFailure(t, s, ctx, logs, chanID, "custom_headers cannot set X-Cvert-Timestamp")
}

// TestWorker_EmailRecipientInvalidFailsPermanently covers a stored email config whose
// recipient is not an RFC 5322 address: delivery refuses it without an SMTP connection.
func TestWorker_EmailRecipientInvalidFailsPermanently(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close() //nolint:errcheck
	var smtpConns atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			smtpConns.Add(1)
			conn.Close() //nolint:errcheck,gosec // G104: test listener only counts connections
		}
	}()

	chanID := queueDeliveryForStoredConfig(t, s, ctx, "WorkerEmailRecipientInvalid", "email",
		`{"recipients":["not-an-email"]}`)

	w := notify.NewWorker(s.Store, receiverClient(t), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         3,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 4,
	}, notify.FixedSMTP(notify.SmtpConfig{
		Host: "127.0.0.1",
		Port: ln.Addr().(*net.TCPAddr).Port,
		From: "test@example.com",
	}), "https://cvert.example.com", notify.SecretKeys)
	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)

	if n := smtpConns.Load(); n != 0 {
		t.Errorf("SMTP connections = %d, want 0", n)
	}
	assertConfigFailure(t, s, ctx, logs, chanID, "invalid email recipient")
	// Org viewers read last_error_for_org, and audit masking hides a recipient
	// without '@', so neither error may name the stored recipient.
	lastError, lastErrorForOrg := scanDeliveryErrors(t, s, ctx, chanID)
	for _, recorded := range []string{lastError, lastErrorForOrg} {
		if strings.Contains(recorded, "not-an-email") {
			t.Errorf("delivery error %q names the stored recipient", recorded)
		}
	}
}

// TestWorker_RetentionSchedule verifies that scheduleRetention enqueues a
// retention_cleanup job when none is pending, and skips when one already exists.
func TestWorker_RetentionSchedule(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	// With RetentionEnabled=false, no job should be enqueued.
	wDisabled := newTestWorker(s, receiverClient(t), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         3,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 4,
		RetentionEnabled:    false,
	})
	disabledLogs := notify.CaptureLog(wDisabled)
	wDisabled.RunRetentionScheduleOnce(ctx)

	var count int
	if err := s.DB().QueryRowContext(ctx,
		"SELECT COUNT(*) FROM job_queue WHERE queue = 'retention_cleanup'",
	).Scan(&count); err != nil {
		t.Fatalf("count jobs: %v", err)
	}
	if count != 0 {
		t.Errorf("RetentionEnabled=false: job count = %d, want 0", count)
	}
	if out := disabledLogs.String(); out != "" {
		t.Errorf("RetentionEnabled=false: worker logged:\n%s", out)
	}

	// With RetentionEnabled=true, a job should be enqueued.
	wEnabled := newTestWorker(s, receiverClient(t), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         3,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 4,
		RetentionEnabled:    true,
	})
	enabledLogs := notify.CaptureLog(wEnabled)
	wEnabled.RunRetentionScheduleOnce(ctx)

	if err := s.DB().QueryRowContext(ctx,
		"SELECT COUNT(*) FROM job_queue WHERE queue = 'retention_cleanup'",
	).Scan(&count); err != nil {
		t.Fatalf("count jobs after schedule: %v", err)
	}
	if count != 1 {
		t.Errorf("first schedule: job count = %d, want 1", count)
	}

	// Second call should NOT enqueue a duplicate (pending job exists).
	wEnabled.RunRetentionScheduleOnce(ctx)

	if err := s.DB().QueryRowContext(ctx,
		"SELECT COUNT(*) FROM job_queue WHERE queue = 'retention_cleanup'",
	).Scan(&count); err != nil {
		t.Fatalf("count jobs after second schedule: %v", err)
	}
	if count != 1 {
		t.Errorf("second schedule: job count = %d, want 1 (no duplicate)", count)
	}
	if n := strings.Count(enabledLogs.String(), "enqueued retention cleanup job"); n != 1 {
		t.Errorf("worker logged %d enqueued jobs, want 1; log:\n%s", n, enabledLogs)
	}
}

// TestWorker_StartChecksRetention covers a process that restarts more often than the
// cleanup runs: Start must check for a due cleanup without waiting for a tick.
func TestWorker_StartChecksRetention(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	w := newTestWorker(s, receiverClient(t), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         3,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 4,
		RetentionEnabled:    true,
	})
	logs := notify.CaptureLog(w)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.Start(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()

	deadline := time.Now().Add(30 * time.Second)
	for {
		has, err := s.HasPendingOrRunningJob(context.Background(), retention.JobLockKey)
		if err != nil {
			t.Fatalf("HasPendingOrRunningJob: %v", err)
		}
		if has {
			cancel()
			<-done
			assertLogged(t, logs, slog.LevelInfo, "enqueued retention cleanup job")
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("no retention job enqueued after Start")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestWorker_BackoffSeconds_ReflectedInSendAfter(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	// Server always returns 500 → triggers retry with backoff.
	recv := newWebhookReceiver(t, answerEvery(http.StatusInternalServerError))

	org := s.MustCreateOrg(t, ctx, "WorkerBackoffOrg")
	rule := mustCreateAlertRule(t, s, ctx, org.ID, "WorkerBackoffRule")

	cfg, _ := json.Marshal(map[string]string{"url": recv.URL})
	chanRow, _, err := notify.CreateChannel(s, ctx, org.ID, "WorkerBackoffChan", "webhook", json.RawMessage(cfg))
	if err != nil {
		t.Fatalf("CreateNotificationChannel: %v", err)
	}
	chanID := chanRow.ID

	if _, err := s.BindChannelToRule(ctx, rule.ID, chanID, org.ID); err != nil {
		t.Fatalf("BindChannelToRule: %v", err)
	}
	payload, _ := json.Marshal(map[string]string{"cve_id": "CVE-2025-BACKOFF"})
	if err := s.UpsertDelivery(ctx, org.ID, rule.ID, chanID, payload, 0); err != nil {
		t.Fatalf("UpsertDelivery: %v", err)
	}

	w := newTestWorker(s, receiverClient(t, recv.URL), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         5,
		BackoffBaseSeconds:  10,
		MaxConcurrentPerOrg: 4,
	})
	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)
	assertLogged(t, logs, slog.LevelWarn, "delivery failed",
		"err="+strconv.Quote("webhook POST: unexpected status 500"), "attempt=1")

	// After first failure (attempt=1), backoff = 10 * 2^0 * [0.5,1.5) = [5,15) seconds.
	// The retry sets send_after and updated_at from one now(), so their difference is the backoff.
	var backoffSeconds float64
	if err := s.DB().QueryRowContext(ctx,
		"SELECT EXTRACT(EPOCH FROM send_after - updated_at) FROM notification_deliveries WHERE channel_id=$1",
		chanID).Scan(&backoffSeconds); err != nil {
		t.Fatalf("scan backoff: %v", err)
	}

	if backoffSeconds < 5 || backoffSeconds >= 15 {
		t.Errorf("backoff = %.3fs, want within [5s, 15s)", backoffSeconds)
	}
}

// deliverRateLimited queues a json webhook delivery to a receiver that answers 429 with
// the given Retry-After, runs one attempt with a 1s backoff base, and returns the
// channel ID and what the worker logged.
func deliverRateLimited(t *testing.T, s *testutil.TestDB, ctx context.Context, name, retryAfter string) (uuid.UUID, *notify.LogCapture) {
	t.Helper()
	recv := newWebhookReceiver(t, func(_ int, w http.ResponseWriter) {
		w.Header().Set("Retry-After", retryAfter)
		w.WriteHeader(http.StatusTooManyRequests)
	})

	chanID := queueDeliveryForStoredConfig(t, s, ctx, name, "webhook", `{"url":"`+recv.URL+`"}`)

	// Backoff for the first retry is 1s * [0.5, 1.5), far below any wait asked for.
	w := newTestWorker(s, receiverClient(t, recv.URL), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         5,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 4,
	})
	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)
	return chanID, logs
}

// TestWorker_RetryAfterSetsBackoff checks that a 429 answer's Retry-After, up to the
// one-hour limit, puts the retry no earlier than the receiver asked, when that is
// later than the backoff, and less than a quarter of the wait later.
func TestWorker_RetryAfterSetsBackoff(t *testing.T) {
	t.Parallel()
	for _, seconds := range []int{600, 3600} {
		t.Run(strconv.Itoa(seconds), func(t *testing.T) {
			t.Parallel()
			s := testutil.NewTestDB(t)
			ctx := context.Background()
			chanID, logs := deliverRateLimited(t, s, ctx, "WorkerRetryAfter"+strconv.Itoa(seconds), strconv.Itoa(seconds))
			assertLogged(t, logs, slog.LevelWarn, "delivery failed",
				"err="+strconv.Quote("webhook POST: unexpected status 429"), "attempt=1")

			// The retry sets send_after and updated_at from one now(), so their difference is the backoff.
			var status string
			var backoffSeconds float64
			if err := s.DB().QueryRowContext(ctx,
				"SELECT status, EXTRACT(EPOCH FROM send_after - updated_at) FROM notification_deliveries WHERE channel_id=$1",
				chanID).Scan(&status, &backoffSeconds); err != nil {
				t.Fatalf("scan backoff: %v", err)
			}
			if status != "pending" {
				t.Errorf("delivery status = %q, want pending", status)
			}
			if backoffSeconds < float64(seconds) || backoffSeconds >= float64(seconds+seconds/4) {
				t.Errorf("backoff = %.3fs, want within [%ds, %ds) from Retry-After and its jitter", backoffSeconds, seconds, seconds+seconds/4)
			}
		})
	}
}

// TestWorker_RetryAfterBeyondLimitFailsDelivery checks that a 429 asking for a wait
// longer than one hour fails the delivery at once, where replay and admin retry can
// reach it, with an error org members can read that names the wait.
func TestWorker_RetryAfterBeyondLimitFailsDelivery(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	chanID, logs := deliverRateLimited(t, s, ctx, "WorkerRetryAfterBeyondLimit", "7200")

	var status string
	var attemptCount int
	if err := s.DB().QueryRowContext(ctx,
		"SELECT status, attempt_count FROM notification_deliveries WHERE channel_id=$1",
		chanID).Scan(&status, &attemptCount); err != nil {
		t.Fatalf("scan delivery row: %v", err)
	}
	if status != "failed" || attemptCount != 1 {
		t.Errorf("delivery status = %q, attempt_count = %d, want failed after 1", status, attemptCount)
	}
	const want = "webhook POST: unexpected status 429; receiver asked to retry after 7200s, longer than the 1h limit"
	lastError, lastErrorForOrg := scanDeliveryErrors(t, s, ctx, chanID)
	if lastError != want || lastErrorForOrg != want {
		t.Errorf("last_error = %q, last_error_for_org = %q, want both %q", lastError, lastErrorForOrg, want)
	}
	assertLogged(t, logs, slog.LevelWarn, "permanent delivery failure", "err="+strconv.Quote(want))
}

func TestWorker_StuckReset(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "WorkerStuckOrg")
	rule := mustCreateAlertRule(t, s, ctx, org.ID, "WorkerStuckRule")
	chanID, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "WorkerStuckChan")

	if _, err := s.BindChannelToRule(ctx, rule.ID, chanID, org.ID); err != nil {
		t.Fatalf("BindChannelToRule: %v", err)
	}
	payload, _ := json.Marshal(map[string]string{"cve_id": "CVE-2025-STUCK"})
	if err := s.UpsertDelivery(ctx, org.ID, rule.ID, chanID, payload, 0); err != nil {
		t.Fatalf("UpsertDelivery: %v", err)
	}

	// Manually set the delivery to "processing" with an old updated_at.
	if _, err := s.DB().ExecContext(ctx,
		`UPDATE notification_deliveries SET status='processing', updated_at=NOW() - INTERVAL '10 minutes' WHERE channel_id=$1`,
		chanID); err != nil {
		t.Fatalf("set stuck state: %v", err)
	}

	w := newTestWorker(s, receiverClient(t), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         3,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 4,
		StuckThreshold:      2 * time.Minute,
	})
	w.RunStuckResetOnce(ctx)

	// The stuck delivery should be reset to "pending".
	var status string
	if err := s.DB().QueryRowContext(ctx,
		"SELECT status FROM notification_deliveries WHERE channel_id=$1",
		chanID).Scan(&status); err != nil {
		t.Fatalf("scan status: %v", err)
	}
	if status != "pending" {
		t.Errorf("stuck delivery status = %q, want %q", status, "pending")
	}
}

func TestWorker_Recovery_OrphanedEvents(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "WorkerRecoveryOrg")
	chanID, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "WorkerRecoveryChan")
	// An active rule bound to the channel, so the recovered fan-out has a recipient.
	rule := mustCreateActiveBoundRule(t, s, ctx, org.ID, "WorkerRecoveryRule", chanID)

	// An orphaned alert event: a fire whose own fan-out never ran, so its payload is
	// still owed, aged past recovery's bound.
	const cveID = "CVE-2025-ORPHAN"
	ingestCVE(t, s, ctx, cveID, "Analyzed", 9.8, false)
	eventID, payload := mustRecordFire(t, s, ctx, org.ID, rule.ID, cveID)
	ageAlertEvents(t, s, ctx, eventID)

	dispatcher := notify.NewDispatcher(s.Store, 0)
	w := newTestWorker(s, receiverClient(t), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         3,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 4,
	})
	w.SetDispatcher(dispatcher)
	w.RunRecoveryOnce(ctx)

	// Recovery should have called Fanout, creating a delivery row.
	var count int
	if err := s.DB().QueryRowContext(ctx,
		"SELECT COUNT(*) FROM notification_deliveries WHERE rule_id=$1 AND channel_id=$2",
		rule.ID, chanID).Scan(&count); err != nil {
		t.Fatalf("count deliveries: %v", err)
	}
	if count != 1 {
		t.Errorf("recovery delivery rows = %d, want 1", count)
	}
	// The delivery carries the payload stored at the fire, and recovery claimed it.
	assertBatchEntries(t, s, ctx, rule.ID, chanID, payload)
	if p := storedFanoutPayload(t, s, ctx, eventID); p != nil {
		t.Errorf("fanout_payload = %s after recovery, want null (claimed)", p)
	}
}

func TestWorker_Recovery_NilDispatcher_NoOp(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	// With nil dispatcher, runRecovery should return immediately (no panic).
	w := newTestWorker(s, receiverClient(t), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         3,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 4,
	})
	// SetDispatcher NOT called — dispatcher is nil.
	w.RunRecoveryOnce(ctx) // Should not panic.
}

func TestWorker_GracefulShutdown(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)

	w := newTestWorker(s, receiverClient(t), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         3,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 4,
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		w.Start(ctx)
		close(done)
	}()

	// Cancel immediately — Start should return promptly.
	cancel()
	select {
	case <-done:
		// Success: Start returned after context cancellation.
	case <-time.After(5 * time.Second):
		t.Fatal("Start did not return within 5s after context cancellation")
	}
}

func TestWorker_EmailDigestBranch(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	org := s.MustCreateOrg(t, ctx, "WorkerDigestOrg")

	// Create an email channel.
	emailCfg, _ := json.Marshal(map[string]any{
		"recipients": []string{"digest@example.com"},
	})
	chanRow, _, err := notify.CreateChannel(s, ctx, org.ID, "WorkerDigestChan", "email", json.RawMessage(emailCfg))
	if err != nil {
		t.Fatalf("CreateNotificationChannel: %v", err)
	}
	chanID := chanRow.ID

	// Create a scheduled report.
	report, err := s.CreateScheduledReport(ctx, org.ID, store.CreateScheduledReportParams{
		Name:          "WorkerDigestReport",
		ScheduledTime: "08:00:00",
		Timezone:      "UTC",
		NextRunAt:     time.Now().Add(24 * time.Hour),
		SendOnEmpty:   true,
		Status:        "active",
	})
	if err != nil {
		t.Fatalf("CreateScheduledReport: %v", err)
	}

	// Insert a digest delivery (simulates what executeDigestReport does).
	payload, _ := json.Marshal(map[string]any{
		"total_count": 1,
		"cves": []map[string]any{{
			"cve_id":              "CVE-2025-9020",
			"severity":            "CRITICAL",
			"cvss_v3_score":       9.8,
			"description_primary": "Test digest vulnerability",
			"exploit_available":   true,
			"in_cisa_kev":         false,
		}},
	})
	if err := s.InsertDigestDelivery(ctx, org.ID, report.ID, chanID, payload); err != nil {
		t.Fatalf("InsertDigestDelivery: %v", err)
	}

	// Use an SMTP port nothing listens on — delivery should retry (not crash on digest template).
	port := closedPort(t)
	portNum, err := strconv.Atoi(port)
	if err != nil {
		t.Fatalf("closed port %q: %v", port, err)
	}
	w := notify.NewWorker(s.Store, receiverClient(t), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         3,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 4,
	}, notify.FixedSMTP(notify.SmtpConfig{
		Host: "127.0.0.1",
		Port: portNum,
		From: "test@example.com",
	}), "https://cvert.example.com", notify.SecretKeys)
	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)
	lastError, _ := scanDeliveryErrors(t, s, ctx, chanID)
	assertLogged(t, logs, slog.LevelWarn, "delivery failed", "type=email", "err="+strconv.Quote(lastError), "attempt=1")
	if !strings.Contains(lastError, "dial tcp 127.0.0.1:"+port+":") {
		t.Errorf("last_error = %q, want a failed dial to the SMTP address 127.0.0.1:%s", lastError, port)
	}

	// Digest delivery should retry on SMTP failure (pending with attempt_count=1).
	var status string
	var attemptCount int32
	if err := s.DB().QueryRowContext(ctx,
		"SELECT status, attempt_count FROM notification_deliveries WHERE channel_id=$1 AND report_id=$2",
		chanID, report.ID).Scan(&status, &attemptCount); err != nil {
		t.Fatalf("scan digest delivery row: %v", err)
	}
	if status != "pending" {
		t.Errorf("digest delivery status = %q, want %q (retry on SMTP failure)", status, "pending")
	}
	if attemptCount != 1 {
		t.Errorf("attempt_count = %d, want 1", attemptCount)
	}
}

func TestWorker_DigestPipeline_EndToEnd(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	db := s.DB()

	const digestCVE = "CVE-2025-90001"
	org := s.MustCreateOrg(t, ctx, "DigestE2EOrg")

	// Create an email channel and bind it to a report.
	emailCfg, _ := json.Marshal(map[string]any{
		"recipients": []string{"digest-e2e@example.com"},
	})
	chanRow, _, err := notify.CreateChannel(s, ctx, org.ID, "DigestE2EChan", "email", json.RawMessage(emailCfg))
	if err != nil {
		t.Fatalf("CreateNotificationChannel: %v", err)
	}

	// Create a second channel to verify fan-out to multiple channels.
	emailCfg2, _ := json.Marshal(map[string]any{
		"recipients": []string{"digest-e2e-2@example.com"},
	})
	chanRow2, _, err := notify.CreateChannel(s, ctx, org.ID, "DigestE2EChan2", "email", json.RawMessage(emailCfg2))
	if err != nil {
		t.Fatalf("CreateNotificationChannel (2): %v", err)
	}

	// Report with next_run_at in the past so RunDueDigest claims it.
	report, err := s.CreateScheduledReport(ctx, org.ID, store.CreateScheduledReportParams{
		Name:          "DigestE2EReport",
		ScheduledTime: "10:00:00",
		Timezone:      "UTC",
		NextRunAt:     time.Now().Add(-1 * time.Hour),
		SendOnEmpty:   true,
		Status:        "active",
	})
	if err != nil {
		t.Fatalf("CreateScheduledReport: %v", err)
	}

	// Bind both channels to the report.
	if _, err := s.BindChannelToReport(ctx, org.ID, report.ID, chanRow.ID); err != nil {
		t.Fatalf("BindChannelToReport: %v", err)
	}
	if _, err := s.BindChannelToReport(ctx, org.ID, report.ID, chanRow2.ID); err != nil {
		t.Fatalf("BindChannelToReport (2): %v", err)
	}

	// A CVE modified after the report's created_at, so the digest's window holds it. Its
	// time is set from the report's, which the database clock gave: the merge stamps with
	// the test host's clock, which can run behind the container's.
	s.IngestCVEs(t, ctx, "nvd", []testutil.CVESpec{
		{ID: digestCVE, Status: "Analyzed", Severity: "critical", Description: "Digest E2E vuln", CVSSv3: new(9.8)},
	})
	s.SetModifiedCanonical(t, ctx, []string{digestCVE}, report.CreatedAt.Add(time.Millisecond))

	// Record the original next_run_at for comparison.
	originalNextRunAt := report.NextRunAt

	// Run the digest tick.
	w := newTestWorker(s, receiverClient(t), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         3,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 4,
	})
	w.RunDigestOnce(ctx)

	// Verify: delivery rows were created for both channels.
	var deliveryCount int
	if err := db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM notification_deliveries WHERE report_id=$1",
		report.ID).Scan(&deliveryCount); err != nil {
		t.Fatalf("count deliveries: %v", err)
	}
	if deliveryCount != 2 {
		t.Errorf("delivery count = %d, want 2 (one per channel)", deliveryCount)
	}

	// Verify: delivery payload contains the CVE snapshot.
	var payload json.RawMessage
	if err := db.QueryRowContext(ctx,
		"SELECT payload FROM notification_deliveries WHERE report_id=$1 LIMIT 1",
		report.ID).Scan(&payload); err != nil {
		t.Fatalf("scan payload: %v", err)
	}
	var digest struct {
		TotalCount int              `json:"total_count"`
		CVEs       []map[string]any `json:"cves"`
	}
	if err := json.Unmarshal(payload, &digest); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	snaps := digest.CVEs
	if len(snaps) == 0 {
		t.Fatal("payload contains no CVE snapshots")
	}
	if digest.TotalCount != len(snaps) {
		t.Errorf("payload total_count = %d, want %d (the CVEs it carries)", digest.TotalCount, len(snaps))
	}
	if id, _ := snaps[0]["cve_id"].(string); id != digestCVE {
		t.Errorf("payload cve_id = %q, want %q", id, digestCVE)
	}

	// Verify: next_run_at was advanced (should be ~1 day after the original).
	var newNextRunAt time.Time
	var lastRunAt time.Time
	if err := db.QueryRowContext(ctx,
		"SELECT next_run_at, last_run_at FROM scheduled_reports WHERE id=$1",
		report.ID).Scan(&newNextRunAt, &lastRunAt); err != nil {
		t.Fatalf("scan report state: %v", err)
	}
	if !newNextRunAt.After(originalNextRunAt) {
		t.Errorf("next_run_at %v should be after original %v", newNextRunAt, originalNextRunAt)
	}
	if lastRunAt.IsZero() {
		t.Error("last_run_at should be set after digest execution")
	}
}

// newBoundReport creates an active report with p's schedule and send_on_empty, bound to
// a channel of its own.
func newBoundReport(t *testing.T, ctx context.Context, s *testutil.TestDB, orgID uuid.UUID, p store.CreateScheduledReportParams) *store.ScheduledReportRow {
	t.Helper()
	p.Status = "active"
	report, err := s.CreateScheduledReport(ctx, orgID, p)
	if err != nil {
		t.Fatalf("CreateScheduledReport: %v", err)
	}
	chanID, _ := mustCreateNotificationChannel(t, s, ctx, orgID, p.Name+"Chan")
	if _, err := s.BindChannelToReport(ctx, orgID, report.ID, chanID); err != nil {
		t.Fatalf("BindChannelToReport: %v", err)
	}
	return report
}

// weeklySchedule sets p to run weekly at the UTC weekday and time of slot, next at slot.
func weeklySchedule(p store.CreateScheduledReportParams, slot time.Time) store.CreateScheduledReportParams {
	slot = slot.UTC()
	p.Frequency = sql.NullString{String: notify.DigestWeekly, Valid: true}
	p.Weekday = sql.NullString{String: strings.ToLower(slot.Weekday().String()), Valid: true}
	p.ScheduledTime = slot.Format("15:04:05")
	p.Timezone = "UTC"
	p.NextRunAt = slot
	return p
}

var digestWorkerConfig = notify.WorkerConfig{
	ClaimBatchSize:      10,
	MaxAttempts:         3,
	BackoffBaseSeconds:  1,
	MaxConcurrentPerOrg: 4,
}

// TestWorker_Digest_Weekly runs a due weekly report with nothing to report: it sends one
// digest and is next due a week after the slot it ran.
func TestWorker_Digest_Weekly(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "DigestWeeklyOrg")

	slot := time.Now().Add(-time.Hour).Truncate(time.Second)
	report := newBoundReport(t, ctx, s, org.ID, weeklySchedule(store.CreateScheduledReportParams{
		Name: "DigestWeekly", SendOnEmpty: true,
	}, slot))

	w := newTestWorker(s, receiverClient(t), digestWorkerConfig)
	w.RunDigestOnce(ctx)
	w.RunDigestOnce(ctx) // the report is no longer due

	var deliveries int
	var payload []byte
	if err := s.DB().QueryRowContext(ctx,
		`SELECT count(*), min(payload::text) FROM notification_deliveries WHERE report_id = $1`, report.ID).Scan(&deliveries, &payload); err != nil {
		t.Fatalf("read deliveries: %v", err)
	}
	if deliveries != 1 {
		t.Errorf("digest deliveries = %d, want 1", deliveries)
	}
	if want := `{"cves": [], "scope": "all", "frequency": "weekly", "total_count": 0, "deleted_watchlists": 0}`; string(payload) != want {
		t.Errorf("payload = %s, want %s", payload, want)
	}
	got, err := s.GetScheduledReport(ctx, org.ID, report.ID)
	if err != nil || got == nil {
		t.Fatalf("GetScheduledReport = %v, %v", got, err)
	}
	if want := slot.AddDate(0, 0, 7); !got.NextRunAt.Equal(want) {
		t.Errorf("next_run_at = %v, want %v", got.NextRunAt, want)
	}
}

// TestWorker_Digest_WeeklyCatchUp runs a weekly report after three weeks without a
// worker: one digest covers everything since the last run, and the next run is ahead.
func TestWorker_Digest_WeeklyCatchUp(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "DigestCatchUpOrg")

	const day = 24 * time.Hour
	lastRun := time.Now().Add(-time.Hour).Truncate(time.Second).Add(-21 * day)
	report := newBoundReport(t, ctx, s, org.ID, weeklySchedule(store.CreateScheduledReportParams{
		Name: "DigestCatchUp",
	}, lastRun.Add(7*day)))
	if _, err := s.DB().ExecContext(ctx, `UPDATE scheduled_reports SET last_run_at = $2 WHERE id = $1`, report.ID, lastRun); err != nil {
		t.Fatalf("set last_run_at: %v", err)
	}
	for id, modified := range map[string]time.Time{
		"CVE-2026-1001": lastRun.Add(-day),
		"CVE-2026-1002": lastRun.Add(day),
		"CVE-2026-1003": lastRun.Add(10 * day),
		"CVE-2026-1004": lastRun.Add(20 * day),
	} {
		s.SeedTestCVE(t, id, "high", &testutil.SeedCVEOpts{DateModifiedCanonical: &modified})
	}

	w := newTestWorker(s, receiverClient(t), digestWorkerConfig)
	w.RunDigestOnce(ctx)
	w.RunDigestOnce(ctx)

	if n := len(digestPayloads(t, ctx, s.DB(), report.ID)); n != 1 {
		t.Errorf("digest deliveries = %d, want 1 for all the missed runs", n)
	}
	want := map[string]int{"CVE-2026-1002": 1, "CVE-2026-1003": 1, "CVE-2026-1004": 1}
	if got := digestCVECounts(t, ctx, s.DB(), report.ID); !maps.Equal(got, want) {
		t.Errorf("digests per CVE = %v, want %v", got, want)
	}
	got, err := s.GetScheduledReport(ctx, org.ID, report.ID)
	if err != nil || got == nil {
		t.Fatalf("GetScheduledReport = %v, %v", got, err)
	}
	if want := lastRun.Add(28 * day); !got.NextRunAt.Equal(want) {
		t.Errorf("next_run_at = %v, want the next slot %v", got.NextRunAt, want)
	}
}

// TestWorker_Digest_FrequencyChange changes a report from daily to weekly and back
// between runs. Each digest covers the time since the last one whatever the frequency,
// so every CVE is in exactly one digest.
func TestWorker_Digest_FrequencyChange(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	org := s.MustCreateOrg(t, ctx, "DigestFrequencyOrg")

	due := time.Now().Add(-time.Hour).Truncate(time.Second)
	report := newBoundReport(t, ctx, s, org.ID, store.CreateScheduledReportParams{
		Name: "DigestFrequency", ScheduledTime: "10:00:00", Timezone: "UTC", NextRunAt: due,
	})
	weekday := sql.NullString{String: strings.ToLower(due.UTC().Weekday().String()), Valid: true}
	w := newTestWorker(s, receiverClient(t), digestWorkerConfig)

	want := map[string]int{}
	for i, step := range []struct {
		frequency string
		weekday   sql.NullString
	}{
		{notify.DigestDaily, sql.NullString{}},
		{notify.DigestWeekly, weekday},
		{notify.DigestDaily, sql.NullString{}},
	} {
		if _, _, err := s.UpdateScheduledReport(ctx, org.ID, report.ID, func(r *store.ScheduledReportRow) error {
			r.Frequency, r.Weekday, r.NextRunAt = step.frequency, step.weekday, due
			return nil
		}); err != nil {
			t.Fatalf("make the report %s: %v", step.frequency, err)
		}
		// Stamped by the database's clock, as the report's creation is.
		var now time.Time
		if err := s.DB().QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			t.Fatalf("read the database clock: %v", err)
		}
		id := fmt.Sprintf("CVE-2026-200%d", i)
		s.SeedTestCVE(t, id, "high", &testutil.SeedCVEOpts{DateModifiedCanonical: &now})
		want[id] = 1
		w.RunDigestOnce(ctx)

		payloads := digestPayloads(t, ctx, s.DB(), report.ID)
		if len(payloads) != i+1 {
			t.Fatalf("after the %s run %d: %d digests, want %d", step.frequency, i, len(payloads), i+1)
		}
	}
	if got := digestCVECounts(t, ctx, s.DB(), report.ID); !maps.Equal(got, want) {
		t.Errorf("digests per CVE = %v, want %v", got, want)
	}
}

// TestWorker_Digest_IncludesCVECommittedAfterQuery covers a CVE whose
// date_modified_canonical is earlier than the last_run_at a digest run records,
// but which became visible only after that run's CVE query: a merge whose clock
// lags the digest worker's, or whose transaction commits while the run is in
// progress. The CVE must appear in a later digest.
func TestWorker_Digest_IncludesCVECommittedAfterQuery(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	db := s.DB()

	org := s.MustCreateOrg(t, ctx, "DigestLateCommitOrg")
	emailCfg, _ := json.Marshal(map[string]any{
		"recipients": []string{"late-commit@example.com"},
	})
	chanRow, _, err := notify.CreateChannel(s, ctx, org.ID, "DigestLateCommitChan", "email", json.RawMessage(emailCfg))
	if err != nil {
		t.Fatalf("CreateNotificationChannel: %v", err)
	}
	report, err := s.CreateScheduledReport(ctx, org.ID, store.CreateScheduledReportParams{
		Name:          "DigestLateCommitReport",
		ScheduledTime: "10:00:00",
		Timezone:      "UTC",
		NextRunAt:     time.Now().Add(-1 * time.Hour),
		SendOnEmpty:   true,
		Status:        "active",
	})
	if err != nil {
		t.Fatalf("CreateScheduledReport: %v", err)
	}
	if _, err := s.BindChannelToReport(ctx, org.ID, report.ID, chanRow.ID); err != nil {
		t.Fatalf("BindChannelToReport: %v", err)
	}
	// Backdate created_at so the first run's window certainly contains the
	// timestamp given to the late CVE below.
	if _, err := db.ExecContext(ctx,
		"UPDATE scheduled_reports SET created_at = now() - interval '1 hour' WHERE id = $1",
		report.ID); err != nil {
		t.Fatalf("backdate created_at: %v", err)
	}

	w := newTestWorker(s, receiverClient(t), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         3,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 4,
	})

	// First run: the corpus is empty, so the digest is empty.
	w.RunDigestOnce(ctx)

	var lastRunAt time.Time
	if err := db.QueryRowContext(ctx,
		"SELECT last_run_at FROM scheduled_reports WHERE id = $1", report.ID).Scan(&lastRunAt); err != nil {
		t.Fatalf("scan last_run_at: %v", err)
	}

	// The CVE is committed after the first run, stamped 1ms before the
	// last_run_at that run recorded.
	stamp := lastRunAt.Add(-time.Millisecond)
	cvss := 9.8
	s.SeedTestCVE(t, "CVE-2025-DIGEST-LATE", "critical", &testutil.SeedCVEOpts{
		CvssV3Score:           &cvss,
		DateModifiedCanonical: &stamp,
	})

	// Second run.
	if _, err := db.ExecContext(ctx,
		"UPDATE scheduled_reports SET next_run_at = now() - interval '1 minute' WHERE id = $1",
		report.ID); err != nil {
		t.Fatalf("make report due again: %v", err)
	}
	w.RunDigestOnce(ctx)

	counts := digestCVECounts(t, ctx, db, report.ID)
	if counts["CVE-2025-DIGEST-LATE"] != 1 {
		t.Errorf("CVE-2025-DIGEST-LATE appeared in %d digests, want 1 (all CVE counts: %v)",
			counts["CVE-2025-DIGEST-LATE"], counts)
	}
}

// TestWorker_Digest_RescanWindowSkipsSentVersions covers CVEs a digest sent whose
// date_modified_canonical lies within the re-scan window the next digest scans
// again. A version already sent must not repeat; a CVE modified again since must.
func TestWorker_Digest_RescanWindowSkipsSentVersions(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	db := s.DB()

	org := s.MustCreateOrg(t, ctx, "DigestRescanOrg")
	emailCfg, _ := json.Marshal(map[string]any{
		"recipients": []string{"rescan@example.com"},
	})
	chanRow, _, err := notify.CreateChannel(s, ctx, org.ID, "DigestRescanChan", "email", json.RawMessage(emailCfg))
	if err != nil {
		t.Fatalf("CreateNotificationChannel: %v", err)
	}
	report, err := s.CreateScheduledReport(ctx, org.ID, store.CreateScheduledReportParams{
		Name:          "DigestRescanReport",
		ScheduledTime: "10:00:00",
		Timezone:      "UTC",
		NextRunAt:     time.Now().Add(-1 * time.Hour),
		SendOnEmpty:   true,
		Status:        "active",
	})
	if err != nil {
		t.Fatalf("CreateScheduledReport: %v", err)
	}
	if _, err := s.BindChannelToReport(ctx, org.ID, report.ID, chanRow.ID); err != nil {
		t.Fatalf("BindChannelToReport: %v", err)
	}

	// Both CVEs are stamped just after report creation, so the first run sends them
	// and their stamps lie within the window the second run scans again.
	stamp := report.CreatedAt.Add(time.Millisecond)
	s.SeedTestCVE(t, "CVE-2025-RESCAN-SAME", "high", &testutil.SeedCVEOpts{DateModifiedCanonical: &stamp})
	s.SeedTestCVE(t, "CVE-2025-RESCAN-CHANGED", "high", &testutil.SeedCVEOpts{DateModifiedCanonical: &stamp})

	w := newTestWorker(s, receiverClient(t), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         3,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 4,
	})
	w.RunDigestOnce(ctx)

	// A material change to one CVE after the first run.
	if _, err := db.ExecContext(ctx,
		"UPDATE cves SET date_modified_canonical = date_modified_canonical + interval '1 millisecond' WHERE cve_id = $1",
		"CVE-2025-RESCAN-CHANGED"); err != nil {
		t.Fatalf("modify CVE-2025-RESCAN-CHANGED: %v", err)
	}
	if _, err := db.ExecContext(ctx,
		"UPDATE scheduled_reports SET next_run_at = now() - interval '1 minute' WHERE id = $1",
		report.ID); err != nil {
		t.Fatalf("make report due again: %v", err)
	}
	w.RunDigestOnce(ctx)

	counts := digestCVECounts(t, ctx, db, report.ID)
	if counts["CVE-2025-RESCAN-SAME"] != 1 {
		t.Errorf("CVE-2025-RESCAN-SAME appeared in %d digests, want 1 (all CVE counts: %v)",
			counts["CVE-2025-RESCAN-SAME"], counts)
	}
	if counts["CVE-2025-RESCAN-CHANGED"] != 2 {
		t.Errorf("CVE-2025-RESCAN-CHANGED appeared in %d digests, want 2 (all CVE counts: %v)",
			counts["CVE-2025-RESCAN-CHANGED"], counts)
	}
}

// TestWorker_Digest_MoreCVEsThanQueryLimit covers a digest window holding more
// matching CVEs than one digest query returns, as after an NVD enrichment burst.
// 500 high-severity CVEs fill the digest, so the low-severity CVE stamped in the
// same window is not in it. The payload must report the true total of 501 so
// renderers and webhook consumers can tell the digest is incomplete.
func TestWorker_Digest_MoreCVEsThanQueryLimit(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	db := s.DB()

	org := s.MustCreateOrg(t, ctx, "DigestOverflowOrg")
	emailCfg, _ := json.Marshal(map[string]any{
		"recipients": []string{"overflow@example.com"},
	})
	chanRow, _, err := notify.CreateChannel(s, ctx, org.ID, "DigestOverflowChan", "email", json.RawMessage(emailCfg))
	if err != nil {
		t.Fatalf("CreateNotificationChannel: %v", err)
	}
	report, err := s.CreateScheduledReport(ctx, org.ID, store.CreateScheduledReportParams{
		Name:          "DigestOverflowReport",
		ScheduledTime: "10:00:00",
		Timezone:      "UTC",
		NextRunAt:     time.Now().Add(-1 * time.Hour),
		SendOnEmpty:   true,
		Status:        "active",
	})
	if err != nil {
		t.Fatalf("CreateScheduledReport: %v", err)
	}
	if _, err := s.BindChannelToReport(ctx, org.ID, report.ID, chanRow.ID); err != nil {
		t.Fatalf("BindChannelToReport: %v", err)
	}

	stamp := report.CreatedAt.Add(time.Millisecond)
	for i := range 500 {
		s.SeedTestCVE(t, fmt.Sprintf("CVE-2025-OVERFLOW-%04d", i), "high", &testutil.SeedCVEOpts{DateModifiedCanonical: &stamp})
	}
	s.SeedTestCVE(t, "CVE-2025-OVERFLOW-LOW", "low", &testutil.SeedCVEOpts{DateModifiedCanonical: &stamp})

	w := newTestWorker(s, receiverClient(t), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         3,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 4,
	})
	w.RunDigestOnce(ctx)

	payloads := digestPayloads(t, ctx, db, report.ID)
	if len(payloads) != 1 {
		t.Fatalf("got %d digest deliveries, want 1", len(payloads))
	}
	p := payloads[0]
	if p.TotalCount != 501 {
		t.Errorf("payload total_count = %d, want 501", p.TotalCount)
	}
	if len(p.CVEs) != 500 {
		t.Errorf("payload carries %d CVEs, want 500", len(p.CVEs))
	}
	for _, c := range p.CVEs {
		if c.CVEID == "CVE-2025-OVERFLOW-LOW" {
			t.Error("payload carries CVE-2025-OVERFLOW-LOW, want the 500 high-severity CVEs ahead of it")
		}
	}
}

// digestPayloadJSON is the JSON shape of a digest delivery payload.
type digestPayloadJSON struct {
	TotalCount int `json:"total_count"`
	CVEs       []struct {
		CVEID string `json:"cve_id"`
	} `json:"cves"`
}

// digestPayloads returns the payloads of the report's digest deliveries.
func digestPayloads(t *testing.T, ctx context.Context, db *sql.DB, reportID uuid.UUID) []digestPayloadJSON {
	t.Helper()
	rows, err := db.QueryContext(ctx,
		"SELECT payload FROM notification_deliveries WHERE report_id = $1", reportID)
	if err != nil {
		t.Fatalf("query digest deliveries: %v", err)
	}
	defer func() { _ = rows.Close() }()
	var payloads []digestPayloadJSON
	for rows.Next() {
		var raw json.RawMessage
		if err := rows.Scan(&raw); err != nil {
			t.Fatalf("scan digest payload: %v", err)
		}
		var p digestPayloadJSON
		if err := json.Unmarshal(raw, &p); err != nil {
			t.Fatalf("unmarshal digest payload %s: %v", raw, err)
		}
		payloads = append(payloads, p)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate digest deliveries: %v", err)
	}
	return payloads
}

// TestWorker_Digest_PreviousDeliveryPending covers a digest that runs while the
// previous digest for the same report and channel is still pending, for example
// waiting out a retry backoff after an SMTP failure. The CVEs of both digests must
// reach the channel.
func TestWorker_Digest_PreviousDeliveryPending(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	db := s.DB()

	org := s.MustCreateOrg(t, ctx, "DigestPendingOrg")
	emailCfg, _ := json.Marshal(map[string]any{
		"recipients": []string{"pending@example.com"},
	})
	chanRow, _, err := notify.CreateChannel(s, ctx, org.ID, "DigestPendingChan", "email", json.RawMessage(emailCfg))
	if err != nil {
		t.Fatalf("CreateNotificationChannel: %v", err)
	}
	report, err := s.CreateScheduledReport(ctx, org.ID, store.CreateScheduledReportParams{
		Name:          "DigestPendingReport",
		ScheduledTime: "10:00:00",
		Timezone:      "UTC",
		NextRunAt:     time.Now().Add(-1 * time.Hour),
		SendOnEmpty:   true,
		Status:        "active",
	})
	if err != nil {
		t.Fatalf("CreateScheduledReport: %v", err)
	}
	if _, err := s.BindChannelToReport(ctx, org.ID, report.ID, chanRow.ID); err != nil {
		t.Fatalf("BindChannelToReport: %v", err)
	}

	stamp := report.CreatedAt.Add(time.Millisecond)
	s.SeedTestCVE(t, "CVE-2025-PENDING-FIRST", "high", &testutil.SeedCVEOpts{DateModifiedCanonical: &stamp})

	w := newTestWorker(s, receiverClient(t), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         3,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 4,
	})
	w.RunDigestOnce(ctx)

	// The first digest failed once and waits out its retry backoff.
	if _, err := db.ExecContext(ctx,
		`UPDATE notification_deliveries
		 SET attempt_count = 1, send_after = now() + interval '1 hour',
		     last_error = 'smtp unavailable', last_error_for_org = 'smtp unavailable'
		 WHERE report_id = $1 AND status = 'pending'`,
		report.ID); err != nil {
		t.Fatalf("put first digest into retry backoff: %v", err)
	}

	// A CVE that arrives after the first digest.
	later := time.Now().UTC()
	s.SeedTestCVE(t, "CVE-2025-PENDING-SECOND", "high", &testutil.SeedCVEOpts{DateModifiedCanonical: &later})

	if _, err := db.ExecContext(ctx,
		"UPDATE scheduled_reports SET next_run_at = now() - interval '1 minute' WHERE id = $1",
		report.ID); err != nil {
		t.Fatalf("make report due again: %v", err)
	}
	w.RunDigestOnce(ctx)

	counts := digestCVECounts(t, ctx, db, report.ID)
	for _, id := range []string{"CVE-2025-PENDING-FIRST", "CVE-2025-PENDING-SECOND"} {
		if counts[id] != 1 {
			t.Errorf("%s appeared in %d digests, want 1 (all CVE counts: %v)", id, counts[id], counts)
		}
	}
}

// digestCVECounts returns, for each CVE ID, the number of digest deliveries for
// the report whose payload contains it.
func digestCVECounts(t *testing.T, ctx context.Context, db *sql.DB, reportID uuid.UUID) map[string]int {
	t.Helper()
	counts := map[string]int{}
	for _, p := range digestPayloads(t, ctx, db, reportID) {
		for _, c := range p.CVEs {
			counts[c.CVEID]++
		}
	}
	return counts
}

func TestWorker_DigestPipeline_SendOnEmptyFalse_NoCVEs(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	db := s.DB()

	org := s.MustCreateOrg(t, ctx, "DigestNoSendOrg")

	emailCfg, _ := json.Marshal(map[string]any{
		"recipients": []string{"nosend@example.com"},
	})
	chanRow, _, err := notify.CreateChannel(s, ctx, org.ID, "DigestNoSendChan", "email", json.RawMessage(emailCfg))
	if err != nil {
		t.Fatalf("CreateNotificationChannel: %v", err)
	}

	// SendOnEmpty=false — no deliveries should be created if no CVEs match.
	report, err := s.CreateScheduledReport(ctx, org.ID, store.CreateScheduledReportParams{
		Name:          "DigestNoSendReport",
		ScheduledTime: "10:00:00",
		Timezone:      "UTC",
		NextRunAt:     time.Now().Add(-1 * time.Hour),
		SendOnEmpty:   false,
		Status:        "active",
	})
	if err != nil {
		t.Fatalf("CreateScheduledReport: %v", err)
	}
	if _, err := s.BindChannelToReport(ctx, org.ID, report.ID, chanRow.ID); err != nil {
		t.Fatalf("BindChannelToReport: %v", err)
	}

	// No CVEs inserted — digest window is empty.
	originalNextRunAt := report.NextRunAt

	w := newTestWorker(s, receiverClient(t), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         3,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 4,
	})
	w.RunDigestOnce(ctx)

	// Verify: no deliveries created (send_on_empty=false).
	var deliveryCount int
	if err := db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM notification_deliveries WHERE report_id=$1",
		report.ID).Scan(&deliveryCount); err != nil {
		t.Fatalf("count deliveries: %v", err)
	}
	if deliveryCount != 0 {
		t.Errorf("delivery count = %d, want 0 (send_on_empty=false, no CVEs)", deliveryCount)
	}

	// Verify: next_run_at was still advanced (so we don't re-query the same window).
	var newNextRunAt time.Time
	if err := db.QueryRowContext(ctx,
		"SELECT next_run_at FROM scheduled_reports WHERE id=$1",
		report.ID).Scan(&newNextRunAt); err != nil {
		t.Fatalf("scan next_run_at: %v", err)
	}
	if !newNextRunAt.After(originalNextRunAt) {
		t.Errorf("next_run_at %v should be after original %v even with no CVEs", newNextRunAt, originalNextRunAt)
	}
}

func TestWorker_DigestPipeline_SeverityThresholdFiltering(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	db := s.DB()

	const criticalCVE, lowCVE = "CVE-2025-90002", "CVE-2025-90003"
	org := s.MustCreateOrg(t, ctx, "DigestSevOrg")

	emailCfg, _ := json.Marshal(map[string]any{
		"recipients": []string{"sev@example.com"},
	})
	chanRow, _, err := notify.CreateChannel(s, ctx, org.ID, "DigestSevChan", "email", json.RawMessage(emailCfg))
	if err != nil {
		t.Fatalf("CreateNotificationChannel: %v", err)
	}

	// Report with severity_threshold="high" — should only include critical and high CVEs.
	report, err := s.CreateScheduledReport(ctx, org.ID, store.CreateScheduledReportParams{
		Name:              "DigestSevReport",
		ScheduledTime:     "10:00:00",
		Timezone:          "UTC",
		NextRunAt:         time.Now().Add(-1 * time.Hour),
		SeverityThreshold: sql.NullString{String: "high", Valid: true},
		SendOnEmpty:       true,
		Status:            "active",
	})
	if err != nil {
		t.Fatalf("CreateScheduledReport: %v", err)
	}
	if _, err := s.BindChannelToReport(ctx, org.ID, report.ID, chanRow.ID); err != nil {
		t.Fatalf("BindChannelToReport: %v", err)
	}

	// One critical CVE (should match) and one low (should NOT match), both modified after
	// the report's created_at. Their time is set from the report's, which the database clock
	// gave: the merge stamps with the test host's clock, which can run behind the container's.
	s.IngestCVEs(t, ctx, "nvd", []testutil.CVESpec{
		{ID: criticalCVE, Status: "Analyzed", Severity: "critical", Description: "Critical sev test"},
		{ID: lowCVE, Status: "Analyzed", Severity: "low", Description: "Low sev test"},
	})
	s.SetModifiedCanonical(t, ctx, []string{criticalCVE, lowCVE}, report.CreatedAt.Add(time.Millisecond))

	w := newTestWorker(s, receiverClient(t), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         3,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 4,
	})
	w.RunDigestOnce(ctx)

	// Verify: delivery payload should only contain the critical CVE (severity >= high).
	var payload json.RawMessage
	if err := db.QueryRowContext(ctx,
		"SELECT payload FROM notification_deliveries WHERE report_id=$1 LIMIT 1",
		report.ID).Scan(&payload); err != nil {
		t.Fatalf("scan payload: %v", err)
	}
	var digest struct {
		CVEs []map[string]any `json:"cves"`
	}
	if err := json.Unmarshal(payload, &digest); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	snaps := digest.CVEs
	// Should have exactly the critical CVE (not the low one).
	for _, snap := range snaps {
		sev, _ := snap["severity"].(string)
		if sev == "low" {
			t.Errorf("payload contains low-severity CVE — threshold 'high' should exclude it")
		}
	}
	// At minimum, the critical CVE should be present.
	found := false
	for _, snap := range snaps {
		if id, _ := snap["cve_id"].(string); id == criticalCVE {
			found = true
		}
	}
	if !found {
		t.Errorf("payload should contain %s (critical severity >= high threshold)", criticalCVE)
	}
}

// TestWorker_Digest_OverlappingRunsSendOneDigest covers two notify workers (the
// serve and worker subcommands each run one) whose digest ticks overlap. The
// second tick runs while the first is between claiming a report and advancing
// it, and must not send the report's digest a second time.
func TestWorker_Digest_OverlappingRunsSendOneDigest(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	db := s.DB()

	org := s.MustCreateOrg(t, ctx, "DigestOverlapOrg")
	chanID, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "DigestOverlapChan")
	report, err := s.CreateScheduledReport(ctx, org.ID, store.CreateScheduledReportParams{
		Name:          "DigestOverlapReport",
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

	// A SHARE lock on notification_deliveries stops each digest run at its
	// delivery insert, after the run has claimed the report.
	blocker, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin blocker tx: %v", err)
	}
	released := false
	defer func() {
		if !released {
			_ = blocker.Rollback()
		}
	}()
	if _, err := blocker.ExecContext(ctx, "LOCK TABLE notification_deliveries IN SHARE MODE"); err != nil {
		t.Fatalf("lock notification_deliveries: %v", err)
	}

	cfg := notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         3,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 4,
	}
	first, second := newTestWorker(s, receiverClient(t), cfg), newTestWorker(s, receiverClient(t), cfg)
	firstDone := make(chan struct{})
	go func() {
		defer close(firstDone)
		first.RunDigestOnce(ctx)
	}()
	waitForDeliveryInsertWaiters(t, ctx, db, 1, nil)

	// The second run either finds the report not due and returns, or claims it
	// again and stops at its own delivery insert.
	secondDone := make(chan struct{})
	go func() {
		defer close(secondDone)
		second.RunDigestOnce(ctx)
	}()
	waitForDeliveryInsertWaiters(t, ctx, db, 2, secondDone)

	if err := blocker.Commit(); err != nil {
		t.Fatalf("release notification_deliveries lock: %v", err)
	}
	released = true
	for _, done := range []chan struct{}{firstDone, secondDone} {
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			t.Fatal("digest run did not finish after the lock was released")
		}
	}

	var deliveryCount int
	if err := db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM notification_deliveries WHERE report_id=$1",
		report.ID).Scan(&deliveryCount); err != nil {
		t.Fatalf("count deliveries: %v", err)
	}
	if deliveryCount != 1 {
		t.Errorf("digest delivery count = %d, want 1 (one digest for the one channel)", deliveryCount)
	}
}

// TestWorker_Digest_RunsEveryDueReportInOneTick covers a tick with more than
// one due report: each report runs in its own transaction, and one tick runs
// them all.
func TestWorker_Digest_RunsEveryDueReportInOneTick(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	db := s.DB()

	org := s.MustCreateOrg(t, ctx, "DigestManyOrg")
	chanID, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "DigestManyChan")
	var reportIDs []uuid.UUID
	for _, name := range []string{"DigestManyReport1", "DigestManyReport2"} {
		report, err := s.CreateScheduledReport(ctx, org.ID, store.CreateScheduledReportParams{
			Name:          name,
			ScheduledTime: "10:00:00",
			Timezone:      "UTC",
			NextRunAt:     time.Now().Add(-1 * time.Hour),
			SendOnEmpty:   true,
			Status:        "active",
		})
		if err != nil {
			t.Fatalf("CreateScheduledReport(%q): %v", name, err)
		}
		if _, err := s.BindChannelToReport(ctx, org.ID, report.ID, chanID); err != nil {
			t.Fatalf("BindChannelToReport(%q): %v", name, err)
		}
		reportIDs = append(reportIDs, report.ID)
	}

	w := newTestWorker(s, receiverClient(t), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         3,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 4,
	})
	w.RunDigestOnce(ctx)

	for _, id := range reportIDs {
		var deliveries int
		var lastRunSet bool
		if err := db.QueryRowContext(ctx, `
			SELECT (SELECT COUNT(*) FROM notification_deliveries WHERE report_id = $1),
			       last_run_at IS NOT NULL
			FROM scheduled_reports WHERE id = $1`, id).Scan(&deliveries, &lastRunSet); err != nil {
			t.Fatalf("read report %v state: %v", id, err)
		}
		if deliveries != 1 {
			t.Errorf("report %v delivery count = %d, want 1", id, deliveries)
		}
		if !lastRunSet {
			t.Errorf("report %v last_run_at not set after the tick", id)
		}
	}
}

// TestWorker_Digest_SkipsOtherOrgChannel runs the digest of a report bound to a channel of
// its own org and to a channel of another org. The bind handler refuses a channel of
// another org, and the schema does not, since the binding's foreign key names the channel
// by ID alone, so the test writes that binding row with the superuser pool. The digest
// run reads its channels with row-level security bypassed, so only the query's org
// condition keeps the other org's channel out: only the report's org's channel gets a
// digest delivery.
func TestWorker_Digest_SkipsOtherOrgChannel(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	db := s.DB()

	org := s.MustCreateOrg(t, ctx, "DigestOtherOrgChanA")
	other := s.MustCreateOrg(t, ctx, "DigestOtherOrgChanB")
	own, _ := mustCreateNotificationChannel(t, s, ctx, org.ID, "DigestOtherOrgChanOwn")
	foreign, _ := mustCreateNotificationChannel(t, s, ctx, other.ID, "DigestOtherOrgChanForeign")
	report, err := s.CreateScheduledReport(ctx, org.ID, store.CreateScheduledReportParams{
		Name:          "DigestOtherOrgChanReport",
		ScheduledTime: "10:00:00",
		Timezone:      "UTC",
		NextRunAt:     time.Now().Add(-1 * time.Hour),
		SendOnEmpty:   true,
		Status:        "active",
	})
	if err != nil {
		t.Fatalf("CreateScheduledReport: %v", err)
	}
	if _, err := s.BindChannelToReport(ctx, org.ID, report.ID, own); err != nil {
		t.Fatalf("BindChannelToReport: %v", err)
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO report_channels (report_id, channel_id, org_id) VALUES ($1, $2, $3)`,
		report.ID, foreign, org.ID); err != nil {
		t.Fatalf("bind report to the other org's channel: %v", err)
	}

	newTestWorker(s, receiverClient(t), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         3,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 4,
	}).RunDigestOnce(ctx)

	for _, c := range []struct {
		name      string
		channelID uuid.UUID
		want      int
	}{
		{"the report's org's channel", own, 1},
		{"the other org's channel", foreign, 0},
	} {
		var n int
		if err := db.QueryRowContext(ctx,
			`SELECT count(*) FROM notification_deliveries WHERE report_id = $1 AND channel_id = $2`,
			report.ID, c.channelID).Scan(&n); err != nil {
			t.Fatalf("count digest deliveries to %s: %v", c.name, err)
		}
		if n != c.want {
			t.Errorf("%s has %d digest deliveries, want %d", c.name, n, c.want)
		}
	}
}

// waitForDeliveryInsertWaiters waits until want sessions in this test's
// database are waiting for a lock on notification_deliveries, or until done is
// closed. A nil done is never closed.
func waitForDeliveryInsertWaiters(t *testing.T, ctx context.Context, db *sql.DB, want int, done <-chan struct{}) {
	t.Helper()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.After(30 * time.Second)
	for {
		var waiters int
		if err := db.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM pg_locks
			WHERE locktype = 'relation'
			  AND relation = 'notification_deliveries'::regclass
			  AND database = (SELECT oid FROM pg_database WHERE datname = current_database())
			  AND NOT granted`).Scan(&waiters); err != nil {
			t.Fatalf("count lock waiters: %v", err)
		}
		if waiters >= want {
			return
		}
		select {
		case <-done:
			return
		case <-ticker.C:
		case <-deadline:
			t.Fatalf("timed out waiting for %d sessions blocked on notification_deliveries, have %d", want, waiters)
		}
	}
}
