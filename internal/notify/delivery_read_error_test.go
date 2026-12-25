// ABOUTME: Tests that a delivery whose database reads fail before the send is retried like a failed send.
// ABOUTME: Covers the channel lookup and the rule, report and organization names that messages show.
package notify_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/require"

	"github.com/scarson/cvert-ops/internal/metrics"
	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// errDroppedConnection is the kind of error a lookup returns when its connection drops.
// It names an address that org members must not see.
var errDroppedConnection = errors.New("read tcp 10.0.0.9:43210->10.0.0.7:5432: connection reset by peer")

const (
	lookupErrorText = "channel lookup failed: read tcp 10.0.0.9:43210->10.0.0.7:5432: connection reset by peer"

	// lookupBackoffBase is the first retry's backoff before jitter of [0.5, 1.5).
	lookupBackoffBase = 100
)

// newLookupTest queues one due alert delivery to a receiver and returns the receiver, the
// delivery's ID and a worker that makes at most maxAttempts attempts.
func newLookupTest(t *testing.T, s *testutil.TestDB, ctx context.Context, name string, maxAttempts int) (*webhookReceiver, uuid.UUID, *notify.Worker) {
	t.Helper()
	recv := newWebhookReceiver(t, nil)
	chanID := queueDeliveryForStoredConfig(t, s, ctx, name, "webhook", `{"url":"`+recv.URL+`"}`)
	var id uuid.UUID
	if err := s.DB().QueryRowContext(ctx,
		"SELECT id FROM notification_deliveries WHERE channel_id = $1", chanID).Scan(&id); err != nil {
		t.Fatalf("read delivery id: %v", err)
	}
	makeDue(t, s, ctx, id)
	w := newTestWorker(s, receiverClient(t, recv.URL), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         maxAttempts,
		BackoffBaseSeconds:  lookupBackoffBase,
		MaxConcurrentPerOrg: 4,
	})
	return recv, id, w
}

// assertReadFailureRecorded checks that delivery id has status after attempts attempts,
// with wantError recorded for the operator and the cause withheld from the org.
func assertReadFailureRecorded(t *testing.T, s *testutil.TestDB, ctx context.Context, id uuid.UUID, status string, attempts int, wantError string) chunkedDeliveryState {
	t.Helper()
	st := readChunkedDelivery(t, s, ctx, id)
	if st.status != status || st.attemptCount != attempts {
		t.Errorf("delivery status = %q, attempt_count = %d, want %q with %d", st.status, st.attemptCount, status, attempts)
	}
	if st.lastError.String != wantError {
		t.Errorf("last_error = %q, want %q", st.lastError.String, wantError)
	}
	if want := notify.ErrCauseWithheld.Error(); st.lastErrorForOrg.String != want {
		t.Errorf("last_error_for_org = %q, want %q", st.lastErrorForOrg.String, want)
	}
	return st
}

// TestWorker_ChannelLookupErrorIsRetried drops the connection of the first channel lookup:
// the delivery goes back to pending with the backoff of a failed send, and the next claim
// sends it.
func TestWorker_ChannelLookupErrorIsRetried(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	recv, id, w := newLookupTest(t, s, ctx, "LookupRetried", 4)
	notify.BeforeChannelLookup(w, func(_ context.Context, lookup int) error {
		if lookup == 1 {
			return errDroppedConnection
		}
		return nil
	})
	logs := notify.CaptureLog(w)

	w.RunOnce(ctx)
	st := assertReadFailureRecorded(t, s, ctx, id, "pending", 1, lookupErrorText)
	if st.backoffSeconds < lookupBackoffBase/2 || st.backoffSeconds >= lookupBackoffBase*3/2 {
		t.Errorf("backoff = %vs, want %d with jitter of [0.5, 1.5)", st.backoffSeconds, lookupBackoffBase)
	}
	assertDeliveryFailedLogged(t, logs, id, lookupErrorText)
	if n := strings.Count(logs.String(), "\n"); n != 1 {
		t.Errorf("worker logged %d records for one failed lookup, want 1:\n%s", n, logs)
	}
	if n := len(recv.received()); n != 0 {
		t.Errorf("receiver got %d requests from an attempt with no channel, want 0", n)
	}

	retryNow(t, s, ctx, w, id)
	if st := readChunkedDelivery(t, s, ctx, id); st.status != "succeeded" || st.attemptCount != 1 {
		t.Errorf("after the retry: status = %q, attempt_count = %d, want succeeded with 1", st.status, st.attemptCount)
	}
	if n := len(recv.received()); n != 1 {
		t.Errorf("receiver got %d requests, want 1", n)
	}
}

// TestWorker_ChannelLookupErrorEndsAtMaxAttempts fails every channel lookup: the attempts
// are counted, and the last one ends the delivery. It is not parallel, so no other test
// adds to the counters it reads.
func TestWorker_ChannelLookupErrorEndsAtMaxAttempts(t *testing.T) {
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	recv, id, w := newLookupTest(t, s, ctx, "LookupExhausted", 2)
	notify.BeforeChannelLookup(w, func(context.Context, int) error { return errDroppedConnection })
	logs := notify.CaptureLog(w)

	counted := func(status string) float64 {
		return promtestutil.ToFloat64(metrics.NotificationDeliveriesTotal.WithLabelValues("unknown", status))
	}
	failures, exhausted := counted("failure"), counted("exhausted")

	w.RunOnce(ctx)
	assertReadFailureRecorded(t, s, ctx, id, "pending", 1, lookupErrorText)
	if f, e := counted("failure")-failures, counted("exhausted")-exhausted; f != 1 || e != 0 {
		t.Errorf("after attempt 1: failure +%v, exhausted +%v, want +1 and +0", f, e)
	}

	retryNow(t, s, ctx, w, id)
	assertReadFailureRecorded(t, s, ctx, id, "failed", 2, lookupErrorText)
	if f, e := counted("failure")-failures, counted("exhausted")-exhausted; f != 1 || e != 1 {
		t.Errorf("after attempt 2: failure +%v, exhausted +%v, want +1 and +1", f, e)
	}
	for attempt := 1; attempt <= 2; attempt++ {
		assertLogged(t, logs, slog.LevelWarn, "delivery failed", "id="+id.String(), "type=unknown",
			"err="+strconv.Quote(lookupErrorText), fmt.Sprintf("attempt=%d", attempt))
	}
	if n := len(recv.received()); n != 0 {
		t.Errorf("receiver got %d requests, want 0", n)
	}
}

// TestWorker_ChannelLookupErrorDuringShutdownIsRecorded cancels the worker's context while
// the lookup runs. The retry is still written, so the delivery does not wait for
// stuck-delivery recovery.
func TestWorker_ChannelLookupErrorDuringShutdownIsRecorded(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	_, id, w := newLookupTest(t, s, ctx, "LookupShutdown", 4)
	workerCtx, stop := context.WithCancel(ctx)
	defer stop()
	notify.BeforeChannelLookup(w, func(lookupCtx context.Context, _ int) error {
		stop()
		if err := lookupCtx.Err(); err != nil {
			t.Errorf("the shutdown cancelled the lookup: %v", err)
		}
		return errDroppedConnection
	})
	logs := notify.CaptureLog(w)

	w.RunOnce(workerCtx)
	assertReadFailureRecorded(t, s, ctx, id, "pending", 1, lookupErrorText)
	assertDeliveryFailedLogged(t, logs, id, lookupErrorText)
}

// TestWorker_ChannelLookupErrorAfterClaimLost has another worker claim the delivery while
// the lookup runs. The failed lookup then changes nothing in the row.
func TestWorker_ChannelLookupErrorAfterClaimLost(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	_, id, w := newLookupTest(t, s, ctx, "LookupClaimLost", 4)
	notify.BeforeChannelLookup(w, func(context.Context, int) error {
		if _, err := s.DB().ExecContext(ctx,
			"UPDATE notification_deliveries SET status = 'pending', send_after = now() - interval '1 minute' WHERE id = $1", id); err != nil {
			t.Errorf("return delivery to pending: %v", err)
		}
		if claims, err := s.ClaimPendingDeliveries(ctx, 10); err != nil || len(claims) != 1 {
			t.Errorf("second claim = %v, %v, want the delivery", claims, err)
		}
		return errDroppedConnection
	})
	logs := notify.CaptureLog(w)

	w.RunOnce(ctx)
	st := readChunkedDelivery(t, s, ctx, id)
	if st.status != "processing" || st.attemptCount != 0 || st.lastError.Valid || st.lastErrorForOrg.Valid {
		t.Errorf("delivery of the second claim = %+v, want processing with no attempt and no error", st)
	}
	assertLogged(t, logs, slog.LevelWarn, "delivery no longer processing under this claim; result not recorded",
		"id="+id.String(), "result=retry")
}

// TestWorker_NameLookupErrorIsRetried makes the read of a name that a message shows fail,
// by renaming its column. No message goes out without the name: the delivery is retried,
// and the message sent once the read works shows it.
func TestWorker_NameLookupErrorIsRetried(t *testing.T) {
	t.Parallel()
	const (
		alertKind      = "alert"
		resolutionKind = "resolution"
		digestKind     = "digest"
	)
	for _, tc := range []struct {
		name      string
		email     bool // an email channel, or else a Slack one
		kind      string
		table     string // whose name column the read fails on
		wantError string
		wantText  string // in the message: the name, after the test's prefix
	}{
		{"EmailAlert", true, alertKind, "alert_rules", "rule name lookup failed: get alert rule name: ", "Rule"},
		{"EmailResolution", true, resolutionKind, "alert_rules", "rule name lookup failed: get alert rule name: ", "Rule"},
		{"EmailDigestReport", true, digestKind, "scheduled_reports", "report name lookup failed: get scheduled report name: ", "Report"},
		{"EmailDigestOrg", true, digestKind, "organizations", "organization lookup failed: get org by id: ", "Org"},
		{"SlackAlert", false, alertKind, "alert_rules", "rule name lookup failed: get alert rule name: ", "Rule"},
		{"SlackDigest", false, digestKind, "scheduled_reports", "report name lookup failed: get scheduled report name: ", "Report"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := testutil.NewTestDB(t)
			ctx := context.Background()
			org := s.MustCreateOrg(t, ctx, tc.name+"Org")

			cfg := notify.WorkerConfig{ClaimBatchSize: 10, MaxAttempts: 4, BackoffBaseSeconds: 1, MaxConcurrentPerOrg: 4}
			var chanID uuid.UUID
			var w *notify.Worker
			var messages func(want int) []string // what the channel received, waiting for at least want
			if tc.email {
				smtp := testutil.SharedSMTP(t)
				mbx := smtp.NewMailbox(t)
				settings, _ := json.Marshal(map[string]any{"recipients": []string{mbx.Address}})
				ch, _, err := notify.CreateChannel(s, ctx, org.ID, tc.name+"Chan", "email", settings)
				require.NoError(t, err)
				chanID = ch.ID
				w = notify.NewWorker(s.Store, receiverClient(t), cfg, notify.FixedSMTP(smtpConfig(smtp)), "", notify.SecretKeys)
				messages = func(want int) []string {
					var got []string
					for _, m := range mbx.WaitForMessages(t, want) {
						got = append(got, m.Subject+"\n"+mbx.Message(t, m.ID).Body.Text)
					}
					return got
				}
			} else {
				recv := newWebhookReceiver(t, nil)
				chanID = createSlackChannel(t, s, ctx, org.ID, tc.name+"Chan", recv.URL)
				w = newSlackTestWorker(t, s, 4, recv.URL)
				messages = func(int) []string {
					var got []string
					for _, body := range recv.received() {
						got = append(got, string(body))
					}
					return got
				}
			}

			cve := json.RawMessage(`{"cve_id":"CVE-2025-9012","severity":"HIGH","description_primary":"Test vulnerability"}`)
			if tc.kind == digestKind {
				report, err := s.CreateScheduledReport(ctx, org.ID, store.CreateScheduledReportParams{
					Name: tc.name + "Report", ScheduledTime: "08:00:00", Timezone: "UTC",
					NextRunAt: time.Now().Add(24 * time.Hour), SendOnEmpty: true, Status: "active",
				})
				require.NoError(t, err)
				digest := json.RawMessage(`{"total_count":1,"cves":[` + string(cve) + `]}`)
				require.NoError(t, s.InsertDigestDelivery(ctx, org.ID, report.ID, chanID, digest))
			} else {
				rule := mustCreateAlertRule(t, s, ctx, org.ID, tc.name+"Rule")
				upsert := s.UpsertDelivery
				if tc.kind == resolutionKind {
					upsert = s.UpsertResolutionDelivery
				}
				require.NoError(t, upsert(ctx, org.ID, rule.ID, chanID, cve, 0))
			}
			var id uuid.UUID
			require.NoError(t, s.DB().QueryRowContext(ctx,
				"SELECT id FROM notification_deliveries WHERE channel_id = $1", chanID).Scan(&id))
			makeDue(t, s, ctx, id)
			logs := notify.CaptureLog(w)

			_, err := s.DB().ExecContext(ctx, "ALTER TABLE "+tc.table+" RENAME COLUMN name TO name_renamed")
			require.NoError(t, err)
			w.RunOnce(ctx)
			lastError := readChunkedDelivery(t, s, ctx, id).lastError.String
			if !strings.HasPrefix(lastError, tc.wantError) || !strings.Contains(lastError, "does not exist") {
				t.Errorf("last_error = %q, want %q and the missing column", lastError, tc.wantError)
			}
			assertReadFailureRecorded(t, s, ctx, id, "pending", 1, lastError)
			assertDeliveryFailedLogged(t, logs, id, lastError)
			if got := messages(0); len(got) != 0 {
				t.Errorf("messages sent without the name: %q", got)
			}

			_, err = s.DB().ExecContext(ctx, "ALTER TABLE "+tc.table+" RENAME COLUMN name_renamed TO name")
			require.NoError(t, err)
			retryNow(t, s, ctx, w, id)
			if st := readChunkedDelivery(t, s, ctx, id); st.status != "succeeded" {
				t.Errorf("after the retry: status = %q (%s), want succeeded", st.status, st.lastError.String)
			}
			if got := messages(1); len(got) != 1 || !strings.Contains(got[0], tc.name+tc.wantText) {
				t.Errorf("messages after the retry = %q, want one showing %q", got, tc.name+tc.wantText)
			}
		})
	}
}
