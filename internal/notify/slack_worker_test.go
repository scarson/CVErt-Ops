// ABOUTME: Integration tests for Slack delivery in the worker: chunk order, resume, fencing, pacing.
// ABOUTME: An httptest receiver records each message; a fixed pacer clock keeps the tests from sleeping.
package notify_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// slackTestCVEs is the number of CVEs in most Slack test deliveries: three messages of
// 20, 20 and 5.
const slackTestCVEs = 45

// pacerStart is the time a test pacer clock starts at.
var pacerStart = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

// webhookReceiver stands in for a Slack or Teams webhook. It records each request and
// answers with respond, given the request's number counted from 1; a nil respond, or
// one that writes nothing, answers 200.
type webhookReceiver struct {
	*httptest.Server
	mu      sync.Mutex
	bodies  [][]byte
	headers []http.Header
}

func newWebhookReceiver(t *testing.T, respond func(n int, w http.ResponseWriter)) *webhookReceiver {
	t.Helper()
	r := &webhookReceiver{}
	r.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, err := io.ReadAll(req.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
		}
		r.mu.Lock()
		r.bodies = append(r.bodies, body)
		r.headers = append(r.headers, req.Header.Clone())
		n := len(r.bodies)
		r.mu.Unlock()
		if respond != nil {
			respond(n, w)
		}
	}))
	t.Cleanup(r.Close)
	return r
}

// received returns the request bodies received so far, in order.
func (r *webhookReceiver) received() [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.bodies)
}

// receivedHeaders returns the request headers received so far, in order.
func (r *webhookReceiver) receivedHeaders() []http.Header {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.headers)
}

// answerEvery returns a respond function that answers every request with status.
func answerEvery(status int) func(int, http.ResponseWriter) {
	return func(_ int, w http.ResponseWriter) { w.WriteHeader(status) }
}

// failRequest returns a respond function that answers request number n with status
// and every other request with 200.
func failRequest(n, status int) func(int, http.ResponseWriter) {
	return func(got int, w http.ResponseWriter) {
		if got == n {
			w.WriteHeader(status)
		}
	}
}

var slackMessageNumber = regexp.MustCompile(`"Message (\d+) of (\d+)"`)

// chunkNumbers returns the message number, counted from 1, of each body, which must
// each be one of total messages.
func chunkNumbers(t *testing.T, bodies [][]byte, total int) []int {
	t.Helper()
	numbers := make([]int, 0, len(bodies))
	for i, body := range bodies {
		m := slackMessageNumber.FindSubmatch(body)
		if m == nil {
			t.Fatalf("request %d has no message number: %s", i+1, body)
		}
		if string(m[2]) != strconv.Itoa(total) {
			t.Fatalf("request %d is message %s of %s, want one of %d", i+1, m[1], m[2], total)
		}
		k, _ := strconv.Atoi(string(m[1]))
		numbers = append(numbers, k)
	}
	return numbers
}

// assertChunks checks that bodies are, in order, the messages numbered want, each of
// three listing its own CVEs.
func assertChunks(t *testing.T, bodies [][]byte, want ...int) {
	t.Helper()
	got := chunkNumbers(t, bodies, 3)
	if !slices.Equal(got, want) {
		t.Fatalf("messages sent = %v, want %v", got, want)
	}
	for i, body := range bodies {
		number := got[i] // equal to want[i], checked above
		for cve := range slackTestCVEs {
			listed := bytes.Contains(body, []byte(testCVEID(cve)))
			if inChunk := cve/20 == number-1; listed != inChunk {
				t.Errorf("message %d lists %s = %v, want %v", number, testCVEID(cve), listed, inChunk)
			}
		}
	}
}

// testCVEID is the ID of the i-th CVE of a test delivery.
func testCVEID(i int) string {
	return fmt.Sprintf("CVE-2025-%d", 10000+i)
}

// createSlackChannel stores a Slack-format webhook channel to url in org.
func createSlackChannel(t *testing.T, s *testutil.TestDB, ctx context.Context, orgID uuid.UUID, name, url string) uuid.UUID {
	t.Helper()
	cfg, _ := json.Marshal(map[string]string{"url": url, "format": notify.WebhookFormatSlack})
	row, _, err := notify.CreateChannel(s, ctx, orgID, name, "webhook", json.RawMessage(cfg))
	if err != nil {
		t.Fatalf("CreateNotificationChannel: %v", err)
	}
	return row.ID
}

// queueAlertCVEs creates a rule named ruleName bound to the channel and queues one
// alert delivery of n CVEs to it. It returns the delivery ID.
func queueAlertCVEs(t *testing.T, s *testutil.TestDB, ctx context.Context, orgID, chanID uuid.UUID, ruleName string, n int) uuid.UUID {
	t.Helper()
	rule := mustCreateAlertRule(t, s, ctx, orgID, ruleName)
	if _, err := s.BindChannelToRule(ctx, rule.ID, chanID, orgID); err != nil {
		t.Fatalf("BindChannelToRule: %v", err)
	}
	for i := range n {
		snap, _ := json.Marshal(map[string]string{
			"cve_id":              testCVEID(i),
			"severity":            "HIGH",
			"description_primary": "Test vulnerability",
		})
		if err := s.UpsertDelivery(ctx, orgID, rule.ID, chanID, snap, 0); err != nil {
			t.Fatalf("UpsertDelivery: %v", err)
		}
	}
	var id uuid.UUID
	if err := s.DB().QueryRowContext(ctx,
		"SELECT id FROM notification_deliveries WHERE rule_id = $1", rule.ID).Scan(&id); err != nil {
		t.Fatalf("read delivery id: %v", err)
	}
	return id
}

// queueSlackAlert creates an org, a Slack channel to url and a rule, and queues one
// alert delivery of slackTestCVEs CVEs. It returns the org, channel and delivery IDs.
func queueSlackAlert(t *testing.T, s *testutil.TestDB, ctx context.Context, name, url string) (orgID, chanID, deliveryID uuid.UUID) {
	t.Helper()
	org := s.MustCreateOrg(t, ctx, name+"Org")
	chanID = createSlackChannel(t, s, ctx, org.ID, name+"Chan", url)
	return org.ID, chanID, queueAlertCVEs(t, s, ctx, org.ID, chanID, name+"Rule", slackTestCVEs)
}

// newSlackTestWorker returns a worker that paces Slack messages one second apart on a
// clock that moves only when a message waits for its slot, so no test waits. Teams
// messages are paced on a clock of their own.
//
// Its client is receiverClient's: it reaches the receivers at receiverURLs and no other
// loopback port.
func newSlackTestWorker(t *testing.T, s *testutil.TestDB, maxAttempts int, receiverURLs ...string) *notify.Worker {
	t.Helper()
	w := newTestWorker(s, receiverClient(t, receiverURLs...), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         maxAttempts,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 4,
	})
	notify.UseSlackPacer(w, time.Second, notify.NewSteppingClock(pacerStart, 0))
	notify.UseTeamsPacer(w, notify.NewSteppingClock(pacerStart, 0))
	return w
}

// makeDue makes the pending delivery id due well before the next claim's now(),
// whatever the clock does, so one claim takes it.
func makeDue(t *testing.T, s *testutil.TestDB, ctx context.Context, id uuid.UUID) {
	t.Helper()
	if _, err := s.DB().ExecContext(ctx,
		"UPDATE notification_deliveries SET send_after = now() - interval '1 minute' WHERE id = $1", id); err != nil {
		t.Fatalf("make delivery due: %v", err)
	}
}

// retryNow makes a pending delivery due and runs one claim tick, which attempts it.
// send_after is set in the past so the claim's now() is past it whatever the clock does.
func retryNow(t *testing.T, s *testutil.TestDB, ctx context.Context, w *notify.Worker, id uuid.UUID) {
	t.Helper()
	if _, err := s.DB().ExecContext(ctx,
		"UPDATE notification_deliveries SET send_after = now() - interval '1 minute' WHERE id = $1 AND status = 'pending'",
		id); err != nil {
		t.Fatalf("make delivery due: %v", err)
	}
	w.RunOnce(ctx)
}

// chunkedDeliveryState is the part of a delivery row the Slack and Teams tests check.
type chunkedDeliveryState struct {
	status          string
	attemptCount    int
	chunksSent      int
	destination     sql.NullString
	lastError       sql.NullString
	lastErrorForOrg sql.NullString
	lastAttemptedAt sql.NullTime
	backoffSeconds  float64 // send_after - updated_at: a retry's backoff
}

func readChunkedDelivery(t *testing.T, s *testutil.TestDB, ctx context.Context, id uuid.UUID) chunkedDeliveryState {
	t.Helper()
	var st chunkedDeliveryState
	if err := s.DB().QueryRowContext(ctx,
		`SELECT status, attempt_count, chunks_sent, chunks_destination, last_error, last_error_for_org,
		        last_attempted_at, EXTRACT(EPOCH FROM send_after - updated_at)::float8
		 FROM notification_deliveries WHERE id = $1`, id).
		Scan(&st.status, &st.attemptCount, &st.chunksSent, &st.destination, &st.lastError,
			&st.lastErrorForOrg, &st.lastAttemptedAt, &st.backoffSeconds); err != nil {
		t.Fatalf("read delivery %v: %v", id, err)
	}
	return st
}

// assertLogged fails the test unless logs hold one record at level with message msg
// and every attr (key=value, as LogCapture.Logged takes them).
func assertLogged(t *testing.T, logs *notify.LogCapture, level slog.Level, msg string, attrs ...string) {
	t.Helper()
	if !logs.Logged(level, msg, attrs...) {
		t.Errorf("no %s record %q with %v; log:\n%s", level, msg, attrs, logs)
	}
}

// assertDeliveryFailedLogged checks that logs hold the worker's warning that delivery
// id failed on its first attempt with errText and will be retried.
func assertDeliveryFailedLogged(t *testing.T, logs *notify.LogCapture, id uuid.UUID, errText string) {
	t.Helper()
	assertLogged(t, logs, slog.LevelWarn, "delivery failed", "id="+id.String(), "err="+strconv.Quote(errText), "attempt=1")
}

// slackDestination is the chunks_destination recorded for a Slack delivery to url.
func slackDestination(url string) string {
	return notify.SlackChunkDestination(url)
}

func TestWorker_SlackSendsChunksInOrder(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	recv := newWebhookReceiver(t, nil)
	_, _, id := queueSlackAlert(t, s, ctx, "SlackOrder", recv.URL)

	w := newSlackTestWorker(t, s, 3, recv.URL)
	runClaimUntilAttempted(t, s, ctx, w)

	bodies := recv.received()
	headers := recv.receivedHeaders()
	assertChunks(t, bodies, 1, 2, 3)
	for i, body := range bodies {
		if !bytes.Contains(body, []byte(`"SlackOrderRule: 45 new CVE(s)"`)) {
			t.Errorf("message %d does not head with the rule name: %s", i+1, body)
		}
		if headers[i].Get("X-CVErtOps-Signature") == "" {
			t.Errorf("message %d has no signature header", i+1)
		}
	}
	st := readChunkedDelivery(t, s, ctx, id)
	if st.status != "succeeded" || st.chunksSent != 3 {
		t.Errorf("delivery status = %q, chunks_sent = %d, want succeeded with 3", st.status, st.chunksSent)
	}
	if st.destination.String != slackDestination(recv.URL) {
		t.Errorf("chunks_destination = %q, want %q", st.destination.String, slackDestination(recv.URL))
	}
}

// TestWorker_SlackChunkFailureResumesAtFailedChunk checks that a failed chunk fails the
// attempt with the chunk named, and the retry sends only that chunk and the rest.
func TestWorker_SlackChunkFailureResumesAtFailedChunk(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	recv := newWebhookReceiver(t, failRequest(2, http.StatusInternalServerError))
	_, _, id := queueSlackAlert(t, s, ctx, "SlackResume", recv.URL)

	w := newSlackTestWorker(t, s, 3, recv.URL)
	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)

	assertChunks(t, recv.received(), 1, 2)
	st := readChunkedDelivery(t, s, ctx, id)
	if st.status != "pending" || st.attemptCount != 1 || st.chunksSent != 1 {
		t.Errorf("after failed chunk: status = %q, attempt_count = %d, chunks_sent = %d, want pending, 1, 1",
			st.status, st.attemptCount, st.chunksSent)
	}
	const wantErr = "chunk 2 of 3: webhook POST: unexpected status 500"
	// The receiver answered, so org members see the same text as site admins.
	if st.lastError.String != wantErr || st.lastErrorForOrg.String != wantErr {
		t.Errorf("last_error = %q, last_error_for_org = %q, want both %q", st.lastError.String, st.lastErrorForOrg.String, wantErr)
	}
	assertDeliveryFailedLogged(t, logs, id, wantErr)

	retryNow(t, s, ctx, w, id)

	bodies := recv.received()
	assertChunks(t, bodies, 1, 2, 2, 3)
	// The split is the same on every attempt, so the resent message is the same.
	if !bytes.Equal(bodies[1], bodies[2]) {
		t.Errorf("retried message 2 differs from the first attempt's:\n%s\n%s", bodies[1], bodies[2])
	}
	st = readChunkedDelivery(t, s, ctx, id)
	if st.status != "succeeded" || st.chunksSent != 3 {
		t.Errorf("after retry: status = %q, chunks_sent = %d, want succeeded with 3", st.status, st.chunksSent)
	}
}

// TestWorker_SlackDestinationChangedSendsAllChunks checks that progress counted at one
// URL does not apply after the channel moves to another: every chunk goes to the new URL.
func TestWorker_SlackDestinationChangedSendsAllChunks(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	oldRecv := newWebhookReceiver(t, failRequest(2, http.StatusInternalServerError))
	newRecv := newWebhookReceiver(t, nil)
	orgID, chanID, id := queueSlackAlert(t, s, ctx, "SlackMoved", oldRecv.URL)

	w := newSlackTestWorker(t, s, 3, oldRecv.URL, newRecv.URL)
	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)
	if st := readChunkedDelivery(t, s, ctx, id); st.chunksSent != 1 {
		t.Fatalf("chunks_sent after failed chunk = %d, want 1", st.chunksSent)
	}
	assertDeliveryFailedLogged(t, logs, id, "chunk 2 of 3: webhook POST: unexpected status 500")

	cfg, _ := json.Marshal(map[string]string{"url": newRecv.URL, "format": notify.WebhookFormatSlack})
	if _, _, err := s.UpdateNotificationChannel(ctx, orgID, chanID, func(channel *store.NotificationChannelRow) error {
		channel.Name, channel.Config = "SlackMovedChan", cfg
		return nil
	}); err != nil {
		t.Fatalf("UpdateNotificationChannel: %v", err)
	}
	retryNow(t, s, ctx, w, id)

	if n := len(oldRecv.received()); n != 2 {
		t.Errorf("requests to the old URL = %d, want 2 (first attempt only)", n)
	}
	assertChunks(t, newRecv.received(), 1, 2, 3)
	st := readChunkedDelivery(t, s, ctx, id)
	if st.status != "succeeded" || st.chunksSent != 3 || st.destination.String != slackDestination(newRecv.URL) {
		t.Errorf("after retry: status = %q, chunks_sent = %d, chunks_destination = %q; want succeeded, 3, %q",
			st.status, st.chunksSent, st.destination.String, slackDestination(newRecv.URL))
	}
}

// TestWorker_SlackReplaySendsAllChunks checks that a manual replay of a failed delivery
// sends every chunk again, including those sent before it failed.
func TestWorker_SlackReplaySendsAllChunks(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	recv := newWebhookReceiver(t, failRequest(2, http.StatusInternalServerError))
	orgID, _, id := queueSlackAlert(t, s, ctx, "SlackReplay", recv.URL)

	// One attempt allowed, so the failed chunk fails the delivery for good.
	w := newSlackTestWorker(t, s, 1, recv.URL)
	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)
	if st := readChunkedDelivery(t, s, ctx, id); st.status != "failed" || st.chunksSent != 1 {
		t.Fatalf("after failed chunk: status = %q, chunks_sent = %d, want failed with 1", st.status, st.chunksSent)
	}
	assertDeliveryFailedLogged(t, logs, id, "chunk 2 of 3: webhook POST: unexpected status 500")

	if _, err := s.ReplayDelivery(ctx, id, orgID); err != nil {
		t.Fatalf("ReplayDelivery: %v", err)
	}
	retryNow(t, s, ctx, w, id)

	assertChunks(t, recv.received(), 1, 2, 1, 2, 3)
	if st := readChunkedDelivery(t, s, ctx, id); st.status != "succeeded" || st.chunksSent != 3 {
		t.Errorf("after replay: status = %q, chunks_sent = %d, want succeeded with 3", st.status, st.chunksSent)
	}
}

// TestWorker_SlackStaleClaimStopsWithoutResult checks that a worker whose claim was taken
// by another (after a stuck reset) stops sending when its progress write is refused and
// writes no result over the new claim.
func TestWorker_SlackStaleClaimStopsWithoutResult(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()

	// The receiver holds the first chunk until the test has taken the claim away.
	firstInFlight := make(chan struct{}, 1)
	reclaimed := make(chan struct{})
	var reclaimedOnce sync.Once
	releaseFirst := func() { reclaimedOnce.Do(func() { close(reclaimed) }) }
	recv := newWebhookReceiver(t, func(n int, _ http.ResponseWriter) {
		if n == 1 {
			firstInFlight <- struct{}{}
			<-reclaimed
		}
	})
	// Cleanups run last first, so a held request is released before the receiver closes.
	t.Cleanup(releaseFirst)
	_, _, id := queueSlackAlert(t, s, ctx, "SlackStaleClaim", recv.URL)
	makeDue(t, s, ctx, id)

	w := newSlackTestWorker(t, s, 3, recv.URL)
	logs := notify.CaptureLog(w)
	notify.StartClaim(ctx, w)
	waitOrFail(t, firstInFlight, "the first chunk reaching the receiver")

	// While the first chunk is in flight, stuck-delivery recovery returns the row to
	// pending and another worker claims it.
	if err := s.ResetStuckDeliveries(ctx, -time.Minute); err != nil {
		t.Fatalf("ResetStuckDeliveries: %v", err)
	}
	secondClaim := s.ClaimDeliveryWhenDue(t, ctx, id)
	releaseFirst()
	notify.WaitForDeliveries(w)

	assertLogged(t, logs, slog.LevelWarn, "delivery no longer processing under this claim; result not recorded",
		"id="+id.String(), `result="sending stopped"`)
	if n := len(recv.received()); n != 1 {
		t.Errorf("requests = %d, want 1 (sending stops when the claim is lost)", n)
	}
	st := readChunkedDelivery(t, s, ctx, id)
	if st.status != "processing" || st.attemptCount != 0 || st.chunksSent != 0 || st.lastError.Valid {
		t.Errorf("delivery = status %q, attempt_count %d, chunks_sent %d, last_error %v; want processing, 0, 0, NULL",
			st.status, st.attemptCount, st.chunksSent, st.lastError)
	}
	if !st.lastAttemptedAt.Time.Equal(secondClaim.ClaimedAt) {
		t.Errorf("last_attempted_at = %v, want the second claim's %v", st.lastAttemptedAt.Time, secondClaim.ClaimedAt)
	}
}

// TestWorker_SlackClaimLostAfterSlotGrantSendsNothing covers a worker that stalls after
// its pacing wait for chunk 2 (a long GC pause, CPU starvation) past the stuck
// threshold: stuck-delivery recovery returns the row to pending and another worker
// claims it. The claim renewal before the send is refused, so the first worker sends
// nothing more and writes no result over the new claim.
func TestWorker_SlackClaimLostAfterSlotGrantSendsNothing(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	recv := newWebhookReceiver(t, nil)
	_, _, id := queueSlackAlert(t, s, ctx, "SlackClaimLostAfterGrant", recv.URL)
	makeDue(t, s, ctx, id)

	w := newSlackTestWorker(t, s, 3, recv.URL)
	logs := notify.CaptureLog(w)
	// The worker holds after its pacer grants chunk 2's slot until the test has taken
	// the claim away.
	stalled := make(chan struct{}, 1)
	reclaimed := make(chan struct{})
	var reclaimedOnce sync.Once
	resume := func() { reclaimedOnce.Do(func() { close(reclaimed) }) }
	t.Cleanup(resume)
	notify.AfterSlackGrant(w, 2, func() {
		stalled <- struct{}{}
		<-reclaimed
	})
	notify.StartClaim(ctx, w)
	waitOrFail(t, stalled, "the pacer granting chunk 2's slot")

	if err := s.ResetStuckDeliveries(ctx, -time.Minute); err != nil {
		t.Fatalf("ResetStuckDeliveries: %v", err)
	}
	secondClaim := s.ClaimDeliveryWhenDue(t, ctx, id)
	resume()
	notify.WaitForDeliveries(w)

	assertChunks(t, recv.received(), 1)
	assertLogged(t, logs, slog.LevelWarn, "delivery no longer processing under this claim; result not recorded",
		"id="+id.String(), `result="sending stopped"`)
	st := readChunkedDelivery(t, s, ctx, id)
	if st.status != "processing" || st.attemptCount != 0 || st.chunksSent != 1 || st.lastError.Valid {
		t.Errorf("delivery = status %q, attempt_count %d, chunks_sent %d, last_error %v; want processing, 0, 1, NULL",
			st.status, st.attemptCount, st.chunksSent, st.lastError)
	}
	if !st.lastAttemptedAt.Time.Equal(secondClaim.ClaimedAt) {
		t.Errorf("last_attempted_at = %v, want the second claim's %v", st.lastAttemptedAt.Time, secondClaim.ClaimedAt)
	}
}

// TestWorker_SlackClaimLostAfterRenewalSendsNothing covers a worker that stalls after
// its claim renewal for chunk 2 succeeds and before the send, past the chunk's request
// deadline, while stuck-delivery recovery returns the row to pending and another worker
// claims it. The deadline was set before the renewal, so the chunk is not sent, and the
// worker writes no result over the new claim.
func TestWorker_SlackClaimLostAfterRenewalSendsNothing(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	recv := newWebhookReceiver(t, nil)
	_, _, id := queueSlackAlert(t, s, ctx, "SlackClaimLostAfterRenewal", recv.URL)
	makeDue(t, s, ctx, id)

	w := newSlackTestWorker(t, s, 3, recv.URL)
	logs := notify.CaptureLog(w)
	// Short enough to wait out, long enough that chunk 1's renewal and send fit in it
	// on a loaded host.
	const chunkTimeout = time.Second
	notify.SetChunkRequestTimeout(w, chunkTimeout)
	// The worker holds after chunk 2's renewal until the test has waited past the
	// chunk's deadline and taken the claim away.
	stalled := make(chan struct{}, 1)
	reclaimed := make(chan struct{})
	var reclaimedOnce sync.Once
	resume := func() { reclaimedOnce.Do(func() { close(reclaimed) }) }
	t.Cleanup(resume)
	notify.AfterClaimRenewal(w, 2, func() {
		stalled <- struct{}{}
		<-reclaimed
	})
	notify.StartClaim(ctx, w)
	waitOrFail(t, stalled, "the claim renewal for chunk 2")

	// Request deadlines run on the real clock, so a real wait is needed to pass one.
	time.Sleep(chunkTimeout + 100*time.Millisecond)
	if err := s.ResetStuckDeliveries(ctx, -time.Minute); err != nil {
		t.Fatalf("ResetStuckDeliveries: %v", err)
	}
	secondClaim := s.ClaimDeliveryWhenDue(t, ctx, id)
	resume()
	notify.WaitForDeliveries(w)

	assertChunks(t, recv.received(), 1)
	assertDeliveryFailedLogged(t, logs, id, "chunk 2 of 3: request not sent: context deadline exceeded")
	assertLogged(t, logs, slog.LevelWarn, "delivery no longer processing under this claim; result not recorded",
		"id="+id.String(), "result=retry")
	st := readChunkedDelivery(t, s, ctx, id)
	if st.status != "processing" || st.attemptCount != 0 || st.chunksSent != 1 || st.lastError.Valid {
		t.Errorf("delivery = status %q, attempt_count %d, chunks_sent %d, last_error %v; want processing, 0, 1, NULL",
			st.status, st.attemptCount, st.chunksSent, st.lastError)
	}
	if !st.lastAttemptedAt.Time.Equal(secondClaim.ClaimedAt) {
		t.Errorf("last_attempted_at = %v, want the second claim's %v", st.lastAttemptedAt.Time, secondClaim.ClaimedAt)
	}
}

// TestWorker_SlackClaimRenewalFailureRetriesUnsentChunk checks that a database error
// renewing the claim before chunk 2 sends nothing for that chunk and fails the attempt
// with the chunk named; the retry sends chunk 2 and the rest, so no chunk is sent twice.
func TestWorker_SlackClaimRenewalFailureRetriesUnsentChunk(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	recv := newWebhookReceiver(t, nil)
	_, _, id := queueSlackAlert(t, s, ctx, "SlackRenewalFailure", recv.URL)

	w := newSlackTestWorker(t, s, 3, recv.URL)
	notify.FailClaimRenewalOnce(w, 2, errors.New("connection reset by peer"))
	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)

	assertChunks(t, recv.received(), 1)
	st := readChunkedDelivery(t, s, ctx, id)
	if st.status != "pending" || st.attemptCount != 1 || st.chunksSent != 1 {
		t.Errorf("after failed renewal: status = %q, attempt_count = %d, chunks_sent = %d, want pending, 1, 1",
			st.status, st.attemptCount, st.chunksSent)
	}
	const wantErr = "chunk 2 of 3: renew claim: connection reset by peer"
	if st.lastError.String != wantErr {
		t.Errorf("last_error = %q, want %q", st.lastError.String, wantErr)
	}
	assertDeliveryFailedLogged(t, logs, id, wantErr)
	if want := "chunk 2 of 3: " + notify.ErrCauseWithheld.Error(); st.lastErrorForOrg.String != want {
		t.Errorf("last_error_for_org = %q, want %q", st.lastErrorForOrg.String, want)
	}

	retryNow(t, s, ctx, w, id)

	assertChunks(t, recv.received(), 1, 2, 3)
	if st := readChunkedDelivery(t, s, ctx, id); st.status != "succeeded" || st.chunksSent != 3 {
		t.Errorf("after retry: status = %q, chunks_sent = %d, want succeeded with 3", st.status, st.chunksSent)
	}
}

// deadlineRecorder is an http.RoundTripper that records, for each request, how long
// before its context's deadline it was sent, and whether it had one.
type deadlineRecorder struct {
	base      http.RoundTripper
	mu        sync.Mutex
	remaining []time.Duration // -1 for a request with no deadline
}

func (d *deadlineRecorder) RoundTrip(req *http.Request) (*http.Response, error) {
	remaining := time.Duration(-1)
	if deadline, ok := req.Context().Deadline(); ok {
		remaining = time.Until(deadline)
	}
	d.mu.Lock()
	d.remaining = append(d.remaining, remaining)
	d.mu.Unlock()
	return d.base.RoundTrip(req)
}

// TestWorker_SlackChunkRequestHasDeadline checks that each chunk's request carries a
// deadline of at most the webhook client timeout, even from a client with no timeout of
// its own, so no request outlives the claim.
func TestWorker_SlackChunkRequestHasDeadline(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	recv := newWebhookReceiver(t, nil)
	_, _, id := queueSlackAlert(t, s, ctx, "SlackChunkDeadline", recv.URL)

	recorder := &deadlineRecorder{base: testutil.NewOwnTransport(t)}
	w := newTestWorker(s, &http.Client{Transport: recorder}, notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         3,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 4,
	})
	notify.UseSlackPacer(w, time.Second, notify.NewSteppingClock(pacerStart, 0))
	runClaimUntilAttempted(t, s, ctx, w)

	assertChunks(t, recv.received(), 1, 2, 3)
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	if len(recorder.remaining) != 3 {
		t.Fatalf("requests = %d, want 3", len(recorder.remaining))
	}
	for i, remaining := range recorder.remaining {
		if remaining < 0 || remaining > notify.OutboundClientTimeout {
			t.Errorf("chunk %d sent %v before its deadline (-1: none), want a deadline within %v", i+1, remaining, notify.OutboundClientTimeout)
		}
	}
	if st := readChunkedDelivery(t, s, ctx, id); st.status != "succeeded" {
		t.Errorf("status = %q, want succeeded", st.status)
	}
}

// TestWorker_SlackProgressWriteFailureResendsChunk checks at-least-once delivery: a
// chunk the receiver accepted whose progress write failed is sent once more on retry.
func TestWorker_SlackProgressWriteFailureResendsChunk(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	recv := newWebhookReceiver(t, nil)
	_, _, id := queueSlackAlert(t, s, ctx, "SlackProgressWrite", recv.URL)

	w := newSlackTestWorker(t, s, 3, recv.URL)
	notify.FailChunkProgressOnce(w, 2, errors.New("connection reset by peer"))
	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)

	assertChunks(t, recv.received(), 1, 2)
	st := readChunkedDelivery(t, s, ctx, id)
	if st.status != "pending" || st.chunksSent != 1 {
		t.Errorf("after failed progress write: status = %q, chunks_sent = %d, want pending with 1", st.status, st.chunksSent)
	}
	const wantErr = "chunk 2 of 3: record progress: connection reset by peer"
	if st.lastError.String != wantErr {
		t.Errorf("last_error = %q, want %q", st.lastError.String, wantErr)
	}
	assertDeliveryFailedLogged(t, logs, id, wantErr)
	// A database error is not the org's to read, but which chunk failed is.
	if want := "chunk 2 of 3: " + notify.ErrCauseWithheld.Error(); st.lastErrorForOrg.String != want {
		t.Errorf("last_error_for_org = %q, want %q", st.lastErrorForOrg.String, want)
	}

	retryNow(t, s, ctx, w, id)

	assertChunks(t, recv.received(), 1, 2, 2, 3)
	if st := readChunkedDelivery(t, s, ctx, id); st.status != "succeeded" || st.chunksSent != 3 {
		t.Errorf("after retry: status = %q, chunks_sent = %d, want succeeded with 3", st.status, st.chunksSent)
	}
}

// TestWorker_SlackRateLimitedChunkRetriesAfter checks that a chunk answered 429 puts
// the retry no earlier than its Retry-After, with the chunks before it kept.
func TestWorker_SlackRateLimitedChunkRetriesAfter(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	recv := newWebhookReceiver(t, func(n int, w http.ResponseWriter) {
		if n == 2 {
			w.Header().Set("Retry-After", "300")
			w.WriteHeader(http.StatusTooManyRequests)
		}
	})
	_, _, id := queueSlackAlert(t, s, ctx, "SlackRateLimited", recv.URL)

	w := newSlackTestWorker(t, s, 3, recv.URL)
	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)

	assertChunks(t, recv.received(), 1, 2)
	st := readChunkedDelivery(t, s, ctx, id)
	if st.status != "pending" || st.chunksSent != 1 {
		t.Errorf("status = %q, chunks_sent = %d, want pending with 1", st.status, st.chunksSent)
	}
	const wantErr = "chunk 2 of 3: webhook POST: unexpected status 429"
	if st.lastError.String != wantErr {
		t.Errorf("last_error = %q, want %q", st.lastError.String, wantErr)
	}
	assertDeliveryFailedLogged(t, logs, id, wantErr)
	if st.backoffSeconds < 300 || st.backoffSeconds >= 375 {
		t.Errorf("backoff = %.3fs, want within [300s, 375s) from Retry-After and its jitter", st.backoffSeconds)
	}
}

// TestWorker_SlackRetryAfterBeyondLimitFailsDelivery checks that a chunk answered 429
// with a wait longer than one hour fails the delivery at once, with the chunk and the
// wait named in the error org members read.
func TestWorker_SlackRetryAfterBeyondLimitFailsDelivery(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	recv := newWebhookReceiver(t, func(n int, w http.ResponseWriter) {
		if n == 2 {
			w.Header().Set("Retry-After", "7200")
			w.WriteHeader(http.StatusTooManyRequests)
		}
	})
	_, _, id := queueSlackAlert(t, s, ctx, "SlackRetryAfterBeyondLimit", recv.URL)

	w := newSlackTestWorker(t, s, 3, recv.URL)
	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)

	assertChunks(t, recv.received(), 1, 2)
	st := readChunkedDelivery(t, s, ctx, id)
	if st.status != "failed" || st.attemptCount != 1 || st.chunksSent != 1 {
		t.Errorf("status = %q, attempt_count = %d, chunks_sent = %d, want failed, 1, 1", st.status, st.attemptCount, st.chunksSent)
	}
	const want = "chunk 2 of 3: webhook POST: unexpected status 429; receiver asked to retry after 7200s, longer than the 1h limit"
	if st.lastError.String != want || st.lastErrorForOrg.String != want {
		t.Errorf("last_error = %q, last_error_for_org = %q, want both %q", st.lastError.String, st.lastErrorForOrg.String, want)
	}
	assertLogged(t, logs, slog.LevelWarn, "permanent delivery failure", "id="+id.String(), "err="+strconv.Quote(want))
}

// TestWorker_SlackAttemptBudgetReleasesDelivery checks that an attempt sends no chunk
// whose slot comes after its time budget: the delivery goes back to pending, due a
// second later, with its progress kept and no attempt or error counted, and the next
// claim sends the rest. Each message takes 20s on the test clock, so the slots for the
// first two chunks are within the 30s budget and the third's is not.
func TestWorker_SlackAttemptBudgetReleasesDelivery(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	recv := newWebhookReceiver(t, nil)
	_, _, id := queueSlackAlert(t, s, ctx, "SlackBudget", recv.URL)

	w := newSlackTestWorker(t, s, 3, recv.URL)
	notify.UseSlackPacer(w, time.Second, notify.NewSteppingClock(pacerStart, 20*time.Second))
	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)

	assertChunks(t, recv.received(), 1, 2)
	st := readChunkedDelivery(t, s, ctx, id)
	if st.status != "pending" || st.attemptCount != 0 || st.chunksSent != 2 || st.lastError.Valid || st.lastErrorForOrg.Valid {
		t.Errorf("after the budget: status %q, attempt_count %d, chunks_sent %d, last_error %v, last_error_for_org %v; want pending, 0, 2, NULL, NULL",
			st.status, st.attemptCount, st.chunksSent, st.lastError, st.lastErrorForOrg)
	}
	// The third chunk's slot was free, but only after the deadline: the shortest delay.
	if st.backoffSeconds != 1 {
		t.Errorf("released delivery is due %.3fs after release, want 1s", st.backoffSeconds)
	}
	assertLogged(t, logs, slog.LevelInfo, "delivery attempt time budget used; delivery returned to pending to send the rest",
		"id="+id.String(), "chunks_left=1")

	retryNow(t, s, ctx, w, id)

	assertChunks(t, recv.received(), 1, 2, 3)
	if st := readChunkedDelivery(t, s, ctx, id); st.status != "succeeded" || st.attemptCount != 0 || st.chunksSent != 3 {
		t.Errorf("after the next claim: status %q, attempt_count %d, chunks_sent %d; want succeeded, 0, 3",
			st.status, st.attemptCount, st.chunksSent)
	}
}

// TestWorker_SlackSlotAfterBudgetSendsNothing checks that an attempt whose URL's next
// slot is after its time budget sends nothing and does not wait: the delivery goes back
// to pending, due when that slot is free, with no attempt, progress or error counted.
// The pacer's interval is a minute, and another message to the URL has just taken its
// slot.
func TestWorker_SlackSlotAfterBudgetSendsNothing(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	recv := newWebhookReceiver(t, nil)
	_, _, id := queueSlackAlert(t, s, ctx, "SlackSlotAfterBudget", recv.URL)

	w := newSlackTestWorker(t, s, 3, recv.URL)
	clock := notify.NewSteppingClock(pacerStart, 0)
	notify.UseSlackPacer(w, time.Minute, clock)
	if err := notify.TakeSlackSlot(w, recv.URL); err != nil {
		t.Fatalf("TakeSlackSlot: %v", err)
	}
	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)

	if n := len(recv.received()); n != 0 {
		t.Errorf("requests = %d, want 0", n)
	}
	if wakes := clock.Wakes(); len(wakes) != 0 {
		t.Errorf("the attempt waited for slots %v, want no wait", wakes)
	}
	st := readChunkedDelivery(t, s, ctx, id)
	if st.status != "pending" || st.attemptCount != 0 || st.chunksSent != 0 || st.lastError.Valid || st.lastErrorForOrg.Valid {
		t.Errorf("after the attempt: status %q, attempt_count %d, chunks_sent %d, last_error %v, last_error_for_org %v; want pending, 0, 0, NULL, NULL",
			st.status, st.attemptCount, st.chunksSent, st.lastError, st.lastErrorForOrg)
	}
	if st.backoffSeconds != 60 {
		t.Errorf("released delivery is due %.3fs after release, want 60s, when the slot is free", st.backoffSeconds)
	}
	assertLogged(t, logs, slog.LevelInfo, "delivery attempt time budget used; delivery returned to pending to send the rest",
		"id="+id.String(), "chunks_left=3")

	// Once the slot is free, the next claim sends the first chunk; the second's slot is
	// a minute later, after that attempt's budget.
	clock.Set(pacerStart.Add(time.Minute))
	retryNow(t, s, ctx, w, id)

	assertChunks(t, recv.received(), 1)
	if st := readChunkedDelivery(t, s, ctx, id); st.status != "pending" || st.attemptCount != 0 || st.chunksSent != 1 {
		t.Errorf("after the next claim: status %q, attempt_count %d, chunks_sent %d; want pending, 0, 1",
			st.status, st.attemptCount, st.chunksSent)
	}
}

// TestWorker_SlackClaimLostWhileWaitingForSlotSendsNothing covers a delivery whose claim
// is lost while it waits for a pacing slot: stuck-delivery recovery returns it to
// pending and another worker claims it. The wait wakes with the clock past the stuck
// threshold, and so past the attempt's deadline: the first worker sends nothing and
// writes no result over the new claim.
func TestWorker_SlackClaimLostWhileWaitingForSlotSendsNothing(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	recv := newWebhookReceiver(t, nil)
	_, _, id := queueSlackAlert(t, s, ctx, "SlackClaimLostWaiting", recv.URL)
	makeDue(t, s, ctx, id)

	w := newSlackTestWorker(t, s, 3, recv.URL)
	clock := notify.NewManualClock(pacerStart)
	notify.UseSlackPacer(w, time.Second, clock)
	// Another message to the URL has just taken its slot, so the first chunk waits.
	if err := notify.TakeSlackSlot(w, recv.URL); err != nil {
		t.Fatalf("TakeSlackSlot: %v", err)
	}
	logs := notify.CaptureLog(w)
	notify.StartClaim(ctx, w)
	if !clock.AwaitSleepers(1, slotTestTimeout) {
		t.Fatalf("the first chunk did not wait for its slot within %v", slotTestTimeout)
	}

	if err := s.ResetStuckDeliveries(ctx, -time.Minute); err != nil {
		t.Fatalf("ResetStuckDeliveries: %v", err)
	}
	secondClaim := s.ClaimDeliveryWhenDue(t, ctx, id)
	clock.Advance(pacerStart.Add(3 * time.Minute))
	notify.WaitForDeliveries(w)

	if n := len(recv.received()); n != 0 {
		t.Errorf("requests = %d, want 0 (no chunk is sent after the attempt's deadline)", n)
	}
	assertLogged(t, logs, slog.LevelWarn, "delivery no longer processing under this claim; result not recorded",
		"id="+id.String(), "result=released")
	st := readChunkedDelivery(t, s, ctx, id)
	if st.status != "processing" || st.attemptCount != 0 || st.chunksSent != 0 || st.lastError.Valid {
		t.Errorf("delivery = status %q, attempt_count %d, chunks_sent %d, last_error %v; want processing, 0, 0, NULL",
			st.status, st.attemptCount, st.chunksSent, st.lastError)
	}
	if !st.lastAttemptedAt.Time.Equal(secondClaim.ClaimedAt) {
		t.Errorf("last_attempted_at = %v, want the second claim's %v", st.lastAttemptedAt.Time, secondClaim.ClaimedAt)
	}
}

// TestWorker_SlackPacesMessagesPerDestination checks that two deliveries to one URL
// sent at once share that URL's pace, and that another URL is not held up by them. The
// clock moves only when the test moves it.
func TestWorker_SlackPacesMessagesPerDestination(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	shared := newWebhookReceiver(t, nil)
	otherSent := make(chan struct{}, 1)
	other := newWebhookReceiver(t, func(int, http.ResponseWriter) { otherSent <- struct{}{} })

	org := s.MustCreateOrg(t, ctx, "SlackPacingOrg")
	sharedChan := createSlackChannel(t, s, ctx, org.ID, "SlackPacingShared", shared.URL)
	first := queueAlertCVEs(t, s, ctx, org.ID, sharedChan, "SlackPacingFirst", slackTestCVEs)
	second := queueAlertCVEs(t, s, ctx, org.ID, sharedChan, "SlackPacingSecond", slackTestCVEs)
	otherChan := createSlackChannel(t, s, ctx, org.ID, "SlackPacingOther", other.URL)
	third := queueAlertCVEs(t, s, ctx, org.ID, otherChan, "SlackPacingThird", 1)
	for _, id := range []uuid.UUID{first, second, third} {
		makeDue(t, s, ctx, id)
	}

	// MaxConcurrentPerOrg is 4, so one claim starts all three deliveries at once.
	w := newSlackTestWorker(t, s, 3, shared.URL, other.URL)
	clock := notify.NewManualClock(pacerStart)
	notify.UseSlackPacer(w, time.Second, clock)
	grants := notify.RecordSlackGrants(w)
	notify.StartClaim(ctx, w)

	// The other URL's message is sent while the clock has not moved: it does not wait
	// for the shared URL's slots.
	waitOrFail(t, otherSent, "the other URL's message")

	// Whenever a message waits for its slot, move the clock to the earliest slot asked
	// for, until every delivery has finished.
	finished := make(chan struct{})
	go func() {
		notify.WaitForDeliveries(w)
		close(finished)
	}()
	timeout := time.After(slotTestTimeout)
	for running := true; running; {
		select {
		case <-finished:
			running = false
		case <-clock.Sleeping():
			clock.AdvanceToEarliestSleeper()
		case <-timeout:
			t.Fatalf("deliveries did not finish within %v", slotTestTimeout)
		}
	}

	for _, id := range []uuid.UUID{first, second, third} {
		if st := readChunkedDelivery(t, s, ctx, id); st.status != "succeeded" {
			t.Errorf("delivery %v status = %q, want succeeded", id, st.status)
		}
	}
	if n := len(shared.received()); n != 6 {
		t.Fatalf("messages to the shared URL = %d, want 6", n)
	}
	if n := len(other.received()); n != 1 {
		t.Fatalf("messages to the other URL = %d, want 1", n)
	}

	// One grant per message, read on the clock when granted. The shared URL's grants are
	// a second apart, though two deliveries asked for them.
	var sharedAt []time.Time
	var otherAt []time.Time
	for _, g := range grants() {
		switch g.Destination {
		case shared.URL:
			sharedAt = append(sharedAt, g.At)
		case other.URL:
			otherAt = append(otherAt, g.At)
		default:
			t.Errorf("grant for unexpected destination %q", g.Destination)
		}
	}
	if len(otherAt) != 1 || !otherAt[0].Equal(pacerStart) {
		t.Errorf("other URL's grants = %v, want one at %v", otherAt, pacerStart)
	}
	if len(sharedAt) != 6 || !sharedAt[0].Equal(pacerStart) {
		t.Fatalf("shared URL's grants = %v, want 6, the first at %v", sharedAt, pacerStart)
	}
	for i := 1; i < len(sharedAt); i++ {
		if gap := sharedAt[i].Sub(sharedAt[i-1]); gap < time.Second {
			t.Errorf("shared URL grants %v and %v are %v apart, want at least 1s", sharedAt[i-1], sharedAt[i], gap)
		}
	}
}

// TestWorker_SlackAllChunksAlreadySentCompletes covers a delivery whose every chunk was
// recorded but whose result was not: the next attempt sends nothing and completes it.
func TestWorker_SlackAllChunksAlreadySentCompletes(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	recv := newWebhookReceiver(t, nil)
	_, _, id := queueSlackAlert(t, s, ctx, "SlackAllSent", recv.URL)

	// An earlier claim recorded every chunk as sent and was released before it
	// recorded the result.
	claim := s.ClaimDeliveryWhenDue(t, ctx, id)
	destination := slackDestination(recv.URL)
	if alreadySent, owned, err := s.BeginChunkedDelivery(ctx, claim, destination); err != nil || !owned || alreadySent != 0 {
		t.Fatalf("BeginChunkedDelivery = (%d, %v, %v), want (0, true, nil)", alreadySent, owned, err)
	}
	for sent := 1; sent <= 3; sent++ {
		if owned, err := s.RecordChunkSent(ctx, claim, destination, sent); err != nil || !owned {
			t.Fatalf("RecordChunkSent(%d) = (%v, %v), want owned", sent, owned, err)
		}
	}
	if owned, err := s.ReleaseDelivery(ctx, claim, 0); err != nil || !owned {
		t.Fatalf("ReleaseDelivery = (%v, %v), want owned", owned, err)
	}

	w := newSlackTestWorker(t, s, 3, recv.URL)
	retryNow(t, s, ctx, w, id)

	if n := len(recv.received()); n != 0 {
		t.Errorf("requests = %d, want 0", n)
	}
	if st := readChunkedDelivery(t, s, ctx, id); st.status != "succeeded" {
		t.Errorf("delivery status = %q, want succeeded", st.status)
	}
}

// TestWorker_SlackFormatChangedToJSONSendsOneRequest checks that the json format ignores
// chunk progress: after a channel moves from slack to json, the retry sends the whole
// payload in one request.
func TestWorker_SlackFormatChangedToJSONSendsOneRequest(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	recv := newWebhookReceiver(t, failRequest(2, http.StatusInternalServerError))
	orgID, chanID, id := queueSlackAlert(t, s, ctx, "SlackToJSON", recv.URL)

	w := newSlackTestWorker(t, s, 3, recv.URL)
	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)
	if st := readChunkedDelivery(t, s, ctx, id); st.chunksSent != 1 {
		t.Fatalf("chunks_sent after failed chunk = %d, want 1", st.chunksSent)
	}
	assertDeliveryFailedLogged(t, logs, id, "chunk 2 of 3: webhook POST: unexpected status 500")

	cfg, _ := json.Marshal(map[string]string{"url": recv.URL, "format": notify.WebhookFormatJSON})
	if _, _, err := s.UpdateNotificationChannel(ctx, orgID, chanID, func(channel *store.NotificationChannelRow) error {
		channel.Name, channel.Config = "SlackToJSONChan", cfg
		return nil
	}); err != nil {
		t.Fatalf("UpdateNotificationChannel: %v", err)
	}
	retryNow(t, s, ctx, w, id)

	bodies := recv.received()
	if len(bodies) != 3 {
		t.Fatalf("requests = %d, want 3 (two Slack messages, then one json request)", len(bodies))
	}
	var cves []map[string]any
	if err := json.Unmarshal(bodies[2], &cves); err != nil {
		t.Fatalf("json request body is not a CVE array: %v: %s", err, bodies[2])
	}
	if len(cves) != slackTestCVEs {
		t.Errorf("json request lists %d CVEs, want %d", len(cves), slackTestCVEs)
	}
	if st := readChunkedDelivery(t, s, ctx, id); st.status != "succeeded" {
		t.Errorf("delivery status = %q, want succeeded", st.status)
	}
}

// TestWorker_SlackRenderErrorFailsPermanently checks that a payload the Slack renderer
// cannot read fails the delivery at once, before any chunk progress or request.
func TestWorker_SlackRenderErrorFailsPermanently(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	recv := newWebhookReceiver(t, nil)

	org := s.MustCreateOrg(t, ctx, "SlackRenderErrorOrg")
	chanID := createSlackChannel(t, s, ctx, org.ID, "SlackRenderErrorChan", recv.URL)
	report, err := s.CreateScheduledReport(ctx, org.ID, store.CreateScheduledReportParams{
		Name:          "SlackRenderErrorReport",
		ScheduledTime: "08:00:00",
		Timezone:      "UTC",
		NextRunAt:     time.Now().Add(24 * time.Hour),
		SendOnEmpty:   true,
		Status:        "active",
	})
	if err != nil {
		t.Fatalf("CreateScheduledReport: %v", err)
	}
	if err := s.InsertDigestDelivery(ctx, org.ID, report.ID, chanID, json.RawMessage(`null`)); err != nil {
		t.Fatalf("InsertDigestDelivery: %v", err)
	}
	var id uuid.UUID
	if err := s.DB().QueryRowContext(ctx,
		"SELECT id FROM notification_deliveries WHERE report_id = $1", report.ID).Scan(&id); err != nil {
		t.Fatalf("read delivery id: %v", err)
	}

	w := newSlackTestWorker(t, s, 3, recv.URL)
	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)

	if n := len(recv.received()); n != 0 {
		t.Errorf("requests = %d, want 0", n)
	}
	st := readChunkedDelivery(t, s, ctx, id)
	if st.status != "failed" || st.attemptCount != 1 || st.destination.Valid {
		t.Errorf("delivery = status %q, attempt_count %d, chunks_destination %v; want failed, 1, NULL",
			st.status, st.attemptCount, st.destination)
	}
	const wantErr = "render slack messages: slack: digest payload is null"
	if st.lastError.String != wantErr {
		t.Errorf("last_error = %q, want %q", st.lastError.String, wantErr)
	}
	assertLogged(t, logs, slog.LevelWarn, "permanent delivery failure", "id="+id.String(), "err="+strconv.Quote(wantErr))
}

// TestWorker_SlackTitles checks the heading of each delivery kind: the rule name for a
// resolution and the report name for a digest.
func TestWorker_SlackTitles(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	recv := newWebhookReceiver(t, nil)

	org := s.MustCreateOrg(t, ctx, "SlackTitlesOrg")
	chanID := createSlackChannel(t, s, ctx, org.ID, "SlackTitlesChan", recv.URL)

	rule := mustCreateAlertRule(t, s, ctx, org.ID, "SlackTitlesRule")
	if _, err := s.BindChannelToRule(ctx, rule.ID, chanID, org.ID); err != nil {
		t.Fatalf("BindChannelToRule: %v", err)
	}
	resolved, _ := json.Marshal(map[string]string{"cve_id": "CVE-2025-9030", "reason": "no longer matches"})
	if err := s.UpsertResolutionDelivery(ctx, org.ID, rule.ID, chanID, resolved, 0); err != nil {
		t.Fatalf("UpsertResolutionDelivery: %v", err)
	}

	report, err := s.CreateScheduledReport(ctx, org.ID, store.CreateScheduledReportParams{
		Name:          "SlackTitlesReport",
		ScheduledTime: "08:00:00",
		Timezone:      "UTC",
		NextRunAt:     time.Now().Add(24 * time.Hour),
		SendOnEmpty:   true,
		Status:        "active",
	})
	if err != nil {
		t.Fatalf("CreateScheduledReport: %v", err)
	}
	digest, _ := json.Marshal(map[string]any{
		"total_count": 1,
		"cves":        []map[string]any{{"cve_id": "CVE-2025-9031", "severity": "CRITICAL"}},
	})
	if err := s.InsertDigestDelivery(ctx, org.ID, report.ID, chanID, digest); err != nil {
		t.Fatalf("InsertDigestDelivery: %v", err)
	}

	w := newSlackTestWorker(t, s, 3, recv.URL)
	runClaimUntilAttempted(t, s, ctx, w)

	bodies := recv.received()
	if len(bodies) != 2 {
		t.Fatalf("requests = %d, want 2", len(bodies))
	}
	joined := string(bytes.Join(bodies, []byte("\n")))
	for _, want := range []string{`"SlackTitlesRule: 1 CVE(s) resolved"`, `"SlackTitlesReport: 1 CVE(s)"`} {
		if !strings.Contains(joined, want) {
			t.Errorf("no message heads with %s:\n%s", want, joined)
		}
	}
}
