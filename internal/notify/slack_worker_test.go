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

// pacerStart is the fixed time a test pacer clock reads.
var pacerStart = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

// fixedPacerClock is a pacer clock that always reads pacerStart. Its waits return at
// once and record the wake time each asked for.
type fixedPacerClock struct {
	mu    sync.Mutex
	wakes []time.Time
}

func (*fixedPacerClock) Now() time.Time { return pacerStart }

func (c *fixedPacerClock) SleepUntil(_ context.Context, t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.wakes = append(c.wakes, t)
	return nil
}

func (c *fixedPacerClock) recorded() []time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.wakes)
}

// steppingPacerClock is a pacer clock whose time moves only in its waits: each wait
// returns step after the later of now and the wake time asked for, as if each message
// took step to send.
type steppingPacerClock struct {
	mu   sync.Mutex
	now  time.Time
	step time.Duration
}

func (c *steppingPacerClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *steppingPacerClock) SleepUntil(_ context.Context, t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if t.After(c.now) {
		c.now = t
	}
	c.now = c.now.Add(c.step)
	return nil
}

// leapingPacerClock is a pacer clock that moves on by leap at every reading, so time
// has always passed since the reading before. Its waits return at once.
type leapingPacerClock struct {
	mu   sync.Mutex
	now  time.Time
	leap time.Duration
}

func (c *leapingPacerClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(c.leap)
	return c.now
}

func (*leapingPacerClock) SleepUntil(context.Context, time.Time) error { return nil }

// slackReceiver stands in for a Slack incoming webhook. It records each request and
// answers with respond, given the request's number counted from 1; a nil respond, or
// one that writes nothing, answers 200.
type slackReceiver struct {
	*httptest.Server
	mu      sync.Mutex
	bodies  [][]byte
	headers []http.Header
}

func newSlackReceiver(t *testing.T, respond func(n int, w http.ResponseWriter)) *slackReceiver {
	t.Helper()
	r := &slackReceiver{}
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
func (r *slackReceiver) received() [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.bodies)
}

// receivedHeaders returns the request headers received so far, in order.
func (r *slackReceiver) receivedHeaders() []http.Header {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.headers)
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
	row, _, err := s.CreateNotificationChannel(ctx, orgID, name, "webhook", json.RawMessage(cfg))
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
	if err := s.BindChannelToRule(ctx, rule.ID, chanID, orgID); err != nil {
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
// fixed clock, so no test waits.
func newSlackTestWorker(s *testutil.TestDB, maxAttempts int) (*notify.Worker, *fixedPacerClock) {
	w := newTestWorker(s, plainHTTPClient(), notify.WorkerConfig{
		ClaimBatchSize:      10,
		MaxAttempts:         maxAttempts,
		BackoffBaseSeconds:  1,
		MaxConcurrentPerOrg: 4,
	})
	clock := &fixedPacerClock{}
	notify.UseSlackPacer(w, time.Second, clock)
	return w, clock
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

// slackDeliveryState is the part of a delivery row the Slack tests check.
type slackDeliveryState struct {
	status          string
	attemptCount    int
	chunksSent      int
	destination     sql.NullString
	lastError       sql.NullString
	lastErrorForOrg sql.NullString
	lastAttemptedAt sql.NullTime
	backoffSeconds  float64 // send_after - updated_at: a retry's backoff
}

func readSlackDelivery(t *testing.T, s *testutil.TestDB, ctx context.Context, id uuid.UUID) slackDeliveryState {
	t.Helper()
	var st slackDeliveryState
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
	return notify.ChunkDestination(notify.WebhookConfig{URL: url, Format: notify.WebhookFormatSlack})
}

func TestWorker_SlackSendsChunksInOrder(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	recv := newSlackReceiver(t, nil)
	_, _, id := queueSlackAlert(t, s, ctx, "SlackOrder", recv.URL)

	w, _ := newSlackTestWorker(s, 3)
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
	st := readSlackDelivery(t, s, ctx, id)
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
	recv := newSlackReceiver(t, failRequest(2, http.StatusInternalServerError))
	_, _, id := queueSlackAlert(t, s, ctx, "SlackResume", recv.URL)

	w, _ := newSlackTestWorker(s, 3)
	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)

	assertChunks(t, recv.received(), 1, 2)
	st := readSlackDelivery(t, s, ctx, id)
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
	st = readSlackDelivery(t, s, ctx, id)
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
	oldRecv := newSlackReceiver(t, failRequest(2, http.StatusInternalServerError))
	newRecv := newSlackReceiver(t, nil)
	orgID, chanID, id := queueSlackAlert(t, s, ctx, "SlackMoved", oldRecv.URL)

	w, _ := newSlackTestWorker(s, 3)
	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)
	if st := readSlackDelivery(t, s, ctx, id); st.chunksSent != 1 {
		t.Fatalf("chunks_sent after failed chunk = %d, want 1", st.chunksSent)
	}
	assertDeliveryFailedLogged(t, logs, id, "chunk 2 of 3: webhook POST: unexpected status 500")

	cfg, _ := json.Marshal(map[string]string{"url": newRecv.URL, "format": notify.WebhookFormatSlack})
	if _, err := s.UpdateNotificationChannel(ctx, orgID, chanID, store.UpdateNotificationChannelParams{
		Name: "SlackMovedChan", Config: cfg,
	}); err != nil {
		t.Fatalf("UpdateNotificationChannel: %v", err)
	}
	retryNow(t, s, ctx, w, id)

	if n := len(oldRecv.received()); n != 2 {
		t.Errorf("requests to the old URL = %d, want 2 (first attempt only)", n)
	}
	assertChunks(t, newRecv.received(), 1, 2, 3)
	st := readSlackDelivery(t, s, ctx, id)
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
	recv := newSlackReceiver(t, failRequest(2, http.StatusInternalServerError))
	orgID, _, id := queueSlackAlert(t, s, ctx, "SlackReplay", recv.URL)

	// One attempt allowed, so the failed chunk fails the delivery for good.
	w, _ := newSlackTestWorker(s, 1)
	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)
	if st := readSlackDelivery(t, s, ctx, id); st.status != "failed" || st.chunksSent != 1 {
		t.Fatalf("after failed chunk: status = %q, chunks_sent = %d, want failed with 1", st.status, st.chunksSent)
	}
	assertDeliveryFailedLogged(t, logs, id, "chunk 2 of 3: webhook POST: unexpected status 500")

	if err := s.ReplayDelivery(ctx, id, orgID); err != nil {
		t.Fatalf("ReplayDelivery: %v", err)
	}
	retryNow(t, s, ctx, w, id)

	assertChunks(t, recv.received(), 1, 2, 1, 2, 3)
	if st := readSlackDelivery(t, s, ctx, id); st.status != "succeeded" || st.chunksSent != 3 {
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
	recv := newSlackReceiver(t, func(n int, _ http.ResponseWriter) {
		if n == 1 {
			firstInFlight <- struct{}{}
			<-reclaimed
		}
	})
	// Cleanups run last first, so a held request is released before the receiver closes.
	t.Cleanup(releaseFirst)
	_, _, id := queueSlackAlert(t, s, ctx, "SlackStaleClaim", recv.URL)
	// Due well before the claim's now(), whatever the clock does, so one claim takes it.
	if _, err := s.DB().ExecContext(ctx,
		"UPDATE notification_deliveries SET send_after = now() - interval '1 minute' WHERE id = $1", id); err != nil {
		t.Fatalf("make delivery due: %v", err)
	}

	w, _ := newSlackTestWorker(s, 3)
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
	st := readSlackDelivery(t, s, ctx, id)
	if st.status != "processing" || st.attemptCount != 0 || st.chunksSent != 0 || st.lastError.Valid {
		t.Errorf("delivery = status %q, attempt_count %d, chunks_sent %d, last_error %v; want processing, 0, 0, NULL",
			st.status, st.attemptCount, st.chunksSent, st.lastError)
	}
	if !st.lastAttemptedAt.Time.Equal(secondClaim.ClaimedAt) {
		t.Errorf("last_attempted_at = %v, want the second claim's %v", st.lastAttemptedAt.Time, secondClaim.ClaimedAt)
	}
}

// TestWorker_SlackProgressWriteFailureResendsChunk checks at-least-once delivery: a
// chunk the receiver accepted whose progress write failed is sent once more on retry.
func TestWorker_SlackProgressWriteFailureResendsChunk(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	recv := newSlackReceiver(t, nil)
	_, _, id := queueSlackAlert(t, s, ctx, "SlackProgressWrite", recv.URL)

	w, _ := newSlackTestWorker(s, 3)
	notify.FailChunkProgressOnce(w, 2, errors.New("connection reset by peer"))
	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)

	assertChunks(t, recv.received(), 1, 2)
	st := readSlackDelivery(t, s, ctx, id)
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
	if st := readSlackDelivery(t, s, ctx, id); st.status != "succeeded" || st.chunksSent != 3 {
		t.Errorf("after retry: status = %q, chunks_sent = %d, want succeeded with 3", st.status, st.chunksSent)
	}
}

// TestWorker_SlackRateLimitedChunkRetriesAfter checks that a chunk answered 429 puts
// the retry no earlier than its Retry-After, with the chunks before it kept.
func TestWorker_SlackRateLimitedChunkRetriesAfter(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	recv := newSlackReceiver(t, func(n int, w http.ResponseWriter) {
		if n == 2 {
			w.Header().Set("Retry-After", "300")
			w.WriteHeader(http.StatusTooManyRequests)
		}
	})
	_, _, id := queueSlackAlert(t, s, ctx, "SlackRateLimited", recv.URL)

	w, _ := newSlackTestWorker(s, 3)
	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)

	assertChunks(t, recv.received(), 1, 2)
	st := readSlackDelivery(t, s, ctx, id)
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
	recv := newSlackReceiver(t, func(n int, w http.ResponseWriter) {
		if n == 2 {
			w.Header().Set("Retry-After", "7200")
			w.WriteHeader(http.StatusTooManyRequests)
		}
	})
	_, _, id := queueSlackAlert(t, s, ctx, "SlackRetryAfterBeyondLimit", recv.URL)

	w, _ := newSlackTestWorker(s, 3)
	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)

	assertChunks(t, recv.received(), 1, 2)
	st := readSlackDelivery(t, s, ctx, id)
	if st.status != "failed" || st.attemptCount != 1 || st.chunksSent != 1 {
		t.Errorf("status = %q, attempt_count = %d, chunks_sent = %d, want failed, 1, 1", st.status, st.attemptCount, st.chunksSent)
	}
	const want = "chunk 2 of 3: webhook POST: unexpected status 429; receiver asked to retry after 7200s, longer than the 1h limit"
	if st.lastError.String != want || st.lastErrorForOrg.String != want {
		t.Errorf("last_error = %q, last_error_for_org = %q, want both %q", st.lastError.String, st.lastErrorForOrg.String, want)
	}
	assertLogged(t, logs, slog.LevelWarn, "permanent delivery failure", "id="+id.String(), "err="+strconv.Quote(want))
}

// TestWorker_SlackAttemptBudgetReleasesDelivery checks that an attempt starts no chunk
// once it has run for its time budget: the delivery goes back to pending, due at once,
// with its progress kept and no attempt or error counted, and the next claim sends the
// rest. Each message takes 20s on the test clock, so the budget is used after two.
func TestWorker_SlackAttemptBudgetReleasesDelivery(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	recv := newSlackReceiver(t, nil)
	_, _, id := queueSlackAlert(t, s, ctx, "SlackBudget", recv.URL)

	w, _ := newSlackTestWorker(s, 3)
	notify.UseSlackPacer(w, time.Second, &steppingPacerClock{now: pacerStart, step: 20 * time.Second})
	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)

	assertChunks(t, recv.received(), 1, 2)
	st := readSlackDelivery(t, s, ctx, id)
	if st.status != "pending" || st.attemptCount != 0 || st.chunksSent != 2 || st.lastError.Valid || st.lastErrorForOrg.Valid {
		t.Errorf("after the budget: status %q, attempt_count %d, chunks_sent %d, last_error %v, last_error_for_org %v; want pending, 0, 2, NULL, NULL",
			st.status, st.attemptCount, st.chunksSent, st.lastError, st.lastErrorForOrg)
	}
	if st.backoffSeconds != 0 {
		t.Errorf("released delivery is due %.3fs after release, want at once", st.backoffSeconds)
	}
	assertLogged(t, logs, slog.LevelInfo, "delivery attempt time budget used; delivery returned to pending to send the rest",
		"id="+id.String(), "chunks_left=1")

	retryNow(t, s, ctx, w, id)

	assertChunks(t, recv.received(), 1, 2, 3)
	if st := readSlackDelivery(t, s, ctx, id); st.status != "succeeded" || st.attemptCount != 0 || st.chunksSent != 3 {
		t.Errorf("after the next claim: status %q, attempt_count %d, chunks_sent %d; want succeeded, 0, 3",
			st.status, st.attemptCount, st.chunksSent)
	}
}

// TestWorker_SlackAttemptAlwaysSendsOneChunk checks that an attempt whose time budget is
// already spent at its first check still sends one chunk, so every attempt makes
// progress: the clock moves 31s at each reading, past the 30s budget.
func TestWorker_SlackAttemptAlwaysSendsOneChunk(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	recv := newSlackReceiver(t, nil)
	_, _, id := queueSlackAlert(t, s, ctx, "SlackOneChunk", recv.URL)

	w, _ := newSlackTestWorker(s, 3)
	notify.UseSlackPacer(w, time.Second, &leapingPacerClock{now: pacerStart, leap: 31 * time.Second})
	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)

	assertChunks(t, recv.received(), 1)
	if st := readSlackDelivery(t, s, ctx, id); st.status != "pending" || st.attemptCount != 0 || st.chunksSent != 1 {
		t.Errorf("after the first attempt: status %q, attempt_count %d, chunks_sent %d; want pending, 0, 1",
			st.status, st.attemptCount, st.chunksSent)
	}
	assertLogged(t, logs, slog.LevelInfo, "delivery attempt time budget used; delivery returned to pending to send the rest",
		"id="+id.String(), "chunks_left=2")

	retryNow(t, s, ctx, w, id)
	assertChunks(t, recv.received(), 1, 2)
	retryNow(t, s, ctx, w, id)
	assertChunks(t, recv.received(), 1, 2, 3)
	if st := readSlackDelivery(t, s, ctx, id); st.status != "succeeded" || st.attemptCount != 0 || st.chunksSent != 3 {
		t.Errorf("after three attempts: status %q, attempt_count %d, chunks_sent %d; want succeeded, 0, 3",
			st.status, st.attemptCount, st.chunksSent)
	}
}

// TestWorker_SlackPacesMessagesPerDestination checks that two deliveries to one URL
// sent at once share that URL's pace, and that another URL is not held up by them.
func TestWorker_SlackPacesMessagesPerDestination(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	shared := newSlackReceiver(t, nil)
	other := newSlackReceiver(t, nil)

	org := s.MustCreateOrg(t, ctx, "SlackPacingOrg")
	sharedChan := createSlackChannel(t, s, ctx, org.ID, "SlackPacingShared", shared.URL)
	first := queueAlertCVEs(t, s, ctx, org.ID, sharedChan, "SlackPacingFirst", slackTestCVEs)
	second := queueAlertCVEs(t, s, ctx, org.ID, sharedChan, "SlackPacingSecond", slackTestCVEs)
	otherChan := createSlackChannel(t, s, ctx, org.ID, "SlackPacingOther", other.URL)
	third := queueAlertCVEs(t, s, ctx, org.ID, otherChan, "SlackPacingThird", 1)

	// MaxConcurrentPerOrg is 4, so all three deliveries are sent at once.
	w, clock := newSlackTestWorker(s, 3)
	runClaimUntilAttempted(t, s, ctx, w)

	for _, id := range []uuid.UUID{first, second, third} {
		if st := readSlackDelivery(t, s, ctx, id); st.status != "succeeded" {
			t.Errorf("delivery %v status = %q, want succeeded", id, st.status)
		}
	}
	if n := len(shared.received()); n != 6 {
		t.Fatalf("messages to the shared URL = %d, want 6", n)
	}
	if n := len(other.received()); n != 1 {
		t.Fatalf("messages to the other URL = %d, want 1", n)
	}

	// Each message waited for one slot. The clock reads pacerStart throughout, so the
	// other URL's only slot is pacerStart, and so is the shared URL's first.
	wakes := clock.recorded()
	if len(wakes) != 7 {
		t.Fatalf("pacer waits = %d, want 7 (one per message): %v", len(wakes), wakes)
	}
	slices.SortFunc(wakes, time.Time.Compare)
	if !wakes[0].Equal(pacerStart) || !wakes[1].Equal(pacerStart) {
		t.Fatalf("slots = %v, want two at %v: the other URL's must not wait for the shared URL", wakes, pacerStart)
	}
	sharedSlots := wakes[1:]
	for i := 1; i < len(sharedSlots); i++ {
		if gap := sharedSlots[i].Sub(sharedSlots[i-1]); gap < time.Second {
			t.Errorf("shared URL slots %v and %v are %v apart, want at least 1s", sharedSlots[i-1], sharedSlots[i], gap)
		}
	}
}

// TestWorker_SlackAllChunksAlreadySentCompletes covers a delivery whose every chunk was
// recorded but whose result was not: the next attempt sends nothing and completes it.
func TestWorker_SlackAllChunksAlreadySentCompletes(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	recv := newSlackReceiver(t, nil)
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

	w, _ := newSlackTestWorker(s, 3)
	retryNow(t, s, ctx, w, id)

	if n := len(recv.received()); n != 0 {
		t.Errorf("requests = %d, want 0", n)
	}
	if st := readSlackDelivery(t, s, ctx, id); st.status != "succeeded" {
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
	recv := newSlackReceiver(t, failRequest(2, http.StatusInternalServerError))
	orgID, chanID, id := queueSlackAlert(t, s, ctx, "SlackToJSON", recv.URL)

	w, _ := newSlackTestWorker(s, 3)
	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)
	if st := readSlackDelivery(t, s, ctx, id); st.chunksSent != 1 {
		t.Fatalf("chunks_sent after failed chunk = %d, want 1", st.chunksSent)
	}
	assertDeliveryFailedLogged(t, logs, id, "chunk 2 of 3: webhook POST: unexpected status 500")

	cfg, _ := json.Marshal(map[string]string{"url": recv.URL, "format": notify.WebhookFormatJSON})
	if _, err := s.UpdateNotificationChannel(ctx, orgID, chanID, store.UpdateNotificationChannelParams{
		Name: "SlackToJSONChan", Config: cfg,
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
	if st := readSlackDelivery(t, s, ctx, id); st.status != "succeeded" {
		t.Errorf("delivery status = %q, want succeeded", st.status)
	}
}

// TestWorker_SlackRenderErrorFailsPermanently checks that a payload the Slack renderer
// cannot read fails the delivery at once, before any chunk progress or request.
func TestWorker_SlackRenderErrorFailsPermanently(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	recv := newSlackReceiver(t, nil)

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

	w, _ := newSlackTestWorker(s, 3)
	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)

	if n := len(recv.received()); n != 0 {
		t.Errorf("requests = %d, want 0", n)
	}
	st := readSlackDelivery(t, s, ctx, id)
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
	recv := newSlackReceiver(t, nil)

	org := s.MustCreateOrg(t, ctx, "SlackTitlesOrg")
	chanID := createSlackChannel(t, s, ctx, org.ID, "SlackTitlesChan", recv.URL)

	rule := mustCreateAlertRule(t, s, ctx, org.ID, "SlackTitlesRule")
	if err := s.BindChannelToRule(ctx, rule.ID, chanID, org.ID); err != nil {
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

	w, _ := newSlackTestWorker(s, 3)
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
