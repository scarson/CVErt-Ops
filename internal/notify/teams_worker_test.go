// ABOUTME: Integration tests for Teams delivery in the worker: one message per attempt, resume, pacing, errors.
// ABOUTME: An httptest receiver answers 202 as a Teams workflow does; the pacer's clock moves only when a test moves it.
package notify_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// teamsInterval is the time between two messages to one Teams workflow.
const teamsInterval = 50 * time.Second

// acceptRequest answers a request as a Teams workflow does.
func acceptRequest(_ int, w http.ResponseWriter) { w.WriteHeader(http.StatusAccepted) }

// createTeamsChannel stores a Teams-format webhook channel to url in org.
func createTeamsChannel(t *testing.T, s *testutil.TestDB, ctx context.Context, orgID uuid.UUID, name, url string) uuid.UUID {
	t.Helper()
	cfg, _ := json.Marshal(map[string]string{"url": url, "format": notify.WebhookFormatTeams})
	row, _, err := notify.CreateChannel(s, ctx, orgID, name, "webhook", json.RawMessage(cfg))
	if err != nil {
		t.Fatalf("CreateNotificationChannel: %v", err)
	}
	return row.ID
}

// newTeamsTestWorker returns a worker whose Teams and Slack pacers read clocks that move
// only when a test moves them, and the clock of the Teams pacer.
func newTeamsTestWorker(t *testing.T, s *testutil.TestDB, receiverURL string) (*notify.Worker, *notify.SteppingClock) {
	t.Helper()
	w := newSlackTestWorker(t, s, 3, receiverURL)
	clock := notify.NewSteppingClock(pacerStart, 0)
	notify.UseTeamsPacer(w, clock)
	return w, clock
}

// assertTeamsMessage checks that body is the Teams message numbered k of total and
// lists exactly the CVEs from first to last, out of cves.
func assertTeamsMessage(t *testing.T, body []byte, k, total, first, last, cves int) {
	t.Helper()
	if got := chunkNumbers(t, [][]byte{body}, total)[0]; got != k {
		t.Errorf("message number = %d, want %d", got, k)
	}
	if !bytes.Contains(body, []byte(`"application/vnd.microsoft.card.adaptive"`)) {
		t.Errorf("message %d holds no Adaptive Card: %s", k, body)
	}
	for i := range cves {
		if got, want := bytes.Contains(body, []byte(testCVEID(i))), i >= first && i <= last; got != want {
			t.Errorf("message %d lists %s = %v, want %v", k, testCVEID(i), got, want)
		}
	}
}

// TestWorker_TeamsSendsOneMessagePerAttempt checks that an attempt sends one message and
// returns the delivery to pending, due when the workflow's next slot is free, with no
// attempt or error counted, until every message is sent.
func TestWorker_TeamsSendsOneMessagePerAttempt(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	recv := newWebhookReceiver(t, acceptRequest)
	org := s.MustCreateOrg(t, ctx, "TeamsBudgetOrg")
	id := queueAlertCVEs(t, s, ctx, org.ID, createTeamsChannel(t, s, ctx, org.ID, "TeamsBudgetChan", recv.URL), "TeamsBudgetRule", 25)

	w, clock := newTeamsTestWorker(t, s, recv.URL)
	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)
	for sent := 1; sent < 3; sent++ {
		if n := len(recv.received()); n != sent {
			t.Fatalf("after attempt %d: requests = %d, want %d", sent, n, sent)
		}
		st := readChunkedDelivery(t, s, ctx, id)
		if st.status != "pending" || st.attemptCount != 0 || st.chunksSent != sent || st.lastError.Valid || st.lastErrorForOrg.Valid {
			t.Errorf("after attempt %d: status %q, attempt_count %d, chunks_sent %d, last_error %v, last_error_for_org %v; want pending, 0, %d, NULL, NULL",
				sent, st.status, st.attemptCount, st.chunksSent, st.lastError, st.lastErrorForOrg, sent)
		}
		if st.backoffSeconds != teamsInterval.Seconds() {
			t.Errorf("after attempt %d: due %.3fs after release, want %v", sent, st.backoffSeconds, teamsInterval)
		}
		clock.Set(pacerStart.Add(time.Duration(sent) * teamsInterval))
		retryNow(t, s, ctx, w, id)
	}
	if wakes := clock.Wakes(); len(wakes) != 0 {
		t.Errorf("attempts waited for slots %v, want no wait", wakes)
	}
	for _, left := range []string{"chunks_left=2", "chunks_left=1"} {
		assertLogged(t, logs, slog.LevelInfo, "delivery attempt time budget used; delivery returned to pending to send the rest", "id="+id.String(), left)
	}

	if st := readChunkedDelivery(t, s, ctx, id); st.status != "succeeded" || st.attemptCount != 0 || st.chunksSent != 3 {
		t.Errorf("at the end: status %q, attempt_count %d, chunks_sent %d; want succeeded, 0, 3", st.status, st.attemptCount, st.chunksSent)
	}
	bodies := recv.received()
	if len(bodies) != 3 {
		t.Fatalf("requests = %d, want 3", len(bodies))
	}
	assertTeamsMessage(t, bodies[0], 1, 3, 0, 9, 25)
	assertTeamsMessage(t, bodies[1], 2, 3, 10, 19, 25)
	assertTeamsMessage(t, bodies[2], 3, 3, 20, 24, 25)
	for i, h := range recv.receivedHeaders() {
		if h.Get("X-CVErtOps-Signature") == "" {
			t.Errorf("message %d has no signature header", i+1)
		}
	}
}

// TestWorker_TeamsRetriesNon2xx checks that a throttled message counts an attempt, waits
// as long as the workflow asks, and is where the retry resumes.
func TestWorker_TeamsRetriesNon2xx(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	recv := newWebhookReceiver(t, func(n int, w http.ResponseWriter) {
		if n == 2 {
			w.Header().Set("Retry-After", "30")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		acceptRequest(n, w)
	})
	org := s.MustCreateOrg(t, ctx, "TeamsThrottledOrg")
	id := queueAlertCVEs(t, s, ctx, org.ID, createTeamsChannel(t, s, ctx, org.ID, "TeamsThrottledChan", recv.URL), "TeamsThrottledRule", 11)

	w, clock := newTeamsTestWorker(t, s, recv.URL)
	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)
	clock.Set(pacerStart.Add(teamsInterval))
	retryNow(t, s, ctx, w, id)

	const wantErr = "chunk 2 of 2: webhook POST: unexpected status 429"
	st := readChunkedDelivery(t, s, ctx, id)
	if st.status != "pending" || st.attemptCount != 1 || st.chunksSent != 1 || st.lastErrorForOrg.String != wantErr {
		t.Errorf("after the 429: status %q, attempt_count %d, chunks_sent %d, last_error_for_org %q; want pending, 1, 1, %q",
			st.status, st.attemptCount, st.chunksSent, st.lastErrorForOrg.String, wantErr)
	}
	if st.backoffSeconds < 30 {
		t.Errorf("retry is due after %.3fs, want at least the 30s of Retry-After", st.backoffSeconds)
	}
	assertDeliveryFailedLogged(t, logs, id, wantErr)

	clock.Set(pacerStart.Add(2 * teamsInterval))
	retryNow(t, s, ctx, w, id)
	if st := readChunkedDelivery(t, s, ctx, id); st.status != "succeeded" || st.chunksSent != 2 {
		t.Errorf("after the retry: status %q, chunks_sent %d, want succeeded, 2", st.status, st.chunksSent)
	}
	bodies := recv.received()
	if len(bodies) != 3 {
		t.Fatalf("requests = %d, want 3", len(bodies))
	}
	assertTeamsMessage(t, bodies[0], 1, 2, 0, 9, 11)
	assertTeamsMessage(t, bodies[1], 2, 2, 10, 10, 11)
	if !bytes.Equal(bodies[1], bodies[2]) {
		t.Errorf("the retried message differs from the first attempt's:\n%s\n%s", bodies[1], bodies[2])
	}
}

// TestWorker_TeamsPacesPerDestination checks that of two deliveries to one workflow only
// one is sent at a time, the other returning to pending without an attempt counted, and
// that a Slack delivery is not held up, even to the same URL.
func TestWorker_TeamsPacesPerDestination(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	recv := newWebhookReceiver(t, acceptRequest)
	org := s.MustCreateOrg(t, ctx, "TeamsPacingOrg")
	teamsChan := createTeamsChannel(t, s, ctx, org.ID, "TeamsPacingChan", recv.URL)
	ids := []uuid.UUID{
		queueAlertCVEs(t, s, ctx, org.ID, teamsChan, "TeamsPacingFirst", 1),
		queueAlertCVEs(t, s, ctx, org.ID, teamsChan, "TeamsPacingSecond", 1),
	}
	slackID := queueAlertCVEs(t, s, ctx, org.ID, createSlackChannel(t, s, ctx, org.ID, "TeamsPacingSlack", recv.URL), "TeamsPacingThird", 1)

	w, clock := newTeamsTestWorker(t, s, recv.URL)
	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)

	cards := func() int {
		n := 0
		for _, body := range recv.received() {
			if bytes.Contains(body, []byte(`"AdaptiveCard"`)) {
				n++
			}
		}
		return n
	}
	if n := cards(); n != 1 {
		t.Errorf("cards sent = %d, want 1", n)
	}
	if st := readChunkedDelivery(t, s, ctx, slackID); st.status != "succeeded" {
		t.Errorf("the Slack delivery's status = %q, want succeeded", st.status)
	}
	var waiting uuid.UUID
	for _, id := range ids {
		st := readChunkedDelivery(t, s, ctx, id)
		if st.status == "succeeded" {
			continue
		}
		if waiting != uuid.Nil {
			t.Fatal("neither Teams delivery was sent")
		}
		waiting = id
		if st.status != "pending" || st.attemptCount != 0 || st.chunksSent != 0 || st.backoffSeconds != teamsInterval.Seconds() {
			t.Errorf("the waiting delivery: status %q, attempt_count %d, chunks_sent %d, due after %.3fs; want pending, 0, 0, %v",
				st.status, st.attemptCount, st.chunksSent, st.backoffSeconds, teamsInterval)
		}
	}
	if waiting == uuid.Nil {
		t.Fatal("both Teams deliveries were sent in one slot")
	}
	assertLogged(t, logs, slog.LevelInfo, "delivery attempt time budget used; delivery returned to pending to send the rest",
		"id="+waiting.String(), "chunks_left=1")

	clock.Set(pacerStart.Add(teamsInterval))
	retryNow(t, s, ctx, w, waiting)
	if st := readChunkedDelivery(t, s, ctx, waiting); st.status != "succeeded" {
		t.Errorf("the waiting delivery's status after its slot = %q, want succeeded", st.status)
	}
	if n := cards(); n != 2 {
		t.Errorf("cards sent = %d, want 2", n)
	}
}

// TestWorker_TeamsRenderErrorFailsPermanently checks that a payload that cannot be
// rendered fails the delivery at once, with nothing sent.
func TestWorker_TeamsRenderErrorFailsPermanently(t *testing.T) {
	t.Parallel()
	s := testutil.NewTestDB(t)
	ctx := context.Background()
	recv := newWebhookReceiver(t, acceptRequest)
	org := s.MustCreateOrg(t, ctx, "TeamsRenderErrorOrg")
	id := queueAlertCVEs(t, s, ctx, org.ID, createTeamsChannel(t, s, ctx, org.ID, "TeamsRenderErrorChan", recv.URL), "TeamsRenderErrorRule", 1)
	if _, err := s.DB().ExecContext(ctx, `UPDATE notification_deliveries SET payload = '{}' WHERE id = $1`, id); err != nil {
		t.Fatalf("replace payload: %v", err)
	}

	w, _ := newTeamsTestWorker(t, s, recv.URL)
	logs := notify.CaptureLog(w)
	runClaimUntilAttempted(t, s, ctx, w)

	st := readChunkedDelivery(t, s, ctx, id)
	const wantPrefix = "render teams messages: teams: parse alert payload: "
	if st.status != "failed" || !bytes.HasPrefix([]byte(st.lastError.String), []byte(wantPrefix)) {
		t.Errorf("status %q, last_error %q; want failed, starting %q", st.status, st.lastError.String, wantPrefix)
	}
	if n := len(recv.received()); n != 0 {
		t.Errorf("requests = %d, want 0", n)
	}
	assertLogged(t, logs, slog.LevelWarn, "permanent delivery failure", "id="+id.String())
}
