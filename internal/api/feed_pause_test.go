// ABOUTME: Integration tests for pausing a feed and for running a paused feed on request.
// ABOUTME: Reads the pause and the queued job back from Postgres after each request.
package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/ingest"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// feedAdmin is a site admin's session against a server with its own database.
type feedAdmin struct {
	db    *testutil.TestDB
	ts    *httptest.Server
	token string
}

func newFeedAdmin(t *testing.T) feedAdmin {
	t.Helper()
	db := testutil.NewTestDB(t)
	_, ts := newRegisterServer(t, db, "open")
	ctx := context.Background()
	doRegister(t, ctx, ts, "feedadmin@test.com", "TestPassword1234!")
	resp := doLogin(t, ctx, ts, "feedadmin@test.com", "TestPassword1234!")
	defer resp.Body.Close() //nolint:errcheck
	return feedAdmin{db: db, ts: ts, token: cookieValue(resp, "access_token")}
}

// post sends an admin feed action and returns the response's status and job_id.
func (a feedAdmin) post(t *testing.T, feedName, action string) (status int, jobID uuid.UUID) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, a.ts.URL+"/api/v1/admin/feeds/"+feedName+"/"+action, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Cookie", "access_token="+a.token)
	req.Header.Set("X-Requested-By", "CVErt-Ops")
	resp, err := a.ts.Client().Do(req) //nolint:gosec // G704 false positive
	if err != nil {
		t.Fatalf("%s %s: %v", action, feedName, err)
	}
	defer resp.Body.Close() //nolint:errcheck
	var body struct {
		JobID uuid.UUID `json:"job_id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode %s response: %v", action, err)
	}
	return resp.StatusCode, body.JobID
}

// queuedRun returns the feed's one unfinished job.
func (a feedAdmin) queuedRun(t *testing.T, feedName string) (id uuid.UUID, payload ingest.Payload) {
	t.Helper()
	var raw json.RawMessage
	if err := a.db.Pool().QueryRow(context.Background(),
		`SELECT id, payload FROM job_queue WHERE lock_key = $1 AND status IN ('pending', 'running')`, "feed:"+feedName,
	).Scan(&id, &raw); err != nil {
		t.Fatalf("read queued run of %s: %v", feedName, err)
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("decode job payload: %v", err)
	}
	return id, payload
}

func TestAdminFeeds_PauseFeedThatNeverRan(t *testing.T) {
	t.Parallel()
	a := newFeedAdmin(t)
	ctx := context.Background()
	isPaused := func() bool {
		t.Helper()
		state, err := a.db.GetFeedSyncState(ctx, "nvd")
		if err != nil {
			t.Fatalf("GetFeedSyncState: %v", err)
		}
		return state != nil && state.PausedAt != nil
	}

	if status, _ := a.post(t, "nvd", "pause"); status != http.StatusOK {
		t.Fatalf("pause: status %d, want 200", status)
	}
	if !isPaused() {
		t.Error("nvd is not paused after the pause request")
	}
	if status, _ := a.post(t, "nvd", "resume"); status != http.StatusOK {
		t.Fatalf("resume: status %d, want 200", status)
	}
	if isPaused() {
		t.Error("nvd is still paused after the resume request")
	}
}

// TestAdminFeeds_AlertJobIsNotAFeed: the alert jobs keep their state beside the feeds', and
// a site admin can neither see them in the feed list nor run, pause or resume them there.
func TestAdminFeeds_AlertJobIsNotAFeed(t *testing.T) {
	t.Parallel()
	a := newFeedAdmin(t)
	ctx := context.Background()
	now := time.Now()
	if err := a.db.UpsertFeedSyncState(ctx, store.FeedSyncState{FeedName: ingest.AlertZombieSweepName, LastSuccessAt: &now}); err != nil {
		t.Fatalf("UpsertFeedSyncState: %v", err)
	}
	resp := doGetFeeds(t, ctx, a.ts, a.token)
	defer resp.Body.Close() //nolint:errcheck
	if body := string(mustReadAll(t, resp.Body)); resp.StatusCode != http.StatusOK || strings.Contains(body, "alert:") {
		t.Errorf("feed list = %d %s, want 200 without the alert job", resp.StatusCode, body)
	}
	for _, action := range []string{"run", "pause", "resume"} {
		if status, _ := a.post(t, ingest.AlertZombieSweepName, action); status != http.StatusBadRequest {
			t.Errorf("%s the alert job: status %d, want 400", action, status)
		}
	}
	state, err := a.db.GetFeedSyncState(ctx, ingest.AlertZombieSweepName)
	if err != nil || state == nil || state.PausedAt != nil {
		t.Errorf("state of the alert job = %+v, %v; want it not paused", state, err)
	}
}

func TestAdminFeeds_RunPausedFeed(t *testing.T) {
	t.Parallel()
	a := newFeedAdmin(t)

	// A run asked for before the pause stays an ordinary run, which the pause stops.
	_, queued := a.post(t, "nvd", "run")
	if _, payload := a.queuedRun(t, "nvd"); payload.RunPaused {
		t.Error("a run of a feed that is not paused is marked to run while paused")
	}
	a.post(t, "nvd", "pause")

	// A request on the paused feed turns the waiting job into one that runs.
	status, jobID := a.post(t, "nvd", "run")
	if status != http.StatusAccepted || jobID != queued {
		t.Errorf("run with a job waiting: status %d, job %s; want 202 and the waiting job %s", status, jobID, queued)
	}
	if id, payload := a.queuedRun(t, "nvd"); id != queued || !payload.RunPaused || payload.FeedName != "nvd" {
		t.Errorf("queued run = %s %+v, want %s marked to run while paused", id, payload, queued)
	}
	if status, _ := a.post(t, "nvd", "run"); status != http.StatusConflict {
		t.Errorf("second run request: status %d, want 409", status)
	}

	// With no job waiting, the request enqueues one that runs.
	a.post(t, "epss", "pause")
	status, jobID = a.post(t, "epss", "run")
	if status != http.StatusAccepted {
		t.Errorf("run of paused epss: status %d, want 202", status)
	}
	if id, payload := a.queuedRun(t, "epss"); id != jobID || !payload.RunPaused {
		t.Errorf("queued run = %s %+v, want %s marked to run while paused", id, payload, jobID)
	}
}

// TestAdminFeeds_RunPausedFeed_JobRunning covers a run in progress: its payload has been
// read, so the request cannot change it.
func TestAdminFeeds_RunPausedFeed_JobRunning(t *testing.T) {
	t.Parallel()
	a := newFeedAdmin(t)
	a.post(t, "nvd", "run")
	if _, err := a.db.Pool().Exec(context.Background(), `UPDATE job_queue SET status = 'running'`); err != nil {
		t.Fatalf("mark job running: %v", err)
	}
	a.post(t, "nvd", "pause")
	if status, _ := a.post(t, "nvd", "run"); status != http.StatusConflict {
		t.Errorf("run with a job running: status %d, want 409", status)
	}
	if _, payload := a.queuedRun(t, "nvd"); payload.RunPaused {
		t.Error("the running job's payload was changed")
	}
}
