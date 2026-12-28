// ABOUTME: Tests for the feed scheduler — validates job enqueueing logic based on sync state timing.
// ABOUTME: Uses a mock SchedulerStore to unit test scheduling decisions without a real database.
package ingest

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/scarson/cvert-ops/internal/store"
	dbtestutil "github.com/scarson/cvert-ops/internal/testutil"
)

// fullSchedule holds the entries of a scheduler that runs every built-in feed.
var fullSchedule = slices.Concat(builtInFeedSchedule, alertSchedule)

// mockSchedulerStore implements SchedulerStore for testing.
type mockSchedulerStore struct {
	mu         sync.Mutex
	syncStates map[string]*store.FeedSyncState
	pending    map[string]bool
	enqueued   []enqueuedJob
}

type enqueuedJob struct {
	Queue       string
	LockKey     string
	Payload     json.RawMessage
	MaxAttempts int32
}

// TestBuiltInFeedSchedule_CoversEveryKnownFeed fails if a feed is added without a schedule.
func TestBuiltInFeedSchedule_CoversEveryKnownFeed(t *testing.T) {
	t.Parallel()
	var scheduled []string
	for _, entry := range BuiltInFeedSchedule() {
		scheduled = append(scheduled, entry.FeedName)
	}
	want := slices.Clone(KnownFeeds)
	slices.Sort(scheduled)
	slices.Sort(want)
	if !slices.Equal(scheduled, want) {
		t.Errorf("scheduled feeds = %v, want %v", scheduled, want)
	}
}

func newMockSchedulerStore() *mockSchedulerStore {
	return &mockSchedulerStore{
		syncStates: make(map[string]*store.FeedSyncState),
		pending:    make(map[string]bool),
	}
}

func (m *mockSchedulerStore) GetFeedSyncState(_ context.Context, feedName string) (*store.FeedSyncState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.syncStates[feedName], nil
}

func (m *mockSchedulerStore) EnqueueJob(_ context.Context, queue string, _ int32, payload json.RawMessage, lockKey *string, maxAttempts int32, _ *time.Time) (uuid.UUID, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	lk := ""
	if lockKey != nil {
		lk = *lockKey
	}
	// Simulate dedup: return uuid.Nil if lock_key is already pending.
	if m.pending[lk] {
		return uuid.Nil, nil
	}
	m.enqueued = append(m.enqueued, enqueuedJob{Queue: queue, LockKey: lk, Payload: payload, MaxAttempts: maxAttempts})
	return uuid.New(), nil
}

func (m *mockSchedulerStore) Enqueued() []enqueuedJob {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]enqueuedJob(nil), m.enqueued...)
}

// A failed feed run is repeated after the wait it records, not after the few seconds of the
// job queue. An alert job records no such wait.
func TestScheduler_AttemptsOfAJob(t *testing.T) {
	t.Parallel()
	ms := newMockSchedulerStore()
	custom := FeedScheduleEntry{FeedName: "custom", Queue: "feed_ingest", Interval: time.Hour}
	NewScheduler(ms, append(BuiltInFeedSchedule(), custom)).tick(t.Context())
	enqueued := ms.Enqueued()
	if want := len(fullSchedule) + 1; len(enqueued) != want {
		t.Fatalf("%d jobs, want %d", len(enqueued), want)
	}
	for _, job := range enqueued {
		want := int32(1)
		if strings.HasPrefix(job.LockKey, "feed:alert:") {
			want = 3
		}
		if job.MaxAttempts != want {
			t.Errorf("%s: %d attempts, want %d", job.LockKey, job.MaxAttempts, want)
		}
	}
}

func TestScheduler_EnqueuesNeverSyncedFeeds(t *testing.T) {
	t.Parallel()
	ms := newMockSchedulerStore()
	// No sync states set — all feeds are "never synced"
	s := NewScheduler(ms, BuiltInFeedSchedule())

	s.tick(context.Background())

	enqueued := ms.Enqueued()
	if len(enqueued) != len(fullSchedule) {
		t.Fatalf("enqueued %d jobs, want %d (all feeds never synced)", len(enqueued), len(fullSchedule))
	}

	// Build expected queue map from fullSchedule so the test stays in
	// sync as new entries are added.
	expectedQueue := make(map[string]string, len(fullSchedule))
	for _, entry := range fullSchedule {
		expectedQueue[entry.FeedName] = entry.Queue
	}

	for _, job := range enqueued {
		var p Payload
		if err := json.Unmarshal(job.Payload, &p); err != nil {
			t.Fatalf("unmarshal payload: %v", err)
		}
		wantQueue := expectedQueue[p.FeedName]
		if job.Queue != wantQueue {
			t.Errorf("%s job queue = %q, want %q", p.FeedName, job.Queue, wantQueue)
		}
		if job.LockKey != "feed:"+p.FeedName {
			t.Errorf("lock key = %q, want %q", job.LockKey, "feed:"+p.FeedName)
		}
	}
}

func TestScheduler_SkipsNotYetDueFeeds(t *testing.T) {
	t.Parallel()
	ms := newMockSchedulerStore()
	recent := time.Now().UTC().Add(-30 * time.Minute) // synced 30 min ago
	ms.syncStates["nvd"] = &store.FeedSyncState{
		FeedName:      "nvd",
		LastSuccessAt: &recent,
	}
	// NVD interval is 2h, so 30 min ago is not due yet.

	s := NewScheduler(ms, BuiltInFeedSchedule())
	s.tick(context.Background())

	enqueued := ms.Enqueued()
	for _, job := range enqueued {
		var p Payload
		_ = json.Unmarshal(job.Payload, &p)
		if p.FeedName == "nvd" {
			t.Error("nvd should not be enqueued — last synced 30 min ago, interval is 2h")
		}
	}
	// All others should be enqueued (never synced).
	if len(enqueued) != len(fullSchedule)-1 {
		t.Errorf("enqueued %d jobs, want %d", len(enqueued), len(fullSchedule)-1)
	}
}

func TestScheduler_EnqueuesDueFeeds(t *testing.T) {
	t.Parallel()
	ms := newMockSchedulerStore()
	old := time.Now().UTC().Add(-3 * time.Hour) // synced 3h ago
	ms.syncStates["nvd"] = &store.FeedSyncState{
		FeedName:      "nvd",
		LastSuccessAt: &old,
	}
	// NVD interval is 2h, 3h ago is overdue.

	s := NewScheduler(ms, BuiltInFeedSchedule())
	s.tick(context.Background())

	enqueued := ms.Enqueued()
	var foundNVD bool
	for _, job := range enqueued {
		var p Payload
		_ = json.Unmarshal(job.Payload, &p)
		if p.FeedName == "nvd" {
			foundNVD = true
		}
	}
	if !foundNVD {
		t.Error("nvd should be enqueued — last synced 3h ago, interval is 2h")
	}
}

func TestScheduler_SkipsAlreadyPendingFeeds(t *testing.T) {
	t.Parallel()
	ms := newMockSchedulerStore()
	// No sync states — all feeds are "never synced" and due
	// But mark NVD as already having a pending job.
	ms.pending["feed:nvd"] = true

	s := NewScheduler(ms, BuiltInFeedSchedule())
	s.tick(context.Background())

	enqueued := ms.Enqueued()
	for _, job := range enqueued {
		var p Payload
		_ = json.Unmarshal(job.Payload, &p)
		if p.FeedName == "nvd" {
			t.Error("nvd should not be enqueued — already has a pending job")
		}
	}
	if len(enqueued) != len(fullSchedule)-1 {
		t.Errorf("enqueued %d jobs, want %d", len(enqueued), len(fullSchedule)-1)
	}
}

func TestScheduler_MetricsEnqueued(t *testing.T) {
	t.Parallel()
	reg := prometheus.NewRegistry()
	ms := newMockSchedulerStore()
	s := NewSchedulerWithRegistry(ms, reg, BuiltInFeedSchedule())

	s.tick(context.Background())

	// All feeds should be enqueued (never synced).
	for _, entry := range fullSchedule {
		val := testutil.ToFloat64(s.jobsEnqueued.WithLabelValues(entry.FeedName))
		if val != 1 {
			t.Errorf("jobsEnqueued{feed=%q} = %v, want 1", entry.FeedName, val)
		}
	}
}

func TestScheduler_MetricsSkipped(t *testing.T) {
	t.Parallel()
	reg := prometheus.NewRegistry()
	ms := newMockSchedulerStore()
	recent := time.Now().UTC().Add(-30 * time.Minute)
	ms.syncStates["nvd"] = &store.FeedSyncState{
		FeedName:      "nvd",
		LastSuccessAt: &recent,
	}
	backoff := time.Now().UTC().Add(10 * time.Minute)
	old := time.Now().UTC().Add(-3 * time.Hour)
	ms.syncStates["kev"] = &store.FeedSyncState{
		FeedName:      "kev",
		LastSuccessAt: &old,
		BackoffUntil:  &backoff,
	}
	ms.pending["feed:ghsa"] = true

	s := NewSchedulerWithRegistry(ms, reg, BuiltInFeedSchedule())
	s.tick(context.Background())

	// NVD skipped: not_due.
	if val := testutil.ToFloat64(s.jobsSkipped.WithLabelValues("nvd", "not_due")); val != 1 {
		t.Errorf("jobsSkipped{feed=nvd, reason=not_due} = %v, want 1", val)
	}
	// KEV skipped: backoff.
	if val := testutil.ToFloat64(s.jobsSkipped.WithLabelValues("kev", "backoff")); val != 1 {
		t.Errorf("jobsSkipped{feed=kev, reason=backoff} = %v, want 1", val)
	}
	// GHSA skipped: already_pending.
	if val := testutil.ToFloat64(s.jobsSkipped.WithLabelValues("ghsa", "already_pending")); val != 1 {
		t.Errorf("jobsSkipped{feed=ghsa, reason=already_pending} = %v, want 1", val)
	}
}

func TestScheduler_SkipsPausedFeed(t *testing.T) {
	t.Parallel()
	ms := newMockSchedulerStore()
	pausedAt := time.Now().UTC().Add(-1 * time.Hour)
	old := time.Now().UTC().Add(-3 * time.Hour)
	ms.syncStates["nvd"] = &store.FeedSyncState{
		FeedName:      "nvd",
		LastSuccessAt: &old,
		PausedAt:      &pausedAt,
	}

	reg := prometheus.NewRegistry()
	s := NewSchedulerWithRegistry(ms, reg, BuiltInFeedSchedule())
	s.tick(context.Background())

	enqueued := ms.Enqueued()
	for _, job := range enqueued {
		var p Payload
		_ = json.Unmarshal(job.Payload, &p)
		if p.FeedName == "nvd" {
			t.Error("nvd should not be enqueued — feed is paused")
		}
	}
	// All others should be enqueued (never synced).
	if len(enqueued) != len(fullSchedule)-1 {
		t.Errorf("enqueued %d jobs, want %d", len(enqueued), len(fullSchedule)-1)
	}

	// Verify the "paused" skip metric was incremented.
	if val := testutil.ToFloat64(s.jobsSkipped.WithLabelValues("nvd", "paused")); val != 1 {
		t.Errorf("jobsSkipped{feed=nvd, reason=paused} = %v, want 1", val)
	}
}

func TestScheduler_RunsResumedFeed(t *testing.T) {
	t.Parallel()
	ms := newMockSchedulerStore()
	old := time.Now().UTC().Add(-3 * time.Hour) // synced 3h ago, overdue
	ms.syncStates["nvd"] = &store.FeedSyncState{
		FeedName:      "nvd",
		LastSuccessAt: &old,
		PausedAt:      nil, // explicitly not paused
	}

	s := NewScheduler(ms, BuiltInFeedSchedule())
	s.tick(context.Background())

	enqueued := ms.Enqueued()
	var foundNVD bool
	for _, job := range enqueued {
		var p Payload
		_ = json.Unmarshal(job.Payload, &p)
		if p.FeedName == "nvd" {
			foundNVD = true
		}
	}
	if !foundNVD {
		t.Error("nvd should be enqueued — feed is resumed (PausedAt=nil) and overdue")
	}
}

func TestScheduler_SkipsPausedFeedEvenWithBackoff(t *testing.T) {
	t.Parallel()
	ms := newMockSchedulerStore()
	pausedAt := time.Now().UTC().Add(-1 * time.Hour)
	old := time.Now().UTC().Add(-3 * time.Hour)
	backoff := time.Now().UTC().Add(10 * time.Minute)
	ms.syncStates["nvd"] = &store.FeedSyncState{
		FeedName:      "nvd",
		LastSuccessAt: &old,
		PausedAt:      &pausedAt,
		BackoffUntil:  &backoff,
	}

	reg := prometheus.NewRegistry()
	s := NewSchedulerWithRegistry(ms, reg, BuiltInFeedSchedule())
	s.tick(context.Background())

	enqueued := ms.Enqueued()
	for _, job := range enqueued {
		var p Payload
		_ = json.Unmarshal(job.Payload, &p)
		if p.FeedName == "nvd" {
			t.Error("nvd should not be enqueued — feed is both paused and in backoff")
		}
	}

	// Backoff is checked first, so the skip reason should be "backoff".
	if val := testutil.ToFloat64(s.jobsSkipped.WithLabelValues("nvd", "backoff")); val != 1 {
		t.Errorf("jobsSkipped{feed=nvd, reason=backoff} = %v, want 1 (backoff checked first)", val)
	}
}

func TestScheduler_SkipsFeedsInBackoff(t *testing.T) {
	t.Parallel()
	ms := newMockSchedulerStore()
	backoff := time.Now().UTC().Add(10 * time.Minute) // backoff until 10 min from now
	old := time.Now().UTC().Add(-3 * time.Hour)
	ms.syncStates["nvd"] = &store.FeedSyncState{
		FeedName:      "nvd",
		LastSuccessAt: &old,
		BackoffUntil:  &backoff,
	}

	s := NewScheduler(ms, BuiltInFeedSchedule())
	s.tick(context.Background())

	enqueued := ms.Enqueued()
	for _, job := range enqueued {
		var p Payload
		_ = json.Unmarshal(job.Payload, &p)
		if p.FeedName == "nvd" {
			t.Error("nvd should not be enqueued — currently in backoff")
		}
	}
	if len(enqueued) != len(fullSchedule)-1 {
		t.Errorf("enqueued %d jobs, want %d", len(enqueued), len(fullSchedule)-1)
	}
}

// TestScheduler_WithoutFeedsSchedulesAlertJobsOnly covers a scheduler that was given no
// feeds: the alert jobs run, and no gauge says that a feed is scheduled.
func TestScheduler_WithoutFeedsSchedulesAlertJobsOnly(t *testing.T) {
	t.Parallel()
	ms := newMockSchedulerStore()
	reg := prometheus.NewRegistry()
	NewSchedulerWithRegistry(ms, reg, nil).tick(context.Background())

	var queues []string
	for _, job := range ms.Enqueued() {
		queues = append(queues, job.Queue)
	}
	slices.Sort(queues)
	if want := []string{"alert_batch", "alert_epss", "alert_zombie_sweep"}; !slices.Equal(queues, want) {
		t.Errorf("queues with a job = %v, want %v", queues, want)
	}
	for _, name := range []string{
		"cvertops_feed_interval_seconds", "cvertops_feed_paused",
		"cvertops_feed_consecutive_failures", "cvertops_feed_last_success_timestamp",
	} {
		if got := feedGauges(t, reg, name); len(got) != 0 {
			t.Errorf("%s = %v, want no series", name, got)
		}
	}
}

// TestScheduler_AlertJobsBecomeDue checks how long after its last run each alert job runs
// again: batch evaluation within minutes, the activation sweep after 5 and EPSS daily.
func TestScheduler_AlertJobsBecomeDue(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		sinceLastRun time.Duration
		want         []string
	}{
		{time.Minute, nil},
		{3 * time.Minute, []string{"alert_batch"}},
		{6 * time.Minute, []string{"alert_batch", "alert_zombie_sweep"}},
		{23 * time.Hour, []string{"alert_batch", "alert_zombie_sweep"}},
		{25 * time.Hour, []string{"alert_batch", "alert_epss", "alert_zombie_sweep"}},
	} {
		ms := newMockSchedulerStore()
		lastRun := time.Now().Add(-tc.sinceLastRun)
		for _, name := range []string{"alert:batch", "alert:epss", AlertZombieSweepName} {
			ms.syncStates[name] = &store.FeedSyncState{FeedName: name, LastSuccessAt: &lastRun}
		}
		NewSchedulerWithRegistry(ms, prometheus.NewRegistry(), nil).tick(context.Background())
		var queues []string
		for _, job := range ms.Enqueued() {
			queues = append(queues, job.Queue)
		}
		slices.Sort(queues)
		if !slices.Equal(queues, tc.want) {
			t.Errorf("%v after the last run, queues with a job = %v, want %v", tc.sinceLastRun, queues, tc.want)
		}
	}
}

// TestScheduler_TwoProcessesRunEachJobOnce ticks the schedulers of a serve and a worker
// process on one database: neither enqueues a job that the other has pending or running, or
// that was done within its interval.
func TestScheduler_TwoProcessesRunEachJobOnce(t *testing.T) {
	t.Parallel()
	db := dbtestutil.NewTestDB(t)
	ctx := context.Background()
	serve := NewSchedulerWithRegistry(db.AppStore, prometheus.NewRegistry(), BuiltInFeedSchedule())
	worker := NewSchedulerWithRegistry(db.AppStore, prometheus.NewRegistry(), nil)
	tickBoth := func(state string) {
		t.Helper()
		serve.tick(ctx)
		worker.tick(ctx)
		for _, entry := range fullSchedule {
			var jobs int
			if err := db.Pool().QueryRow(ctx,
				"SELECT count(*) FROM job_queue WHERE payload->>'feed_name' = $1", entry.FeedName).Scan(&jobs); err != nil {
				t.Fatalf("count jobs: %v", err)
			}
			if jobs != 1 {
				t.Errorf("%s: %s has %d jobs, want 1", state, entry.FeedName, jobs)
			}
		}
	}

	tickBoth("pending")
	claimed := make([]*store.Job, len(fullSchedule))
	for i, entry := range fullSchedule {
		job, err := db.AppStore.ClaimJob(ctx, entry.Queue, "serve")
		if err != nil || job == nil {
			t.Fatalf("claim a %s job: %v, %v", entry.Queue, job, err)
		}
		claimed[i] = job
	}
	tickBoth("running")
	for i, entry := range fullSchedule {
		now := time.Now()
		if err := db.AppStore.UpsertFeedSyncState(ctx, store.FeedSyncState{FeedName: entry.FeedName, LastSuccessAt: &now}); err != nil {
			t.Fatalf("record %s run: %v", entry.FeedName, err)
		}
		if err := db.AppStore.CompleteJob(ctx, claimed[i]); err != nil {
			t.Fatalf("complete %s job: %v", entry.FeedName, err)
		}
	}
	tickBoth("done")
}
