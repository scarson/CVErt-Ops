// ABOUTME: Tests for the feed scheduler — validates job enqueueing logic based on sync state timing.
// ABOUTME: Uses a mock SchedulerStore to unit test scheduling decisions without a real database.
package ingest

import (
	"context"
	"encoding/json"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/scarson/cvert-ops/internal/store"
)

// mockSchedulerStore implements SchedulerStore for testing.
type mockSchedulerStore struct {
	mu         sync.Mutex
	syncStates map[string]*store.FeedSyncState
	pending    map[string]bool
	enqueued   []enqueuedJob
}

type enqueuedJob struct {
	Queue    string
	LockKey  string
	Payload  json.RawMessage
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

func (m *mockSchedulerStore) EnqueueJob(_ context.Context, queue string, _ int32, payload json.RawMessage, lockKey *string, _ int32, _ *time.Time) (uuid.UUID, error) {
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
	m.enqueued = append(m.enqueued, enqueuedJob{Queue: queue, LockKey: lk, Payload: payload})
	return uuid.New(), nil
}

func (m *mockSchedulerStore) Enqueued() []enqueuedJob {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]enqueuedJob(nil), m.enqueued...)
}

func TestScheduler_EnqueuesNeverSyncedFeeds(t *testing.T) {
	t.Parallel()
	ms := newMockSchedulerStore()
	// No sync states set — all feeds are "never synced"
	s := NewScheduler(ms)

	s.tick(context.Background())

	enqueued := ms.Enqueued()
	if len(enqueued) != len(defaultSchedule) {
		t.Fatalf("enqueued %d jobs, want %d (all feeds never synced)", len(enqueued), len(defaultSchedule))
	}

	// Build expected queue map from defaultSchedule so the test stays in
	// sync as new entries are added.
	expectedQueue := make(map[string]string, len(defaultSchedule))
	for _, entry := range defaultSchedule {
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

	s := NewScheduler(ms)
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
	if len(enqueued) != len(defaultSchedule)-1 {
		t.Errorf("enqueued %d jobs, want %d", len(enqueued), len(defaultSchedule)-1)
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

	s := NewScheduler(ms)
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

	s := NewScheduler(ms)
	s.tick(context.Background())

	enqueued := ms.Enqueued()
	for _, job := range enqueued {
		var p Payload
		_ = json.Unmarshal(job.Payload, &p)
		if p.FeedName == "nvd" {
			t.Error("nvd should not be enqueued — already has a pending job")
		}
	}
	if len(enqueued) != len(defaultSchedule)-1 {
		t.Errorf("enqueued %d jobs, want %d", len(enqueued), len(defaultSchedule)-1)
	}
}

func TestScheduler_MetricsEnqueued(t *testing.T) {
	t.Parallel()
	reg := prometheus.NewRegistry()
	ms := newMockSchedulerStore()
	s := NewSchedulerWithRegistry(ms, reg)

	s.tick(context.Background())

	// All feeds should be enqueued (never synced).
	for _, entry := range defaultSchedule {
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

	s := NewSchedulerWithRegistry(ms, reg)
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
	s := NewSchedulerWithRegistry(ms, reg)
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
	if len(enqueued) != len(defaultSchedule)-1 {
		t.Errorf("enqueued %d jobs, want %d", len(enqueued), len(defaultSchedule)-1)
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

	s := NewScheduler(ms)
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
	s := NewSchedulerWithRegistry(ms, reg)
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

	s := NewScheduler(ms)
	s.tick(context.Background())

	enqueued := ms.Enqueued()
	for _, job := range enqueued {
		var p Payload
		_ = json.Unmarshal(job.Payload, &p)
		if p.FeedName == "nvd" {
			t.Error("nvd should not be enqueued — currently in backoff")
		}
	}
	if len(enqueued) != len(defaultSchedule)-1 {
		t.Errorf("enqueued %d jobs, want %d", len(enqueued), len(defaultSchedule)-1)
	}
}
