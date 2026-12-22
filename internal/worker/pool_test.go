// ABOUTME: Unit tests for the worker pool constructor, handler registration, and lifecycle.
// ABOUTME: Verifies New, Register, Start, processOne, and runStaleRecovery without a database.
package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// fakeJobStore implements JobStore for unit tests without a database.
type fakeJobStore struct {
	mu sync.Mutex

	claimFn    func(ctx context.Context, queue, workerID string) (*store.Job, error)
	completeFn func(ctx context.Context, job *store.Job) error
	failFn     func(ctx context.Context, job *store.Job, errMsg string) error
	recoverFn  func(ctx context.Context, staleAfter time.Duration) (int, error)
}

func (f *fakeJobStore) ClaimJob(ctx context.Context, queue, workerID string) (*store.Job, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.claimFn != nil {
		return f.claimFn(ctx, queue, workerID)
	}
	return nil, nil
}

func (f *fakeJobStore) CompleteJob(ctx context.Context, job *store.Job) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.completeFn != nil {
		return f.completeFn(ctx, job)
	}
	return nil
}

func (f *fakeJobStore) FailJob(ctx context.Context, job *store.Job, errMsg string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failFn != nil {
		return f.failFn(ctx, job, errMsg)
	}
	return nil
}

func (f *fakeJobStore) ContinueJob(context.Context, *store.Job, json.RawMessage, time.Duration) error {
	return nil
}

func (f *fakeJobStore) RecoverStaleJobs(ctx context.Context, staleAfter time.Duration) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.recoverFn != nil {
		return f.recoverFn(ctx, staleAfter)
	}
	return 0, nil
}

func (f *fakeJobStore) CountPendingJobs(_ context.Context) (int64, error) {
	return 0, nil
}

func TestNewPool(t *testing.T) {
	t.Parallel()

	p := New(nil)
	if p == nil {
		t.Fatal("New returned nil")
	}
	if p.workerID == "" {
		t.Error("workerID is empty")
	}
	if p.handlers == nil {
		t.Error("handlers map is nil")
	}
	if len(p.handlers) != 0 {
		t.Errorf("handlers map should be empty, got %d entries", len(p.handlers))
	}
}

func TestNewPoolUniqueWorkerID(t *testing.T) {
	t.Parallel()

	p1 := New(nil)
	p2 := New(nil)
	if p1.workerID == p2.workerID {
		t.Errorf("two pools should have different workerIDs, both got %q", p1.workerID)
	}
}

func TestRegister(t *testing.T) {
	t.Parallel()

	p := New(nil)
	called := false
	p.Register("test-queue", func(_ context.Context, _ json.RawMessage) error {
		called = true
		return nil
	})

	h := p.handlers["test-queue"]
	if h == nil {
		t.Fatal("handler not stored for test-queue")
	}

	// Verify the stored handler is the one we registered by invoking it.
	if err := h(context.Background(), nil); err != nil {
		t.Fatalf("handler returned error: %v", err)
	}
	if !called {
		t.Error("stored handler was not the one we registered")
	}
}

func TestRegisterMultipleQueues(t *testing.T) {
	t.Parallel()

	p := New(nil)
	queues := []string{"alerts", "notifications", "feed-sync"}
	for _, q := range queues {
		p.Register(q, func(_ context.Context, _ json.RawMessage) error {
			return nil
		})
	}

	if len(p.handlers) != len(queues) {
		t.Errorf("expected %d handlers, got %d", len(queues), len(p.handlers))
	}
	for _, q := range queues {
		if p.handlers[q] == nil {
			t.Errorf("handler missing for queue %q", q)
		}
	}
}

func TestRegisterOverwritesSameQueue(t *testing.T) {
	t.Parallel()

	p := New(nil)

	firstCalled := false
	p.Register("q", func(_ context.Context, _ json.RawMessage) error {
		firstCalled = true
		return nil
	})

	secondCalled := false
	p.Register("q", func(_ context.Context, _ json.RawMessage) error {
		secondCalled = true
		return nil
	})

	if len(p.handlers) != 1 {
		t.Errorf("expected 1 handler, got %d", len(p.handlers))
	}

	_ = p.handlers["q"](context.Background(), nil)
	if firstCalled {
		t.Error("first handler should have been overwritten")
	}
	if !secondCalled {
		t.Error("second handler should be the active one")
	}
}

func TestStartWithCancelledContext(t *testing.T) {
	t.Parallel()

	p := New(nil)
	p.Register("q", func(_ context.Context, _ json.RawMessage) error {
		return nil
	})

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel immediately before Start

	done := make(chan struct{})
	go func() {
		p.Start(ctx)
		close(done)
	}()

	select {
	case <-done:
		// Start returned promptly — success.
	case <-time.After(5 * time.Second):
		t.Fatal("Start did not return within 5s after context was already cancelled")
	}
}

func TestStartWithImmediateCancel(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		p := New(nil)
		p.Register("q", func(_ context.Context, _ json.RawMessage) error {
			return nil
		})

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		done := make(chan struct{})
		go func() {
			p.Start(ctx)
			close(done)
		}()

		// Cancel once Start's goroutines are all waiting, before the first poll tick (2s).
		synctest.Wait()
		cancel()
		synctest.Wait()
		assertClosed(t, done, "Start did not return after cancel")
	})
}

// assertClosed fails the test unless done is closed. Called after synctest.Wait, it
// checks that a goroutine has returned without waiting on the bubble's clock, whose
// tickers would otherwise keep a missed return from ever ending the wait.
func assertClosed(t *testing.T, done <-chan struct{}, msg string) {
	t.Helper()
	select {
	case <-done:
	default:
		t.Fatal(msg)
	}
}

func TestStartNoRegisteredQueues(t *testing.T) {
	t.Parallel()

	p := New(nil)
	// No queues registered — Start should still launch the stale recovery
	// goroutine and return when context is cancelled.

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	done := make(chan struct{})
	go func() {
		p.Start(ctx)
		close(done)
	}()

	select {
	case <-done:
		// success
	case <-time.After(5 * time.Second):
		t.Fatal("Start with no queues did not return within 5s after cancel")
	}
}

func TestStartMultipleQueuesShutdown(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		p := New(nil)
		for _, q := range []string{"a", "b", "c"} {
			p.Register(q, func(_ context.Context, _ json.RawMessage) error {
				return nil
			})
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		done := make(chan struct{})
		go func() {
			p.Start(ctx)
			close(done)
		}()

		synctest.Wait()
		cancel()
		synctest.Wait()
		// All goroutines (3 queue + 1 stale recovery) stopped.
		assertClosed(t, done, "Start with 3 queues did not return after cancel")
	})
}

// ──────────────────────────────────────────────────────────────────────────────
// processOne tests
// ──────────────────────────────────────────────────────────────────────────────

func TestProcessOne_NilJob(t *testing.T) {
	t.Parallel()

	fs := &fakeJobStore{
		claimFn: func(_ context.Context, _, _ string) (*store.Job, error) {
			return nil, nil
		},
	}
	p := New(fs)
	p.Register("q", func(_ context.Context, _ json.RawMessage) error {
		t.Fatal("handler should not be called when no job claimed")
		return nil
	})

	p.processOne(context.Background(), "q")
	// No panic, no handler call — success.
}

func TestProcessOne_ClaimError(t *testing.T) {
	t.Parallel()

	fs := &fakeJobStore{
		claimFn: func(_ context.Context, _, _ string) (*store.Job, error) {
			return nil, fmt.Errorf("db connection lost")
		},
	}
	p := New(fs)
	p.Register("q", func(_ context.Context, _ json.RawMessage) error {
		t.Fatal("handler should not be called when claim fails")
		return nil
	})

	p.processOne(context.Background(), "q")
	// Logs error but doesn't panic — success.
}

func TestProcessOne_HandlerSuccess(t *testing.T) {
	t.Parallel()

	jobID := uuid.New()
	var completedID uuid.UUID

	fs := &fakeJobStore{
		claimFn: func(_ context.Context, _, _ string) (*store.Job, error) {
			return &store.Job{ID: jobID, Queue: "q", Payload: json.RawMessage(`{}`), Attempts: 1}, nil
		},
		completeFn: func(_ context.Context, job *store.Job) error {
			completedID = job.ID
			return nil
		},
	}
	p := New(fs)
	handlerCalled := false
	p.Register("q", func(_ context.Context, _ json.RawMessage) error {
		handlerCalled = true
		return nil
	})

	p.processOne(context.Background(), "q")

	if !handlerCalled {
		t.Error("handler was not called")
	}
	if completedID != jobID {
		t.Errorf("CompleteJob called with %v, want %v", completedID, jobID)
	}
}

func TestProcessOne_HandlerFailure(t *testing.T) {
	t.Parallel()

	jobID := uuid.New()
	var failedID uuid.UUID
	var failedMsg string

	fs := &fakeJobStore{
		claimFn: func(_ context.Context, _, _ string) (*store.Job, error) {
			return &store.Job{ID: jobID, Queue: "q", Payload: json.RawMessage(`{}`), Attempts: 1}, nil
		},
		failFn: func(_ context.Context, job *store.Job, errMsg string) error {
			failedID = job.ID
			failedMsg = errMsg
			return nil
		},
	}
	p := New(fs)
	p.Register("q", func(_ context.Context, _ json.RawMessage) error {
		return fmt.Errorf("webhook timeout")
	})

	p.processOne(context.Background(), "q")

	if failedID != jobID {
		t.Errorf("FailJob called with %v, want %v", failedID, jobID)
	}
	if failedMsg != "webhook timeout" {
		t.Errorf("FailJob errMsg = %q, want %q", failedMsg, "webhook timeout")
	}
}

func TestProcessOne_NilHandler(t *testing.T) {
	t.Parallel()

	fs := &fakeJobStore{
		claimFn: func(_ context.Context, _, _ string) (*store.Job, error) {
			return &store.Job{ID: uuid.New(), Queue: "orphan", Payload: json.RawMessage(`{}`), Attempts: 1}, nil
		},
	}
	p := New(fs)
	// No handler registered for "orphan" queue.

	p.processOne(context.Background(), "orphan")
	// Logs error about missing handler but does not panic.
}

func TestProcessOne_HandlerFailure_FailJobError(t *testing.T) {
	t.Parallel()

	fs := &fakeJobStore{
		claimFn: func(_ context.Context, _, _ string) (*store.Job, error) {
			return &store.Job{ID: uuid.New(), Queue: "q", Payload: json.RawMessage(`{}`), Attempts: 1}, nil
		},
		failFn: func(_ context.Context, _ *store.Job, _ string) error {
			return fmt.Errorf("db write error")
		},
	}
	p := New(fs)
	p.Register("q", func(_ context.Context, _ json.RawMessage) error {
		return fmt.Errorf("handler failed")
	})

	p.processOne(context.Background(), "q")
	// Both handler and FailJob fail — should log both errors without panic.
}

func TestProcessOne_CompleteJobError(t *testing.T) {
	t.Parallel()

	fs := &fakeJobStore{
		claimFn: func(_ context.Context, _, _ string) (*store.Job, error) {
			return &store.Job{ID: uuid.New(), Queue: "q", Payload: json.RawMessage(`{}`), Attempts: 1}, nil
		},
		completeFn: func(_ context.Context, _ *store.Job) error {
			return fmt.Errorf("db write error")
		},
	}
	p := New(fs)
	p.Register("q", func(_ context.Context, _ json.RawMessage) error {
		return nil
	})

	p.processOne(context.Background(), "q")
	// Handler succeeded but CompleteJob fails — logs error without panic.
}

// ──────────────────────────────────────────────────────────────────────────────
// runStaleRecovery tests
// ──────────────────────────────────────────────────────────────────────────────

// A job that runs to maxJobDuration is still writing its outcome after the
// deadline: the handler's own outcome writes, then the pool's CompleteJob or
// FailJob. Recovery must not reclaim it during those writes, or a second worker
// can start the job while the first is finishing.
func TestStaleThreshold_CoversJobDeadlineAndOutcomeWrites(t *testing.T) {
	t.Parallel()
	latestJobEnd := maxJobDuration + 2*recordOutcomeTimeout
	if staleThreshold < latestJobEnd {
		t.Errorf("staleThreshold = %v, want at least %v (maxJobDuration plus two outcome writes)", time.Duration(staleThreshold), latestJobEnd)
	}
}

// The stale-recovery tests run in a synctest bubble so that the one-minute recovery
// ticker (staleCheckInterval) fires on the bubble's virtual clock.

func TestRunStaleRecovery_CallsRecoverAndStops(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var recoverCalls atomic.Int32
		var staleAfterSeen atomic.Int64
		fs := &fakeJobStore{
			recoverFn: func(_ context.Context, staleAfter time.Duration) (int, error) {
				recoverCalls.Add(1)
				staleAfterSeen.Store(int64(staleAfter))
				return 0, nil
			},
		}
		p := New(fs)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		done := make(chan struct{})
		go func() {
			p.runStaleRecovery(ctx)
			close(done)
		}()

		time.Sleep(staleCheckInterval + time.Second)
		synctest.Wait()
		if got := recoverCalls.Load(); got != 1 {
			t.Fatalf("RecoverStaleJobs called %d times after one check interval, want 1", got)
		}
		if got := time.Duration(staleAfterSeen.Load()); got != staleThreshold {
			t.Errorf("RecoverStaleJobs staleAfter = %v, want %v", got, time.Duration(staleThreshold))
		}
		time.Sleep(staleCheckInterval)
		synctest.Wait()
		if got := recoverCalls.Load(); got != 2 {
			t.Fatalf("RecoverStaleJobs called %d times after two check intervals, want 2", got)
		}

		cancel()
		synctest.Wait()
		assertClosed(t, done, "runStaleRecovery did not stop after cancel")
	})
}

func TestRunStaleRecovery_ErrorContinues(t *testing.T) {
	// Not parallel: each recovery error is logged through the process-wide default
	// logger, which the test captures to check what it logs.
	logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		fs := &fakeJobStore{
			recoverFn: func(_ context.Context, _ time.Duration) (int, error) {
				calls.Add(1)
				return 0, errors.New("stale recovery test: store unavailable")
			},
		}
		p := New(fs)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		done := make(chan struct{})
		go func() {
			p.runStaleRecovery(ctx)
			close(done)
		}()

		// The first check fails; the loop must go on to the second.
		time.Sleep(2*staleCheckInterval + time.Second)
		synctest.Wait()
		if got := calls.Load(); got != 2 {
			t.Fatalf("RecoverStaleJobs called %d times after two check intervals with failing calls, want 2", got)
		}

		cancel()
		synctest.Wait()
		assertClosed(t, done, "runStaleRecovery did not stop after cancel")
	})

	records := logs.JSONRecords(t, "msg", "stale job recovery error")
	if len(records) != 2 {
		t.Fatalf("logged %d stale job recovery errors, want 2; log:\n%s", len(records), logs.String())
	}
	for i, r := range records {
		if r["level"] != "ERROR" || r["error"] != "stale recovery test: store unavailable" {
			t.Errorf("recovery error record %d = %v, want level ERROR naming the store error", i, r)
		}
	}
}

// ──────────────────────────────────────────────────────────────────────────────
// runQueue tests
// ──────────────────────────────────────────────────────────────────────────────

func TestRunQueue_ContextCancellationStops(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		fs := &fakeJobStore{}
		p := New(fs)
		p.Register("q", func(_ context.Context, _ json.RawMessage) error {
			return nil
		})

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		done := make(chan struct{})
		go func() {
			p.runQueue(ctx, "q")
			close(done)
		}()

		synctest.Wait()
		cancel()
		synctest.Wait()
		assertClosed(t, done, "runQueue did not stop after cancel")
	})
}

// ──────────────────────────────────────────────────────────────────────────────
// Per-queue concurrency tests
// ──────────────────────────────────────────────────────────────────────────────

func TestRegisterWithConcurrency(t *testing.T) {
	t.Parallel()

	p := New(nil)
	p.RegisterWithConcurrency("alerts", func(_ context.Context, _ json.RawMessage) error {
		return nil
	}, 4)

	if p.handlers["alerts"] == nil {
		t.Fatal("handler not stored")
	}
	if got := p.concurrency["alerts"]; got != 4 {
		t.Errorf("concurrency = %d, want 4", got)
	}
}

func TestRegisterDefaultConcurrencyIsOne(t *testing.T) {
	t.Parallel()

	p := New(nil)
	p.Register("q", func(_ context.Context, _ json.RawMessage) error {
		return nil
	})

	if got := p.concurrency["q"]; got != 1 {
		t.Errorf("concurrency = %d, want 1 (default)", got)
	}
}

// The concurrency tests run in a synctest bubble: runQueue's two-second poll ticker
// (pollInterval) fires on the bubble's virtual clock, so handler starts are counted
// across virtual poll ticks rather than waited for.

func TestRunQueue_ConcurrentProcessing(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const maxConc = 3
		var running int32
		var maxRunning int32

		started := make(chan struct{}, 10)
		block := make(chan struct{})
		release := sync.OnceFunc(func() { close(block) })
		defer release()

		fs := &fakeJobStore{
			claimFn: func(_ context.Context, _, _ string) (*store.Job, error) {
				return &store.Job{ID: uuid.New(), Queue: "q", Payload: json.RawMessage(`{}`), Attempts: 1}, nil
			},
		}
		p := New(fs)
		p.RegisterWithConcurrency("q", func(_ context.Context, _ json.RawMessage) error {
			n := atomic.AddInt32(&running, 1)
			for {
				old := atomic.LoadInt32(&maxRunning)
				if n <= old || atomic.CompareAndSwapInt32(&maxRunning, old, n) {
					break
				}
			}
			started <- struct{}{}
			<-block
			atomic.AddInt32(&running, -1)
			return nil
		}, maxConc)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		done := make(chan struct{})
		go func() {
			p.runQueue(ctx, "q")
			close(done)
		}()

		// One handler starts on each poll tick until every slot is taken.
		time.Sleep(maxConc*pollInterval + time.Second)
		synctest.Wait()
		if n := len(started); n != maxConc {
			t.Fatalf("%d handlers started after %d poll ticks, want %d", n, maxConc, maxConc)
		}

		// Verify exactly maxConc are running.
		if got := atomic.LoadInt32(&running); got != int32(maxConc) {
			t.Errorf("running handlers = %d, want %d", got, maxConc)
		}

		// Two more ticks with every slot taken: no further handler starts.
		time.Sleep(2 * pollInterval)
		synctest.Wait()
		if n := len(started); n != maxConc {
			t.Errorf("%d handlers started with all %d slots taken, want %d", n, maxConc, maxConc)
		}
		if got := atomic.LoadInt32(&maxRunning); got > int32(maxConc) {
			t.Errorf("max concurrent = %d, exceeds limit %d", got, maxConc)
		}

		release()
		cancel()
		synctest.Wait()
		assertClosed(t, done, "runQueue did not stop after cancel")
	})
}

func TestRunQueue_ConcurrencyOneIsSequential(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var running int32
		var maxRunning int32
		var starts atomic.Int32

		block := make(chan struct{})
		release := sync.OnceFunc(func() { close(block) })
		defer release()

		fs := &fakeJobStore{
			claimFn: func(_ context.Context, _, _ string) (*store.Job, error) {
				return &store.Job{ID: uuid.New(), Queue: "q", Payload: json.RawMessage(`{}`), Attempts: 1}, nil
			},
		}
		p := New(fs)
		p.Register("q", func(_ context.Context, _ json.RawMessage) error {
			n := atomic.AddInt32(&running, 1)
			for {
				old := atomic.LoadInt32(&maxRunning)
				if n <= old || atomic.CompareAndSwapInt32(&maxRunning, old, n) {
					break
				}
			}
			starts.Add(1)
			<-block
			atomic.AddInt32(&running, -1)
			return nil
		})

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		done := make(chan struct{})
		go func() {
			p.runQueue(ctx, "q")
			close(done)
		}()

		// The first tick starts a handler, which holds the only slot.
		time.Sleep(pollInterval + time.Second)
		synctest.Wait()
		if got := starts.Load(); got != 1 {
			t.Fatalf("%d handlers started after one poll tick, want 1", got)
		}

		// Two more ticks while it runs: no second handler starts.
		time.Sleep(2 * pollInterval)
		synctest.Wait()
		if got := starts.Load(); got != 1 {
			t.Errorf("%d handlers started while the first held the only slot, want 1", got)
		}

		// Once the first returns, the next tick starts the second.
		release()
		synctest.Wait()
		time.Sleep(pollInterval)
		synctest.Wait()
		if got := starts.Load(); got != 2 {
			t.Errorf("%d handlers started one tick after the first returned, want 2", got)
		}

		cancel()
		synctest.Wait()
		assertClosed(t, done, "runQueue did not stop after cancel")

		if got := atomic.LoadInt32(&maxRunning); got > 1 {
			t.Errorf("max concurrent = %d, want 1 for default concurrency", got)
		}
	})
}

// The periodic tests run in a synctest bubble: its clock advances only when
// every goroutine in the bubble is durably blocked, so the number of ticks
// delivered before a sleep ends does not depend on host CPU load.

func TestRegisterPeriodic_ExecutesAtInterval(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		p := New(&fakeJobStore{})

		var count atomic.Int32
		p.RegisterPeriodic(PeriodicTask{
			Name:     "test-periodic",
			Interval: 50 * time.Millisecond,
			Fn: func(_ context.Context) error {
				count.Add(1)
				return nil
			},
		})

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			p.Start(ctx)
			close(done)
		}()

		// Wait enough time for exactly 2 executions: ticks fall at 50 ms and
		// 100 ms, and the next one is at 150 ms.
		time.Sleep(125 * time.Millisecond)
		cancel()
		<-done

		got := count.Load()
		if got != 2 {
			t.Errorf("periodic task executed %d times, want 2", got)
		}
	})
}

func TestRegisterPeriodic_StopsOnContextCancel(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		p := New(&fakeJobStore{})

		var count atomic.Int32
		p.RegisterPeriodic(PeriodicTask{
			Name:     "stop-test",
			Interval: 20 * time.Millisecond,
			Fn: func(_ context.Context) error {
				count.Add(1)
				return nil
			},
		})

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			p.Start(ctx)
			close(done)
		}()

		// Let it run briefly then cancel: ticks fall at 20, 40 and 60 ms, and
		// the next one is at 80 ms.
		time.Sleep(70 * time.Millisecond)
		cancel()
		<-done

		countAtCancel := count.Load()
		if countAtCancel != 3 {
			t.Errorf("periodic task executed %d times before cancel, want 3", countAtCancel)
		}

		// After cancel, no more executions should happen.
		time.Sleep(100 * time.Millisecond)
		countAfterWait := count.Load()

		if countAfterWait != countAtCancel {
			t.Errorf("periodic task ran after cancel: before=%d, after=%d", countAtCancel, countAfterWait)
		}
	})
}
