// ABOUTME: Unit tests for destinationPacer: slots per destination are spaced by the interval.
// ABOUTME: A fake clock records the requested wake times, so no test sleeps.
package notify

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// recordingClock is a pacerClock whose time moves only when a test sets it. SleepUntil
// records each requested wake time, in call order, and returns at once.
type recordingClock struct {
	mu    sync.Mutex
	now   time.Time
	wakes []time.Time
}

func (c *recordingClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *recordingClock) SleepUntil(ctx context.Context, t time.Time) error {
	c.mu.Lock()
	c.wakes = append(c.wakes, t)
	c.mu.Unlock()
	return ctx.Err()
}

func (c *recordingClock) set(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = now
}

func (c *recordingClock) recorded() []time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]time.Time(nil), c.wakes...)
}

func TestDestinationPacer_SpacesSlotsPerDestination(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	clock := &recordingClock{now: start}
	p := newDestinationPacer(time.Second, clock)
	ctx := context.Background()

	for _, dest := range []string{"a", "a", "b", "a", "b"} {
		if err := p.Wait(ctx, dest); err != nil {
			t.Fatalf("Wait(%q): %v", dest, err)
		}
	}
	want := []time.Time{
		start,                  // a: first slot is now
		start.Add(time.Second), // a: one interval after a's last slot
		start,                  // b: not delayed by a
		start.Add(2 * time.Second),
		start.Add(time.Second),
	}
	got := clock.recorded()
	if len(got) != len(want) {
		t.Fatalf("wakes = %v, want %v", got, want)
	}
	for i := range want {
		if !got[i].Equal(want[i]) {
			t.Errorf("wake %d = %v, want %v", i, got[i], want[i])
		}
	}
}

func TestDestinationPacer_SlotAfterIdleIsNow(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	clock := &recordingClock{now: start}
	p := newDestinationPacer(time.Second, clock)
	ctx := context.Background()

	for range 3 {
		if err := p.Wait(ctx, "a"); err != nil {
			t.Fatalf("Wait: %v", err)
		}
	}
	later := start.Add(10 * time.Second)
	clock.set(later)
	if err := p.Wait(ctx, "a"); err != nil {
		t.Fatalf("Wait: %v", err)
	}
	got := clock.recorded()
	if last := got[len(got)-1]; !last.Equal(later) {
		t.Errorf("slot after idle = %v, want now (%v)", last, later)
	}
}

func TestDestinationPacer_DropsExpiredDestinations(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	clock := &recordingClock{now: start}
	p := newDestinationPacer(time.Second, clock)
	ctx := context.Background()

	for _, dest := range []string{"a", "b", "b"} {
		if err := p.Wait(ctx, dest); err != nil {
			t.Fatalf("Wait(%q): %v", dest, err)
		}
	}
	// b's last slot is start+1s; at start+3s neither a nor b can delay a message.
	clock.set(start.Add(3 * time.Second))
	if err := p.Wait(ctx, "c"); err != nil {
		t.Fatalf("Wait(c): %v", err)
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.lastSlot) != 1 {
		t.Errorf("destinations kept = %v, want only c", p.lastSlot)
	}
	if _, ok := p.lastSlot["c"]; !ok {
		t.Errorf("destinations kept = %v, want c", p.lastSlot)
	}
}

func TestDestinationPacer_ContextCancelled(t *testing.T) {
	t.Parallel()
	p := newDestinationPacer(time.Hour, systemClock{})

	if err := p.Wait(context.Background(), "a"); err != nil {
		t.Fatalf("first Wait: %v", err)
	}
	// The next slot for a is an hour away; a cancelled context ends the wait at once.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan error, 1)
	go func() { done <- p.Wait(ctx, "a") }()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Wait with cancelled context = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Wait with cancelled context did not return")
	}
}

func TestSystemClock_SleepUntil(t *testing.T) {
	t.Parallel()
	// A time already passed returns at once.
	if err := (systemClock{}).SleepUntil(context.Background(), time.Now().Add(-time.Second)); err != nil {
		t.Errorf("SleepUntil(past) = %v, want nil", err)
	}
	// A context cancelled while waiting ends the wait with its error.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if err := (systemClock{}).SleepUntil(ctx, time.Now().Add(time.Hour)); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("SleepUntil(hour ahead, 10ms deadline) = %v, want context.DeadlineExceeded", err)
	}
}
