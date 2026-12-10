// ABOUTME: Unit tests for destinationPacer: grants per destination are spaced by the interval
// ABOUTME: on the clock's reading at grant time, and no wait passes its deadline. Fake clocks; no test sleeps.
package notify

import (
	"context"
	"errors"
	"testing"
	"time"
)

var pacerTestStart = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

// noDeadline is a deadline no pacer test reaches.
var noDeadline = pacerTestStart.Add(24 * time.Hour)

// assertGrants checks that grants are, in order, the destinations and times in want.
func assertGrants(t *testing.T, got, want []PacerGrant) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("grants = %v, want %v", got, want)
	}
	for i := range want {
		if got[i].Destination != want[i].Destination || !got[i].At.Equal(want[i].At) {
			t.Errorf("grant %d = %v, want %v", i, got[i], want[i])
		}
	}
}

func TestDestinationPacer_SpacesGrantsPerDestination(t *testing.T) {
	t.Parallel()
	clock := NewSteppingClock(pacerTestStart, 0)
	p := newDestinationPacer(time.Second, clock)
	grants := recordGrants(p)
	ctx := context.Background()

	for _, dest := range []string{"a", "b", "a", "a", "b"} {
		if err := p.Wait(ctx, dest, noDeadline); err != nil {
			t.Fatalf("Wait(%q): %v", dest, err)
		}
	}
	s := pacerTestStart
	assertGrants(t, grants(), []PacerGrant{
		{"a", s},                      // a's first slot is now
		{"b", s},                      // b is not delayed by a
		{"a", s.Add(time.Second)},     // one interval after a's last grant
		{"a", s.Add(2 * time.Second)}, // and again
		{"b", s.Add(2 * time.Second)}, // b's last grant is long past: granted at the reading
	})
	// Only the waits for a's taken slots slept.
	if wakes := clock.Wakes(); len(wakes) != 2 {
		t.Errorf("waits slept %d times (%v), want 2", len(wakes), wakes)
	}
}

func TestDestinationPacer_GrantAfterIdleIsNow(t *testing.T) {
	t.Parallel()
	clock := NewSteppingClock(pacerTestStart, 0)
	p := newDestinationPacer(time.Second, clock)
	grants := recordGrants(p)
	ctx := context.Background()

	for range 3 {
		if err := p.Wait(ctx, "a", noDeadline); err != nil {
			t.Fatalf("Wait: %v", err)
		}
	}
	later := pacerTestStart.Add(10 * time.Second)
	clock.Set(later)
	if err := p.Wait(ctx, "a", noDeadline); err != nil {
		t.Fatalf("Wait: %v", err)
	}
	got := grants()
	if last := got[len(got)-1]; !last.At.Equal(later) {
		t.Errorf("grant after idle = %v, want now (%v)", last.At, later)
	}
	if wakes := clock.Wakes(); len(wakes) != 2 {
		t.Errorf("waits slept %d times (%v), want 2: the wait after idle must not sleep", len(wakes), wakes)
	}
}

func TestDestinationPacer_DropsExpiredDestinations(t *testing.T) {
	t.Parallel()
	clock := NewSteppingClock(pacerTestStart, 0)
	p := newDestinationPacer(time.Second, clock)
	ctx := context.Background()

	for _, dest := range []string{"a", "b", "b"} {
		if err := p.Wait(ctx, dest, noDeadline); err != nil {
			t.Fatalf("Wait(%q): %v", dest, err)
		}
	}
	// b's last grant is start+1s; at start+3s neither a nor b can delay a message.
	clock.Set(pacerTestStart.Add(3 * time.Second))
	if err := p.Wait(ctx, "c", noDeadline); err != nil {
		t.Fatalf("Wait(c): %v", err)
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.lastGrant) != 1 {
		t.Errorf("destinations kept = %v, want only c", p.lastGrant)
	}
	if _, ok := p.lastGrant["c"]; !ok {
		t.Errorf("destinations kept = %v, want c", p.lastGrant)
	}
}

// TestDestinationPacer_LateWakersAreSpaced covers waiters that wake late, all at once
// (a GC pause or slow scheduling): each is granted only when the clock's reading is an
// interval past the previous grant, so they cannot send together.
func TestDestinationPacer_LateWakersAreSpaced(t *testing.T) {
	t.Parallel()
	clock := NewManualClock(pacerTestStart)
	p := newDestinationPacer(time.Second, clock)
	grants := recordGrants(p)
	ctx := context.Background()

	if err := p.Wait(ctx, "a", noDeadline); err != nil {
		t.Fatalf("first Wait: %v", err)
	}
	const waiters = 3
	done := make(chan error, waiters)
	for range waiters {
		go func() { done <- p.Wait(ctx, "a", noDeadline) }()
	}
	waitForSleepers(t, clock, waiters)

	// Every waiter asked to wake at start+1s and wakes five seconds late, together.
	late := pacerTestStart.Add(5 * time.Second)
	clock.Advance(late)
	// One is granted at the late reading; each other waits again for an interval after
	// the latest grant, and the clock is moved to it.
	for granted := 1; granted < waiters; granted++ {
		waitForSleepers(t, clock, waiters-granted)
		clock.AdvanceToEarliestSleeper()
	}
	for range waiters {
		if err := <-done; err != nil {
			t.Fatalf("Wait: %v", err)
		}
	}

	got := grants()
	want := []PacerGrant{
		{"a", pacerTestStart},
		{"a", late},
		{"a", late.Add(time.Second)},
		{"a", late.Add(2 * time.Second)},
	}
	assertGrants(t, got, want)
}

// TestDestinationPacer_RefusesSlotAfterDeadline covers a wait whose slot would be after
// its deadline: it grants nothing, does not sleep, and reports how far off the slot is.
func TestDestinationPacer_RefusesSlotAfterDeadline(t *testing.T) {
	t.Parallel()
	clock := NewSteppingClock(pacerTestStart, 0)
	p := newDestinationPacer(time.Minute, clock)
	grants := recordGrants(p)
	ctx := context.Background()

	if err := p.Wait(ctx, "a", noDeadline); err != nil {
		t.Fatalf("first Wait: %v", err)
	}
	err := p.Wait(ctx, "a", pacerTestStart.Add(30*time.Second))
	var late *slotAfterDeadlineError
	if !errors.As(err, &late) {
		t.Fatalf("Wait with the slot after the deadline = %v, want *slotAfterDeadlineError", err)
	}
	if late.wait != time.Minute {
		t.Errorf("slot is %v away, want 1m", late.wait)
	}
	// The slot at the deadline itself is granted.
	if err := p.Wait(ctx, "a", pacerTestStart.Add(time.Minute)); err != nil {
		t.Fatalf("Wait with the slot at the deadline: %v", err)
	}
	assertGrants(t, grants(), []PacerGrant{{"a", pacerTestStart}, {"a", pacerTestStart.Add(time.Minute)}})
	if wakes := clock.Wakes(); len(wakes) != 1 {
		t.Errorf("waits slept %d times (%v), want 1: the refused wait must not sleep", len(wakes), wakes)
	}
}

// TestDestinationPacer_RefusesFreeSlotAfterDeadline covers a wait that starts after its
// deadline: a free slot is not granted either.
func TestDestinationPacer_RefusesFreeSlotAfterDeadline(t *testing.T) {
	t.Parallel()
	clock := NewSteppingClock(pacerTestStart, 0)
	p := newDestinationPacer(time.Second, clock)
	grants := recordGrants(p)

	err := p.Wait(context.Background(), "a", pacerTestStart.Add(-time.Second))
	var late *slotAfterDeadlineError
	if !errors.As(err, &late) || late.wait != 0 {
		t.Fatalf("Wait after its deadline = %v, want *slotAfterDeadlineError with no wait", err)
	}
	if got := grants(); len(got) != 0 {
		t.Errorf("grants = %v, want none", got)
	}
}

// TestDestinationPacer_WaiterLosingSlotPastDeadlineIsRefused covers two waiters for one
// slot when the slot after it is past their deadline: one is granted the slot, and the
// other, waking to find it taken, is refused instead of waiting past its deadline.
func TestDestinationPacer_WaiterLosingSlotPastDeadlineIsRefused(t *testing.T) {
	t.Parallel()
	clock := NewManualClock(pacerTestStart)
	p := newDestinationPacer(time.Second, clock)
	grants := recordGrants(p)
	ctx := context.Background()

	if err := p.Wait(ctx, "a", noDeadline); err != nil {
		t.Fatalf("first Wait: %v", err)
	}
	deadline := pacerTestStart.Add(1500 * time.Millisecond)
	done := make(chan error, 2)
	for range 2 {
		go func() { done <- p.Wait(ctx, "a", deadline) }()
	}
	waitForSleepers(t, clock, 2)
	clock.Advance(pacerTestStart.Add(time.Second))

	var granted, refused int
	for range 2 {
		err := <-done
		var late *slotAfterDeadlineError
		switch {
		case err == nil:
			granted++
		case errors.As(err, &late):
			refused++
		default:
			t.Fatalf("Wait: %v", err)
		}
	}
	if granted != 1 || refused != 1 {
		t.Errorf("granted %d, refused %d; want 1 and 1", granted, refused)
	}
	assertGrants(t, grants(), []PacerGrant{{"a", pacerTestStart}, {"a", pacerTestStart.Add(time.Second)}})
	if n := clock.Sleepers(); n != 0 {
		t.Errorf("%d waits still blocked, want 0", n)
	}
}

func TestDestinationPacer_ContextCancelled(t *testing.T) {
	t.Parallel()
	p := newDestinationPacer(time.Hour, systemClock{})
	deadline := time.Now().Add(2 * time.Hour)

	if err := p.Wait(context.Background(), "a", deadline); err != nil {
		t.Fatalf("first Wait: %v", err)
	}
	// The next slot for a is an hour away; a cancelled context ends the wait at once.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan error, 1)
	go func() { done <- p.Wait(ctx, "a", deadline) }()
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

// waitForSleepers returns once n waits on clock are blocked, failing the test if that
// does not happen within five seconds.
func waitForSleepers(t *testing.T, clock *ManualClock, n int) {
	t.Helper()
	if !clock.AwaitSleepers(n, 5*time.Second) {
		t.Fatalf("%d waits blocked, want %d", clock.Sleepers(), n)
	}
}
