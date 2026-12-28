// ABOUTME: Fake pacer clocks and a grant recorder, shared by the notify and notify_test test packages.
// ABOUTME: SteppingClock moves only in its waits; ManualClock's waits block until the test advances it.
package notify

import (
	"context"
	"slices"
	"sync"
	"time"
)

// SteppingClock is a pacer clock whose time moves only in its waits and in Set: each
// wait returns at once, step after the later of now and the wake time asked for, as if
// each message took step to send. It records each wake time asked for.
type SteppingClock struct {
	mu    sync.Mutex
	now   time.Time
	step  time.Duration
	wakes []time.Time
}

// NewSteppingClock returns a SteppingClock reading start.
func NewSteppingClock(start time.Time, step time.Duration) *SteppingClock {
	return &SteppingClock{now: start, step: step}
}

func (c *SteppingClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *SteppingClock) SleepUntil(_ context.Context, t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.wakes = append(c.wakes, t)
	if t.After(c.now) {
		c.now = t
	}
	c.now = c.now.Add(c.step)
	return nil
}

// Set moves the clock to now.
func (c *SteppingClock) Set(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = now
}

// Wakes returns the wake times waits asked for, in call order.
func (c *SteppingClock) Wakes() []time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.wakes)
}

// ManualClock is a pacer clock whose time moves only when a test advances it. A wait
// for a time not yet reached blocks until an advance reaches it or its context is done,
// so a test controls when, and at what reading, each waiter wakes.
type ManualClock struct {
	mu       sync.Mutex
	now      time.Time
	sleepers []*manualSleeper
	// added is closed, and replaced, each time a wait starts blocking.
	added chan struct{}
}

type manualSleeper struct {
	until time.Time
	wake  chan struct{}
}

// NewManualClock returns a ManualClock reading start.
func NewManualClock(start time.Time) *ManualClock {
	return &ManualClock{now: start, added: make(chan struct{})}
}

func (c *ManualClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *ManualClock) SleepUntil(ctx context.Context, t time.Time) error {
	c.mu.Lock()
	if !t.After(c.now) {
		c.mu.Unlock()
		return ctx.Err()
	}
	s := &manualSleeper{until: t, wake: make(chan struct{})}
	c.sleepers = append(c.sleepers, s)
	close(c.added)
	c.added = make(chan struct{})
	c.mu.Unlock()

	select {
	case <-s.wake:
		return nil
	case <-ctx.Done():
		c.mu.Lock()
		c.sleepers = slices.DeleteFunc(c.sleepers, func(o *manualSleeper) bool { return o == s })
		c.mu.Unlock()
		return ctx.Err()
	}
}

// Sleeping returns a channel that is closed once at least one wait is blocked.
func (c *ManualClock) Sleeping() <-chan struct{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.sleepers) > 0 {
		done := make(chan struct{})
		close(done)
		return done
	}
	return c.added
}

// Sleepers returns the number of blocked waits.
func (c *ManualClock) Sleepers() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.sleepers)
}

// AwaitSleepers reports whether n waits are blocked within timeout, returning as soon
// as they are.
func (c *ManualClock) AwaitSleepers(n int, timeout time.Duration) bool {
	expired := time.After(timeout)
	for {
		c.mu.Lock()
		if len(c.sleepers) >= n {
			c.mu.Unlock()
			return true
		}
		added := c.added
		c.mu.Unlock()
		select {
		case <-added:
		case <-expired:
			return false
		}
	}
}

// Advance moves the clock to now, if that is later, and wakes every wait whose time it
// reaches.
func (c *ManualClock) Advance(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if now.After(c.now) {
		c.now = now
	}
	c.sleepers = slices.DeleteFunc(c.sleepers, func(s *manualSleeper) bool {
		if s.until.After(c.now) {
			return false
		}
		close(s.wake)
		return true
	})
}

// AdvanceToEarliestSleeper moves the clock to the earliest time a blocked wait asked
// for and wakes the waits it reaches. It does nothing when no wait is blocked.
func (c *ManualClock) AdvanceToEarliestSleeper() {
	c.mu.Lock()
	if len(c.sleepers) == 0 {
		c.mu.Unlock()
		return
	}
	earliest := c.sleepers[0].until
	for _, s := range c.sleepers[1:] {
		if s.until.Before(earliest) {
			earliest = s.until
		}
	}
	c.mu.Unlock()
	c.Advance(earliest)
}

// PacerGrant is one send slot a pacer granted: its destination and the clock's reading
// when it was granted.
type PacerGrant struct {
	Destination string
	At          time.Time
}

// recordGrants makes p record each slot it grants and returns a function listing them
// in the order granted.
func recordGrants(p *destinationPacer) func() []PacerGrant {
	var mu sync.Mutex
	var grants []PacerGrant
	p.granted = func(destination string, at time.Time) {
		mu.Lock()
		defer mu.Unlock()
		grants = append(grants, PacerGrant{Destination: destination, At: at})
	}
	return func() []PacerGrant {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(grants)
	}
}
