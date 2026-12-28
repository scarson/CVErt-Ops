// ABOUTME: Paces outbound messages per destination so each destination gets at most one per interval.
// ABOUTME: One process-wide pacer is shared by every Worker; its clock is injected so tests do not sleep.
package notify

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// slackPacer paces Slack messages for every Worker in the process: Slack accepts about
// one message per second per incoming-webhook URL (PLAN.md §11.2, debounce window), and
// several deliveries to one URL can be sent at once by different goroutines or Workers.
var slackPacer = newDestinationPacer(time.Second, systemClock{})

// teamsPacer paces Teams messages for every Worker in the process. Its interval keeps a
// URL within every limit Microsoft publishes for posts to a Teams channel: 25 per 300
// seconds per connection for the workflow step that posts a card, and 100 per hour, 150
// per 2 hours and 1,800 per day for a webhook on a channel. The last two allow one per 48
// seconds; the rest is room for channel tests, which are not paced. Microsoft does not say
// whether the webhook limits apply to workflows, and a message over a limit is accepted
// from CVErt Ops and then fails inside the workflow, where CVErt Ops cannot see it
// (PLAN.md §11.2, Teams pacing).
var teamsPacer = newDestinationPacer(50*time.Second, systemClock{})

// pacerClock is the time source a destinationPacer reads and waits on.
type pacerClock interface {
	Now() time.Time
	// SleepUntil returns when t is reached, or with ctx's error when ctx is done first.
	SleepUntil(ctx context.Context, t time.Time) error
}

// systemClock is the wall clock.
type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }

func (systemClock) SleepUntil(ctx context.Context, t time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	d := time.Until(t)
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// destinationPacer grants each message to a destination a send slot at least interval
// after the previous grant for that destination. A slot is granted at the clock's
// reading when the caller asks for it, under a mutex, and only when that reading is an
// interval past the previous grant; a caller whose slot is not free yet sleeps outside
// the mutex and asks again. Callers for other destinations are not held up, and callers
// that wake late (a GC pause, slow scheduling) are still granted an interval apart, so
// they cannot send together. Waiting callers are not served in the order they arrived.
type destinationPacer struct {
	interval time.Duration
	clock    pacerClock

	mu        sync.Mutex
	lastGrant map[string]time.Time // clock reading at the latest grant per destination

	// granted, when not nil, is called under the mutex with each slot granted. Only
	// tests set it, to read when slots were granted.
	granted func(destination string, at time.Time)
}

func newDestinationPacer(interval time.Duration, clock pacerClock) *destinationPacer {
	return &destinationPacer{
		interval:  interval,
		clock:     clock,
		lastGrant: make(map[string]time.Time),
	}
}

// slotAfterDeadlineError reports that a destination's next send slot is after the
// deadline a caller of Wait gave, so no slot was granted. wait is how long after the
// pacer's reading the slot is: 0 when the slot is free but the reading is already
// past the deadline.
type slotAfterDeadlineError struct {
	wait time.Duration
}

func (e *slotAfterDeadlineError) Error() string {
	return fmt.Sprintf("next send slot is %v away, after the deadline", e.wait)
}

// Wait returns when destination is granted a send slot: at a reading of the clock at
// least interval after the destination's previous grant. It never waits past deadline:
// when the next slot is after deadline it grants nothing and returns a
// *slotAfterDeadlineError at once. It returns ctx's error if ctx is done while it
// sleeps.
func (p *destinationPacer) Wait(ctx context.Context, destination string, deadline time.Time) error {
	for {
		next, err := p.grant(destination, deadline)
		if err != nil || next.IsZero() {
			return err
		}
		if err := p.clock.SleepUntil(ctx, next); err != nil {
			return err
		}
	}
}

// grant grants destination a slot at the clock's reading when the slot is free and the
// reading is not after deadline, and returns the zero time. When the slot is not free
// yet and is not after deadline, it returns the time it will be free. Otherwise it
// returns a *slotAfterDeadlineError.
func (p *destinationPacer) grant(destination string, deadline time.Time) (time.Time, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.clock.Now()
	// A destination whose last grant is an interval or more in the past cannot delay a
	// message, so dropping it changes no slot and keeps the map to recent destinations.
	for dest, last := range p.lastGrant {
		if !last.Add(p.interval).After(now) {
			delete(p.lastGrant, dest)
		}
	}
	next := now
	if last, ok := p.lastGrant[destination]; ok {
		next = last.Add(p.interval)
	}
	if next.After(deadline) {
		return time.Time{}, &slotAfterDeadlineError{wait: next.Sub(now)}
	}
	if next.After(now) {
		return next, nil
	}
	p.lastGrant[destination] = now
	if p.granted != nil {
		p.granted(destination, now)
	}
	return time.Time{}, nil
}
