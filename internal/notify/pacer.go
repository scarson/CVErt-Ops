// ABOUTME: Paces outbound messages per destination so each destination gets at most one per interval.
// ABOUTME: One process-wide pacer is shared by every Worker; its clock is injected so tests do not sleep.
package notify

import (
	"context"
	"sync"
	"time"
)

// slackPacer paces Slack messages for every Worker in the process: Slack accepts about
// one message per second per incoming-webhook URL (PLAN.md §11.2, debounce window), and
// several deliveries to one URL can be sent at once by different goroutines or Workers.
var slackPacer = newDestinationPacer(time.Second, systemClock{})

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

// destinationPacer gives each message to a destination a send slot at least interval
// after the previous slot for that destination. Slots are reserved under a mutex and
// waited for outside it, so callers for other destinations are not held up.
type destinationPacer struct {
	interval time.Duration
	clock    pacerClock

	mu       sync.Mutex
	lastSlot map[string]time.Time // latest slot reserved per destination
}

func newDestinationPacer(interval time.Duration, clock pacerClock) *destinationPacer {
	return &destinationPacer{
		interval: interval,
		clock:    clock,
		lastSlot: make(map[string]time.Time),
	}
}

// Wait reserves the next free slot for destination, max(now, last slot + interval), and
// returns when it is reached. It returns ctx's error if ctx is done first; the slot
// stays reserved, which only spaces later messages further apart.
func (p *destinationPacer) Wait(ctx context.Context, destination string) error {
	p.mu.Lock()
	now := p.clock.Now()
	// A destination whose last slot is an interval or more in the past cannot delay a
	// message, so dropping it changes no slot and keeps the map to recent destinations.
	for dest, last := range p.lastSlot {
		if !last.Add(p.interval).After(now) {
			delete(p.lastSlot, dest)
		}
	}
	slot := now
	if last, ok := p.lastSlot[destination]; ok {
		slot = last.Add(p.interval)
	}
	p.lastSlot[destination] = slot
	p.mu.Unlock()

	return p.clock.SleepUntil(ctx, slot)
}
