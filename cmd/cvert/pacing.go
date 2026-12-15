// ABOUTME: Paces one command's org-rate-limited requests from whoami's rate: the first half of the burst goes at once,
// ABOUTME: then at most one request every 120 seconds / requests_per_minute, half the org's rate, counted on sends.
package main

import (
	"sync"
	"time"

	"github.com/scarson/cvert-ops/internal/apiclient/gen"
)

// orgPacer spaces the org-rate-limited sends of one invocation. Until
// configure gives it the org's rate it records sends and asks for no delay,
// so the first whoami and its retries run under the ordinary retry rules and
// still count. It counts the sends handed to the transport, a refused one and
// a connection retry included, which is more than the server charges: the
// count errs towards waiting. It cannot keep other callers of the same org
// from spending the bucket.
type orgPacer struct {
	mu         sync.Mutex
	configured bool
	// threshold is how many sends go at once: half the burst, rounded up.
	threshold int64
	// interval is the least time between sends past the threshold; zero
	// when the org's rate is zero or less, which is not paced.
	interval time.Duration
	sends    int64
	last     time.Time
}

// configure sets the pacer from the org's rate limit as whoami reports it.
// The sends so far and the time of the last one are kept.
func (p *orgPacer) configure(rl gen.CallerRateLimit) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.configured = true
	p.threshold = max((rl.Burst+1)/2, 1)
	p.interval = paceInterval(rl.RequestsPerMinute)
}

// paceInterval is 120 seconds divided by perMinute, rounded up to the
// nanosecond, or zero for a rate of zero or less.
func paceInterval(perMinute int64) time.Duration {
	if perMinute <= 0 {
		return 0
	}
	total := int64(2 * time.Minute)
	quotient, remainder := total/perMinute, total%perMinute
	if remainder != 0 {
		quotient++
	}
	return time.Duration(quotient)
}

// Delay is the wait still outstanding before a send at now: none before the
// threshold, otherwise what is left of the interval since the last send. Time
// already passed in a slow answer or a retry wait counts towards it; idle time
// gives no credit for a later burst.
func (p *orgPacer) Delay(now time.Time) time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.configured || p.interval == 0 || p.sends < p.threshold {
		return 0
	}
	return max(p.last.Add(p.interval).Sub(now), 0)
}

// Sent records a send handed to the transport at now.
func (p *orgPacer) Sent(now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sends++
	p.last = now
}

// sendCount is the number of sends recorded so far, failed ones included.
func (p *orgPacer) sendCount() int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.sends
}
