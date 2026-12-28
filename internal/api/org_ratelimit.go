// ABOUTME: Per-org API rate limiter keyed by organization UUID.
// ABOUTME: Supports different rates per org (tier-resolved) with idle eviction.
package api

import (
	"math"
	"sync"
	"time"

	"github.com/google/uuid"
	"golang.org/x/time/rate"
)

type orgRateEntry struct {
	limiter *rate.Limiter
	lastAt  time.Time
}

type orgRateLimiter struct {
	mu       sync.Mutex
	entries  map[uuid.UUID]*orgRateEntry
	evictTTL time.Duration
	now      func() time.Time
	done     chan struct{}
}

func newOrgRateLimiter(now func() time.Time, evictTTL time.Duration) *orgRateLimiter {
	rl := &orgRateLimiter{
		entries:  make(map[uuid.UUID]*orgRateEntry),
		evictTTL: evictTTL,
		now:      now,
		done:     make(chan struct{}),
	}
	go rl.cleanupLoop()
	return rl
}

// Stop terminates the background cleanup goroutine.
func (rl *orgRateLimiter) Stop() {
	close(rl.done)
}

// Allow reports whether the given org is within its rate limit, spending one token
// when it is. When it is not, Allow also returns the wait until the org's bucket holds
// one token, as AllowN reports it. If the stored limiter's rate or burst differs from
// the requested values (e.g., after a tier change), a new limiter is created with the
// updated parameters.
func (rl *orgRateLimiter) Allow(orgID uuid.UUID, r rate.Limit, burst int) (bool, time.Duration) {
	return rl.AllowN(orgID, r, burst, 1, 1)
}

// AllowN reports whether n events may happen for the given org, spending n tokens when
// they may. When they may not, AllowN also returns the fewest whole seconds, at least
// one, until the org's bucket holds need tokens at rate r (wholeSecondsToTokens), read
// without spending or reserving a token for the refused request: rate.InfDuration when
// r is zero or less, since such a bucket never refills, or when need is more than the
// bucket holds. The inbound webhook handler counts each patch as a token and asks for
// the wait until a retry of the whole batch would be allowed.
func (rl *orgRateLimiter) AllowN(orgID uuid.UUID, r rate.Limit, burst, n, need int) (bool, time.Duration) {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	e, ok := rl.entries[orgID]
	if !ok || e.limiter.Limit() != r || e.limiter.Burst() != burst {
		e = &orgRateEntry{limiter: rate.NewLimiter(r, burst)}
		rl.entries[orgID] = e
	}
	now := rl.now()
	e.lastAt = now
	if e.limiter.AllowN(now, n) {
		return true, 0
	}
	if r <= 0 || need > burst {
		return false, rate.InfDuration
	}
	return false, wholeSecondsToTokens(e.limiter, now, float64(need))
}

// wholeSecondsToTokens returns the fewest whole seconds, at least one, after now at
// which lim holds need tokens. lim's rate must be positive and need at most its burst.
// The estimate from the token count can be a second off either way through float
// error, so it is checked against lim's own refill arithmetic: never short of the time
// lim allows the request, and an exact second is not rounded up to the next one.
func wholeSecondsToTokens(lim *rate.Limiter, now time.Time, need float64) time.Duration {
	estimate := math.Ceil((need - lim.TokensAt(now)) / float64(lim.Limit()))
	wait := time.Duration(max(estimate, 1)) * time.Second
	if wait > time.Second && lim.TokensAt(now.Add(wait-time.Second)) >= need {
		wait -= time.Second
	}
	for lim.TokensAt(now.Add(wait)) < need {
		wait += time.Second
	}
	return wait
}

func (rl *orgRateLimiter) cleanupLoop() {
	ticker := time.NewTicker(rl.evictTTL / 2)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			rl.evictIdle()
		case <-rl.done:
			return
		}
	}
}

func (rl *orgRateLimiter) evictIdle() {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	cutoff := rl.now().Add(-rl.evictTTL)
	for id, e := range rl.entries {
		if e.lastAt.Before(cutoff) {
			delete(rl.entries, id)
		}
	}
}
