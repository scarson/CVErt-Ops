// ABOUTME: Tests for per-org API rate limiter with tier-aware rate support.
// ABOUTME: Uses package api (not api_test) to access unexported types.
package api

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"golang.org/x/time/rate"
)

func TestOrgRateLimiter_Allow(t *testing.T) {
	t.Parallel()
	now := time.Now()
	lim := newOrgRateLimiter(func() time.Time { return now }, 5*time.Minute)

	orgA := uuid.New()
	// Allow at burst=10.
	for i := 0; i < 10; i++ {
		if !allowOne(lim, orgA, rate.Limit(10), 10) {
			t.Errorf("request %d: should be allowed (within burst of 10)", i)
		}
	}
	if allowOne(lim, orgA, rate.Limit(10), 10) {
		t.Error("11th request: should be denied (burst exhausted)")
	}
}

// TestOrgRateLimiter_AllowUsesInjectedClock verifies Allow refills tokens by
// the limiter's clock, as AllowN does, so tests can control time for both.
func TestOrgRateLimiter_AllowUsesInjectedClock(t *testing.T) {
	t.Parallel()
	now := time.Now()
	lim := newOrgRateLimiter(func() time.Time { return now }, 5*time.Minute)
	t.Cleanup(lim.Stop)

	org := uuid.New()
	if !allowOne(lim, org, rate.Limit(1), 1) {
		t.Fatal("first request: should be allowed (burst of 1)")
	}
	if allowOne(lim, org, rate.Limit(1), 1) {
		t.Fatal("second request at the same instant: should be denied")
	}
	now = now.Add(time.Second)
	if !allowOne(lim, org, rate.Limit(1), 1) {
		t.Error("request one injected second later: should be allowed (one token refilled at 1/s)")
	}
}

// allowOne reports whether lim allows one request for org, ignoring the wait it reports.
func allowOne(lim *orgRateLimiter, org uuid.UUID, r rate.Limit, burst int) bool {
	allowed, _ := lim.Allow(org, r, burst)
	return allowed
}

// TestOrgRateLimiter_AllowReportsWaitForOneToken checks the wait a refused request is
// given: the time until the bucket holds one token, read by the injected clock, and
// unchanged by the refusals themselves.
func TestOrgRateLimiter_AllowReportsWaitForOneToken(t *testing.T) {
	t.Parallel()
	now := time.Now()
	lim := newOrgRateLimiter(func() time.Time { return now }, 5*time.Minute)
	t.Cleanup(lim.Stop)

	// 60 a minute with a burst of 10: once the burst is spent, one token arrives in a second.
	fast := uuid.New()
	for i := range 10 {
		if allowed, wait := lim.Allow(fast, rate.Limit(1), 10); !allowed || wait != 0 {
			t.Fatalf("request %d: allowed, wait = %v, %v; want true, 0 (within burst of 10)", i, allowed, wait)
		}
	}
	if allowed, wait := lim.Allow(fast, rate.Limit(1), 10); allowed || wait != time.Second {
		t.Errorf("request 11 at 1/s: allowed, wait = %v, %v; want false, 1s", allowed, wait)
	}

	// 6 a minute with a burst of 1: once the burst is spent, one token arrives in ten seconds.
	slow := uuid.New()
	slowRate := rate.Limit(6.0 / 60)
	if allowed, _ := lim.Allow(slow, slowRate, 1); !allowed {
		t.Fatal("first request at 6/min: should be allowed (burst of 1)")
	}
	if allowed, wait := lim.Allow(slow, slowRate, 1); allowed || wait != 10*time.Second {
		t.Errorf("second request at 6/min: allowed, wait = %v, %v; want false, 10s", allowed, wait)
	}

	// Four seconds later the bucket holds 0.4 tokens; the refusals did not spend any.
	now = now.Add(4 * time.Second)
	for i := range 3 {
		allowed, wait := lim.Allow(slow, slowRate, 1)
		if allowed || wait < 6*time.Second-time.Millisecond || wait > 6*time.Second {
			t.Errorf("refusal %d four seconds on: allowed, wait = %v, %v; want false, 6s", i, allowed, wait)
		}
	}

	// Six seconds after that, ten seconds after the token was spent, the request is allowed.
	now = now.Add(6 * time.Second)
	if allowed, wait := lim.Allow(slow, slowRate, 1); !allowed || wait != 0 {
		t.Errorf("request ten seconds after the burst: allowed, wait = %v, %v; want true, 0", allowed, wait)
	}
}

func TestOrgRateLimiter_DifferentOrgs(t *testing.T) {
	t.Parallel()
	now := time.Now()
	lim := newOrgRateLimiter(func() time.Time { return now }, 5*time.Minute)

	orgA := uuid.New()
	orgB := uuid.New()

	// Exhaust org A.
	for i := 0; i < 5; i++ {
		allowOne(lim, orgA, rate.Limit(10), 5)
	}
	if allowOne(lim, orgA, rate.Limit(10), 5) {
		t.Error("org A: should be denied")
	}

	// Org B should still be allowed.
	if !allowOne(lim, orgB, rate.Limit(10), 5) {
		t.Error("org B: should be allowed (independent bucket)")
	}
}

func TestOrgRateLimiter_RateChange(t *testing.T) {
	t.Parallel()
	now := time.Now()
	lim := newOrgRateLimiter(func() time.Time { return now }, 5*time.Minute)

	orgA := uuid.New()

	// Start with burst=2.
	allowOne(lim, orgA, rate.Limit(10), 2)
	allowOne(lim, orgA, rate.Limit(10), 2)
	if allowOne(lim, orgA, rate.Limit(10), 2) {
		t.Error("should be denied at burst=2")
	}

	// Tier upgrade: burst=10 with different rate → new limiter created.
	if !allowOne(lim, orgA, rate.Limit(20), 10) {
		t.Error("should be allowed after rate change (new limiter)")
	}
}

func TestOrgRateLimiter_Eviction(t *testing.T) {
	t.Parallel()
	now := time.Now()
	evictTTL := 5 * time.Minute
	lim := newOrgRateLimiter(func() time.Time { return now }, evictTTL)

	orgA := uuid.New()
	allowOne(lim, orgA, rate.Limit(10), 10)

	// Advance past eviction TTL.
	now = now.Add(evictTTL + time.Second)
	lim.evictIdle()
	if _, kept := lim.entries[orgA]; kept {
		t.Fatal("org A's idle entry was not evicted")
	}

	// After eviction, org A should get a fresh limiter (full burst).
	for i := 0; i < 10; i++ {
		if !allowOne(lim, orgA, rate.Limit(10), 10) {
			t.Errorf("post-eviction request %d: should be allowed (fresh limiter)", i)
		}
	}
}
