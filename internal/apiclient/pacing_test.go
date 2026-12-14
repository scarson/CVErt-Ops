// ABOUTME: Tests of the org pacer's place in a request: its wait comes before the attempt's timeout and spends no retry
// ABOUTME: budget, ends on cancellation, records each send at dispatch, spaces retries, and is never asked about /cves.
package apiclient_test

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/scarson/cvert-ops/internal/apiclient"
)

// recordingPacer records every call of the two pacer operations. delay, when
// set, gives the delay for a send at now after the sends recorded so far.
type recordingPacer struct {
	mu         sync.Mutex
	delay      func(now time.Time, sends []time.Time) time.Duration
	delayCalls int
	sends      []time.Time
}

func (p *recordingPacer) Delay(now time.Time) time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.delayCalls++
	if p.delay == nil {
		return 0
	}
	return p.delay(now, p.sends)
}

func (p *recordingPacer) Sent(now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sends = append(p.sends, now)
}

func (p *recordingPacer) recorded() (delayCalls int, sends []time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.delayCalls, append([]time.Time(nil), p.sends...)
}

// firstSendAfter demands d before the first send and nothing after it.
func firstSendAfter(d time.Duration) func(time.Time, []time.Time) time.Duration {
	return func(_ time.Time, sends []time.Time) time.Duration {
		if len(sends) == 0 {
			return d
		}
		return 0
	}
}

// cancellingClock cancels the execution's parent context inside Sleep and then
// returns nil, as the real clock can when its timer and the cancellation are
// ready together.
type cancellingClock struct{ cancel context.CancelFunc }

func (c cancellingClock) Now() time.Time { return time.Now() }

func (c cancellingClock) Sleep(context.Context, time.Duration) error {
	c.cancel()
	return nil
}

func TestPacingBeforeAttempt(t *testing.T) {
	t.Run("the wait comes before the attempt's timeout and spends no retry budget", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			pacer := &recordingPacer{delay: firstSendAfter(2 * time.Minute)}
			start := time.Now()
			var calls atomic.Int32
			c := inProcessClient(t, roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls.Add(1)
				if elapsed := time.Since(start); elapsed != 2*time.Minute {
					t.Errorf("the request started after %v, want the pacer's 2m", elapsed)
				}
				if err := r.Context().Err(); err != nil {
					t.Errorf("the request's context is done at send: %v", err)
				}
				if deadline, ok := r.Context().Deadline(); !ok || deadline.Sub(time.Now()) != apiclient.RequestTimeout {
					t.Errorf("the request's deadline is %v away (set %v), want the whole %v", deadline.Sub(time.Now()), ok, apiclient.RequestTimeout)
				}
				if _, sends := pacer.recorded(); len(sends) != 1 {
					t.Errorf("%d sends recorded when the transport began, want this one", len(sends))
				}
				return jsonResponse(r, http.StatusOK, whoamiBody), nil
			}))
			p := apiclient.CLIPolicy(3 * time.Minute)
			p.OrgPacer = pacer
			e := apiclient.NewExecution(t.Context(), p)
			if _, err := c.Whoami(e); err != nil {
				t.Fatal(err)
			}
			if calls.Load() != 1 || e.Remaining() != 3*time.Minute {
				t.Errorf("%d transport calls, Remaining %v; want 1 and the whole 3m", calls.Load(), e.Remaining())
			}
		})
	})

	t.Run("cancellation ends the wait", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			pacer := &recordingPacer{delay: firstSendAfter(2 * time.Minute)}
			rt := thenWhoami()
			c := inProcessClient(t, rt)
			p := apiclient.CLIPolicy(3 * time.Minute)
			p.OrgPacer = pacer
			e := apiclient.NewExecution(ctx, p)
			done := make(chan error, 1)
			start := time.Now()
			go func() {
				_, err := c.Whoami(e)
				done <- err
			}()
			synctest.Wait()
			select {
			case err := <-done:
				t.Fatalf("the call returned before the cancel: %v", err)
			default:
			}
			cancel()
			err := <-done
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("err = %v, want context.Canceled", err)
			}
			if elapsed := time.Since(start); elapsed != 0 {
				t.Errorf("the call returned after %v of bubble time, want at once on cancel", elapsed)
			}
			if _, sends := pacer.recorded(); rt.count() != 0 || len(sends) != 0 || e.Remaining() != 3*time.Minute {
				t.Errorf("%d transport calls, %d sends recorded, Remaining %v; want 0, 0, 3m", rt.count(), len(sends), e.Remaining())
			}
		})
	})

	t.Run("cancellation is checked after a wait that returned no error", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		pacer := &recordingPacer{delay: firstSendAfter(time.Second)}
		var hooks atomic.Int32
		rt := thenWhoami()
		c := inProcessClient(t, rt)
		p := apiclient.CLIPolicy(time.Minute)
		p.OrgPacer = pacer
		p.Clock = cancellingClock{cancel: cancel}
		p.BeforeAttempt = func(context.Context, apiclient.Operation) (func(), error) {
			hooks.Add(1)
			return nil, nil
		}
		_, err := c.Whoami(apiclient.NewExecution(ctx, p))
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		if _, sends := pacer.recorded(); hooks.Load() != 0 || len(sends) != 0 || rt.count() != 0 {
			t.Errorf("%d hook calls, %d sends recorded, %d transport calls; want none", hooks.Load(), len(sends), rt.count())
		}
	})

	t.Run("a /cves request asks the pacer nothing", func(t *testing.T) {
		pacer := &recordingPacer{delay: firstSendAfter(time.Hour)}
		clock := newFakeClock()
		rt := thenOK()
		c := inProcessClient(t, rt)
		p := testPolicy(apiclient.CLIPolicy(time.Minute), clock)
		p.OrgPacer = pacer
		if err := callOp(c, apiclient.NewExecution(t.Context(), p), apiclient.OpListCVEs); err != nil {
			t.Fatal(err)
		}
		if delayCalls, sends := pacer.recorded(); delayCalls != 0 || len(sends) != 0 || rt.count() != 1 || len(clock.waits()) != 0 {
			t.Errorf("%d delay calls, %d sends recorded, %d transport calls, waits %v; want 0, 0, 1, none",
				delayCalls, len(sends), rt.count(), clock.waits())
		}
	})

	t.Run("a connection retry is recorded and spaced", func(t *testing.T) {
		const spacing = 5 * time.Second
		pacer := &recordingPacer{delay: func(now time.Time, sends []time.Time) time.Duration {
			if len(sends) == 0 {
				return 0
			}
			return max(sends[len(sends)-1].Add(spacing).Sub(now), 0)
		}}
		clock := newFakeClock()
		// The transport's start times, read from the fake clock.
		var starts []time.Time
		rt := thenWhoami(refused())
		c := inProcessClient(t, roundTripFunc(func(r *http.Request) (*http.Response, error) {
			starts = append(starts, clock.Now())
			return rt.RoundTrip(r)
		}))
		p := testPolicy(apiclient.CLIPolicy(time.Minute), clock)
		p.OrgPacer = pacer
		e := apiclient.NewExecution(t.Context(), p)
		res, err := c.Whoami(e)
		if err != nil {
			t.Fatal(err)
		}
		_, sends := pacer.recorded()
		if rt.count() != 2 || res.Sends != 2 || len(sends) != 2 {
			t.Fatalf("%d transport calls, Sends %d, %d sends recorded; want 2 of each", rt.count(), res.Sends, len(sends))
		}
		if len(starts) != 2 || starts[1].Sub(starts[0]) != spacing {
			t.Errorf("starts %v, want the retry %v after the failed send", starts, spacing)
		}
		if e.Remaining() != time.Minute {
			t.Errorf("Remaining %v, want the whole minute: the pacing wait spends no retry budget", e.Remaining())
		}
	})
}
