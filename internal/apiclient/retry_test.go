// ABOUTME: Tests of the retry and wait rules with an injected clock: rate-limit waits under each policy, busy waits with
// ABOUTME: jitter, time limits never resent, attempt bounds, a shared budget, cancellation, and the one connection retry.
package apiclient_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/apiclient"
)

// responder answers one request in a scripted transport; the client closes
// the body of every response it returns.
type responder func(r *http.Request) (*http.Response, error)

// scripted answers the n-th request (from 0) with respond(n), counting them.
type scripted struct {
	calls   atomic.Int32
	respond func(n int, r *http.Request) (*http.Response, error)
}

func (s *scripted) RoundTrip(r *http.Request) (*http.Response, error) {
	n := int(s.calls.Add(1)) - 1
	return s.respond(n, r)
}

func (s *scripted) count() int { return int(s.calls.Load()) }

// problemResponse answers with a typed problem and, when retryAfter is not
// empty, a Retry-After header.
func problemResponse(r *http.Request, status int, typ, retryAfter string) *http.Response {
	resp := textResponse(r, status, "application/problem+json", fmt.Sprintf(`{"type":%q,"status":%d,"title":"t"}`, typ, status))
	if retryAfter != "" {
		resp.Header.Set("Retry-After", retryAfter)
	}
	return resp
}

// thenWhoami answers the first len(first) requests with first and every later
// one with a whoami success.
func thenWhoami(first ...responder) *scripted {
	return &scripted{respond: func(n int, r *http.Request) (*http.Response, error) {
		if n < len(first) {
			return first[n](r)
		}
		return jsonResponse(r, http.StatusOK, whoamiBody), nil
	}}
}

func answer(status int, typ, retryAfter string) responder {
	return func(r *http.Request) (*http.Response, error) {
		return problemResponse(r, status, typ, retryAfter), nil
	}
}

func refused() responder {
	return func(*http.Request) (*http.Response, error) {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
	}
}

func TestRateLimitWaitsUnderCLIPolicy(t *testing.T) {
	clock := newFakeClock()
	rt := thenWhoami(answer(429, apiclient.ProblemTypeRateLimited, "2"))
	c := inProcessClient(t, rt)
	e := apiclient.NewExecution(t.Context(), testPolicy(apiclient.CLIPolicy(time.Minute), clock))
	if _, err := c.Whoami(e); err != nil {
		t.Fatalf("Whoami: %v", err)
	}
	if rt.count() != 2 {
		t.Fatalf("%d requests, want 2", rt.count())
	}
	if w := clock.waits(); len(w) != 1 || w[0] != 2*time.Second {
		t.Fatalf("waits = %v, want [2s]", w)
	}
	if e.Remaining() != 58*time.Second {
		t.Fatalf("Remaining() = %v, want 58s", e.Remaining())
	}
}

func TestRateLimitReturnedAtOnceUnderMCPPolicy(t *testing.T) {
	clock := newFakeClock()
	rt := thenWhoami(answer(429, apiclient.ProblemTypeRateLimited, "2"))
	c := inProcessClient(t, rt)
	_, err := c.Whoami(apiclient.NewExecution(t.Context(), testPolicy(apiclient.MCPPolicy(), clock)))
	var p *apiclient.Problem
	if !apiclient.IsRateLimited(err) || !errors.As(err, &p) || !p.HasRetryAfter || p.RetryAfter != 2*time.Second {
		t.Fatalf("err = %v, want the 429 with Retry-After 2s", err)
	}
	if rt.count() != 1 || len(clock.waits()) != 0 {
		t.Fatalf("%d requests and waits %v, want 1 request and no wait", rt.count(), clock.waits())
	}
}

func TestRateLimitWaitOverBudgetReturnsAtOnce(t *testing.T) {
	clock := newFakeClock()
	rt := thenWhoami(answer(429, apiclient.ProblemTypeRateLimited, "5"))
	c := inProcessClient(t, rt)
	_, err := c.Whoami(apiclient.NewExecution(t.Context(), testPolicy(apiclient.CLIPolicy(4*time.Second), clock)))
	if !apiclient.IsRateLimited(err) || rt.count() != 1 || len(clock.waits()) != 0 {
		t.Fatalf("err %v, %d requests, waits %v; want the 429 at once", err, rt.count(), clock.waits())
	}
}

func TestWaitPastContextDeadlineReturnsAtOnce(t *testing.T) {
	clock := newFakeClock()
	rt := thenWhoami(answer(429, apiclient.ProblemTypeRateLimited, "30"))
	c := inProcessClient(t, rt)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	_, err := c.Whoami(apiclient.NewExecution(ctx, testPolicy(apiclient.CLIPolicy(time.Hour), clock)))
	if !apiclient.IsRateLimited(err) || rt.count() != 1 || len(clock.waits()) != 0 {
		t.Fatalf("err %v, %d requests, waits %v; want the 429 at once", err, rt.count(), clock.waits())
	}
}

func TestRateLimitWithoutValidRetryAfterReturnsAtOnce(t *testing.T) {
	for _, header := range []string{"", "soon"} {
		clock := newFakeClock()
		rt := thenWhoami(answer(429, apiclient.ProblemTypeRateLimited, header))
		c := inProcessClient(t, rt)
		_, err := c.Whoami(apiclient.NewExecution(t.Context(), testPolicy(apiclient.CLIPolicy(time.Minute), clock)))
		if !apiclient.IsRateLimited(err) || rt.count() != 1 {
			t.Errorf("Retry-After %q: err %v, %d requests; want the 429 at once", header, err, rt.count())
		}
	}
}

func TestBusyWaitsRetryAfterPlusJitter(t *testing.T) {
	for _, typ := range []string{apiclient.ProblemTypeCheckBusy, apiclient.ProblemTypeDryRunBusy} {
		for _, p := range []apiclient.Policy{apiclient.MCPPolicy(), apiclient.CLIPolicy(time.Minute)} {
			clock := newFakeClock()
			var jitterMax time.Duration
			p.Clock = clock
			p.Jitter = func(m time.Duration) time.Duration { jitterMax = m; return m / 2 }
			rt := thenWhoami(answer(503, typ, "1"))
			c := inProcessClient(t, rt)
			if _, err := c.Whoami(apiclient.NewExecution(t.Context(), p)); err != nil {
				t.Fatalf("%s: %v", typ, err)
			}
			want := time.Second + apiclient.BusyJitter/2
			if w := clock.waits(); rt.count() != 2 || len(w) != 1 || w[0] != want {
				t.Errorf("%s: %d requests, waits %v; want 2 and [%v]", typ, rt.count(), w, want)
			}
			if jitterMax != apiclient.BusyJitter {
				t.Errorf("%s: jitter asked for up to %v, want %v", typ, jitterMax, apiclient.BusyJitter)
			}
		}
	}
}

func TestBusyWithoutValidRetryAfterWaitsOneSecond(t *testing.T) {
	clock := newFakeClock()
	rt := thenWhoami(answer(503, apiclient.ProblemTypeCheckBusy, "x"))
	c := inProcessClient(t, rt)
	if _, err := c.Whoami(apiclient.NewExecution(t.Context(), testPolicy(apiclient.MCPPolicy(), clock))); err != nil {
		t.Fatal(err)
	}
	if w := clock.waits(); len(w) != 1 || w[0] != time.Second {
		t.Fatalf("waits = %v, want [1s]", w)
	}
}

func TestTimeLimitsAndOtherProblemsAreNotResent(t *testing.T) {
	cases := map[string]func(*http.Request) (*http.Response, error){
		"check time limit":   answer(503, apiclient.ProblemTypeCheckTimeLimit, "1"),
		"dry-run time limit": answer(503, apiclient.ProblemTypeDryRunTimeLimit, "1"),
		"proxy 503": func(r *http.Request) (*http.Response, error) {
			return textResponse(r, 503, "text/html", "<h1>down</h1>"), nil
		},
		"503 no type":   answer(503, "", "1"),
		"500 busy type": answer(500, apiclient.ProblemTypeCheckBusy, "1"),
		"404":           answer(404, "about:blank", ""),
		"429 untyped":   answer(429, "", "1"),
	}
	for name, first := range cases {
		clock := newFakeClock()
		rt := thenWhoami(first)
		c := inProcessClient(t, rt)
		_, err := c.Whoami(apiclient.NewExecution(t.Context(), testPolicy(apiclient.CLIPolicy(time.Minute), clock)))
		if err == nil || rt.count() != 1 || len(clock.waits()) != 0 {
			t.Errorf("%s: err %v, %d requests, waits %v; want the problem after one request", name, err, rt.count(), clock.waits())
		}
	}
}

func TestAttemptsBoundedByCount(t *testing.T) {
	cases := map[string]func(*http.Request) (*http.Response, error){
		"rate limit zero":   answer(429, apiclient.ProblemTypeRateLimited, "0"),
		"busy zero":         answer(503, apiclient.ProblemTypeCheckBusy, "0"),
		"busy malformed":    answer(503, apiclient.ProblemTypeCheckBusy, "-3"),
		"dry-run busy zero": answer(503, apiclient.ProblemTypeDryRunBusy, "0"),
	}
	for name, respond := range cases {
		clock := newFakeClock()
		rt := &scripted{respond: func(_ int, r *http.Request) (*http.Response, error) { return respond(r) }}
		c := inProcessClient(t, rt)
		p := testPolicy(apiclient.CLIPolicy(time.Hour), clock)
		p.MaxAttempts = 4
		_, err := c.Whoami(apiclient.NewExecution(t.Context(), p))
		var prob *apiclient.Problem
		if !errors.As(err, &prob) || rt.count() != 4 {
			t.Errorf("%s: err %v after %d requests, want the problem after 4", name, err, rt.count())
		}
	}
	clock := newFakeClock()
	rt := &scripted{respond: func(_ int, r *http.Request) (*http.Response, error) {
		return problemResponse(r, 429, apiclient.ProblemTypeRateLimited, "0"), nil
	}}
	c := inProcessClient(t, rt)
	_, _ = c.Whoami(apiclient.NewExecution(t.Context(), testPolicy(apiclient.CLIPolicy(time.Hour), clock)))
	if rt.count() != apiclient.DefaultMaxAttempts {
		t.Errorf("with no bound set: %d requests, want %d", rt.count(), apiclient.DefaultMaxAttempts)
	}
}

func TestWaitBudgetSharedAcrossCallsOfOneExecution(t *testing.T) {
	clock := newFakeClock()
	rt := &scripted{respond: func(n int, r *http.Request) (*http.Response, error) {
		switch n {
		case 0, 2:
			return problemResponse(r, 429, apiclient.ProblemTypeRateLimited, "2"), nil
		default:
			return jsonResponse(r, http.StatusOK, whoamiBody), nil
		}
	}}
	c := inProcessClient(t, rt)
	e := apiclient.NewExecution(t.Context(), testPolicy(apiclient.CLIPolicy(3*time.Second), clock))
	if _, err := c.Whoami(e); err != nil {
		t.Fatalf("first call: %v", err)
	}
	_, err := c.Whoami(e)
	if !apiclient.IsRateLimited(err) {
		t.Fatalf("second call: err = %v, want the 429: the budget left (1s) is shorter than the wait", err)
	}
	if rt.count() != 3 || len(clock.waits()) != 1 {
		t.Fatalf("%d requests, waits %v; want 3 and one wait", rt.count(), clock.waits())
	}
}

func TestCancelDuringWaitReturnsPromptly(t *testing.T) {
	clock := newFakeClock()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	clock.onSleep = cancel
	rt := thenWhoami(answer(429, apiclient.ProblemTypeRateLimited, "2"))
	c := inProcessClient(t, rt)
	_, err := c.Whoami(apiclient.NewExecution(ctx, testPolicy(apiclient.CLIPolicy(time.Minute), clock)))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if rt.count() != 1 {
		t.Fatalf("%d requests, want 1: no attempt after the cancelled wait", rt.count())
	}
}

func TestRealClockWaitEndsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	rt := thenWhoami(answer(429, apiclient.ProblemTypeRateLimited, "3600"))
	c := inProcessClient(t, rt)
	p := apiclient.CLIPolicy(2 * time.Hour)
	start := time.Now()
	_, err := c.Whoami(apiclient.NewExecution(ctx, p))
	if !errors.Is(err, context.Canceled) || time.Since(start) > 5*time.Second || rt.count() != 0 {
		t.Fatalf("err %v after %v and %d requests, want context.Canceled at once and none sent", err, time.Since(start), rt.count())
	}
}

func TestHookRunsBeforeEveryRetry(t *testing.T) {
	clock := newFakeClock()
	var hooks, finished atomic.Int32
	p := testPolicy(apiclient.CLIPolicy(time.Minute), clock)
	p.BeforeAttempt = func(context.Context, apiclient.Operation) (func(), error) {
		hooks.Add(1)
		return func() { finished.Add(1) }, nil
	}
	rt := thenWhoami(answer(429, apiclient.ProblemTypeRateLimited, "1"), refused())
	c := inProcessClient(t, rt)
	if _, err := c.Whoami(apiclient.NewExecution(t.Context(), p)); err != nil {
		t.Fatal(err)
	}
	if rt.count() != 3 || hooks.Load() != 3 || finished.Load() != 3 {
		t.Fatalf("%d requests, %d hooks, %d finished; want 3 of each", rt.count(), hooks.Load(), finished.Load())
	}
}

func TestConnectionFailureRetriedOnce(t *testing.T) {
	rt := thenWhoami(refused())
	c := inProcessClient(t, rt)
	res, err := c.Whoami(exec(t))
	if err != nil {
		t.Fatal(err)
	}
	if rt.count() != 2 || !res.Retried {
		t.Fatalf("%d requests, Retried %v; want 2 and true", rt.count(), res.Retried)
	}

	rt = thenWhoami(refused(), refused(), refused())
	c = inProcessClient(t, rt)
	_, err = c.Whoami(exec(t))
	var te *apiclient.TransportError
	if !errors.As(err, &te) || rt.count() != 2 {
		t.Fatalf("err %v after %d requests, want a TransportError after 2", err, rt.count())
	}
}

func TestTransientFailuresRetried(t *testing.T) {
	failures := map[string]error{
		"refused":    &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED},
		"reset":      &net.OpError{Op: "read", Err: syscall.ECONNRESET},
		"closed eof": fmt.Errorf("server closed the connection: %w", io.EOF),
	}
	for name, failure := range failures {
		rt := thenWhoami(func(*http.Request) (*http.Response, error) { return nil, failure })
		c := inProcessClient(t, rt)
		if _, err := c.Whoami(exec(t)); err != nil || rt.count() != 2 {
			t.Errorf("%s: err %v after %d requests, want success after 2", name, err, rt.count())
		}
	}
}

func TestNonTransientFailuresNotRetried(t *testing.T) {
	failures := map[string]error{
		"handler aborted": errors.New("in-process handler aborted"),
		"dns permanent":   &net.OpError{Op: "dial", Err: &net.DNSError{Err: "no such host", Name: "x", IsNotFound: true}},
		"timeout":         context.DeadlineExceeded,
	}
	for name, failure := range failures {
		rt := thenWhoami(func(*http.Request) (*http.Response, error) { return nil, failure })
		c := inProcessClient(t, rt)
		if _, err := c.Whoami(exec(t)); err == nil || rt.count() != 1 {
			t.Errorf("%s: err %v after %d requests, want the failure after 1", name, err, rt.count())
		}
	}
}

func TestConnectionRetryNeedsLiveContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	rt := thenWhoami(func(*http.Request) (*http.Response, error) {
		cancel()
		return nil, &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}
	})
	c := inProcessClient(t, rt)
	_, err := c.Whoami(apiclient.NewExecution(ctx, apiclient.Policy{}))
	if err == nil || rt.count() != 1 {
		t.Fatalf("err %v after %d requests, want the failure after 1", err, rt.count())
	}
}
