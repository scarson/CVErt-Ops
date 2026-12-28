// ABOUTME: Tests of the retry and wait rules with an injected clock: rate-limit waits under each policy, busy waits with
// ABOUTME: jitter, time limits never resent, attempt bounds, a shared budget, cancellation, and the one connection retry.
package apiclient_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/scarson/cvert-ops/internal/apiclient"
	"github.com/scarson/cvert-ops/internal/apiclient/gen"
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

// thenOK answers the first len(first) requests with first and every later one
// with a success for the request's operation.
func thenOK(first ...responder) *scripted {
	return &scripted{respond: func(n int, r *http.Request) (*http.Response, error) {
		if n < len(first) {
			return first[n](r)
		}
		return okFor(r)
	}}
}

// okFor answers a request with a valid success for its operation.
func okFor(r *http.Request) (*http.Response, error) {
	switch {
	case strings.HasSuffix(r.URL.Path, "/check"):
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		var req gen.CheckRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			return nil, err
		}
		return okResponse(r, req, batchOpts{}), nil
	case strings.HasSuffix(r.URL.Path, "/whoami"):
		return jsonResponse(r, http.StatusOK, whoamiBody), nil
	case r.Method == http.MethodDelete:
		return textResponse(r, http.StatusNoContent, "", ""), nil
	case strings.HasSuffix(r.URL.Path, "/alert-rules/validate"):
		return jsonResponse(r, http.StatusOK, `{"valid":true,"errors":[],"warnings":[],"is_epss_only":false,"has_epss_condition":false}`), nil
	case strings.HasSuffix(r.URL.Path, "/dry-run"):
		// callOp asks for no look-back.
		return jsonResponse(r, http.StatusOK, `{"match_count":0,"candidates_evaluated":0,"partial":false,"sample_cves":[]}`), nil
	case strings.HasSuffix(r.URL.Path, "/alert-rules"):
		return jsonResponse(r, http.StatusOK, `{"items":[]}`), nil
	default:
		return jsonResponse(r, http.StatusOK, `{}`), nil
	}
}

// callOp calls op on c with fixed, valid input and returns its error.
func callOp(c *apiclient.Client, e *apiclient.Execution, op apiclient.Operation) error {
	rule := apiclient.Rule{Logic: "and", Conditions: json.RawMessage(`[]`)}
	var err error
	switch op {
	case apiclient.OpWhoami:
		_, err = c.Whoami(e)
	case apiclient.OpListCVEs:
		_, err = c.ListCVEs(e, nil)
	case apiclient.OpGetCVE:
		_, err = c.GetCVE(e, "CVE-2026-1")
	case apiclient.OpGetCVESources:
		_, err = c.GetCVESources(e, "CVE-2026-1")
	case apiclient.OpGetCVEFixStatus:
		_, err = c.GetCVEFixStatus(e, "CVE-2026-1")
	case apiclient.OpCheckComponents:
		_, err = c.CheckComponents(e, orgID, gen.CheckRequest{Items: purlItems(1)})
	case apiclient.OpListAlertEvents:
		_, err = c.ListAlertEvents(e, orgID, nil)
	case apiclient.OpListAlertRules:
		_, err = c.ListAlertRules(e, orgID, nil)
	case apiclient.OpValidateAlertRule:
		_, err = c.ValidateAlertRule(e, orgID, rule)
	case apiclient.OpDryRunUnsavedAlertRule:
		_, err = c.DryRunUnsavedAlertRule(e, orgID, rule, nil)
	case apiclient.OpDryRunAlertRule:
		_, err = c.DryRunAlertRule(e, orgID, ruleID, nil)
	case apiclient.OpListWatchlists:
		_, err = c.ListWatchlists(e, orgID, nil)
	case apiclient.OpGetWatchlist:
		_, err = c.GetWatchlist(e, orgID, watchlistID)
	case apiclient.OpListWatchlistItems:
		_, err = c.ListWatchlistItems(e, orgID, watchlistID, nil)
	case apiclient.OpCreateWatchlistItem:
		_, err = c.CreateWatchlistItem(e, orgID, watchlistID, gen.CreateWatchlistItemBody{ItemType: "cve", CveId: ptr("CVE-2026-1")})
	case apiclient.OpReplaceWatchlistItems:
		_, err = c.ReplaceWatchlistItems(e, orgID, watchlistID, []gen.CreateWatchlistItemBody{})
	case apiclient.OpReplaceWatchlistCVEItems:
		_, err = c.ReplaceWatchlistCVEItems(e, orgID, watchlistID, []string{})
	case apiclient.OpDeleteWatchlistItem:
		_, err = c.DeleteWatchlistItem(e, orgID, watchlistID, itemID)
	default:
		err = fmt.Errorf("callOp has no case for %s", op)
	}
	return err
}

// busyOperations names the operations each busy problem type is retried for.
var busyOperations = map[string][]apiclient.Operation{
	apiclient.ProblemTypeCheckBusy:  {apiclient.OpCheckComponents},
	apiclient.ProblemTypeDryRunBusy: {apiclient.OpDryRunAlertRule, apiclient.OpDryRunUnsavedAlertRule},
}

func TestBusyWaitsRetryAfterPlusJitter(t *testing.T) {
	for typ, ops := range busyOperations {
		for _, op := range ops {
			for _, p := range []apiclient.Policy{apiclient.MCPPolicy(), apiclient.CLIPolicy(time.Minute)} {
				clock := newFakeClock()
				var jitterMax time.Duration
				p.Clock = clock
				p.Jitter = func(m time.Duration) time.Duration { jitterMax = m; return m / 2 }
				rt := thenOK(answer(503, typ, "1"))
				c := inProcessClient(t, rt)
				if err := callOp(c, apiclient.NewExecution(t.Context(), p), op); err != nil {
					t.Fatalf("%s on %s: %v", typ, op, err)
				}
				want := time.Second + apiclient.BusyJitter/2
				if w := clock.waits(); rt.count() != 2 || len(w) != 1 || w[0] != want {
					t.Errorf("%s on %s: %d requests, waits %v; want 2 and [%v]", typ, op, rt.count(), w, want)
				}
				if jitterMax != apiclient.BusyJitter {
					t.Errorf("%s on %s: jitter asked for up to %v, want %v", typ, op, jitterMax, apiclient.BusyJitter)
				}
			}
		}
	}
}

func TestBusyNotRetriedForOtherOperations(t *testing.T) {
	for typ, ops := range busyOperations {
		for _, op := range apiclient.Operations() {
			if slices.Contains(ops, op) {
				continue
			}
			clock := newFakeClock()
			rt := thenOK(answer(503, typ, "1"))
			c := inProcessClient(t, rt)
			err := callOp(c, apiclient.NewExecution(t.Context(), testPolicy(apiclient.CLIPolicy(time.Minute), clock)), op)
			var p *apiclient.Problem
			if !errors.As(err, &p) || p.Type != typ || rt.count() != 1 || len(clock.waits()) != 0 {
				t.Errorf("%s on %s: err %v, %d requests, waits %v; want the problem after one request", typ, op, err, rt.count(), clock.waits())
			}
		}
	}
}

func TestBusyWithoutValidRetryAfterWaitsOneSecond(t *testing.T) {
	clock := newFakeClock()
	rt := thenOK(answer(503, apiclient.ProblemTypeCheckBusy, "x"))
	c := inProcessClient(t, rt)
	if err := callOp(c, apiclient.NewExecution(t.Context(), testPolicy(apiclient.MCPPolicy(), clock)), apiclient.OpCheckComponents); err != nil {
		t.Fatal(err)
	}
	if w := clock.waits(); len(w) != 1 || w[0] != time.Second {
		t.Fatalf("waits = %v, want [1s]", w)
	}
}

func TestTimeLimitsAndOtherProblemsAreNotResent(t *testing.T) {
	cases := map[string]responder{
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
		for _, op := range []apiclient.Operation{apiclient.OpWhoami, apiclient.OpDryRunAlertRule} {
			clock := newFakeClock()
			rt := thenOK(first)
			c := inProcessClient(t, rt)
			err := callOp(c, apiclient.NewExecution(t.Context(), testPolicy(apiclient.CLIPolicy(time.Minute), clock)), op)
			if err == nil || rt.count() != 1 || len(clock.waits()) != 0 {
				t.Errorf("%s on %s: err %v, %d requests, waits %v; want the problem after one request", name, op, err, rt.count(), clock.waits())
			}
		}
	}
}

func TestAttemptsBoundedByCount(t *testing.T) {
	cases := []struct {
		name    string
		op      apiclient.Operation
		respond responder
	}{
		{"rate limit zero", apiclient.OpWhoami, answer(429, apiclient.ProblemTypeRateLimited, "0")},
		{"busy zero", apiclient.OpCheckComponents, answer(503, apiclient.ProblemTypeCheckBusy, "0")},
		{"busy malformed", apiclient.OpCheckComponents, answer(503, apiclient.ProblemTypeCheckBusy, "-3")},
		{"dry-run busy zero", apiclient.OpDryRunAlertRule, answer(503, apiclient.ProblemTypeDryRunBusy, "0")},
	}
	for _, tc := range cases {
		clock := newFakeClock()
		rt := &scripted{respond: func(_ int, r *http.Request) (*http.Response, error) { return tc.respond(r) }}
		c := inProcessClient(t, rt)
		p := testPolicy(apiclient.CLIPolicy(time.Hour), clock)
		p.MaxAttempts = 4
		err := callOp(c, apiclient.NewExecution(t.Context(), p), tc.op)
		var prob *apiclient.Problem
		if !errors.As(err, &prob) || rt.count() != 4 {
			t.Errorf("%s: err %v after %d requests, want the problem after 4", tc.name, err, rt.count())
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

// TestRealClockWaitEndsOnCancel runs a call into the real clock's wait inside
// a synctest bubble, whose clock is fake: synctest.Wait returns once the call
// is blocked in the wait, the context is then cancelled, and the call must
// return context.Canceled with no bubble time passed. A wait that ignored
// cancellation would return only when the bubble's clock reached the
// one-hour Retry-After.
func TestRealClockWaitEndsOnCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		rt := thenWhoami(answer(429, apiclient.ProblemTypeRateLimited, "3600"))
		c := inProcessClient(t, rt)
		done := make(chan error, 1)
		start := time.Now()
		go func() {
			_, err := c.Whoami(apiclient.NewExecution(ctx, apiclient.CLIPolicy(2*time.Hour)))
			done <- err
		}()
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("the call returned before the cancel: %v", err)
		default:
		}
		if rt.count() != 1 {
			t.Fatalf("%d requests before the wait, want 1", rt.count())
		}
		cancel()
		err := <-done
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		if elapsed := time.Since(start); elapsed != 0 {
			t.Fatalf("the call returned after %v of bubble time, want at once on cancel", elapsed)
		}
		if rt.count() != 1 {
			t.Fatalf("%d requests, want 1: no attempt after the cancelled wait", rt.count())
		}
	})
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
		"refused":         &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED},
		"reset":           &net.OpError{Op: "read", Err: syscall.ECONNRESET},
		"closed eof":      fmt.Errorf("server closed the connection: %w", io.EOF),
		"windows refused": &net.OpError{Op: "dial", Err: os.NewSyscallError("connectex", syscall.Errno(10061))},
		"windows reset":   &net.OpError{Op: "read", Err: os.NewSyscallError("wsarecv", syscall.Errno(10054))},
		"dns temporary":   &net.OpError{Op: "dial", Err: &net.DNSError{Err: "server misbehaving", Name: "x", IsTemporary: true}},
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
		"handler aborted":            errors.New("in-process handler aborted"),
		"dns permanent":              &net.OpError{Op: "dial", Err: &net.DNSError{Err: "no such host", Name: "x", IsNotFound: true}},
		"timeout":                    context.DeadlineExceeded,
		"dial address not available": &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.EADDRNOTAVAIL)},
		"dial bad address":           &net.OpError{Op: "dial", Err: &net.AddrError{Err: "missing port in address", Addr: "host"}},
		"dial no route":              &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.EHOSTUNREACH)},
		"dial permission":            &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.EACCES)},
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

func TestHookRefusalIsNeverRecovered(t *testing.T) {
	refusals := map[string]error{
		"rate-limit problem": &apiclient.Problem{Status: 429, Type: apiclient.ProblemTypeRateLimited, RetryAfter: time.Second, HasRetryAfter: true},
		"busy problem":       &apiclient.Problem{Status: 503, Type: apiclient.ProblemTypeCheckBusy, RetryAfter: time.Second, HasRetryAfter: true},
		"transient transport": &apiclient.TransportError{Operation: apiclient.OpCheckComponents,
			Err: &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}},
		"candidate limit": &apiclient.Problem{Status: 422, Type: apiclient.ProblemTypeCandidateLimit},
		"time limit":      &apiclient.Problem{Status: 503, Type: apiclient.ProblemTypeCheckTimeLimit},
	}
	for name, refusal := range refusals {
		for _, op := range []apiclient.Operation{apiclient.OpWhoami, apiclient.OpCheckComponents} {
			clock := newFakeClock()
			var hooks int
			p := testPolicy(apiclient.CLIPolicy(time.Minute), clock)
			p.BeforeAttempt = func(context.Context, apiclient.Operation) (func(), error) {
				hooks++
				return nil, refusal
			}
			rt := thenOK()
			c := inProcessClient(t, rt)
			err := callOp(c, apiclient.NewExecution(t.Context(), p), op)
			var re *apiclient.AttemptRefusedError
			if !errors.As(err, &re) {
				t.Errorf("%s on %s: err = %v, want the AttemptRefusedError", name, op, err)
			}
			if hooks != 1 || rt.count() != 0 || len(clock.waits()) != 0 {
				t.Errorf("%s on %s: %d hook calls, %d requests, waits %v; want 1, 0, none", name, op, hooks, rt.count(), clock.waits())
			}
		}
	}
}

func TestResultCountsSends(t *testing.T) {
	cases := []struct {
		name  string
		op    apiclient.Operation
		first []responder
		sends int
	}{
		{"one send", apiclient.OpWhoami, nil, 1},
		{"rate limit then answer", apiclient.OpWhoami, []responder{answer(429, apiclient.ProblemTypeRateLimited, "1")}, 2},
		{"busy then answer", apiclient.OpDryRunAlertRule, []responder{answer(503, apiclient.ProblemTypeDryRunBusy, "1")}, 2},
		{"connection failure then answer", apiclient.OpWhoami, []responder{refused()}, 2},
		{"rate limit twice then answer", apiclient.OpWhoami, []responder{answer(429, apiclient.ProblemTypeRateLimited, "1"), answer(429, apiclient.ProblemTypeRateLimited, "1")}, 3},
	}
	for _, tc := range cases {
		rt := thenOK(tc.first...)
		c := inProcessClient(t, rt)
		e := apiclient.NewExecution(t.Context(), testPolicy(apiclient.CLIPolicy(time.Minute), newFakeClock()))
		var sends int
		var retried bool
		switch tc.op {
		case apiclient.OpWhoami:
			res, err := c.Whoami(e)
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			sends, retried = res.Sends, res.Retried
		case apiclient.OpDryRunAlertRule:
			res, err := c.DryRunAlertRule(e, orgID, ruleID, nil)
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			sends, retried = res.Sends, res.Retried
		}
		if sends != tc.sends || retried != (tc.sends > 1) || rt.count() != tc.sends {
			t.Errorf("%s: Sends %d Retried %v after %d requests; want Sends %d", tc.name, sends, retried, rt.count(), tc.sends)
		}
	}
}

func TestCheckRunCountsSends(t *testing.T) {
	cases := []struct {
		name     string
		s        *checkServer
		requests int
		retried  bool
	}{
		{"busy then answer", &checkServer{respond: func(n int, req gen.CheckRequest, r *http.Request) (*http.Response, error) {
			if n == 0 {
				return problemResponse(r, 503, apiclient.ProblemTypeCheckBusy, "1"), nil
			}
			return okResponse(r, req, batchOpts{}), nil
		}}, 2, true},
		{"rate limit then answer", &checkServer{respond: func(n int, req gen.CheckRequest, r *http.Request) (*http.Response, error) {
			if n == 0 {
				return problemResponse(r, 429, apiclient.ProblemTypeRateLimited, "1"), nil
			}
			return okResponse(r, req, batchOpts{}), nil
		}}, 2, true},
		{"split, no retry", candidateLimitAbove(1), 3, false},
	}
	for _, tc := range cases {
		pacer := &recordingPacer{}
		p := apiclient.CLIPolicy(time.Minute)
		p.OrgPacer = pacer
		run, err := runCheck(t, tc.s, p, gen.CheckRequest{Items: purlItems(2)})
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if run.Requests != tc.requests || run.Retried != tc.retried {
			t.Errorf("%s: Requests %d Retried %v, want %d %v", tc.name, run.Requests, run.Retried, tc.requests, tc.retried)
		}
		if _, sends := pacer.recorded(); len(sends) != len(tc.s.sizes()) {
			t.Errorf("%s: the pacer recorded %d sends, the transport got %d", tc.name, len(sends), len(tc.s.sizes()))
		}
	}

	// A busy answer, then a second attempt the hook refuses: one send.
	s := &checkServer{respond: func(_ int, _ gen.CheckRequest, r *http.Request) (*http.Response, error) {
		return problemResponse(r, 503, apiclient.ProblemTypeCheckBusy, "1"), nil
	}}
	p := testPolicy(apiclient.CLIPolicy(time.Minute), newFakeClock())
	pacer := &recordingPacer{}
	p.OrgPacer = pacer
	attempts := 0
	p.BeforeAttempt = func(context.Context, apiclient.Operation) (func(), error) {
		attempts++
		if attempts > 1 {
			return nil, errors.New("lane closed")
		}
		return nil, nil
	}
	c := inProcessClient(t, s)
	run, err := c.CheckComponents(apiclient.NewExecution(t.Context(), p), orgID, gen.CheckRequest{Items: purlItems(2)})
	var re *apiclient.AttemptRefusedError
	if !errors.As(err, &re) || run == nil {
		t.Fatalf("err = %v, want the refusal with a run", err)
	}
	if run.Requests != 1 || run.Retried || len(run.Unanswered) != 2 || !run.Unanswered[0].Sent {
		t.Fatalf("run = Requests %d Retried %v unanswered %+v; want 1 send, no retry, both items sent", run.Requests, run.Retried, run.Unanswered)
	}
	if _, sends := pacer.recorded(); len(sends) != 1 || len(s.sizes()) != 1 {
		t.Errorf("the pacer recorded %d sends, the transport got %d; want 1 each: the refused attempt is not a send", len(sends), len(s.sizes()))
	}
}

func TestTransportErrorWrappingAProblemIsNotRecovered(t *testing.T) {
	wrapped := map[string]*apiclient.Problem{
		"candidate limit": {Status: 422, Type: apiclient.ProblemTypeCandidateLimit},
		"time limit":      {Status: 503, Type: apiclient.ProblemTypeCheckTimeLimit},
		"busy":            {Status: 503, Type: apiclient.ProblemTypeCheckBusy, RetryAfter: time.Second, HasRetryAfter: true},
		"rate limit":      {Status: 429, Type: apiclient.ProblemTypeRateLimited, RetryAfter: time.Second, HasRetryAfter: true},
	}
	for name, p := range wrapped {
		clock := newFakeClock()
		rt := &scripted{respond: func(int, *http.Request) (*http.Response, error) {
			return nil, fmt.Errorf("upstream said: %w", p)
		}}
		c := inProcessClient(t, rt)
		run, err := c.CheckComponents(apiclient.NewExecution(t.Context(), testPolicy(apiclient.CLIPolicy(time.Minute), clock)),
			orgID, gen.CheckRequest{Items: purlItems(2)})
		var te *apiclient.TransportError
		if !errors.As(err, &te) {
			t.Errorf("%s: err = %v, want the TransportError", name, err)
		}
		if rt.count() != 1 || len(clock.waits()) != 0 || run == nil || len(run.Unanswered) != 2 {
			t.Errorf("%s: %d requests, waits %v, run %+v; want one request, no wait, no split", name, rt.count(), clock.waits(), run)
		}
	}
}
