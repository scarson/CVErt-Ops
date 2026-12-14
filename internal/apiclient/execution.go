// ABOUTME: Policy (immutable retry, wait and split rules) and Execution (one command or tool call's context and wait budget).
// ABOUTME: A caller builds one Execution and passes it to every operation call of that command or tool call.
package apiclient

import (
	"context"
	"math/rand/v2"
	"sync"
	"time"
)

// DefaultMaxAttempts bounds the attempts of one request when a policy sets no
// bound: retries after waits and the one connection retry all count.
const DefaultMaxAttempts = 5

// BusyJitter is the most jitter added to a check_busy or dry_run_busy wait.
const BusyJitter = 500 * time.Millisecond

// mcpWaitBudget is the MCP tool call's wait budget: it leaves room, inside the
// tool call's 50-second context, for the attempt that follows the last wait.
const mcpWaitBudget = 40 * time.Second

// AttemptHook runs immediately before each attempt, retries and splits
// included. ctx is the attempt's context, which is cancelled when the attempt
// ends; op tells an org-charged request from a /cves one (Operation's
// OrgRateLimited). A non-nil error refuses the attempt before anything is sent.
// Otherwise the client calls finished, when it is not nil, once the attempt
// has ended, on every path.
type AttemptHook func(ctx context.Context, op Operation) (finished func(), err error)

// Clock is the time source for waits. Tests inject one that never sleeps.
type Clock interface {
	Now() time.Time
	// Sleep waits for d or until ctx is done, and then returns ctx's error.
	Sleep(ctx context.Context, d time.Duration) error
}

// Policy says how the client reacts to rate limits, busy slots and check time
// limits. A Policy is a value: an Execution keeps its own copy, so a change to
// the caller's variable after NewExecution does not reach it.
type Policy struct {
	// WaitOnRateLimit waits Retry-After on a 429 rate_limited when the budget
	// allows; otherwise the 429 is returned at once.
	WaitOnRateLimit bool
	// SplitOnCheckTimeLimit splits a check batch once per branch of the split
	// tree on a 503 check_time_limit; otherwise its items are unanswered.
	SplitOnCheckTimeLimit bool
	// WaitBudget is the total time an execution may spend waiting on rate
	// limits and busy slots. The context's deadline also bounds every wait.
	WaitBudget time.Duration
	// MaxAttempts bounds the attempts of one request; zero means
	// DefaultMaxAttempts.
	MaxAttempts int
	// BeforeAttempt, when set, runs before each attempt.
	BeforeAttempt AttemptHook
	// Clock is the time source for waits; nil means the real clock.
	Clock Clock
	// Jitter returns a duration from 0 to max; nil means a uniform random one.
	Jitter func(max time.Duration) time.Duration
	// OrgPacer, when set, spaces the sends of operations that are charged to
	// the org's rate limit bucket (Operation's OrgRateLimited).
	OrgPacer OrgPacer
}

// OrgPacer spaces the org-rate-limited sends of one execution. The client asks
// Delay before each attempt, outside the attempt's timeout, and calls Sent just
// before handing each request to the transport. An implementation must be safe
// for concurrent use, but the two calls do not space concurrent callers: two
// can each be told no delay before either records its send.
type OrgPacer interface {
	// Delay returns how long to wait, from now, before the next send.
	Delay(now time.Time) time.Duration
	// Sent records a send handed to the transport at now.
	Sent(now time.Time)
}

// MCPPolicy is the MCP server's policy: a 429 is returned at once with its
// Retry-After, a busy slot is waited for within the budget, and a check
// time-limit 503 is never split.
func MCPPolicy() Policy {
	return Policy{WaitBudget: mcpWaitBudget, MaxAttempts: DefaultMaxAttempts}
}

// CLIPolicy is the command line's policy: rate limits and busy slots are
// waited for within maxWait, and a check time-limit 503 splits once per
// branch.
func CLIPolicy(maxWait time.Duration) Policy {
	return Policy{
		WaitOnRateLimit:       true,
		SplitOnCheckTimeLimit: true,
		WaitBudget:            maxWait,
		MaxAttempts:           DefaultMaxAttempts,
	}
}

// Execution is one CLI command or one MCP tool call: the context that bounds
// every request, wait and split of it, the policy it follows, and the wait
// budget its calls share. It is safe for concurrent use.
type Execution struct {
	ctx    context.Context
	policy Policy

	mu        sync.Mutex
	remaining time.Duration
}

// NewExecution starts an execution under ctx with policy p. The overall
// deadline is ctx's; each attempt's timeout can shorten it, never extend it.
func NewExecution(ctx context.Context, p Policy) *Execution {
	return &Execution{ctx: ctx, policy: p, remaining: p.WaitBudget}
}

// Context returns the execution's context.
func (e *Execution) Context() context.Context { return e.ctx }

// Remaining returns the wait budget not yet spent.
func (e *Execution) Remaining() time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.remaining
}

// reserve spends d of the wait budget, and of the time left before the
// context's deadline, when both allow it. It reports whether d was spent.
func (e *Execution) reserve(d time.Duration) bool {
	if dl, ok := e.ctx.Deadline(); ok && !e.clock().Now().Add(d).Before(dl) {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if d > e.remaining {
		return false
	}
	e.remaining -= d
	return true
}

func (e *Execution) maxAttempts() int {
	if e.policy.MaxAttempts > 0 {
		return e.policy.MaxAttempts
	}
	return DefaultMaxAttempts
}

func (e *Execution) clock() Clock {
	if e.policy.Clock != nil {
		return e.policy.Clock
	}
	return realClock{}
}

// pacer returns the policy's org pacer when op is charged to the org's rate
// limit bucket, and nil otherwise.
func (e *Execution) pacer(op Operation) OrgPacer {
	if e.policy.OrgPacer == nil || !op.OrgRateLimited() {
		return nil
	}
	return e.policy.OrgPacer
}

// pace waits the delay the org pacer asks for before a send of op. The wait
// comes before the attempt's timeout starts, spends none of the retry budget,
// and ends when the context does; the context is checked again after it, so a
// cancellation that a finished wait did not report stops the attempt.
func (e *Execution) pace(op Operation) error {
	pacer := e.pacer(op)
	if pacer == nil {
		return nil
	}
	if delay := pacer.Delay(e.clock().Now()); delay > 0 {
		if err := e.clock().Sleep(e.ctx, delay); err != nil {
			return err
		}
	}
	return e.ctx.Err()
}

func (e *Execution) jitter(maxJitter time.Duration) time.Duration {
	if e.policy.Jitter != nil {
		return e.policy.Jitter(maxJitter)
	}
	if maxJitter <= 0 {
		return 0
	}
	return rand.N(maxJitter + 1) //nolint:gosec // G404: jitter spreads retries; it needs no cryptographic randomness
}

// realClock waits on the wall clock.
type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }

func (realClock) Sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
