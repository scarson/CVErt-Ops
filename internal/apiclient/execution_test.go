// ABOUTME: Tests of Policy, Execution and the pre-attempt hook as a caller uses them: one execution over several calls,
// ABOUTME: the hook's context and operation, refusal before sending, and the finished function called on every path.
package apiclient_test

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/apiclient"
)

// noJitter is a jitter source that adds nothing.
func noJitter(time.Duration) time.Duration { return 0 }

// testPolicy returns p with the fake clock and no jitter.
func testPolicy(p apiclient.Policy, clock *fakeClock) apiclient.Policy {
	p.Clock = clock
	p.Jitter = noJitter
	return p
}

// eventLog records events from a hook and a transport in order.
type eventLog struct {
	mu     sync.Mutex
	events []string
}

func (l *eventLog) add(e string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, e)
}

func (l *eventLog) list() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.events...)
}

func TestPolicies(t *testing.T) {
	mcp := apiclient.MCPPolicy()
	if mcp.WaitOnRateLimit || mcp.SplitOnCheckTimeLimit || mcp.WaitBudget <= 0 || mcp.MaxAttempts <= 0 {
		t.Errorf("MCPPolicy() = %+v", mcp)
	}
	cli := apiclient.CLIPolicy(2 * time.Minute)
	if !cli.WaitOnRateLimit || !cli.SplitOnCheckTimeLimit || cli.WaitBudget != 2*time.Minute || cli.MaxAttempts <= 0 {
		t.Errorf("CLIPolicy(2m) = %+v", cli)
	}
}

func TestExecutionKeepsItsOwnPolicy(t *testing.T) {
	p := apiclient.CLIPolicy(time.Minute)
	e := apiclient.NewExecution(t.Context(), p)
	p.WaitBudget = time.Hour
	if got := e.Remaining(); got != time.Minute {
		t.Fatalf("Remaining() = %v after the caller changed its policy variable, want 1m", got)
	}
	if e.Context() != t.Context() {
		t.Fatal("Context() is not the execution's context")
	}
}

func TestNilExecutionRefused(t *testing.T) {
	sent := false
	c := inProcessClient(t, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		sent = true
		return jsonResponse(r, http.StatusOK, whoamiBody), nil
	}))
	_, err := c.Whoami(nil)
	var ie *apiclient.InputError
	if !errors.As(err, &ie) || sent {
		t.Fatalf("Whoami(nil): err = %v, sent = %v; want an InputError and nothing sent", err, sent)
	}
}

func TestHookRunsBeforeSendAndFinishesOnEveryPath(t *testing.T) {
	responders := map[string]func(*http.Request) (*http.Response, error){
		"success":   func(r *http.Request) (*http.Response, error) { return jsonResponse(r, http.StatusOK, whoamiBody), nil },
		"problem":   func(r *http.Request) (*http.Response, error) { return jsonResponse(r, http.StatusNotFound, `{}`), nil },
		"transport": func(*http.Request) (*http.Response, error) { return nil, errors.New("handler aborted") },
		"decode":    func(r *http.Request) (*http.Response, error) { return jsonResponse(r, http.StatusOK, `{`), nil },
		"too large": func(r *http.Request) (*http.Response, error) {
			return sizedResponse(r, http.StatusOK, "", apiclient.MaxResponseBytes+1, nil), nil
		},
		"redirect": func(r *http.Request) (*http.Response, error) { return textResponse(r, http.StatusFound, "", ""), nil },
	}
	for name, respond := range responders {
		var log eventLog
		var hookCtx context.Context
		var hookOp apiclient.Operation
		p := apiclient.Policy{BeforeAttempt: func(ctx context.Context, op apiclient.Operation) (func(), error) {
			hookCtx, hookOp = ctx, op
			log.add("hook")
			return func() { log.add("finished") }, nil
		}}
		c := inProcessClient(t, roundTripFunc(func(r *http.Request) (*http.Response, error) {
			log.add("send")
			return respond(r)
		}))
		_, _ = c.Whoami(apiclient.NewExecution(t.Context(), p))
		got := log.list()
		if len(got) != 3 || got[0] != "hook" || got[1] != "send" || got[2] != "finished" {
			t.Errorf("%s: events = %v, want [hook send finished]", name, got)
		}
		if hookOp != apiclient.OpWhoami {
			t.Errorf("%s: hook saw operation %q", name, hookOp)
		}
		if hookCtx == nil || hookCtx.Done() == nil {
			t.Errorf("%s: the hook's context is not cancellable", name)
		} else if hookCtx.Err() == nil {
			t.Errorf("%s: the hook's context is still live after the attempt finished", name)
		}
	}
}

func TestHookContextHasTheAttemptDeadline(t *testing.T) {
	var deadline time.Time
	var ok bool
	p := apiclient.Policy{BeforeAttempt: func(ctx context.Context, _ apiclient.Operation) (func(), error) {
		deadline, ok = ctx.Deadline()
		return nil, nil
	}}
	c := handlerClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(whoamiBody))
	})
	start := time.Now()
	if _, err := c.Whoami(apiclient.NewExecution(t.Context(), p)); err != nil {
		t.Fatal(err)
	}
	if !ok || deadline.After(start.Add(apiclient.RequestTimeout+time.Second)) {
		t.Fatalf("hook deadline = %v (set %v), want within the request timeout", deadline, ok)
	}
}

func TestHookRefusesBeforeAnythingIsSent(t *testing.T) {
	refusal := errors.New("lane closed")
	sent := false
	finished := false
	p := apiclient.Policy{BeforeAttempt: func(context.Context, apiclient.Operation) (func(), error) {
		return func() { finished = true }, refusal
	}}
	c := inProcessClient(t, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		sent = true
		return jsonResponse(r, http.StatusOK, whoamiBody), nil
	}))
	_, err := c.Whoami(apiclient.NewExecution(t.Context(), p))
	var re *apiclient.AttemptRefusedError
	if !errors.As(err, &re) || !errors.Is(err, refusal) {
		t.Fatalf("err = %v, want *AttemptRefusedError wrapping the refusal", err)
	}
	if sent {
		t.Fatal("a request was sent after the hook refused")
	}
	if finished {
		t.Fatal("the finished function of a refused attempt was called")
	}
}

func TestOperationRateLimitCharge(t *testing.T) {
	free := map[apiclient.Operation]bool{
		apiclient.OpListCVEs: true, apiclient.OpGetCVE: true, apiclient.OpGetCVESources: true, apiclient.OpGetCVEFixStatus: true,
	}
	for _, op := range apiclient.Operations() {
		if got := op.OrgRateLimited(); got == free[op] {
			t.Errorf("%s.OrgRateLimited() = %v", op, got)
		}
	}
}
