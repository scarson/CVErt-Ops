// ABOUTME: One attempt of one request: the generated method that returns *http.Response, then a bounded read of the body.
// ABOUTME: Judges a response in order: size, then redirect, then status; keeps the raw bytes on results and errors.
package apiclient

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/scarson/cvert-ops/internal/apiclient/gen"
)

// requestIDHeader is the response header that carries the server's request ID.
const requestIDHeader = "X-Request-Id"

// acceptHeader names the two media types the API answers with.
const acceptHeader = "application/json, application/problem+json"

// callFunc calls one generated method that returns *http.Response.
type callFunc func(ctx context.Context, gc *gen.Client, editors ...gen.RequestEditorFn) (*http.Response, error)

// response is a 2xx response, read to its end within the limit.
type response struct {
	status    int
	requestID string
	body      []byte
}

// sendRecorder is the generated client's Doer for one attempt. It hands the
// request to the transport itself, so the response reaches judge exactly as
// the transport returned it, and notes that the request was handed over. When
// recordSend is set it is called just before the hand-over, so the org pacer
// counts the send at dispatch, not when its answer arrives.
type sendRecorder struct {
	transport  http.RoundTripper
	recordSend func()
	sent       bool
}

func (s *sendRecorder) Do(req *http.Request) (*http.Response, error) {
	s.sent = true
	if s.recordSend != nil {
		s.recordSend()
	}
	// The URL is the configured deployment's base (checked by New) or the
	// in-process origin, joined with a generated operation path.
	resp, err := s.transport.RoundTrip(req) //nolint:gosec // G704: the destination is the operator-configured API base, not untrusted input
	if err != nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		return nil, err
	}
	if resp.Body == nil {
		resp.Body = http.NoBody
	}
	return resp, nil
}

// attemptOnce runs the execution's hook, sends one request and judges its
// response. sent reports whether the request reached the transport.
func (c *Client) attemptOnce(exec *Execution, op Operation, call callFunc) (resp *response, sent bool, err error) {
	ctx, cancel := context.WithTimeout(exec.ctx, RequestTimeout)
	defer cancel()
	if hook := exec.policy.BeforeAttempt; hook != nil {
		finished, err := hook(ctx, op)
		if err != nil {
			return nil, false, &AttemptRefusedError{Operation: op, Err: c.red().err(err)}
		}
		if finished != nil {
			defer finished()
		}
	}
	doer := &sendRecorder{transport: c.transport}
	if pacer := exec.pacer(op); pacer != nil {
		doer.recordSend = func() { pacer.Sent(exec.clock().Now()) }
	}
	gc := &gen.Client{Server: c.base, Client: doer}
	httpResp, err := call(ctx, gc, c.editRequest)
	if err != nil {
		if httpResp != nil && httpResp.Body != nil {
			_ = httpResp.Body.Close()
		}
		return nil, doer.sent, &TransportError{Operation: op, Err: c.red().err(err)}
	}
	defer func() { _ = httpResp.Body.Close() }()
	resp, err = judge(op, httpResp, c.red())
	return resp, true, err
}

// judge reads a response's body through a reader bounded at the operation's
// limit plus one byte and classifies it. Size comes first, for any status;
// then a 3xx is a redirect; then the status decides between a success and a
// *Problem.
func judge(op Operation, httpResp *http.Response, red redactor) (*response, error) {
	limit := op.ResponseLimit()
	requestID := red.str(httpResp.Header.Get(requestIDHeader))
	body, readErr := io.ReadAll(io.LimitReader(httpResp.Body, limit+1))
	if int64(len(body)) > limit {
		return nil, &BodyTooLargeError{Operation: op, Status: httpResp.StatusCode, RequestID: requestID, Limit: limit}
	}
	if readErr != nil {
		return nil, &TransportError{Operation: op, ResponseReceived: true, Status: httpResp.StatusCode, RequestID: requestID, Err: red.err(readErr)}
	}
	status := httpResp.StatusCode
	switch {
	case status >= 300 && status < 400:
		return nil, &RedirectError{Operation: op, Status: status, RequestID: requestID, Location: red.str(httpResp.Header.Get("Location"))}
	case status >= 200 && status < 300:
		return &response{status: status, requestID: requestID, body: body}, nil
	default:
		return nil, newProblem(op, httpResp, requestID, body, red)
	}
}

// editRequest sets the headers every request carries.
func (c *Client) editRequest(_ context.Context, req *http.Request) error {
	req.Header.Set("Authorization", "Bearer "+c.key)
	req.Header.Set("Accept", acceptHeader)
	if c.userAgent != "" {
		req.Header.Set("User-Agent", c.userAgent)
	}
	return nil
}

// Result is a decoded success response with the facts of the response that
// gave it.
type Result[T any] struct {
	// Value is the decoded body.
	Value     T
	Status    int
	RequestID string
	// Raw is the body exactly as received, not redacted: a caller does not
	// log it.
	Raw []byte
	// Sends counts the attempts that reached the transport: more than one
	// after a wait on a rate limit or busy slot, or a connection retry.
	Sends int
	// Retried is true when Sends is more than one. Value is then the answer to
	// the last request sent: a replace that was retried reports the last
	// response's counts, which may all be unchanged.
	Retried bool
	// Unsupported lists enum values in the body that this client does not
	// know. They are kept in Value as received.
	Unsupported []UnsupportedValue
}

// UnsupportedValue is an enum value the client does not know, at a JSON path
// such as results[3].status.
type UnsupportedValue struct {
	Path  string
	Value string
}

func (u UnsupportedValue) String() string { return fmt.Sprintf("%s=%q", u.Path, u.Value) }

// decodedCheck checks a decoded success body beyond what decoding checks.
type decodedCheck[T any] func(v *T) error

// run sends one operation's request under exec and decodes a success into T.
// When rules is not nil the body's shape is checked first, in one streaming
// pass, before anything is decoded; check then runs on the decoded value.
// Every enum value the generated types do not know is listed in Unsupported.
func run[T any](c *Client, exec *Execution, op Operation, call callFunc, rules map[string]objectRule, check decodedCheck[T]) (*Result[T], error) {
	return runExpecting(c, exec, op, 0, call, rules, check)
}

// runExpecting is run for an operation that answers with one success status:
// any other 2xx, the empty answer of a delete included, is a *DecodeError, an
// answer the client cannot trust. status 0 accepts any 2xx.
func runExpecting[T any](c *Client, exec *Execution, op Operation, status int, call callFunc, rules map[string]objectRule, check decodedCheck[T]) (*Result[T], error) {
	answer := answerCheck[T]{shape: shapeCheck{rules: rules}}
	if check != nil {
		answer.check = func(v *T, _ []byte) error { return check(v) }
	}
	return runChecked(c, exec, op, status, call, answer)
}

// answerCheck is what an operation's success body is held to: shape, the streaming pass
// (its rules, and the null array entries and members it refuses), and check, which runs on
// the decoded value with the body it came from, for a member's presence that the decoded
// value cannot show.
type answerCheck[T any] struct {
	shape shapeCheck
	check func(v *T, body []byte) error
}

// runChecked is runExpecting with the whole answerCheck: the shape pass runs when it has
// rules.
func runChecked[T any](c *Client, exec *Execution, op Operation, status int, call callFunc, answer answerCheck[T]) (*Result[T], error) {
	resp, meta, err := c.do(exec, op, call)
	if err != nil {
		return nil, err
	}
	invalid := func(err error) error {
		return &DecodeError{Operation: op, Status: resp.status, RequestID: resp.requestID, Err: c.red().err(err), raw: resp.body}
	}
	if status != 0 && resp.status != status {
		return nil, invalid(fmt.Errorf("the success status is %d, not the %d this operation answers with", resp.status, status))
	}
	res := &Result[T]{Status: resp.status, RequestID: resp.requestID, Raw: resp.body, Sends: meta.sends, Retried: meta.retried()}
	if _, empty := any(res.Value).(NoContent); empty {
		return res, nil
	}
	if answer.shape.rules != nil {
		shape := answer.shape
		if err := shape.walk(resp.body); err != nil {
			return nil, invalid(err)
		}
	}
	if err := json.Unmarshal(resp.body, &res.Value); err != nil {
		return nil, invalid(err)
	}
	if answer.check != nil {
		if err := answer.check(&res.Value, resp.body); err != nil {
			return nil, invalid(err)
		}
	}
	res.Unsupported = unknownEnums(&res.Value, "")
	return res, nil
}

// sendMeta describes how a request was sent.
type sendMeta struct {
	// sends counts the attempts that reached the transport, counted where
	// each is handed over.
	sends int
}

// retried reports whether the request was handed to the transport more than
// once.
func (m sendMeta) retried() bool { return m.sends > 1 }

// busyDefaultWait is the wait on a busy slot whose Retry-After is absent or
// not valid. The server sends 1.
const busyDefaultWait = time.Second

// do sends one operation's request under exec, with the policy's retries:
//   - a 429 rate_limited waits Retry-After when the policy says so;
//   - a 503 check_busy (for the check) or dry_run_busy (for the two dry runs)
//     waits Retry-After plus jitter;
//   - a connection failure before any response is sent once more when the
//     failure is transient, the context is live and the operation is
//     replayable (the body is rebuilt from bytes the client holds). When a
//     certificate is refused on that second send, the first failure is
//     returned: the first send may have taken effect, and a CertificateFault
//     says that nothing was sent;
//   - anything else, time limits and a refusal by the hook included, is
//     returned at once.
//
// A wait is taken only when it fits in the execution's budget and before the
// context's deadline. Attempts are bounded by count as well. Before every
// attempt of an org-rate-limited operation the policy's OrgPacer, when set,
// may ask for a wait of its own, which spends none of the budget.
func (c *Client) do(exec *Execution, op Operation, call callFunc) (*response, sendMeta, error) {
	var meta sendMeta
	if exec == nil || exec.ctx == nil {
		return nil, meta, &InputError{Operation: op, Field: "execution", Reason: "is nil: build one with NewExecution"}
	}
	var lost error // the connection failure after which the request was sent once more
	for attempt := 1; ; attempt++ {
		if err := exec.ctx.Err(); err != nil {
			return nil, meta, err
		}
		// The org pacer's wait, outside and before the attempt's timeout.
		if err := exec.pace(op); err != nil {
			return nil, meta, err
		}
		resp, sent, err := c.attemptOnce(exec, op, call)
		if sent {
			meta.sends++
		}
		if err == nil {
			return resp, meta, nil
		}
		// A refusal by the hook is never recovered from, whatever error it
		// wraps: no attempt was sent.
		if refusal, ok := err.(*AttemptRefusedError); ok {
			return nil, meta, refusal
		}
		if lost != nil && CertificateFault(err) != "" {
			return nil, meta, lost
		}
		if attempt >= exec.maxAttempts() {
			return nil, meta, err
		}
		if te, ok := err.(*TransportError); ok {
			if lost != nil || !op.replayable() || !te.transient() || exec.ctx.Err() != nil {
				return nil, meta, err
			}
			lost = te
			continue
		}
		wait, ok := waitFor(exec, op, err)
		if !ok || !exec.reserve(wait) {
			return nil, meta, err
		}
		if serr := exec.clock().Sleep(exec.ctx, wait); serr != nil {
			return nil, meta, serr
		}
	}
}

// waitFor returns how long to wait before resending op after err, and whether
// err is one the policy waits on for op. A busy slot is waited for only by the
// operation that has one: check_busy by the check, dry_run_busy by the two
// dry runs. Neither type says that any other operation, a write included, was
// refused before it took effect, so for those it is returned at once.
func waitFor(exec *Execution, op Operation, err error) (time.Duration, bool) {
	// Only a problem response that judge returned is waited on, never a
	// problem found inside another error.
	p, ok := err.(*Problem)
	if !ok {
		return 0, false
	}
	switch {
	case IsRateLimited(p):
		if !exec.policy.WaitOnRateLimit || !p.HasRetryAfter {
			return 0, false
		}
		return p.RetryAfter, true
	case IsCheckBusy(p) && op == OpCheckComponents,
		IsDryRunBusy(p) && (op == OpDryRunAlertRule || op == OpDryRunUnsavedAlertRule):
		wait := busyDefaultWait
		if p.HasRetryAfter {
			wait = p.RetryAfter
		}
		return wait + exec.jitter(BusyJitter), true
	default:
		return 0, false
	}
}
