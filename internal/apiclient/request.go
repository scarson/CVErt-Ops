// ABOUTME: One attempt of one request: the generated method that returns *http.Response, then a bounded read of the body.
// ABOUTME: Judges a response in order: size, then redirect, then status; keeps the raw bytes on results and errors.
package apiclient

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"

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

// sendRecorder is the generated client's Doer for one attempt. It notes that
// the request was handed to the transport.
type sendRecorder struct {
	http *http.Client
	sent bool
}

func (s *sendRecorder) Do(req *http.Request) (*http.Response, error) {
	s.sent = true
	return s.http.Do(req)
}

// attemptOnce runs the execution's hook, sends one request and judges its
// response. sent reports whether the request reached the transport.
func (c *Client) attemptOnce(exec *Execution, op Operation, call callFunc) (resp *response, sent bool, err error) {
	ctx, cancel := context.WithTimeout(exec.ctx, RequestTimeout)
	defer cancel()
	if hook := exec.policy.BeforeAttempt; hook != nil {
		finished, err := hook(ctx, op)
		if err != nil {
			return nil, false, &AttemptRefusedError{Operation: op, Err: err}
		}
		if finished != nil {
			defer finished()
		}
	}
	doer := &sendRecorder{http: c.http}
	gc := &gen.Client{Server: c.base, Client: doer}
	httpResp, err := call(ctx, gc, c.editRequest)
	if err != nil {
		if httpResp != nil && httpResp.Body != nil {
			_ = httpResp.Body.Close()
		}
		return nil, doer.sent, &TransportError{Operation: op, Err: err}
	}
	defer func() { _ = httpResp.Body.Close() }()
	resp, err = judge(op, httpResp)
	return resp, true, err
}

// judge reads a response's body through a reader bounded at the operation's
// limit plus one byte and classifies it. Size comes first, for any status;
// then a 3xx is a redirect; then the status decides between a success and a
// *Problem.
func judge(op Operation, httpResp *http.Response) (*response, error) {
	limit := op.ResponseLimit()
	requestID := httpResp.Header.Get(requestIDHeader)
	body, readErr := io.ReadAll(io.LimitReader(httpResp.Body, limit+1))
	if int64(len(body)) > limit {
		return nil, &BodyTooLargeError{Operation: op, Status: httpResp.StatusCode, RequestID: requestID, Limit: limit}
	}
	if readErr != nil {
		return nil, &TransportError{Operation: op, ResponseReceived: true, Status: httpResp.StatusCode, RequestID: requestID, Err: readErr}
	}
	status := httpResp.StatusCode
	switch {
	case status >= 300 && status < 400:
		return nil, &RedirectError{Operation: op, Status: status, RequestID: requestID, Location: httpResp.Header.Get("Location")}
	case status >= 200 && status < 300:
		return &response{status: status, requestID: requestID, body: body}, nil
	default:
		return nil, newProblem(op, httpResp, requestID, body)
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
	// Raw is the body exactly as received.
	Raw []byte
	// Retried is true when the request was sent again after a connection
	// failure; Value is then the answer to the last request sent.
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

// validator checks a decoded success body beyond what decoding checks, and
// lists the enum values it does not know.
type validator[T any] func(raw []byte, v *T) ([]UnsupportedValue, error)

// run sends one operation's request under exec and decodes a success into T.
func run[T any](c *Client, exec *Execution, op Operation, call callFunc, validate validator[T]) (*Result[T], error) {
	resp, meta, err := c.do(exec, op, call)
	if err != nil {
		return nil, err
	}
	res := &Result[T]{Status: resp.status, RequestID: resp.requestID, Raw: resp.body, Retried: meta.retried}
	if err := json.Unmarshal(resp.body, &res.Value); err != nil {
		return nil, &DecodeError{Operation: op, Status: resp.status, RequestID: resp.requestID, Err: err, raw: resp.body}
	}
	if validate != nil {
		unsupported, err := validate(resp.body, &res.Value)
		if err != nil {
			return nil, &DecodeError{Operation: op, Status: resp.status, RequestID: resp.requestID, Err: err, raw: resp.body}
		}
		res.Unsupported = unsupported
	}
	return res, nil
}

// sendMeta describes how a request was sent.
type sendMeta struct {
	retried bool
	sent    bool
}

// do sends one operation's request under exec.
func (c *Client) do(exec *Execution, op Operation, call callFunc) (*response, sendMeta, error) {
	if exec == nil || exec.ctx == nil {
		return nil, sendMeta{}, &InputError{Operation: op, Field: "execution", Reason: "is nil: build one with NewExecution"}
	}
	resp, sent, err := c.attemptOnce(exec, op, call)
	return resp, sendMeta{sent: sent}, err
}
