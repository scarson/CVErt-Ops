// ABOUTME: The stdio MCP server: one long-lived SDK server over checked input and guarded output, tools registered once
// ABOUTME: the key's identity is known, every API attempt through one lane, and a fixed error for each way the session ends.
package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/scarson/cvert-ops/internal/apiclient"
)

// The errors Serve ends with, besides ctx's error and ErrMalformedInput, ErrInputFailed,
// ErrOutputHeldKey and ErrOutputFailed. Each text is fixed and repeats nothing of the session.
var (
	// ErrRegistrationFailed: the tools could not be registered once the identity was known.
	ErrRegistrationFailed = errors.New("registering the tools failed")
	// ErrOutputUndelivered: the session stopped with an outgoing message not delivered, or with a
	// call it had read not answered.
	ErrOutputUndelivered = errors.New("the session ended with an outgoing message not delivered")
	// ErrSessionFailed: the SDK ended the session with an error of its own, or did not end it
	// within the shutdown grace period.
	ErrSessionFailed = errors.New("the MCP session failed")
)

// Fixed JSON-RPC errors of the stdio server's receiving middleware.
const (
	// toolListUnavailable answers tools/list while the key's identity cannot be established, but
	// for a refused TLS certificate, which toolListNotRequested names.
	toolListUnavailable = "the tool list is not available: the API key's identity could not be established " +
		"(the server could not be reached, or refused the lookup). List the tools again later."
	// toolsNotRegistered answers tools/list and tools/call after the tools failed to register.
	toolsNotRegistered = "the tools could not be registered; restart the server"
	// serverStopping answers a request that arrives after the server began to stop.
	serverStopping = "the server is stopping"
	// requestFailed answers a request whose handling panicked.
	requestFailed = "the request failed with an internal error"
)

// toolListNotRequested is the text that answers tools/list when a TLS certificate could not be
// verified, so that nothing was sent. fault is apiclient.CertificateFault's fixed text.
func toolListNotRequested(fault string) string {
	return "the tool list is not available: the lookup of the API key's identity was not sent: " + fault +
		". Listing the tools again does not help until that is corrected: tell the user."
}

// defaultShutdownGrace is how long a stdio session may take to answer the calls it has read
// after its input ended cleanly, and how long Serve then waits, once it is stopping, for the SDK,
// the output goroutine and the streams' Close together: at most two of these periods in all.
const defaultShutdownGrace = 2 * time.Second

// StdioConfig is what a stdio server is built from.
type StdioConfig struct {
	Catalog *Catalog
	// Client is the network client with the configured key. Every request it sends, identity
	// lookups included, goes through the server's one-request lane.
	Client *apiclient.Client
	// Stdin and Stdout are the session's streams. Stdout receives only MCP messages. Each is
	// closed, when it is an io.Closer, as the session ends; a Close that blocks is abandoned.
	Stdin  io.Reader
	Stdout io.Writer
}

// StdioServer serves the catalog over one pair of streams, for one agent host. It is built
// with NewStdioServer; LookupIdentity may be called before Serve, which is called once.
//
// Tools are registered only once the key's identity is known: from Serve's startup identity,
// or from the first tools/list or tools/call that looks it up successfully. Until then those
// two methods trigger a lookup each, serialized, and get an error when it fails; nothing is
// published for a failed lookup. Every other method (initialization, discovery, protocol
// housekeeping, subscriptions/listen) proceeds without the identity.
//
// The identity is a snapshot taken when it was established: the offered tools do not follow a
// later change of the key's role or scope. The API checks every tool request again.
type StdioServer struct {
	catalog *Catalog
	client  *apiclient.Client
	stdin   io.Reader
	stdout  io.Writer
	lane    *lane
	grace   time.Duration

	// register adds the tools of call to the server; registerTools by default.
	register func(*mcp.Server, Call)
	// onGateWait, when set, runs each time a request waits for another's identity lookup.
	onGateWait func()

	// Set by Serve before the session starts.
	server         *mcp.Server
	out            *outputOwner
	lifetime       context.Context
	cancelLifetime context.CancelFunc

	// lookups serializes identity lookups: holding it is the right to look up and publish.
	lookups chan struct{}
	// published is the call the tools were registered with, once they were.
	published atomic.Pointer[Call]
	// registrationFailed is permanent once set.
	registrationFailed atomic.Bool
}

// NewStdioServer builds a stdio server.
func NewStdioServer(cfg StdioConfig) *StdioServer {
	s := &StdioServer{
		catalog: cfg.Catalog,
		client:  cfg.Client,
		stdin:   cfg.Stdin,
		stdout:  cfg.Stdout,
		lane:    &lane{},
		grace:   defaultShutdownGrace,
		lookups: make(chan struct{}, 1),
	}
	s.register = func(srv *mcp.Server, call Call) { s.catalog.registerTools(srv, call) }
	return s
}

// Serve runs the session until it ends, and returns nil only for a clean end of input with
// every call answered, except subscriptions and the calls the host cancelled, and every outgoing
// message delivered. A call sent with the ID of one still running is never answered: the SDK
// drops it without a response.
// startup, when not nil, is the identity the tools are registered with before the session
// starts; nil serves with no tools until a lookup succeeds.
//
// It returns, in this order of precedence: the output's failure (ErrOutputHeldKey,
// ErrOutputFailed), the input's (ErrMalformedInput, ErrInputFailed), ErrRegistrationFailed,
// ErrOutputUndelivered, ctx's error when ctx ended, ErrSessionFailed, or nil.
//
// The session stops when ctx ends, when the output fails, when the tools fail to register, at
// once when the input is malformed or cannot be read, and, after a clean end of input, when
// the calls already read have been answered or the shutdown grace period has passed, whichever
// is first: a call that keeps running, or a response blocked on stdout, does not hold the session
// open, and is cancelled or abandoned with ErrOutputUndelivered. Stopping shuts the output down,
// abandoning a blocked write, closes Stdout and Stdin when they are io.Closers, and waits at most
// the grace period in all for the SDK, the output goroutine and the two closes.
func (s *StdioServer) Serve(ctx context.Context, startup *Identity) error {
	lifetime, cancel := context.WithCancel(ctx)
	defer cancel()
	s.lifetime, s.cancelLifetime = lifetime, cancel
	s.server = mcp.NewServer(s.catalog.Implementation(), &mcp.ServerOptions{
		// The tool list arrives once the identity is known, so list changes are announced even
		// while no tool is registered.
		Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{ListChanged: true}},
		// The tool list depends on the key, so only the caller may cache it. The hook runs with
		// the server's mutex held: it assigns fields and calls nothing.
		SetCacheable: func(_ context.Context, _ mcp.Request, c *mcp.Cacheable) {
			c.CacheScope = "private"
			c.TTLMs = 0
		},
	})
	s.server.AddReceivingMiddleware(s.receive(lifetime))
	if startup != nil {
		if err := s.publish(*startup); err != nil {
			return err
		}
	}
	s.out = newOutputOwner(s.stdout, s.client, cancel)
	calls := newUnansweredCalls()
	s.out.onWritten = calls.written
	in := startInput(s.stdin, calls)
	runDone := make(chan error, 1)
	go func() { runDone <- s.server.Run(lifetime, &mcp.IOTransport{Reader: in, Writer: s.out}) }()

	var runErr error
	ran, graceExpired := false, false
	// After a clean end of input, the session has the grace period to finish.
	graceTimer := time.NewTimer(s.grace)
	graceTimer.Stop()
	defer graceTimer.Stop()
	var grace <-chan time.Time
	inputEnded := in.ended
wait:
	for {
		select {
		case runErr = <-runDone:
			ran = true
			break wait
		case <-lifetime.Done():
			break wait
		case <-inputEnded:
			inputEnded = nil
			if in.failure() != nil {
				break wait
			}
			graceTimer.Reset(s.grace)
			grace = graceTimer.C
		case <-grace:
			graceExpired = true
			break wait
		}
	}
	s.out.shutdown()
	cancel()
	stopping, stopped := context.WithTimeout(context.Background(), s.grace)
	defer stopped()
	if !ran {
		select {
		case runErr = <-runDone:
			ran = true
		case <-stopping.Done():
		}
	}
	stdoutClosed := closeStream(s.stdout)
	_ = in.Close()
	for _, ended := range []<-chan struct{}{s.out.done(), stdoutClosed, in.srcClosed} {
		select {
		case <-ended:
		case <-stopping.Done():
		}
	}
	return s.result(ctx, in.failure(), graceExpired && calls.remaining(), ran, runErr)
}

// closeStream closes stream when it is an io.Closer, without waiting for it: closing a file can
// wait for a read or write of it that is blocked (on Windows, and wherever the platform cannot
// interrupt one). The channel it returns is closed when the Close has returned.
func closeStream(stream any) <-chan struct{} {
	closed := make(chan struct{})
	c, ok := stream.(io.Closer)
	if !ok {
		close(closed)
		return closed
	}
	go func() {
		defer close(closed)
		_ = c.Close()
	}()
	return closed
}

// result is Serve's error, by the precedence Serve documents. unanswered says that the grace
// period ended with a call unanswered.
func (s *StdioServer) result(ctx context.Context, inputErr error, unanswered, ran bool, runErr error) error {
	fatal, undelivered := s.out.failure()
	switch {
	case fatal != nil:
		return fatal
	case inputErr != nil:
		return inputErr
	case s.registrationFailed.Load():
		return ErrRegistrationFailed
	case undelivered || unanswered:
		return ErrOutputUndelivered
	case ctx.Err() != nil:
		return ctx.Err()
	case !ran:
		return ErrSessionFailed
	case runErr != nil && !errors.Is(runErr, context.Canceled):
		return ErrSessionFailed
	default:
		return nil
	}
}

// receive is the server's receiving middleware. Every request's context ends with the
// server's lifetime as well as with the request, and a request that arrives once either has
// ended is refused. tools/list and tools/call are bounded by ToolCallTimeout from here, which
// the call's own deadline inherits, need the key's identity, and pass through writeInputGuard
// with it; a tools/call gets a fresh local correlation ID. A panic is recovered with a fixed
// JSON-RPC error and an ERROR record that holds the panic's type and stack, never its value.
func (s *StdioServer) receive(lifetime context.Context) mcp.Middleware {
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (res mcp.Result, err error) {
			defer func() {
				if v := recover(); v != nil {
					s.catalog.logRequestPanic(ctx, v)
					res, err = nil, &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: requestFailed}
				}
			}()
			ctx, cancel := context.WithCancel(ctx)
			defer cancel()
			stop := context.AfterFunc(lifetime, cancel)
			defer stop()
			if lifetime.Err() != nil || ctx.Err() != nil {
				return nil, &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: serverStopping}
			}
			if method != "tools/list" && method != "tools/call" {
				return next(ctx, method, req)
			}
			ctx, cancelCall := context.WithTimeout(ctx, s.catalog.callTimeout)
			defer cancelCall()
			start := time.Now()
			if method == "tools/call" {
				ctx = withCorrelationID(ctx, uuid.NewString())
			}
			call, err := s.identity(ctx)
			if err != nil {
				return s.lookupFailed(ctx, method, req, err, start)
			}
			return s.catalog.writeInputGuard(call)(next)(ctx, method, req)
		}
	}
}

// errNotRegistered is identity's error once the tools failed to register.
var errNotRegistered = errors.New("mcpserver: the tools could not be registered")

// identity returns the call the tools were registered with, looking the identity up when
// none was published yet. Lookups are serialized: a request waits for another's lookup under
// ctx, then checks ctx and the published identity again before looking up itself. A failed
// lookup publishes nothing.
func (s *StdioServer) identity(ctx context.Context) (Call, error) {
	if call := s.published.Load(); call != nil {
		return *call, nil
	}
	if s.registrationFailed.Load() {
		return Call{}, errNotRegistered
	}
	select {
	case s.lookups <- struct{}{}:
	default:
		if s.onGateWait != nil {
			s.onGateWait()
		}
		select {
		case s.lookups <- struct{}{}:
		case <-ctx.Done():
			return Call{}, ctx.Err()
		}
	}
	defer func() { <-s.lookups }()
	if err := ctx.Err(); err != nil {
		return Call{}, err
	}
	if call := s.published.Load(); call != nil {
		return *call, nil
	}
	if s.registrationFailed.Load() {
		return Call{}, errNotRegistered
	}
	id, err := s.lookupIdentity(ctx)
	if err != nil {
		return Call{}, err
	}
	if err := s.publish(id); err != nil {
		return Call{}, errNotRegistered
	}
	return *s.published.Load(), nil
}

// publish registers the tools of id's caller and then publishes the call. A registration that
// fails or panics sets the permanent failed state before anything is published, and before the
// caller (holding the lookup right) lets any waiter in; then it ends the server's lifetime.
func (s *StdioServer) publish(id Identity) error {
	call := Call{Client: s.client, Caller: id.Caller, KeyID: id.KeyID, Disconnect: s.lifetime, BeforeAttempt: s.lane.hook}
	if err := s.registerOnce(call); err != nil {
		s.registrationFailed.Store(true)
		s.cancelLifetime()
		return ErrRegistrationFailed
	}
	s.published.Store(&call)
	return nil
}

// registerOnce runs the registration, recovering a panic in it.
func (s *StdioServer) registerOnce(call Call) (err error) {
	defer func() {
		if v := recover(); v != nil {
			s.catalog.logRequestPanic(context.Background(), v)
			err = ErrRegistrationFailed
		}
	}()
	s.register(s.server, call)
	return nil
}

// lookupFailed answers a tools/list or tools/call whose identity lookup failed with err: a
// tools/call gets the bounded tool error of the lookup's failure, logged under the catalog's
// name of the tool when the request names one; a tools/list gets a fixed JSON-RPC error, since
// an empty list would say there are no tools, and it names a refused TLS certificate. After a failed registration both get a fixed
// JSON-RPC error. No tool handler runs.
func (s *StdioServer) lookupFailed(ctx context.Context, method string, req mcp.Request, err error, start time.Time) (mcp.Result, error) {
	if errors.Is(err, errNotRegistered) {
		return nil, &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: toolsNotRegistered}
	}
	if method == "tools/list" {
		message := toolListUnavailable
		if fault := apiclient.CertificateFault(err); fault != "" {
			message = toolListNotRequested(fault)
		}
		return nil, &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: message}
	}
	body := s.catalog.describeCallError(ctx, err)
	var idErr *IdentityError
	if errors.As(err, &idErr) {
		body = errorBody{Kind: kindUndecodable, Operation: string(apiclient.OpWhoami),
			Message: "The API described an identity this server cannot serve, so no tool is offered. Check the key, then restart the server."}
	}
	res, out := errorOutcome(body)
	name := ""
	if params, ok := req.GetParams().(*mcp.CallToolParamsRaw); ok {
		if i := slices.IndexFunc(s.catalog.defs, func(def toolDef) bool { return def.tool.Name == params.Name }); i >= 0 {
			name = s.catalog.defs[i].tool.Name
		}
	}
	s.catalog.logCall(ctx, name, Call{}, out, start)
	return res, nil
}

// logRequestPanic writes the one ERROR record of a panic v recovered while the stdio server
// handled a request or registered its tools: the correlation ID when ctx carries one, the
// panic's type and callStack's stack, never v itself.
func (c *Catalog) logRequestPanic(ctx context.Context, v any) {
	attrs := []slog.Attr{
		slog.String("panic_type", fmt.Sprintf("%T", v)),
		slog.String("stack", callStack()),
	}
	if id, ok := ctx.Value(correlationKey{}).(string); ok {
		attrs = append(attrs, slog.String("correlation_id", id))
	}
	c.logger.LogAttrs(context.WithoutCancel(ctx), slog.LevelError, "mcp request panicked", attrs...)
}

// inputPump feeds the SDK's transport the frames of a stdio session's input, through a pipe:
// a goroutine reads the input with a frameReader and writes each valid frame, the object's
// original bytes and one LF. On a malformed frame or a read failure the pipe ends with that
// fixed error, which is not io.EOF. At the clean end of input the pipe ends with io.EOF once the
// calls already read are answered: the SDK cancels every running call on it, and writes no
// response after it. ended is closed as the input ends, either way, without waiting for those
// calls or for the output: the SDK takes every frame a frameReader passes without writing one.
type inputPump struct {
	src   io.Reader
	calls *unansweredCalls
	pr    *io.PipeReader
	pw    *io.PipeWriter
	ended chan struct{}

	closer sync.Once
	// closing is closed as Close begins, and srcClosed, set by then, when src's Close returned.
	closing   chan struct{}
	srcClosed <-chan struct{}

	mu     sync.Mutex
	err    error
	closed bool
}

func startInput(src io.Reader, calls *unansweredCalls) *inputPump {
	pr, pw := io.Pipe()
	p := &inputPump{src: src, calls: calls, pr: pr, pw: pw, ended: make(chan struct{}), closing: make(chan struct{})}
	go p.run()
	return p
}

func (p *inputPump) run() {
	if err := p.forward(); err != nil {
		close(p.ended)
		_ = p.pw.CloseWithError(err)
		return
	}
	close(p.ended)
	select {
	case <-p.calls.wait():
	case <-p.closing:
	}
	_ = p.pw.Close()
}

// forward passes the input's frames on until it ends or the SDK stops reading, and returns nil
// for both, or the input's failure, recorded.
func (p *inputPump) forward() error {
	fr := newFrameReader(p.src)
	for {
		frame, msg, err := fr.next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			// A read that fails because the session closed the input is not a failure of it.
			p.mu.Lock()
			defer p.mu.Unlock()
			if !p.closed {
				p.err = err
			}
			return err
		}
		p.calls.read(msg)
		if _, err := p.pw.Write(append(frame, '\n')); err != nil {
			// The SDK closed its reader: the session is ending.
			return nil
		}
	}
}

// failure is the input's fixed error, or nil while it is live or after a clean end.
func (p *inputPump) failure() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.err
}

func (p *inputPump) Read(b []byte) (int, error) { return p.pr.Read(b) }

// Close closes the pipe and, when the input is an io.Closer, the input itself, so that a read
// blocked on it can end where the platform allows. It does not wait for the input's Close: the
// SDK calls it with its connection's lock held.
func (p *inputPump) Close() error {
	p.closer.Do(func() {
		p.mu.Lock()
		p.closed = true
		p.mu.Unlock()
		close(p.closing)
		_ = p.pr.Close()
		p.srcClosed = closeStream(p.src)
	})
	return nil
}
