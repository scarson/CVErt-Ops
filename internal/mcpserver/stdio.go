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
	// ErrOutputUndelivered: the session stopped with an outgoing message not delivered.
	ErrOutputUndelivered = errors.New("the session ended with an outgoing message not delivered")
	// ErrSessionFailed: the SDK ended the session with an error of its own, or did not end it
	// within the shutdown grace period.
	ErrSessionFailed = errors.New("the MCP session failed")
)

// Fixed JSON-RPC errors of the stdio server's receiving middleware.
const (
	// toolListUnavailable answers tools/list while the key's identity cannot be established.
	toolListUnavailable = "the tool list is not available: the API key's identity could not be established " +
		"(the server could not be reached, or refused the lookup). List the tools again later."
	// toolsNotRegistered answers tools/list and tools/call after the tools failed to register.
	toolsNotRegistered = "the tools could not be registered; restart the server"
	// serverStopping answers a request that arrives after the server began to stop.
	serverStopping = "the server is stopping"
	// requestFailed answers a request whose handling panicked.
	requestFailed = "the request failed with an internal error"
)

// defaultShutdownGrace is how long a stdio session may take to finish after its input ended
// cleanly, and how long Serve waits for the SDK and the output goroutine once it is stopping.
const defaultShutdownGrace = 2 * time.Second

// StdioConfig is what a stdio server is built from.
type StdioConfig struct {
	Catalog *Catalog
	// Client is the network client with the configured key. Every request it sends, identity
	// lookups included, goes through the server's one-request lane.
	Client *apiclient.Client
	// Stdin and Stdout are the session's streams. Stdout receives only MCP messages. Each is
	// closed, when it is an io.Closer, as the session ends.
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
// every outgoing message delivered. startup, when not nil, is the identity the tools are
// registered with before the session starts; nil serves with no tools until a lookup succeeds.
//
// It returns, in this order of precedence: the output's failure (ErrOutputHeldKey,
// ErrOutputFailed), the input's (ErrMalformedInput, ErrInputFailed), ErrRegistrationFailed,
// ErrOutputUndelivered, ctx's error when ctx ended, ErrSessionFailed, or nil.
//
// The session stops when ctx ends, when the output fails, when the tools fail to register, at
// once when the input is malformed or cannot be read, and, after a clean end of input, when
// the SDK has ended the session or the shutdown grace period has passed, whichever is first: a
// response blocked on stdout does not hold the session open. Stopping shuts the output down,
// abandoning a blocked write, closes Stdout and Stdin when they are io.Closers, and waits a
// bounded time for the SDK and the output goroutine.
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
	in := startInput(s.stdin)
	runDone := make(chan error, 1)
	go func() { runDone <- s.server.Run(lifetime, &mcp.IOTransport{Reader: in, Writer: s.out}) }()

	var runErr error
	ran := false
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
			break wait
		}
	}
	s.out.shutdown()
	cancel()
	if !ran {
		timer := time.NewTimer(s.grace)
		select {
		case runErr = <-runDone:
			ran = true
		case <-timer.C:
		}
		timer.Stop()
	}
	if c, ok := s.stdout.(io.Closer); ok {
		_ = c.Close()
	}
	joined := time.NewTimer(s.grace)
	select {
	case <-s.out.done():
	case <-joined.C:
	}
	joined.Stop()
	_ = in.Close()
	return s.result(ctx, in.failure(), ran, runErr)
}

// result is Serve's error, by the precedence Serve documents.
func (s *StdioServer) result(ctx context.Context, inputErr error, ran bool, runErr error) error {
	fatal, undelivered := s.out.failure()
	switch {
	case fatal != nil:
		return fatal
	case inputErr != nil:
		return inputErr
	case s.registrationFailed.Load():
		return ErrRegistrationFailed
	case undelivered:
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
// an empty list would say there are no tools. After a failed registration both get a fixed
// JSON-RPC error. No tool handler runs.
func (s *StdioServer) lookupFailed(ctx context.Context, method string, req mcp.Request, err error, start time.Time) (mcp.Result, error) {
	if errors.Is(err, errNotRegistered) {
		return nil, &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: toolsNotRegistered}
	}
	if method == "tools/list" {
		return nil, &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: toolListUnavailable}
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
// original bytes and one LF. At the clean end of input the pipe ends with io.EOF; on a
// malformed frame or a read failure it ends with that fixed error, which is not io.EOF, and
// ended is closed either way, independently of the SDK.
type inputPump struct {
	src    io.Reader
	pr     *io.PipeReader
	pw     *io.PipeWriter
	ended  chan struct{}
	closer sync.Once

	mu     sync.Mutex
	err    error
	closed bool
}

func startInput(src io.Reader) *inputPump {
	pr, pw := io.Pipe()
	p := &inputPump{src: src, pr: pr, pw: pw, ended: make(chan struct{})}
	go p.run()
	return p
}

func (p *inputPump) run() {
	defer close(p.ended)
	fr := newFrameReader(p.src)
	for {
		frame, err := fr.next()
		if errors.Is(err, io.EOF) {
			_ = p.pw.Close()
			return
		}
		if err != nil {
			// A read that fails because the session closed the input is not a failure of it.
			p.mu.Lock()
			if !p.closed {
				p.err = err
			}
			p.mu.Unlock()
			_ = p.pw.CloseWithError(err)
			return
		}
		if _, err := p.pw.Write(append(frame, '\n')); err != nil {
			// The SDK closed its reader: the session is ending.
			return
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
// blocked on it can end where the platform allows.
func (p *inputPump) Close() error {
	p.closer.Do(func() {
		p.mu.Lock()
		p.closed = true
		p.mu.Unlock()
		_ = p.pr.Close()
		if c, ok := p.src.(io.Closer); ok {
			_ = c.Close()
		}
	})
	return nil
}
