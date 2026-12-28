// ABOUTME: End-to-end tests of the stdio server over in-memory pipes, with an SDK client and a scripted httptest API: the
// ABOUTME: identity gate and recovery, the lane on real requests, request lifetimes, the frame reader and the guarded output.
package mcpserver

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/scarson/cvert-ops/internal/apiclient"
)

// stdioCVEBody is a GET /cves/{id} answer.
const stdioCVEBody = `{"cve_id":"CVE-2024-3094","status":"PUBLISHED","description_primary":"x","cwe_ids":[],` +
	`"date_published":"2024-03-29T00:00:00Z","date_modified_canonical":"2024-04-01T00:00:00Z","exploit_available":false,` +
	`"in_cisa_kev":false,"affected_cpe_matches":[],"affected_cpes":[],"affected_packages":[],"cna_affected":[],"references":[]}`

// lockedBuffer is a bytes.Buffer safe for concurrent use.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// teeStdout is the server's stdout in the tests: what it writes goes to the client's pipe and
// to copy. entered, when set, is closed as the first write begins.
type teeStdout struct {
	pipe    *io.PipeWriter
	copy    *lockedBuffer
	entered chan struct{}
	once    sync.Once
}

func (w *teeStdout) Write(p []byte) (int, error) {
	if w.entered != nil {
		w.once.Do(func() { close(w.entered) })
	}
	n, err := w.pipe.Write(p)
	_, _ = w.copy.Write(p[:n])
	return n, err
}

func (w *teeStdout) Close() error { return w.pipe.Close() }

// stdioHarness is one stdio server serving over pipes.
type stdioHarness struct {
	s       *StdioServer
	stdinW  *io.PipeWriter
	stdoutR *io.PipeReader
	stdout  *teeStdout
	logs    *logBuffer
	cancel  context.CancelFunc
	// finished is closed when Serve has returned err.
	finished chan struct{}
	err      error
}

// stdioAPI is a scripted httptest API that counts the requests it receives by path.
type stdioAPI struct {
	*httptest.Server
	mu       sync.Mutex
	paths    []string
	inFlight atomic.Int32
	maxSeen  atomic.Int32
}

func newStdioAPI(t *testing.T, respond func(w http.ResponseWriter, r *http.Request)) *stdioAPI {
	t.Helper()
	a := &stdioAPI{}
	a.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := a.inFlight.Add(1)
		defer a.inFlight.Add(-1)
		for {
			m := a.maxSeen.Load()
			if n <= m || a.maxSeen.CompareAndSwap(m, n) {
				break
			}
		}
		a.mu.Lock()
		a.paths = append(a.paths, r.Method+" "+r.URL.Path)
		a.mu.Unlock()
		respond(w, r)
	}))
	t.Cleanup(a.Close)
	return a
}

func (a *stdioAPI) requests() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.paths)
}

// count returns how many requests had path.
func (a *stdioAPI) count(path string) int {
	n := 0
	for _, p := range a.requests() {
		if strings.HasSuffix(p, path) {
			n++
		}
	}
	return n
}

// stdioOptions adjusts a harness before it serves.
type stdioOptions struct {
	writeTools []string
	startup    *Identity
	entered    chan struct{}
	prepare    func(s *StdioServer)
}

// startStdio serves a catalog over pipes against api, with the network client and testKey.
func startStdio(t *testing.T, api *stdioAPI, opt stdioOptions) *stdioHarness {
	t.Helper()
	logs := &logBuffer{}
	c, err := NewCatalog(Deployment{WriteTools: opt.writeTools, WebBaseURL: "https://cvert.example.test", Version: "v0-stdio-test",
		Logger: slog.New(slog.NewJSONHandler(logs, nil))})
	if err != nil {
		t.Fatalf("NewCatalog: %v", err)
	}
	client, err := apiclient.New(apiclient.Config{URL: api.URL, APIKey: testKey, UserAgent: "mcpserver-stdio-test"})
	if err != nil {
		t.Fatalf("apiclient.New: %v", err)
	}
	stdinR, stdinW := io.Pipe()
	stdoutR, stdoutW := io.Pipe()
	out := &teeStdout{pipe: stdoutW, copy: &lockedBuffer{}, entered: opt.entered}
	s := NewStdioServer(StdioConfig{Catalog: c, Client: client, Stdin: stdinR, Stdout: out})
	// Long enough that no test meets it by being slow; a test of its expiry shortens it.
	s.grace = failureBound
	if opt.prepare != nil {
		opt.prepare(s)
	}
	ctx, cancel := context.WithCancel(context.Background())
	h := &stdioHarness{s: s, stdinW: stdinW, stdoutR: stdoutR, stdout: out, logs: logs, cancel: cancel, finished: make(chan struct{})}
	go func() {
		h.err = s.Serve(ctx, opt.startup)
		close(h.finished)
	}()
	t.Cleanup(func() {
		cancel()
		_ = stdinW.Close()
		_ = stdoutR.Close()
		within(t, h.finished, "the stdio server to end at cleanup")
	})
	return h
}

// client connects an SDK client to the harness, with the latest protocol version.
func (h *stdioHarness) client(t *testing.T, opts *mcp.ClientOptions) *mcp.ClientSession {
	t.Helper()
	return h.connect(t, mcp.NewClient(&mcp.Implementation{Name: "stdio-test", Version: "v0"}, opts), "")
}

// connect connects c to the harness with protocol version, or the latest when version is empty.
func (h *stdioHarness) connect(t *testing.T, c *mcp.Client, version string) *mcp.ClientSession {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), failureBound)
	defer cancel()
	session, err := c.Connect(ctx, &mcp.IOTransport{Reader: h.stdoutR, Writer: h.stdinW}, &mcp.ClientSessionOptions{ProtocolVersion: version})
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

// ended returns the error Serve returned, failing the test if it does not return in time.
func (h *stdioHarness) ended(t *testing.T) error {
	t.Helper()
	within(t, h.finished, "the stdio server to end")
	return h.err
}

// assertFrames checks that everything the server wrote is complete JSON-RPC frames, one per
// line, none holding the key; and that the log holds no key.
func (h *stdioHarness) assertFrames(t *testing.T) {
	t.Helper()
	out := h.stdout.copy.String()
	if out != "" && !strings.HasSuffix(out, "\n") {
		t.Errorf("stdout ends with a partial frame")
	}
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(nil, 4<<20)
	for sc.Scan() {
		if _, err := jsonrpc.DecodeMessage(sc.Bytes()); err != nil {
			t.Errorf("stdout line is not a JSON-RPC message: %.200q", sc.Text())
		}
	}
	for where, text := range map[string]string{"stdout": out, "log": h.logs.String()} {
		if strings.Contains(text, strings.TrimPrefix(testKey, "cvo_")) {
			t.Errorf("the %s holds the key", where)
		}
	}
}

// whoamiAPI answers whoami with a usable identity and everything else with respond.
func whoamiAPI(t *testing.T, respond func(w http.ResponseWriter, r *http.Request)) *stdioAPI {
	t.Helper()
	return newStdioAPI(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/whoami") {
			jsonResponse(200, identityBody(usableFields())).ServeHTTP(w, r)
			return
		}
		respond(w, r)
	})
}

// gate returns a channel that the test closes with open, and that is closed at cleanup too, so a
// handler held on it cannot keep the test API from closing after a failed assertion. Cleanups
// run last-registered first, so the gate must be made before the API it holds.
func gate(t *testing.T) (ch chan struct{}, open func()) {
	t.Helper()
	ch = make(chan struct{})
	var once sync.Once
	open = func() { once.Do(func() { close(ch) }) }
	t.Cleanup(open)
	return ch, open
}

// memberIdentity is the identity of usableFields.
func memberIdentity() *Identity {
	return &Identity{Caller: Caller{OrgID: testOrgID, Role: "member", KeyScope: "full"}, KeyID: stdioKeyID}
}

// shortGracePeriod is the grace period of a test that waits for it to expire.
const shortGracePeriod = 200 * time.Millisecond

// shortGrace gives a server the grace period of a test that waits for it to expire.
func shortGrace(s *StdioServer) { s.grace = shortGracePeriod }

// modernMeta is the _meta of a 2026-07-28 request, which needs no initialize before it.
const modernMeta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28",` +
	`"io.modelcontextprotocol/clientInfo":{"name":"stdio-test","version":"v0"},"io.modelcontextprotocol/clientCapabilities":{}}`

// listenFrame subscribes to tool list changes; its request parks until the session ends.
const listenFrame = `{"jsonrpc":"2.0","id":"listen","method":"subscriptions/listen","params":{` + modernMeta +
	`,"notifications":{"toolsListChanged":true}}}`

// advisoryFrame is a get_advisory call with a JSON-RPC ID.
func advisoryFrame(id int) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{%s,"name":%q,"arguments":{"id":"CVE-2024-3094"}}}`,
		id, modernMeta, ToolGetAdvisory)
}

// writerFunc is an io.Writer of a function.
type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// slowAnswer answers every request with stdioCVEBody after delay, unless the request ends first.
func slowAnswer(delay time.Duration) roundTripFunc {
	return func(r *http.Request) (*http.Response, error) {
		select {
		case <-time.After(delay):
			return answerWith(jsonResponse(200, stdioCVEBody))(r)
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	}
}

// stuckStream blocks Read and Close until released is closed, as a file whose Close waits for
// an outstanding blocking operation does. reading is closed as Read begins; Write discards.
type stuckStream struct {
	reading  chan struct{}
	released chan struct{}
}

func (s *stuckStream) Read([]byte) (int, error) {
	close(s.reading)
	<-s.released
	return 0, io.EOF
}

func (s *stuckStream) Write(p []byte) (int, error) { return len(p), nil }

func (s *stuckStream) Close() error {
	<-s.released
	return nil
}

func TestStdioIdentityGate(t *testing.T) {
	t.Parallel()

	t.Run("concurrent requests publish the identity once", func(t *testing.T) {
		t.Parallel()
		release, openRelease := gate(t)
		entered := make(chan struct{}, 4)
		api := newStdioAPI(t, func(w http.ResponseWriter, r *http.Request) {
			entered <- struct{}{}
			<-release
			jsonResponse(200, identityBody(usableFields())).ServeHTTP(w, r)
		})
		waiting := make(chan struct{}, 4)
		h := startStdio(t, api, stdioOptions{prepare: func(s *StdioServer) { s.onGateWait = func() { waiting <- struct{}{} } }})
		session := h.client(t, nil)
		lists := make(chan error, 2)
		for range 2 {
			go func() {
				_, err := session.ListTools(t.Context(), nil)
				lists <- err
			}()
		}
		within(t, entered, "the first lookup to reach the API")
		within(t, waiting, "the second list to wait at the gate")
		openRelease()
		for range 2 {
			if err := within(t, lists, "a list to answer"); err != nil {
				t.Errorf("list: %v", err)
			}
		}
		if n := api.count("/whoami"); n != 1 {
			t.Errorf("%d whoami lookups, want 1", n)
		}
	})

	t.Run("a failed lookup publishes nothing, and each list and call retries it", func(t *testing.T) {
		t.Parallel()
		var lookups atomic.Int32
		api := newStdioAPI(t, func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasSuffix(r.URL.Path, "/whoami") {
				t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
				w.WriteHeader(http.StatusTeapot)
				return
			}
			switch lookups.Add(1) {
			case 1:
				jsonResponse(503, `{"title":"Service Unavailable","status":503}`, "Retry-After", "3").ServeHTTP(w, r)
			case 2:
				jsonResponse(401, `{"title":"Unauthorized","status":401}`).ServeHTTP(w, r)
			default:
				jsonResponse(200, identityBody(usableFields())).ServeHTTP(w, r)
			}
		})
		h := startStdio(t, api, stdioOptions{})
		session := h.client(t, nil)

		_, err := session.ListTools(t.Context(), nil)
		var wireErr *jsonrpc.Error
		if !errors.As(err, &wireErr) || wireErr.Message != toolListUnavailable {
			t.Errorf("list during the outage: %v, want the fixed JSON-RPC error", err)
		}
		res := callTool(t, session, ToolWhoami)
		got := decodeObject(t, resultText(t, res))
		if !res.IsError || got["status"] != float64(401) || got["operation"] != string(apiclient.OpWhoami) {
			t.Errorf("call during the outage: %v, want the lookup's 401 as a tool error", got)
		}
		// The first call after recovery is guarded: its argument holds the key, so nothing but
		// the lookup is sent.
		res = callToolArgs(t, session, ToolSearchAdvisories, map[string]any{"query": "lodash " + testKey})
		if got := decodeObject(t, resultText(t, res)); !res.IsError || got["message"] != argumentsHoldKey.Message {
			t.Errorf("first recovered call: %v, want the key refusal", got)
		}
		list, err := session.ListTools(t.Context(), nil)
		if err != nil || len(list.Tools) != len(h.s.catalog.Offered(memberIdentity().Caller)) {
			t.Errorf("list after recovery: %v tools, error %v; want the offered tools", list, err)
		}
		if got := api.requests(); len(got) != 3 {
			t.Errorf("requests %q, want three whoami lookups and nothing else", got)
		}
		h.assertFrames(t)
	})

	t.Run("registering the tools announces the list change to a legacy session and to a subscription", func(t *testing.T) {
		t.Parallel()
		for _, version := range []string{"2025-11-25", "2026-07-28"} {
			api := whoamiAPI(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
			h := startStdio(t, api, stdioOptions{})
			// A slow registration announces more than one change: only the first is kept, so the
			// client's handler never waits for the test.
			changed, acked := make(chan struct{}, 1), make(chan struct{}, 1)
			signal := func(ch chan struct{}) {
				select {
				case ch <- struct{}{}:
				default:
				}
			}
			c := mcp.NewClient(&mcp.Implementation{Name: "stdio-test", Version: "v0"}, &mcp.ClientOptions{
				ToolListChangedHandler: func(context.Context, *mcp.ToolListChangedRequest) { signal(changed) },
			})
			// The client subscribes in the background and does nothing on the acknowledgement:
			// this observes it, so the recovery below comes after the subscription.
			c.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
				return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
					if method == "notifications/subscriptions/acknowledged" {
						signal(acked)
					}
					return next(ctx, method, req)
				}
			})
			session := h.connect(t, c, version)
			if version == "2026-07-28" {
				within(t, acked, "the subscription to be acknowledged")
			}
			if res := callTool(t, session, ToolWhoami); res.IsError {
				t.Errorf("%s: whoami after recovery: %s", version, resultText(t, res))
			}
			within(t, changed, "the tool list change to be announced over "+version)
		}
	})

	t.Run("a registration that fails after adding a tool leaves no partial list and runs no tool", func(t *testing.T) {
		t.Parallel()
		api := whoamiAPI(t, func(w http.ResponseWriter, r *http.Request) {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusTeapot)
		})
		proceed, openProceed := gate(t)
		registering := make(chan struct{})
		waiting := make(chan struct{}, 4)
		var attempts atomic.Int32
		h := startStdio(t, api, stdioOptions{prepare: func(s *StdioServer) {
			s.onGateWait = func() { waiting <- struct{}{} }
			s.register = func(srv *mcp.Server, call Call) {
				attempts.Add(1)
				def := s.catalog.defs[0]
				def.add(s.catalog, srv, def.tool, call)
				close(registering)
				<-proceed
				panic("registration failed")
			}
		}})
		session := h.client(t, nil)
		results := make(chan error, 3)
		go func() {
			_, err := session.ListTools(t.Context(), nil)
			results <- err
		}()
		within(t, registering, "the registration to add its first tool")
		go func() {
			_, err := session.ListTools(t.Context(), nil)
			results <- err
		}()
		go func() {
			_, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: ToolWhoami})
			results <- err
		}()
		within(t, waiting, "a request to wait at the gate")
		within(t, waiting, "a second request to wait at the gate")
		openProceed()
		for range 3 {
			if err := within(t, results, "a request to answer"); err == nil {
				t.Error("a request succeeded after the registration failed")
			}
		}
		if err := h.ended(t); !errors.Is(err, ErrRegistrationFailed) {
			t.Errorf("Serve = %v, want ErrRegistrationFailed", err)
		}
		if n := attempts.Load(); n != 1 {
			t.Errorf("%d registration attempts, want 1", n)
		}
		if n := api.count("/whoami"); n != 1 {
			t.Errorf("%d whoami requests, want the one lookup and no tool run", n)
		}
	})
}

func TestStdioRequestLane(t *testing.T) {
	t.Parallel()

	t.Run("tool calls send one request at a time, and a queued call cancelled sends nothing", func(t *testing.T) {
		t.Parallel()
		release, openRelease := gate(t)
		entered := make(chan struct{}, 4)
		api := whoamiAPI(t, func(w http.ResponseWriter, r *http.Request) {
			entered <- struct{}{}
			<-release
			jsonResponse(200, stdioCVEBody).ServeHTTP(w, r)
		})
		queued, left := make(chan struct{}, 4), make(chan struct{}, 4)
		h := startStdio(t, api, stdioOptions{startup: memberIdentity(), prepare: func(s *StdioServer) {
			s.lane.onQueue = func() { queued <- struct{}{} }
			s.lane.onLeave = func() { left <- struct{}{} }
		}})
		session := h.client(t, nil)
		first := make(chan *mcp.CallToolResult, 1)
		go func() {
			res, _ := session.CallTool(context.WithoutCancel(t.Context()), &mcp.CallToolParams{Name: ToolGetAdvisory, Arguments: map[string]any{"id": "CVE-2024-3094"}})
			first <- res
		}()
		within(t, entered, "the first request to reach the API")
		ctx, cancel := context.WithCancel(t.Context())
		second := make(chan error, 1)
		go func() {
			_, err := session.CallTool(ctx, &mcp.CallToolParams{Name: ToolGetAdvisory, Arguments: map[string]any{"id": "CVE-2024-3094"}})
			second <- err
		}()
		within(t, queued, "the second call to queue in the lane")
		third := make(chan *mcp.CallToolResult, 1)
		go func() {
			res, _ := session.CallTool(context.WithoutCancel(t.Context()), &mcp.CallToolParams{Name: ToolGetAdvisory, Arguments: map[string]any{"id": "CVE-2024-3094"}})
			third <- res
		}()
		within(t, queued, "the third call to queue in the lane")
		cancel()
		if err := within(t, second, "the cancelled call to return"); err == nil {
			t.Error("the cancelled call succeeded")
		}
		within(t, left, "the cancelled call to leave the lane")
		openRelease()
		for name, ch := range map[string]chan *mcp.CallToolResult{"first": first, "third": third} {
			if res := within(t, ch, "a call to answer"); res == nil || res.IsError {
				t.Errorf("%s call: %+v, want a result", name, res)
			}
		}
		if n := api.count("/cves/CVE-2024-3094"); n != 2 {
			t.Errorf("%d advisory requests, want 2: the cancelled call sends none", n)
		}
		if m := api.maxSeen.Load(); m != 1 {
			t.Errorf("%d requests in flight at once, want 1", m)
		}
	})

	t.Run("cancelling a call cancels its request in flight", func(t *testing.T) {
		t.Parallel()
		requestEnded := make(chan struct{})
		entered := make(chan struct{}, 1)
		api := whoamiAPI(t, func(_ http.ResponseWriter, r *http.Request) {
			entered <- struct{}{}
			<-r.Context().Done()
			close(requestEnded)
		})
		h := startStdio(t, api, stdioOptions{startup: memberIdentity()})
		session := h.client(t, nil)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() {
			_, err := session.CallTool(ctx, &mcp.CallToolParams{Name: ToolGetAdvisory, Arguments: map[string]any{"id": "CVE-2024-3094"}})
			done <- err
		}()
		within(t, entered, "the request to reach the API")
		cancel()
		within(t, requestEnded, "the API request to be cancelled")
		_ = within(t, done, "the call to return")
	})

	t.Run("ending the process cancels a request in flight while stdin is open", func(t *testing.T) {
		t.Parallel()
		requestEnded := make(chan struct{})
		entered := make(chan struct{}, 1)
		api := whoamiAPI(t, func(_ http.ResponseWriter, r *http.Request) {
			entered <- struct{}{}
			<-r.Context().Done()
			close(requestEnded)
		})
		h := startStdio(t, api, stdioOptions{startup: memberIdentity()})
		session := h.client(t, nil)
		go func() {
			_, _ = session.CallTool(context.WithoutCancel(t.Context()), &mcp.CallToolParams{Name: ToolGetAdvisory, Arguments: map[string]any{"id": "CVE-2024-3094"}})
		}()
		within(t, entered, "the request to reach the API")
		h.cancel()
		within(t, requestEnded, "the API request to be cancelled")
		if err := h.ended(t); !errors.Is(err, context.Canceled) && !errors.Is(err, ErrOutputUndelivered) {
			t.Errorf("Serve = %v, want the cancellation or an undelivered response", err)
		}
	})
}

func TestStdioReceive(t *testing.T) {
	t.Parallel()
	logs := &logBuffer{}
	c, err := NewCatalog(Deployment{Logger: slog.New(slog.NewJSONHandler(logs, nil))})
	if err != nil {
		t.Fatalf("NewCatalog: %v", err)
	}
	s := NewStdioServer(StdioConfig{Catalog: c, Client: newTestClient(t, never(t))})

	t.Run("a panic while handling a request is a fixed error and one record without its value", func(t *testing.T) {
		next := func(context.Context, string, mcp.Request) (mcp.Result, error) { panic(panicValue) }
		res, err := s.receive(context.Background())(next)(t.Context(), "resources/list", &mcp.ListResourcesRequest{})
		var wireErr *jsonrpc.Error
		if res != nil || !errors.As(err, &wireErr) || wireErr.Message != requestFailed {
			t.Errorf("result %v, error %v; want the fixed JSON-RPC error", res, err)
		}
		lines := logLines(t, logs)
		if len(lines) != 1 || lines[0]["level"] != "ERROR" || lines[0]["panic_type"] != "string" ||
			!strings.Contains(fmt.Sprint(lines[0]["stack"]), "TestStdioReceive") {
			t.Errorf("log %v, want one ERROR record with the panic's type and stack", lines)
		}
		if strings.Contains(logs.String(), strings.TrimPrefix(testKey, "cvo_")) {
			t.Error("the log holds the panic's value")
		}
	})

	t.Run("a request is refused at entry once the lifetime has ended", func(t *testing.T) {
		t.Parallel()
		lifetime, end := context.WithCancel(context.Background())
		end()
		called := false
		next := func(context.Context, string, mcp.Request) (mcp.Result, error) {
			called = true
			return nil, nil
		}
		if _, err := s.receive(lifetime)(next)(t.Context(), "subscriptions/listen", &mcp.SubscriptionsListenRequest{}); err == nil || called {
			t.Errorf("error %v, handler called %v; want a refusal before the handler", err, called)
		}
	})

	t.Run("a waiting subscription ends with the lifetime", func(t *testing.T) {
		t.Parallel()
		lifetime, end := context.WithCancel(context.Background())
		started := make(chan struct{})
		next := func(ctx context.Context, _ string, _ mcp.Request) (mcp.Result, error) {
			close(started)
			<-ctx.Done()
			return &mcp.SubscriptionsListenResult{}, nil
		}
		done := make(chan error, 1)
		// The incoming context stays live: only the lifetime ends the subscription.
		go func() {
			_, err := s.receive(lifetime)(next)(context.WithoutCancel(t.Context()), "subscriptions/listen", &mcp.SubscriptionsListenRequest{})
			done <- err
		}()
		within(t, started, "the subscription to start waiting")
		end()
		_ = within(t, done, "the subscription to end with the lifetime")
	})
}

func TestStdioServe(t *testing.T) {
	t.Parallel()

	t.Run("a session serves its tools, writes only complete frames and ends cleanly at EOF", func(t *testing.T) {
		t.Parallel()
		api := whoamiAPI(t, func(w http.ResponseWriter, r *http.Request) { jsonResponse(200, stdioCVEBody).ServeHTTP(w, r) })
		h := startStdio(t, api, stdioOptions{startup: memberIdentity()})
		session := h.client(t, nil)
		list, err := session.ListTools(t.Context(), nil)
		if err != nil || len(list.Tools) != len(h.s.catalog.Offered(memberIdentity().Caller)) {
			t.Fatalf("list: %v, %v; want the offered tools", list, err)
		}
		for range 2 {
			if res := callTool(t, session, ToolWhoami); res.IsError {
				t.Errorf("whoami: %s", resultText(t, res))
			}
		}
		_ = h.stdinW.Close()
		if err := h.ended(t); err != nil {
			t.Errorf("Serve = %v, want nil at a clean EOF", err)
		}
		h.assertFrames(t)
		var ids []any
		for _, line := range logLines(t, h.logs) {
			if line["msg"] == "mcp tool call" {
				ids = append(ids, line["correlation_id"])
			}
		}
		if len(ids) != 2 || ids[0] == nil || ids[0] == ids[1] {
			t.Errorf("correlation IDs %v, want two distinct ones", ids)
		}
	})

	t.Run("a malformed frame or a frame that is no JSON-RPC message ends the session, stdin left open", func(t *testing.T) {
		t.Parallel()
		for name, line := range map[string]string{"malformed": "{\"jsonrpc\":\n", "not JSON-RPC": "{}\n", "a batch": "[" + pingFrame + "]\n",
			"a cancellation with an ID": cancelWithIDFrame + "\n"} {
			api := whoamiAPI(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
			h := startStdio(t, api, stdioOptions{startup: memberIdentity()})
			if _, err := io.WriteString(h.stdinW, line); err != nil {
				t.Fatalf("%s: write: %v", name, err)
			}
			if err := h.ended(t); !errors.Is(err, ErrMalformedInput) {
				t.Errorf("%s: Serve = %v, want ErrMalformedInput", name, err)
			}
			if n := len(api.requests()); n != 0 {
				t.Errorf("%s: %d API requests, want none", name, n)
			}
		}
	})

	t.Run("an outgoing message holding the key stops the session, stdin left open", func(t *testing.T) {
		t.Parallel()
		api := newStdioAPI(t, func(w http.ResponseWriter, r *http.Request) {
			f := usableFields()
			jsonResponse(200, strings.Replace(identityBody(f), `"name":"Acme"`, `"name":"`+testKey+`"`, 1)).ServeHTTP(w, r)
		})
		h := startStdio(t, api, stdioOptions{startup: memberIdentity()})
		session := h.client(t, nil)
		_, _ = session.CallTool(context.WithoutCancel(t.Context()), &mcp.CallToolParams{Name: ToolWhoami})
		if err := h.ended(t); !errors.Is(err, ErrOutputHeldKey) {
			t.Errorf("Serve = %v, want ErrOutputHeldKey", err)
		}
		h.assertFrames(t)
	})

	t.Run("a blocked stdout does not hold the session open", func(t *testing.T) {
		t.Parallel()
		for name, tc := range map[string]struct {
			end     func(h *stdioHarness)
			prepare func(s *StdioServer)
			want    error
		}{
			"process cancellation": {func(h *stdioHarness) { h.cancel() }, nil, ErrOutputUndelivered},
			// The blocked answer holds the session for the whole grace period.
			"stdin closed":            {func(h *stdioHarness) { _ = h.stdinW.Close() }, shortGrace, ErrOutputUndelivered},
			"a malformed next frame":  {func(h *stdioHarness) { _, _ = io.WriteString(h.stdinW, "{\"x\"\n") }, nil, ErrMalformedInput},
			"a next frame that is {}": {func(h *stdioHarness) { _, _ = io.WriteString(h.stdinW, "{}\n") }, nil, ErrMalformedInput},
		} {
			api := whoamiAPI(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
			entered := make(chan struct{})
			h := startStdio(t, api, stdioOptions{startup: memberIdentity(), entered: entered, prepare: tc.prepare})
			// A ping whose answer nobody reads: the write blocks.
			if _, err := io.WriteString(h.stdinW, pingFrame+"\n"); err != nil {
				t.Fatalf("%s: write: %v", name, err)
			}
			within(t, entered, "the answer's write to start")
			tc.end(h)
			if err := h.ended(t); !errors.Is(err, tc.want) {
				t.Errorf("%s: Serve = %v, want %v", name, err, tc.want)
			}
			within(t, h.s.out.done(), "the output goroutine to be joined")
		}
	})

	t.Run("a cancellation with an ID, then frames and the end of input, does not hang on a blocked stdout", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			stdoutR, stdoutW := io.Pipe()
			defer func() { _ = stdoutR.Close() }()
			s := stdioTestServer(t, newTestCatalogOnly(t), never(t))
			// The SDK answers a cancellation it cannot decode from its read loop.
			s.stdin = strings.NewReader(`{"jsonrpc":"2.0","id":5,"method":"notifications/cancelled","params":{"requestId":{}}}` + "\n" +
				strings.Repeat(pingFrame+"\n", 200))
			s.stdout = stdoutW
			// The bubble's clock reaches this only when nothing else can happen.
			ctx, cancel := context.WithTimeout(t.Context(), time.Hour)
			defer cancel()
			if err := s.Serve(ctx, memberIdentity()); !errors.Is(err, ErrMalformedInput) || ctx.Err() != nil {
				t.Errorf("Serve = %v, context %v; want ErrMalformedInput before the context ends", err, ctx.Err())
			}
		})
	})

	t.Run("a request read just before the end of input is answered", func(t *testing.T) {
		t.Parallel()
		release, openRelease := gate(t)
		entered := make(chan struct{}, 1)
		api := whoamiAPI(t, func(w http.ResponseWriter, r *http.Request) {
			entered <- struct{}{}
			<-release
			jsonResponse(200, stdioCVEBody).ServeHTTP(w, r)
		})
		h := startStdio(t, api, stdioOptions{startup: memberIdentity()})
		go func() { _, _ = io.Copy(io.Discard, h.stdoutR) }()
		// The last frame has no newline. The subscription ends only with the session, so it does
		// not hold the session open.
		if _, err := io.WriteString(h.stdinW, listenFrame+"\n"+advisoryFrame(2)); err != nil {
			t.Fatalf("write: %v", err)
		}
		_ = h.stdinW.Close()
		within(t, entered, "the call's request to reach the API")
		openRelease()
		if err := h.ended(t); err != nil {
			t.Errorf("Serve = %v, want nil with every call answered", err)
		}
		h.assertFrames(t)
		if out := h.stdout.copy.String(); !strings.Contains(out, `"id":2,"result"`) {
			t.Errorf("stdout %q, want the answer to the last request", out)
		}
	})

	t.Run("a call that reuses an answered call's ID is answered at the end of input", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			stdinR, stdinW := io.Pipe()
			out := &lockedBuffer{}
			s := stdioTestServer(t, newTestCatalogOnly(t), slowAnswer(time.Second))
			s.stdin = stdinR
			// The host sends the second call as soon as it has the first answer, which is before
			// the write of that answer has returned.
			s.stdout = writerFunc(func(p []byte) (int, error) {
				n, err := out.Write(p)
				if strings.Count(out.String(), "\n") == 1 {
					_, _ = io.WriteString(stdinW, advisoryFrame(2)+"\n")
					_ = stdinW.Close()
					synctest.Wait()
				}
				return n, err
			})
			ended := make(chan error, 1)
			go func() { ended <- s.Serve(t.Context(), memberIdentity()) }()
			_, _ = io.WriteString(stdinW, advisoryFrame(2)+"\n")
			if err := <-ended; err != nil {
				t.Errorf("Serve = %v, want nil with every call answered", err)
			}
			if n := strings.Count(out.String(), `"id":2,"result"`); n != 2 {
				t.Errorf("%d answers, want one for each call", n)
			}
		})
	})

	t.Run("a call with the ID of a running call gets no response, and the session reports it", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			out := &lockedBuffer{}
			s := stdioTestServer(t, newTestCatalogOnly(t), slowAnswer(time.Second))
			s.stdin = strings.NewReader(advisoryFrame(2) + "\n" + advisoryFrame(2) + "\n")
			s.stdout = out
			start := time.Now()
			if err := s.Serve(t.Context(), memberIdentity()); !errors.Is(err, ErrOutputUndelivered) {
				t.Errorf("Serve = %v, want ErrOutputUndelivered for the unanswered call", err)
			}
			if n := strings.Count(out.String(), "\n"); n != 1 {
				t.Errorf("%d answers, want the first call's alone", n)
			}
			if elapsed := time.Since(start); elapsed != defaultShutdownGrace {
				t.Errorf("Serve took %v, want one grace period", elapsed)
			}
		})
	})

	t.Run("a call the host cancelled does not hold the session open at the end of input", func(t *testing.T) {
		t.Parallel()
		entered := make(chan struct{}, 1)
		api := whoamiAPI(t, func(_ http.ResponseWriter, r *http.Request) {
			entered <- struct{}{}
			<-r.Context().Done()
		})
		h := startStdio(t, api, stdioOptions{startup: memberIdentity()})
		go func() { _, _ = io.Copy(io.Discard, h.stdoutR) }()
		if _, err := io.WriteString(h.stdinW, advisoryFrame(2)+"\n"); err != nil {
			t.Fatalf("write: %v", err)
		}
		within(t, entered, "the call's request to reach the API")
		if _, err := io.WriteString(h.stdinW, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":2}}`+"\n"); err != nil {
			t.Fatalf("write: %v", err)
		}
		_ = h.stdinW.Close()
		if err := h.ended(t); err != nil {
			t.Errorf("Serve = %v, want nil", err)
		}
	})

	t.Run("a request still running when the grace period ends is cancelled and reported undelivered", func(t *testing.T) {
		t.Parallel()
		entered := make(chan struct{}, 1)
		api := whoamiAPI(t, func(_ http.ResponseWriter, r *http.Request) {
			entered <- struct{}{}
			<-r.Context().Done()
		})
		h := startStdio(t, api, stdioOptions{startup: memberIdentity(), prepare: shortGrace})
		go func() { _, _ = io.Copy(io.Discard, h.stdoutR) }()
		if _, err := io.WriteString(h.stdinW, advisoryFrame(2)+"\n"); err != nil {
			t.Fatalf("write: %v", err)
		}
		within(t, entered, "the call's request to reach the API")
		_ = h.stdinW.Close()
		if err := h.ended(t); !errors.Is(err, ErrOutputUndelivered) {
			t.Errorf("Serve = %v, want ErrOutputUndelivered for the unanswered call", err)
		}
	})

	t.Run("a stream whose Close waits for its blocked operation does not hold Serve", func(t *testing.T) {
		t.Parallel()
		released, openReleased := gate(t)
		reading := make(chan struct{})
		s := stdioTestServer(t, newTestCatalogOnly(t), never(t))
		s.stdin = &stuckStream{reading: reading, released: released}
		s.stdout = &stuckStream{released: released}
		s.grace = shortGracePeriod
		ctx, cancel := context.WithCancel(t.Context())
		ended := make(chan error, 1)
		go func() { ended <- s.Serve(ctx, memberIdentity()) }()
		within(t, reading, "the input to be read")
		cancel()
		if err := within(t, ended, "Serve to return with both streams stuck"); !errors.Is(err, context.Canceled) {
			t.Errorf("Serve = %v, want the cancellation", err)
		}
		openReleased()
	})
}
