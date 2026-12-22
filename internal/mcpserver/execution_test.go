// ABOUTME: Tests of how a tool call executes: tool registration apart from the argument guard, both guard
// ABOUTME: modes, the call's attempt hook, the local correlation ID of the log line, and recovered panics.
package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/scarson/cvert-ops/internal/apiclient"
)

// panicValue is what the test transports and hooks panic with: it holds the key, so a result or
// log line that repeats it is caught by assertNoKey.
const panicValue = "test panic carrying " + testKey

// eventLog records, in order, events that tests compare across a transport and a hook.
type eventLog struct {
	mu     sync.Mutex
	events []string
}

func (l *eventLog) add(event string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, event)
}

func (l *eventLog) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.events)
}

// hookRecorder is an attempt hook that keeps each attempt's operation and context, and counts the
// ends it is told of. refuse makes it refuse every attempt; panics makes it panic; events, when
// set, records each end as "finished".
type hookRecorder struct {
	refuse error
	panics bool
	events *eventLog

	mu       sync.Mutex
	ops      []apiclient.Operation
	ctxs     []context.Context
	finished int
}

func (h *hookRecorder) hook(ctx context.Context, op apiclient.Operation) (func(), error) {
	if h.panics {
		panic(panicValue)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.ops = append(h.ops, op)
	h.ctxs = append(h.ctxs, ctx)
	if h.refuse != nil {
		return nil, h.refuse
	}
	return func() {
		if h.events != nil {
			h.events.add("finished")
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		h.finished++
	}, nil
}

// state returns the operations the hook admitted and how many ends it was told of.
func (h *hookRecorder) state() ([]apiclient.Operation, int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.ops), h.finished
}

// allEnded reports whether every attempt context the hook saw has ended.
func (h *hookRecorder) allEnded() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, ctx := range h.ctxs {
		if ctx.Err() == nil {
			return false
		}
	}
	return true
}

// panicking is a transport that panics on every request it is handed.
func panicking() roundTripFunc {
	return func(*http.Request) (*http.Response, error) { panic(panicValue) }
}

// panickingBody is a response body that panics when it is read and records each close as "closed".
type panickingBody struct {
	events *eventLog
}

func (b panickingBody) Read([]byte) (int, error) { panic(panicValue) }

func (b panickingBody) Close() error {
	b.events.add("closed")
	return nil
}

// panickingBodies is a transport that answers every request with a 201 whose body is a
// panickingBody recording to events.
func panickingBodies(events *eventLog) roundTripFunc {
	return func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusCreated, Header: http.Header{"Content-Type": {"application/json"}},
			Body: panickingBody{events: events}, Request: r}, nil
	}
}

// refusedOnce is a transport whose first request fails to connect and whose later ones h answers.
func refusedOnce(h http.Handler) roundTripFunc {
	var calls atomic.Int32
	answer := answerWith(h)
	return func(r *http.Request) (*http.Response, error) {
		if calls.Add(1) == 1 {
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
		}
		return answer(r)
	}
}

// logLines returns the catalog's log lines, decoded.
func logLines(t *testing.T, logs *logBuffer) []map[string]any {
	t.Helper()
	var lines []map[string]any
	for _, raw := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		if raw == "" {
			continue
		}
		var line map[string]any
		if err := json.Unmarshal([]byte(raw), &line); err != nil {
			t.Fatalf("log line is not JSON: %v\n%s", err, raw)
		}
		lines = append(lines, line)
	}
	return lines
}

// guardedServer returns a server with the tools call is offered and the argument guard.
func guardedServer(c *Catalog, call Call) *mcp.Server {
	server := mcp.NewServer(c.Implementation(), nil)
	c.registerTools(server, call)
	server.AddReceivingMiddleware(c.writeInputGuard(call))
	return server
}

// callRaw calls name with arguments exactly as raw spells them.
func callRaw(t *testing.T, session *mcp.ClientSession, name, raw string) *mcp.CallToolResult {
	t.Helper()
	res, err := session.CallTool(context.WithoutCancel(t.Context()), &mcp.CallToolParams{Name: name, Arguments: json.RawMessage(raw)})
	if err != nil {
		t.Fatalf("call %s: %v", name, err)
	}
	return res
}

func TestToolRegistrationAndGuard(t *testing.T) {
	t.Parallel()

	t.Run("registration alone adds the offered tools and no guard", func(t *testing.T) {
		t.Parallel()
		c, _ := writeCatalog(t)
		d := &dispatches{answer: never(t)}
		call := writeCall(t, d)
		server := mcp.NewServer(c.Implementation(), nil)
		if added := toolNames(c.registerTools(server, call)); !slices.Equal(added, toolNames(c.Offered(call.Caller))) {
			t.Errorf("registered %q, want the offered tools %q", added, toolNames(c.Offered(call.Caller)))
		}
		session := connectServer(t, server)
		res := callToolArgs(t, session, ToolAddWatchlistItem, map[string]any{"watchlist_id": writeWatchlistID, "cve_id": 7})
		if !res.IsError || !strings.Contains(resultText(t, res), `validating "arguments"`) {
			t.Errorf("result %q, want the SDK's own refusal: registration adds no guard", resultText(t, res))
		}
		if n := d.count(); n != 0 {
			t.Errorf("%d requests sent, want none", n)
		}
	})

	// lateSession returns a session whose server has no tool when it connects: its first tools/list
	// or tools/call registers the tools call is offered, and every one of them passes through the
	// guard.
	lateSession := func(t *testing.T, c *Catalog, call Call) *mcp.ClientSession {
		t.Helper()
		server := mcp.NewServer(c.Implementation(), nil)
		var once sync.Once
		server.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
			return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
				if method != "tools/call" && method != "tools/list" {
					return next(ctx, method, req)
				}
				once.Do(func() { c.registerTools(server, call) })
				return c.writeInputGuard(call)(next)(ctx, method, req)
			}
		})
		return connectServer(t, server)
	}

	t.Run("the first call after a late registration is checked for the key", func(t *testing.T) {
		t.Parallel()
		c, logs := writeCatalog(t)
		d := &dispatches{answer: never(t)}
		session := lateSession(t, c, writeCall(t, d))
		// A schema-valid argument of a read tool: only the key check refuses it.
		res := callToolArgs(t, session, ToolSearchAdvisories, map[string]any{"query": "lodash " + testKey})
		if got := decodeObject(t, resultText(t, res)); !res.IsError || got["message"] != argumentsHoldKey.Message {
			t.Errorf("first call: result %v, want the key refusal", got)
		}
		assertNoKey(t, "first call", res, logs)
		if n := d.count(); n != 0 {
			t.Errorf("%d requests sent, want none", n)
		}
	})

	t.Run("the guard applied per request covers the first call after a late registration", func(t *testing.T) {
		t.Parallel()
		c, logs := writeCatalog(t)
		d := &dispatches{answer: answerWith(jsonResponse(200, whoamiBody("Org", "Key", "")))}
		call := writeCall(t, d)
		session := lateSession(t, c, call)

		res := callToolArgs(t, session, ToolAddWatchlistItem, map[string]any{"watchlist_id": writeWatchlistID, "cve_id": 7})
		if got := decodeObject(t, resultText(t, res)); !res.IsError || got["message"] != argumentsRefused.Message {
			t.Errorf("first call: result %v, want the guard's fixed refusal", got)
		}
		res = callToolArgs(t, session, ToolAddWatchlistItem, map[string]any{"watchlist_id": writeWatchlistID, "cve_id": "CVE-2024-3094", "note": testKey})
		if got := decodeObject(t, resultText(t, res)); !res.IsError || got["message"] != argumentsHoldKey.Message {
			t.Errorf("key in an argument: result %v, want the key refusal", got)
		}
		assertNoKey(t, "late registration", res, logs)
		if res := callTool(t, session, ToolWhoami); res.IsError {
			t.Errorf("whoami after the late registration: %s", resultText(t, res))
		}
		d.mu.Lock()
		requests := slices.Clone(d.requests)
		d.mu.Unlock()
		if !slices.Equal(requests, []string{"GET /api/v1/whoami"}) {
			t.Errorf("requests %q, want the one whoami request", requests)
		}
	})
}

// TestRegisterRefusesKeyInArguments goes through Register, the HTTP endpoint's registration: a
// call whose arguments hold the caller's key is refused before the schema step, sends nothing and
// repeats nothing, while an ordinary schema mistake on a read tool keeps the SDK's diagnostic.
func TestRegisterRefusesKeyInArguments(t *testing.T) {
	t.Parallel()
	c, logs := newTestCatalog(t)
	d := &dispatches{answer: never(t)}
	call := dataCall(t, http.NotFoundHandler())
	call.Client = newTestClient(t, d)
	session := connect(t, c, call)
	for _, tc := range []struct {
		name, tool string
		args       map[string]any
	}{
		{"a value the schema accepts", ToolSearchAdvisories, map[string]any{"query": "lodash " + testKey}},
		{"a value the schema refuses", ToolListWatchlistItems, map[string]any{"watchlist_id": testKey}},
	} {
		res := callToolArgs(t, session, tc.tool, tc.args)
		got := decodeObject(t, resultText(t, res))
		if !res.IsError || got["kind"] != kindInvalidInput || got["message"] != argumentsHoldKey.Message || got["reason"] != reasonHoldsKey {
			t.Errorf("%s: result %v, want the fixed key refusal", tc.name, got)
		}
		assertNoKey(t, tc.name, res, logs)
		lines := logLines(t, logs)
		if last := lines[len(lines)-1]; last["tool"] != tc.tool || last["outcome"] != kindInvalidInput {
			t.Errorf("%s: log line %v, want tool %s and outcome invalid_input", tc.name, last, tc.tool)
		}
	}
	res := callToolArgs(t, session, ToolListWatchlistItems, map[string]any{"watchlist_id": "not-a-uuid"})
	if !res.IsError || !strings.Contains(resultText(t, res), `validating "arguments"`) {
		t.Errorf("an ordinary schema mistake: result %q, want the SDK's own diagnostic", resultText(t, res))
	}
	if n := d.count(); n != 0 {
		t.Errorf("%d requests sent, want none", n)
	}
}

func TestArgumentGuardKeyCheck(t *testing.T) {
	t.Parallel()

	t.Run("a key in any argument is refused before the schema step", func(t *testing.T) {
		t.Parallel()
		c, logs := writeCatalog(t)
		d := &dispatches{answer: never(t)}
		session := connectServer(t, guardedServer(c, writeCall(t, d)))
		// escapedKey spells the key's first character as a JSON escape.
		escapedKey := `\` + "u0063" + strings.TrimPrefix(testKey, "c")
		for _, tc := range []struct {
			name, tool, raw string
		}{
			{"a value the schema refuses", ToolListWatchlistItems, `{"watchlist_id":"` + testKey + `"}`},
			{"a value the schema accepts", ToolSearchAdvisories, `{"query":"lodash ` + testKey + `"}`},
			{"an array entry", ToolSearchAdvisories, `{"severity":["` + testKey + `"]}`},
			{"a member name", ToolWhoami, `{"` + testKey + `":1}`},
			{"an escaped spelling", ToolAddWatchlistItem, `{"watchlist_id":"` + writeWatchlistID + `","cve_id":"` + escapedKey + `"}`},
			{"a nested member name", ToolAddWatchlistItem, `{"watchlist_id":"` + writeWatchlistID + `","x":{"y":[{"` + escapedKey + `":true}]}}`},
		} {
			res := callRaw(t, session, tc.tool, tc.raw)
			got := decodeObject(t, resultText(t, res))
			if !res.IsError || got["kind"] != kindInvalidInput || got["message"] != argumentsHoldKey.Message || got["reason"] != reasonHoldsKey {
				t.Errorf("%s: result %v, want the fixed key refusal", tc.name, got)
			}
			assertNoKey(t, tc.name, res, logs)
			lines := logLines(t, logs)
			if last := lines[len(lines)-1]; last["tool"] != tc.tool || last["outcome"] != kindInvalidInput {
				t.Errorf("%s: log line %v, want tool %s and outcome invalid_input", tc.name, last, tc.tool)
			}
		}
		if n := d.count(); n != 0 {
			t.Errorf("%d requests sent, want none", n)
		}
		// A tool name that holds the key gets a protocol error that does not repeat it.
		_, err := session.CallTool(context.WithoutCancel(t.Context()), &mcp.CallToolParams{Name: testKey})
		if err == nil || strings.Contains(err.Error(), strings.TrimPrefix(testKey, "cvo_")) {
			t.Errorf("a tool name holding the key: error %v, want a protocol error without it", err)
		}
	})
}

func TestAttemptHook(t *testing.T) {
	t.Parallel()

	t.Run("every attempt of a read tool's call runs the hook", func(t *testing.T) {
		t.Parallel()
		c, _ := newTestCatalog(t)
		h := &hookRecorder{}
		d := &dispatches{answer: refusedOnce(jsonResponse(200, whoamiBody("Org", "Key", "")))}
		call := dataCall(t, http.NotFoundHandler())
		call.Client = newTestClient(t, d)
		call.BeforeAttempt = h.hook
		res := callTool(t, connect(t, c, call), ToolWhoami)
		if res.IsError {
			t.Fatalf("whoami: %s", resultText(t, res))
		}
		ops, finished := h.state()
		if !slices.Equal(ops, []apiclient.Operation{apiclient.OpWhoami, apiclient.OpWhoami}) || finished != 2 {
			t.Errorf("hook saw %q and %d ends, want two whoami attempts, both ended", ops, finished)
		}
		if n := d.count(); n != 2 {
			t.Errorf("%d requests sent, want 2", n)
		}
	})

	t.Run("a write's attempt runs the hook and its send is still recorded", func(t *testing.T) {
		t.Parallel()
		c, _ := writeCatalog(t)
		h := &hookRecorder{}
		d := &dispatches{answer: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}
		})}
		call := writeCall(t, d)
		call.BeforeAttempt = h.hook
		res := callToolArgs(t, connect(t, c, call), ToolAddWatchlistItem, map[string]any{"watchlist_id": writeWatchlistID, "cve_id": "CVE-2024-3094"})
		if got := decodeObject(t, resultText(t, res)); !res.IsError || got["code"] != codeWriteOutcomeUnknown {
			t.Errorf("result %v, want write_outcome_unknown", got)
		}
		if ops, finished := h.state(); !slices.Equal(ops, []apiclient.Operation{apiclient.OpCreateWatchlistItem}) || finished != 1 {
			t.Errorf("hook saw %q and %d ends, want one create attempt, ended", ops, finished)
		}
	})

	t.Run("a refused attempt sends nothing and is not an unknown outcome", func(t *testing.T) {
		t.Parallel()
		c, logs := writeCatalog(t)
		h := &hookRecorder{refuse: errors.New("the lane refused the attempt")}
		d := &dispatches{answer: never(t)}
		call := writeCall(t, d)
		call.BeforeAttempt = h.hook
		res := callToolArgs(t, connect(t, c, call), ToolAddWatchlistItem, map[string]any{"watchlist_id": writeWatchlistID, "cve_id": "CVE-2024-3094"})
		got := decodeObject(t, resultText(t, res))
		if !res.IsError || got["kind"] != kindAttemptRefused || got["code"] != nil {
			t.Errorf("result %v, want attempt_refused without a code", got)
		}
		assertNoKey(t, "refused attempt", res, logs)
		if n := d.count(); n != 0 {
			t.Errorf("%d requests sent, want none", n)
		}
	})
}

func TestCorrelationID(t *testing.T) {
	t.Parallel()

	t.Run("each call's log line names its own correlation ID", func(t *testing.T) {
		t.Parallel()
		c, logs := writeCatalog(t)
		d := &dispatches{answer: answerWith(jsonResponse(200, whoamiBody("Org", "Key", ""), "X-Request-Id", "req-inner"))}
		call := writeCall(t, d)
		server := mcp.NewServer(c.Implementation(), nil)
		c.registerTools(server, call)
		var n atomic.Int32
		server.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
			return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
				if method == "tools/call" {
					ctx = withCorrelationID(ctx, fmt.Sprintf("corr-%d", n.Add(1)))
				}
				return c.writeInputGuard(call)(next)(ctx, method, req)
			}
		})
		session := connectServer(t, server)
		callTool(t, session, ToolWhoami)
		callTool(t, session, ToolWhoami)
		callToolArgs(t, session, ToolAddWatchlistItem, map[string]any{"watchlist_id": writeWatchlistID, "note": testKey})
		lines := logLines(t, logs)
		var ids []any
		for _, line := range lines {
			ids = append(ids, line["correlation_id"])
			if line["request_id"] != call.RequestID {
				t.Errorf("log line %v: request_id is not the call's", line)
			}
		}
		if !slices.Equal(ids, []any{"corr-1", "corr-2", "corr-3"}) {
			t.Errorf("correlation IDs %v, want corr-1, corr-2 and corr-3", ids)
		}
	})

	t.Run("a call without one logs none", func(t *testing.T) {
		t.Parallel()
		c, logs := newTestCatalog(t)
		callTool(t, connect(t, c, dataCall(t, jsonResponse(200, whoamiBody("Org", "Key", "")))), ToolWhoami)
		for _, line := range logLines(t, logs) {
			if _, has := line["correlation_id"]; has {
				t.Errorf("log line %v has a correlation_id", line)
			}
		}
	})
}

func TestToolPanics(t *testing.T) {
	t.Parallel()
	cve := "CVE-2024-3094"
	add := func(c *Catalog, call Call) func(exec *apiclient.Execution) writeOutcome {
		return func(exec *apiclient.Execution) writeOutcome {
			return c.addWatchlistItem(exec, call, addItemInput{WatchlistID: writeWatchlistID, CVEID: &cve})
		}
	}
	remove := func(c *Catalog, call Call) func(exec *apiclient.Execution) writeOutcome {
		return func(exec *apiclient.Execution) writeOutcome {
			return c.removeWatchlistItem(exec, call, removeItemInput{WatchlistID: writeWatchlistID, ItemID: writeItemID})
		}
	}
	// escaped fails the test when a panic escapes the tool's runner.
	escaped := func(t *testing.T) {
		if recover() != nil {
			t.Error("the panic escaped the tool's runner")
		}
	}
	// assertPanicRecord checks the one ERROR record of a recovered panic: the tool, the request
	// ID, the correlation ID (absent when correlationID is empty), the panic's type, and a stack
	// that names panicked, the function that panicked. The panic values hold the key, and the
	// callers' assertNoKey checks the whole log for it.
	assertPanicRecord := func(t *testing.T, logs *logBuffer, tool, requestID, correlationID, panicked string) {
		t.Helper()
		var records []map[string]any
		for _, line := range logLines(t, logs) {
			if line["level"] == "ERROR" {
				records = append(records, line)
			}
		}
		if len(records) != 1 {
			t.Fatalf("%s: %d ERROR records, want 1:\n%s", tool, len(records), logs.String())
		}
		rec := records[0]
		stack, _ := rec["stack"].(string)
		if rec["msg"] != "mcp tool call panicked" || rec["tool"] != tool || rec["request_id"] != requestID ||
			rec["panic_type"] != "string" || !strings.Contains(stack, panicked) {
			t.Errorf("%s: ERROR record %v, want the tool, the request ID, panic_type string and a stack naming %s", tool, rec, panicked)
		}
		// The stack names functions, files and lines only: no function line carries argument
		// words, which the runtime's traceback writes as "(0x...)" after the name. File lines,
		// indented by a tab, hold paths, which may contain any text.
		if strings.Contains(stack, "goroutine ") {
			t.Errorf("%s: the stack carries the runtime's traceback header:\n%s", tool, stack)
		}
		for _, line := range strings.Split(stack, "\n") {
			if !strings.HasPrefix(line, "\t") && strings.Contains(line, "0x") {
				t.Errorf("%s: a function line of the stack carries argument words: %q", tool, line)
			}
		}
		if got, has := rec["correlation_id"]; correlationID == "" && has || correlationID != "" && got != correlationID {
			t.Errorf("%s: ERROR record's correlation_id %v, want %q", tool, got, correlationID)
		}
	}

	t.Run("a read tool's panic is a fixed internal error and releases the attempt", func(t *testing.T) {
		t.Parallel()
		c, logs := newTestCatalog(t)
		h := &hookRecorder{}
		call := dataCall(t, http.NotFoundHandler())
		call.Client = newTestClient(t, panicking())
		call.BeforeAttempt = h.hook
		res := func() *mcp.CallToolResult {
			defer escaped(t)
			return c.run(withCorrelationID(t.Context(), "corr-panic"), ToolWhoami, call, func(_ context.Context, exec *apiclient.Execution) (*mcp.CallToolResult, outcome) {
				return c.whoami(exec, call)
			})
		}()
		if res == nil {
			t.Fatal("the tool's runner returned no result")
		}
		got := decodeObject(t, resultText(t, res))
		if !res.IsError || got["kind"] != kindInternal || got["message"] != toolPanicMessage || got["code"] != nil {
			t.Errorf("result %v, want the fixed internal error", got)
		}
		assertNoKey(t, "read panic", res, logs)
		if out := lastLogOutcome(t, logs); out != kindInternal {
			t.Errorf("log outcome %q, want internal", out)
		}
		assertPanicRecord(t, logs, ToolWhoami, call.RequestID, "corr-panic", "mcpserver.panicking.")
		if _, finished := h.state(); finished != 1 || !h.allEnded() {
			t.Errorf("%d attempt ends, attempt contexts ended %v; want the attempt released", finished, h.allEnded())
		}
	})

	t.Run("a write's panic before dispatch is a definitive failure", func(t *testing.T) {
		t.Parallel()
		for name, body := range map[string]func(*Catalog, Call) func(*apiclient.Execution) writeOutcome{ToolAddWatchlistItem: add, ToolRemoveWatchlistItem: remove} {
			c, logs := writeCatalog(t)
			d := &dispatches{answer: never(t)}
			call := writeCall(t, d)
			call.BeforeAttempt = (&hookRecorder{panics: true}).hook
			res := func() *mcp.CallToolResult {
				defer escaped(t)
				return c.runWrite(t.Context(), name, call, body(c, call))
			}()
			if res == nil {
				t.Fatalf("%s: the tool's runner returned no result", name)
			}
			got := decodeObject(t, resultText(t, res))
			if !res.IsError || got["kind"] != kindInternal || got["code"] != nil || got["message"] != writePanicBeforeSendMessage {
				t.Errorf("%s: result %v, want the fixed internal error that says nothing was sent", name, got)
			}
			assertNoKey(t, name, res, logs)
			if n := d.count(); n != 0 {
				t.Errorf("%s: %d requests sent, want none", name, n)
			}
			assertPanicRecord(t, logs, name, call.RequestID, "", "(*hookRecorder).hook")
		}
	})

	t.Run("a write's panic after dispatch is an unknown outcome and releases the attempt", func(t *testing.T) {
		t.Parallel()
		for name, tc := range map[string]struct {
			body func(*Catalog, Call) func(*apiclient.Execution) writeOutcome
			op   apiclient.Operation
		}{
			ToolAddWatchlistItem:    {add, apiclient.OpCreateWatchlistItem},
			ToolRemoveWatchlistItem: {remove, apiclient.OpDeleteWatchlistItem},
		} {
			c, logs := writeCatalog(t)
			h := &hookRecorder{}
			call := writeCall(t, &dispatches{answer: panicking()})
			call.BeforeAttempt = h.hook
			res := func() *mcp.CallToolResult {
				defer escaped(t)
				return c.runWrite(t.Context(), name, call, tc.body(c, call))
			}()
			if res == nil {
				t.Fatalf("%s: the tool's runner returned no result", name)
			}
			got := decodeObject(t, resultText(t, res))
			if !res.IsError || got["kind"] != kindInternal || got["code"] != codeWriteOutcomeUnknown ||
				got["operation"] != string(tc.op) || got["message"] != writeUnknownMessage(tc.op) {
				t.Errorf("%s: result %v, want write_outcome_unknown for %s", name, got, tc.op)
			}
			assertNoKey(t, name, res, logs)
			if out := lastLogOutcome(t, logs); out != kindInternal {
				t.Errorf("%s: log outcome %q, want internal", name, out)
			}
			if _, finished := h.state(); finished != 1 || !h.allEnded() {
				t.Errorf("%s: %d attempt ends, attempt contexts ended %v; want the attempt released", name, finished, h.allEnded())
			}
			assertPanicRecord(t, logs, name, call.RequestID, "", "mcpserver.panicking.")
		}
	})

	t.Run("a write whose response body panics while it is read closes the body, then releases the attempt", func(t *testing.T) {
		t.Parallel()
		c, logs := writeCatalog(t)
		events := &eventLog{}
		h := &hookRecorder{events: events}
		call := writeCall(t, &dispatches{answer: panickingBodies(events)})
		call.BeforeAttempt = h.hook
		res := func() *mcp.CallToolResult {
			defer escaped(t)
			return c.runWrite(t.Context(), ToolAddWatchlistItem, call, add(c, call))
		}()
		if res == nil {
			t.Fatal("the tool's runner returned no result")
		}
		got := decodeObject(t, resultText(t, res))
		if !res.IsError || got["kind"] != kindInternal || got["code"] != codeWriteOutcomeUnknown ||
			got["operation"] != string(apiclient.OpCreateWatchlistItem) {
			t.Errorf("result %v, want write_outcome_unknown for the add", got)
		}
		assertNoKey(t, "body panic", res, logs)
		if all := events.all(); !slices.Equal(all, []string{"closed", "finished"}) {
			t.Errorf("events %q, want one body close, then one attempt end", all)
		}
		if !h.allEnded() {
			t.Error("the attempt context has not ended")
		}
		assertPanicRecord(t, logs, ToolAddWatchlistItem, call.RequestID, "", "mcpserver.panickingBody.Read")
	})
}
