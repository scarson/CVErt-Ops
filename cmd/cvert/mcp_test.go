// ABOUTME: Tests of cvert mcp against a scripted API: startup and its exit codes, recovery after an outage, the tool list
// ABOUTME: change, one request at a time, the streams' guarantees, write outcomes, and the built binary as a child process.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/scarson/cvert-ops/internal/apiclient"
	"github.com/scarson/cvert-ops/internal/mcpserver"
)

// mcpWaitBound fails a wait that should have ended; no test passes by reaching it.
const mcpWaitBound = 60 * time.Second

const (
	mcpWatchlistID = "11111111-2222-4333-8444-555555555555"
	mcpAdvisory    = "CVE-2026-1"
	mcpAdvisoryAPI = "/api/v1/cves/" + mcpAdvisory
	mcpItemsAPI    = "/api/v1/orgs/" + testOrgID + "/watchlists/" + mcpWatchlistID + "/items"
	mcpAddedItem   = `{"id":"9e8d7c6b-5a4f-4e3d-9c2b-1a0f9e8d7c6b","item_type":"cve","cve_id":"CVE-2024-3094","created_at":"2026-12-01T00:00:00Z"}`
	mcpAdvisoryOK  = `{"cve_id":"` + mcpAdvisory + `",` + cveItemFields + cveDetailLists + `}`
)

// addItemArgs are valid arguments of add_watchlist_item.
var addItemArgs = map[string]any{"watchlist_id": mcpWatchlistID, "cve_id": "CVE-2024-3094"}

// waitUntil fails the test when ch is not ready within mcpWaitBound.
func waitUntil[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(mcpWaitBound):
		t.Fatalf("timed out waiting for %s", what)
		panic("unreachable")
	}
}

// watchedBuffer is a buffer safe for concurrent use whose content a test can wait for.
type watchedBuffer struct {
	mu      sync.Mutex
	buf     bytes.Buffer
	changed chan struct{}
}

func newWatchedBuffer() *watchedBuffer { return &watchedBuffer{changed: make(chan struct{})} }

func (b *watchedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	close(b.changed)
	b.changed = make(chan struct{})
	return b.buf.Write(p)
}

func (b *watchedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *watchedBuffer) waitFor(t *testing.T, text string) {
	t.Helper()
	for {
		b.mu.Lock()
		found, changed := strings.Contains(b.buf.String(), text), b.changed
		b.mu.Unlock()
		if found {
			return
		}
		waitUntil(t, changed, fmt.Sprintf("%q in the buffer", text))
	}
}

// copyingPipe is the session's stdout: the pipe the client reads, and a copy of what it took.
type copyingPipe struct {
	*io.PipeWriter
	copied *watchedBuffer
	// entered receives when a write begins, when it has room.
	entered chan struct{}
}

func (w *copyingPipe) Write(p []byte) (int, error) {
	select {
	case w.entered <- struct{}{}:
	default:
	}
	n, err := w.PipeWriter.Write(p)
	_, _ = w.copied.Write(p[:n])
	return n, err
}

// mcpRun is one cvert mcp session served in process over pipes.
type mcpRun struct {
	stdin   *io.PipeWriter
	stdoutR *io.PipeReader
	entered chan struct{}
	stdout  *watchedBuffer
	stderr  *watchedBuffer
	cancel  context.CancelFunc
	// finished is closed when the session has ended with code.
	finished chan struct{}
	code     int
}

// mcpOptions adjusts a session before it is served.
type mcpOptions struct {
	// key is the configured key; empty means testKey.
	key  string
	env  []string
	args []string
	// stdout and stderr replace the session's streams when set.
	stdout, stderr io.Writer
}

// startMCP serves cvert mcp against serverURL. At cleanup it checks that stdout
// held only JSON-RPC messages, and neither stream the key.
func startMCP(t *testing.T, serverURL string, opt mcpOptions) *mcpRun {
	t.Helper()
	key := opt.key
	if key == "" {
		key = testKey
	}
	stdinR, stdinW := io.Pipe()
	stdoutR, stdoutW := io.Pipe()
	r := &mcpRun{stdin: stdinW, stdoutR: stdoutR, entered: make(chan struct{}, 1), stdout: newWatchedBuffer(), stderr: newWatchedBuffer(), finished: make(chan struct{})}
	inv := newInvocation(append([]string{"CVERT_URL=" + serverURL, "CVERT_API_KEY=" + key}, opt.env...), stdinR)
	if code := inv.execute(append([]string{"mcp"}, opt.args...)); inv.session == nil {
		t.Fatalf("cvert mcp did not start: exit %d, stderr:\n%s", code, inv.stderr.String())
	}
	var stdout, stderr io.Writer = &copyingPipe{PipeWriter: stdoutW, copied: r.stdout, entered: r.entered}, r.stderr
	if opt.stdout != nil {
		stdout = opt.stdout
	}
	if opt.stderr != nil {
		stderr = opt.stderr
	}
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	go func() {
		r.code = inv.session.serve(ctx, stdinR, stdout, stderr)
		// The streams close with the process.
		_ = stdinR.Close()
		_ = stdoutW.Close()
		close(r.finished)
	}()
	t.Cleanup(func() {
		cancel()
		_ = stdinW.Close()
		_ = stdoutR.Close()
		waitUntil(t, r.finished, "cvert mcp to end at cleanup")
		assertMCPStreams(t, key, r.stdout.String(), r.stderr.String())
	})
	return r
}

// assertMCPStreams checks that stdout is complete JSON-RPC messages, one per line, that every line
// of stderr is a JSON log record or a cvert: diagnostic, and that neither holds the key.
func assertMCPStreams(t *testing.T, key, stdout, stderr string) {
	t.Helper()
	assertNoKey(t, key, cliResult{stdout: stdout, stderr: stderr})
	if stdout != "" && !strings.HasSuffix(stdout, "\n") {
		t.Error("stdout ends with a partial message")
	}
	for line := range strings.Lines(stdout) {
		if _, err := jsonrpc.DecodeMessage([]byte(strings.TrimSuffix(line, "\n"))); err != nil {
			t.Errorf("stdout line is not a JSON-RPC message: %.200q", line)
		}
	}
	for line := range strings.Lines(stderr) {
		if !json.Valid([]byte(line)) && !strings.HasPrefix(line, "cvert: ") {
			t.Errorf("stderr line is neither a log record nor a diagnostic: %.200q", line)
		}
	}
}

// client connects an SDK client that announces the latest protocol version.
func (r *mcpRun) client(t *testing.T) *mcp.ClientSession {
	t.Helper()
	return r.connect(t, mcp.NewClient(&mcp.Implementation{Name: "cvert-mcp-test", Version: "v0"}, nil), "")
}

func (r *mcpRun) connect(t *testing.T, c *mcp.Client, version string) *mcp.ClientSession {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), mcpWaitBound)
	defer cancel()
	session, err := c.Connect(ctx, &mcp.IOTransport{Reader: r.stdoutR, Writer: r.stdin}, &mcp.ClientSessionOptions{ProtocolVersion: version})
	if err != nil {
		t.Fatalf("connect: %v; stderr:\n%s", err, r.stderr)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

// send writes one line to the session's input.
func (r *mcpRun) send(t *testing.T, line string) {
	t.Helper()
	if _, err := io.WriteString(r.stdin, line+"\n"); err != nil {
		t.Fatalf("write to stdin: %v", err)
	}
}

// ended waits for the session's end and checks its exit code and that stderr holds diagnostic.
func (r *mcpRun) ended(t *testing.T, code int, diagnostic string) {
	t.Helper()
	waitUntil(t, r.finished, "cvert mcp to end")
	if r.code != code {
		t.Errorf("exit %d, want %d; stderr:\n%s", r.code, code, r.stderr)
	}
	if !strings.Contains(r.stderr.String(), diagnostic) {
		t.Errorf("stderr:\n%s\nwant it to hold %q", r.stderr, diagnostic)
	}
}

// toolCall calls a tool and returns its result and the decoded JSON of its text.
func toolCall(t *testing.T, session *mcp.ClientSession, name string, args map[string]any) (*mcp.CallToolResult, map[string]any) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), mcpWaitBound)
	defer cancel()
	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return res, toolJSON(t, res)
}

func toolJSON(t *testing.T, res *mcp.CallToolResult) map[string]any {
	t.Helper()
	text, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("content %T, want text", res.Content[0])
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(text.Text), &got); err != nil {
		t.Fatalf("result %q: %v", text.Text, err)
	}
	return got
}

func toolNames(t *testing.T, session *mcp.ClientSession) []string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), mcpWaitBound)
	defer cancel()
	list, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("list tools: %v", err)
	}
	if list.CacheScope != "private" || list.TTLMs != 0 {
		t.Errorf("tool list cache scope %q, TTL %d; want private and 0", list.CacheScope, list.TTLMs)
	}
	names := make([]string, len(list.Tools))
	for i, tool := range list.Tools {
		names[i] = tool.Name
	}
	return names
}

// memberReadTools are the read tools a full-scope key is offered, by name, as the SDK lists them.
var memberReadTools = []string{mcpserver.ToolCheckComponents, mcpserver.ToolDryRunRule, mcpserver.ToolGetAdvisory, mcpserver.ToolGetFixStatus,
	mcpserver.ToolListAlertEvents, mcpserver.ToolListRules, mcpserver.ToolListWatchlistItems, mcpserver.ToolListWatchlists,
	mcpserver.ToolSearchAdvisories, mcpserver.ToolValidateRule, mcpserver.ToolWhoami}

// whoamiThen answers whoami with the member key's identity and any other request with rest.
func whoamiThen(rest func(w http.ResponseWriter, r *http.Request)) func(http.ResponseWriter, *http.Request, string) {
	return func(w http.ResponseWriter, r *http.Request, _ string) {
		if r.URL.Path == "/api/v1/whoami" {
			writeJSON(w, 200, whoamiBody)
			return
		}
		rest(w, r)
	}
}

func answerAdvisory(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 200, mcpAdvisoryOK) }

// count returns how many recorded requests had method and path.
func (s *apiServer) count(method, path string) int {
	n := 0
	for _, r := range s.recorded() {
		if r.method == method && r.path == path {
			n++
		}
	}
	return n
}

// testGate returns a channel and open, which closes it once. A test registers open as a cleanup
// after making the server whose handler waits on the channel, so that the server can close.
func testGate() (ch chan struct{}, open func()) {
	ch = make(chan struct{})
	open = sync.OnceFunc(func() { close(ch) })
	return ch, open
}

// abandonResponse closes the connection of a request that was read, without an answer.
func abandonResponse(w http.ResponseWriter) {
	if hj, ok := w.(http.Hijacker); ok {
		if conn, _, err := hj.Hijack(); err == nil {
			_ = conn.Close()
		}
	}
}

func TestMCPStartup(t *testing.T) {
	t.Parallel()

	t.Run("a refused configuration exits 2 with a fixed diagnostic and sends nothing", func(t *testing.T) {
		t.Parallel()
		srv := unusedServer(t)
		for name, tc := range map[string]struct {
			env  []string
			args []string
			want string
		}{
			"an unknown write tool":            {nil, []string{"--enable-write-tool", "drop_everything"}, "--enable-write-tool"},
			"a read tool named as a write one": {nil, []string{"--enable-write-tool", "add_watchlist_item", "--enable-write-tool", "whoami"}, "--enable-write-tool"},
			"a write tool name with the key":   {nil, []string{"--enable-write-tool", testKey}, "--enable-write-tool"},
			"--output":                         {nil, []string{"--output", "json"}, "--output"},
			"--max-wait":                       {nil, []string{"--max-wait", "2m"}, "--max-wait"},
			"an argument":                      {nil, []string{"serve"}, "serve"},
			"no key":                           {[]string{"CVERT_API_KEY="}, nil, "CVERT_API_KEY"},
			"a relative web URL":               {[]string{"CVERT_WEB_URL=cvert.example.internal"}, nil, "CVERT_WEB_URL"},
			"a web URL that is not HTTP":       {[]string{"CVERT_WEB_URL=ftp://cvert.example.internal"}, nil, "CVERT_WEB_URL"},
			"a web URL with userinfo":          {[]string{"CVERT_WEB_URL=https://me:pw@cvert.example.internal"}, nil, "CVERT_WEB_URL"},
			"a web URL with a query":           {[]string{"CVERT_WEB_URL=https://cvert.example.internal/?a=b"}, nil, "CVERT_WEB_URL"},
			"a web URL with a fragment":        {[]string{"CVERT_WEB_URL=https://cvert.example.internal/#top"}, nil, "CVERT_WEB_URL"},
			"a web URL that does not parse":    {[]string{"CVERT_WEB_URL=https://cvert example.internal/" + testKey}, nil, "CVERT_WEB_URL"},
			"a web URL with the key":           {[]string{"CVERT_WEB_URL=https://cvert.example.internal/" + testKey}, nil, "CVERT_WEB_URL"},
			"a web URL with the key, escaped":  {[]string{"CVERT_WEB_URL=https://cvert.example.internal/%63vo_" + testKeyHex}, nil, "CVERT_WEB_URL"},
			"a server URL with the key":        {[]string{"CVERT_URL=" + srv.URL + "/" + testKey}, nil, "CVERT_WEB_URL"},
		} {
			env := append([]string{"CVERT_URL=" + srv.URL, "CVERT_API_KEY=" + testKey}, tc.env...)
			res := runWith(t, testKey, env, "", append([]string{"mcp"}, tc.args...)...)
			if res.code != exitUsage || res.stdout != "" {
				t.Errorf("%s: exit %d, stdout %q; want 2 and nothing", name, res.code, res.stdout)
			}
			if !strings.HasPrefix(res.stderr, "cvert: ") || !strings.Contains(res.stderr, tc.want) ||
				strings.Contains(res.stderr, "drop_everything") || strings.Contains(res.stderr, "me:pw") {
				t.Errorf("%s: stderr %q, want a fixed diagnostic naming %s", name, res.stderr, tc.want)
			}
		}
	})

	t.Run("an answer that cannot be served ends the process with its code", func(t *testing.T) {
		t.Parallel()
		problem := func(status int, typ string) func(http.ResponseWriter) {
			return func(w http.ResponseWriter) { writeProblem(w, status, typ, "refused", "echo "+testKey) }
		}
		body := func(status int, body string) func(http.ResponseWriter) {
			return func(w http.ResponseWriter) { writeJSON(w, status, body) }
		}
		for name, tc := range map[string]struct {
			answer func(http.ResponseWriter)
			code   int
			want   string
			not    string
		}{
			"401":                {problem(401, ""), exitAuthentication, "401", "echo"},
			"403":                {problem(403, ""), exitPermission, "403", "suspended"},
			"403, suspended org": {problem(403, apiclient.ProblemTypeOrgSuspended), exitPermission, "suspended", "echo"},
			"404":                {problem(404, ""), exitRejected, "404", "echo"},
			"a redirect": {func(w http.ResponseWriter) {
				w.Header().Set("Location", "https://elsewhere.example.test/")
				w.WriteHeader(http.StatusFound)
			}, exitFailure, "redirect", "elsewhere"},
			"201":                 {body(201, whoamiBody), exitFailure, "status is not 200", ""},
			"an undecodable body": {body(200, `{"principal":`), exitFailure, "whoami", "principal"},
			"an owner's key":      {body(200, strings.ReplaceAll(whoamiBody, `"role": "member"`, `"role": "owner"`)), exitFailure, "issued role", ""},
		} {
			srv := newAPIServer(t, func(w http.ResponseWriter, _ *http.Request, _ string) { tc.answer(w) })
			res := runCLI(t, srv.URL, "", "mcp")
			if res.code != tc.code || res.stdout != "" || len(srv.recorded()) != 1 {
				t.Errorf("%s: exit %d, stdout %q, %d requests; want %d, nothing, 1", name, res.code, res.stdout, len(srv.recorded()), tc.code)
			}
			if strings.Count(res.stderr, "\n") != 1 || !strings.HasPrefix(res.stderr, "cvert: ") || !strings.Contains(res.stderr, tc.want) ||
				(tc.not != "" && strings.Contains(res.stderr, tc.not)) {
				t.Errorf("%s: stderr %q, want one line with %q and without %q", name, res.stderr, tc.want, tc.not)
			}
		}
	})

	t.Run("an outage keeps the process serving until its input ends", func(t *testing.T) {
		t.Parallel()
		for name, answer := range map[string]func(http.ResponseWriter){
			"429": func(w http.ResponseWriter) {
				writeProblem(w, 429, apiclient.ProblemTypeRateLimited, "Too Many Requests", "")
			},
			"503": func(w http.ResponseWriter) { writeProblem(w, 503, "", "Service Unavailable", "") },
			"a 200 whose body cannot be read": func(w http.ResponseWriter) {
				w.Header().Set("Content-Length", "5000")
				_, _ = io.WriteString(w, "{")
			},
			"no connection": nil,
		} {
			// Nothing listens on port 1. A port that a closed server had can belong to a
			// parallel test's server.
			url := "http://127.0.0.1:1"
			if answer != nil {
				url = newAPIServer(t, func(w http.ResponseWriter, _ *http.Request, _ string) { answer(w) }).URL
			}
			res := runCLI(t, url, "", "mcp")
			if res.code != exitOK || res.stdout != "" || !strings.Contains(res.stderr, "no tools") {
				t.Errorf("%s: exit %d, stdout %q, stderr %q; want 0 at the end of input and a note that no tools are offered", name, res.code, res.stdout, res.stderr)
			}
		}
	})
}

func TestMCPStartupClassification(t *testing.T) {
	t.Parallel()
	const op = apiclient.OpWhoami
	unread := func(status int) error {
		return &apiclient.TransportError{Operation: op, ResponseReceived: true, Status: status, Err: io.ErrUnexpectedEOF}
	}
	large := func(status int) error { return &apiclient.BodyTooLargeError{Operation: op, Status: status, Limit: 1} }
	ended, end := context.WithCancel(context.Background())
	end()
	const serve = -1
	for _, tc := range []struct {
		name string
		ctx  context.Context
		err  error
		want int
	}{
		{"a usable identity", nil, nil, serve},
		{"a network failure", nil, &apiclient.TransportError{Operation: op, Err: syscall.ECONNREFUSED}, serve},
		{"the startup deadline", nil, context.DeadlineExceeded, serve},
		{"a lane refusal at the deadline", nil, &apiclient.AttemptRefusedError{Operation: op, Err: context.DeadlineExceeded}, serve},
		{"another lane refusal", nil, &apiclient.AttemptRefusedError{Operation: op, Err: errors.New("closed")}, exitFailure},
		{"401", nil, problem(op, 401, ""), exitAuthentication},
		{"an oversized 401", nil, large(401), exitAuthentication},
		{"403", nil, problem(op, 403, ""), exitPermission},
		{"403, suspended org", nil, problem(op, 403, apiclient.ProblemTypeOrgSuspended), exitPermission},
		{"an unreadable 403", nil, unread(403), exitPermission},
		{"429", nil, problem(op, 429, ""), serve},
		{"an oversized 429", nil, large(429), serve},
		{"500", nil, problem(op, 500, ""), serve},
		{"an oversized 503", nil, large(503), serve},
		{"an unreadable 503", nil, unread(503), serve},
		{"an unreadable 200", nil, unread(200), serve},
		{"an oversized 200", nil, large(200), exitFailure},
		{"an undecodable 200", nil, &apiclient.DecodeError{Operation: op, Status: 200, Err: errors.New("bad")}, exitFailure},
		{"an unreadable 201", nil, unread(201), exitFailure},
		{"an oversized 201", nil, large(201), exitFailure},
		{"an unusable identity", nil, &mcpserver.IdentityError{}, exitFailure},
		{"a redirect", nil, &apiclient.RedirectError{Operation: op, Status: 302}, exitFailure},
		{"an unreadable redirect", nil, unread(302), exitFailure},
		{"404", nil, problem(op, 404, ""), exitRejected},
		{"an unreadable 422", nil, unread(422), exitRejected},
		{"a status outside the classes", nil, problem(op, 600, ""), exitFailure},
		{"an error of another kind", nil, errors.New("something else"), exitFailure},
		{"a signal, with a status received", ended, problem(op, 401, ""), exitFailure},
		{"a signal, with an outage", ended, problem(op, 503, ""), exitFailure},
		{"a signal, with a usable identity", ended, nil, exitFailure},
	} {
		ctx := tc.ctx
		if ctx == nil {
			ctx = context.Background()
		}
		got := classifyStartup(ctx, tc.err)
		if code := got.code; got.serve != (tc.want == serve) || (!got.serve && code != tc.want) {
			t.Errorf("%s: serve %v, exit %d; want exit %d (-1 serves)", tc.name, got.serve, code, tc.want)
		}
		if (got.message == "") != (tc.err == nil && tc.ctx == nil) {
			t.Errorf("%s: diagnostic %q", tc.name, got.message)
		}
		if suspended := tc.name == "403, suspended org"; strings.Contains(got.message, "suspended") != suspended {
			t.Errorf("%s: diagnostic %q, names suspension: want %v", tc.name, got.message, suspended)
		}
		if tc.ctx != nil && !strings.Contains(got.message, "signal") {
			t.Errorf("%s: diagnostic %q, want the signal named", tc.name, got.message)
		}
	}
}

func TestMCPWebBaseURL(t *testing.T) {
	t.Parallel()
	client, err := apiclient.New(apiclient.Config{URL: "https://cvert.example.internal", APIKey: testKey})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ web, server, want string }{
		{"", "https://cvert.example.internal", "https://cvert.example.internal"},
		{"", "https://cvert.example.internal/", "https://cvert.example.internal"},
		{"", "https://cvert.example.internal/api/v1", "https://cvert.example.internal"},
		{"", "https://proxy.example.internal/cvert/api/v1/", "https://proxy.example.internal/cvert"},
		{"", "http://127.0.0.1:8080", "http://127.0.0.1:8080"},
		{"https://ui.example.internal/app//", "https://cvert.example.internal", "https://ui.example.internal/app"},
		{"http://ui.example.internal", "https://cvert.example.internal", "http://ui.example.internal"},
	} {
		if got, err := webBaseURL(tc.web, tc.server, client); err != nil || got != tc.want {
			t.Errorf("webBaseURL(%q, %q) = %q, %v; want %q", tc.web, tc.server, got, err, tc.want)
		}
	}
}

func TestMCPIdentityRecovery(t *testing.T) {
	t.Parallel()

	t.Run("nothing is offered until a lookup succeeds, and a later 401 keeps the process alive", func(t *testing.T) {
		t.Parallel()
		var lookups atomic.Int32
		srv := newAPIServer(t, func(w http.ResponseWriter, r *http.Request, _ string) {
			if r.URL.Path != "/api/v1/whoami" {
				answerAdvisory(w, r)
				return
			}
			switch lookups.Add(1) {
			case 1, 2: // the startup lookup, then the first list
				writeProblem(w, 503, "", "Service Unavailable", "")
			case 3:
				writeProblem(w, 401, "", "Unauthorized", "")
			case 4: // the first recovered call
				writeJSON(w, 200, whoamiBody)
			default: // the whoami tool, after the key was revoked
				writeProblem(w, 401, "", "Unauthorized", "")
			}
		})
		r := startMCP(t, srv.URL, mcpOptions{})
		session := r.client(t)

		_, err := session.ListTools(t.Context(), nil)
		var wireErr *jsonrpc.Error
		if !errors.As(err, &wireErr) {
			t.Errorf("list during the outage: %v, want a JSON-RPC error", err)
		}
		if res, got := toolCall(t, session, mcpserver.ToolGetAdvisory, map[string]any{"id": mcpAdvisory}); !res.IsError || got["status"] != float64(401) {
			t.Errorf("call whose lookup was refused: %v, want the 401 as a tool error", got)
		}
		if n := srv.count("GET", mcpAdvisoryAPI); n != 0 {
			t.Errorf("%d advisory requests before the identity was known, want none", n)
		}
		if res, got := toolCall(t, session, mcpserver.ToolGetAdvisory, map[string]any{"id": mcpAdvisory}); res.IsError || got["id"] != mcpAdvisory {
			t.Errorf("first recovered call: %v, want the advisory", got)
		}
		if got := toolNames(t, session); !slices.Equal(got, memberReadTools) {
			t.Errorf("tools %q, want %q", got, memberReadTools)
		}
		if res, got := toolCall(t, session, mcpserver.ToolWhoami, nil); !res.IsError || got["status"] != float64(401) {
			t.Errorf("whoami after the key was revoked: %v, want the 401 as a tool error", got)
		}
		if res, got := toolCall(t, session, mcpserver.ToolGetAdvisory, map[string]any{"id": mcpAdvisory}); res.IsError {
			t.Errorf("call after a later 401: %v, want the process still serving", got)
		}
		_ = r.stdin.Close()
		r.ended(t, exitOK, "no tools")
	})

	t.Run("the first recovered call is checked for the key", func(t *testing.T) {
		t.Parallel()
		var lookups atomic.Int32
		srv := newAPIServer(t, func(w http.ResponseWriter, _ *http.Request, _ string) {
			if lookups.Add(1) == 1 {
				writeProblem(w, 503, "", "Service Unavailable", "")
				return
			}
			writeJSON(w, 200, whoamiBody)
		})
		session := startMCP(t, srv.URL, mcpOptions{args: []string{"--enable-write-tool", mcpserver.ToolAddWatchlistItem}}).client(t)
		res, got := toolCall(t, session, mcpserver.ToolAddWatchlistItem, map[string]any{"watchlist_id": mcpWatchlistID, "ecosystem": "npm", "package_name": testKey})
		if !res.IsError || got["kind"] != "invalid_input" {
			t.Errorf("result %v, want the arguments refused", got)
		}
		if n := len(srv.recorded()); n != 2 {
			t.Errorf("%d requests, want the two whoami lookups alone", n)
		}
	})

	t.Run("concurrent calls after an outage establish the identity once", func(t *testing.T) {
		t.Parallel()
		var lookups atomic.Int32
		srv := newAPIServer(t, func(w http.ResponseWriter, r *http.Request, _ string) {
			switch {
			case r.URL.Path != "/api/v1/whoami":
				answerAdvisory(w, r)
			case lookups.Add(1) == 1:
				writeProblem(w, 503, "", "Service Unavailable", "")
			default:
				writeJSON(w, 200, whoamiBody)
			}
		})
		session := startMCP(t, srv.URL, mcpOptions{}).client(t)
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				res, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: mcpserver.ToolGetAdvisory, Arguments: map[string]any{"id": mcpAdvisory}})
				if err != nil || res.IsError {
					t.Errorf("concurrent call: %+v, %v", res, err)
				}
			})
		}
		wg.Wait()
		if n := lookups.Load(); n != 2 {
			t.Errorf("%d whoami lookups, want the failed one at startup and one more", n)
		}
	})
}

func TestMCPToolListChanged(t *testing.T) {
	t.Parallel()
	for _, version := range []string{"2025-11-25", "2026-07-28"} {
		t.Run(version, func(t *testing.T) {
			t.Parallel()
			var lookups atomic.Int32
			srv := newAPIServer(t, func(w http.ResponseWriter, _ *http.Request, _ string) {
				if lookups.Add(1) == 1 {
					writeProblem(w, 503, "", "Service Unavailable", "")
					return
				}
				writeJSON(w, 200, whoamiBody)
			})
			r := startMCP(t, srv.URL, mcpOptions{})
			changed, acknowledged := make(chan struct{}, 1), make(chan struct{}, 1)
			signal := func(ch chan struct{}) {
				select {
				case ch <- struct{}{}:
				default:
				}
			}
			c := mcp.NewClient(&mcp.Implementation{Name: "cvert-mcp-test", Version: "v0"}, &mcp.ClientOptions{
				ToolListChangedHandler: func(context.Context, *mcp.ToolListChangedRequest) { signal(changed) },
			})
			// The client subscribes in the background: the recovery below waits for the
			// acknowledgement, which only middleware sees.
			c.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
				return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
					if method == "notifications/subscriptions/acknowledged" {
						signal(acknowledged)
					}
					return next(ctx, method, req)
				}
			})
			session := r.connect(t, c, version)
			if version == "2026-07-28" {
				waitUntil(t, acknowledged, "the subscription to be acknowledged")
			}
			if res, got := toolCall(t, session, mcpserver.ToolWhoami, nil); res.IsError {
				t.Fatalf("whoami after the outage: %v", got)
			}
			waitUntil(t, changed, "the tool list change")
			// The session ends cleanly with its subscription open.
			_ = r.stdin.Close()
			r.ended(t, exitOK, "")
		})
	}
}

func TestMCPRequestLane(t *testing.T) {
	t.Parallel()

	t.Run("concurrent calls send one request at a time", func(t *testing.T) {
		t.Parallel()
		var inFlight, most atomic.Int32
		srv := newAPIServer(t, whoamiThen(func(w http.ResponseWriter, r *http.Request) {
			n := inFlight.Add(1)
			defer inFlight.Add(-1)
			for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
			}
			for range 1000 {
				runtime.Gosched()
			}
			answerAdvisory(w, r)
		}))
		session := startMCP(t, srv.URL, mcpOptions{}).client(t)
		var wg sync.WaitGroup
		for range 12 {
			wg.Go(func() {
				if _, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: mcpserver.ToolGetAdvisory, Arguments: map[string]any{"id": mcpAdvisory}}); err != nil {
					t.Errorf("call: %v", err)
				}
			})
		}
		wg.Wait()
		if srv.count("GET", mcpAdvisoryAPI) != 12 || most.Load() != 1 {
			t.Errorf("%d requests, at most %d at once; want 12, one at a time", srv.count("GET", mcpAdvisoryAPI), most.Load())
		}
	})

	t.Run("a queued call the host cancels sends nothing", func(t *testing.T) {
		t.Parallel()
		held, release := testGate()
		entered := make(chan struct{}, 1)
		srv := newAPIServer(t, whoamiThen(func(w http.ResponseWriter, r *http.Request) {
			entered <- struct{}{}
			<-held
			answerAdvisory(w, r)
		}))
		t.Cleanup(release)
		r := startMCP(t, srv.URL, mcpOptions{args: []string{"--enable-write-tool", mcpserver.ToolAddWatchlistItem}})
		go func() { _, _ = io.Copy(io.Discard, r.stdoutR) }()
		r.send(t, mcpFrame(`"id":1,"method":"tools/call"`, `"name":"get_advisory","arguments":{"id":"`+mcpAdvisory+`"}`))
		waitUntil(t, entered, "the first request")
		r.send(t, addItemFrame(2))
		r.send(t, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":2}}`)
		// The cancellation takes effect as it is read, so it has once a later request is answered.
		r.send(t, mcpFrame(`"id":3,"method":"tools/list"`, `"x":null`))
		r.stdout.waitFor(t, `"id":3,"result"`)
		release()
		r.stdout.waitFor(t, `"id":1,"result"`)
		_ = r.stdin.Close()
		r.ended(t, exitOK, "")
		if n := srv.count("POST", mcpItemsAPI); n != 0 {
			t.Errorf("%d write requests, want none", n)
		}
	})

	for name, listen := range map[string]bool{"with a request running": false, "with a request running and a subscription open": true} {
		t.Run("a signal ends the process "+name+", stdin left open", func(t *testing.T) {
			t.Parallel()
			entered, requestEnded := make(chan struct{}, 1), make(chan struct{})
			srv := newAPIServer(t, whoamiThen(func(_ http.ResponseWriter, r *http.Request) {
				entered <- struct{}{}
				<-r.Context().Done()
				close(requestEnded)
			}))
			r := startMCP(t, srv.URL, mcpOptions{})
			go func() { _, _ = io.Copy(io.Discard, r.stdoutR) }()
			if listen {
				r.send(t, mcpFrame(`"id":"listen","method":"subscriptions/listen"`, `"notifications":{"toolsListChanged":true}`))
				r.stdout.waitFor(t, "acknowledged")
			}
			r.send(t, mcpFrame(`"id":2,"method":"tools/call"`, `"name":"get_advisory","arguments":{"id":"`+mcpAdvisory+`"}`))
			waitUntil(t, entered, "the request")
			r.cancel()
			waitUntil(t, requestEnded, "the request to be cancelled")
			r.ended(t, exitFailure, "stopped by a signal")
		})
	}
}

// mcpFrame is a protocol 2026-07-28 request, which needs no initialize before it: members are its
// ID and method, params its parameters beside _meta.
func mcpFrame(members, params string) string {
	return `{"jsonrpc":"2.0",` + members + `,"params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28",` +
		`"io.modelcontextprotocol/clientInfo":{"name":"cvert-mcp-test","version":"v0"},"io.modelcontextprotocol/clientCapabilities":{}},` + params + `}}`
}

// addItemFrame is a call of add_watchlist_item with request ID id.
func addItemFrame(id int) string {
	return mcpFrame(fmt.Sprintf(`"id":%d,"method":"tools/call"`, id),
		`"name":"add_watchlist_item","arguments":{"watchlist_id":"`+mcpWatchlistID+`","cve_id":"CVE-2024-3094"}`)
}

// erringWriter fails every write with err.
type erringWriter struct{ err error }

func (w erringWriter) Write([]byte) (int, error) { return 0, w.err }

// stuckWriter blocks every write until released is closed.
type stuckWriter struct{ released chan struct{} }

func (w stuckWriter) Write(p []byte) (int, error) {
	<-w.released
	return len(p), nil
}

func TestMCPStdioFrames(t *testing.T) {
	t.Parallel()
	const ping = `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	served := func(t *testing.T) *apiServer { return newAPIServer(t, whoamiThen(answerAdvisory)) }

	t.Run("a session's streams hold messages and log records only, each call with its own correlation ID", func(t *testing.T) {
		t.Parallel()
		r := startMCP(t, served(t).URL, mcpOptions{env: []string{"CVERT_WEB_URL=https://ui.example.internal/app/"}})
		session := r.client(t)
		for range 2 {
			res, got := toolCall(t, session, mcpserver.ToolGetAdvisory, map[string]any{"id": mcpAdvisory})
			if res.IsError || got["url"] != "https://ui.example.internal/app/cves/"+mcpAdvisory {
				t.Errorf("result %v, want a link under CVERT_WEB_URL", got)
			}
		}
		_ = r.stdin.Close()
		r.ended(t, exitOK, "")
		ids := map[any]bool{}
		for line := range strings.Lines(r.stderr.String()) {
			var record map[string]any
			if err := json.Unmarshal([]byte(line), &record); err != nil {
				t.Fatalf("stderr line %q: %v", line, err)
			}
			if record["tool"] != mcpserver.ToolGetAdvisory || record["outcome"] != "ok" || record["key_id"] == "" {
				t.Errorf("log record %v, want the call's tool, outcome and key ID", record)
			}
			ids[record["correlation_id"]] = true
		}
		if len(ids) != 2 || ids[nil] {
			t.Errorf("correlation IDs %v, want two", ids)
		}
	})

	t.Run("input that is not an MCP message ends the session, stdin left open", func(t *testing.T) {
		t.Parallel()
		for name, line := range map[string]string{
			"malformed":        `{"jsonrpc":"2.0",`,
			"not JSON-RPC":     `{}`,
			"a batch":          `[` + ping + `]`,
			"holding the key":  `{"` + testKey + `":`,
			"over the maximum": `{"jsonrpc":"2.0","id":1,"method":"ping","params":{"p":"` + strings.Repeat("a", 1<<20) + `"}}`,
		} {
			srv := served(t)
			r := startMCP(t, srv.URL, mcpOptions{})
			// The session can end before it has read the whole line.
			go func() { _, _ = io.WriteString(r.stdin, line+"\n") }()
			r.ended(t, exitFailure, mcpserver.ErrMalformedInput.Error())
			if n := len(srv.recorded()); n != 1 {
				t.Errorf("%s: %d requests, want the startup whoami alone", name, n)
			}
		}
	})

	t.Run("a message that would hold the key is not written and ends the session", func(t *testing.T) {
		t.Parallel()
		escaped := `cvo` + `\u005f` + testKeyHex
		for name, tc := range map[string]struct{ frame, whoami string }{
			"the key as a request ID": {`{"jsonrpc":"2.0","id":"` + testKey + `","method":"ping"}`, whoamiBody},
			"the key in an answer's text": {mcpFrame(`"id":1,"method":"tools/call"`, `"name":"whoami","arguments":{}`),
				strings.Replace(whoamiBody, `"name": "Acme"`, `"name": "`+escaped+`"`, 1)},
		} {
			srv := newAPIServer(t, func(w http.ResponseWriter, _ *http.Request, _ string) { writeJSON(w, 200, tc.whoami) })
			r := startMCP(t, srv.URL, mcpOptions{})
			go func() { _, _ = io.Copy(io.Discard, r.stdoutR) }()
			r.send(t, tc.frame)
			r.ended(t, exitFailure, mcpserver.ErrOutputHeldKey.Error())
			if out := r.stdout.String(); out != "" {
				t.Errorf("%s: stdout %q, want nothing", name, out)
			}
		}
	})

	t.Run("a stdout that fails ends the session, stdin left open", func(t *testing.T) {
		t.Parallel()
		for name, err := range map[string]error{"io.EOF": io.EOF, "a short write": nil, "a closed pipe": io.ErrClosedPipe} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				r := startMCP(t, served(t).URL, mcpOptions{stdout: erringWriter{err}})
				r.send(t, ping)
				r.ended(t, exitFailure, mcpserver.ErrOutputFailed.Error())
			})
		}
	})

	t.Run("a stdout nobody reads does not hold the process", func(t *testing.T) {
		t.Parallel()
		for name, tc := range map[string]struct {
			end        func(r *mcpRun)
			diagnostic string
		}{
			"a signal":                {func(r *mcpRun) { r.cancel() }, "stopped by a signal"},
			"stdin closed":            {func(r *mcpRun) { _ = r.stdin.Close() }, mcpserver.ErrOutputUndelivered.Error()},
			"a next frame that is {}": {func(r *mcpRun) { _, _ = io.WriteString(r.stdin, "{}\n") }, mcpserver.ErrMalformedInput.Error()},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				r := startMCP(t, served(t).URL, mcpOptions{})
				r.send(t, ping)
				waitUntil(t, r.entered, "the answer's write to begin")
				tc.end(r)
				r.ended(t, exitFailure, tc.diagnostic)
			})
		}
	})

	t.Run("a stderr nobody reads holds neither a call nor the exit", func(t *testing.T) {
		t.Parallel()
		released, release := testGate()
		t.Cleanup(release)
		r := startMCP(t, served(t).URL, mcpOptions{stderr: stuckWriter{released}})
		session := r.client(t)
		for range 2 {
			if res, got := toolCall(t, session, mcpserver.ToolGetAdvisory, map[string]any{"id": mcpAdvisory}); res.IsError {
				t.Errorf("result %v", got)
			}
		}
		_ = r.stdin.Close()
		r.ended(t, exitOK, "")
	})
}

func TestMCPSessionStderr(t *testing.T) {
	t.Parallel()
	entered := make(chan struct{}, 1)
	released := make(chan struct{})
	var out bytes.Buffer
	s := newSessionStderr(func(p []byte) bool { return bytes.Contains(p, []byte(testKey)) })
	s.start(writerFunc(func(p []byte) (int, error) {
		select {
		case entered <- struct{}{}:
			<-released
		default:
		}
		return out.Write(p)
	}))
	write := func(text string) { _, _ = io.WriteString(s, text) }
	record := []byte("first\n")
	_, _ = s.Write(record)
	copy(record, "XXXXX") // a logger reuses its buffer
	waitUntil(t, entered, "the first record's write")
	write("key " + testKey + "\n")
	for range stderrQueueLength + 4 {
		write("filler\n")
	}
	close(released)
	s.close("cvert: mcp: the ending\n", mcpWaitBound)
	write("after the end\n")
	got := out.String()
	if !strings.HasPrefix(got, "first\n"+withheldMessage+"\nfiller\n") || strings.Contains(got, testKey) || strings.Contains(got, "after") {
		t.Errorf("stderr begins %.300q, want the first record, the withheld message, then the rest", got)
	}
	// The session's last diagnostic is written although the queue was full.
	if !strings.HasSuffix(got, "filler\ncvert: mcp: 5 log records were dropped because standard error was not read\ncvert: mcp: the ending\n") {
		t.Errorf("stderr ends %q, want the number of dropped records, then the last diagnostic", got[max(0, len(got)-200):])
	}
}

func TestMCPStderrWithholdsTheKey(t *testing.T) {
	t.Parallel()
	inv := newInvocation([]string{"CVERT_URL=https://cvert.example.internal", "CVERT_API_KEY=" + testKey}, strings.NewReader(""))
	if code := inv.execute([]string{"mcp"}); inv.session == nil {
		t.Fatalf("cvert mcp did not start: exit %d, stderr:\n%s", code, inv.stderr.String())
	}
	var out bytes.Buffer
	s := inv.session.stderr
	s.start(&out)
	for _, key := range []string{testKey, `cvo\u005f` + testKeyHex} {
		_, _ = io.WriteString(s, `{"msg":"`+key+`"}`+"\n")
	}
	s.close("cvert: mcp: "+testKey+"\n", mcpWaitBound)
	if got := out.String(); got != strings.Repeat(withheldMessage+"\n", 3) {
		t.Errorf("stderr %q, want the withheld message in place of each record", got)
	}
}

type writerFunc func(p []byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func TestMCPStdioWrites(t *testing.T) {
	t.Parallel()
	enableAdd := []string{"--enable-write-tool", mcpserver.ToolAddWatchlistItem}

	t.Run("a write tool is offered only when it is named and the key may write", func(t *testing.T) {
		t.Parallel()
		viewer := strings.ReplaceAll(whoamiBody, `"role": "member"`, `"role": "viewer"`)
		watch := strings.Replace(whoamiBody, `"scope": "full"`, `"scope": "watch"`, 1)
		for name, tc := range map[string]struct {
			whoami  string
			args    []string
			offered bool
		}{
			"named, a member's key":         {whoamiBody, enableAdd, true},
			"named, a watch key":            {watch, enableAdd, true},
			"named, a viewer's key":         {viewer, enableAdd, false},
			"not named, a member's key":     {whoamiBody, nil, false},
			"another named, a member's key": {whoamiBody, []string{"--enable-write-tool", mcpserver.ToolRemoveWatchlistItem}, false},
		} {
			srv := newAPIServer(t, func(w http.ResponseWriter, r *http.Request, _ string) {
				if r.URL.Path == "/api/v1/whoami" {
					writeJSON(w, 200, tc.whoami)
					return
				}
				writeJSON(w, 201, mcpAddedItem)
			})
			// The server's setting has no effect on this process.
			r := startMCP(t, srv.URL, mcpOptions{args: tc.args, env: []string{"MCP_WRITE_TOOLS=" + mcpserver.ToolAddWatchlistItem}})
			session := r.client(t)
			names := toolNames(t, session)
			if slices.Contains(names, mcpserver.ToolAddWatchlistItem) != tc.offered {
				t.Errorf("%s: tools %q, want the add offered: %v", name, names, tc.offered)
			}
			if rules := slices.Contains(names, mcpserver.ToolListRules); rules == (tc.whoami == watch) {
				t.Errorf("%s: rule tools offered: %v", name, rules)
			}
			res, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: mcpserver.ToolAddWatchlistItem, Arguments: addItemArgs})
			if done := err == nil && !res.IsError; done != tc.offered {
				t.Errorf("%s: call by name gave %+v, %v; want it done: %v", name, res, err, tc.offered)
			}
			want := 0
			if tc.offered {
				want = 1
			}
			if n := srv.count("POST", mcpItemsAPI); n != want {
				t.Errorf("%s: %d write requests, want %d", name, n, want)
			}
		}
	})

	t.Run("a write is reported as what is known of it", func(t *testing.T) {
		t.Parallel()
		for name, tc := range map[string]struct {
			answer  func(w http.ResponseWriter)
			isError bool
			member  string
			want    any
		}{
			"added": {func(w http.ResponseWriter) { writeJSON(w, 201, mcpAddedItem) }, false, "already_present", false},
			"already present": {func(w http.ResponseWriter) {
				writeProblem(w, 409, apiclient.ProblemTypeWatchlistItemExists, "Conflict", "")
			}, false, "already_present", true},
			"refused":   {func(w http.ResponseWriter) { writeProblem(w, 404, "", "Not Found", "") }, true, "code", nil},
			"no answer": {abandonResponse, true, "code", "write_outcome_unknown"},
		} {
			srv := newAPIServer(t, whoamiThen(func(w http.ResponseWriter, _ *http.Request) { tc.answer(w) }))
			session := startMCP(t, srv.URL, mcpOptions{args: enableAdd}).client(t)
			res, got := toolCall(t, session, mcpserver.ToolAddWatchlistItem, addItemArgs)
			if res.IsError != tc.isError || got[tc.member] != tc.want {
				t.Errorf("%s: error %v, %v; want error %v with %s %v", name, res.IsError, got, tc.isError, tc.member, tc.want)
			}
			if n := srv.count("POST", mcpItemsAPI); n != 1 {
				t.Errorf("%s: %d write requests, want 1", name, n)
			}
		}
	})

	t.Run("a write still running when the input ends is reported as possibly made", func(t *testing.T) {
		t.Parallel()
		entered := make(chan struct{}, 1)
		srv := newAPIServer(t, whoamiThen(func(_ http.ResponseWriter, r *http.Request) {
			entered <- struct{}{}
			<-r.Context().Done()
		}))
		r := startMCP(t, srv.URL, mcpOptions{args: enableAdd})
		go func() { _, _ = io.Copy(io.Discard, r.stdoutR) }()
		r.send(t, addItemFrame(1))
		waitUntil(t, entered, "the write request")
		_ = r.stdin.Close()
		r.ended(t, exitFailure, "may have taken effect")
	})
}

// TestMCPStdioProcess runs the built binary as an agent host does, over real pipes.
func TestMCPStdioProcess(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Minute)
	defer cancel()
	binary := filepath.Join(t.TempDir(), "cvert")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	if out, err := exec.CommandContext(ctx, "go", "build", "-o", binary, ".").CombinedOutput(); err != nil { //nolint:gosec // G204: the command is fixed; the output path is the test's temporary folder
		t.Fatalf("go build: %v\n%s", err, out)
	}
	srv := newAPIServer(t, whoamiThen(answerAdvisory))

	call := mcpFrame(`"id":1,"method":"tools/call"`, `"name":"get_advisory","arguments":{"id":"`+mcpAdvisory+`"}`) + "\n"
	// launch runs cvert mcp against serverURL, leaving its input open. Its standard error is
	// stderr, or p.stderr when that is nil.
	launch := func(t *testing.T, serverURL string, stderr *os.File) *mcpProcess {
		t.Helper()
		p := &mcpProcess{cmd: exec.CommandContext(ctx, binary, "mcp"), stderr: newWatchedBuffer()} //nolint:gosec // G204: the binary built above
		p.cmd.Env = []string{"CVERT_URL=" + serverURL, "CVERT_API_KEY=" + testKey, "NO_PROXY=*"}
		p.cmd.Stderr = p.stderr
		if stderr != nil {
			p.cmd.Stderr = stderr
		}
		var err error
		if p.stdin, err = p.cmd.StdinPipe(); err != nil {
			t.Fatal(err)
		}
		if p.stdout, err = p.cmd.StdoutPipe(); err != nil {
			t.Fatal(err)
		}
		p.reader = bufio.NewReader(p.stdout)
		if err := p.cmd.Start(); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// start launches cvert mcp and completes one exchange.
	start := func(t *testing.T) *mcpProcess {
		t.Helper()
		p := launch(t, srv.URL, nil)
		p.exchange(t, call, srv.URL+"/cves/"+mcpAdvisory)
		return p
	}

	t.Run("the end of its input ends it with 0", func(t *testing.T) {
		p := start(t)
		_ = p.stdin.Close()
		if err := p.finish(t); err != nil {
			t.Errorf("exit: %v, want 0; stderr:\n%s", err, p.stderr)
		}
		if !strings.Contains(p.stderr.String(), `"tool":"get_advisory"`) {
			t.Errorf("stderr %q, want the call's log record", p.stderr)
		}
	})

	t.Run("bytes the server sends outside an answer do not reach stderr", func(t *testing.T) {
		// Go's HTTP transport logs such bytes as received, and then closes the connection.
		url, connectionClosed := serveWhoamiThenBytes(t, "HTTP/1.1 400 Bad Request\r\nX-Echo: "+testKey+"\r\n\r\n")
		p := launch(t, url, nil)
		waitUntil(t, connectionClosed, "the client to close the connection")
		_ = p.stdin.Close()
		if err := p.finish(t); err != nil || p.stderr.String() != "" {
			t.Errorf("exit: %v, stderr %q; want 0 and nothing", err, p.stderr)
		}
	})

	t.Run("a termination signal ends it with 1, its input left open", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("Windows has no termination signal to send")
		}
		p := start(t)
		if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		err := p.finish(t)
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != exitFailure || !strings.Contains(p.stderr.String(), "stopped by a signal") {
			t.Errorf("exit: %v, stderr %q; want 1 and the signal named", err, p.stderr)
		}
	})

	t.Run("a closed stdout ends it with 1, its input left open", func(t *testing.T) {
		p := start(t)
		_ = p.stdout.Close()
		if _, err := io.WriteString(p.stdin, call); err != nil {
			t.Fatal(err)
		}
		err := p.cmd.Wait()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != exitFailure || !strings.Contains(p.stderr.String(), mcpserver.ErrOutputFailed.Error()) {
			t.Errorf("exit: %v, stderr %q; want 1 and the failed output named", err, p.stderr)
		}
		assertMCPStreams(t, testKey, p.answers, p.stderr.String())
	})

	t.Run("a closed stderr changes nothing", func(t *testing.T) {
		p := launch(t, srv.URL, closedPipe(t))
		// Each call writes a log record, and the process ends only once it has tried to write both.
		for range 2 {
			p.exchange(t, call, srv.URL+"/cves/"+mcpAdvisory)
		}
		_ = p.stdin.Close()
		if err := p.finish(t); err != nil {
			t.Errorf("exit: %v, want 0", err)
		}
	})

	t.Run("a closed stderr does not hide a failed stdout", func(t *testing.T) {
		p := launch(t, srv.URL, closedPipe(t))
		p.exchange(t, call, srv.URL+"/cves/"+mcpAdvisory)
		_ = p.stdout.Close()
		if _, err := io.WriteString(p.stdin, call); err != nil {
			t.Fatal(err)
		}
		err := p.cmd.Wait()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != exitFailure {
			t.Errorf("exit: %v, want 1", err)
		}
	})

	// runClosed runs the binary with args until it ends, its input at an end, and returns how it ended.
	runClosed := func(stdout, stderr io.Writer, args ...string) string {
		cmd := exec.CommandContext(ctx, binary, args...) //nolint:gosec // G204: the binary built above
		cmd.Env = []string{"NO_PROXY=*"}
		cmd.Stdout, cmd.Stderr = stdout, stderr
		if err := cmd.Run(); err != nil {
			return err.Error()
		}
		return "exit status 0"
	}

	t.Run("a refused configuration exits with 2, its stderr closed", func(t *testing.T) {
		for _, args := range [][]string{{"mcp"}, {"mcp", "--no-such-flag"}} {
			if got := runClosed(nil, closedPipe(t), args...); got != "exit status 2" {
				t.Errorf("cvert %s: %s, want exit status 2", strings.Join(args, " "), got)
			}
		}
	})

	t.Run("another command ends by the broken pipe signal", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("Windows has no broken pipe signal")
		}
		if got := runClosed(closedPipe(t), nil, "--version"); got != "signal: broken pipe" {
			t.Errorf("cvert --version with its stdout closed: %s, want the broken pipe signal", got)
		}
	})
}

// closedPipe returns the writing end of a pipe whose reading end is closed, as a host leaves a
// stream it does not want.
func closedPipe(t *testing.T) *os.File {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.Close() })
	_ = r.Close()
	return w
}

// serveWhoamiThenBytes serves one connection: it answers the first request with whoamiBody and
// sends extra right behind the answer. closed is closed when the client has closed the connection.
func serveWhoamiThenBytes(t *testing.T, extra string) (url string, closed <-chan struct{}) {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		in := bufio.NewReader(conn)
		if _, err := http.ReadRequest(in); err != nil {
			return
		}
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s%s", len(whoamiBody), whoamiBody, extra)
		_, _ = io.Copy(io.Discard, in)
	}()
	return "http://" + l.Addr().String(), done
}

// mcpProcess is a running cvert mcp child process.
type mcpProcess struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout io.ReadCloser
	reader *bufio.Reader
	// answers holds what exchange has read, one answer per line.
	answers string
	stderr  *watchedBuffer
}

// exchange sends call and reads its answer, which must hold want.
func (p *mcpProcess) exchange(t *testing.T, call, want string) {
	t.Helper()
	if _, err := io.WriteString(p.stdin, call); err != nil {
		t.Fatal(err)
	}
	answer, err := p.reader.ReadString('\n')
	p.answers += answer
	if err != nil || !strings.Contains(answer, want) {
		t.Fatalf("answer %q, %v; want %q in it; stderr:\n%s", answer, err, want, p.stderr)
	}
}

// finish reads stdout to its end, waits for the process, checks both streams and returns the
// process's exit error.
func (p *mcpProcess) finish(t *testing.T) error {
	t.Helper()
	rest, _ := io.ReadAll(p.reader)
	err := p.cmd.Wait()
	assertMCPStreams(t, testKey, p.answers+string(rest), p.stderr.String())
	return err
}
