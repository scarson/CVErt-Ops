// ABOUTME: Shared helpers for the tool package's tests: an in-process API client over a fake
// ABOUTME: handler, a recognisable fake key, and an SDK client session over in-memory transports.
package mcpserver

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/scarson/cvert-ops/internal/apiclient"
)

// testKey is a well-formed key that no server issued, recognisable in any text it reaches.
const testKey = "cvo_deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"

// testOrgID is the org every test caller belongs to.
var testOrgID = uuid.MustParse("6f1c2c43-6a4b-4f43-9a55-0d3f2b0c9e11")

// roundTripFunc adapts a function to http.RoundTripper.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// handlerTransport answers every request with h, as the API would.
func handlerTransport(h http.Handler) http.RoundTripper {
	return roundTripFunc(func(r *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		// A network transport returns the context's error when the request ends first.
		if err := r.Context().Err(); err != nil {
			return nil, err
		}
		return rec.Result(), nil
	})
}

// newTestClient returns an in-process client with testKey whose requests go to rt.
func newTestClient(t *testing.T, rt http.RoundTripper) *apiclient.Client {
	t.Helper()
	c, err := apiclient.NewInProcess(rt, testKey, "mcpserver-test")
	if err != nil {
		t.Fatalf("NewInProcess: %v", err)
	}
	return c
}

// logBuffer collects the log lines a catalog writes.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// newTestCatalog returns a catalog whose log lines go to the returned buffer.
func newTestCatalog(t *testing.T) (*Catalog, *logBuffer) {
	t.Helper()
	logs := &logBuffer{}
	c, err := NewCatalog(Deployment{
		WebBaseURL: "https://cvert.example.test",
		Version:    "v0.0.0-mcpserver-test",
		Logger:     slog.New(slog.NewJSONHandler(logs, nil)),
	})
	if err != nil {
		t.Fatalf("NewCatalog: %v", err)
	}
	return c, logs
}

// connect registers the tools call is offered on a fresh server and returns an SDK client
// session connected to it over in-memory transports.
func connect(t *testing.T, c *Catalog, call Call) *mcp.ClientSession {
	t.Helper()
	server := mcp.NewServer(c.Implementation(), &mcp.ServerOptions{})
	c.Register(server, call)
	return connectServer(t, server)
}

// connectServer returns an SDK client session connected to server over in-memory transports.
func connectServer(t *testing.T, server *mcp.Server) *mcp.ClientSession {
	t.Helper()
	ctx := t.Context()
	serverTransport, clientTransport := mcp.NewInMemoryTransports()
	serverSession, err := server.Connect(ctx, serverTransport, nil)
	if err != nil {
		t.Fatalf("server connect: %v", err)
	}
	t.Cleanup(func() { _ = serverSession.Close() })
	client := mcp.NewClient(&mcp.Implementation{Name: "mcpserver-test", Version: "v0"}, nil)
	session, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

// callTool calls name with no arguments and returns the result.
func callTool(t *testing.T, session *mcp.ClientSession, name string) *mcp.CallToolResult {
	t.Helper()
	res, err := session.CallTool(context.WithoutCancel(t.Context()), &mcp.CallToolParams{Name: name})
	if err != nil {
		t.Fatalf("call %s: %v", name, err)
	}
	return res
}

// callToolArgs calls name with args and returns the result.
func callToolArgs(t *testing.T, session *mcp.ClientSession, name string, args map[string]any) *mcp.CallToolResult {
	t.Helper()
	res, err := session.CallTool(context.WithoutCancel(t.Context()), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("call %s: %v", name, err)
	}
	return res
}

// errUnexpectedRequest is what a transport returns for a request a test does not expect.
var errUnexpectedRequest = errors.New("the test expected no API request")

// dataCall returns a Call whose client answers every request with h.
func dataCall(t *testing.T, h http.Handler) Call {
	t.Helper()
	return Call{
		Client:    newTestClient(t, handlerTransport(h)),
		Caller:    Caller{OrgID: testOrgID, Role: "viewer", KeyScope: "full"},
		KeyID:     "4c1d8f8e-0f3a-4f6c-8e0e-6d5b3a2c1f0e",
		RequestID: "req-data-test",
	}
}

// resultText returns the one text block of res.
func resultText(t *testing.T, res *mcp.CallToolResult) string {
	t.Helper()
	if len(res.Content) != 1 {
		t.Fatalf("content blocks = %d, want 1", len(res.Content))
	}
	text, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("content[0] = %T, want *mcp.TextContent", res.Content[0])
	}
	return text.Text
}

// jsonResponse returns a handler that answers with status, the headers given in pairs,
// and body.
func jsonResponse(status int, body string, headers ...string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		for i := 0; i+1 < len(headers); i += 2 {
			w.Header().Set(headers[i], headers[i+1])
		}
		if w.Header().Get("Content-Type") == "" {
			ct := "application/json"
			if status >= 400 {
				ct = "application/problem+json"
			}
			w.Header().Set("Content-Type", ct)
		}
		w.WriteHeader(status)
		_, _ = io.Copy(w, strings.NewReader(body))
	})
}
