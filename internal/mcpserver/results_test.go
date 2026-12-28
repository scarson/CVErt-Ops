// ABOUTME: Tests of tool results: the whoami projection, cleaning and cuts, one JSON for the
// ABOUTME: structured and text content, typed error results, their bounds, and the log line.
package mcpserver

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/scarson/cvert-ops/internal/apiclient"
)

// whoamiBody returns a GET /whoami answer for an API key with the given names and expiry.
// expiredCertificate is the client's error for op when the server's TLS certificate has expired.
func expiredCertificate(op apiclient.Operation) error {
	return &apiclient.TransportError{Operation: op, Err: &tls.CertificateVerificationError{
		Err: x509.CertificateInvalidError{Cert: &x509.Certificate{}, Reason: x509.Expired}}}
}

func whoamiBody(orgName, keyName, expiresAt string) string {
	exp := "null"
	if expiresAt != "" {
		exp = fmt.Sprintf("%q", expiresAt)
	}
	return fmt.Sprintf(`{"principal":"api_key","user_id":"0b7ab0c4-2b0e-4a5d-9b7e-2f6b1f3c4d5e",`+
		`"api_key":{"id":"4c1d8f8e-0f3a-4f6c-8e0e-6d5b3a2c1f0e","name":%s,"role":"member","scope":"watch","expires_at":%s},`+
		`"org":{"id":%q,"name":%s,"role":"viewer","tier":"pro","suspended":false,`+
		`"rate_limit":{"scope":"org","requests_per_minute":120,"burst":20}},`+
		`"server":{"version":"v1.2.3"}}`, jsonString(keyName), exp, testOrgID.String(), jsonString(orgName))
}

// jsonString returns s as a JSON string.
func jsonString(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// whoamiCall returns a Call whose client answers GET /whoami with h.
func whoamiCall(t *testing.T, h http.Handler) Call {
	t.Helper()
	return Call{
		Client:    newTestClient(t, handlerTransport(h)),
		Caller:    Caller{OrgID: testOrgID, Role: "viewer", KeyScope: "watch"},
		KeyID:     "4c1d8f8e-0f3a-4f6c-8e0e-6d5b3a2c1f0e",
		RequestID: "req-results-test",
	}
}

// utf16Len counts s in UTF-16 code units, as an agent host counts a result.
func utf16Len(s string) int {
	n := 0
	for _, r := range s {
		if r > 0xFFFF {
			n += 2
		} else {
			n++
		}
	}
	return n
}

func decodeObject(t *testing.T, text string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(text), &m); err != nil {
		t.Fatalf("result text is not a JSON object: %v\n%s", err, text)
	}
	return m
}

// errOnlyContext is a context whose end shows only in Err: its Done channel never closes, so
// nothing that waits on it, context.AfterFunc included, learns of the end.
type errOnlyContext struct {
	context.Context
	mu  sync.Mutex
	err error
}

func (c *errOnlyContext) Done() <-chan struct{} { return nil }

func (c *errOnlyContext) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

func (c *errOnlyContext) end(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.err = err
}

func TestToolResults(t *testing.T) {
	t.Parallel()

	t.Run("whoami projection", func(t *testing.T) {
		t.Parallel()
		c, _ := newTestCatalog(t)
		session := connect(t, c, whoamiCall(t, jsonResponse(http.StatusOK, whoamiBody("Acme", "patch-runner", "2027-01-02T03:04:05Z"))))
		res := callTool(t, session, ToolWhoami)
		if res.IsError {
			t.Fatalf("whoami is an error result: %s", resultText(t, res))
		}
		text := resultText(t, res)
		got := decodeObject(t, text)
		want := map[string]any{
			"org_id":              testOrgID.String(),
			"org_name":            "Acme",
			"org_name_truncated":  false,
			"role":                "viewer",
			"key_scope":           "watch",
			"tier":                "pro",
			"requests_per_minute": float64(120),
			"burst":               float64(20),
			"key_name":            "patch-runner",
			"key_name_truncated":  false,
			"key_expires_at":      "2027-01-02T03:04:05Z",
			"server_version":      "v1.2.3",
			"write_tools_offered": []any{},
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("whoami result =\n%v\nwant\n%v", got, want)
		}
		// The structured content holds the same JSON as the text block.
		structured, err := json.Marshal(res.StructuredContent)
		if err != nil {
			t.Fatalf("marshal structured content: %v", err)
		}
		if !reflect.DeepEqual(decodeObject(t, string(structured)), got) {
			t.Errorf("structured content %s differs from text %s", structured, text)
		}
	})

	t.Run("whoami with no expiry", func(t *testing.T) {
		t.Parallel()
		c, _ := newTestCatalog(t)
		session := connect(t, c, whoamiCall(t, jsonResponse(http.StatusOK, whoamiBody("Acme", "k", ""))))
		got := decodeObject(t, resultText(t, callTool(t, session, ToolWhoami)))
		v, present := got["key_expires_at"]
		if !present || v != nil {
			t.Errorf("key_expires_at = %v (present %v), want null", v, present)
		}
	})

	t.Run("one marshal for structured and text content", func(t *testing.T) {
		t.Parallel()
		res := renderResult(map[string]any{"a": "<&>", "b": []int{1, 2}})
		raw, ok := res.StructuredContent.(json.RawMessage)
		if !ok {
			t.Fatalf("structured content is %T, want json.RawMessage", res.StructuredContent)
		}
		if string(raw) != resultText(t, res) {
			t.Errorf("structured %s and text %s differ", raw, resultText(t, res))
		}
		if res.IsError {
			t.Error("renderResult made an error result")
		}
	})

	t.Run("whoami cleans and cuts free text", func(t *testing.T) {
		t.Parallel()
		c, _ := newTestCatalog(t)
		session := connect(t, c, whoamiCall(t, jsonResponse(http.StatusOK,
			whoamiBody("[Acme](https://evil.example) <b>Corp</b>\u202e", "key\u0007 one", ""))))
		got := decodeObject(t, resultText(t, callTool(t, session, ToolWhoami)))
		if got["org_name"] != "Acme Corp" {
			t.Errorf("org_name = %q, want cleaned to %q", got["org_name"], "Acme Corp")
		}
		if got["key_name"] != "key one" {
			t.Errorf("key_name = %q, want cleaned to %q", got["key_name"], "key one")
		}
	})

	t.Run("whoami worst case fits the budget", func(t *testing.T) {
		t.Parallel()
		// '&' survives cleaning and escapes to six characters; a supplementary-plane
		// character counts two UTF-16 units.
		long := strings.Repeat("&\U0001F600", 10_000)
		c, _ := newTestCatalog(t)
		session := connect(t, c, whoamiCall(t, jsonResponse(http.StatusOK, whoamiBody(long, long, "2027-01-02T03:04:05Z"))))
		text := resultText(t, callTool(t, session, ToolWhoami))
		got := decodeObject(t, text)
		for _, field := range []string{"org_name", "key_name"} {
			s, _ := got[field].(string)
			if n := utf8.RuneCountInString(s); n != 256 {
				t.Errorf("%s has %d characters, want cut to 256", field, n)
			}
			if got[field+"_truncated"] != true {
				t.Errorf("%s_truncated = %v, want true", field, got[field+"_truncated"])
			}
		}
		if n := utf16Len(text); n > ResultBudget {
			t.Errorf("worst-case whoami result is %d characters, over the %d budget", n, ResultBudget)
		}
	})

	t.Run("an API problem is a typed tool error", func(t *testing.T) {
		t.Parallel()
		c, _ := newTestCatalog(t)
		body := `{"type":"urn:cvert:error:rate_limited","title":"Too Many Requests","status":429,"detail":"rate limit exceeded",` +
			`"errors":[{"location":"query.limit","message":"too large"}]}`
		session := connect(t, c, whoamiCall(t, jsonResponse(http.StatusTooManyRequests, body,
			"Retry-After", "7", "X-Request-Id", "req-429")))
		res := callTool(t, session, ToolWhoami)
		if !res.IsError {
			t.Fatalf("a 429 gave a result that is not an error: %s", resultText(t, res))
		}
		got := decodeObject(t, resultText(t, res))
		checks := map[string]any{
			"kind":                "problem",
			"status":              float64(429),
			"type":                "urn:cvert:error:rate_limited",
			"title":               "Too Many Requests",
			"detail":              "rate limit exceeded",
			"retry_after_seconds": float64(7),
			"request_id":          "req-429",
			"operation":           "whoami",
		}
		for k, want := range checks {
			if got[k] != want {
				t.Errorf("%s = %v, want %v", k, got[k], want)
			}
		}
		errs, _ := got["errors"].([]any)
		if len(errs) != 1 {
			t.Fatalf("errors = %v, want one entry", got["errors"])
		}
		entry, _ := errs[0].(map[string]any)
		if entry["location"] != "query.limit" || entry["message"] != "too large" {
			t.Errorf("errors[0] = %v, want location query.limit, message too large", entry)
		}
		structured, err := json.Marshal(res.StructuredContent)
		if err != nil {
			t.Fatalf("marshal structured content: %v", err)
		}
		if !reflect.DeepEqual(decodeObject(t, string(structured)), got) {
			t.Errorf("structured content %s differs from text", structured)
		}
	})

	t.Run("retry_after_seconds absent, and zero when zero", func(t *testing.T) {
		t.Parallel()
		problem := `{"type":"urn:cvert:error:rate_limited","title":"Too Many Requests","status":429,"detail":"x"}`
		for _, tc := range []struct {
			name    string
			headers []string
			want    any
			present bool
		}{
			{"absent", nil, nil, false},
			{"zero", []string{"Retry-After", "0"}, float64(0), true},
			{"not a number", []string{"Retry-After", "soon"}, nil, false},
		} {
			c, _ := newTestCatalog(t)
			session := connect(t, c, whoamiCall(t, jsonResponse(http.StatusTooManyRequests, problem, tc.headers...)))
			got := decodeObject(t, resultText(t, callTool(t, session, ToolWhoami)))
			v, present := got["retry_after_seconds"]
			if present != tc.present || v != tc.want {
				t.Errorf("%s: retry_after_seconds = %v (present %v), want %v (present %v)", tc.name, v, present, tc.want, tc.present)
			}
		}
	})

	t.Run("each wrapper error kind", func(t *testing.T) {
		t.Parallel()
		live := context.Background()
		expired, cancelExpired := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer cancelExpired()
		cancelled, cancel := context.WithCancel(context.Background())
		cancel()
		cases := []struct {
			name string
			ctx  context.Context
			err  error
			kind string
		}{
			{"problem", live, &apiclient.Problem{Operation: apiclient.OpWhoami, Status: 403, Type: "urn:cvert:error:org_suspended"}, "problem"},
			{"transport", live, &apiclient.TransportError{Operation: apiclient.OpWhoami, Err: errors.New("connection reset")}, "transport"},
			{"body too large", live, &apiclient.BodyTooLargeError{Operation: apiclient.OpWhoami, Status: 200, Limit: 16 << 20}, "body_too_large"},
			{"redirect", live, &apiclient.RedirectError{Operation: apiclient.OpWhoami, Status: 302, Location: "https://elsewhere.example"}, "redirect"},
			{"undecodable", live, &apiclient.DecodeError{Operation: apiclient.OpWhoami, Status: 200, Err: errors.New("bad")}, "undecodable"},
			{"input", live, &apiclient.InputError{Operation: apiclient.OpCheckComponents, Field: "items", Reason: "is empty"}, "invalid_input"},
			{"attempt refused", live, &apiclient.AttemptRefusedError{Operation: apiclient.OpWhoami, Err: errors.New("no")}, "attempt_refused"},
			{"bare cancellation", cancelled, context.Canceled, "canceled"},
			{"bare deadline", expired, context.DeadlineExceeded, "deadline_exceeded"},
			{"transport after the call's deadline", expired, &apiclient.TransportError{Operation: apiclient.OpWhoami, Err: context.DeadlineExceeded}, "deadline_exceeded"},
			{"transport after cancellation", cancelled, &apiclient.TransportError{Operation: apiclient.OpWhoami, Err: context.Canceled}, "canceled"},
			// An ended tool call wins over whatever the wrapper returned: the answer is late.
			{"problem after cancellation", cancelled, &apiclient.Problem{Operation: apiclient.OpWhoami, Status: 503}, "canceled"},
			{"problem after the call's deadline", expired, &apiclient.Problem{Operation: apiclient.OpWhoami, Status: 429, Type: "urn:cvert:error:rate_limited"}, "deadline_exceeded"},
			{"undecodable after the call's deadline", expired, &apiclient.DecodeError{Operation: apiclient.OpWhoami, Status: 200, Err: errors.New("empty")}, "deadline_exceeded"},
			{"redirect after cancellation", cancelled, &apiclient.RedirectError{Operation: apiclient.OpWhoami, Status: 302}, "canceled"},
			{"other", live, errors.New("unexpected"), "internal"},
		}
		for _, tc := range cases {
			body := describeError(tc.ctx, tc.err)
			if body.Kind != tc.kind {
				t.Errorf("%s: kind = %q, want %q", tc.name, body.Kind, tc.kind)
			}
			if body.Message == "" {
				t.Errorf("%s: no message", tc.name)
			}
			res := errorResult(body)
			if !res.IsError {
				t.Errorf("%s: result is not an error", tc.name)
			}
		}
		if got := describeError(context.Background(), &apiclient.InputError{Field: "items", Reason: "is empty"}); got.Field != "items" || got.Reason != "is empty" {
			t.Errorf("input error field, reason = %q, %q; want items, is empty", got.Field, got.Reason)
		}
		if got := describeError(expired, context.DeadlineExceeded); !strings.Contains(got.Message, "busy") || !strings.Contains(got.Message, "retry") {
			t.Errorf("deadline message = %q, want it to say the server is busy and to retry", got.Message)
		}
		got := describeError(live, expiredCertificate(apiclient.OpWhoami)).Message
		for _, phrase := range []string{"was not sent", "the server's TLS certificate has expired", "Retrying does not help until"} {
			if !strings.Contains(got, phrase) {
				t.Errorf("certificate failure's message = %q, want %q in it", got, phrase)
			}
		}
	})

	t.Run("deadline of the tool call", func(t *testing.T) {
		t.Parallel()
		c, _ := newTestCatalog(t)
		c.callTimeout = 20 * time.Millisecond
		blocked := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
		session := connect(t, c, whoamiCall(t, blocked))
		got := decodeObject(t, resultText(t, callTool(t, session, ToolWhoami)))
		if got["kind"] != "deadline_exceeded" {
			t.Errorf("kind = %v, want deadline_exceeded", got["kind"])
		}
	})

	t.Run("a call that ended while its body ran", func(t *testing.T) {
		t.Parallel()
		success := func(context.Context, *apiclient.Execution) (*mcp.CallToolResult, outcome) {
			return renderResult(map[string]int{"answer": 42}), outcomeOK
		}
		logOutcome := func(t *testing.T, logs *logBuffer) string {
			t.Helper()
			var line map[string]any
			if err := json.Unmarshal([]byte(strings.TrimSpace(logs.String())), &line); err != nil {
				t.Fatalf("log is not one JSON line: %v\n%s", err, logs.String())
			}
			outcome, _ := line["outcome"].(string)
			return outcome
		}
		call := Call{KeyID: "key-1", RequestID: "req-1"}

		t.Run("a success after the deadline", func(t *testing.T) {
			t.Parallel()
			c, logs := newTestCatalog(t)
			// The clock reads past the call's deadline when the body returns.
			c.now = func() time.Time { return time.Now().Add(2 * c.callTimeout) }
			res := c.run(context.Background(), "probe", call, success)
			if got := decodeObject(t, resultText(t, res)); !res.IsError || got["kind"] != "deadline_exceeded" {
				t.Errorf("result %v (error %v), want the deadline_exceeded error result", got, res.IsError)
			}
			if got := logOutcome(t, logs); got != "deadline_exceeded" {
				t.Errorf("log outcome %q, want deadline_exceeded", got)
			}
		})
		t.Run("a success after cancellation", func(t *testing.T) {
			t.Parallel()
			c, logs := newTestCatalog(t)
			parent, cancel := context.WithCancel(context.Background())
			defer cancel()
			res := c.run(parent, "probe", call, func(ctx context.Context, exec *apiclient.Execution) (*mcp.CallToolResult, outcome) {
				cancel() // cancels the call's context before this body returns
				return success(ctx, exec)
			})
			if got := decodeObject(t, resultText(t, res)); !res.IsError || got["kind"] != "canceled" {
				t.Errorf("result %v (error %v), want the canceled error result", got, res.IsError)
			}
			if got := logOutcome(t, logs); got != "canceled" {
				t.Errorf("log outcome %q, want canceled", got)
			}
		})
		t.Run("a partial error result after the deadline is kept", func(t *testing.T) {
			t.Parallel()
			c, logs := newTestCatalog(t)
			c.now = func() time.Time { return time.Now().Add(2 * c.callTimeout) }
			partial := errorResult(errorBody{Kind: kindDeadlineExceeded, Message: "two of three items answered"})
			res := c.run(context.Background(), "probe", call, func(context.Context, *apiclient.Execution) (*mcp.CallToolResult, outcome) {
				return partial, outcome{kind: kindDeadlineExceeded}
			})
			if res != partial {
				t.Errorf("result %s, want the body's partial error result kept", resultText(t, res))
			}
			if got := logOutcome(t, logs); got != "deadline_exceeded" {
				t.Errorf("log outcome %q, want deadline_exceeded", got)
			}
		})
		t.Run("a success after the outer request ended, before the call's context saw it", func(t *testing.T) {
			t.Parallel()
			c, logs := newTestCatalog(t)
			// The disconnect reaches the call's context only asynchronously; this one never
			// does, so only a synchronous check sees it.
			gone := &errOnlyContext{Context: context.Background()}
			disconnected := call
			disconnected.Disconnect = gone
			res := c.run(context.Background(), "probe", disconnected, func(ctx context.Context, exec *apiclient.Execution) (*mcp.CallToolResult, outcome) {
				gone.end(context.Canceled)
				return success(ctx, exec)
			})
			if got := decodeObject(t, resultText(t, res)); !res.IsError || got["kind"] != "canceled" {
				t.Errorf("result %v (error %v), want the canceled error result", got, res.IsError)
			}
			if got := logOutcome(t, logs); got != "canceled" {
				t.Errorf("log outcome %q, want canceled", got)
			}
			// A partial error result is still kept.
			c2, _ := newTestCatalog(t)
			gone2 := &errOnlyContext{Context: context.Background()}
			disconnected.Disconnect = gone2
			partial := errorResult(errorBody{Kind: kindCanceled, Message: "one item answered"})
			if res := c2.run(context.Background(), "probe", disconnected, func(context.Context, *apiclient.Execution) (*mcp.CallToolResult, outcome) {
				gone2.end(context.Canceled)
				return partial, outcome{kind: kindCanceled}
			}); res != partial {
				t.Errorf("result %s, want the partial error result kept", resultText(t, res))
			}
		})
		t.Run("a success within the deadline is kept", func(t *testing.T) {
			t.Parallel()
			c, logs := newTestCatalog(t)
			res := c.run(context.Background(), "probe", call, success)
			if got := decodeObject(t, resultText(t, res)); res.IsError || got["answer"] != float64(42) {
				t.Errorf("result %v (error %v), want the success", got, res.IsError)
			}
			if got := logOutcome(t, logs); got != "ok" {
				t.Errorf("log outcome %q, want ok", got)
			}
		})
	})

	t.Run("a request refused by the transport's clock at the deadline is deadline_exceeded", func(t *testing.T) {
		t.Parallel()
		c, _ := newTestCatalog(t)
		// Both clocks read the call's deadline and neither timer has fired: the transport
		// refuses as the in-process transport does when its clock reaches the deadline.
		c.now = func() time.Time { return time.Now().Add(2 * c.callTimeout) }
		call := whoamiCall(t, nil)
		call.Client = newTestClient(t, roundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, context.DeadlineExceeded
		}))
		session := connect(t, c, call)
		if got := decodeObject(t, resultText(t, callTool(t, session, ToolWhoami))); got["kind"] != "deadline_exceeded" {
			t.Errorf("kind = %v, want deadline_exceeded (result %v)", got["kind"], got)
		}
	})

	t.Run("a disconnected outer request stops the call before it sends", func(t *testing.T) {
		t.Parallel()
		c, _ := newTestCatalog(t)
		sent := false
		call := whoamiCall(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			sent = true
			w.WriteHeader(http.StatusOK)
		}))
		gone, cancel := context.WithCancel(context.Background())
		cancel()
		call.Disconnect = gone
		session := connect(t, c, call)
		got := decodeObject(t, resultText(t, callTool(t, session, ToolWhoami)))
		if got["kind"] != "canceled" {
			t.Errorf("kind = %v, want canceled", got["kind"])
		}
		if sent {
			t.Error("the API request was sent after the outer request had gone")
		}
	})

	t.Run("a disconnect during the call cancels it", func(t *testing.T) {
		t.Parallel()
		c, _ := newTestCatalog(t)
		gone, cancel := context.WithCancel(context.Background())
		defer cancel()
		started := make(chan struct{})
		call := whoamiCall(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			close(started)
			<-r.Context().Done()
		}))
		call.Disconnect = gone
		go func() {
			<-started
			cancel()
		}()
		session := connect(t, c, call)
		got := decodeObject(t, resultText(t, callTool(t, session, ToolWhoami)))
		if got["kind"] != "canceled" {
			t.Errorf("kind = %v, want canceled", got["kind"])
		}
	})

	t.Run("no key, raw body or header in an error result or the log", func(t *testing.T) {
		t.Parallel()
		c, logs := newTestCatalog(t)
		body := fmt.Sprintf(`{"type":"urn:cvert:error:key_scope","title":"Forbidden","status":403,`+
			`"detail":"key %s refused","errors":[{"location":"header.Authorization","message":"Bearer %s"}],"marker":"RAW-BODY-MARKER"}`, testKey, testKey)
		session := connect(t, c, whoamiCall(t, jsonResponse(http.StatusForbidden, body, "X-Secret-Header", "HEADER-MARKER")))
		for tool, args := range map[string]map[string]any{
			ToolWhoami: nil, ToolListAlertEvents: nil, ToolListWatchlists: nil,
			ToolListWatchlistItems: {"watchlist_id": "1a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d"},
		} {
			res := callToolArgs(t, session, tool, args)
			text := resultText(t, res)
			if !res.IsError {
				t.Errorf("%s: the refusal was not an error result: %s", tool, text)
			}
			for _, secret := range []string{testKey, strings.TrimPrefix(testKey, "cvo_"), "RAW-BODY-MARKER", "HEADER-MARKER"} {
				if strings.Contains(text, secret) {
					t.Errorf("%s: tool result holds %q:\n%s", tool, secret, text)
				}
			}
		}
		for _, secret := range []string{testKey, strings.TrimPrefix(testKey, "cvo_"), "RAW-BODY-MARKER", "HEADER-MARKER"} {
			if strings.Contains(logs.String(), secret) {
				t.Errorf("log holds %q:\n%s", secret, logs.String())
			}
		}
		if n := strings.Count(logs.String(), `"msg":"mcp tool call"`); n != 4 {
			t.Errorf("log has %d tool call lines, want 4:\n%s", n, logs.String())
		}
	})

	t.Run("a problem type is kept whole, or omitted", func(t *testing.T) {
		t.Parallel()
		within := "urn:cvert:error:" + strings.Repeat("a", MaxProblemTypeChars-len("urn:cvert:error:"))
		over := within + "b"
		for _, tc := range []struct {
			name, typ string
			omitted   bool
		}{{"at the bound", within, false}, {"past the bound", over, true}} {
			got := decodeObject(t, resultText(t, errorResult(describeError(context.Background(),
				&apiclient.Problem{Operation: apiclient.OpWhoami, Status: 400, Type: tc.typ}))))
			if tc.omitted {
				if _, present := got["type"]; present || got["type_omitted"] != true {
					t.Errorf("%s: type %v, type_omitted %v; want no type and type_omitted true", tc.name, got["type"], got["type_omitted"])
				}
				continue
			}
			if got["type"] != tc.typ || got["type_omitted"] != nil {
				t.Errorf("%s: type %v, type_omitted %v; want the whole type and no flag", tc.name, got["type"], got["type_omitted"])
			}
		}
		for _, typ := range apiclient.ProblemTypes() {
			if len(typ) > MaxProblemTypeChars {
				t.Errorf("the client recovers on %q, longer than the %d characters an error result keeps", typ, MaxProblemTypeChars)
			}
		}
	})

	t.Run("error results are bounded", func(t *testing.T) {
		t.Parallel()
		// Every free-text field at its worst: characters that escape to six, far past
		// each field's cut, and more error entries than are kept.
		worst := strings.Repeat("&", 20_000)
		var entries []string
		for range 50 {
			entries = append(entries, fmt.Sprintf(`{"location":%q,"message":%q}`, worst, worst))
		}
		body := fmt.Sprintf(`{"type":"urn:cvert:error:candidate_limit_exceeded","title":%q,"status":422,"detail":%q,"errors":[%s]}`,
			worst, worst, strings.Join(entries, ","))
		c, _ := newTestCatalog(t)
		session := connect(t, c, whoamiCall(t, jsonResponse(http.StatusUnprocessableEntity, body,
			"Retry-After", "3", "X-Request-Id", strings.Repeat("r", 5000))))
		text := resultText(t, callTool(t, session, ToolWhoami))
		if n := utf16Len(text); n > MaxErrorChars {
			t.Errorf("worst-case error result is %d characters, over %d:\n%.300s", n, MaxErrorChars, text)
		}
		got := decodeObject(t, text)
		// What a caller recovers with is never cut.
		if got["kind"] != "problem" || got["status"] != float64(422) ||
			got["type"] != "urn:cvert:error:candidate_limit_exceeded" || got["retry_after_seconds"] != float64(3) {
			t.Errorf("kind, status, type, retry_after_seconds = %v, %v, %v, %v; want problem, 422, the type, 3",
				got["kind"], got["status"], got["type"], got["retry_after_seconds"])
		}
		for _, flag := range []string{"detail_truncated", "request_id_truncated", "title_truncated"} {
			if got[flag] != true {
				t.Errorf("%s = %v, want true", flag, got[flag])
			}
		}
		if rid, _ := got["request_id"].(string); len(rid) != 128 {
			t.Errorf("request_id has %d characters, want 128", len(rid))
		}
		errs, _ := got["errors"].([]any)
		omitted, _ := got["errors_omitted"].(float64)
		if len(errs) == 0 || len(errs) > 10 {
			t.Errorf("errors has %d entries, want between 1 and 10", len(errs))
		}
		if int(omitted)+len(errs) != 50 {
			t.Errorf("errors kept %d + errors_omitted %v = %d, want 50", len(errs), omitted, int(omitted)+len(errs))
		}
		for i, e := range errs {
			entry, _ := e.(map[string]any)
			if entry["location_truncated"] != true || entry["message_truncated"] != true {
				t.Errorf("errors[%d] cut flags = %v, %v; want true, true", i, entry["location_truncated"], entry["message_truncated"])
			}
		}
	})

	t.Run("an over-budget result becomes a typed error", func(t *testing.T) {
		t.Parallel()
		res := renderResult(map[string]string{"x": strings.Repeat("a", ResultBudget)})
		if !res.IsError {
			t.Fatal("a result over the budget was returned as it was")
		}
		got := decodeObject(t, resultText(t, res))
		if got["kind"] != "result_too_large" {
			t.Errorf("kind = %v, want result_too_large", got["kind"])
		}
	})

	t.Run("search, advisory and fix-status results", func(t *testing.T) {
		t.Parallel()
		testDataResults(t)
	})

	t.Run("check_components results", func(t *testing.T) {
		t.Parallel()
		testCheckResults(t)
	})

	t.Run("alert event and watchlist results", func(t *testing.T) {
		t.Parallel()
		testListResults(t)
	})

	t.Run("one log line per call", func(t *testing.T) {
		t.Parallel()
		c, logs := newTestCatalog(t)
		session := connect(t, c, whoamiCall(t, jsonResponse(http.StatusOK, whoamiBody("Acme", "k", ""))))
		callTool(t, session, ToolWhoami)
		lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
		if len(lines) != 1 {
			t.Fatalf("log has %d lines, want 1:\n%s", len(lines), logs.String())
		}
		var line map[string]any
		if err := json.Unmarshal([]byte(lines[0]), &line); err != nil {
			t.Fatalf("log line is not JSON: %v\n%s", err, lines[0])
		}
		want := map[string]any{
			"tool":       ToolWhoami,
			"key_id":     "4c1d8f8e-0f3a-4f6c-8e0e-6d5b3a2c1f0e",
			"request_id": "req-results-test",
			"outcome":    "ok",
		}
		for k, v := range want {
			if line[k] != v {
				t.Errorf("log %s = %v, want %v", k, line[k], v)
			}
		}
		if _, ok := line["duration_ms"].(float64); !ok {
			t.Errorf("log has no duration_ms: %v", line)
		}
		for _, k := range []string{"arguments", "args", "params", "header", "authorization"} {
			if _, ok := line[k]; ok {
				t.Errorf("log carries %s: %v", k, line)
			}
		}
	})
}
