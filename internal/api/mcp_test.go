// ABOUTME: Database-free tests of the MCP endpoint: registration, the Origin and cookie guards, the
// ABOUTME: classification and cost of each message, the SDK facts relied on, and the proxy Host case.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/jsonschema-go/jsonschema"
	"github.com/google/uuid"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/scarson/cvert-ops/internal/apiclient"
	"github.com/scarson/cvert-ops/internal/mcpserver"
)

// mcpWatchToolNames is every tool the endpoint offers a watch-scope key, as the SDK lists them:
// by name.
var mcpWatchToolNames = []string{
	mcpserver.ToolCheckComponents, mcpserver.ToolGetAdvisory, mcpserver.ToolGetFixStatus,
	mcpserver.ToolListAlertEvents, mcpserver.ToolListWatchlistItems, mcpserver.ToolListWatchlists,
	mcpserver.ToolSearchAdvisories, mcpserver.ToolWhoami,
}

// mcpFullToolNames is every tool the endpoint offers a full-scope key in the default
// deployment: the watch-scope tools and the three rule tools, by name.
var mcpFullToolNames = []string{
	mcpserver.ToolCheckComponents, mcpserver.ToolDryRunRule, mcpserver.ToolGetAdvisory, mcpserver.ToolGetFixStatus,
	mcpserver.ToolListAlertEvents, mcpserver.ToolListRules, mcpserver.ToolListWatchlistItems, mcpserver.ToolListWatchlists,
	mcpserver.ToolSearchAdvisories, mcpserver.ToolValidateRule, mcpserver.ToolWhoami,
}

// TestProblemTypesMatchClient fails when a server constant that the client wrapper copied is
// renamed or changed: the wrapper cannot import internal/api, so only this test compares them.
func TestProblemTypesMatchClient(t *testing.T) {
	t.Parallel()
	server := map[string]string{
		apiclient.ProblemTypeRateLimited:         problemTypeRateLimited,
		apiclient.ProblemTypeCheckBusy:           problemTypeCheckBusy,
		apiclient.ProblemTypeCheckTimeLimit:      problemTypeCheckTimeLimit,
		apiclient.ProblemTypeCandidateLimit:      problemTypeCandidateLimit,
		apiclient.ProblemTypeDryRunBusy:          problemTypeDryRunBusy,
		apiclient.ProblemTypeDryRunTimeLimit:     problemTypeDryRunTimeLimit,
		apiclient.ProblemTypeOrgSuspended:        problemTypeOrgSuspended,
		apiclient.ProblemTypeKeyScope:            problemTypeKeyScope,
		apiclient.ProblemTypeInvalidCursor:       problemTypeInvalidCursor,
		apiclient.ProblemTypeWatchlistItemExists: problemTypeWatchlistItemExists,
	}
	for copied, declared := range server {
		if copied != declared {
			t.Errorf("the client's copy %q differs from the server's constant %q", copied, declared)
		}
	}
	for _, typ := range apiclient.ProblemTypes() {
		if _, ok := server[typ]; !ok {
			t.Errorf("the client recovers on %q, which this test does not compare with a server constant", typ)
		}
	}
	if len(apiclient.ProblemTypes()) != len(server) {
		t.Errorf("the client lists %d problem types, this test compares %d", len(apiclient.ProblemTypes()), len(server))
	}
	// An MCP error result keeps a problem type whole only within its bound, so every type a
	// caller recovers by must fit in it.
	for _, typ := range append(apiclient.ProblemTypes(), problemTypeMCPIdentityUnavailable, problemTypeMCPIdentityLookupFailed) {
		if len(typ) > mcpserver.MaxProblemTypeChars {
			t.Errorf("problem type %q is longer than the %d characters an MCP error result keeps", typ, mcpserver.MaxProblemTypeChars)
		}
	}
}

// mcpAccept is the Accept header the SDK requires even in JSON response mode.
const mcpAccept = "application/json, text/event-stream"

// mcpProtocolFixture is a database-free server with the endpoint enabled or not, its handler,
// an endpoint whose dispatch helpers are called with an identity already resolved, and a
// frozen org rate limiter clock.
type mcpProtocolFixture struct {
	srv     *Server
	handler http.Handler
	ep      *mcpEndpoint
	id      *apiKeyIdentity
	frozen  time.Time
}

func newMCPProtocolFixture(t *testing.T, enabled bool) *mcpProtocolFixture {
	t.Helper()
	srv := newDBFreeTestServer(t)
	srv.cfg.MCPEnabled = enabled
	frozen := time.Now()
	srv.orgRL.Stop()
	srv.orgRL = newOrgRateLimiter(func() time.Time { return frozen }, time.Hour)
	handler := srv.Handler()
	ep := newMCPEndpoint(srv, srv.rootRouter, srv.rootRouter, nil)
	orgID := uuid.New()
	id := &apiKeyIdentity{
		UserID: uuid.New(), KeyID: uuid.New(), OrgID: orgID,
		KeyRole: "member", KeyScope: "full", MemberRole: "admin", Role: RoleMember,
		Org: callerOrg{ID: orgID.String(), Name: "Protocol Org", Role: "member", Tier: "free",
			RateLimit: callerRateLimit{Scope: "org", RequestsPerMinute: 60, Burst: 10}},
	}
	return &mcpProtocolFixture{srv: srv, handler: handler, ep: ep, id: id, frozen: frozen}
}

// tokens returns the tokens left in the identity's org bucket at the frozen time; a bucket
// not yet used is full.
func (f *mcpProtocolFixture) tokens() float64 {
	return orgTokens(f.srv, f.id.OrgID, f.frozen, f.id.Org.RateLimit.Burst)
}

// orgTokens returns the tokens left in orgID's bucket at now; burst for one not yet used.
func orgTokens(srv *Server, orgID uuid.UUID, now time.Time, burst int) float64 {
	srv.orgRL.mu.Lock()
	defer srv.orgRL.mu.Unlock()
	e, ok := srv.orgRL.entries[orgID]
	if !ok {
		return float64(burst)
	}
	return e.limiter.TokensAt(now)
}

// identified sends body through the endpoint's accounting and dispatch with the fixture's
// identity, as an authenticated request would reach it, and returns the response.
func (f *mcpProtocolFixture) identified(t *testing.T, body, protocolVersion string, headers ...string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/mcp", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", mcpAccept)
	r.Header.Set("Authorization", "Bearer "+mcpTestKey)
	if protocolVersion != "" {
		r.Header.Set(mcpProtocolVersionHeader, protocolVersion)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	f.ep.serveIdentified(w, r, f.id, mcpTestKey)
	return w
}

// routed sends a request through the server's whole handler.
func (f *mcpProtocolFixture) routed(t *testing.T, method, target string, edit func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), method, target, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", mcpAccept)
	if edit != nil {
		edit(r)
	}
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	return w
}

func problemDetail(t *testing.T, body []byte) (typ, detail string) {
	t.Helper()
	var p struct {
		Type   string `json:"type"`
		Detail string `json:"detail"`
	}
	if err := json.Unmarshal(body, &p); err != nil {
		t.Fatalf("not a problem body: %v\n%s", err, body)
	}
	return p.Type, p.Detail
}

const (
	originRefusal = "requests with an Origin header are not accepted on this endpoint"
	cookieRefusal = "this endpoint accepts API keys only"
)

func TestMCPProtocol(t *testing.T) {
	t.Parallel()

	t.Run("registration", func(t *testing.T) {
		t.Parallel()
		off := newMCPProtocolFixture(t, false)
		if w := off.routed(t, http.MethodPost, "/api/v1/mcp", nil); w.Code != http.StatusNotFound {
			t.Errorf("disabled: POST status %d, want 404", w.Code)
		}
		if w := off.routed(t, http.MethodPost, "/api/v1/mcp", func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }); w.Code != http.StatusNotFound {
			t.Errorf("disabled: POST with Origin status %d, want 404 (the guard does not act)", w.Code)
		}
		on := newMCPProtocolFixture(t, true)
		w := on.routed(t, http.MethodPost, "/api/v1/mcp", nil)
		if w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") != "Bearer" {
			t.Errorf("enabled, no key: status %d, WWW-Authenticate %q; want 401 and Bearer", w.Code, w.Header().Get("WWW-Authenticate"))
		}
		cookieOnly := on.routed(t, http.MethodPost, "/api/v1/mcp", func(r *http.Request) {
			r.Header.Set("Authorization", "Basic dXNlcjpwYXNz")
		})
		if cookieOnly.Code != http.StatusUnauthorized || cookieOnly.Header().Get("WWW-Authenticate") != "Bearer" {
			t.Errorf("enabled, another scheme: status %d, WWW-Authenticate %q; want 401 and Bearer", cookieOnly.Code, cookieOnly.Header().Get("WWW-Authenticate"))
		}
		for _, method := range []string{http.MethodGet, http.MethodDelete} {
			if w := on.routed(t, method, "/api/v1/mcp", nil); w.Code != http.StatusMethodNotAllowed {
				t.Errorf("enabled: %s status %d, want 405", method, w.Code)
			}
		}
		for _, f := range []*mcpProtocolFixture{off, on} {
			for _, target := range []string{"/api/v1/mcp?api_key=" + mcpTestKey, "/api/v1/mcp?a=%zz"} {
				if w := f.routed(t, http.MethodPost, target, nil); w.Code != http.StatusBadRequest {
					t.Errorf("enabled %v: POST %s status %d, want 400 from the query refusals", f.srv.cfg.MCPEnabled, target, w.Code)
				}
			}
		}
	})

	t.Run("Origin and cookie guards", func(t *testing.T) {
		t.Parallel()
		f := newMCPProtocolFixture(t, true)
		cases := []struct {
			name   string
			edit   func(*http.Request)
			detail string
		}{
			{"an Origin header", func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }, originRefusal},
			{"an empty Origin header", func(r *http.Request) { r.Header["Origin"] = []string{""} }, originRefusal},
			{"an Origin header beside a key", func(r *http.Request) {
				r.Header.Set("Origin", "null")
				r.Header.Set("Authorization", "Bearer "+mcpTestKey)
			}, originRefusal},
			{"a session cookie beside a key", func(r *http.Request) {
				r.AddCookie(requestCookie("access_token", "session"))
				r.Header.Set("Authorization", "Bearer "+mcpTestKey)
			}, cookieRefusal},
			// Without X-Requested-By, csrfProtect would refuse this; the guard answers first.
			{"a session cookie alone", func(r *http.Request) { r.AddCookie(requestCookie("access_token", "session")) }, cookieRefusal},
			{"both: the Origin is named", func(r *http.Request) {
				r.Header.Set("Origin", "https://evil.example")
				r.AddCookie(requestCookie("access_token", "session"))
			}, originRefusal},
		}
		for _, tc := range cases {
			w := f.routed(t, http.MethodPost, "/api/v1/mcp", tc.edit)
			if w.Code != http.StatusForbidden {
				t.Errorf("%s: status %d, want 403", tc.name, w.Code)
				continue
			}
			if _, detail := problemDetail(t, w.Body.Bytes()); !strings.Contains(detail, tc.detail) {
				t.Errorf("%s: detail %q, want it to contain %q", tc.name, detail, tc.detail)
			}
		}
	})

	t.Run("other routes pass the guard untouched", func(t *testing.T) {
		t.Parallel()
		f := newMCPProtocolFixture(t, true)
		// A cookie-authenticated POST elsewhere still gets the CSRF check.
		w := f.routed(t, http.MethodPost, "/api/v1/auth/logout", func(r *http.Request) {
			r.AddCookie(requestCookie("access_token", "session"))
		})
		if _, detail := problemDetail(t, w.Body.Bytes()); w.Code != http.StatusForbidden || !strings.Contains(detail, "CSRF") {
			t.Errorf("POST /auth/logout with a cookie: status %d detail %q, want the CSRF 403", w.Code, detail)
		}
		// An Origin elsewhere is not refused.
		w = f.routed(t, http.MethodGet, "/api/v1/agents.md", func(r *http.Request) { r.Header.Set("Origin", "https://site.example") })
		if w.Code != http.StatusOK {
			t.Errorf("GET /agents.md with an Origin: status %d, want 200", w.Code)
		}
	})

	t.Run("classification", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			body string
			want mcpMessageClass
		}{
			{`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"whoami"}}`, mcpToolCall},
			{`{"jsonrpc":"2.0","id":"a","method":"tools/list"}`, mcpOtherMessage},
			{`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`, mcpOtherMessage},
			{`{"jsonrpc":"2.0","id":1,"method":"server/discover"}`, mcpOtherMessage},
			{`{"jsonrpc":"2.0","id":1,"method":"ping"}`, mcpOtherMessage},
			{`{"jsonrpc":"2.0","method":"notifications/initialized"}`, mcpOtherMessage},
			{`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"whoami"}}`, mcpToolCallNotification},
			{`[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"whoami"}}]`, mcpBatch},
			{" \n\t[]", mcpBatch},
			{`{"jsonrpc":"2.0","id":1,"result":{}}`, mcpResponse},
			{`{"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":"x"}}`, mcpResponse},
			{`{"jsonrpc":"2.0","id":1,"method":"subscriptions/listen","params":{}}`, mcpSubscriptionsListen},
			{`{"jsonrpc":"2.0","method":"subscriptions/listen"}`, mcpSubscriptionsListen},
			{`{"jsonrpc":"1.0","id":1,"method":"ping"}`, mcpNotAMessage},
			{`{"jsonrpc":"2.0"}`, mcpNotAMessage},
			{`null`, mcpNotAMessage},
			{`"tools/call"`, mcpNotAMessage},
			{`not json`, mcpNotAMessage},
			{``, mcpNotAMessage},
		}
		for _, tc := range cases {
			if got, _ := classifyMCPMessage([]byte(tc.body)); got != tc.want {
				t.Errorf("classify %q = %d, want %d", tc.body, got, tc.want)
			}
		}
	})

	const (
		unknownToolCall      = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"no_such_tool"}}`
		refusedArgumentsCall = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_advisory","arguments":{"id":7}}}`
	)

	t.Run("a call that sends no API request is refused when the bucket is empty", func(t *testing.T) {
		t.Parallel()
		f := newMCPProtocolFixture(t, true)
		for range f.id.Org.RateLimit.Burst {
			if w := f.identified(t, unknownToolCall, mcpLegacyProtocol); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "unknown tool") {
				t.Fatalf("a call with tokens left: status %d, body %s", w.Code, w.Body.String())
			}
		}
		for name, body := range map[string]string{
			"unknown tool":      unknownToolCall,
			"refused arguments": refusedArgumentsCall,
			"not strict JSON":   `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"whoami","name":"whoami"}}`,
		} {
			w := f.identified(t, body, mcpLegacyProtocol)
			if typ, _ := problemDetail(t, w.Body.Bytes()); w.Code != http.StatusTooManyRequests || typ != problemTypeRateLimited {
				t.Errorf("%s: status %d, problem type %q, want 429 %s", name, w.Code, typ, problemTypeRateLimited)
			}
			if got := w.Header().Get("Retry-After"); got != "1" {
				t.Errorf("%s: Retry-After %q, want 1", name, got)
			}
			if got := w.Header().Get("Content-Type"); got != "application/problem+json" {
				t.Errorf("%s: Content-Type %q, want a problem", name, got)
			}
		}
	})

	t.Run("a call whose caller has left spends its token", func(t *testing.T) {
		t.Parallel()
		f := newMCPProtocolFixture(t, true)
		// An SDK handler that returns without an answer, as the SDK does for a request that ended.
		f.ep.sdk = http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
		before := f.tokens()
		f.identified(t, unknownToolCall, mcpLegacyProtocol)
		if spent := before - f.tokens(); spent != 1 {
			t.Errorf("spent %v tokens, want 1", spent)
		}
	})

	t.Run("cost and answer of each message", func(t *testing.T) {
		t.Parallel()
		const legacy = "2025-11-25"
		cases := []struct {
			name, body string
			cost       float64
			status     int
		}{
			// A tools/call that sends no API request, whatever stopped it.
			{"a call of an unknown tool", unknownToolCall, 1, http.StatusOK},
			{"a call with refused arguments", refusedArgumentsCall, 1, http.StatusOK},
			{"a call whose arguments hold the key", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_advisory","arguments":{"id":"` + mcpTestKey + `"}}}`, 1, http.StatusOK},
			{"a call that is not strict JSON", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"whoami","name":"whoami"}}`, 1, http.StatusBadRequest},
			{"a call with an Accept without text/event-stream", unknownToolCall, 1, http.StatusBadRequest},
			{"tools/list", `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, 1, http.StatusOK},
			{"initialize", `{"jsonrpc":"2.0","id":3,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}`, 1, http.StatusOK},
			{"ping", `{"jsonrpc":"2.0","id":4,"method":"ping"}`, 1, http.StatusOK},
			{"an accepted notification", `{"jsonrpc":"2.0","method":"notifications/initialized"}`, 1, http.StatusAccepted},
			{"a tools/call notification", `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"whoami"}}`, 1, http.StatusBadRequest},
			{"a batch", `[{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"whoami"}},{"jsonrpc":"2.0","id":6,"method":"ping"}]`, 1, http.StatusBadRequest},
			{"a response", `{"jsonrpc":"2.0","id":7,"result":{}}`, 1, http.StatusBadRequest},
			{"not a JSON-RPC message", `{"hello":"world"}`, 1, http.StatusBadRequest},
			{"subscriptions/listen", `{"jsonrpc":"2.0","id":8,"method":"subscriptions/listen","params":{}}`, 1, http.StatusBadRequest},
			// The SDK's own refusals come after the charge.
			{"a wrong Content-Type", `{"jsonrpc":"2.0","id":9,"method":"ping"}`, 1, http.StatusUnsupportedMediaType},
			{"an Accept without text/event-stream", `{"jsonrpc":"2.0","id":10,"method":"ping"}`, 1, http.StatusBadRequest},
			{"an unsupported protocol version", `{"jsonrpc":"2.0","id":11,"method":"ping"}`, 1, http.StatusBadRequest},
			{"a current-revision call without its _meta", `{"jsonrpc":"2.0","id":12,"method":"tools/list"}`, 1, http.StatusBadRequest},
		}
		for _, tc := range cases {
			f := newMCPProtocolFixture(t, true)
			version := legacy
			var headers []string
			switch tc.name {
			case "a wrong Content-Type":
				headers = []string{"Content-Type", "text/plain"}
			case "an Accept without text/event-stream", "a call with an Accept without text/event-stream":
				headers = []string{"Accept", "application/json"}
			case "an unsupported protocol version":
				version = "2024-01-01"
			case "a current-revision call without its _meta":
				version = mcpStatelessProtocol
			}
			before := f.tokens()
			w := f.identified(t, tc.body, version, headers...)
			if spent := before - f.tokens(); spent != tc.cost {
				t.Errorf("%s: spent %v tokens, want %v", tc.name, spent, tc.cost)
			}
			if w.Code != tc.status {
				t.Errorf("%s: status %d, want %d (body %s)", tc.name, w.Code, tc.status, w.Body.String())
			}
		}
	})

	t.Run("an empty bucket refuses with 429 before any other answer", func(t *testing.T) {
		t.Parallel()
		f := newMCPProtocolFixture(t, true)
		for range f.id.Org.RateLimit.Burst {
			f.identified(t, `{"jsonrpc":"2.0","id":1,"method":"ping"}`, "2025-11-25")
		}
		for _, body := range []string{
			`{"jsonrpc":"2.0","id":1,"method":"subscriptions/listen","params":{}}`,
			`[{"jsonrpc":"2.0","id":1,"method":"ping"}]`,
			`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		} {
			w := f.identified(t, body, mcpStatelessProtocol)
			if typ, _ := problemDetail(t, w.Body.Bytes()); w.Code != http.StatusTooManyRequests || typ != problemTypeRateLimited || w.Header().Get("Retry-After") == "" {
				t.Errorf("%s: status %d type %q Retry-After %q; want 429 rate_limited with Retry-After", body, w.Code, typ, w.Header().Get("Retry-After"))
			}
		}
		// A tool call spends nothing before its API request, which has its own limit.
		var inner atomic.Int32
		f.ep.dispatch = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			inner.Add(1)
			writeProblem(w, http.StatusNotFound, "not found")
		})
		w := f.identified(t, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_advisory","arguments":{"id":"CVE-2026-0001"}}}`, "2025-11-25")
		if w.Code != http.StatusOK || inner.Load() != 1 {
			t.Errorf("tools/call with an empty bucket: status %d after %d API requests, want the tool's 200 answer after 1", w.Code, inner.Load())
		}
	})

	t.Run("subscriptions/listen is refused as the SDK refuses an unknown method", func(t *testing.T) {
		t.Parallel()
		type answer struct {
			status      int
			contentType string
			code        int
			id          json.RawMessage
			hasID       bool
		}
		read := func(w *httptest.ResponseRecorder) answer {
			a := answer{status: w.Code, contentType: strings.Split(w.Header().Get("Content-Type"), ";")[0]}
			var resp struct {
				ID    *json.RawMessage `json:"id"`
				Error *struct {
					Code int `json:"code"`
				} `json:"error"`
			}
			if json.Unmarshal(w.Body.Bytes(), &resp) == nil {
				if resp.ID != nil {
					a.id, a.hasID = *resp.ID, true
				}
				if resp.Error != nil {
					a.code = resp.Error.Code
				}
			}
			return a
		}
		cases := []struct {
			name, version, idJSON string
			wantStatus            int
		}{
			{"a call under the current revision, string ID", mcpStatelessProtocol, `"abc"`, http.StatusNotFound},
			{"a call under the current revision, number ID", mcpStatelessProtocol, `7`, http.StatusNotFound},
			{"a call under 2025-11-25", "2025-11-25", `8`, http.StatusBadRequest},
			{"a notification under the current revision", mcpStatelessProtocol, ``, http.StatusBadRequest},
			{"a notification under 2025-11-25", "2025-11-25", ``, http.StatusBadRequest},
		}
		for _, tc := range cases {
			f := newMCPProtocolFixture(t, true)
			msg := func(method string) string {
				if tc.idJSON == "" {
					return `{"jsonrpc":"2.0","method":"` + method + `","params":{}}`
				}
				return `{"jsonrpc":"2.0","id":` + tc.idJSON + `,"method":"` + method + `","params":{}}`
			}
			listen := read(f.identified(t, msg(mcpMethodSubscriptionsListen), tc.version))
			unknown := read(f.identified(t, msg("no/such_method"), tc.version))
			if listen.status != tc.wantStatus {
				t.Errorf("%s: listen status %d, want %d", tc.name, listen.status, tc.wantStatus)
			}
			if listen.status != unknown.status || listen.contentType != unknown.contentType || listen.code != unknown.code {
				t.Errorf("%s: listen answered %+v, the SDK's unknown method %+v", tc.name, listen, unknown)
			}
			if tc.wantStatus == http.StatusNotFound {
				if listen.code != -32601 || !listen.hasID || string(listen.id) != tc.idJSON {
					t.Errorf("%s: JSON-RPC error %d with id %s (present %v); want -32601 echoing %s", tc.name, listen.code, listen.id, listen.hasID, tc.idJSON)
				}
				if string(unknown.id) != string(listen.id) {
					t.Errorf("%s: the SDK echoes id %s, the refusal %s", tc.name, unknown.id, listen.id)
				}
			} else if listen.hasID {
				t.Errorf("%s: a JSON-RPC response object was sent (id %s)", tc.name, listen.id)
			}
		}
	})

	t.Run("one getServer call per request the SDK serves", func(t *testing.T) {
		t.Parallel()
		f := newMCPProtocolFixture(t, true)
		var calls atomic.Int32
		f.ep.sdk = mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
			calls.Add(1)
			return f.ep.getServer(r)
		}, mcpHTTPOptions())
		for i, body := range []string{
			`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}`,
			`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
			`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"no_such_tool"}}`,
		} {
			before := calls.Load()
			f.identified(t, body, "2025-11-25")
			if got := calls.Load() - before; got != 1 {
				t.Errorf("request %d: getServer called %d times, want 1", i, got)
			}
		}
		before := calls.Load()
		f.identified(t, `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`, "2025-11-25")
		if got := calls.Load() - before; got != 0 {
			t.Errorf("a refused batch called getServer %d times, want 0", got)
		}
	})

	t.Run("capabilities are tools only, and the tool list is private", func(t *testing.T) {
		t.Parallel()
		f := newMCPProtocolFixture(t, true)
		w := f.identified(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}`, "")
		var init struct {
			Result struct {
				Capabilities map[string]json.RawMessage `json:"capabilities"`
			} `json:"result"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &init); err != nil {
			t.Fatalf("decode initialize answer: %v\n%s", err, w.Body.String())
		}
		if got := init.Result.Capabilities; len(got) != 1 || string(got["tools"]) != "{}" {
			t.Errorf("capabilities = %s, want {\"tools\":{}} alone (no logging, no listChanged)", w.Body.String())
		}

		// The current revision's client reads the cache scope of tools/list.
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			f.ep.serveIdentified(w, r, f.id, mcpTestKey)
		}))
		defer ts.Close()
		session := connectMCPClient(t, t.Context(), ts.URL, ts.Client(), "")
		list, err := session.ListTools(t.Context(), nil)
		if err != nil {
			t.Fatalf("list tools: %v", err)
		}
		if list.CacheScope != "private" {
			t.Errorf("tools/list cacheScope = %q, want private", list.CacheScope)
		}
		names := []string{}
		for _, tool := range list.Tools {
			names = append(names, tool.Name)
		}
		// The fixture's identity is a full-scope member key.
		if want := mcpFullToolNames; !slices.Equal(names, want) {
			t.Errorf("tools = %v, want %v", names, want)
		}
	})

	t.Run("PropagateRequestCancellation by protocol revision", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			version       string
			wantCancelled bool
		}{
			{"", true}, // the SDK client's default: the current revision
			{"2025-11-25", false},
		} {
			entered := make(chan struct{}, 1)
			release := make(chan struct{})
			var releaseOnce sync.Once
			releaseHandler := func() { releaseOnce.Do(func() { close(release) }) }
			// Every wait below is bounded, and the handler is always released.
			t.Cleanup(releaseHandler)
			result := make(chan bool, 1)
			callServed := make(chan struct{}, 1)
			disconnectSeen := make(chan struct{}, 1)
			sdk := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
				s := mcp.NewServer(&mcp.Implementation{Name: "t", Version: "0"}, nil)
				mcp.AddTool(s, &mcp.Tool{Name: "block", InputSchema: &jsonschema.Schema{Type: "object"}}, func(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
					entered <- struct{}{}
					select {
					case <-ctx.Done():
						result <- true
					case <-release:
						result <- ctx.Err() != nil
					}
					return &mcp.CallToolResult{}, nil, nil
				})
				return s
			}, mcpHTTPOptions())
			// Only the tools/call exchange signals. Its SDK request gets a context this test
			// controls: when the server sees the client go away, the test cancels that context,
			// and signals only after the cancel call has returned, by which time every context
			// derived from it is cancelled too.
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				r.Body = io.NopCloser(bytes.NewReader(body))
				class, _ := classifyMCPMessage(body)
				if class != mcpToolCall {
					sdk.ServeHTTP(w, r)
					return
				}
				controlled, cancelControlled := context.WithCancel(context.WithoutCancel(r.Context()))
				defer cancelControlled()
				go func() {
					select {
					case <-r.Context().Done():
					case <-controlled.Done():
						return
					}
					cancelControlled()
					disconnectSeen <- struct{}{}
				}()
				sdk.ServeHTTP(w, r.WithContext(controlled))
				callServed <- struct{}{}
			}))
			// However the test ends: the tool is released first, then the server is closed.
			t.Cleanup(func() {
				releaseHandler()
				ts.Close()
			})
			session := connectMCPClient(t, t.Context(), ts.URL, ts.Client(), tc.version)
			callCtx, cancel := context.WithCancel(t.Context())
			go func() {
				select {
				case <-entered:
				case <-time.After(10 * time.Second):
				}
				cancel()
			}()
			_, _ = session.CallTool(callCtx, &mcp.CallToolParams{Name: "block"})
			// The server has seen the client go away: its request context has ended.
			select {
			case <-disconnectSeen:
			case <-time.After(10 * time.Second):
				t.Fatalf("protocol %q: the server did not see the client disconnect within 10 seconds", tc.version)
			}
			// A propagated cancellation ends the tool on its own; otherwise the tool, released,
			// reports that its context is still live. The SDK then keeps the HTTP handler until
			// the tool returns.
			if !tc.wantCancelled {
				releaseHandler()
			}
			select {
			case got := <-result:
				if got != tc.wantCancelled {
					t.Errorf("protocol %q: tool context cancelled by the disconnect = %v, want %v", tc.version, got, tc.wantCancelled)
				}
			case <-time.After(10 * time.Second):
				t.Errorf("protocol %q: the tool's context was not cancelled within 10 seconds of the disconnect", tc.version)
			}
			releaseHandler()
			select {
			case <-callServed:
			case <-time.After(10 * time.Second):
				t.Errorf("protocol %q: the tool call's HTTP handler did not return within 10 seconds", tc.version)
			}
		}
	})

	t.Run("a loopback listener reached with a public Host is served", func(t *testing.T) {
		t.Parallel()
		getServer := func(*http.Request) *mcp.Server {
			return mcp.NewServer(&mcp.Implementation{Name: "t", Version: "0"}, nil)
		}
		initialize := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}`
		post := func(ts *httptest.Server) int {
			r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, ts.URL, strings.NewReader(initialize))
			if err != nil {
				t.Fatalf("build request: %v", err)
			}
			r.Host = "cvert.example.com" // as a proxy that keeps the public Host sends it
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Accept", mcpAccept)
			resp, err := ts.Client().Do(r) //nolint:gosec // G704 false positive: ts.URL is httptest.Server
			if err != nil {
				t.Fatalf("post: %v", err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			return resp.StatusCode
		}
		// httptest listens on loopback, so the SDK's default check applies and refuses.
		defaults := httptest.NewServer(mcp.NewStreamableHTTPHandler(getServer, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true}))
		defer defaults.Close()
		if got := post(defaults); got != http.StatusForbidden {
			t.Fatalf("SDK defaults: status %d, want the localhost check's 403 (the test would prove nothing)", got)
		}
		ours := httptest.NewServer(mcp.NewStreamableHTTPHandler(getServer, mcpHTTPOptions()))
		defer ours.Close()
		if got := post(ours); got != http.StatusOK {
			t.Errorf("endpoint options: status %d, want 200", got)
		}
	})

	t.Run("whoami describes the roles and scopes strict identity admits", func(t *testing.T) {
		t.Parallel()
		f := newMCPProtocolFixture(t, true)
		var description string
		for _, tool := range f.ep.catalog.Offered(mcpserver.Caller{OrgID: f.id.OrgID, Role: "viewer", KeyScope: apiKeyScopeFull}) {
			if tool.Name == mcpserver.ToolWhoami {
				description = tool.Description
			}
		}
		if description == "" {
			t.Fatal("whoami is not offered")
		}
		// An MCP caller's effective role is a key role that key creation accepts, lowered by
		// its creator's role, so it is never owner.
		for role := range validAPIKeyRoles {
			if !strings.Contains(description, role) {
				t.Errorf("whoami description does not name the role %s", role)
			}
		}
		if strings.Contains(description, "owner") {
			t.Error("whoami description names owner, which strict identity refuses")
		}
		for _, scope := range []string{apiKeyScopeFull, apiKeyScopeWatch} {
			if apiKeyRoleScopeError(RoleMember.String(), scope) != nil || !strings.Contains(description, scope) {
				t.Errorf("whoami description and key creation disagree on scope %s", scope)
			}
		}
	})

	t.Run("a body over the size limit is a 413 and spends nothing", func(t *testing.T) {
		t.Parallel()
		f := newMCPProtocolFixture(t, true)
		var served atomic.Int32
		f.ep.sdk = mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
			served.Add(1)
			return f.ep.getServer(r)
		}, mcpHTTPOptions())
		// The production request size limit, in front of the identified request.
		limited := middleware.RequestSize(1 << 20)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			f.ep.serveIdentified(w, r, f.id, mcpTestKey)
		}))
		ping := `{"jsonrpc":"2.0","id":1,"method":"ping"}`
		post := func(size int) *httptest.ResponseRecorder {
			// JSON allows trailing whitespace, so the message pads to any size.
			body := ping + strings.Repeat(" ", size-len(ping))
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/mcp", strings.NewReader(body))
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Accept", mcpAccept)
			r.Header.Set(mcpProtocolVersionHeader, "2025-11-25")
			w := httptest.NewRecorder()
			limited.ServeHTTP(w, r)
			return w
		}
		before := f.tokens()
		if w := post(1<<20 + 1); w.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("a body one byte over the limit: status %d, want 413", w.Code)
		}
		if spent := before - f.tokens(); spent != 0 || served.Load() != 0 {
			t.Errorf("an over-limit body spent %v tokens and reached the SDK %d times; want neither", spent, served.Load())
		}
		if w := post(1 << 20); w.Code != http.StatusOK {
			t.Errorf("a body of exactly the limit: status %d, want 200 (body %s)", w.Code, w.Body.String())
		}
		if spent := before - f.tokens(); spent != 1 || served.Load() != 1 {
			t.Errorf("a body of exactly the limit spent %v tokens and reached the SDK %d times; want 1 and 1", spent, served.Load())
		}
	})

	t.Run("options", func(t *testing.T) {
		t.Parallel()
		got := *mcpHTTPOptions()
		want := mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true, PropagateRequestCancellation: true,
			MaxRequestBodyBytes: 1 << 20, DisableLocalhostProtection: true}
		if got.Stateless != want.Stateless || got.JSONResponse != want.JSONResponse || got.PropagateRequestCancellation != want.PropagateRequestCancellation ||
			got.MaxRequestBodyBytes != want.MaxRequestBodyBytes || got.DisableLocalhostProtection != want.DisableLocalhostProtection ||
			got.EventStore != nil || got.SessionTimeout != 0 || got.StreamKeepAlive != 0 {
			t.Errorf("options = %+v, want %+v", got, want)
		}
	})
}

// connectMCPClient connects the pinned SDK's client to endpoint through httpClient, at
// protocolVersion ("" for the client's default, the current revision).
func connectMCPClient(t *testing.T, ctx context.Context, endpoint string, httpClient *http.Client, protocolVersion string) *mcp.ClientSession {
	t.Helper()
	transport := &mcp.StreamableClientTransport{Endpoint: endpoint, HTTPClient: httpClient, DisableStandaloneSSE: true}
	client := mcp.NewClient(&mcp.Implementation{Name: "cvert-ops-test", Version: "v0"}, nil)
	var opts *mcp.ClientSessionOptions
	if protocolVersion != "" {
		opts = &mcp.ClientSessionOptions{ProtocolVersion: protocolVersion}
	}
	session, err := client.Connect(ctx, transport, opts)
	if err != nil {
		t.Fatalf("connect (protocol %q): %v", protocolVersion, err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}
