// ABOUTME: The MCP endpoint against one real server and database: tool lists per key, refusals,
// ABOUTME: strict identity, rate accounting per observed exchange, disconnect cancellation and both revisions.
package api

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/scarson/cvert-ops/internal/auth"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// mcpLegacyProtocol is the older revision the endpoint serves through the SDK's temporary
// session per request.
const mcpLegacyProtocol = "2025-11-25"

// mcpHTTPFixture is one server with the endpoint enabled, over one database, with its org
// rate limiter's clock frozen so no bucket refills while a test runs.
type mcpHTTPFixture struct {
	db     *testutil.TestDB
	srv    *Server
	ts     *httptest.Server
	frozen time.Time
}

// mcpKey is an API key with the org and user it belongs to.
type mcpKey struct {
	raw    string
	id     uuid.UUID
	orgID  uuid.UUID
	userID uuid.UUID
}

func newMCPHTTPFixture(t *testing.T) *mcpHTTPFixture {
	t.Helper()
	db := testutil.NewTestDB(t)
	srv := newAuthTestServer(t, "mcp-http-test-secret", db)
	srv.cfg.MCPEnabled = true
	frozen := time.Now()
	srv.orgRL.Stop()
	srv.orgRL = newOrgRateLimiter(func() time.Time { return frozen }, time.Hour)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &mcpHTTPFixture{db: db, srv: srv, ts: ts, frozen: frozen}
}

// newOrg creates an org whose one member has memberRole, with an API rate limit override of
// perMinute when it is not zero, and returns the org and member IDs.
func (f *mcpHTTPFixture) newOrg(t *testing.T, memberRole string, perMinute int) (uuid.UUID, uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	org, err := f.db.CreateOrg(ctx, "MCP Org "+uuid.NewString()[:8])
	if err != nil {
		t.Fatalf("create org: %v", err)
	}
	user, err := f.db.CreateUser(ctx, uuid.NewString()+"@example.test", "MCP User", "fakehash", 1)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := f.db.CreateOrgMember(ctx, org.ID, user.ID, memberRole); err != nil {
		t.Fatalf("add member: %v", err)
	}
	if perMinute != 0 {
		override, _ := json.Marshal(map[string]int{"api_rate_limit": perMinute})
		if _, err := f.db.DB().ExecContext(ctx, `UPDATE organizations SET tier_overrides = $1 WHERE id = $2`, override, org.ID); err != nil {
			t.Fatalf("set rate limit: %v", err)
		}
	}
	return org.ID, user.ID
}

// newKey creates a key in orgID, made by userID, with role and scope as stored.
func (f *mcpHTTPFixture) newKey(t *testing.T, orgID, userID uuid.UUID, role, scope string) mcpKey {
	t.Helper()
	raw, hash, err := auth.GenerateAPIKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	key, err := f.db.CreateAPIKey(context.Background(), orgID, userID, hash, "mcp key", role, scope, sql.NullTime{})
	if err != nil {
		t.Fatalf("create key: %v", err)
	}
	return mcpKey{raw: raw, id: key.ID, orgID: orgID, userID: userID}
}

// keyInNewOrg creates an org whose member has memberRole and a key with keyRole and scope.
func (f *mcpHTTPFixture) keyInNewOrg(t *testing.T, memberRole, keyRole, scope string) mcpKey {
	t.Helper()
	orgID, userID := f.newOrg(t, memberRole, 0)
	return f.newKey(t, orgID, userID, keyRole, scope)
}

func (f *mcpHTTPFixture) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	if _, err := f.db.DB().ExecContext(context.Background(), query, args...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

func (f *mcpHTTPFixture) suspend(t *testing.T, orgID uuid.UUID) {
	t.Helper()
	suspend := true
	if _, err := f.db.AdminPatchOrg(context.Background(), orgID, store.AdminPatchOrgParams{Suspend: &suspend}); err != nil {
		t.Fatalf("suspend: %v", err)
	}
}

// tokens returns the tokens left in orgID's bucket of the given burst.
func (f *mcpHTTPFixture) tokens(orgID uuid.UUID, burst int) float64 {
	return orgTokens(f.srv, orgID, f.frozen, burst)
}

// endpointServer serves only POST /api/v1/mcp with an endpoint of f's server built with the
// given identity lookup and dispatch handler, behind the request ID and body size middleware.
func (f *mcpHTTPFixture) endpointServer(t *testing.T, lookup func(context.Context) (*apiKeyIdentity, error), dispatch http.Handler) *httptest.Server {
	t.Helper()
	ep, err := newMCPEndpoint(f.srv, f.srv.rootRouter, dispatch, lookup)
	if err != nil {
		t.Fatalf("newMCPEndpoint: %v", err)
	}
	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(middleware.RequestSize(1 << 20))
	r.Post("/api/v1/mcp", ep.ServeHTTP)
	ts := httptest.NewServer(r)
	t.Cleanup(ts.Close)
	return ts
}

// mcpExchange is one HTTP exchange an SDK client made.
type mcpExchange struct {
	class  mcpMessageClass
	method string
	status int
}

// mcpExchangeRecorder sends each SDK client request with a bearer key and records it.
type mcpExchangeRecorder struct {
	key  string
	base http.RoundTripper

	mu        sync.Mutex
	exchanges []mcpExchange
}

func (r *mcpExchangeRecorder) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.Header.Set("Authorization", "Bearer "+r.key)
	var body []byte
	if req.Body != nil {
		var err error
		body, err = io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		req.Body = io.NopCloser(bytes.NewReader(body))
	}
	class, msg := classifyMCPMessage(body)
	method := ""
	if msg != nil {
		method = msg.Method
	}
	resp, err := r.base.RoundTrip(req)
	status := 0
	if resp != nil {
		status = resp.StatusCode
	}
	r.mu.Lock()
	r.exchanges = append(r.exchanges, mcpExchange{class: class, method: method, status: status})
	r.mu.Unlock()
	return resp, err
}

// take returns the exchanges recorded since the last take.
func (r *mcpExchangeRecorder) take() []mcpExchange {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.exchanges
	r.exchanges = nil
	return out
}

// charged is the org tokens the outer level spends on exchanges: one for each that is not a
// tools/call request.
func charged(exchanges []mcpExchange) float64 {
	n := 0.0
	for _, e := range exchanges {
		n += float64(e.class.cost())
	}
	return n
}

// connect connects the SDK's client with key at protocolVersion ("" for the current revision)
// to endpoint, and returns the session and the recorder of its exchanges.
func connectWithKey(t *testing.T, ctx context.Context, endpoint, key, protocolVersion string) (*mcp.ClientSession, *mcpExchangeRecorder) {
	t.Helper()
	rec := &mcpExchangeRecorder{key: key, base: http.DefaultTransport}
	session := connectMCPClient(t, ctx, endpoint, &http.Client{Transport: rec}, protocolVersion)
	return session, rec
}

// rawPost posts body to endpoint with key (none when empty) and the given header pairs, at
// the legacy revision so that no per-request _meta is needed, and returns the response.
func rawPost(t *testing.T, endpoint, key, body string, headers ...string) (int, http.Header, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, endpoint, strings.NewReader(body))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", mcpAccept)
	req.Header.Set(mcpProtocolVersionHeader, mcpLegacyProtocol)
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := http.DefaultClient.Do(req) //nolint:gosec // G704 false positive: the endpoint is an httptest.Server
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return resp.StatusCode, resp.Header, b
}

const (
	toolsListBody = `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	whoamiCall    = `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"whoami"}}`
)

// toolResultObject returns a tool result's text as a JSON object.
func toolResultObject(t *testing.T, res *mcp.CallToolResult) map[string]any {
	t.Helper()
	if len(res.Content) != 1 {
		t.Fatalf("content blocks = %d, want 1", len(res.Content))
	}
	text, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("content[0] = %T, want text", res.Content[0])
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(text.Text), &m); err != nil {
		t.Fatalf("result is not a JSON object: %v\n%s", err, text.Text)
	}
	return m
}

func callWhoami(t *testing.T, ctx context.Context, session *mcp.ClientSession) *mcp.CallToolResult {
	t.Helper()
	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "whoami"})
	if err != nil {
		t.Fatalf("call whoami: %v", err)
	}
	return res
}

func TestMCPHTTP(t *testing.T) {
	t.Parallel()
	f := newMCPHTTPFixture(t)
	endpoint := f.ts.URL + "/api/v1/mcp"

	t.Run("each key lists its tools and calls them", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name                string
			memberRole, keyRole string
			scope               string
			wantRole            string
		}{
			{"viewer key", "owner", "viewer", "full", "viewer"},
			{"member key", "owner", "member", "full", "member"},
			{"admin key", "owner", "admin", "full", "admin"},
			{"watch key", "admin", "member", "watch", "member"},
			{"watch key whose creator is now a viewer", "viewer", "member", "watch", "viewer"},
		}
		for _, tc := range cases {
			for _, version := range []string{"", mcpLegacyProtocol} {
				key := f.keyInNewOrg(t, tc.memberRole, tc.keyRole, tc.scope)
				session, _ := connectWithKey(t, t.Context(), endpoint, key.raw, version)
				list, err := session.ListTools(t.Context(), nil)
				if err != nil {
					t.Fatalf("%s (protocol %q): list tools: %v", tc.name, version, err)
				}
				var names []string
				for _, tool := range list.Tools {
					names = append(names, tool.Name)
				}
				if !slices.Equal(names, []string{"whoami"}) {
					t.Errorf("%s (protocol %q): tools = %v, want [whoami]", tc.name, version, names)
				}
				res := callWhoami(t, t.Context(), session)
				got := toolResultObject(t, res)
				if res.IsError || got["role"] != tc.wantRole || got["key_scope"] != tc.scope || got["org_id"] != key.orgID.String() {
					t.Errorf("%s (protocol %q): whoami = %v (error %v), want role %s, scope %s, org %s", tc.name, version, got, res.IsError, tc.wantRole, tc.scope, key.orgID)
				}
				if res, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "search_advisories"}); err == nil && !res.IsError {
					t.Errorf("%s (protocol %q): a tool this pull request does not offer was called", tc.name, version)
				}
			}
		}
	})

	t.Run("refusals", func(t *testing.T) {
		t.Parallel()
		assertProblem := func(t *testing.T, name string, status int, header http.Header, body []byte, wantStatus int, wantType string) {
			t.Helper()
			typ, _ := problemDetail(t, body)
			if status != wantStatus || typ != wantType {
				t.Errorf("%s: status %d, type %q; want %d, %q (body %s)", name, status, typ, wantStatus, wantType, body)
			}
			wantChallenge := ""
			if wantStatus == http.StatusUnauthorized {
				wantChallenge = "Bearer"
			}
			if got := header.Get("WWW-Authenticate"); got != wantChallenge {
				t.Errorf("%s: WWW-Authenticate %q, want %q", name, got, wantChallenge)
			}
		}

		status, header, body := rawPost(t, endpoint, "", toolsListBody)
		assertProblem(t, "no key", status, header, body, http.StatusUnauthorized, "")
		status, header, body = rawPost(t, endpoint, "cvo_"+strings.Repeat("0", 64), toolsListBody)
		assertProblem(t, "unknown key", status, header, body, http.StatusUnauthorized, "")

		revoked := f.keyInNewOrg(t, "owner", "member", "full")
		if err := f.db.RevokeAPIKey(context.Background(), revoked.orgID, revoked.id); err != nil {
			t.Fatalf("revoke: %v", err)
		}
		status, header, body = rawPost(t, endpoint, revoked.raw, toolsListBody)
		assertProblem(t, "revoked key", status, header, body, http.StatusUnauthorized, "")

		orphan := f.keyInNewOrg(t, "member", "member", "full")
		f.exec(t, `UPDATE org_members SET deactivated_at = now() WHERE org_id = $1 AND user_id = $2`, orphan.orgID, orphan.userID)
		status, header, body = rawPost(t, endpoint, orphan.raw, toolsListBody)
		assertProblem(t, "creator lost membership", status, header, body, http.StatusForbidden, problemTypeMCPIdentityUnavailable)
		if got := f.tokens(orphan.orgID, 10); got != 10 {
			t.Errorf("an identity refusal spent %v tokens, want none", 10-got)
		}

		suspendedAtStart := f.keyInNewOrg(t, "owner", "member", "full")
		f.suspend(t, suspendedAtStart.orgID)
		status, header, body = rawPost(t, endpoint, suspendedAtStart.raw, toolsListBody)
		assertProblem(t, "org suspended at the start", status, header, body, http.StatusForbidden, problemTypeOrgSuspended)

		// Suspended between a list and a call.
		later := f.keyInNewOrg(t, "owner", "member", "full")
		session, _ := connectWithKey(t, t.Context(), endpoint, later.raw, "")
		if _, err := session.ListTools(t.Context(), nil); err != nil {
			t.Fatalf("list before the suspension: %v", err)
		}
		f.suspend(t, later.orgID)
		if _, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "whoami"}); err == nil {
			t.Error("a call after the suspension succeeded")
		}
		status, header, body = rawPost(t, endpoint, later.raw, whoamiCall)
		assertProblem(t, "org suspended between a list and a call", status, header, body, http.StatusForbidden, problemTypeOrgSuspended)

		// A lookup that fails after real authentication.
		failing := f.endpointServer(t, func(context.Context) (*apiKeyIdentity, error) {
			return nil, errors.New("database unavailable")
		}, f.srv.rootRouter)
		ok := f.keyInNewOrg(t, "owner", "member", "full")
		status, header, body = rawPost(t, failing.URL+"/api/v1/mcp", ok.raw, toolsListBody)
		assertProblem(t, "injected lookup failure", status, header, body, http.StatusInternalServerError, problemTypeMCPIdentityLookupFailed)
		if got := f.tokens(ok.orgID, 10); got != 10 {
			t.Errorf("a failed lookup spent %v tokens, want none", 10-got)
		}
	})

	t.Run("strict identity", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name                          string
			memberRole, keyRole, keyScope string
			edit                          func(t *testing.T, k mcpKey)
			wantStatus                    int
			wantType                      string
		}{
			{"stored key role unknown", "admin", "superuser", "full", nil, http.StatusInternalServerError, problemTypeMCPIdentityLookupFailed},
			{"stored key role empty", "admin", "", "full", nil, http.StatusInternalServerError, problemTypeMCPIdentityLookupFailed},
			{"stored key role owner", "owner", "owner", "full", nil, http.StatusInternalServerError, problemTypeMCPIdentityLookupFailed},
			{"watch scope with a role it may not have", "admin", "admin", "watch", nil, http.StatusInternalServerError, problemTypeMCPIdentityLookupFailed},
			{"creator's membership role unknown", "admin", "member", "full", func(t *testing.T, k mcpKey) {
				f.exec(t, `UPDATE org_members SET role = 'superuser' WHERE org_id = $1 AND user_id = $2`, k.orgID, k.userID)
			}, http.StatusInternalServerError, problemTypeMCPIdentityLookupFailed},
			// An unavailable identity is answered before stored strings are judged.
			{"unknown key role, creator's membership gone", "admin", "superuser", "full", func(t *testing.T, k mcpKey) {
				f.exec(t, `UPDATE org_members SET deactivated_at = now() WHERE org_id = $1 AND user_id = $2`, k.orgID, k.userID)
			}, http.StatusForbidden, problemTypeMCPIdentityUnavailable},
			// So is the suspension.
			{"unknown key role in a suspended org", "admin", "superuser", "full", func(t *testing.T, k mcpKey) {
				f.suspend(t, k.orgID)
			}, http.StatusForbidden, problemTypeOrgSuspended},
		}
		for _, tc := range cases {
			k := f.keyInNewOrg(t, tc.memberRole, tc.keyRole, tc.keyScope)
			if tc.edit != nil {
				tc.edit(t, k)
			}
			status, header, body := rawPost(t, endpoint, k.raw, toolsListBody)
			typ, _ := problemDetail(t, body)
			if status != tc.wantStatus || typ != tc.wantType {
				t.Errorf("%s: status %d, type %q; want %d, %q (body %s)", tc.name, status, typ, tc.wantStatus, tc.wantType, body)
			}
			if header.Get("WWW-Authenticate") != "" {
				t.Errorf("%s: WWW-Authenticate sent on a %d", tc.name, status)
			}
		}

		// Suspended after authentication passed, as the lookup finds it, with a stored role
		// that would otherwise be the 500: the suspension is answered.
		k := f.keyInNewOrg(t, "admin", "superuser", "full")
		// The lookup runs on the test server's goroutine, so it records its setup result
		// without blocking, and returns a failure rather than failing the test there; the test
		// goroutine reports both, and that the lookup ran exactly once.
		var (
			lookupMu    sync.Mutex
			lookupCalls int
			suspendErr  error
		)
		suspendDuringLookup := f.endpointServer(t, func(ctx context.Context) (*apiKeyIdentity, error) {
			setupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer cancel()
			suspend := true
			_, err := f.db.AdminPatchOrg(setupCtx, k.orgID, store.AdminPatchOrgParams{Suspend: &suspend})
			lookupMu.Lock()
			lookupCalls++
			if suspendErr == nil {
				suspendErr = err
			}
			lookupMu.Unlock()
			if err != nil {
				return nil, fmt.Errorf("suspend the org: %w", err)
			}
			return f.srv.lookupAPIKeyIdentity(ctx)
		}, f.srv.rootRouter)
		status, _, body := rawPost(t, suspendDuringLookup.URL+"/api/v1/mcp", k.raw, toolsListBody)
		lookupMu.Lock()
		calls, setupErr := lookupCalls, suspendErr
		lookupMu.Unlock()
		if calls != 1 {
			t.Errorf("the injected lookup ran %d times, want 1", calls)
		}
		if setupErr != nil {
			t.Fatalf("suspend during the lookup: %v", setupErr)
		}
		if typ, _ := problemDetail(t, body); status != http.StatusForbidden || typ != problemTypeOrgSuspended {
			t.Errorf("suspended as the lookup found it: status %d, type %q; want 403 org_suspended (body %s)", status, typ, body)
		}
	})

	t.Run("rate accounting per observed exchange", func(t *testing.T) {
		t.Parallel()
		for _, version := range []string{"", mcpLegacyProtocol} {
			key := f.keyInNewOrg(t, "owner", "member", "full")
			before := f.tokens(key.orgID, 10)
			session, rec := connectWithKey(t, t.Context(), endpoint, key.raw, version)
			if _, err := session.ListTools(t.Context(), nil); err != nil {
				t.Fatalf("protocol %q: list: %v", version, err)
			}
			for range 2 {
				if res := callWhoami(t, t.Context(), session); res.IsError {
					t.Fatalf("protocol %q: whoami failed: %v", version, toolResultObject(t, res))
				}
			}
			exchanges := rec.take()
			calls := 0
			for _, e := range exchanges {
				if e.class == mcpToolCall {
					calls++
				}
			}
			if calls != 2 {
				t.Errorf("protocol %q: observed %d tools/call exchanges, want 2: %+v", version, calls, exchanges)
			}
			// Each message that is not a tools/call request spends one token at the outer
			// level; each whoami call spends one through its inner request; identity none.
			want := charged(exchanges) + 2
			if spent := before - f.tokens(key.orgID, 10); spent != want {
				t.Errorf("protocol %q: spent %v tokens over %+v, want %v", version, spent, exchanges, want)
			}
			if version == "" {
				if len(exchanges) != 4 || exchanges[0].method != "server/discover" {
					t.Errorf("current revision: exchanges %+v, want server/discover, tools/list and two calls", exchanges)
				}
			} else if len(exchanges) < 2 || exchanges[0].method != "initialize" {
				t.Errorf("%s: exchanges %+v, want initialize first", version, exchanges)
			}
		}
	})

	t.Run("inner and outer rate limit refusals", func(t *testing.T) {
		t.Parallel()
		// 12 a minute: a burst of 2 and a token every 5 seconds, which the frozen clock never adds.
		orgID, userID := f.newOrg(t, "owner", 12)
		key := f.newKey(t, orgID, userID, "member", "full")
		session, rec := connectWithKey(t, t.Context(), endpoint, key.raw, "")
		if connect := rec.take(); len(connect) != 1 {
			t.Fatalf("connecting made %d exchanges, want 1 (server/discover): %+v", len(connect), connect)
		}
		if res := callWhoami(t, t.Context(), session); res.IsError {
			t.Fatalf("first whoami failed: %v", toolResultObject(t, res))
		}
		// The bucket is empty: the call itself is free, its inner request is refused.
		res := callWhoami(t, t.Context(), session)
		got := toolResultObject(t, res)
		if !res.IsError || got["kind"] != "problem" || got["status"] != float64(429) ||
			got["type"] != problemTypeRateLimited || got["retry_after_seconds"] != float64(5) {
			t.Errorf("inner 429: result %v (error %v), want a problem 429 rate_limited with retry_after_seconds 5", got, res.IsError)
		}
		status, header, body := rawPost(t, endpoint, key.raw, toolsListBody)
		if typ, _ := problemDetail(t, body); status != http.StatusTooManyRequests || typ != problemTypeRateLimited || header.Get("Retry-After") != "5" {
			t.Errorf("outer 429: status %d, type %q, Retry-After %q; want 429 rate_limited, 5", status, typ, header.Get("Retry-After"))
		}
	})

	t.Run("a disconnect cancels the inner request", func(t *testing.T) {
		t.Parallel()
		for _, version := range []string{"", mcpLegacyProtocol} {
			entered := make(chan struct{}, 1)
			cancelled := make(chan error, 1)
			gated := f.endpointServer(t, f.srv.lookupAPIKeyIdentity, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/v1/whoami" {
					f.srv.rootRouter.ServeHTTP(w, r)
					return
				}
				entered <- struct{}{}
				<-r.Context().Done()
				cancelled <- r.Context().Err()
			}))
			key := f.keyInNewOrg(t, "owner", "member", "full")
			session, _ := connectWithKey(t, t.Context(), gated.URL+"/api/v1/mcp", key.raw, version)
			callCtx, cancel := context.WithCancel(t.Context())
			go func() {
				<-entered
				cancel()
			}()
			if _, err := session.CallTool(callCtx, &mcp.CallToolParams{Name: "whoami"}); err == nil {
				t.Errorf("protocol %q: the call returned no error after its client went away", version)
			}
			select {
			case err := <-cancelled:
				if !errors.Is(err, context.Canceled) {
					t.Errorf("protocol %q: inner request ended with %v, want context.Canceled", version, err)
				}
			case <-time.After(10 * time.Second):
				t.Errorf("protocol %q: the inner request was not cancelled after the disconnect", version)
			}
		}
	})
}
