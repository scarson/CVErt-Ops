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
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/scarson/cvert-ops/internal/alert"
	"github.com/scarson/cvert-ops/internal/auth"
	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/feed/epss"
	logpkg "github.com/scarson/cvert-ops/internal/log"
	"github.com/scarson/cvert-ops/internal/mcpserver"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// mcpLegacyProtocol is the older revision the endpoint serves through the SDK's temporary
// session per request.
const mcpLegacyProtocol = "2025-11-25"

// mcpHTTPFixture is one server with the endpoint enabled, over one database holding the
// golden corpus, with its org rate limiter's clock frozen so no bucket refills while a test
// runs. The endpoint logs to logs, in JSON.
type mcpHTTPFixture struct {
	db     *testutil.TestDB
	srv    *Server
	ts     *httptest.Server
	frozen time.Time
	logs   *testutil.CapturedLog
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
	db := testutil.NewCorpusDB(t)
	logs := &testutil.CapturedLog{}
	cfg := &config.Config{JWTSecret: "mcp-http-test-secret"} //nolint:exhaustruct,gosec // test: only the JWT secret is needed; G101 false positive, the secret of a test server
	logger := slog.New(logpkg.NewHandler(slog.NewJSONHandler(logs, nil)))
	// Without an evaluator every dry-run answers 503.
	evaluator := alert.New(db.DB(), db.Store, alert.NewRuleCache(), logger, 0)
	srv, err := NewServer(db.Store, cfg, ServerDeps{MCPLogger: logger, AlertEvaluator: evaluator})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(srv.Close)
	srv.cfg.MCPEnabled = true
	frozen := time.Now()
	srv.orgRL.Stop()
	srv.orgRL = newOrgRateLimiter(func() time.Time { return frozen }, time.Hour)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &mcpHTTPFixture{db: db, srv: srv, ts: ts, frozen: frozen, logs: logs}
}

// watchlist creates a watchlist named name in orgID holding items, and returns its ID.
func (f *mcpHTTPFixture) watchlist(t *testing.T, orgID uuid.UUID, name string, items ...store.CreateWatchlistItemParams) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	wl, err := f.db.CreateWatchlist(ctx, orgID, uuid.NullUUID{}, name, sql.NullString{})
	if err != nil {
		t.Fatalf("create watchlist: %v", err)
	}
	for _, item := range items {
		if created, err := f.db.CreateWatchlistItem(ctx, orgID, wl.ID, item); err != nil || created == nil {
			t.Fatalf("create watchlist item %+v: %v (created %v)", item, err, created)
		}
	}
	return wl.ID
}

// cveItem is a watchlist item for cveID.
func cveItem(cveID string) store.CreateWatchlistItemParams {
	return store.CreateWatchlistItemParams{ItemType: store.WatchlistItemType("cve"), CveID: &cveID}
}

// mcpToolCallLines returns the endpoint's access-log lines for keyID's tool calls, by tool.
func (f *mcpHTTPFixture) mcpToolCallLines(t *testing.T, keyID uuid.UUID) map[string]int {
	t.Helper()
	lines := map[string]int{}
	for _, rec := range f.logs.JSONRecords(t, "key_id", keyID.String()) {
		if rec["msg"] == "mcp tool call" && rec["level"] == "INFO" {
			tool, _ := rec["tool"].(string)
			lines[tool]++
		}
	}
	return lines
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
	ep := newMCPEndpoint(f.srv, f.srv.rootRouter, dispatch, lookup)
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
	rec := &mcpExchangeRecorder{key: key, base: testutil.NewOwnTransport(t)}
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
	resp, err := (&http.Client{Transport: testutil.NewOwnTransport(t)}).Do(req) //nolint:gosec // G704 false positive: the endpoint is an httptest.Server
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

// mcpDataToolCalls is one valid call of each data tool on the golden corpus, but for
// list_watchlist_items, which needs a watchlist of the caller's org.
var mcpDataToolCalls = map[string]map[string]any{
	mcpserver.ToolSearchAdvisories: {"limit": 2},
	mcpserver.ToolGetAdvisory:      {"id": "CVE-2021-44228"},
	mcpserver.ToolGetFixStatus:     {"cve_id": "CVE-2025-14174"},
	mcpserver.ToolCheckComponents:  {"items": []any{map[string]any{"purl": "pkg:npm/lodash@4.17.20"}}},
	mcpserver.ToolListAlertEvents:  {"limit": 5},
	mcpserver.ToolListWatchlists:   {},
}

// log4shellConditions is a rule matching the one analysed CVE-2021-44228 record of the corpus.
const log4shellConditions = `[{"field":"cve_id","operator":"eq","value":"CVE-2021-44228"}]`

// mcpRuleToolCalls is one valid call of each rule tool, which a full-scope key alone is offered.
var mcpRuleToolCalls = map[string]map[string]any{
	mcpserver.ToolListRules:    {},
	mcpserver.ToolValidateRule: {"logic": "and", "conditions": json.RawMessage(log4shellConditions)},
	mcpserver.ToolDryRunRule:   {"rule": map[string]any{"logic": "and", "conditions": json.RawMessage(log4shellConditions)}},
}

// callMCPTool calls name with args and returns the result and its JSON object.
func callMCPTool(t *testing.T, session *mcp.ClientSession, name string, args map[string]any) (*mcp.CallToolResult, map[string]any) {
	t.Helper()
	res, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("call %s: %v", name, err)
	}
	return res, toolResultObject(t, res)
}

// nodeCPE is a check item for Node.js at version.
func nodeCPE(id, version string) map[string]any {
	return map[string]any{"id": id, "cpe": "cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*", "version": version}
}

// setFeedState writes a finished walk for each package feed, last succeeding at packageAt, and
// the CISA KEV and EPSS feeds' last success at exploitAt.
func (f *mcpHTTPFixture) setFeedState(t *testing.T, packageAt, exploitAt time.Time) {
	t.Helper()
	cursor, err := json.Marshal(epss.Cursor{ScoreDate: exploitAt.Format(time.RFC3339), ModelVersion: "v2025.03.14"})
	if err != nil {
		t.Fatalf("marshal EPSS cursor: %v", err)
	}
	states := []store.FeedSyncState{
		{FeedName: "kev", CursorJSON: json.RawMessage(`{"catalog_version":"2026.11.09"}`), LastSuccessAt: &exploitAt},
		{FeedName: epss.SourceName, CursorJSON: cursor, LastSuccessAt: &exploitAt},
	}
	for name, c := range checkCursors {
		states = append(states, store.FeedSyncState{FeedName: name, CursorJSON: json.RawMessage(c), LastSuccessAt: &packageAt})
	}
	for _, s := range states {
		if err := f.db.UpsertFeedSyncState(context.Background(), s); err != nil {
			t.Fatalf("UpsertFeedSyncState %s: %v", s.FeedName, err)
		}
	}
}

// errorCode returns an answer's error code, or "".
func errorCode(item map[string]any) string {
	e, _ := item["error"].(map[string]any)
	code, _ := e["code"].(string)
	return code
}

// checkAnswers returns a check result's answers by the caller's id.
func checkAnswers(t *testing.T, got map[string]any) map[string]map[string]any {
	t.Helper()
	out := map[string]map[string]any{}
	results, _ := got["results"].([]any)
	for _, e := range results {
		item := e.(map[string]any)
		id, _ := item["id"].(string)
		out[id] = item
	}
	return out
}

// listedAdvisory returns the advisory id that item lists, or nil.
func listedAdvisory(item map[string]any, id string) map[string]any {
	list, _ := item["advisories"].([]any)
	for _, e := range list {
		if a := e.(map[string]any); a["advisory_id"] == id {
			return a
		}
	}
	return nil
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
	// The subtests provoke six errors on purpose: one failed identity lookup (refusals) and
	// five stored identities the server does not write (strict identity). These, and no other
	// error, reach the endpoint's logger. A cleanup runs after every subtest, parallel ones
	// included.
	t.Cleanup(func() {
		var got []string
		for _, rec := range f.logs.JSONRecords(t, "level", "ERROR") {
			msg, _ := rec["msg"].(string)
			got = append(got, msg)
		}
		want := []string{"mcp: identity lookup failed"}
		for range 5 {
			want = append(want, "mcp: stored API key identity is not one the server writes")
		}
		if slices.Sort(got); !slices.Equal(got, want) {
			t.Errorf("ERROR records %q, want %q", got, want)
		}
	})

	// The subtests that call check_components run first, one after another and before the
	// parallel ones: the server admits one check at a time, and feed completeness is global to
	// the database, so concurrent checks would add busy retries and see each other's feed state.
	t.Run("each key lists its tools and calls them", func(t *testing.T) {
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
				// A rate override: every tool is called, and discovery spends tokens too.
				orgID, userID := f.newOrg(t, tc.memberRole, 600)
				key := f.newKey(t, orgID, userID, tc.keyRole, tc.scope)
				session, _ := connectWithKey(t, t.Context(), endpoint, key.raw, version)
				wantTools := mcpFullToolNames
				if tc.scope == "watch" {
					wantTools = mcpWatchToolNames
				}
				list, err := session.ListTools(t.Context(), nil)
				if err != nil {
					t.Fatalf("%s (protocol %q): list tools: %v", tc.name, version, err)
				}
				var names []string
				for _, tool := range list.Tools {
					names = append(names, tool.Name)
				}
				if !slices.Equal(names, wantTools) {
					t.Errorf("%s (protocol %q): tools = %v, want %v", tc.name, version, names, wantTools)
				}
				res := callWhoami(t, t.Context(), session)
				got := toolResultObject(t, res)
				if res.IsError || got["role"] != tc.wantRole || got["key_scope"] != tc.scope || got["org_id"] != key.orgID.String() {
					t.Errorf("%s (protocol %q): whoami = %v (error %v), want role %s, scope %s, org %s", tc.name, version, got, res.IsError, tc.wantRole, tc.scope, key.orgID)
				}
				calls := maps.Clone(mcpDataToolCalls)
				calls[mcpserver.ToolListWatchlistItems] = map[string]any{
					"watchlist_id": f.watchlist(t, key.orgID, "each key", cveItem("CVE-2021-44228")).String()}
				if tc.scope == "watch" {
					// A watch-scope key is not offered the rule tools, and cannot call them.
					for name, args := range mcpRuleToolCalls {
						assertUnknownTool(t, tc.name, session, name, args)
					}
				} else {
					maps.Copy(calls, mcpRuleToolCalls)
				}
				for _, name := range wantTools {
					if _, ok := calls[name]; !ok && name != mcpserver.ToolWhoami {
						t.Fatalf("no call of %s", name)
					}
				}
				for name, args := range calls {
					if res, got := callMCPTool(t, session, name, args); res.IsError {
						t.Errorf("%s (protocol %q): %s failed: %v", tc.name, version, name, got)
					}
				}
				if res, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "no_such_tool"}); err == nil && !res.IsError {
					t.Errorf("%s (protocol %q): a tool that does not exist was called", tc.name, version)
				}
			}
		}
	})

	t.Run("check verdicts and advisory detail on the corpus", func(t *testing.T) {
		key := f.keyInNewOrg(t, "owner", "member", "watch")
		session, _ := connectWithKey(t, t.Context(), endpoint, key.raw, "")
		now := time.Now().UTC().Truncate(time.Second)
		check := func(t *testing.T, items ...any) map[string]map[string]any {
			t.Helper()
			res, got := callMCPTool(t, session, mcpserver.ToolCheckComponents, map[string]any{"items": items})
			if res.IsError {
				t.Fatalf("check failed: %v", got)
			}
			return checkAnswers(t, got)
		}

		f.setFeedState(t, now, now.Add(-time.Hour))
		res, got := callMCPTool(t, session, mcpserver.ToolCheckComponents, map[string]any{"items": []any{
			nodeCPE("affected", "24.22.0"), nodeCPE("fixed", "24.22.1"),
			map[string]any{"id": "unresolved", "cpe": "cpe:2.3:a:fastify:fastify:*:*:*:*:*:*:*:*", "version": "5.12.6"},
			map[string]any{"id": "invalid", "purl": "pkg:npm/lodash"},
		}})
		if res.IsError || got["data_complete"] != true || got["answered"] != float64(4) {
			t.Fatalf("check = %v (error %v), want four answers on complete data", got, res.IsError)
		}
		if exploit, _ := got["exploit_data"].(map[string]any); exploit["stale"] != false {
			t.Errorf("exploit_data = %v, want fresh", got["exploit_data"])
		}
		answers := checkAnswers(t, got)
		affected := answers["affected"]
		fix := listedAdvisory(affected, "CVE-2026-111497")
		if affected["status"] != "affected" || fix == nil || fix["fixed_version"] != "24.22.1" || fix["fix_major"] != "same" {
			t.Errorf("affected item = %v, want CVE-2026-111497 with its candidate fix 24.22.1", affected)
		}
		if a := answers["fixed"]; a["status"] != "not_affected" || a["data_complete"] != true {
			t.Errorf("fixed item = %v, want not_affected on complete data", a)
		}
		if a := answers["unresolved"]; a["status"] != "unresolved" || listedAdvisory(a, "CVE-2026-107832")["reason"] != "cna_cannot_clear" {
			t.Errorf("unresolved item = %v, want unresolved with CVE-2026-107832 cna_cannot_clear", a)
		}
		if a := answers["invalid"]; a["status"] != "invalid" || a["component"] != nil || errorCode(a) == "" {
			t.Errorf("invalid item = %v, want invalid with an error code and no component", a)
		}

		// The advisory's detail carries its ranges, including last_affected.
		res, detail := callMCPTool(t, session, mcpserver.ToolGetAdvisory, map[string]any{"id": "CVE-2021-44228"})
		found := false
		for _, e := range detail["affected_packages"].([]any) {
			p := e.(map[string]any)
			if p["package"] == "com.guicedee.services:log4j-core" && p["last_affected"] == "1.2.1.2-jre17" {
				found = true
			}
		}
		if res.IsError || !found {
			t.Errorf("get_advisory CVE-2021-44228 = %v, want the range with last_affected 1.2.1.2-jre17", detail["affected_packages"])
		}

		// An advisory missing from an item's list never reads as cleared: the Ubuntu php8.5
		// item lists its three records, not the Node advisory the corpus also holds.
		php := check(t, map[string]any{"id": "php", "ecosystem": "Ubuntu:26.04:LTS", "name": "php8.5", "version": "8.5.4-0ubuntu1.4"})["php"]
		if php["status"] != "affected" || listedAdvisory(php, "CVE-2026-111497") != nil || len(php["advisories"].([]any)) != 3 {
			t.Errorf("php item = %v, want affected with its three records and no other", php)
		}
		raw, _ := json.Marshal(php)
		for _, cleared := range []string{`"status":"not_affected"`, `"verdict":"not_affected"`, `"status":"no_advisory_found"`} {
			if strings.Contains(string(raw), cleared) {
				t.Errorf("the php item holds %s", cleared)
			}
		}

		// Stale exploitation data qualifies priority only.
		f.setFeedState(t, now, now.Add(-4*24*time.Hour))
		res, got = callMCPTool(t, session, mcpserver.ToolCheckComponents, map[string]any{"items": []any{nodeCPE("fixed", "24.22.1")}})
		if exploit, _ := got["exploit_data"].(map[string]any); res.IsError || exploit["stale"] != true || got["data_complete"] != true {
			t.Errorf("stale exploit data: %v (error %v), want stale with complete data", got, res.IsError)
		}

		// A package feed that has not succeeded for 8 days is incomplete.
		f.setFeedState(t, now.Add(-8*24*time.Hour), now)
		res, got = callMCPTool(t, session, mcpserver.ToolCheckComponents, map[string]any{"items": []any{nodeCPE("fixed", "24.22.1")}})
		a := checkAnswers(t, got)["fixed"]
		feeds, _ := got["incomplete_feeds"].([]any)
		var names []string
		for _, e := range feeds {
			names = append(names, e.(map[string]any)["name"].(string))
		}
		if res.IsError || got["data_complete"] != false || a["status"] != "cannot_evaluate" || a["reason"] != "data_incomplete" || !slices.Contains(names, "nvd") {
			t.Errorf("incomplete feeds: %v (error %v), want cannot_evaluate data_incomplete with nvd incomplete", got, res.IsError)
		}
		f.setFeedState(t, now, now)
	})

	t.Run("a targeted check on the corpus carries each item's target block", func(t *testing.T) {
		key := f.keyInNewOrg(t, "owner", "viewer", "full")
		session, _ := connectWithKey(t, t.Context(), endpoint, key.raw, "")
		const target = "CVE-2026-109618"
		res, got := callMCPTool(t, session, mcpserver.ToolCheckComponents, map[string]any{"target_id": target, "items": []any{
			map[string]any{"id": "php", "ecosystem": "Ubuntu:26.04:LTS", "name": "php8.5", "version": "8.5.4-0ubuntu1.4"},
			nodeCPE("node", "24.22.0"),
			map[string]any{"id": "invalid", "purl": "pkg:npm/lodash"},
		}})
		if res.IsError || got["answered"] != float64(3) {
			t.Fatalf("targeted check = %v (error %v), want three answers", got, res.IsError)
		}
		answers := checkAnswers(t, got)
		for id, item := range answers {
			block, err := json.Marshal(item["target"])
			if err != nil {
				t.Fatalf("marshal target: %v", err)
			}
			t.Logf("item %s: target block of %d characters: %s", id, len(block), block)
		}
		php := answers["php"]
		listed := listedAdvisory(php, ubuntuPHPAdvisory1)
		if php["status"] != "affected" || listed == nil {
			t.Fatalf("php item = %v, want affected with %s listed", php, ubuntuPHPAdvisory1)
		}
		// The affected record carries what its listed advisory carries.
		want := map[string]any{"id": target, "evaluated": true, "records": []any{map[string]any{
			"advisory_id": ubuntuPHPAdvisory1, "cve_ids": []any{target}, "disposition": "affected", "reason": nil,
			"fixed_version": ubuntuPHPFix, "fix_major": listed["fix_major"], "fix_ecosystem": "Ubuntu:26.04:LTS", "priority": listed["priority"],
		}}}
		if !reflect.DeepEqual(php["target"], want) {
			t.Errorf("php target = %v, want %v", php["target"], want)
		}
		if a := answers["node"]; !reflect.DeepEqual(a["target"], map[string]any{"id": target, "evaluated": true, "records": []any{}}) {
			t.Errorf("node target = %v, want evaluated with no record", a["target"])
		}
		if a := answers["invalid"]; a["status"] != "invalid" ||
			!reflect.DeepEqual(a["target"], map[string]any{"id": target, "evaluated": false, "records": []any{}}) {
			t.Errorf("invalid item = %v, want invalid with a target block that is not evaluated", a)
		}
	})

	t.Run("rule tools against saved and unsaved rules", func(t *testing.T) {
		testMCPHTTPRuleTools(t, f, endpoint)
	})

	t.Run("a distribution's fix status keeps the release stream and package kind", func(t *testing.T) {
		key := f.keyInNewOrg(t, "owner", "viewer", "full")
		session, _ := connectWithKey(t, t.Context(), endpoint, key.raw, "")
		res, got := callMCPTool(t, session, mcpserver.ToolGetFixStatus, map[string]any{"cve_id": "CVE-2025-14174"})
		if res.IsError {
			t.Fatalf("get_fix_status = %v, want an answer", got)
		}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.ts.URL+"/api/v1/cves/CVE-2025-14174/fix-status", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+key.raw)
		resp, err := f.ts.Client().Do(req) //nolint:gosec // G704 false positive: the URL is an httptest.Server
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close() //nolint:errcheck
		var rest CVEFixStatus
		if err := json.NewDecoder(resp.Body).Decode(&rest); err != nil || len(rest.Releases) == 0 {
			t.Fatalf("REST fix status: %v, %d releases", err, len(rest.Releases))
		}
		releases := got["releases"].([]any)
		// The corpus gives this CVE Debian and Ubuntu tracker records and Red Hat data.
		streams := map[string]bool{}
		for _, e := range releases {
			streams[e.(map[string]any)["ecosystem"].(string)] = true
		}
		for _, want := range []string{"Debian:12", "Ubuntu:22.04:LTS", "Red Hat:enterprise_linux:8"} {
			if !streams[want] {
				t.Errorf("releases %v lack %s", streams, want)
			}
		}
		if len(releases) != len(rest.Releases) {
			t.Fatalf("%d releases, REST has %d", len(releases), len(rest.Releases))
		}
		for i, e := range releases {
			rel, want := e.(map[string]any), rest.Releases[i]
			if rel["ecosystem"] != want.Ecosystem || rel["status"] != want.Status || rel["package_entry_count"] != float64(len(want.Packages)) {
				t.Errorf("release %d = %v, REST %s %s with %d entries", i, rel, want.Ecosystem, want.Status, len(want.Packages))
				continue
			}
			// Each entry shown is one of the release's REST entries, in their order, with its
			// package kind and source.
			next := 0
			for _, p := range rel["packages"].([]any) {
				pkg := p.(map[string]any)
				for next < len(want.Packages) && (pkg["name"] != want.Packages[next].Name || pkg["source"] != want.Packages[next].Source ||
					pkg["status"] != want.Packages[next].Status || pkg["package_kind"] != want.Packages[next].PackageKind) {
					next++
				}
				if next == len(want.Packages) {
					t.Errorf("release %s entry %v is not among the REST entries in order", want.Ecosystem, pkg)
					break
				}
				next++
			}
			if kept := len(rel["packages"].([]any)); int(rel["packages_omitted"].(float64))+kept != len(want.Packages) {
				t.Errorf("release %s: %d kept + %v omitted, REST has %d", want.Ecosystem, kept, rel["packages_omitted"], len(want.Packages))
			}
		}
	})

	t.Run("check accounting and an inner rate limit refusal", func(t *testing.T) {
		key := f.keyInNewOrg(t, "owner", "member", "full")
		before := f.tokens(key.orgID, 10)
		session, rec := connectWithKey(t, t.Context(), endpoint, key.raw, "")
		if res, got := callMCPTool(t, session, mcpserver.ToolCheckComponents, mcpDataToolCalls[mcpserver.ToolCheckComponents]); res.IsError {
			t.Fatalf("check failed: %v", got)
		}
		for _, name := range []string{mcpserver.ToolSearchAdvisories, mcpserver.ToolGetAdvisory, mcpserver.ToolGetFixStatus} {
			if res, got := callMCPTool(t, session, name, mcpDataToolCalls[name]); res.IsError {
				t.Fatalf("%s failed: %v", name, got)
			}
		}
		// Each message that is not a tools/call spends one token; the check spends one for its
		// one attempt; the three advisory reads spend none.
		exchanges := rec.take()
		if want, spent := charged(exchanges)+1, before-f.tokens(key.orgID, 10); spent != want {
			t.Errorf("spent %v tokens over %+v, want %v", spent, exchanges, want)
		}

		// 12 a minute: a burst of 2, which connecting and one check spend.
		orgID, userID := f.newOrg(t, "owner", 12)
		limited := f.newKey(t, orgID, userID, "member", "full")
		session, _ = connectWithKey(t, t.Context(), endpoint, limited.raw, "")
		if res, got := callMCPTool(t, session, mcpserver.ToolCheckComponents, mcpDataToolCalls[mcpserver.ToolCheckComponents]); res.IsError {
			t.Fatalf("first check failed: %v", got)
		}
		res, got := callMCPTool(t, session, mcpserver.ToolCheckComponents, mcpDataToolCalls[mcpserver.ToolCheckComponents])
		causes, _ := got["causes"].([]any)
		if !res.IsError || got["kind"] != "partial" || got["answered"] != float64(0) || len(causes) != 1 {
			t.Fatalf("inner 429: %v (error %v), want a partial result with one cause", got, res.IsError)
		}
		if c := causes[0].(map[string]any); c["status"] != float64(429) || c["type"] != problemTypeRateLimited || c["retry_after_seconds"] != float64(5) {
			t.Errorf("cause = %v, want 429 rate_limited with retry_after_seconds 5", c)
		}
		if res, got := callMCPTool(t, session, mcpserver.ToolGetAdvisory, mcpDataToolCalls[mcpserver.ToolGetAdvisory]); res.IsError {
			t.Errorf("an advisory read with the bucket empty failed: %v", got)
		}
	})

	t.Run("a disconnect cancels a held check", func(t *testing.T) {
		for _, version := range []string{"", mcpLegacyProtocol} {
			entered := make(chan struct{}, 1)
			cancelled := make(chan error, 1)
			gated := f.endpointServer(t, f.srv.lookupAPIKeyIdentity, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !strings.HasSuffix(r.URL.Path, "/check") {
					f.srv.rootRouter.ServeHTTP(w, r)
					return
				}
				entered <- struct{}{}
				<-r.Context().Done()
				cancelled <- r.Context().Err()
			}))
			key := f.keyInNewOrg(t, "owner", "member", "full")
			session, _ := connectWithKey(t, t.Context(), gated.URL+"/api/v1/mcp", key.raw, version)
			// The call has its own bound, and the worker waits for the gate or that bound, so
			// neither can block the test; both are released when the subtest ends.
			callCtx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			workerDone := make(chan struct{})
			t.Cleanup(func() {
				cancel()
				<-workerDone
			})
			go func() {
				defer close(workerDone)
				select {
				case <-entered:
					cancel()
				case <-callCtx.Done():
				}
			}()
			if _, err := session.CallTool(callCtx, &mcp.CallToolParams{Name: mcpserver.ToolCheckComponents,
				Arguments: mcpDataToolCalls[mcpserver.ToolCheckComponents]}); err == nil {
				t.Errorf("protocol %q: the call returned no error after its client went away", version)
			}
			select {
			case err := <-cancelled:
				if !errors.Is(err, context.Canceled) {
					t.Errorf("protocol %q: inner check ended with %v, want context.Canceled", version, err)
				}
			case <-time.After(10 * time.Second):
				t.Errorf("protocol %q: the inner check was not cancelled after the disconnect", version)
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

	t.Run("the alert event feed polled through list_alert_events", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		// 600 a minute: a burst of 100, so the polls below never meet the limiter.
		orgID, userID := f.newOrg(t, "owner", 600)
		key := f.newKey(t, orgID, userID, "member", "watch")
		wl := f.watchlist(t, orgID, "feed", cveItem("CVE-2021-44228"))
		rule, err := f.db.CreateAlertRule(ctx, orgID, store.CreateAlertRuleParams{Name: "<b>Feed</b> rule", Logic: "and",
			Conditions: json.RawMessage(`[{"field":"cvss_v3_score","operator":"gte","value":0}]`), WatchlistIds: []uuid.UUID{wl}, Status: "active"})
		if err != nil {
			t.Fatalf("create rule: %v", err)
		}
		// The last CVE is not in the corpus, so its event has no CVE data.
		cves := []string{"CVE-2021-44228", "CVE-2025-14174", "CVE-2099-0001"}
		event := map[string]string{}
		for _, cve := range cves {
			id, _, err := f.db.RecordAlertEvent(ctx, orgID, rule.ID, cve, "hash-1", testutil.FirePayload(cve), nil)
			if err != nil {
				t.Fatalf("record event %s: %v", cve, err)
			}
			event[cve] = id.String()
		}
		session, _ := connectWithKey(t, t.Context(), endpoint, key.raw, "")
		polls := 0
		poll := func(t *testing.T, args map[string]any) (map[string]any, []map[string]any) {
			t.Helper()
			polls++
			res, got := callMCPTool(t, session, mcpserver.ToolListAlertEvents, args)
			if res.IsError {
				t.Fatalf("list_alert_events %v: %v", args, got)
			}
			var entries []map[string]any
			for _, e := range got["items"].([]any) {
				entries = append(entries, e.(map[string]any))
			}
			return got, entries
		}
		ids := func(entries []map[string]any) []string {
			var out []string
			for _, e := range entries {
				out = append(out, e["id"].(string))
			}
			return out
		}
		// A poller's copy, upserted by event id.
		upsert := func(copy map[string]map[string]any, entries []map[string]any) {
			for _, e := range entries {
				copy[e["id"].(string)] = e
			}
		}
		live := map[string]map[string]any{}

		// A first poll and a resumed one, to the end.
		first, firstEntries := poll(t, map[string]any{"limit": 2})
		upsert(live, firstEntries)
		if !slices.Equal(ids(firstEntries), []string{event[cves[0]], event[cves[1]]}) || first["caught_up"] != false || first["limit_used"] != float64(2) {
			t.Fatalf("first poll %v, want the first two events, not caught up", first)
		}
		older, _ := first["next_after"].(string)
		e1 := firstEntries[0]
		matches, _ := e1["matched_watchlist_items"].([]any)
		if e1["rule_name"] != "Feed rule" || e1["rule_deleted"] != false || e1["open"] != true || e1["in_cisa_kev"] == nil ||
			!strings.HasSuffix(e1["url"].(string), "/cves/CVE-2021-44228") || len(matches) != 1 {
			t.Errorf("first event %v, want its cleaned rule name, open, its CVE data and one matched item", e1)
		} else if m := matches[0].(map[string]any); m["item_type"] != "cve" || m["cve_id"] != "CVE-2021-44228" || m["watchlist_id"] != wl.String() {
			t.Errorf("matched item %v, want the feed watchlist's CVE item", m)
		}
		if m, ok := firstEntries[1]["matched_watchlist_items"].([]any); !ok || len(m) != 0 || firstEntries[1]["matched_watchlist_items_omitted"] != float64(0) {
			t.Errorf("second event %v, want no matched item ([] and 0)", firstEntries[1])
		}
		second, secondEntries := poll(t, map[string]any{"limit": 2, "after": older})
		upsert(live, secondEntries)
		if !slices.Equal(ids(secondEntries), []string{event[cves[2]]}) || second["caught_up"] != true {
			t.Fatalf("resumed poll %v, want the third event, caught up", second)
		}
		for _, k := range []string{"severity", "in_cisa_kev", "epss"} {
			if v, present := secondEntries[0][k]; !present || v != nil {
				t.Errorf("an event whose CVE is not in the corpus: %s = %v (present %v), want null", k, v, present)
			}
		}
		end, _ := second["next_after"].(string)

		// Nothing new: no entry, and the server's position.
		idle, idleEntries := poll(t, map[string]any{"after": end})
		if len(idleEntries) != 0 || idle["caught_up"] != true || idle["next_after"] != end {
			t.Errorf("poll with nothing new %v, want no entry, caught up, next_after %s", idle, end)
		}

		// Resolved and reopened between two polls: one entry, in its current state.
		if _, err := f.db.ResolveAlertEvent(ctx, rule.ID, orgID, cves[0], nil, nil); err != nil {
			t.Fatalf("resolve: %v", err)
		}
		if _, _, err := f.db.RecordAlertEvent(ctx, orgID, rule.ID, cves[0], "hash-1", testutil.FirePayload(cves[0]), nil); err != nil {
			t.Fatalf("reopen: %v", err)
		}
		reopened, reopenedEntries := poll(t, map[string]any{"after": end})
		upsert(live, reopenedEntries)
		if !slices.Equal(ids(reopenedEntries), []string{event[cves[0]]}) || reopenedEntries[0]["open"] != true || reopenedEntries[0]["times_fired"] != float64(2) {
			t.Fatalf("poll after a resolve and a reopen %v, want the event once, open, fired twice", reopenedEntries)
		}
		end, _ = reopened["next_after"].(string)

		// Filters apply to the current state: a resolve shows to state closed and to no filter,
		// and not to state open.
		if _, err := f.db.ResolveAlertEvent(ctx, rule.ID, orgID, cves[1], nil, nil); err != nil {
			t.Fatalf("resolve: %v", err)
		}
		if _, closed := poll(t, map[string]any{"state": "closed"}); !slices.Equal(ids(closed), []string{event[cves[1]]}) || closed[0]["open"] != false {
			t.Errorf("state closed from the start %v, want only the resolved event", closed)
		}
		if _, open := poll(t, map[string]any{"state": "open", "after": end}); len(open) != 0 {
			t.Errorf("state open after the resolve %v, want no entry", open)
		}
		_, resolved := poll(t, map[string]any{"after": end})
		upsert(live, resolved)
		if !slices.Equal(ids(resolved), []string{event[cves[1]]}) || resolved[0]["open"] != false {
			t.Errorf("unfiltered poll after the resolve %v, want the resolved event", resolved)
		}

		// A poller that replays from an older position after an interruption converges on the
		// same copy when it upserts by id.
		replayed := map[string]map[string]any{}
		upsert(replayed, firstEntries)
		after := older
		for range 5 {
			got, entries := poll(t, map[string]any{"limit": 2, "after": after})
			upsert(replayed, entries)
			after, _ = got["next_after"].(string)
			if got["caught_up"] == true {
				break
			}
		}
		if len(replayed) != len(cves) || len(live) != len(cves) {
			t.Fatalf("copies hold %d and %d events, want %d", len(replayed), len(live), len(cves))
		}
		for id, want := range live {
			got := replayed[id]
			for _, k := range []string{"cve_id", "open", "times_fired", "last_fired_at"} {
				if got[k] != want[k] {
					t.Errorf("event %s: replayed %s = %v, live copy %v", id, k, got[k], want[k])
				}
			}
		}

		// Each call's access-log line reaches the endpoint's logger.
		if n := f.mcpToolCallLines(t, key.id)[mcpserver.ToolListAlertEvents]; n != polls {
			t.Errorf("%d access-log lines for list_alert_events, want %d", n, polls)
		}
	})

	t.Run("watchlists and their items through the tools", func(t *testing.T) {
		t.Parallel()
		key := f.keyInNewOrg(t, "owner", "viewer", "full")
		eco, pkg, cpe := "PyPI", "requests", "cpe:2.3:a:apache:http_server"
		olderWL := f.watchlist(t, key.orgID, "older")
		wl := f.watchlist(t, key.orgID, "<i>Prod</i> deps",
			store.CreateWatchlistItemParams{ItemType: "package", Ecosystem: &eco, PackageName: &pkg},
			store.CreateWatchlistItemParams{ItemType: "cpe", CpeNormalized: &cpe},
			cveItem("CVE-2021-44228"))
		other := f.keyInNewOrg(t, "owner", "member", "full")
		theirs := f.watchlist(t, other.orgID, "theirs", cveItem("CVE-2021-44228"))
		session, _ := connectWithKey(t, t.Context(), endpoint, key.raw, "")

		// Newest first, one a page.
		res, got := callMCPTool(t, session, mcpserver.ToolListWatchlists, map[string]any{"limit": 1})
		items, _ := got["items"].([]any)
		next, _ := got["next_cursor"].(string)
		if res.IsError || len(items) != 1 || next == "" {
			t.Fatalf("first watchlist page %v, want one entry and a next_cursor", got)
		}
		if w := items[0].(map[string]any); w["id"] != wl.String() || w["name"] != "Prod deps" || w["item_count"] != float64(3) ||
			!strings.HasSuffix(w["url"].(string), "/watchlists/"+wl.String()) {
			t.Errorf("newest watchlist %v, want %s named Prod deps with 3 items and its link", w, wl)
		}
		res, got = callMCPTool(t, session, mcpserver.ToolListWatchlists, map[string]any{"limit": 1, "cursor": next})
		items, _ = got["items"].([]any)
		if _, more := got["next_cursor"]; res.IsError || len(items) != 1 || items[0].(map[string]any)["id"] != olderWL.String() || more {
			t.Errorf("second watchlist page %v, want the older watchlist and no next_cursor", got)
		}

		// Items by type.
		for typ, value := range map[string]string{"package": "PyPI/requests", "cpe": cpe, "cve": "CVE-2021-44228"} {
			res, got := callMCPTool(t, session, mcpserver.ToolListWatchlistItems, map[string]any{"watchlist_id": wl.String(), "item_type": typ})
			items, _ := got["items"].([]any)
			if res.IsError || len(items) != 1 {
				t.Errorf("item_type %s: %v, want one item", typ, got)
				continue
			}
			if item := items[0].(map[string]any); item["item_type"] != typ || item["value"] != value {
				t.Errorf("item_type %s: item %v, want value %s", typ, item, value)
			}
		}
		if res, got := callMCPTool(t, session, mcpserver.ToolListWatchlistItems, map[string]any{"watchlist_id": wl.String()}); res.IsError || len(got["items"].([]any)) != 3 {
			t.Errorf("unfiltered items %v, want all three", got)
		}

		// Another org's watchlist does not exist in the caller's org.
		res, got = callMCPTool(t, session, mcpserver.ToolListWatchlistItems, map[string]any{"watchlist_id": theirs.String()})
		if !res.IsError || got["kind"] != "problem" || got["status"] != float64(http.StatusNotFound) {
			t.Errorf("another org's watchlist: %v, want a problem 404", got)
		}
	})

	t.Run("write tools through deployments that name them", func(t *testing.T) {
		t.Parallel()
		testMCPHTTPWriteTools(t, f, endpoint)
	})
}
