// ABOUTME: TestMCPHTTP's write tool cases: servers whose MCP_WRITE_TOOLS name them, over the corpus database, with
// ABOUTME: discovery and refusal per key, real adds and removes, cross-org IDs, audit rows, and strict JSON for tool calls.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/scarson/cvert-ops/internal/audit"
	"github.com/scarson/cvert-ops/internal/config"
	logpkg "github.com/scarson/cvert-ops/internal/log"
	"github.com/scarson/cvert-ops/internal/mcpserver"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// mcpWriteServer is a server over the fixture's database whose configuration names write
// tools, with its own logger, audit writer and frozen org rate limiter clock.
type mcpWriteServer struct {
	srv      *Server
	endpoint string
	logs     *testutil.CapturedLog
	audit    *audit.Writer
	frozen   time.Time
}

// writeServer starts a server over f's database with MCP enabled and writeTools named.
func (f *mcpHTTPFixture) writeServer(t *testing.T, writeTools ...string) *mcpWriteServer {
	t.Helper()
	logs := &testutil.CapturedLog{}
	logger := slog.New(logpkg.NewHandler(slog.NewJSONHandler(logs, nil)))
	frozen := time.Now()
	writer := audit.NewWriter(f.db.Store, logger)
	cfg := &config.Config{JWTSecret: "mcp-http-write-test-secret", MCPEnabled: true, MCPWriteTools: writeTools} //nolint:exhaustruct,gosec // test: the secret of a test server
	srv, err := NewServer(f.db.Store, cfg, ServerDeps{MCPLogger: logger, AuditWriter: writer, OrgRateLimitClock: func() time.Time { return frozen }})
	if err != nil {
		t.Fatalf("NewServer with write tools %q: %v", writeTools, err)
	}
	t.Cleanup(srv.Close)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &mcpWriteServer{srv: srv, endpoint: ts.URL + "/api/v1/mcp", logs: logs, audit: writer, frozen: frozen}
}

// tokens returns the tokens left in orgID's bucket of this server's limiter.
func (ws *mcpWriteServer) tokens(orgID uuid.UUID) float64 {
	return orgTokens(ws.srv, orgID, ws.frozen, 1000)
}

// watchlistItemIDs returns the live items of a watchlist as type:value strings, sorted.
func (f *mcpHTTPFixture) watchlistItemIDs(t *testing.T, orgID, watchlistID uuid.UUID) []string {
	t.Helper()
	items, err := f.db.ListWatchlistItems(context.Background(), orgID, watchlistID, nil, nil, 100)
	if err != nil {
		t.Fatalf("list watchlist items: %v", err)
	}
	var out []string
	for _, it := range items {
		switch {
		case it.CveID.Valid:
			out = append(out, "cve:"+it.CveID.String)
		case it.CpeNormalized.Valid:
			out = append(out, "cpe:"+it.CpeNormalized.String)
		default:
			out = append(out, "package:"+it.Ecosystem.String+"/"+it.PackageName.String)
		}
	}
	slices.Sort(out)
	return out
}

// onlyItemID returns the ID of the one live item of a watchlist.
func (f *mcpHTTPFixture) onlyItemID(t *testing.T, orgID, watchlistID uuid.UUID) string {
	t.Helper()
	items, err := f.db.ListWatchlistItems(context.Background(), orgID, watchlistID, nil, nil, 10)
	if err != nil || len(items) != 1 {
		t.Fatalf("items of watchlist %s: %v, %v; want one", watchlistID, items, err)
	}
	return items[0].ID.String()
}

// assertUnknownTool calls name, which the session is not offered, and requires the SDK's
// refusal of an unknown tool: a JSON-RPC invalid-parameters error that names it.
func assertUnknownTool(t *testing.T, label string, session *mcp.ClientSession, name string, args map[string]any) {
	t.Helper()
	res, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: args})
	var wire *jsonrpc.Error
	if !errors.As(err, &wire) || wire.Code != jsonrpc.CodeInvalidParams || !strings.Contains(wire.Message, `unknown tool "`+name+`"`) {
		t.Errorf("%s: calling %s gave result %v, error %v; want the JSON-RPC invalid-parameters error for an unknown tool", label, name, res, err)
	}
}

// writeToolsListed returns the write tools a session lists, in the order listed.
func writeToolsListed(t *testing.T, session *mcp.ClientSession) []string {
	t.Helper()
	list, err := session.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatalf("list tools: %v", err)
	}
	var names []string
	for _, tool := range list.Tools {
		if tool.Name == mcpserver.ToolAddWatchlistItem || tool.Name == mcpserver.ToolRemoveWatchlistItem {
			names = append(names, tool.Name)
		}
	}
	return names
}

// writeToolsOffered returns whoami's write_tools_offered.
func writeToolsOffered(t *testing.T, session *mcp.ClientSession) []string {
	t.Helper()
	got := toolResultObject(t, callWhoami(t, t.Context(), session))
	var names []string
	for _, v := range got["write_tools_offered"].([]any) {
		names = append(names, v.(string))
	}
	return names
}

func testMCPHTTPWriteTools(t *testing.T, f *mcpHTTPFixture, defaultEndpoint string) {
	add, remove := mcpserver.ToolAddWatchlistItem, mcpserver.ToolRemoveWatchlistItem
	both := f.writeServer(t, add, remove)
	addOnly := f.writeServer(t, add)
	removeOnly := f.writeServer(t, remove)

	// key creates an org whose member has memberRole, at a high rate limit, and a key in it.
	key := func(t *testing.T, memberRole, keyRole, scope string) mcpKey {
		t.Helper()
		orgID, userID := f.newOrg(t, memberRole, 6000)
		return f.newKey(t, orgID, userID, keyRole, scope)
	}
	addArgs := func(wl uuid.UUID, cve string) map[string]any {
		return map[string]any{"watchlist_id": wl.String(), "cve_id": cve}
	}
	removeArgs := func(wl uuid.UUID, item string) map[string]any {
		return map[string]any{"watchlist_id": wl.String(), "item_id": item}
	}

	t.Run("a package at a version, by fields and by package URL", func(t *testing.T) {
		k := key(t, "owner", "member", "full")
		wl := f.watchlist(t, k.orgID, "versions", cveItem("CVE-2021-44228"))
		session, _ := connectWithKey(t, t.Context(), both.endpoint, k.raw, "")
		for i, args := range []map[string]any{
			{"purl": "pkg:npm/%40scope/lib@1.0.0"},
			{"ecosystem": "npm", "package_name": "@scope/lib", "version": "1.0.1"},
			{"ecosystem": "npm", "package_name": "@scope/lib", "version": "1.0.0"},
		} {
			args["watchlist_id"] = wl.String()
			res, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: add, Arguments: args})
			if err != nil {
				t.Fatalf("add %v: %v", args, err)
			}
			got := toolResultObject(t, res)
			if present := i == 2; got["already_present"] != present {
				t.Errorf("add %v: %v, want already_present %v", args, got, present)
			}
		}
		if got := f.watchlistItemIDs(t, k.orgID, wl); len(got) != 3 {
			t.Errorf("the watchlist holds %q, want the CVE and two versions", got)
		}
	})

	t.Run("discovery and eligibility", func(t *testing.T) {
		for _, tc := range []struct {
			name                       string
			memberRole, keyRole, scope string
			eligible                   bool
		}{
			{"full-scope member", "owner", "member", "full", true},
			{"full-scope admin", "owner", "admin", "full", true},
			{"watch member", "admin", "member", "watch", true},
			{"full-scope viewer", "owner", "viewer", "full", false},
			{"watch key whose creator is now a viewer", "viewer", "member", "watch", false},
		} {
			k := key(t, tc.memberRole, tc.keyRole, tc.scope)
			wl := f.watchlist(t, k.orgID, "eligibility", cveItem("CVE-2021-44228"))
			itemID := f.onlyItemID(t, k.orgID, wl)
			for _, ws := range []struct {
				name   string
				server *mcpWriteServer
				want   []string
			}{{"both", both, []string{add, remove}}, {"add only", addOnly, []string{add}}, {"remove only", removeOnly, []string{remove}}} {
				session, _ := connectWithKey(t, t.Context(), ws.server.endpoint, k.raw, "")
				want := ws.want
				if !tc.eligible {
					want = nil
				}
				if got := writeToolsListed(t, session); !slices.Equal(got, want) {
					t.Errorf("%s on %s: lists %q, want %q", tc.name, ws.name, got, want)
				}
				if got := writeToolsOffered(t, session); !slices.Equal(got, want) {
					t.Errorf("%s on %s: whoami write_tools_offered %q, want %q", tc.name, ws.name, got, want)
				}
				// A tool this key is not offered cannot be called: the SDK refuses it as unknown,
				// with no inner request and no change. Each such call spends one token.
				before, refused := ws.server.tokens(k.orgID), 0.0
				for _, name := range []string{add, remove} {
					if slices.Contains(want, name) {
						continue
					}
					args := addArgs(wl, "CVE-2026-0001")
					if name == remove {
						args = removeArgs(wl, itemID)
					}
					assertUnknownTool(t, tc.name+" on "+ws.name, session, name, args)
					refused++
				}
				if spent := before - ws.server.tokens(k.orgID); spent != refused {
					t.Errorf("%s on %s: %v refused calls spent %v tokens, want one each", tc.name, ws.name, refused, spent)
				}
			}
			if got := f.watchlistItemIDs(t, k.orgID, wl); !slices.Equal(got, []string{"cve:CVE-2021-44228"}) {
				t.Errorf("%s: watchlist holds %q after refused calls, want it unchanged", tc.name, got)
			}
		}
		// The default deployment offers and accepts neither.
		k := key(t, "owner", "member", "full")
		session, _ := connectWithKey(t, t.Context(), defaultEndpoint, k.raw, "")
		if got := writeToolsListed(t, session); got != nil {
			t.Errorf("default deployment lists %q", got)
		}
		wl := f.watchlist(t, k.orgID, "default", cveItem("CVE-2021-44228"))
		before := f.tokens(k.orgID, 1000)
		for name, args := range map[string]map[string]any{add: addArgs(wl, "CVE-2026-0001"), remove: removeArgs(wl, f.onlyItemID(t, k.orgID, wl))} {
			assertUnknownTool(t, "default deployment", session, name, args)
		}
		if spent := before - f.tokens(k.orgID, 1000); spent != 2 {
			t.Errorf("default deployment: 2 refused calls spent %v tokens, want one each", spent)
		}
		if got := f.watchlistItemIDs(t, k.orgID, wl); !slices.Equal(got, []string{"cve:CVE-2021-44228"}) {
			t.Errorf("default deployment: watchlist holds %q, want it unchanged", got)
		}
	})

	t.Run("real writes, attributed to the key", func(t *testing.T) {
		for _, tc := range []struct{ name, memberRole, scope string }{
			{"full-scope member", "owner", "full"},
			{"watch member", "admin", "watch"},
		} {
			k := key(t, tc.memberRole, "member", tc.scope)
			wl := f.watchlist(t, k.orgID, "writes")
			session, _ := connectWithKey(t, t.Context(), both.endpoint, k.raw, "")

			res, got := callMCPTool(t, session, add, addArgs(wl, "cve-2026-109618"))
			item, _ := got["item"].(map[string]any)
			itemID, _ := item["id"].(string)
			if res.IsError || got["already_present"] != false || item["cve_id"] != "CVE-2026-109618" || itemID == "" {
				t.Fatalf("%s: add = %v (error %v), want the stored item", tc.name, got, res.IsError)
			}
			res, got = callMCPTool(t, session, add, addArgs(wl, "CVE-2026-109618"))
			if res.IsError || got["already_present"] != true {
				t.Errorf("%s: second add = %v (error %v), want already_present", tc.name, got, res.IsError)
			}
			if items := f.watchlistItemIDs(t, k.orgID, wl); !slices.Equal(items, []string{"cve:CVE-2026-109618"}) {
				t.Errorf("%s: watchlist holds %q, want the one CVE", tc.name, items)
			}
			res, got = callMCPTool(t, session, remove, removeArgs(wl, itemID))
			if res.IsError || got["removed_item_id"] != itemID {
				t.Errorf("%s: remove = %v (error %v), want removed_item_id %s", tc.name, got, res.IsError, itemID)
			}
			res, got = callMCPTool(t, session, remove, removeArgs(wl, itemID))
			if !res.IsError || got["kind"] != "problem" || got["status"] != float64(http.StatusNotFound) || got["code"] != nil {
				t.Errorf("%s: second remove = %v, want a problem 404 with no code", tc.name, got)
			}
			// A refused add (an invalid CVE ID) writes nothing and logs no audit row.
			if res, got := callMCPTool(t, session, add, addArgs(wl, "CVE-26-1")); !res.IsError || got["kind"] != "invalid_input" {
				t.Errorf("%s: invalid add = %v, want invalid_input", tc.name, got)
			}
			if items := f.watchlistItemIDs(t, k.orgID, wl); items != nil {
				t.Errorf("%s: watchlist holds %q, want nothing", tc.name, items)
			}

			both.audit.Flush()
			rows, err := f.db.ListAuditEntries(context.Background(), store.AuditListParams{OrgID: k.orgID, EntityType: "watchlist_item",
				After: time.Now().Add(-time.Hour), Before: time.Now().Add(time.Hour), PageSize: 50})
			if err != nil {
				t.Fatalf("list audit entries: %v", err)
			}
			var actions []string
			for _, row := range rows {
				actions = append(actions, row.Action)
				if row.EntityID != itemID || row.ActorID == nil || *row.ActorID != k.userID || row.APIKeyID == nil || *row.APIKeyID != k.id || !row.Success {
					t.Errorf("%s: audit row %+v, want item %s by user %s with key %s", tc.name, row, itemID, k.userID, k.id)
				}
			}
			slices.Sort(actions)
			if !slices.Equal(actions, []string{"create", "delete"}) {
				t.Errorf("%s: audit actions %q, want one create and one delete (none for the duplicate or the refusals)", tc.name, actions)
			}
		}
	})

	t.Run("another org's IDs change nothing", func(t *testing.T) {
		k := key(t, "owner", "member", "full")
		other := key(t, "owner", "member", "full")
		own := f.watchlist(t, k.orgID, "own", cveItem("CVE-2021-44228"))
		theirs := f.watchlist(t, other.orgID, "theirs", cveItem("CVE-2021-44228"))
		theirItems, err := f.db.ListWatchlistItems(context.Background(), other.orgID, theirs, nil, nil, 10)
		if err != nil || len(theirItems) != 1 {
			t.Fatalf("their items: %v, %v", theirItems, err)
		}
		session, _ := connectWithKey(t, t.Context(), both.endpoint, k.raw, "")
		for name, args := range map[string]map[string]any{
			add:    addArgs(theirs, "CVE-2026-0001"),
			remove: removeArgs(theirs, theirItems[0].ID.String()),
		} {
			res, got := callMCPTool(t, session, name, args)
			if !res.IsError || got["kind"] != "problem" || got["status"] != float64(http.StatusNotFound) {
				t.Errorf("%s with another org's watchlist: %v, want a problem 404", name, got)
			}
		}
		res, got := callMCPTool(t, session, remove, removeArgs(own, theirItems[0].ID.String()))
		if !res.IsError || got["status"] != float64(http.StatusNotFound) {
			t.Errorf("remove of another org's item from an own watchlist: %v, want a problem 404", got)
		}
		for _, wl := range []struct {
			org, id uuid.UUID
		}{{k.orgID, own}, {other.orgID, theirs}} {
			if items := f.watchlistItemIDs(t, wl.org, wl.id); !slices.Equal(items, []string{"cve:CVE-2021-44228"}) {
				t.Errorf("watchlist %s holds %q, want it unchanged", wl.id, items)
			}
		}
	})

	t.Run("a tool call must be strict JSON", func(t *testing.T) {
		k := key(t, "owner", "member", "full")
		wl := f.watchlist(t, k.orgID, "strict")
		call := func(params string) string {
			return `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":` + params + `}`
		}
		args := func(members string) string {
			return `{"name":"add_watchlist_item","arguments":{"watchlist_id":"` + wl.String() + `",` + members + `}}`
		}
		for _, tc := range []struct{ name, body string }{
			{"repeated params", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"whoami"},"params":` + args(`"cve_id":"CVE-2026-0002"`) + `}`},
			{"repeated name", call(`{"name":"whoami","name":"add_watchlist_item","arguments":{"watchlist_id":"` + wl.String() + `","cve_id":"CVE-2026-0002"}}`)},
			{"repeated arguments", call(`{"name":"add_watchlist_item","arguments":{"watchlist_id":"` + wl.String() + `","cve_id":"CVE-2026-0002"},` +
				`"arguments":{"watchlist_id":"` + wl.String() + `","cve_id":"CVE-2026-0003"}}`)},
			{"a repeated argument", call(args(`"cve_id":"CVE-2026-0002","cve_id":"CVE-2026-0003"`))},
			{"an escaped name equal to another", call(args(`"cve_id":"CVE-2026-0002","cve\u005fid":"CVE-2026-0003"`))},
			{"invalid UTF-8", call(args(`"ecosystem":"npm","package_name":"lib-` + "\xff" + `-0003"`))},
			{"an unpaired surrogate", call(args(`"ecosystem":"npm","package_name":"lib-\ud800-0003"`))},
		} {
			status, _, body := rawPost(t, both.endpoint, k.raw, tc.body)
			if status != http.StatusBadRequest {
				t.Errorf("%s: status %d, want 400: %s", tc.name, status, body)
			}
			if strings.Contains(string(body), "0003") || strings.Contains(string(body), "0002") {
				t.Errorf("%s: the refusal repeats the input: %s", tc.name, body)
			}
		}
		if items := f.watchlistItemIDs(t, k.orgID, wl); items != nil {
			t.Fatalf("refused calls wrote %q", items)
		}
		// The same deployment, revision and format, with valid JSON, reaches the write tool.
		status, _, body := rawPost(t, both.endpoint, k.raw, call(args(`"cve_id":"CVE-2026-0004"`)))
		var reply struct {
			Result struct {
				IsError           bool            `json:"isError"`
				StructuredContent json.RawMessage `json:"structuredContent"`
			} `json:"result"`
		}
		if err := json.Unmarshal(body, &reply); status != http.StatusOK || err != nil || reply.Result.IsError {
			t.Fatalf("control call: status %d, %v, body %s; want an answered add", status, err, body)
		}
		if items := f.watchlistItemIDs(t, k.orgID, wl); !slices.Equal(items, []string{"cve:CVE-2026-0004"}) {
			t.Errorf("control call: watchlist holds %q, want the one CVE", items)
		}
	})

	// The write servers logged no error: none of these cases provokes one.
	for name, ws := range map[string]*mcpWriteServer{"both": both, "add only": addOnly, "remove only": removeOnly} {
		if records := ws.logs.JSONRecords(t, "level", "ERROR"); len(records) != 0 {
			t.Errorf("%s server logged errors: %v", name, records)
		}
	}
}
