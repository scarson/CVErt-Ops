// ABOUTME: Tests of add_watchlist_item and remove_watchlist_item: input refusals that send nothing and repeat no value,
// ABOUTME: both success projections, the typed duplicate, refusals, unknown outcomes with one dispatch, and the call's end.
package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/scarson/cvert-ops/internal/apiclient"
	"github.com/scarson/cvert-ops/internal/ecosystem"
)

// IDs the write tests send.
const (
	writeWatchlistID = "1a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d"
	writeItemID      = "9e8d7c6b-5a4f-4e3d-9c2b-1a0f9e8d7c6b"
)

// Answers of the item routes.
const (
	addedCVEBody     = `{"id":"` + writeItemID + `","item_type":"cve","cve_id":"CVE-2024-3094","created_at":"2026-12-01T00:00:00Z"}`
	addedVersionBody = `{"id":"` + writeItemID + `","item_type":"package","ecosystem":"npm","package_name":"lodash","version":"4.17.21","created_at":"2026-12-01T00:00:00Z"}`
	duplicateBody    = `{"type":"urn:cvert:error:watchlist_item_exists","title":"Conflict","status":409,"detail":"the item is already on the watchlist"}`
	conflictBody     = `{"title":"Conflict","status":409,"detail":"the package is on the watchlist with another namespace"}`
	notFoundBody     = `{"title":"Not Found","status":404,"detail":"not found"}`
	rateBody         = `{"type":"urn:cvert:error:rate_limited","title":"Too Many Requests","status":429,"detail":"rate limit exceeded"}`
	serverBody       = `{"title":"Internal Server Error","status":500,"detail":"internal error"}`
)

// dispatches is a transport that counts the requests handed to it, keeps each one's method,
// path and body, and answers each with answer.
type dispatches struct {
	answer http.RoundTripper

	mu       sync.Mutex
	requests []string
	bodies   []string
}

func (d *dispatches) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
		r.Body = io.NopCloser(strings.NewReader(string(body)))
	}
	d.mu.Lock()
	d.requests = append(d.requests, r.Method+" "+r.URL.Path)
	d.bodies = append(d.bodies, string(body))
	d.mu.Unlock()
	return d.answer.RoundTrip(r)
}

func (d *dispatches) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.requests)
}

// answerWith answers every request with h's response, whatever the request's context says.
func answerWith(h http.Handler) roundTripFunc {
	return func(r *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec.Result(), nil
	}
}

// writeCatalog returns a catalog that offers both write tools, logging to the returned buffer.
func writeCatalog(t *testing.T) (*Catalog, *logBuffer) {
	t.Helper()
	logs := &logBuffer{}
	c, err := NewCatalog(Deployment{WriteTools: []string{ToolAddWatchlistItem, ToolRemoveWatchlistItem},
		WebBaseURL: "https://cvert.example.test", Logger: slog.New(slog.NewJSONHandler(logs, nil))})
	if err != nil {
		t.Fatalf("NewCatalog: %v", err)
	}
	return c, logs
}

// writeCall is a full-scope member key's call whose requests go to d.
func writeCall(t *testing.T, d *dispatches) Call {
	t.Helper()
	return Call{Client: newTestClient(t, d), Caller: Caller{OrgID: testOrgID, Role: "member", KeyScope: "full"},
		KeyID: "4c1d8f8e-0f3a-4f6c-8e0e-6d5b3a2c1f0e", RequestID: "req-write-test"}
}

// assertNoKey fails when the result, in either representation, or the log holds the key.
func assertNoKey(t *testing.T, name string, res *mcp.CallToolResult, logs *logBuffer) {
	t.Helper()
	structured, _ := json.Marshal(res.StructuredContent)
	for where, text := range map[string]string{"text": resultText(t, res), "structured content": string(structured), "log": logs.String()} {
		if strings.Contains(text, testKey) || strings.Contains(text, strings.TrimPrefix(testKey, "cvo_")) {
			t.Errorf("%s: the %s holds the key", name, where)
		}
	}
}

// invalidInputPhrases are the sentences of the one description of kind invalid_input that the
// write tools and the rule tools carry: its three forms, and which members each has.
var invalidInputPhrases = []string{
	"kind invalid_input means the tool refused the input before sending any request, so nothing changed",
	"an argument that holds the API key this connection uses is refused before the input schema is applied, with reason and no field, and no argument is repeated",
	"arguments that do not match the input schema are refused with neither field nor reason, and no argument is repeated",
	"a value that fails the tool's own checks is refused with field and reason saying which",
}

// argumentRefusal is a refusal of a call's arguments before any request.
type argumentRefusal int

const (
	// schemaRefusal is the guard's replacement of the SDK's schema refusal: no field, no reason.
	schemaRefusal argumentRefusal = iota
	// keyRefusal is the guard's refusal of an argument holding the key: a reason, no field.
	keyRefusal
)

// assertArgumentRefusal checks that res is the refusal want: kind invalid_input and its fixed
// message, no field and no code members, and a reason member that is exactly reasonHoldsKey
// for keyRefusal and absent for schemaRefusal.
func assertArgumentRefusal(t *testing.T, name string, res *mcp.CallToolResult, want argumentRefusal) {
	t.Helper()
	got := decodeObject(t, resultText(t, res))
	message := argumentsRefused.Message
	if want == keyRefusal {
		message = argumentsHoldKey.Message
	}
	if !res.IsError || got["kind"] != kindInvalidInput || got["message"] != message {
		t.Errorf("%s: result %v (error %v), want the fixed invalid_input refusal %q", name, got, res.IsError, message)
	}
	for _, member := range []string{"field", "code"} {
		if v, has := got[member]; has {
			t.Errorf("%s: the refusal carries %s %v", name, member, v)
		}
	}
	reason, has := got["reason"]
	switch {
	case want == schemaRefusal && has:
		t.Errorf("%s: a schema refusal carries reason %v", name, reason)
	case want == keyRefusal && reason != reasonHoldsKey:
		t.Errorf("%s: reason %v (present %v), want exactly %q", name, reason, has, reasonHoldsKey)
	}
}

// lastLogOutcome returns the outcome of the last log line.
func lastLogOutcome(t *testing.T, logs *logBuffer) string {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
	var line map[string]any
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &line); err != nil {
		t.Fatalf("log line is not JSON: %v\n%s", err, logs.String())
	}
	out, _ := line["outcome"].(string)
	return out
}

func TestWatchlistWriteTools(t *testing.T) {
	t.Parallel()
	t.Run("arguments the schema refuses get a fixed error that repeats none of them", func(t *testing.T) {
		t.Parallel()
		c, logs := writeCatalog(t)
		d := &dispatches{answer: never(t)}
		session := connect(t, c, writeCall(t, d))
		// An argument that holds the key is refused by the guard before the schema step
		// (keyRefusal); any other mismatch by the schema (schemaRefusal).
		cases := []struct {
			tool string
			args map[string]any
			want argumentRefusal
		}{
			{ToolAddWatchlistItem, map[string]any{"watchlist_id": testKey, "cve_id": "CVE-2024-3094"}, keyRefusal},
			{ToolAddWatchlistItem, map[string]any{"watchlist_id": writeWatchlistID, "cve_id": "CVE-2024-3094", "note": testKey}, keyRefusal},
			{ToolAddWatchlistItem, map[string]any{"watchlist_id": writeWatchlistID, "cve_id": nil}, schemaRefusal},
			{ToolAddWatchlistItem, map[string]any{"watchlist_id": writeWatchlistID}, schemaRefusal},
			{ToolAddWatchlistItem, map[string]any{"watchlist_id": writeWatchlistID, "cve_id": "CVE-2024-3094", "cpe": "cpe:2.3:a:x"}, schemaRefusal},
			{ToolAddWatchlistItem, map[string]any{"watchlist_id": writeWatchlistID, "cve_id": "CVE-2024-3094", "ecosystem": "npm"}, schemaRefusal},
			{ToolAddWatchlistItem, map[string]any{"watchlist_id": writeWatchlistID, "ecosystem": "npm"}, schemaRefusal},
			{ToolAddWatchlistItem, map[string]any{"watchlist_id": writeWatchlistID, "package_name": "lodash"}, schemaRefusal},
			{ToolAddWatchlistItem, map[string]any{"watchlist_id": writeWatchlistID, "ecosystem": "npm", "package_name": testKey + strings.Repeat("a", 200)}, keyRefusal},
			{ToolAddWatchlistItem, map[string]any{"watchlist_id": writeWatchlistID, "cve_id": 7}, schemaRefusal},
			{ToolAddWatchlistItem, map[string]any{"watchlist_id": writeWatchlistID, "version": "1.0.0"}, schemaRefusal},
			{ToolAddWatchlistItem, map[string]any{"watchlist_id": writeWatchlistID, "cve_id": "CVE-2024-3094", "version": "1.0.0"}, schemaRefusal},
			{ToolAddWatchlistItem, map[string]any{"watchlist_id": writeWatchlistID, "purl": "pkg:npm/a@1.0.0", "ecosystem": "npm", "package_name": "a"}, schemaRefusal},
			{ToolAddWatchlistItem, map[string]any{"watchlist_id": writeWatchlistID, "purl": "pkg:npm/a@1.0.0", "version": "1.0.0"}, schemaRefusal},
			{ToolRemoveWatchlistItem, map[string]any{"watchlist_id": writeWatchlistID, "item_id": testKey}, keyRefusal},
			{ToolRemoveWatchlistItem, map[string]any{"watchlist_id": writeWatchlistID}, schemaRefusal},
			{ToolRemoveWatchlistItem, map[string]any{"watchlist_id": strings.ToUpper(writeWatchlistID) + "0", "item_id": writeItemID}, schemaRefusal},
		}
		for i, tc := range cases {
			name := fmt.Sprintf("%s case %d", tc.tool, i)
			res := callToolArgs(t, session, tc.tool, tc.args)
			assertArgumentRefusal(t, name, res, tc.want)
			assertNoKey(t, name, res, logs)
			if out := lastLogOutcome(t, logs); out != kindInvalidInput {
				t.Errorf("%s: log outcome %q, want invalid_input", name, out)
			}
		}
		if n := d.count(); n != 0 {
			t.Errorf("%d requests sent for refused arguments, want none", n)
		}
		// A read tool keeps the SDK's own error.
		res := callToolArgs(t, session, ToolListWatchlistItems, map[string]any{"watchlist_id": "not-a-uuid"})
		if !res.IsError || !strings.Contains(resultText(t, res), `validating "arguments"`) {
			t.Errorf("read tool schema refusal %q, want the SDK's own text", resultText(t, res))
		}
	})

	t.Run("values the server would refuse, and the key, are refused before any request", func(t *testing.T) {
		t.Parallel()
		c, logs := writeCatalog(t)
		d := &dispatches{answer: never(t)}
		session := connect(t, c, writeCall(t, d))
		for _, tc := range []struct {
			args  map[string]any
			field string
		}{
			{map[string]any{"cve_id": "CVE-24-1"}, "cve_id"},
			{map[string]any{"ecosystem": "NPM", "package_name": "lodash"}, "ecosystem"},
			{map[string]any{"ecosystem": "Wolfi", "package_name": "curl"}, "ecosystem"},
			{map[string]any{"ecosystem": "npm", "package_name": "   "}, "package_name"},
			{map[string]any{"ecosystem": "npm", "package_name": "a\x00b"}, "package_name"},
			{map[string]any{"ecosystem": "npm", "package_name": "lodash "}, "package_name"},
			{map[string]any{"cpe": "cpe:2.3:a:vendor:product "}, "cpe"},
			{map[string]any{"ecosystem": "Debian:12", "package_name": "openssl", "version": "3.0.11-1"}, "version"},
			{map[string]any{"purl": "pkg:npm/lodash"}, "purl"},
			{map[string]any{"cpe": "cpe:/a:vendor:product"}, "cpe"},
			// The key with text around it, as a package name and as a CPE: the guard refuses
			// it before the schema step, so the result names no field.
			{map[string]any{"ecosystem": "npm", "package_name": "lib-" + testKey + "-fork"}, ""},
			{map[string]any{"ecosystem": "npm", "package_name": testKey}, ""},
			{map[string]any{"cpe": "cpe:2.3:a:" + testKey + ":x"}, ""},
		} {
			tc.args["watchlist_id"] = writeWatchlistID
			res := callToolArgs(t, session, ToolAddWatchlistItem, tc.args)
			got := decodeObject(t, resultText(t, res))
			if tc.field == "" {
				assertArgumentRefusal(t, "key", res, keyRefusal)
				assertNoKey(t, "key", res, logs)
				continue
			}
			reason, isString := got["reason"].(string)
			if !res.IsError || got["kind"] != kindInvalidInput || got["field"] != tc.field || !isString || reason == "" || got["code"] != nil {
				t.Errorf("%s: result %v, want invalid_input at %s with a reason and no code", tc.field, got, tc.field)
			}
			assertNoKey(t, tc.field, res, logs)
		}
		if n := d.count(); n != 0 {
			t.Errorf("%d requests sent for refused values, want none", n)
		}
	})

	t.Run("the tool's own check refuses the key at its field", func(t *testing.T) {
		t.Parallel()
		call := writeCall(t, &dispatches{answer: never(t)})
		eco, fork, bare, cpe := "npm", "lib-"+testKey+"-fork", testKey, "cpe:2.3:a:"+testKey+":x"
		for _, tc := range []struct {
			in    addItemInput
			field string
		}{
			{addItemInput{Ecosystem: &eco, PackageName: &fork}, "package_name"},
			{addItemInput{Ecosystem: &eco, PackageName: &bare}, "package_name"},
			{addItemInput{CPE: &cpe}, "cpe"},
		} {
			_, refused := addRequest(call, tc.in)
			if refused == nil || refused.Kind != kindInvalidInput || refused.Field != tc.field || refused.Reason == "" ||
				strings.Contains(refused.Reason+refused.Message, testKey) {
				t.Errorf("%s: refusal %+v, want invalid_input at %s with a reason that does not repeat the key", tc.field, refused, tc.field)
			}
		}
	})

	t.Run("the variant is chosen semantically too", func(t *testing.T) {
		t.Parallel()
		call := writeCall(t, &dispatches{answer: never(t)})
		cve, eco, pkg, cpe := "CVE-2024-3094", "npm", "lodash", "cpe:2.3:a:x"
		for name, in := range map[string]addItemInput{
			"no variant":           {},
			"a CVE and a CPE":      {CVEID: &cve, CPE: &cpe},
			"a CVE and a package":  {CVEID: &cve, Ecosystem: &eco, PackageName: &pkg},
			"an ecosystem alone":   {Ecosystem: &eco},
			"a package name alone": {PackageName: &pkg},
			"an empty foreign CPE": {CVEID: &cve, CPE: new(string)},
		} {
			if _, refused := addRequest(call, in); refused == nil || refused.Kind != kindInvalidInput {
				t.Errorf("%s: accepted, want refused", name)
			}
		}
	})

	t.Run("answers", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name    string
			tool    string
			args    map[string]any
			status  int
			body    string
			headers []string
			want    map[string]any
			isError bool
			outcome string
		}{
			{"added", ToolAddWatchlistItem, map[string]any{"cve_id": "cve-2024-3094"}, 201, addedCVEBody, nil,
				map[string]any{"already_present": false, "item": map[string]any{"id": writeItemID, "item_type": "cve", "value": "CVE-2024-3094",
					"cve_id": "CVE-2024-3094", "created_at": "2026-12-01T00:00:00Z"}}, false, "ok"},
			{"already present", ToolAddWatchlistItem, map[string]any{"cve_id": "cve-2024-3094"}, 409, duplicateBody, nil,
				map[string]any{"already_present": true, "item": map[string]any{"item_type": "cve", "cve_id": "CVE-2024-3094"}}, false, "already_present"},
			{"already present package", ToolAddWatchlistItem, map[string]any{"ecosystem": "npm", "package_name": "lodash"}, 409, duplicateBody, nil,
				map[string]any{"already_present": true, "item": map[string]any{"item_type": "package", "ecosystem": "npm", "package_name": "lodash"}}, false, "already_present"},
			{"added version", ToolAddWatchlistItem, map[string]any{"purl": "pkg:npm/lodash@4.17.21"}, 201, addedVersionBody, nil,
				map[string]any{"already_present": false, "item": map[string]any{"id": writeItemID, "item_type": "package", "value": "npm/lodash@4.17.21",
					"ecosystem": "npm", "package_name": "lodash", "version": "4.17.21", "created_at": "2026-12-01T00:00:00Z"}}, false, "ok"},
			{"already present version", ToolAddWatchlistItem, map[string]any{"ecosystem": "npm", "package_name": "lodash", "version": "4.17.21"}, 409, duplicateBody, nil,
				map[string]any{"already_present": true, "item": map[string]any{"item_type": "package", "ecosystem": "npm", "package_name": "lodash", "version": "4.17.21"}}, false, "already_present"},
			{"another conflict", ToolAddWatchlistItem, map[string]any{"ecosystem": "npm", "package_name": "lodash"}, 409, conflictBody, nil,
				map[string]any{"kind": "problem", "status": float64(409)}, true, "problem"},
			{"no such watchlist", ToolAddWatchlistItem, map[string]any{"cpe": "cpe:2.3:a:x"}, 404, notFoundBody, nil,
				map[string]any{"kind": "problem", "status": float64(404)}, true, "problem"},
			{"rate limited", ToolAddWatchlistItem, map[string]any{"cve_id": "CVE-2024-3094"}, 429, rateBody, []string{"Retry-After", "7"},
				map[string]any{"kind": "problem", "status": float64(429), "type": apiclient.ProblemTypeRateLimited, "retry_after_seconds": float64(7)}, true, "problem"},
			{"removed", ToolRemoveWatchlistItem, map[string]any{"item_id": writeItemID}, 204, "", nil,
				map[string]any{"removed_item_id": writeItemID}, false, "ok"},
			{"no such item", ToolRemoveWatchlistItem, map[string]any{"item_id": writeItemID}, 404, notFoundBody, nil,
				map[string]any{"kind": "problem", "status": float64(404)}, true, "problem"},
		} {
			c, logs := writeCatalog(t)
			d := &dispatches{answer: answerWith(jsonResponse(tc.status, tc.body, append([]string{"X-Request-Id", "req-inner"}, tc.headers...)...))}
			session := connect(t, c, writeCall(t, d))
			tc.args["watchlist_id"] = writeWatchlistID
			res := callToolArgs(t, session, tc.tool, tc.args)
			got := decodeObject(t, resultText(t, res))
			if res.IsError != tc.isError {
				t.Errorf("%s: error %v, want %v: %v", tc.name, res.IsError, tc.isError, got)
			}
			if !tc.isError && !reflect.DeepEqual(got, tc.want) {
				t.Errorf("%s: result %v, want %v", tc.name, got, tc.want)
			}
			for k, v := range tc.want {
				if tc.isError && got[k] != v {
					t.Errorf("%s: %s = %v, want %v", tc.name, k, got[k], v)
				}
			}
			if _, has := got["code"]; has {
				t.Errorf("%s: code %v on a definitive answer", tc.name, got["code"])
			}
			if n := d.count(); n != 1 {
				t.Errorf("%s: %d requests, want one", tc.name, n)
			}
			if out := lastLogOutcome(t, logs); out != tc.outcome {
				t.Errorf("%s: log outcome %q, want %q", tc.name, out, tc.outcome)
			}
			assertNoKey(t, tc.name, res, logs)
		}
	})

	t.Run("the add sends the validated item, the remove the item's route", func(t *testing.T) {
		t.Parallel()
		c, _ := writeCatalog(t)
		d := &dispatches{answer: answerWith(jsonResponse(201, addedCVEBody))}
		session := connect(t, c, writeCall(t, d))
		callToolArgs(t, session, ToolAddWatchlistItem, map[string]any{"watchlist_id": writeWatchlistID, "cve_id": "cve-2024-3094"})
		if want := `{"cve_id":"CVE-2024-3094","item_type":"cve"}`; len(d.bodies) != 1 || d.bodies[0] != want {
			t.Errorf("add sent %q, want %s", d.bodies, want)
		}
		if want := "POST /api/v1/orgs/" + testOrgID.String() + "/watchlists/" + writeWatchlistID + "/items"; d.requests[0] != want {
			t.Errorf("add request %q, want %q", d.requests[0], want)
		}
		d2 := &dispatches{answer: answerWith(jsonResponse(204, ""))}
		callToolArgs(t, connect(t, c, writeCall(t, d2)), ToolRemoveWatchlistItem, map[string]any{"watchlist_id": writeWatchlistID, "item_id": writeItemID})
		if want := "DELETE /api/v1/orgs/" + testOrgID.String() + "/watchlists/" + writeWatchlistID + "/items/" + writeItemID; d2.requests[0] != want {
			t.Errorf("remove request %q, want %q", d2.requests[0], want)
		}
	})

	t.Run("an answer that leaves the outcome unknown", func(t *testing.T) {
		t.Parallel()
		huge := strings.Repeat("x", int(apiclient.MaxResponseBytes)+1)
		for _, tc := range []struct {
			name   string
			tool   string
			answer http.RoundTripper
			kind   string
			status float64
		}{
			{"a 500", ToolAddWatchlistItem, answerWith(jsonResponse(500, serverBody, "X-Request-Id", "req-inner")), kindProblem, 500},
			{"a 502 on remove", ToolRemoveWatchlistItem, answerWith(jsonResponse(502, `{"status":502,"title":"Bad Gateway"}`, "X-Request-Id", "req-inner")), kindProblem, 502},
			// Failures the wrapper counts as transient: it would send the request again if the
			// operation were replayable, so exactly one dispatch shows that neither write is.
			{"a reset connection", ToolAddWatchlistItem, roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, syscall.ECONNRESET }), kindTransport, 0},
			{"a connection closed before answering", ToolRemoveWatchlistItem, roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, io.ErrUnexpectedEOF }), kindTransport, 0},
			{"an added item that is not the one asked for", ToolAddWatchlistItem,
				answerWith(jsonResponse(201, strings.Replace(addedCVEBody, "CVE-2024-3094", "CVE-2024-9999", 1), "X-Request-Id", "req-inner")), kindUndecodable, 201},
			{"a remove answered 200", ToolRemoveWatchlistItem, answerWith(jsonResponse(200, "{}", "X-Request-Id", "req-inner")), kindUndecodable, 200},
			{"an oversized success", ToolAddWatchlistItem, answerWith(jsonResponse(201, huge, "X-Request-Id", "req-inner")), kindBodyTooLarge, 201},
			{"an oversized 5xx", ToolRemoveWatchlistItem, answerWith(jsonResponse(503, huge, "X-Request-Id", "req-inner")), kindBodyTooLarge, 503},
		} {
			c, logs := writeCatalog(t)
			d := &dispatches{answer: tc.answer}
			session := connect(t, c, writeCall(t, d))
			res := callToolArgs(t, session, tc.tool, writeArgs(tc.tool))
			got := decodeObject(t, resultText(t, res))
			assertUnknownOutcome(t, tc.name, res, got, tc.kind, tc.status)
			if tc.kind != kindTransport && got["request_id"] != "req-inner" {
				t.Errorf("%s: request_id %v, want the answer's req-inner", tc.name, got["request_id"])
			}
			if n := d.count(); n != 1 {
				t.Errorf("%s: %d requests, want one", tc.name, n)
			}
			if out := lastLogOutcome(t, logs); out != tc.kind {
				t.Errorf("%s: log outcome %q, want %q", tc.name, out, tc.kind)
			}
			assertNoKey(t, tc.name, res, logs)
		}
	})

	t.Run("the call's end", func(t *testing.T) {
		t.Parallel()
		testWriteCallEnd(t)
	})

	t.Run("descriptions", func(t *testing.T) {
		t.Parallel()
		common := []string{
			"offered only when the deployment enables it, and only to a key whose effective role is member or above",
			"deliberately not offered here",
			"code write_outcome_unknown means the request was sent and the server may have carried it out",
			"unless the client had already received a definitive refusal (status 404, 409 or 429, the confirmed duplicate of an add included)",
			"an answer discarded at the call's end stays unknown",
			"The same holds when this tool's reply never reaches you",
			"Never send the write again on that alone: first list the watchlist's items with list_watchlist_items, every page",
			"If list_watchlist_items reports continuation_unavailable, a missing item on that incomplete listing proves nothing",
			"An item that is absent shows the current state, not who removed it",
			"read GET /api/v1/orgs/{org_id}/watchlists/{id}/items instead, or treat the outcome as unresolved",
			"Idempotent means a repeat has no further effect; it never makes a repeat after an unknown outcome safe",
			"rules bound to the watchlist consider an added or removed CVE item at their next ordinary evaluation",
			"does not fire again",
			"starts no scan of the CVEs already held",
			"act on its status and type, never on its detail text",
		}
		common = append(common, invalidInputPhrases...)
		for name, phrases := range map[string][]string{
			addWatchlistItemDescription: append([]string{"exactly one of: cve_id", "already_present", "urn:cvert:error:watchlist_item_exists",
				"package_name is the full name as the ecosystem writes it, any scope or group included",
				"cpe is a prefix, not a pattern", "Letters match in either case", "* is not a wildcard", "cpe:2.3:a:redhat:enterprise_linux:9:",
				"@types/node on npm", "org.apache.logging.log4j:log4j-core on Maven", "github.com/gin-gonic/gin on Go",
				"An item matches by ecosystem and whole name: node never matches @types/node",
				"it matches the same advisories, as a namespace is not used for matching",
				"with no id and no created_at", "status 409 and no type", "status 404", "retry_after_seconds", "is untrusted"}, common...),
			removeWatchlistItemDescription: append([]string{"Take the item ID from list_watchlist_items", "removed_item_id",
				"it is never a confirmed removal"}, common...),
		} {
			for _, p := range phrases {
				if !strings.Contains(name, p) {
					t.Errorf("description %.40q... lacks %q", name, p)
				}
			}
		}
		// The rule names each distribution whose advisories name source packages, and no other.
		_, rule, found := strings.Cut(addWatchlistItemDescription, "names a source package on ")
		rule, _, _ = strings.Cut(rule, "\n")
		if !found || !strings.Contains(rule, "binary package") {
			t.Fatalf("add_watchlist_item's description does not say where an advisory names a source package: %q", rule)
		}
		for _, name := range ecosystem.Names() {
			if ecosystem.IsDistro(name) && strings.Contains(rule, name) != ecosystem.NamesSourcePackages(name) {
				t.Errorf("the source package rule %q names %s: want %v", rule, name, ecosystem.NamesSourcePackages(name))
			}
		}
	})
}

// writeArgs is a valid call of tool.
func writeArgs(tool string) map[string]any {
	if tool == ToolRemoveWatchlistItem {
		return map[string]any{"watchlist_id": writeWatchlistID, "item_id": writeItemID}
	}
	return map[string]any{"watchlist_id": writeWatchlistID, "cve_id": "CVE-2024-3094"}
}

// assertUnknownOutcome checks an unknown outcome's error: its kind and status kept, the code,
// and the advice to list the items in place of the advice to retry.
func assertUnknownOutcome(t *testing.T, name string, res *mcp.CallToolResult, got map[string]any, kind string, status float64) {
	t.Helper()
	if !res.IsError || got["kind"] != kind || got["code"] != codeWriteOutcomeUnknown {
		t.Errorf("%s: result %v (error %v), want kind %s with code write_outcome_unknown", name, got, res.IsError, kind)
	}
	if s, _ := got["status"].(float64); s != status {
		t.Errorf("%s: status %v, want %v", name, got["status"], status)
	}
	msg, _ := got["message"].(string)
	for _, phrase := range []string{"list_watchlist_items, every page", "continuation_unavailable", "Do not send it again yet"} {
		if !strings.Contains(msg, phrase) {
			t.Errorf("%s: message %q lacks %q", name, msg, phrase)
		}
	}
	if strings.Contains(strings.ToLower(msg), "retry") {
		t.Errorf("%s: message %q advises a retry", name, msg)
	}
}

// testWriteCallEnd covers a write whose call ends around its one request: before it is sent
// (nothing changed, the ordinary error), and after (an answer the API gave is kept; anything
// else is an unknown outcome).
func testWriteCallEnd(t *testing.T) {
	in := addItemInput{WatchlistID: writeWatchlistID, CVEID: strPtr("CVE-2024-3094")}
	addBody := func(c *Catalog, call Call) func(exec *apiclient.Execution) writeOutcome {
		return func(exec *apiclient.Execution) writeOutcome { return c.addWatchlistItem(exec, call, in) }
	}
	// pastDeadline moves c's clock past every call's deadline.
	pastDeadline := func(c *Catalog) { c.now = func() time.Time { return time.Now().Add(2 * c.callTimeout) } }

	t.Run("a success that arrives after the deadline", func(t *testing.T) {
		t.Parallel()
		c, logs := writeCatalog(t)
		d := &dispatches{}
		d.answer = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			pastDeadline(c)
			return answerWith(jsonResponse(201, addedCVEBody, "X-Request-Id", "req-late")).RoundTrip(r)
		})
		call := writeCall(t, d)
		res := c.runWrite(context.Background(), ToolAddWatchlistItem, call, addBody(c, call))
		got := decodeObject(t, resultText(t, res))
		assertUnknownOutcome(t, "late success", res, got, kindDeadlineExceeded, 201)
		if got["request_id"] != "req-late" || got["operation"] != string(apiclient.OpCreateWatchlistItem) {
			t.Errorf("late success %v, want its request ID and operation", got)
		}
		if n := d.count(); n != 1 || lastLogOutcome(t, logs) != kindDeadlineExceeded {
			t.Errorf("%d requests, log outcome %q; want one and deadline_exceeded", n, lastLogOutcome(t, logs))
		}
	})

	t.Run("a success whose rendering passes the deadline", func(t *testing.T) {
		t.Parallel()
		c, logs := writeCatalog(t)
		d := &dispatches{answer: answerWith(jsonResponse(201, addedCVEBody, "X-Request-Id", "req-render"))}
		call := writeCall(t, d)
		// The add is answered in time; rendering its result reads the clock past the deadline.
		res := c.runWrite(context.Background(), ToolAddWatchlistItem, call, func(exec *apiclient.Execution) writeOutcome {
			w := c.addWatchlistItem(exec, call, in)
			if w.err != nil || w.status != 201 {
				t.Errorf("the add was not answered 201: %+v", w)
			}
			w.value = renderHook{during: func() { pastDeadline(c) }}
			return w
		})
		got := decodeObject(t, resultText(t, res))
		assertUnknownOutcome(t, "rendering past the deadline", res, got, kindDeadlineExceeded, 201)
		if got["request_id"] != "req-render" || got["operation"] != string(apiclient.OpCreateWatchlistItem) {
			t.Errorf("rendering past the deadline: %v, want its request ID and operation", got)
		}
		if n := d.count(); n != 1 {
			t.Errorf("%d requests, want one", n)
		}
		if out := lastLogOutcome(t, logs); out != kindDeadlineExceeded {
			t.Errorf("log outcome %q, want deadline_exceeded", out)
		}
	})

	t.Run("a transport refusal at the deadline", func(t *testing.T) {
		t.Parallel()
		c, _ := writeCatalog(t)
		d := &dispatches{}
		d.answer = roundTripFunc(func(*http.Request) (*http.Response, error) {
			pastDeadline(c)
			return nil, context.DeadlineExceeded
		})
		call := writeCall(t, d)
		res := c.runWrite(context.Background(), ToolAddWatchlistItem, call, addBody(c, call))
		assertUnknownOutcome(t, "transport refusal at the deadline", res, decodeObject(t, resultText(t, res)), kindDeadlineExceeded, 0)
		if n := d.count(); n != 1 {
			t.Errorf("%d requests, want one", n)
		}
	})

	t.Run("a refused server certificate means the write was not sent", func(t *testing.T) {
		t.Parallel()
		c, _ := writeCatalog(t)
		d := &dispatches{answer: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, errors.Unwrap(expiredCertificate(apiclient.OpCreateWatchlistItem))
		})}
		call := writeCall(t, d)
		res := c.runWrite(context.Background(), ToolAddWatchlistItem, call, addBody(c, call))
		got := decodeObject(t, resultText(t, res))
		msg, _ := got["message"].(string)
		if !res.IsError || got["kind"] != kindTransport || got["code"] != nil || !strings.Contains(msg, "was not sent") {
			t.Errorf("result %v, want a transport error without a code that says the request was not sent", got)
		}
	})

	// raceEnd answers with h after cancelling the context the call runs under, which ends the
	// call's own context at once, as a cancellation that lands while the API answers. The
	// answer is still returned, as a transport returns one already read.
	raceEnd := func(t *testing.T, h http.Handler) (*Catalog, *logBuffer, Call, *dispatches, context.Context) {
		t.Helper()
		c, logs := writeCatalog(t)
		parent, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		d := &dispatches{}
		d.answer = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			cancel()
			return answerWith(h).RoundTrip(r)
		})
		return c, logs, writeCall(t, d), d, parent
	}

	t.Run("a definitive refusal that races cancellation is kept", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			status int
			body   string
		}{{404, notFoundBody}, {409, conflictBody}, {429, rateBody}} {
			c, logs, call, d, parent := raceEnd(t, jsonResponse(tc.status, tc.body))
			res := c.runWrite(parent, ToolAddWatchlistItem, call, addBody(c, call))
			got := decodeObject(t, resultText(t, res))
			if got["kind"] != kindProblem || got["status"] != float64(tc.status) || got["code"] != nil {
				t.Errorf("%d racing cancellation: %v, want the problem as received", tc.status, got)
			}
			if n := d.count(); n != 1 || lastLogOutcome(t, logs) != kindProblem {
				t.Errorf("%d: %d requests, log outcome %q; want one and problem", tc.status, n, lastLogOutcome(t, logs))
			}
		}
	})

	t.Run("a 5xx that races cancellation is an unknown outcome", func(t *testing.T) {
		t.Parallel()
		c, _, call, d, parent := raceEnd(t, jsonResponse(500, serverBody))
		res := c.runWrite(parent, ToolAddWatchlistItem, call, addBody(c, call))
		assertUnknownOutcome(t, "5xx racing cancellation", res, decodeObject(t, resultText(t, res)), kindProblem, 500)
		if n := d.count(); n != 1 {
			t.Errorf("%d requests, want one", n)
		}
	})

	t.Run("an answer the in-process transport discards after the request ended is an unknown outcome", func(t *testing.T) {
		t.Parallel()
		// The in-process transport reports the end in place of a complete answer written
		// just before it: the status and problem are not known.
		c, _ := writeCatalog(t)
		gone := &errOnlyContext{Context: context.Background()}
		d := &dispatches{answer: roundTripFunc(func(*http.Request) (*http.Response, error) {
			gone.end(context.Canceled)
			return nil, fmt.Errorf("the MCP request ended: %w", context.Canceled)
		})}
		call := writeCall(t, d)
		call.Disconnect = gone
		res := c.runWrite(context.Background(), ToolAddWatchlistItem, call, addBody(c, call))
		assertUnknownOutcome(t, "discarded answer", res, decodeObject(t, resultText(t, res)), kindCanceled, 0)
	})

	t.Run("an add found present before the call ended stays a success", func(t *testing.T) {
		t.Parallel()
		c, logs, call, d, parent := raceEnd(t, jsonResponse(409, duplicateBody))
		res := c.runWrite(parent, ToolAddWatchlistItem, call, addBody(c, call))
		got := decodeObject(t, resultText(t, res))
		if res.IsError || got["already_present"] != true {
			t.Errorf("duplicate racing cancellation: %v (error %v), want already_present true", got, res.IsError)
		}
		if n := d.count(); n != 1 || lastLogOutcome(t, logs) != "already_present" {
			t.Errorf("%d requests, log outcome %q; want one and already_present", n, lastLogOutcome(t, logs))
		}
	})

	t.Run("cancellation after the body started but before sending changes nothing", func(t *testing.T) {
		t.Parallel()
		c, logs := writeCatalog(t)
		d := &dispatches{answer: never(t)}
		call := writeCall(t, d)
		parent, cancel := context.WithCancel(context.Background())
		defer cancel()
		res := c.runWrite(parent, ToolAddWatchlistItem, call, func(exec *apiclient.Execution) writeOutcome {
			cancel()
			return c.addWatchlistItem(exec, call, in)
		})
		got := decodeObject(t, resultText(t, res))
		if got["kind"] != kindCanceled || got["code"] != nil || d.count() != 0 || lastLogOutcome(t, logs) != kindCanceled {
			t.Errorf("result %v, %d requests; want canceled with no code and none sent", got, d.count())
		}
	})

	t.Run("a call that ended before its body is refused at entry", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name string
			end  func(c *Catalog, call *Call)
			kind string
		}{
			{"the clock past the deadline", func(c *Catalog, _ *Call) { pastDeadline(c) }, kindDeadlineExceeded},
			{"the outer request ended", func(_ *Catalog, call *Call) {
				gone := &errOnlyContext{Context: context.Background()}
				gone.end(context.Canceled)
				call.Disconnect = gone
			}, kindCanceled},
		} {
			c, _ := writeCatalog(t)
			d := &dispatches{answer: never(t)}
			call := writeCall(t, d)
			tc.end(c, &call)
			ran := false
			res := c.runWrite(context.Background(), ToolAddWatchlistItem, call, func(exec *apiclient.Execution) writeOutcome {
				ran = true
				return c.addWatchlistItem(exec, call, in)
			})
			got := decodeObject(t, resultText(t, res))
			if ran || got["kind"] != tc.kind || got["code"] != nil || d.count() != 0 {
				t.Errorf("%s: body ran %v, result %v, %d requests; want %s at entry with none sent", tc.name, ran, got, d.count(), tc.kind)
			}
		}
	})
}

// renderHook is a result value that calls during while it is encoded.
type renderHook struct{ during func() }

func (h renderHook) MarshalJSON() ([]byte, error) {
	h.during()
	return []byte(`{"rendered":true}`), nil
}

// never answers no request: a test that sends one fails.
func never(t *testing.T) roundTripFunc {
	return func(r *http.Request) (*http.Response, error) {
		t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		return nil, errUnexpectedRequest
	}
}
