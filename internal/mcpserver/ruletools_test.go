// ABOUTME: Tests of list_rules, validate_rule and dry_run_rule: projections, exact large integers, definitions withheld
// ABOUTME: whole and marked, diagnostics and samples bounded, partial flags, every error class, and no credential echoed.
package mcpserver

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/scarson/cvert-ops/internal/apiclient"
)

// IDs and answers of the rule routes.
const (
	listedRuleID     = "2b3c4d5e-6f7a-4b8c-9d0e-1f2a3b4c5d6e"
	largeConditions  = `[{"field":"cve_id","operator":"eq","value":9007199254740993}]`
	okValidationBody = `{"valid":true,"errors":[],"warnings":[],"is_epss_only":false,"has_epss_condition":false}`
)

// ruleEntryJSON is a listed rule with conditions and watchlist IDs as given.
func ruleEntryJSON(name, conditions, watchlistIDs string) string {
	return fmt.Sprintf(`{"id":%q,"name":%q,"logic":"and","conditions":%s,"watchlist_ids":%s,"has_epss_condition":false,`+
		`"is_epss_only":false,"status":"active","created_at":"2026-12-01T00:00:00Z","updated_at":"2026-12-02T00:00:00Z"}`,
		listedRuleID, name, conditions, watchlistIDs)
}

// rulePage is a rule page of entries, with next_cursor when it is not empty.
func rulePage(next string, entries ...string) string {
	body := `{"items":[` + strings.Join(entries, ",") + `]`
	if next != "" {
		body += `,"next_cursor":` + jsonString(next)
	}
	return body + "}"
}

// longConditions is a condition array of about units characters: one cve_id condition per
// 70 characters.
func longConditions(units int) string {
	var parts []string
	for i := 0; i*70 < units; i++ {
		parts = append(parts, fmt.Sprintf(`{"field":"cve_id","operator":"eq","value":"CVE-2026-%05d"}`, i))
	}
	return "[" + strings.Join(parts, ",") + "]"
}

// manyWatchlists is a watchlist ID array of about units characters.
func manyWatchlists(units int) string {
	var parts []string
	for i := 0; i*39 < units; i++ {
		parts = append(parts, fmt.Sprintf(`"%08x-0000-4000-8000-000000000000"`, i))
	}
	return "[" + strings.Join(parts, ",") + "]"
}

// dryRunJSON is a dry-run answer; lookback, when not empty, is its look-back block.
func dryRunJSON(matches, candidates int, partial bool, samples []string, lookback string) string {
	if samples == nil {
		samples = []string{}
	}
	ids, _ := json.Marshal(samples)
	body := fmt.Sprintf(`{"match_count":%d,"candidates_evaluated":%d,"partial":%v,"sample_cves":%s`, matches, candidates, partial, ids)
	if lookback != "" {
		body += `,"lookback":` + lookback
	}
	return body + "}"
}

// cveIDs returns n CVE IDs.
func cveIDs(n int) []string {
	var out []string
	for i := range n {
		out = append(out, fmt.Sprintf("CVE-2026-%05d", i+1))
	}
	return out
}

// completeWindow is a complete look-back of days days with no match.
func completeWindow(days int) string {
	return fmt.Sprintf(`{"days":%d,"since":"2026-11-01T00:00:00Z","basis":"current_data_published_in_window","partial":false,"total":0,`+
		`"by_severity":{"critical":0,"high":0,"medium":0,"low":0,"none":0,"unknown":0},"in_cisa_kev":0,"per_week":[{"week_start":"2026-10-26","count":0}],"samples":[]}`, days)
}

// ruleCall is a full-scope viewer key's call whose requests go to d.
func ruleCall(t *testing.T, d *dispatches) Call {
	t.Helper()
	return Call{Client: newTestClient(t, d), Caller: Caller{OrgID: testOrgID, Role: "viewer", KeyScope: "full"},
		KeyID: "4c1d8f8e-0f3a-4f6c-8e0e-6d5b3a2c1f0e", RequestID: "req-rule-test"}
}

// ruleSession connects a full-scope viewer session whose requests are answered with h.
func ruleSession(t *testing.T, h http.Handler) (*mcp.ClientSession, *dispatches, *logBuffer) {
	t.Helper()
	c, logs := newTestCatalog(t)
	d := &dispatches{answer: answerWith(h)}
	return connect(t, c, ruleCall(t, d)), d, logs
}

// rawMember returns member name of a JSON object as it was written.
func rawMember(t *testing.T, text, name string) json.RawMessage {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal([]byte(text), &m); err != nil {
		t.Fatalf("not a JSON object: %v", err)
	}
	return m[name]
}

func TestRuleTools(t *testing.T) {
	t.Parallel()

	t.Run("offered to full-scope keys only", func(t *testing.T) {
		t.Parallel()
		c, _ := newTestCatalog(t)
		rules := []string{ToolListRules, ToolValidateRule, ToolDryRunRule}
		for _, tc := range []struct {
			role, scope string
			offered     bool
		}{{"viewer", "full", true}, {"member", "full", true}, {"admin", "full", true}, {"member", "watch", false}, {"viewer", "watch", false}} {
			var got []string
			for _, tool := range c.Offered(Caller{OrgID: testOrgID, Role: tc.role, KeyScope: tc.scope}) {
				if slices.Contains(rules, tool.Name) {
					got = append(got, tool.Name)
				}
			}
			want := rules
			if !tc.offered {
				want = nil
			}
			if !slices.Equal(got, want) {
				t.Errorf("role %s scope %s: rule tools %q, want %q", tc.role, tc.scope, got, want)
			}
		}
	})

	t.Run("descriptions", func(t *testing.T) {
		t.Parallel()
		c, _ := newTestCatalog(t)
		tools := c.Offered(Caller{OrgID: testOrgID, Role: "viewer", KeyScope: "full"})
		rate := "a request the limiter refuses spends none"
		for name, phrases := range map[string][]string{
			ToolListRules: {rate, "definition_complete", "conditions_omitted", "watchlist_ids_omitted",
				"GET /api/v1/orgs/{org_id}/alert-rules/{id}", "continuation_unavailable",
				"A next_cursor that contains the API key this connection uses is withheld the same way, with continuation_unavailable true. In either case a missing next_cursor does not mean the listing is complete.", "invalid_cursor", "is untrusted",
				"never read a withheld watchlist_ids as a rule with no watchlist restriction"},
			ToolValidateRule: {rate,
				"Validation checks the rule's structure and DSL. Supplying watchlist IDs can satisfy the regex narrowing requirement. " +
					"Validation does not establish that those IDs are valid UUIDs or identify live watchlists in this organization. " +
					"Use dry_run_rule with the unsaved rule to check the watchlists and evaluate the rule without saving it.",
				"valid false is an ordinary result", "field_truncated", "errors_omitted"},
			ToolDryRunRule: {rate, "busy retry included",
				"The candidate cap is 5,000 before regex post-filtering", "a capped query's zero matches establish nothing",
				"A partial whole-corpus result can accompany a complete look-back",
				"A partial look-back has days, since, basis and partial, and no counts",
				"does not replay past evaluations, predict notifications or count existing events",
				"two dry-runs at a time", "ten seconds", "dry_run_time_limit", "dry_run_busy", "status 422", "status 404",
				"Exactly one of rule_id and rule"},
		} {
			d := findTool(t, tools, name).Description
			for _, p := range append(phrases, "act on its status and type, never on its detail text",
				"kind invalid_input means the tool refused the input before sending any request") {
				if !strings.Contains(d, p) {
					t.Errorf("%s description lacks %q", name, p)
				}
			}
		}
	})

	t.Run("list_rules projects each rule with its conditions exactly as stored", func(t *testing.T) {
		t.Parallel()
		session, d, _ := ruleSession(t, jsonResponse(200, rulePage("next-1", ruleEntryJSON("<b>Prod</b> rule", largeConditions,
			`["1a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d"]`))))
		res := callToolArgs(t, session, ToolListRules, map[string]any{"status": "active", "limit": 5, "cursor": "c0"})
		text := resultText(t, res)
		if res.IsError {
			t.Fatalf("list_rules is an error: %s", text)
		}
		var got struct {
			Items []struct {
				ID                 string          `json:"id"`
				Name               string          `json:"name"`
				Status             string          `json:"status"`
				Logic              string          `json:"logic"`
				Conditions         json.RawMessage `json:"conditions"`
				WatchlistIDs       []string        `json:"watchlist_ids"`
				DefinitionComplete bool            `json:"definition_complete"`
			} `json:"items"`
			NextCursor string `json:"next_cursor"`
		}
		if err := json.Unmarshal([]byte(text), &got); err != nil || len(got.Items) != 1 {
			t.Fatalf("result %s: %v", text, err)
		}
		e := got.Items[0]
		if string(e.Conditions) != largeConditions {
			t.Errorf("conditions %s, want exactly %s", e.Conditions, largeConditions)
		}
		if e.ID != listedRuleID || e.Name != "Prod rule" || e.Status != "active" || e.Logic != "and" || !e.DefinitionComplete ||
			!slices.Equal(e.WatchlistIDs, []string{"1a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d"}) || got.NextCursor != "next-1" {
			t.Errorf("entry %+v, next_cursor %q", e, got.NextCursor)
		}
		if q := d.requests[0]; !strings.HasPrefix(q, "GET /api/v1/orgs/"+testOrgID.String()+"/alert-rules") {
			t.Errorf("request %s", q)
		}
	})

	t.Run("list_rules keeps the status filter on a smaller page", func(t *testing.T) {
		t.Parallel()
		var queries []url.Values
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			queries = append(queries, r.URL.Query())
			if r.URL.Query().Get("limit") == "1" {
				jsonResponse(200, rulePage("after-1", ruleEntryJSON("one", longConditions(30_000), "[]"))).ServeHTTP(w, r)
				return
			}
			jsonResponse(200, rulePage("", ruleEntryJSON("one", longConditions(30_000), "[]"), ruleEntryJSON("two", longConditions(30_000), "[]"))).ServeHTTP(w, r)
		})
		session, _, _ := ruleSession(t, h)
		got := decodeObject(t, resultText(t, callToolArgs(t, session, ToolListRules, map[string]any{"cursor": "from-here", "status": "draft", "limit": 2})))
		if items, _ := got["items"].([]any); len(items) != 1 || got["next_cursor"] != "after-1" {
			t.Errorf("result %v, want the one-rule page and its cursor", got)
		}
		// Two requests from the same position with the same filter: limit 2, then 1.
		if len(queries) != 2 {
			t.Fatalf("%d requests %v, want 2", len(queries), queries)
		}
		for i, limit := range []string{"2", "1"} {
			q := queries[i]
			if q.Get("cursor") != "from-here" || q.Get("status") != "draft" || q.Get("limit") != limit || len(q) != 3 {
				t.Errorf("request %d query %v, want cursor from-here, status draft and limit %s", i+1, q, limit)
			}
		}
	})

	t.Run("list_rules withholds whole arrays of a single rule that does not fit", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name                        string
			conditions, watchlists      string
			conditionsShown, listsShown bool
		}{
			{"each fits alone, not together", longConditions(30_000), manyWatchlists(30_000), false, true},
			{"conditions over the budget alone", longConditions(60_000), manyWatchlists(200), false, true},
			{"watchlists over the budget alone", longConditions(200), manyWatchlists(60_000), false, false},
			{"a genuinely empty watchlist restriction", largeConditions, "[]", true, true},
		} {
			session, _, _ := ruleSession(t, jsonResponse(200, rulePage("next-2", ruleEntryJSON("r", tc.conditions, tc.watchlists))))
			res := callToolArgs(t, session, ToolListRules, nil)
			text := resultText(t, res)
			if res.IsError || utf16Len(text) > ResultBudget {
				t.Fatalf("%s: error %v, %d characters", tc.name, res.IsError, utf16Len(text))
			}
			got := decodeObject(t, text)
			entry := got["items"].([]any)[0].(map[string]any)
			_, hasConditions := entry["conditions"]
			_, hasLists := entry["watchlist_ids"]
			if hasConditions != tc.conditionsShown || hasLists != tc.listsShown {
				t.Errorf("%s: conditions shown %v, watchlist_ids shown %v; want %v, %v", tc.name, hasConditions, hasLists, tc.conditionsShown, tc.listsShown)
			}
			var count []any
			_ = json.Unmarshal([]byte(tc.conditions), &count)
			if !tc.conditionsShown && entry["conditions_omitted"] != float64(len(count)) {
				t.Errorf("%s: conditions_omitted %v, want %d", tc.name, entry["conditions_omitted"], len(count))
			}
			_ = json.Unmarshal([]byte(tc.watchlists), &count)
			if !tc.listsShown && entry["watchlist_ids_omitted"] != float64(len(count)) {
				t.Errorf("%s: watchlist_ids_omitted %v, want %d", tc.name, entry["watchlist_ids_omitted"], len(count))
			}
			if complete := tc.conditionsShown && tc.listsShown; entry["definition_complete"] != complete {
				t.Errorf("%s: definition_complete %v, want %v", tc.name, entry["definition_complete"], complete)
			}
			if entry["id"] != listedRuleID || entry["status"] != "active" || got["next_cursor"] != "next-2" {
				t.Errorf("%s: identity or cursor lost: %v", tc.name, got)
			}
			if tc.listsShown {
				var want []any
				_ = json.Unmarshal([]byte(tc.watchlists), &want)
				if ids, ok := entry["watchlist_ids"].([]any); !ok || !slices.Equal(ids, want) {
					t.Errorf("%s: watchlist_ids %v, want every original ID %v", tc.name, entry["watchlist_ids"], want)
				}
			}
		}
	})

	t.Run("validate_rule forwards the rule and bounds its diagnostics", func(t *testing.T) {
		t.Parallel()
		var diags []string
		for i := range 2000 {
			diags = append(diags, fmt.Sprintf(`{"index":%d,"field":%q,"message":"unknown field","severity":"error"}`, i, strings.Repeat("f", 400)))
		}
		answer := fmt.Sprintf(`{"valid":false,"errors":[%s],"warnings":[{"index":-1,"field":"","message":"w","severity":"warning"}],`+
			`"is_epss_only":false,"has_epss_condition":true}`, strings.Join(diags, ","))
		session, d, _ := ruleSession(t, jsonResponse(200, answer))
		res := callToolArgs(t, session, ToolValidateRule, map[string]any{"logic": "and", "conditions": json.RawMessage(largeConditions)})
		text := resultText(t, res)
		if res.IsError || utf16Len(text) > ResultBudget {
			t.Fatalf("error %v, %d characters: %.300s", res.IsError, utf16Len(text), text)
		}
		got := decodeObject(t, text)
		if got["valid"] != false || got["has_epss_condition"] != true || got["error_count"] != float64(2000) || got["warning_count"] != float64(1) {
			t.Errorf("result %.300v", got)
		}
		errs := got["errors"].([]any)
		if omitted := got["errors_omitted"].(float64); int(omitted)+len(errs) != 2000 || omitted == 0 {
			t.Errorf("errors %d shown, %v omitted; want 2000 in all with some omitted", len(errs), omitted)
		}
		first := errs[0].(map[string]any)
		if first["field_truncated"] != true || len(first["field"].(string)) >= 400 || first["index"] != float64(0) {
			t.Errorf("first diagnostic %v, want its field cut and flagged", first)
		}
		if want := `"conditions":` + largeConditions + `,`; len(d.bodies) != 1 || !strings.Contains(d.bodies[0], want) || !strings.Contains(d.bodies[0], `"watchlist_ids":[]`) {
			t.Errorf("request body %v, want the conditions exactly and an empty watchlist list", d.bodies)
		}
	})

	t.Run("validate_rule: valid with no diagnostic", func(t *testing.T) {
		t.Parallel()
		session, _, _ := ruleSession(t, jsonResponse(200, okValidationBody))
		res := callToolArgs(t, session, ToolValidateRule, map[string]any{"logic": "or", "conditions": json.RawMessage(largeConditions),
			"watchlist_ids": []any{"1a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d"}})
		if got := decodeObject(t, resultText(t, res)); res.IsError || got["valid"] != true || got["error_count"] != float64(0) {
			t.Errorf("result %v", got)
		}
	})

	t.Run("dry_run_rule sends an unsaved rule or a saved rule's ID", func(t *testing.T) {
		t.Parallel()
		session, d, _ := ruleSession(t, jsonResponse(200, dryRunJSON(2, 10, false, cveIDs(2), completeWindow(30))))
		res := callToolArgs(t, session, ToolDryRunRule, map[string]any{"rule": map[string]any{"logic": "and", "conditions": json.RawMessage(largeConditions)},
			"lookback_days": 30})
		text := resultText(t, res)
		got := decodeObject(t, text)
		if res.IsError || got["match_count"] != float64(2) || got["partial"] != false {
			t.Fatalf("result %s", text)
		}
		samples := got["sample_cves"].([]any)
		if s := samples[0].(map[string]any); s["cve_id"] != "CVE-2026-00001" || s["url"] != "https://cvert.example.test/cves/CVE-2026-00001" {
			t.Errorf("sample %v", s)
		}
		if lb, _ := got["lookback"].(map[string]any); lb["days"] != float64(30) || lb["total"] != float64(0) || lb["partial"] != false {
			t.Errorf("lookback %v", got["lookback"])
		}
		if want := `"conditions":` + largeConditions + `,`; !strings.Contains(d.bodies[0], want) || !strings.Contains(d.bodies[0], `"lookback_days":30`) ||
			d.requests[0] != "POST /api/v1/orgs/"+testOrgID.String()+"/alert-rules/dry-run" {
			t.Errorf("request %s %s", d.requests[0], d.bodies[0])
		}

		session2, d2, _ := ruleSession(t, jsonResponse(200, dryRunJSON(1, 1, false, cveIDs(1), "")))
		if res := callToolArgs(t, session2, ToolDryRunRule, map[string]any{"rule_id": listedRuleID}); res.IsError {
			t.Fatalf("saved dry-run: %s", resultText(t, res))
		}
		if d2.requests[0] != "POST /api/v1/orgs/"+testOrgID.String()+"/alert-rules/"+listedRuleID+"/dry-run" || d2.bodies[0] != "" {
			t.Errorf("saved dry-run request %s with body %q, want no body", d2.requests[0], d2.bodies[0])
		}
	})

	t.Run("dry_run_rule keeps both partial flags as received", func(t *testing.T) {
		t.Parallel()
		session, _, _ := ruleSession(t, jsonResponse(200, dryRunJSON(0, 5001, true, nil, completeWindow(30))))
		got := decodeObject(t, resultText(t, callToolArgs(t, session, ToolDryRunRule, map[string]any{"rule_id": listedRuleID, "lookback_days": 30})))
		note, _ := got["note"].(string)
		if got["partial"] != true || got["match_count"] != float64(0) || !strings.Contains(note, "indeterminate") || !strings.Contains(note, "narrow") {
			t.Errorf("partial corpus result %v, want partial with the note on its zero", got)
		}
		if lb := got["lookback"].(map[string]any); lb["partial"] != false || lb["total"] != float64(0) {
			t.Errorf("lookback %v, want the complete look-back kept", lb)
		}

		partialWindow := `{"days":30,"since":"2026-11-01T00:00:00Z","basis":"current_data_published_in_window","partial":true}`
		session2, _, _ := ruleSession(t, jsonResponse(200, dryRunJSON(0, 5001, true, nil, partialWindow)))
		lb := decodeObject(t, resultText(t, callToolArgs(t, session2, ToolDryRunRule, map[string]any{"rule_id": listedRuleID, "lookback_days": 30})))["lookback"].(map[string]any)
		for _, absent := range []string{"total", "by_severity", "in_cisa_kev", "per_week", "samples"} {
			if _, has := lb[absent]; has {
				t.Errorf("a partial lookback shows %s", absent)
			}
		}
		if lb["partial"] != true || lb["days"] != float64(30) || lb["basis"] != "current_data_published_in_window" || lb["since"] == nil {
			t.Errorf("partial lookback %v", lb)
		}
	})

	t.Run("dry_run_rule cuts sample entries whole when room runs short", func(t *testing.T) {
		t.Parallel()
		var long []string
		for i := range 10 {
			long = append(long, fmt.Sprintf("CVE-2026-%05d", i)+strings.Repeat("9", 4000))
		}
		session, _, _ := ruleSession(t, jsonResponse(200, dryRunJSON(10, 10, false, long, "")))
		res := callToolArgs(t, session, ToolDryRunRule, map[string]any{"rule_id": listedRuleID})
		text := resultText(t, res)
		got := decodeObject(t, text)
		shown := got["sample_cves"].([]any)
		if res.IsError || utf16Len(text) > ResultBudget || len(shown) == 10 || int(got["sample_cves_omitted"].(float64))+len(shown) != 10 {
			t.Fatalf("%d characters, %d shown, %v omitted", utf16Len(text), len(shown), got["sample_cves_omitted"])
		}
		for i, s := range shown {
			if s.(map[string]any)["cve_id"] != long[i] {
				t.Errorf("sample %d is not whole", i)
			}
		}
	})

	t.Run("dry_run_rule input: exactly one of rule_id and rule", func(t *testing.T) {
		t.Parallel()
		// Answers with the look-back block the request asked for.
		answer := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body []byte
			if r.Body != nil {
				body, _ = io.ReadAll(r.Body)
			}
			window := ""
			if strings.Contains(string(body), `"lookback_days":7`) {
				window = completeWindow(7)
			}
			jsonResponse(200, dryRunJSON(0, 0, false, nil, window)).ServeHTTP(w, r)
		})
		session, d, _ := ruleSession(t, answer)
		rule := map[string]any{"logic": "and", "conditions": json.RawMessage(largeConditions)}
		for _, tc := range []struct {
			name string
			args map[string]any
			ok   bool
		}{
			{"nothing", map[string]any{}, false},
			{"a look-back alone", map[string]any{"lookback_days": 7}, false},
			{"a rule ID", map[string]any{"rule_id": listedRuleID}, true},
			{"a rule", map[string]any{"rule": rule}, true},
			{"both", map[string]any{"rule_id": listedRuleID, "rule": rule}, false},
			{"a rule ID with a look-back", map[string]any{"rule_id": listedRuleID, "lookback_days": 7}, true},
			{"a rule with a look-back", map[string]any{"rule": rule, "lookback_days": 7}, true},
			{"all three", map[string]any{"rule_id": listedRuleID, "rule": rule, "lookback_days": 7}, false},
			{"a null rule ID", map[string]any{"rule_id": nil}, false},
			{"a null rule", map[string]any{"rule": nil}, false},
			{"a null look-back", map[string]any{"rule_id": listedRuleID, "lookback_days": nil}, false},
			{"a malformed rule ID", map[string]any{"rule_id": "rule-1"}, false},
			{"a look-back of zero days", map[string]any{"rule_id": listedRuleID, "lookback_days": 0}, false},
			{"a look-back of 366 days", map[string]any{"rule_id": listedRuleID, "lookback_days": 366}, false},
		} {
			before := d.count()
			res := callToolArgs(t, session, ToolDryRunRule, tc.args)
			sent := d.count() - before
			if tc.ok && (res.IsError || sent != 1) {
				t.Errorf("%s: error %v after %d requests: %s", tc.name, res.IsError, sent, resultText(t, res))
			}
			if !tc.ok && (!res.IsError || sent != 0 || decodeObject(t, resultText(t, res))["message"] != argumentsRefused.Message) {
				t.Errorf("%s: %s after %d requests, want the fixed refusal and none sent", tc.name, resultText(t, res), sent)
			}
		}
		// The handler checks the variant again.
		c, _ := newTestCatalog(t)
		call := ruleCall(t, &dispatches{answer: never(t)})
		id := listedRuleID
		for name, in := range map[string]dryRunInput{"neither": {}, "both": {RuleID: &id, Rule: &ruleInput{Logic: "and", Conditions: json.RawMessage(largeConditions)}}} {
			if res, _ := c.dryRunRule(apiclient.NewExecution(t.Context(), apiclient.MCPPolicy()), call, in); res == nil || !res.IsError {
				t.Errorf("%s: accepted, want refused", name)
			}
		}
	})

	t.Run("errors as the wrapper reports them", func(t *testing.T) {
		t.Parallel()
		problem := func(status int, typ string) string {
			body := fmt.Sprintf(`{"title":"x","status":%d,"detail":"d"`, status)
			if typ != "" {
				body += fmt.Sprintf(`,"type":%q`, typ)
			}
			return body + "}"
		}
		for _, tc := range []struct {
			name, tool string
			args       map[string]any
			status     int
			typ        string
			headers    []string
			sends      int
		}{
			{"an invalid cursor", ToolListRules, map[string]any{"cursor": "bad"}, 400, apiclient.ProblemTypeInvalidCursor, nil, 1},
			{"a key scope refusal", ToolListRules, nil, 403, apiclient.ProblemTypeKeyScope, nil, 1},
			{"a saved rule outside the org", ToolDryRunRule, map[string]any{"rule_id": listedRuleID}, 404, "", nil, 1},
			{"an unsaved rule refused", ToolDryRunRule, map[string]any{"rule": map[string]any{"logic": "and", "conditions": []any{}}}, 422, "", nil, 1},
			{"a rate limit", ToolValidateRule, map[string]any{"logic": "and", "conditions": []any{}}, 429, apiclient.ProblemTypeRateLimited, []string{"Retry-After", "7"}, 1},
			{"a dry-run time limit", ToolDryRunRule, map[string]any{"rule_id": listedRuleID}, 503, apiclient.ProblemTypeDryRunTimeLimit, nil, 1},
			{"evaluation unavailable", ToolDryRunRule, map[string]any{"rule_id": listedRuleID}, 503, "", nil, 1},
		} {
			session, d, _ := ruleSession(t, jsonResponse(tc.status, problem(tc.status, tc.typ), tc.headers...))
			res := callToolArgs(t, session, tc.tool, tc.args)
			got := decodeObject(t, resultText(t, res))
			typ, _ := got["type"].(string)
			if !res.IsError || got["kind"] != kindProblem || got["status"] != float64(tc.status) || typ != tc.typ {
				t.Errorf("%s: %v, want the %d problem", tc.name, got, tc.status)
			}
			if n := d.count(); n != tc.sends {
				t.Errorf("%s: %d requests, want %d", tc.name, n, tc.sends)
			}
		}
		// A busy dry-run is waited for, then answered.
		busy := 0
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			busy++
			if busy == 1 {
				jsonResponse(503, problem(503, apiclient.ProblemTypeDryRunBusy), "Retry-After", "0").ServeHTTP(w, r)
				return
			}
			jsonResponse(200, dryRunJSON(0, 0, false, nil, "")).ServeHTTP(w, r)
		})
		session, d, _ := ruleSession(t, h)
		if res := callToolArgs(t, session, ToolDryRunRule, map[string]any{"rule_id": listedRuleID}); res.IsError || d.count() != 2 {
			t.Errorf("busy then answered: error %v after %d requests: %s", res.IsError, d.count(), resultText(t, res))
		}
	})

	t.Run("no argument holding the key is sent, and no output shows it", func(t *testing.T) {
		t.Parallel()
		session, d, logs := ruleSession(t, jsonResponse(200, okValidationBody))
		escapedName := strings.ReplaceAll(testKey, "c", `\u0063`)
		for _, tc := range []struct {
			name string
			tool string
			args map[string]any
		}{
			{"a condition value", ToolValidateRule, map[string]any{"logic": "and", "conditions": []any{map[string]any{"field": "cve_id", "operator": "eq", "value": "x" + testKey}}}},
			{"a condition member name, escaped", ToolValidateRule, map[string]any{"logic": "and", "conditions": json.RawMessage(`[{"field":"cve_id","` + escapedName + `":1}]`)}},
			{"a watchlist ID", ToolValidateRule, map[string]any{"logic": "and", "conditions": []any{}, "watchlist_ids": []any{testKey}}},
			{"the logic", ToolValidateRule, map[string]any{"logic": testKey, "conditions": []any{}}},
			{"an unsaved rule's condition", ToolDryRunRule, map[string]any{"rule": map[string]any{"logic": "and", "conditions": []any{map[string]any{"field": testKey}}}}},
			{"a cursor", ToolListRules, map[string]any{"cursor": "c-" + testKey}},
			{"a cursor over its bound", ToolListRules, map[string]any{"cursor": strings.Repeat(testKey, 40)}},
			{"a status", ToolListRules, map[string]any{"status": testKey}},
		} {
			res := callToolArgs(t, session, tc.tool, tc.args)
			got := decodeObject(t, resultText(t, res))
			if !res.IsError || got["kind"] != kindInvalidInput {
				t.Errorf("%s: %v, want an invalid_input refusal", tc.name, got)
			}
			assertNoKey(t, tc.name, res, logs)
		}
		if n := d.count(); n != 0 {
			t.Errorf("%d requests sent for arguments holding the key, want none", n)
		}

		// A stored definition holding the key is withheld, and marked incomplete.
		session2, _, logs2 := ruleSession(t, jsonResponse(200, rulePage("", ruleEntryJSON("r",
			`[{"field":"description_primary","operator":"contains","value":"`+testKey+`"}]`, "[]"))))
		res := callToolArgs(t, session2, ToolListRules, nil)
		entry := decodeObject(t, resultText(t, res))["items"].([]any)[0].(map[string]any)
		if _, shown := entry["conditions"]; shown || entry["definition_complete"] != false || entry["conditions_omitted"] != float64(1) {
			t.Errorf("entry %v, want its conditions withheld and the definition marked incomplete", entry)
		}
		assertNoKey(t, "a stored definition", res, logs2)

		// A sample holding the key is withheld and counted.
		session3, _, logs3 := ruleSession(t, jsonResponse(200, dryRunJSON(2, 2, false, []string{"CVE-2026-00001", "CVE-" + testKey}, "")))
		res = callToolArgs(t, session3, ToolDryRunRule, map[string]any{"rule_id": listedRuleID})
		if got := decodeObject(t, resultText(t, res)); got["sample_cves_omitted"] != float64(1) || len(got["sample_cves"].([]any)) != 1 {
			t.Errorf("result %v, want the sample holding the key withheld", got)
		}
		assertNoKey(t, "a sample", res, logs3)

		// A next_cursor holding the key is not shown, and the page says it cannot continue.
		session5, _, logs5 := ruleSession(t, jsonResponse(200, rulePage("c-"+testKey, ruleEntryJSON("r", largeConditions, "[]"))))
		res = callToolArgs(t, session5, ToolListRules, nil)
		if got := decodeObject(t, resultText(t, res)); res.IsError || got["next_cursor"] != nil || got["continuation_unavailable"] != true || len(got["items"].([]any)) != 1 {
			t.Errorf("result %v, want the page with continuation_unavailable and no cursor", got)
		}
		assertNoKey(t, "a next_cursor", res, logs5)

		// A rule's status or logic, accepted as an unfamiliar enum value, cannot be left out: the
		// call fails with a fixed message.
		for member, entry := range map[string]string{
			"status": strings.Replace(ruleEntryJSON("r", largeConditions, "[]"), `"status":"active"`, `"status":"`+testKey+`"`, 1),
			"logic":  strings.Replace(ruleEntryJSON("r", largeConditions, "[]"), `"logic":"and"`, `"logic":"`+testKey+`"`, 1),
		} {
			s, _, l := ruleSession(t, jsonResponse(200, rulePage("", entry)))
			res := callToolArgs(t, s, ToolListRules, nil)
			got := decodeObject(t, resultText(t, res))
			if msg, _ := got["message"].(string); !res.IsError || got["kind"] != kindUndecodable || !strings.Contains(msg, "holds the API key") {
				t.Errorf("a rule %s holding the key: %v, want the fixed refusal", member, got)
			}
			assertNoKey(t, "a rule "+member, res, l)
		}

		// A diagnostic whose unfamiliar severity holds the key is left out and counted.
		session6, _, logs6 := ruleSession(t, jsonResponse(200, `{"valid":false,"errors":[{"index":0,"field":"f","message":"m","severity":"`+testKey+`"},`+
			`{"index":1,"field":"g","message":"m","severity":"error"}],"warnings":[],"is_epss_only":false,"has_epss_condition":false}`))
		res = callToolArgs(t, session6, ToolValidateRule, map[string]any{"logic": "and", "conditions": []any{}})
		if got := decodeObject(t, resultText(t, res)); res.IsError || got["error_count"] != float64(2) || got["errors_omitted"] != float64(1) || len(got["errors"].([]any)) != 1 {
			t.Errorf("result %v, want the diagnostic with the key left out and counted", got)
		}
		assertNoKey(t, "a diagnostic severity", res, logs6)

		// A look-back basis holding the key cannot be left out: the call fails with a fixed message.
		window := strings.Replace(completeWindow(30), `"basis":"current_data_published_in_window"`, `"basis":"`+testKey+`"`, 1)
		session7, _, logs7 := ruleSession(t, jsonResponse(200, dryRunJSON(0, 0, false, nil, window)))
		res = callToolArgs(t, session7, ToolDryRunRule, map[string]any{"rule_id": listedRuleID, "lookback_days": 30})
		if got := decodeObject(t, resultText(t, res)); !res.IsError || got["kind"] != kindUndecodable || !strings.Contains(got["message"].(string), "holds the API key") {
			t.Errorf("result %v, want the fixed refusal", got)
		}
		assertNoKey(t, "a look-back basis", res, logs7)

		// A diagnostic holding the key is withheld and counted; the totals stay.
		session4, _, logs4 := ruleSession(t, jsonResponse(200, `{"valid":false,"errors":[{"index":0,"field":"`+testKey+`","message":"unknown field","severity":"error"}],`+
			`"warnings":[],"is_epss_only":false,"has_epss_condition":false}`))
		res = callToolArgs(t, session4, ToolValidateRule, map[string]any{"logic": "and", "conditions": []any{}})
		if got := decodeObject(t, resultText(t, res)); got["error_count"] != float64(1) || got["errors_omitted"] != float64(1) || got["valid"] != false {
			t.Errorf("result %v, want the diagnostic withheld and counted", got)
		}
		assertNoKey(t, "a diagnostic", res, logs4)
	})
}
