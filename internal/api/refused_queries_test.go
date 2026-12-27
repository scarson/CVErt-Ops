// ABOUTME: Tests that every route taking a query refuses the same faults, each at its place and with one text.
// ABOUTME: Also covers a rule and a saved search that hold a refused query in the database, when they are run.
package api

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/danielgtaylor/huma/v2"

	"github.com/scarson/cvert-ops/internal/alert"
	"github.com/scarson/cvert-ops/internal/alert/dsl"
)

// refusedQuery is an entry of the rule language's list of refused queries, which the
// language's own tests and the web editor's check too.
type refusedQuery struct {
	Name  string `json:"name"`
	Query struct {
		Logic      json.RawMessage `json:"logic"`
		Conditions json.RawMessage `json:"conditions"`
	} `json:"query"`
	Errors []struct {
		Index   int    `json:"index"`
		Field   string `json:"field"`
		Message string `json:"message"`
	} `json:"errors"`
}

func loadRefusedQueries(t *testing.T) []refusedQuery {
	t.Helper()
	data, err := os.ReadFile("../alert/dsl/testdata/refused_queries.json")
	if err != nil {
		t.Fatal(err)
	}
	var queries []refusedQuery
	if err := json.Unmarshal(data, &queries); err != nil {
		t.Fatal(err)
	}
	if len(queries) == 0 {
		t.Fatal("no queries")
	}
	return queries
}

// located returns q's errors as "<location>: <message>" for a query at base.
func (q refusedQuery) located(base string) []string {
	var located []string
	for _, e := range q.Errors {
		loc := base
		if e.Index >= 0 {
			loc += fmt.Sprintf(".conditions[%d]", e.Index)
		}
		if e.Field != "" {
			loc += "." + e.Field
		} else if e.Index < 0 {
			loc += ".conditions"
		}
		located = append(located, loc+": "+e.Message)
	}
	return located
}

// problemErrors returns the errors of a problem response as "<location>: <message>".
func problemErrors(t *testing.T, raw []byte) (detail string, located []string) {
	t.Helper()
	var problem huma.ErrorModel
	if err := json.Unmarshal(raw, &problem); err != nil {
		t.Fatalf("decode problem %s: %v", raw, err)
	}
	for _, e := range problem.Errors {
		located = append(located, e.Location+": "+e.Message)
	}
	return problem.Detail, located
}

// TestRefusedQueries_EveryRoute sends each refused query to each route that takes one.
func TestRefusedQueries_EveryRoute(t *testing.T) {
	t.Parallel()
	f := newDryRunFixture(t)
	// The queries are sent faster than any tier allows.
	f.storeRow(t, `UPDATE organizations SET tier_overrides = '{"api_rate_limit": 100000}' WHERE id = $1`, f.orgID)
	const sound = `"logic":"and","conditions":[{"field":"severity","operator":"eq","value":"high"}]`
	ruleID := f.createRule(t, `{"name":"Target","enabled":false,`+sound+`}`)
	searchID := decodeID(t, f.mustPost(t, "/saved-searches", `{"name":"Target","query_json":{`+sound+`}}`, http.StatusCreated))
	count := func() (n int) {
		t.Helper()
		if err := f.db.DB().QueryRowContext(t.Context(),
			`SELECT (SELECT count(*) FROM alert_rules) + (SELECT count(*) FROM saved_searches)`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := count()

	queries := loadRefusedQueries(t)
	// The web editor has words of its own for logic, so the list leaves it out.
	var logic []refusedQuery
	if err := json.Unmarshal([]byte(`[
		{"name":"another logic","query":{"logic":"xor","conditions":[{"field":"severity","operator":"eq","value":"high"}]},
		 "errors":[{"index":-1,"field":"logic","message":"logic must be \"and\" or \"or\", not \"xor\""}]},
		{"name":"an empty logic","query":{"logic":"","conditions":[{"field":"severity","operator":"eq","value":"high"}]},
		 "errors":[{"index":-1,"field":"logic","message":"logic is missing; it must be \"and\" or \"or\""}]}
	]`), &logic); err != nil {
		t.Fatal(err)
	}
	for _, q := range append(queries, logic...) {
		t.Run(q.Name, func(t *testing.T) {
			rule := fmt.Sprintf(`"logic":%s,"conditions":%s`, q.Query.Logic, q.Query.Conditions)
			for _, r := range []struct{ method, path, body, base string }{
				{http.MethodPost, "/alert-rules", `{"name":"Refused",` + rule + `}`, "body"},
				{http.MethodPatch, "/alert-rules/" + ruleID, `{` + rule + `}`, "body"},
				{http.MethodPost, "/alert-rules/dry-run", `{` + rule + `}`, "body"},
				{http.MethodPost, "/saved-searches", `{"name":"Refused","query_json":{` + rule + `}}`, "body.query_json"},
				{http.MethodPatch, "/saved-searches/" + searchID, `{"query_json":{` + rule + `}}`, "body.query_json"},
			} {
				status, raw := f.send(t, r.method, r.path, r.body)
				if status != http.StatusUnprocessableEntity {
					t.Errorf("%s %s: got %d, want 422 (body %s)", r.method, r.path, status, raw)
					continue
				}
				if _, got := problemErrors(t, raw); !slices.Equal(got, q.located(r.base)) {
					t.Errorf("%s %s: errors\n got %q\nwant %q", r.method, r.path, got, q.located(r.base))
				}
			}

			var result validateRuleResponse
			if err := json.Unmarshal(f.mustPost(t, "/alert-rules/validate", `{`+rule+`}`, http.StatusOK), &result); err != nil {
				t.Fatal(err)
			}
			var want []dslErrorEntry
			for _, e := range q.Errors {
				want = append(want, dslErrorEntry{Index: e.Index, Field: e.Field, Message: e.Message, Severity: "error"})
			}
			if result.Valid || !slices.Equal(result.Errors, want) {
				t.Errorf("validate = %+v, want invalid with %+v", result, want)
			}
		})
	}
	if n := count(); n != before {
		t.Errorf("%d rules and searches are stored, want the %d from before", n, before)
	}
}

// TestRefusedQueries_StoredRuleDryRun checks that the dry-run of a saved rule that cannot be
// evaluated says what is wrong with it, and that one which can be evaluated runs.
func TestRefusedQueries_StoredRuleDryRun(t *testing.T) {
	t.Parallel()
	f := newDryRunFixture(t)
	const sound = `[{"field":"severity","operator":"eq","value":"high"}]`
	id := f.createRule(t, `{"name":"Stored","enabled":false,"logic":"and","conditions":`+sound+`}`)
	for _, tc := range []struct{ conditions, want string }{
		{`[{"field":"severity","operator":"not_in","value":[]}]`, `rule.conditions[0].severity: value must list at least one item`},
		{`[{"field":"cwe_ids","operator":"contains_any","value":["CWE-79",null]}]`, `rule.conditions[0].cwe_ids: value[1] must be a string, not null`},
		{`[{"field":"cve_id","operator":"in","value":null}]`, `rule.conditions[0].cve_id: value must be an array of strings, not null`},
		{`[null]`, `rule.conditions[0]: a condition must be an object, not null`},
		{`[]`, `rule.conditions: conditions must list at least one condition`},
	} {
		f.storeRow(t, `UPDATE alert_rules SET conditions = $1 WHERE id = $2`, tc.conditions, id)
		status, _, raw := f.post(t, f.token, "/alert-rules/"+id+"/dry-run", "")
		detail, got := problemErrors(t, raw)
		if status != http.StatusUnprocessableEntity || detail != storedRuleInvalid || !slices.Equal(got, []string{tc.want}) {
			t.Errorf("%s: got %d %q %q, want 422 %q", tc.conditions, status, detail, got, tc.want)
		}
	}
	f.storeRow(t, `UPDATE alert_rules SET conditions = $1 WHERE id = $2`, sound, id)
	f.mustPost(t, "/alert-rules/"+id+"/dry-run", "", http.StatusOK)
}

// TestStoredRuleOverValueLimits checks saved rules whose values are over the limits of a rule: the
// dry-run evaluates one, and says which limit it is over when the database refuses its query. A
// change of another member is not refused for it.
func TestStoredRuleOverValueLimits(t *testing.T) {
	t.Parallel()
	f := newDryRunFixture(t)
	id := f.createRule(t, `{"name":"Stored","enabled":false,"logic":"and","conditions":[{"field":"severity","operator":"eq","value":"high"}]}`)
	long := `[{"field":"fts_query","operator":"matches","value":"` + strings.Repeat("a1 ", 1000) + `"}]`
	f.storeRow(t, `UPDATE alert_rules SET conditions = $1 WHERE id = $2`, long, id)
	if status, _, raw := f.post(t, f.token, "/alert-rules/"+id+"/dry-run", ""); status != http.StatusOK {
		t.Errorf("dry-run of a long search text: got %d %s, want 200", status, raw)
	}
	if status, raw := f.send(t, http.MethodPatch, "/alert-rules/"+id, `{"name":"Renamed"}`); status != http.StatusOK {
		t.Errorf("rename: got %d %s, want 200", status, raw)
	}

	db, err := sql.Open("pgx", f.db.URL+"&max_stack_depth=100kB")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close() //nolint:errcheck // test cleanup
	f.srv.alertEvaluator = alert.New(db, f.db.Store, alert.NewRuleCache(), slog.New(slog.DiscardHandler), 0)
	status, _, raw := f.post(t, f.token, "/alert-rules/"+id+"/dry-run", "")
	detail, got := problemErrors(t, raw)
	want := []string{"rule.conditions[0].fts_query: value must not exceed 1000 characters"}
	if status != http.StatusUnprocessableEntity || detail != storedRuleInvalid || !slices.Equal(got, want) {
		t.Errorf("dry-run that the database refuses: got %d %q %q, want 422 %q", status, detail, got, want)
	}
}

// TestStoredQueryOverTextSearchLimit checks a saved rule and a saved search with more text searches
// than a query may hold. The rule is evaluated, renamed and activated as it is, and a change of its
// conditions has to come within the limit. The search is refused until it is edited.
func TestStoredQueryOverTextSearchLimit(t *testing.T) {
	t.Parallel()
	f := newDryRunFixture(t)
	const tooMany = "a rule may hold at most 10 text search conditions: fts_query, and contains, starts_with and ends_with on description_primary and affected.package"
	const sound = `"logic":"or","conditions":[{"field":"severity","operator":"eq","value":"high"}]`
	const search = `{"field":"description_primary","operator":"contains","value":"overflow"}`
	above := `[` + strings.Repeat(search+",", dsl.MaxTextSearches) + search + `]`

	id := f.createRule(t, `{"name":"Stored","enabled":false,`+sound+`}`)
	f.storeRow(t, `UPDATE alert_rules SET conditions = $1 WHERE id = $2`, above, id)
	f.mustPost(t, "/alert-rules/"+id+"/dry-run", "", http.StatusOK)
	for _, body := range []string{`{"name":"Renamed"}`, `{"enabled":true}`, `{"enabled":false}`} {
		if status, raw := f.send(t, http.MethodPatch, "/alert-rules/"+id, body); status != http.StatusOK {
			t.Errorf("PATCH %s: got %d %s, want 200", body, status, raw)
		}
	}
	status, raw := f.send(t, http.MethodPatch, "/alert-rules/"+id, `{"conditions":`+above+`}`)
	if _, got := problemErrors(t, raw); status != http.StatusUnprocessableEntity || !slices.Equal(got, []string{"body.conditions: " + tooMany}) {
		t.Errorf("PATCH of the conditions: got %d %q", status, got)
	}

	id = decodeID(t, f.mustPost(t, "/saved-searches", `{"name":"Stored","query_json":{`+sound+`}}`, http.StatusCreated))
	f.storeRow(t, `UPDATE saved_searches SET query_json = $1 WHERE id = $2`, `{"logic":"or","conditions":`+above+`}`, id)
	status, _, raw = f.post(t, f.token, "/saved-searches/"+id+"/execute", "")
	if _, got := problemErrors(t, raw); status != http.StatusUnprocessableEntity || !slices.Equal(got, []string{"query_json.conditions: " + tooMany}) {
		t.Errorf("execute: got %d %q", status, got)
	}
}

// TestRefusedQueries_StoredRuleActivate checks that a saved rule that cannot be evaluated is
// not activated, whichever status it has, and that its errors are the dry-run's. The rule can
// still be renamed and disabled, and activated once its conditions are corrected.
func TestRefusedQueries_StoredRuleActivate(t *testing.T) {
	t.Parallel()
	f := newDryRunFixture(t)
	const sound = `[{"field":"severity","operator":"eq","value":"high"}]`
	id := f.createRule(t, `{"name":"Stored","enabled":false,"logic":"and","conditions":`+sound+`}`)
	path := "/alert-rules/" + id
	scans := func() (n int) {
		t.Helper()
		if err := f.db.DB().QueryRowContext(t.Context(), `SELECT count(*) FROM job_queue WHERE queue = 'alert_activation'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	patch := func(body string) (int, string, []string, alertRuleEntry) {
		t.Helper()
		status, raw := f.send(t, http.MethodPatch, path, body)
		if status == http.StatusOK {
			var entry alertRuleEntry
			if err := json.Unmarshal(raw, &entry); err != nil {
				t.Fatal(err)
			}
			return status, "", nil, entry
		}
		detail, located := problemErrors(t, raw)
		return status, detail, located, alertRuleEntry{}
	}

	for _, stored := range []struct{ status, conditions, want string }{
		{"error", `[{"field":"severity","operator":"not_in","value":[]}]`, `rule.conditions[0].severity: value must list at least one item`},
		{"disabled", `[{"field":"severity","operator":"eq","value":"high"},{"field":"cwe_ids","operator":"contains_any","value":["CWE-79",null]}]`, `rule.conditions[1].cwe_ids: value[1] must be a string, not null`},
		{"draft", `[null]`, `rule.conditions[0]: a condition must be an object, not null`},
	} {
		f.storeRow(t, `UPDATE alert_rules SET conditions = $1, status = $2 WHERE id = $3`, stored.conditions, stored.status, id)
		for _, body := range []string{`{"enabled":true}`, `{"enabled":true,"name":"Renamed"}`} {
			status, detail, got, _ := patch(body)
			if status != http.StatusUnprocessableEntity || detail != storedRuleInvalid || !slices.Equal(got, []string{stored.want}) {
				t.Errorf("%s in %s: got %d %q %q, want 422 %q", body, stored.status, status, detail, got, stored.want)
			}
		}
		if status, _, got, entry := patch(`{"name":"Still ` + stored.status + `"}`); status != http.StatusOK || entry.Status != stored.status {
			t.Errorf("rename in %s: got %d %q, status %q", stored.status, status, got, entry.Status)
		}
	}
	if n := scans(); n != 0 {
		t.Errorf("%d activation scans are queued, want none", n)
	}
	if status, _, got, _ := patch(`{"enabled":false}`); status != http.StatusOK {
		t.Errorf("disable: got %d %q, want 200", status, got)
	}

	// Corrected and activated in one request.
	if status, _, got, entry := patch(`{"enabled":true,"conditions":` + sound + `}`); status != http.StatusOK || entry.Status != "activating" {
		t.Errorf("correct and activate: got %d %q, status %q", status, got, entry.Status)
	}
	if n := scans(); n != 1 {
		t.Errorf("%d activation scans are queued, want 1", n)
	}
}

// TestRefusedQueries_ActivateReadsAsTheEvaluatorDoes activates a rule whose value validation
// refuses and the evaluator reads: its scan would not fail.
func TestRefusedQueries_ActivateReadsAsTheEvaluatorDoes(t *testing.T) {
	t.Parallel()
	f := newDryRunFixture(t)
	id := f.createRule(t, `{"name":"Stored","enabled":false,"logic":"and","conditions":[{"field":"severity","operator":"eq","value":"high"}]}`)
	f.storeRow(t, `UPDATE alert_rules SET conditions = $1, status = 'disabled' WHERE id = $2`,
		`[{"field":"cve_id","operator":"in","value":["CVE-2024-3094 "]}]`, id)
	if status, raw := f.send(t, http.MethodPatch, "/alert-rules/"+id, `{"enabled":true}`); status != http.StatusOK {
		t.Errorf("got %d %s, want 200", status, raw)
	}
}

// TestRefusedQueries_StoredSearchExecute checks the same of a saved search.
func TestRefusedQueries_StoredSearchExecute(t *testing.T) {
	t.Parallel()
	f := newDryRunFixture(t)
	const sound = `{"logic":"and","conditions":[{"field":"severity","operator":"eq","value":"high"}]}`
	id := decodeID(t, f.mustPost(t, "/saved-searches", `{"name":"Stored","query_json":`+sound+`}`, http.StatusCreated))
	execute := "/saved-searches/" + id + "/execute"
	for _, tc := range []struct{ query, want string }{
		{strings.Replace(sound, `"eq","value":"high"`, `"not_in","value":[]`, 1), `query_json.conditions[0].severity: value must list at least one item`},
		{strings.Replace(sound, `"eq","value":"high"`, `"in","value":["high",null]`, 1), `query_json.conditions[0].severity: value[1] must be a string, not null`},
		{`{"logic":"and"}`, `query_json.conditions: conditions are missing`},
		{`5`, `query_json: the query must be an object, not a number`},
	} {
		f.storeRow(t, `UPDATE saved_searches SET query_json = $1 WHERE id = $2`, tc.query, id)
		status, _, raw := f.post(t, f.token, execute, "")
		if _, got := problemErrors(t, raw); status != http.StatusUnprocessableEntity || !slices.Equal(got, []string{tc.want}) {
			t.Errorf("%s: got %d %q, want 422 %q", tc.query, status, got, tc.want)
		}
	}
	f.storeRow(t, `UPDATE saved_searches SET query_json = $1 WHERE id = $2`, sound, id)
	f.mustPost(t, execute, "", http.StatusOK)
}

// storeRow runs an update of one row, for a value that the API would refuse.
func (f *dryRunFixture) storeRow(t *testing.T, update string, args ...any) {
	t.Helper()
	res, err := f.db.DB().ExecContext(t.Context(), update, args...)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		t.Fatalf("updated %d rows (%v), want 1", n, err)
	}
}
