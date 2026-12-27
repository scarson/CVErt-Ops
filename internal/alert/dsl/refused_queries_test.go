// ABOUTME: Tests of what is refused in a query: values that match nothing or everything by accident, and wrong structure.
// ABOUTME: testdata/refused_queries.json lists the queries and their messages; the web editor is tested against it too.
package dsl_test

import (
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/alert/dsl"
)

type refusedQuery struct {
	Name  string
	Query struct {
		Logic      string
		Conditions json.RawMessage
	}
	Errors []struct {
		Index          int
		Field, Message string
	}
	// Compiles is set where the refusal is for new queries only: a stored rule is evaluated.
	Compiles bool
	raw      json.RawMessage // the query as the file holds it
}

func loadRefusedQueries(t testing.TB) []refusedQuery {
	t.Helper()
	data, err := os.ReadFile("testdata/refused_queries.json")
	if err != nil {
		t.Fatal(err)
	}
	var queries []refusedQuery
	if err := json.Unmarshal(data, &queries); err != nil {
		t.Fatal(err)
	}
	var raws []struct{ Query json.RawMessage }
	if err := json.Unmarshal(data, &raws); err != nil {
		t.Fatal(err)
	}
	for i := range queries {
		queries[i].raw = raws[i].Query
	}
	if len(queries) == 0 {
		t.Fatal("no queries")
	}
	return queries
}

// problemsOf returns the blocking errors of a query that parse reads.
func problemsOf(parse func() (dsl.Rule, error)) (dsl.Rule, []dsl.ValidationError, bool) {
	rule, err := parse()
	if err != nil {
		return rule, []dsl.ValidationError{dsl.LocateParseError(err)}, false
	}
	return rule, blockingErrors(dsl.ValidateSearch(rule)), true
}

// TestRefusedQueries checks the place and the text of each error, for a whole query and for a
// rule whose logic and conditions come apart, and that Compile refuses what Parse lets through,
// so that a stored rule holding it fails closed, unless the query says that it compiles.
func TestRefusedQueries(t *testing.T) {
	t.Parallel()
	for _, tt := range loadRefusedQueries(t) {
		t.Run(tt.Name, func(t *testing.T) {
			t.Parallel()
			want := make([]dsl.ValidationError, len(tt.Errors))
			for i, e := range tt.Errors {
				want[i] = dsl.ValidationError{Index: e.Index, Field: e.Field, Message: e.Message, Severity: "error"}
			}
			rule, got, parsed := problemsOf(func() (dsl.Rule, error) { return dsl.Parse(tt.raw) })
			if !slices.Equal(got, want) {
				t.Errorf("query %s:\n got %+v\nwant %+v", tt.raw, got, want)
			}
			if _, got, _ := problemsOf(func() (dsl.Rule, error) { return dsl.ParseRule(tt.Query.Logic, tt.Query.Conditions) }); !slices.Equal(got, want) {
				t.Errorf("logic %q and conditions %s:\n got %+v\nwant %+v", tt.Query.Logic, tt.Query.Conditions, got, want)
			}
			if parsed {
				if _, err := dsl.Compile(rule, uuid.New(), 1, uuid.New(), nil); (err == nil) != tt.Compiles {
					t.Errorf("Compile error = %v, want compiles = %t", err, tt.Compiles)
				}
			}
		})
	}
}

// TestCompile_RefusesListValue checks that Compile alone refuses a list with nothing or null in
// it, under both logics, and says which condition and item. Under "or" package names are merged first.
func TestCompile_RefusesListValue(t *testing.T) {
	t.Parallel()
	for _, fd := range dsl.ExportFieldDescriptions() {
		for _, op := range fd.ValidOps {
			if !slices.Contains([]string{"in", "not_in", "contains_any", "contains_all"}, op) {
				continue
			}
			for value, want := range map[string]string{
				`[]`:           "value must list at least one item",
				`null`:         "value must be an array of strings, not null",
				`["x:x",null]`: "value[1] must be a string, not null",
			} {
				for _, logic := range []dsl.Logic{dsl.LogicAnd, dsl.LogicOr} {
					r := dsl.Rule{Logic: logic, Conditions: []dsl.Condition{
						{Field: "in_cisa_kev", Op: "eq", Value: json.RawMessage(`true`)},
						{Field: fd.Name, Op: op, Value: json.RawMessage(value)},
					}}
					_, err := dsl.Compile(r, testRuleID, 1, testOrgID, nil)
					if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), fd.Name) {
						t.Errorf("%s %s %s %s: Compile error = %v, want %q and the field", logic, fd.Name, op, value, err, want)
					}
				}
			}
		}
	}
}

// TestLocateParseError covers the faults outside the conditions, for which the web editor has
// words of its own, and those of JSON that is not sound.
func TestLocateParseError(t *testing.T) {
	t.Parallel()
	const condition = `[{"field":"severity","operator":"eq","value":"high"}]`
	for _, tt := range []struct{ query, field, message string }{
		{`5`, "", "the query must be an object, not a number"},
		{`[]`, "", "the query must be an object, not an array"},
		{`{"logic":`, "", "the query is not valid JSON"},
		{`{"logic":"and","logic":"or","conditions":` + condition + `}`, "", "the query is not valid JSON"},
		{`{"conditions":` + condition + `}`, "logic", `logic is missing; it must be "and" or "or"`},
		{`{"logic":null,"conditions":` + condition + `}`, "logic", `logic is missing; it must be "and" or "or"`},
		{`{"logic":5,"conditions":` + condition + `}`, "logic", "logic must be a string, not a number"},
		{`{"logic":"AND","conditions":` + condition + `}`, "logic", `logic must be "and" or "or", not "AND"`},
		{`{"logic":"` + strings.Repeat("x", 65) + `","conditions":` + condition + `}`, "logic", `logic must be "and" or "or", not "` + strings.Repeat("x", 64) + `"...`},
		{`{"logic":"and"}`, "conditions", "conditions are missing"},
		{`{"logic":"and","conditions":null}`, "conditions", "conditions are missing"},
		{`{"logic":"and","conditions":{}}`, "conditions", "conditions must be an array, not an object"},
		{`{"logic":"and","conditions":` + condition + `,"limit":5}`, "limit", `"limit" is not part of a query, which has only "logic" and "conditions"`},
	} {
		_, err := dsl.Parse([]byte(tt.query))
		if err == nil {
			t.Errorf("%s: accepted", tt.query)
			continue
		}
		want := dsl.ValidationError{Index: -1, Field: tt.field, Message: tt.message, Severity: "error"}
		if got := dsl.LocateParseError(err); got != want {
			t.Errorf("%s:\n got %+v\nwant %+v", tt.query, got, want)
		}
	}

	// The cause stays in the chain, for a log.
	_, err := dsl.Parse([]byte(`{"logic":`))
	if _, ok := errors.AsType[*jsontext.SyntacticError](err); !ok {
		t.Errorf("error %v does not hold the decoder's", err)
	}
}

// TestParseRule_Faults covers what only a rule with separate logic and conditions can lack.
func TestParseRule_Faults(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ logic, conditions, field, message string }{
		{"and", "", "conditions", "conditions are missing"},
		{"", "", "logic", `logic is missing; it must be "and" or "or"`},
		{"xor", `[5]`, "logic", `logic must be "and" or "or", not "xor"`}, // logic comes first
	} {
		_, err := dsl.ParseRule(tt.logic, []byte(tt.conditions))
		want := dsl.ValidationError{Index: -1, Field: tt.field, Message: tt.message, Severity: "error"}
		if err == nil || dsl.LocateParseError(err) != want {
			t.Errorf("logic %q, conditions %q: error %v, want %+v", tt.logic, tt.conditions, err, want)
		}
	}
	rule, err := dsl.ParseRule("or", []byte(`[{"field":"severity","operator":"eq","value":"high"}]`))
	if err != nil || rule.Logic != dsl.LogicOr || len(rule.Conditions) != 1 {
		t.Errorf("a sound rule: %+v, %v", rule, err)
	}
}

// TestValidate_InvalidRegexText checks that the refusal of a pattern names the fault and the
// part of the pattern, and not the library.
func TestValidate_InvalidRegexText(t *testing.T) {
	t.Parallel()
	errs := dsl.ValidateSearch(mustParse(t, ruleJSON("and", severityCritical, `{"field":"description_primary","operator":"regex","value":"heap[a"}`)))
	want := dsl.ValidationError{Index: 1, Field: "description_primary", Message: `invalid regex: missing closing ]: "[a"`, Severity: "error"}
	if len(errs) != 1 || errs[0] != want {
		t.Errorf("errors = %+v, want %+v", errs, want)
	}
}
