// ABOUTME: Tests of how many text search conditions a rule may hold.
// ABOUTME: Which fields and operators count, on both sides of the limit, and that a stored rule above it compiles.
package dsl_test

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/scarson/cvert-ops/internal/alert/dsl"
)

const msgTooManyTextSearches = "a rule may hold at most 10 text search conditions: fts_query, and contains, starts_with and ends_with on description_primary and affected.package"

// TestValidate_TextSearchLimit checks, for every field and operator, that eleven conditions are
// refused if and only if they search a text, and that ten never are for that.
func TestValidate_TextSearchLimit(t *testing.T) {
	t.Parallel()
	searches := []string{
		"affected.package contains", "affected.package ends_with", "affected.package starts_with",
		"description_primary contains", "description_primary ends_with", "description_primary starts_with",
		"fts_query matches",
	}
	refusal := dsl.ValidationError{Index: -1, Message: msgTooManyTextSearches, Severity: "error"}
	var counted []string
	for _, fd := range dsl.ExportFieldDescriptions() {
		for _, op := range fd.ValidOps {
			// The value has no part in the count, so it need not be valid.
			c := dsl.Condition{Field: fd.Name, Op: op, Value: json.RawMessage(`"chrome"`)}
			// Under "or", so that the limit on the sets of an "and" rule does not apply.
			errs, _, _ := dsl.Validate(dsl.Rule{Logic: dsl.LogicOr, Conditions: slices.Repeat([]dsl.Condition{c}, 11)}, true)
			if slices.Contains(errs, refusal) {
				counted = append(counted, fd.Name+" "+op)
			}
			errs, _, _ = dsl.Validate(dsl.Rule{Logic: dsl.LogicOr, Conditions: slices.Repeat([]dsl.Condition{c}, 10)}, true)
			if hasMessage(errs, msgTooManyTextSearches) {
				t.Errorf("%s %s: ten conditions are refused", fd.Name, op)
			}
		}
	}
	slices.Sort(counted)
	if !slices.Equal(counted, searches) {
		t.Errorf("counted as text searches: %q, want %q", counted, searches)
	}
}

// TestValidate_TextSearchLimitOfWholeRule counts the searches of every field together, under both
// logics and for a rule and a search, beside conditions that do not count. Compile takes a rule
// above the limit, so that a stored one is evaluated.
func TestValidate_TextSearchLimitOfWholeRule(t *testing.T) {
	t.Parallel()
	cond := func(field, op, value string) dsl.Condition {
		return dsl.Condition{Field: field, Op: op, Value: json.RawMessage(value)}
	}
	ten := []dsl.Condition{
		cond("fts_query", "matches", `"heap overflow"`),
		cond("fts_query", "matches", `"heap overflow"`), // the same condition twice is two searches
		cond("description_primary", "contains", `"chrome"`),
		cond("description_primary", "starts_with", `"chrome"`),
		cond("description_primary", "ends_with", `"chrome"`),
		cond("description_primary", "contains", `"firefox"`),
		cond("affected.package", "contains", `"lodash"`),
		cond("affected.package", "starts_with", `"lodash"`),
		cond("affected.package", "ends_with", `"lodash"`),
		cond("affected.package", "contains", `"minimist"`),
	}
	others := []dsl.Condition{
		cond("severity", "eq", `"high"`),
		cond("affected.package", "in", `["lodash","minimist"]`),
		cond("cwe_ids", "contains_any", `["CWE-79","CWE-89"]`),
		// An operator that the field does not take has an error of its own.
		cond("severity", "contains", `"high"`),
	}
	for _, logic := range []dsl.Logic{dsl.LogicAnd, dsl.LogicOr} {
		within := dsl.Rule{Logic: logic, Conditions: slices.Concat(others, ten)}
		above := dsl.Rule{Logic: logic, Conditions: slices.Concat(ten, others[:3], ten[:1])}
		for name, validate := range map[string]func(dsl.Rule) []dsl.ValidationError{
			"rule":   func(r dsl.Rule) []dsl.ValidationError { errs, _, _ := dsl.Validate(r, false); return errs },
			"search": dsl.ValidateSearch,
		} {
			if got := blockingErrors(validate(within)); len(got) != 1 || got[0].Index != 3 {
				t.Errorf("%s %s within the limit: errors = %+v, want only that of condition 3", logic, name, got)
			}
			want := []dsl.ValidationError{{Index: -1, Message: msgTooManyTextSearches, Severity: "error"}}
			if got := blockingErrors(validate(above)); !slices.Equal(got, want) {
				t.Errorf("%s %s above the limit: errors = %+v, want %+v", logic, name, got, want)
			}
		}
		if _, err := dsl.Compile(above, testRuleID, 1, testOrgID, nil); err != nil {
			t.Errorf("%s: Compile: %v", logic, err)
		}
	}
}
