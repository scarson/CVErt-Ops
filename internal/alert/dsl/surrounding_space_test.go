// ABOUTME: Tests that Validate refuses white space around a value that is compared exactly.
// ABOUTME: Such a value matches nothing, while a pattern or search text can mean its spaces.
package dsl_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/scarson/cvert-ops/internal/alert/dsl"
)

func TestValidate_SpaceAroundExactValue(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		field, op, value string
		want             string // the message; empty when the value is accepted
	}{
		{"cve_id", "eq", `"CVE-2024-3094 "`, `value "CVE-2024-3094 " must not start or end with white space`},
		{"cve_id", "neq", `" CVE-2024-3094"`, `value " CVE-2024-3094" must not start or end with white space`},
		{"cve_id", "in", `["CVE-2024-3094","CVE-2024-3095\n"," CVE-2024-3096"]`, `value "CVE-2024-3095\n" must not start or end with white space`},
		{"cve_id", "not_in", `["\tCVE-2024-3094"]`, `value "\tCVE-2024-3094" must not start or end with white space`},
		{"cve_id", "eq", `" "`, `value " " must not start or end with white space`},
		{"cwe_ids", "contains_any", `["CWE-79 "]`, `value "CWE-79 " must not start or end with white space`},
		{"cwe_ids", "contains_all", `["CWE-79"," CWE-89"]`, `value " CWE-89" must not start or end with white space`},
		{"severity", "eq", `"high "`, `value "high " must not start or end with white space`},
		{"affected.ecosystem", "eq", `"Debian:13 "`, `value "Debian:13 " must not start or end with white space`},
		{"affected.ecosystem", "not_in", `["npm"," PyPI"]`, `value " PyPI" must not start or end with white space`},
		{"affected.package", "eq", `"lodash "`, `value "lodash " must not start or end with white space`},
		{"affected.package", "in", `["lodash","\u00a0left-pad"]`, `value "\u00a0left-pad" must not start or end with white space`},
		{"affected.package", "eq", `" "`, "value must not be empty"},

		{"cve_id", "in", `["CVE-2024-3094","GHSA-jfh8-c2jp-5v3q"]`, ""},
		{"affected.package", "eq", `"Some Product"`, ""},
		{"affected.package", "contains", `"apache "`, ""},
		{"affected.package", "starts_with", `" apache"`, ""},
		{"cve_id", "regex", `"^CVE-2024 ?"`, ""},
		{"description_primary", "contains", `" rce "`, ""},
		{"fts_query", "matches", `" remote code "`, ""},
	} {
		t.Run(tt.field+" "+tt.op+" "+tt.value, func(t *testing.T) {
			t.Parallel()
			r := dsl.Rule{Logic: dsl.LogicAnd, Conditions: []dsl.Condition{
				{Field: "severity", Op: "eq", Value: json.RawMessage(`"critical"`)},
				{Field: tt.field, Op: tt.op, Value: json.RawMessage(tt.value)},
			}}
			errs, _, _ := dsl.Validate(r, false)
			var refusals []dsl.ValidationError
			for _, e := range errs {
				if e.Severity == "error" {
					refusals = append(refusals, e)
				}
			}
			if tt.want == "" {
				if len(refusals) != 0 {
					t.Errorf("errors = %+v, want none", refusals)
				}
				return
			}
			if len(refusals) != 1 || refusals[0].Message != tt.want || refusals[0].Index != 1 || refusals[0].Field != tt.field {
				t.Errorf("errors = %+v, want one on condition 1, %q", refusals, tt.want)
			}
		})
	}
}

// TestValidate_SpaceAroundManyValues requires one error however many values have spaces, so
// a response stays far smaller than the request it answers.
func TestValidate_SpaceAroundManyValues(t *testing.T) {
	t.Parallel()
	value := json.RawMessage(`["CVE-2024-1 "` + strings.Repeat(`,"CVE-2024-1 "`, 5000) + `]`)
	r := dsl.Rule{Logic: dsl.LogicAnd, Conditions: []dsl.Condition{{Field: "cve_id", Op: "in", Value: value}}}
	if errs, _, _ := dsl.Validate(r, false); len(errs) != 1 {
		t.Errorf("got %d errors, want 1", len(errs))
	}
}
