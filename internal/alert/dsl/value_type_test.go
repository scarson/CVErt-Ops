// ABOUTME: Tests of the messages for a condition value of the wrong JSON type, for every kind of field.
// ABOUTME: Each says in the words of JSON what the value must be and what it is, and names no Go type.
package dsl_test

import (
	"fmt"
	"testing"

	"github.com/scarson/cvert-ops/internal/alert/dsl"
)

func TestValidate_ValueOfTheWrongType(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ field, op, value, want string }{
		{"cvss_v3_score", "gte", `"high"`, "value must be a number, not a string"},
		{"cvss_v3_score", "gte", `null`, "value must be a number, not null"},
		{"cvss_v3_score", "gte", `[7]`, "value must be a number, not an array"},
		{"cvss_v3_score", "gte", `1e999`, "value must be a number in the allowed range"},
		{"date_published", "gte", `12345`, "value must be a string, not a number"},
		{"in_cisa_kev", "eq", `"yes"`, "value must be true or false, not a string"},
		{"in_cisa_kev", "eq", `null`, "value must be true or false, not null"},
		{"cve_id", "eq", `{}`, "value must be a string, not an object"},
		{"cve_id", "in", `"CVE-2024-0001"`, "value must be an array of strings, not a string"},
		{"cve_id", "in", `["CVE-2024-0001",7]`, "value[1] must be a string, not a number"},
		{"severity", "eq", `true`, "value must be a string, not true or false"},
		{"severity", "not_in", `{"a":1}`, "value must be an array of strings, not an object"},
		{"cwe_ids", "contains_any", `"CWE-79"`, "value must be an array of strings, not a string"},
		{"cwe_ids", "contains_all", `[["CWE-79"]]`, "value[0] must be a string, not an array"},
		{"description_primary", "contains", `123`, "value must be a string, not a number"},
		{"description_primary", "regex", `5`, "regex value must be a string, not a number"},
		{"description_primary", "regex", `null`, "regex value must be a string, not null"},
		{"fts_query", "matches", `5`, "value must be a string, not a number"},
		{"fts_query", "matches", `null`, "value must be a string, not null"},
		{"affected.ecosystem", "eq", `123`, "value must be a string, not a number"},
		{"affected.package", "in", `7`, "value must be an array of strings, not a number"},
		{"affected.cpe_product", "eq", `7`, "value must be a string, not a number"},
		{"affected.cpe_product", "in", `"nodejs:node.js"`, "value must be an array of strings, not a string"},
	} {
		t.Run(tt.field+" "+tt.op+" "+tt.value, func(t *testing.T) {
			t.Parallel()
			rule := ruleJSON("and", `{"field":"severity","operator":"eq","value":"high"}`,
				fmt.Sprintf(`{"field":%q,"operator":%q,"value":%s}`, tt.field, tt.op, tt.value))
			var got []dsl.ValidationError
			errs, _, _ := dsl.Validate(mustParse(t, rule), false)
			for _, e := range errs {
				if e.Severity == "error" {
					got = append(got, e)
				}
			}
			want := dsl.ValidationError{Index: 1, Field: tt.field, Message: tt.want, Severity: "error"}
			if len(got) != 1 || got[0] != want {
				t.Errorf("errors = %+v, want one: %+v", got, want)
			}
		})
	}

	t.Run("no value", func(t *testing.T) {
		t.Parallel()
		for _, tt := range []struct{ field, op, want string }{
			{"cvss_v3_score", "gte", "value is missing"},
			{"cve_id", "in", "value is missing"},
			{"cve_id", "regex", "regex value is missing"},
		} {
			errs, _, _ := dsl.Validate(mustParse(t, ruleJSON("and", fmt.Sprintf(`{"field":%q,"operator":%q}`, tt.field, tt.op))), true)
			if len(errs) != 1 || errs[0].Message != tt.want {
				t.Errorf("%s %s: errors = %+v, want one: %s", tt.field, tt.op, errs, tt.want)
			}
		}
	})
}
