// ABOUTME: Tests the CISA KEV fields of the alert DSL: kev_ransomware_use (boolean, eq only)
// ABOUTME: and kev_date_added and kev_due_date (nullable dates compared as RFC 3339 times).
package dsl_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/alert/dsl"
)

// TestCompile_KEVRansomwareUseEq checks kev_ransomware_use eq compiles to an
// equality on cves.kev_ransomware_use with the boolean as a parameter.
func TestCompile_KEVRansomwareUseEq(t *testing.T) {
	t.Parallel()
	for _, value := range []bool{true, false} {
		c := compileRule(t, fmt.Sprintf(`{"logic":"and","conditions":[{"field":"kev_ransomware_use","operator":"eq","value":%t}]}`, value), nil)
		sql, args := sqlOf(t, c)
		if !strings.Contains(sql, "cves.kev_ransomware_use = ?") {
			t.Errorf("value %t: unexpected SQL %q", value, sql)
		}
		if len(args) != 1 || args[0] != value {
			t.Errorf("value %t: unexpected args %v", value, args)
		}
	}
}

// TestCompile_KEVDateFieldsTakeEveryComparison checks kev_date_added and
// kev_due_date compile each comparison operator to the matching SQL operator on
// their column, with the RFC 3339 value bound as a time.
func TestCompile_KEVDateFieldsTakeEveryComparison(t *testing.T) {
	t.Parallel()
	sqlOps := map[string]string{"gt": ">", "gte": ">=", "lt": "<", "lte": "<=", "eq": "=", "neq": "<>"}
	want := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for _, field := range []string{"kev_date_added", "kev_due_date"} {
		for op, sqlOp := range sqlOps {
			c := compileRule(t, `{"logic":"and","conditions":[{"field":"`+field+`","operator":"`+op+`","value":"2026-12-01T00:00:00Z"}]}`, nil)
			sql, args := sqlOf(t, c)
			if !strings.Contains(sql, "cves."+field+" "+sqlOp+" ?") {
				t.Errorf("%s %s: unexpected SQL %q", field, op, sql)
			}
			if len(args) != 1 {
				t.Fatalf("%s %s: expected 1 arg, got %d", field, op, len(args))
			}
			if got, ok := args[0].(time.Time); !ok || !got.Equal(want) {
				t.Errorf("%s %s: arg = %v (%T), want %v", field, op, args[0], args[0], want)
			}
		}
	}
}

// TestCompile_KEVFieldsRefuseOtherOperators checks Validate and Compile refuse
// operators the KEV fields do not take: anything but eq on the boolean, and
// set, text, array and search operators on the dates.
func TestCompile_KEVFieldsRefuseOtherOperators(t *testing.T) {
	t.Parallel()
	tests := []struct{ field, op, value string }{
		{"kev_ransomware_use", "neq", `true`},
		{"kev_ransomware_use", "gt", `true`},
		{"kev_ransomware_use", "in", `[true]`},
		{"kev_ransomware_use", "contains", `"x"`},
		{"kev_date_added", "contains", `"2026"`},
		{"kev_date_added", "regex", `"2026"`},
		{"kev_date_added", "in", `["2026-12-01T00:00:00Z"]`},
		{"kev_date_added", "matches", `"2026"`},
		{"kev_due_date", "starts_with", `"2026"`},
		{"kev_due_date", "not_in", `["2026-12-01T00:00:00Z"]`},
		{"kev_due_date", "contains_any", `["2026"]`},
	}
	for _, tt := range tests {
		t.Run(tt.field+" "+tt.op, func(t *testing.T) {
			t.Parallel()
			r := mustParse(t, ruleJSON("and", severityCritical,
				`{"field":"`+tt.field+`","operator":"`+tt.op+`","value":`+tt.value+`}`))
			want := fmt.Sprintf("operator %q is not valid for field %q", tt.op, tt.field)
			if errs, _, _ := dsl.Validate(r, false); len(findError(errs, want)) != 1 {
				t.Errorf("%s %s: Validate entries = %+v, want %q", tt.field, tt.op, errs, want)
			}
			_, err := dsl.Compile(r, testRuleID, 1, testOrgID, nil)
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%s %s: Compile error = %v, want %q", tt.field, tt.op, err, want)
			}
		})
	}
}

// TestValidate_KEVFieldValues checks the KEV fields accept a boolean and RFC 3339
// times and refuse other values, including a bare calendar date.
func TestValidate_KEVFieldValues(t *testing.T) {
	t.Parallel()
	tests := []struct {
		cond  string
		valid bool
	}{
		{`{"field":"kev_ransomware_use","operator":"eq","value":true}`, true},
		{`{"field":"kev_ransomware_use","operator":"eq","value":"Known"}`, false},
		{`{"field":"kev_ransomware_use","operator":"eq","value":null}`, false},
		{`{"field":"kev_date_added","operator":"gte","value":"2026-12-01T00:00:00Z"}`, true},
		{`{"field":"kev_date_added","operator":"gte","value":"2026-12-01"}`, false},
		{`{"field":"kev_date_added","operator":"gte","value":20261201}`, false},
		{`{"field":"kev_due_date","operator":"lt","value":"2026-12-22T00:00:00Z"}`, true},
		{`{"field":"kev_due_date","operator":"lt","value":"12/22/2026"}`, false},
		{`{"field":"kev_due_date","operator":"lt","value":null}`, false},
	}
	for _, tt := range tests {
		t.Run(tt.cond, func(t *testing.T) {
			t.Parallel()
			r := mustParse(t, ruleJSON("and", tt.cond))
			errs, _, _ := dsl.Validate(r, false)
			if hasError(errs) == tt.valid {
				t.Errorf("%s: Validate entries = %+v, want valid=%v", tt.cond, errs, tt.valid)
			}
			_, err := dsl.Compile(r, testRuleID, 1, testOrgID, nil)
			if (err == nil) != tt.valid {
				t.Errorf("%s: Compile error = %v, want valid=%v", tt.cond, err, tt.valid)
			}
		})
	}
}

// TestExportFieldDescriptions_KEVFields checks the KEV fields reach the field
// descriptions with their types, operators and nullability.
func TestExportFieldDescriptions_KEVFields(t *testing.T) {
	t.Parallel()
	byName := make(map[string]dsl.FieldDescription)
	for _, d := range dsl.ExportFieldDescriptions() {
		byName[d.Name] = d
	}
	tests := []struct {
		name     string
		typeDesc string
		ops      []string
		nullable bool
	}{
		{"kev_ransomware_use", "boolean", []string{"eq"}, false},
		{"kev_date_added", "datetime (RFC 3339)", []string{"gt", "gte", "lt", "lte", "eq", "neq"}, true},
		{"kev_due_date", "datetime (RFC 3339)", []string{"gt", "gte", "lt", "lte", "eq", "neq"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d, ok := byName[tt.name]
			if !ok {
				t.Errorf("field %q not found in ExportFieldDescriptions", tt.name)
				return
			}
			if d.TypeDesc != tt.typeDesc || !slices.Equal(d.ValidOps, tt.ops) || d.Nullable != tt.nullable {
				t.Errorf("%s: got type %q ops %v nullable %v, want %q %v %v",
					tt.name, d.TypeDesc, d.ValidOps, d.Nullable, tt.typeDesc, tt.ops, tt.nullable)
			}
		})
	}
}

// TestCompile_KEVFieldsAreParameterized checks KEV field values reach the query
// as parameters, never as SQL text.
func TestCompile_KEVFieldsAreParameterized(t *testing.T) {
	t.Parallel()
	conds, err := json.Marshal([]map[string]any{
		{"field": "kev_ransomware_use", "operator": "eq", "value": false},
		{"field": "kev_date_added", "operator": "gte", "value": "2025-06-15T00:00:00Z"},
		{"field": "kev_due_date", "operator": "lt", "value": "2025-07-06T00:00:00Z"},
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	c := compileRule(t, `{"logic":"and","conditions":`+string(conds)+`}`, nil)
	sql, args := sqlOf(t, c)
	if strings.Contains(sql, "2025") || strings.Contains(sql, "false") {
		t.Errorf("values should not appear in SQL: %q", sql)
	}
	if len(args) != 3 {
		t.Errorf("expected 3 args, got %d: %v", len(args), args)
	}
}
