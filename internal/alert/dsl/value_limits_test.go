// ABOUTME: Tests of how long a condition's value may be and how many values its list may hold.
// ABOUTME: Each limit is met exactly and passed by one, for every field and operator.
package dsl_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/scarson/cvert-ops/internal/alert/dsl"
)

func messages(rule dsl.Rule) []string {
	var found []string
	for _, e := range blockingErrors(dsl.ValidateSearch(rule)) {
		found = append(found, fmt.Sprintf("%d %s", e.Index, e.Message))
	}
	return found
}

func jsonValue(t *testing.T, v any) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// TestValidate_ValueLimits checks every field and operator that takes text. Compile takes a value
// over a limit, so that a stored rule is still evaluated.
func TestValidate_ValueLimits(t *testing.T) {
	t.Parallel()
	kev := dsl.Condition{Field: "in_cisa_kev", Op: "eq", Value: json.RawMessage(`true`)}
	checked := 0
	for _, fd := range dsl.ExportFieldDescriptions() {
		for _, op := range fd.ValidOps {
			list := slices.Contains([]string{"in", "not_in", "contains_any", "contains_all"}, op)
			if op == "regex" || fd.TypeDesc == "number" || fd.TypeDesc == "boolean" || fd.TypeDesc == "CPE vendor:product" {
				continue
			}
			limit, items := 255, 10000
			if op == "matches" || fd.Name == "description_primary" {
				limit = 1000
			}
			if fd.Name == "cwe_ids" || fd.Name == "affected.ecosystem" {
				items = 1000
			}
			if fd.MaxLength != limit || fd.MaxItems != items && list {
				t.Errorf("%s: described limits %d and %d, want %d and %d", fd.Name, fd.MaxLength, fd.MaxItems, limit, items)
			}
			check := func(value any, want string) {
				t.Helper()
				checked++
				rule := dsl.Rule{Logic: dsl.LogicAnd, Conditions: []dsl.Condition{kev, {Field: fd.Name, Op: op, Value: jsonValue(t, value)}}}
				got := messages(rule)
				if want == "" && slices.ContainsFunc(got, func(m string) bool { return strings.Contains(m, "exceed") || strings.Contains(m, "at most") }) ||
					want != "" && !slices.Equal(got, []string{"1 " + want}) {
					t.Errorf("%s %s: errors = %.300q, want %q", fd.Name, op, got, want)
				}
				if _, err := dsl.Compile(rule, testRuleID, 1, testOrgID, nil); err != nil && fd.TypeDesc != "datetime (RFC 3339)" {
					t.Errorf("%s %s: Compile: %.300v", fd.Name, op, err)
				}
			}
			// Characters of two bytes, so a count of bytes would refuse the longest text.
			longest := strings.Repeat("é", limit)
			if !list {
				check(longest, "")
				check(longest+"é", fmt.Sprintf("value must not exceed %d characters", limit))
				continue
			}
			check([]string{"npm", longest}, "")
			check([]string{"npm", longest + "é"}, fmt.Sprintf("value[1] must not exceed %d characters", limit))
			value := "npm"
			if len(fd.EnumValues) > 0 {
				value = fd.EnumValues[0]
			}
			check(slices.Repeat([]string{value}, items), "")
			check(slices.Repeat([]string{value}, items+1), fmt.Sprintf("value must list at most %d items", items))
		}
	}
	if checked < 60 {
		t.Errorf("%d values checked, want at least 60", checked)
	}
}

// TestValidate_EcosystemTotal checks that a rule's ecosystem conditions share one limit, and that
// a list over its own limit is reported by that limit alone.
func TestValidate_EcosystemTotal(t *testing.T) {
	t.Parallel()
	list := func(op string, n int) dsl.Condition {
		return dsl.Condition{Field: "affected.ecosystem", Op: op, Value: jsonValue(t, slices.Repeat([]string{"npm"}, n))}
	}
	one := dsl.Condition{Field: "affected.ecosystem", Op: "neq", Value: json.RawMessage(`"npm"`)}
	for _, tt := range []struct {
		conditions []dsl.Condition
		want       []string
	}{
		{[]dsl.Condition{list("in", 500), list("not_in", 499), one}, nil},
		{[]dsl.Condition{list("in", 500), list("not_in", 500), one}, []string{"-1 a rule may name at most 1000 ecosystems in total"}},
		{[]dsl.Condition{list("in", 1001), one}, []string{"0 value must list at most 1000 items"}},
	} {
		for _, logic := range []dsl.Logic{dsl.LogicAnd, dsl.LogicOr} {
			rule := dsl.Rule{Logic: logic, Conditions: tt.conditions}
			if got := messages(rule); !slices.Equal(got, tt.want) {
				t.Errorf("%s of %d conditions: errors = %q, want %q", logic, len(tt.conditions), got, tt.want)
			}
			if _, err := dsl.Compile(rule, testRuleID, 1, testOrgID, nil); err != nil {
				t.Errorf("Compile: %.300v", err)
			}
		}
	}
}
