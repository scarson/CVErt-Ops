// ABOUTME: Tests that Validate's errors stay bounded whatever the request holds: a list of
// ABOUTME: invalid values gives a fixed number of errors, and a long value is quoted cut short.
package dsl_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/scarson/cvert-ops/internal/alert/dsl"
)

// Validate's bounds, as validator.go sets them: maxInvalidValueErrors and
// maxEchoedValueLen.
const (
	invalidValueErrorCap = 5
	echoedValueLen       = 64
)

// listCondition is a rule with one condition of field and op whose value is vals.
func listCondition(t *testing.T, field, op string, vals []string) dsl.Rule {
	t.Helper()
	raw, err := json.Marshal(vals)
	if err != nil {
		t.Fatalf("marshal values: %v", err)
	}
	return dsl.Rule{Logic: dsl.LogicAnd, Conditions: []dsl.Condition{{Field: field, Op: op, Value: raw}}}
}

// scalarCondition is a rule with one condition of field and op whose value is the
// JSON string v.
func scalarCondition(t *testing.T, field, op, v string) dsl.Rule {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal value: %v", err)
	}
	return dsl.Rule{Logic: dsl.LogicAnd, Conditions: []dsl.Condition{{Field: field, Op: op, Value: raw}}}
}

// invalidValues returns n distinct values that no enum field allows.
func invalidValues(n int) []string {
	vals := make([]string, n)
	for i := range vals {
		vals[i] = fmt.Sprintf("bogus-%d", i)
	}
	return vals
}

// TestValidate_InvalidListValuesBounded checks that one condition listing many
// invalid values gives errors for the first maxInvalidValueErrors of them and one
// error counting the rest, so the response does not grow with the list.
func TestValidate_InvalidListValuesBounded(t *testing.T) {
	t.Parallel()
	for field, count := range map[string]int{"severity": 10_000, "affected.ecosystem": 1000} {
		for _, op := range []string{"in", "not_in"} {
			t.Run(field+" "+op, func(t *testing.T) {
				t.Parallel()
				vals := invalidValues(count)
				errs, _, _ := dsl.Validate(listCondition(t, field, op, vals), false)
				if len(errs) != invalidValueErrorCap+1 {
					t.Fatalf("got %d errors, want %d: %v", len(errs), invalidValueErrorCap+1, errs)
				}
				for i, e := range errs {
					if e.Index != 0 || e.Field != field || e.Severity != "error" {
						t.Errorf("errs[%d] = %+v, want an error at condition 0, field %q", i, e, field)
					}
				}
				for i := range invalidValueErrorCap {
					if want := fmt.Sprintf("value %q is not valid for %q", vals[i], field); !strings.HasPrefix(errs[i].Message, want) {
						t.Errorf("errs[%d].Message = %q, want prefix %q", i, errs[i].Message, want)
					}
				}
				want := fmt.Sprintf("and %d more values are not valid for %q", len(vals)-invalidValueErrorCap, field)
				if got := errs[invalidValueErrorCap].Message; got != want {
					t.Errorf("summary = %q, want %q", got, want)
				}
			})
		}
	}
}

// TestValidate_InvalidListValuesAtCap checks the summary error appears only when
// more values than the cap are invalid, counts one value in the singular, and
// counts only the invalid values.
func TestValidate_InvalidListValuesAtCap(t *testing.T) {
	t.Parallel()
	t.Run("at the cap", func(t *testing.T) {
		t.Parallel()
		errs, _, _ := dsl.Validate(listCondition(t, "severity", "in", invalidValues(invalidValueErrorCap)), false)
		if len(errs) != invalidValueErrorCap {
			t.Fatalf("got %d errors, want %d: %v", len(errs), invalidValueErrorCap, errs)
		}
	})
	t.Run("one over the cap, valid values between", func(t *testing.T) {
		t.Parallel()
		vals := append([]string{"high"}, invalidValues(invalidValueErrorCap+1)...)
		vals = append(vals, "critical")
		errs, _, _ := dsl.Validate(listCondition(t, "severity", "in", vals), false)
		if len(errs) != invalidValueErrorCap+1 {
			t.Fatalf("got %d errors, want %d: %v", len(errs), invalidValueErrorCap+1, errs)
		}
		if got, want := errs[invalidValueErrorCap].Message, `and 1 more value is not valid for "severity"`; got != want {
			t.Errorf("summary = %q, want %q", got, want)
		}
	})
}

// TestValidate_EcosystemNotImported checks that a rule on an ecosystem whose data is
// not imported is refused with that reason, beside the usual message for a misspelt one.
func TestValidate_EcosystemNotImported(t *testing.T) {
	t.Parallel()
	errs, _, _ := dsl.Validate(listCondition(t, "affected.ecosystem", "in", []string{"Wolfi", "npm", "NPM"}), false)
	if len(errs) != 2 {
		t.Fatalf("got %d errors, want 2: %v", len(errs), errs)
	}
	if want := "CVErt Ops does not import Wolfi data"; errs[0].Message != want || errs[0].Severity != "error" {
		t.Errorf("errs[0] = %+v, want an error with message %q", errs[0], want)
	}
	if want := `value "NPM" is not valid for "affected.ecosystem"`; !strings.HasPrefix(errs[1].Message, want) {
		t.Errorf("errs[1].Message = %q, want prefix %q", errs[1].Message, want)
	}
}

// TestValidate_LongValueEchoedCut checks that every message quoting a value from
// the request quotes at most maxEchoedValueLen characters of it, marking the cut
// with "...".
func TestValidate_LongValueEchoedCut(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("a", 100_000)
	longestValue := long[:255]
	cut := `"` + strings.Repeat("a", echoedValueLen) + `"...`
	tooMuch := strings.Repeat("a", echoedValueLen+1)
	raw, err := json.Marshal(long)
	if err != nil {
		t.Fatalf("marshal value: %v", err)
	}
	for _, tt := range []struct {
		name string
		rule dsl.Rule
	}{
		{"enum eq", scalarCondition(t, "severity", "eq", longestValue)},
		{"enum in", listCondition(t, "severity", "in", []string{longestValue})},
		{"ecosystem eq", scalarCondition(t, "affected.ecosystem", "eq", longestValue)},
		{"ecosystem in", listCondition(t, "affected.ecosystem", "in", []string{longestValue})},
		{"time", scalarCondition(t, "date_published", "gt", longestValue)},
		{"unknown field", dsl.Rule{Logic: dsl.LogicAnd, Conditions: []dsl.Condition{{Field: long, Op: "eq", Value: raw}}}},
		{"invalid operator", dsl.Rule{Logic: dsl.LogicAnd, Conditions: []dsl.Condition{{Field: "severity", Op: long, Value: raw}}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			errs, _, _ := dsl.Validate(tt.rule, false)
			if len(errs) != 1 {
				t.Fatalf("got %d errors, want 1: %v", len(errs), errs)
			}
			msg := errs[0].Message
			if strings.Contains(msg, tooMuch) {
				t.Errorf("message quotes more than %d characters of the value (%d bytes)", echoedValueLen, len(msg))
			}
			if !strings.Contains(msg, cut) {
				t.Errorf("message = %.200q, want it to quote the value as %s", msg, cut)
			}
		})
	}
}

// TestValidate_ShortValueEchoedWhole checks that a value within maxEchoedValueLen
// characters is quoted whole, counting characters rather than bytes.
func TestValidate_ShortValueEchoedWhole(t *testing.T) {
	t.Parallel()
	v := strings.Repeat("é", echoedValueLen)
	errs, _, _ := dsl.Validate(scalarCondition(t, "severity", "eq", v), false)
	if len(errs) != 1 {
		t.Fatalf("got %d errors, want 1: %v", len(errs), errs)
	}
	if want := fmt.Sprintf("value %q is not valid", v); !strings.HasPrefix(errs[0].Message, want) {
		t.Errorf("message = %q, want prefix %q", errs[0].Message, want)
	}
}
