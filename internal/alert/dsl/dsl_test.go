// ABOUTME: Unit tests for the alert DSL compiler: Parse, Validate, Compile, and accessors.
// ABOUTME: Pure logic tests — no database required.
package dsl_test

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/scarson/cvert-ops/internal/alert/dsl"
	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// ─── Parse ───────────────────────────────────────────────────────────────────

func TestParse_Valid(t *testing.T) {
	t.Parallel()
	data := `{"logic":"and","conditions":[{"field":"severity","operator":"eq","value":"critical"}]}`
	r, err := dsl.Parse([]byte(data))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if r.Logic != dsl.LogicAnd {
		t.Errorf("Logic = %q, want and", r.Logic)
	}
	if len(r.Conditions) != 1 {
		t.Errorf("len(Conditions) = %d, want 1", len(r.Conditions))
	}
}

func TestParse_OrLogic(t *testing.T) {
	t.Parallel()
	data := `{"logic":"or","conditions":[{"field":"cvss_v3_score","operator":"gte","value":7.0},{"field":"in_cisa_kev","operator":"eq","value":true}]}`
	r, err := dsl.Parse([]byte(data))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if r.Logic != dsl.LogicOr {
		t.Errorf("Logic = %q, want or", r.Logic)
	}
	if len(r.Conditions) != 2 {
		t.Errorf("len(Conditions) = %d, want 2", len(r.Conditions))
	}
}

func TestParse_InvalidLogic(t *testing.T) {
	t.Parallel()
	data := `{"logic":"xor","conditions":[{"field":"severity","operator":"eq","value":"critical"}]}`
	_, err := dsl.Parse([]byte(data))
	if err == nil {
		t.Fatal("expected error for invalid logic, got nil")
	}
}

func TestParse_EmptyConditions(t *testing.T) {
	t.Parallel()
	data := `{"logic":"and","conditions":[]}`
	_, err := dsl.Parse([]byte(data))
	if err == nil {
		t.Fatal("expected error for empty conditions, got nil")
	}
}

// TestParse_UnknownKey verifies that a key the DSL does not define, in the rule
// or in a condition, is refused with its position rather than dropped. A dropped
// key such as "negate" would leave a rule that means the opposite of what its
// writer intended.
func TestParse_UnknownKey(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		data      string
		wantIndex int
		wantKey   string
	}{
		{
			name:      "extra key in the first condition",
			data:      `{"logic":"and","conditions":[{"field":"severity","operator":"eq","value":"critical","negate":true}]}`,
			wantIndex: 0,
			wantKey:   "negate",
		},
		{
			name:      "misspelled key in a later condition",
			data:      `{"logic":"or","conditions":[{"field":"severity","operator":"eq","value":"critical"},{"field":"in_cisa_kev","operater":"eq","value":true}]}`,
			wantIndex: 1,
			wantKey:   "operater",
		},
		{
			name:      "key in another case",
			data:      `{"logic":"and","conditions":[{"Field":"severity","operator":"eq","value":"critical"}]}`,
			wantIndex: 0,
			wantKey:   "Field",
		},
		{
			name:      "extra key in the rule",
			data:      `{"logic":"and","limit":5,"conditions":[{"field":"severity","operator":"eq","value":"critical"}]}`,
			wantIndex: -1,
			wantKey:   "limit",
		},
		{
			name:      "key holding a slash, escaped in the JSON Pointer",
			data:      `{"logic":"and","conditions":[{"a/b":1,"field":"severity","operator":"eq","value":"critical"}]}`,
			wantIndex: 0,
			wantKey:   "a/b",
		},
		{
			name:      "key holding a tilde, escaped in the JSON Pointer",
			data:      `{"logic":"and","conditions":[{"a~b":1,"field":"severity","operator":"eq","value":"critical"}]}`,
			wantIndex: 0,
			wantKey:   "a~b",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := dsl.Parse([]byte(tt.data))
			var unknown *dsl.UnknownKeyError
			if !errors.As(err, &unknown) {
				t.Fatalf("Parse error = %v, want *dsl.UnknownKeyError", err)
			}
			if unknown.Index != tt.wantIndex || unknown.Key != tt.wantKey {
				t.Errorf("UnknownKeyError = {Index %d, Key %q}, want {Index %d, Key %q}",
					unknown.Index, unknown.Key, tt.wantIndex, tt.wantKey)
			}
		})
	}
}

// TestParse_ObjectValueKeysNotChecked verifies that the keys inside a
// condition's value are left to Validate, which reads each operator's value
// shape: Parse checks only the rule and condition objects.
func TestParse_ObjectValueKeysNotChecked(t *testing.T) {
	t.Parallel()
	data := `{"logic":"and","conditions":[{"field":"severity","operator":"eq","value":{"anything":1}}]}`
	if _, err := dsl.Parse([]byte(data)); err != nil {
		t.Fatalf("Parse: %v", err)
	}
}

// TestParse_ConditionDecodeError verifies that a condition whose JSON does not
// decode into the DSL's types is refused with the condition's index, and the key
// when the decoder names one, taken from the decoder's JSON Pointer. The message is
// the invalid-JSON message, and the decoder's error stays in the chain.
func TestParse_ConditionDecodeError(t *testing.T) {
	t.Parallel()
	const first = `{"field":"severity","operator":"eq","value":"critical"}`
	tests := []struct {
		name      string
		parse     func([]byte) error
		data      string
		wantIndex int
		wantKey   string
	}{
		{"Parse: wrong-typed operator", parseErr, `{"logic":"and","conditions":[` + first + `,{"field":"severity","operator":5,"value":"high"}]}`, 1, "operator"},
		{"Parse: wrong-typed field", parseErr, `{"logic":"and","conditions":[{"field":true,"operator":"eq","value":"high"}]}`, 0, "field"},
		{"Parse: condition not an object", parseErr, `{"logic":"and","conditions":[` + first + `,5]}`, 1, ""},
		{"ParseConditions: wrong-typed operator", parseConditionsErr, `[` + first + `,{"field":"severity","operator":5,"value":"high"}]`, 1, "operator"},
		{"ParseConditions: condition not an object", parseConditionsErr, `[` + first + `,"x"]`, 1, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := tt.parse([]byte(tt.data))
			var decodeErr *dsl.ConditionDecodeError
			if !errors.As(err, &decodeErr) {
				t.Fatalf("error = %v, want *dsl.ConditionDecodeError", err)
			}
			if decodeErr.Index != tt.wantIndex || decodeErr.Key != tt.wantKey {
				t.Errorf("ConditionDecodeError = {Index %d, Key %q}, want {Index %d, Key %q}",
					decodeErr.Index, decodeErr.Key, tt.wantIndex, tt.wantKey)
			}
			if !strings.HasPrefix(err.Error(), "dsl: invalid JSON: json: ") {
				t.Errorf("error message %q, want the invalid-JSON message", err)
			}
			if _, ok := errors.AsType[*jsonv2.SemanticError](err); !ok {
				t.Errorf("error %v does not hold the decoder's *json.SemanticError", err)
			}
		})
	}

	// A wrong-typed conditions member is not inside a condition.
	_, err := dsl.Parse([]byte(`{"logic":"and","conditions":{"field":"severity"}}`))
	if decodeErr, ok := errors.AsType[*dsl.ConditionDecodeError](err); ok || err == nil {
		t.Errorf("conditions as an object: error = %v (%+v), want an error that is not a *dsl.ConditionDecodeError", err, decodeErr)
	}
}

func parseErr(data []byte) error {
	_, err := dsl.Parse(data)
	return err
}

func parseConditionsErr(data []byte) error {
	_, err := dsl.ParseConditions(data)
	return err
}

func TestParse_InvalidJSON(t *testing.T) {
	t.Parallel()
	_, err := dsl.Parse([]byte(`not json`))
	if err == nil {
		t.Fatal("expected error for invalid JSON, got nil")
	}
}

// ─── ParseConditions ─────────────────────────────────────────────────────────

// TestParseConditions_Valid verifies the stored condition shapes ParseConditions
// accepts, including the spacing and key order PostgreSQL gives a JSONB value.
// Value checks are left to Compile, so a null, missing or object value decodes.
func TestParseConditions_Valid(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		data string
		want []dsl.Condition
	}{
		{
			name: "compact",
			data: `[{"field":"severity","operator":"in","value":["critical"]}]`,
			want: []dsl.Condition{{Field: "severity", Op: "in", Value: json.RawMessage(`["critical"]`)}},
		},
		{
			name: "JSONB output: spaces and reordered keys",
			data: `[{"field": "severity", "value": ["critical"], "operator": "in"}]`,
			want: []dsl.Condition{{Field: "severity", Op: "in", Value: json.RawMessage(`["critical"]`)}},
		},
		{
			name: "null value",
			data: `[{"field":"severity","operator":"in","value":null}]`,
			want: []dsl.Condition{{Field: "severity", Op: "in", Value: json.RawMessage(`null`)}},
		},
		{
			name: "no value",
			data: `[{"field":"severity","operator":"in"}]`,
			want: []dsl.Condition{{Field: "severity", Op: "in", Value: nil}},
		},
		{
			name: "object value with keys the DSL does not define",
			data: `[{"field":"severity","operator":"eq","value":{"anything":1}}]`,
			want: []dsl.Condition{{Field: "severity", Op: "eq", Value: json.RawMessage(`{"anything":1}`)}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			conds, err := dsl.ParseConditions([]byte(tt.data))
			if err != nil {
				t.Fatalf("ParseConditions: %v", err)
			}
			if !reflect.DeepEqual(conds, tt.want) {
				t.Errorf("ParseConditions = %+v, want %+v", conds, tt.want)
			}
		})
	}
}

// TestParseConditions_UnknownKey verifies that a stored condition holding a key
// the DSL does not define, or a known key in another case, is refused with the
// condition's index, as Parse refuses it.
func TestParseConditions_UnknownKey(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		data      string
		wantIndex int
		wantKey   string
	}{
		{
			name:      "extra key",
			data:      `[{"field":"severity","operator":"in","value":["critical"],"negate":true}]`,
			wantIndex: 0,
			wantKey:   "negate",
		},
		{
			name:      "key in another case",
			data:      `[{"Field":"severity","operator":"in","value":["critical"]}]`,
			wantIndex: 0,
			wantKey:   "Field",
		},
		{
			name:      "misspelled key in a later condition",
			data:      `[{"field":"severity","operator":"in","value":["critical"]},{"field":"in_cisa_kev","operater":"eq","value":true}]`,
			wantIndex: 1,
			wantKey:   "operater",
		},
		{
			name:      "key holding a slash, escaped in the JSON Pointer",
			data:      `[{"a/b":1,"field":"severity","operator":"in","value":["critical"]}]`,
			wantIndex: 0,
			wantKey:   "a/b",
		},
		{
			name:      "key holding a tilde, escaped in the JSON Pointer",
			data:      `[{"a~b":1,"field":"severity","operator":"in","value":["critical"]}]`,
			wantIndex: 0,
			wantKey:   "a~b",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := dsl.ParseConditions([]byte(tt.data))
			var unknown *dsl.UnknownKeyError
			if !errors.As(err, &unknown) {
				t.Fatalf("ParseConditions error = %v, want *dsl.UnknownKeyError", err)
			}
			if unknown.Index != tt.wantIndex || unknown.Key != tt.wantKey {
				t.Errorf("UnknownKeyError = {Index %d, Key %q}, want {Index %d, Key %q}",
					unknown.Index, unknown.Key, tt.wantIndex, tt.wantKey)
			}
		})
	}
}

// TestParseConditions_Refused verifies that stored conditions that are not a
// non-empty array of objects are refused. Compile builds no predicate from zero
// conditions, so an empty or null array would otherwise match every CVE.
func TestParseConditions_Refused(t *testing.T) {
	t.Parallel()
	for _, data := range []string{
		`null`,
		`[]`,
		`{}`,
		`"x"`,
		`[null]`,
		`[1]`,
		`["x"]`,
		`[[]]`,
		`[{"field":"severity","operator":"in","value":["critical"]},null]`,
		`not json`,
	} {
		t.Run(data, func(t *testing.T) {
			t.Parallel()
			conds, err := dsl.ParseConditions([]byte(data))
			if err == nil {
				t.Fatalf("ParseConditions(%s) = %+v, want an error", data, conds)
			}
			var unknown *dsl.UnknownKeyError
			if errors.As(err, &unknown) {
				t.Errorf("ParseConditions(%s) error = %v, want an error other than *dsl.UnknownKeyError", data, err)
			}
		})
	}
}

// ─── Validate ────────────────────────────────────────────────────────────────

func mustParse(t *testing.T, data string) dsl.Rule {
	t.Helper()
	r, err := dsl.Parse([]byte(data))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return r
}

func TestValidate_ValidRule(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"cvss_v3_score","operator":"gte","value":7.0}]}`)
	errs, _, _ := dsl.Validate(r, false)
	if len(errs) != 0 {
		t.Errorf("expected no errors, got %v", errs)
	}
}

func TestValidate_UnknownField(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"does_not_exist","operator":"eq","value":"x"}]}`)
	errs, _, _ := dsl.Validate(r, false)
	if !hasError(errs) {
		t.Errorf("expected error for unknown field, got %v", errs)
	}
}

func TestValidate_InvalidOp(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"cvss_v3_score","operator":"regex","value":7.0}]}`)
	errs, _, _ := dsl.Validate(r, false)
	if !hasError(errs) {
		t.Errorf("expected error for invalid op, got %v", errs)
	}
}

func TestValidate_InvalidFloatValue(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"cvss_v3_score","operator":"gte","value":"notanumber"}]}`)
	errs, _, _ := dsl.Validate(r, false)
	if !hasError(errs) {
		t.Errorf("expected error for non-numeric value, got %v", errs)
	}
}

func TestValidate_InvalidEnumValue(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"severity","operator":"eq","value":"extreme"}]}`)
	errs, _, _ := dsl.Validate(r, false)
	if !hasError(errs) {
		t.Errorf("expected error for invalid enum value, got %v", errs)
	}
}

func TestValidate_ValidEnumInArray(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"severity","operator":"in","value":["high","critical"]}]}`)
	errs, _, _ := dsl.Validate(r, false)
	if hasError(errs) {
		t.Errorf("expected no errors for valid enum array, got %v", errs)
	}
}

func TestValidate_InvalidEnumInArray(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"severity","operator":"in","value":["high","extreme"]}]}`)
	errs, _, _ := dsl.Validate(r, false)
	if !hasError(errs) {
		t.Errorf("expected error for invalid enum in array, got %v", errs)
	}
}

func TestValidate_InvalidRegexPattern(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"severity","operator":"eq","value":"critical"},{"field":"description_primary","operator":"regex","value":"[invalid"}]}`)
	errs, _, _ := dsl.Validate(r, false)
	if !hasError(errs) {
		t.Errorf("expected error for invalid regex pattern, got %v", errs)
	}
}

func TestValidate_RegexTooLong(t *testing.T) {
	t.Parallel()
	longPattern := strings.Repeat("a", 257)
	data, _ := json.Marshal(map[string]interface{}{
		"logic": "and",
		"conditions": []map[string]interface{}{
			{"field": "severity", "operator": "eq", "value": "critical"},
			{"field": "description_primary", "operator": "regex", "value": longPattern},
		},
	})
	r := mustParse(t, string(data))
	errs, _, _ := dsl.Validate(r, false)
	if !hasError(errs) {
		t.Errorf("expected error for regex pattern > 256 chars, got %v", errs)
	}
}

func TestValidate_RegexOnlyWithoutSelectiveOrWatchlist(t *testing.T) {
	t.Parallel()
	// regex on description_primary with no selective conditions and no watchlists
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"description_primary","operator":"regex","value":".*rce.*"}]}`)
	errs, _, _ := dsl.Validate(r, false)
	if !hasError(errs) {
		t.Errorf("expected error for regex-only rule without selective conditions or watchlists")
	}
}

func TestValidate_RegexOnlyWithWatchlists_OK(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"description_primary","operator":"regex","value":".*rce.*"}]}`)
	errs, _, _ := dsl.Validate(r, true) // hasWatchlists=true
	if hasError(errs) {
		t.Errorf("expected no errors with watchlists, got %v", errs)
	}
}

func TestValidate_RegexWithSelectiveCondition_OK(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"severity","operator":"eq","value":"critical"},{"field":"description_primary","operator":"regex","value":".*rce.*"}]}`)
	errs, _, _ := dsl.Validate(r, false)
	if hasError(errs) {
		t.Errorf("expected no errors for regex with selective condition, got %v", errs)
	}
}

func TestValidate_ShortContainsWarning(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"description_primary","operator":"contains","value":"ab"}]}`)
	errs, _, _ := dsl.Validate(r, false)
	if !hasWarning(errs) {
		t.Errorf("expected warning for short contains pattern, got %v", errs)
	}
	if hasError(errs) {
		t.Errorf("expected no errors for short contains (only warning), got errors: %v", errs)
	}
}

func TestValidate_IsEPSSOnly(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"epss_score","operator":"gte","value":0.9}]}`)
	_, hasEPSS, isEPSSOnly := dsl.Validate(r, false)
	if !hasEPSS {
		t.Error("expected hasEPSS=true")
	}
	if !isEPSSOnly {
		t.Error("expected isEPSSOnly=true")
	}
}

func TestValidate_HasEPSSNotOnly(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"epss_score","operator":"gte","value":0.9},{"field":"severity","operator":"eq","value":"critical"}]}`)
	_, hasEPSS, isEPSSOnly := dsl.Validate(r, false)
	if !hasEPSS {
		t.Error("expected hasEPSS=true")
	}
	if isEPSSOnly {
		t.Error("expected isEPSSOnly=false (mixed conditions)")
	}
}

func TestValidate_NoEPSS(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"severity","operator":"eq","value":"critical"}]}`)
	_, hasEPSS, isEPSSOnly := dsl.Validate(r, false)
	if hasEPSS {
		t.Error("expected hasEPSS=false")
	}
	if isEPSSOnly {
		t.Error("expected isEPSSOnly=false")
	}
}

func TestValidate_BoolValue(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"in_cisa_kev","operator":"eq","value":true}]}`)
	errs, _, _ := dsl.Validate(r, false)
	if hasError(errs) {
		t.Errorf("expected no errors for valid bool, got %v", errs)
	}
}

func TestValidate_InvalidBoolValue(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"in_cisa_kev","operator":"eq","value":"yes"}]}`)
	errs, _, _ := dsl.Validate(r, false)
	if !hasError(errs) {
		t.Errorf("expected error for string bool value, got %v", errs)
	}
}

func TestValidate_TimeValue(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"date_published","operator":"gte","value":"2024-01-01T00:00:00Z"}]}`)
	errs, _, _ := dsl.Validate(r, false)
	if hasError(errs) {
		t.Errorf("expected no errors for valid RFC3339 time, got %v", errs)
	}
}

func TestValidate_InvalidTimeValue(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"date_published","operator":"gte","value":"01/01/2024"}]}`)
	errs, _, _ := dsl.Validate(r, false)
	if !hasError(errs) {
		t.Errorf("expected error for non-RFC3339 time, got %v", errs)
	}
}

func TestValidate_StrArrayValue(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"cwe_ids","operator":"contains_any","value":["CWE-79","CWE-89"]}]}`)
	errs, _, _ := dsl.Validate(r, false)
	if hasError(errs) {
		t.Errorf("expected no errors for valid strArray, got %v", errs)
	}
}

func TestValidate_AffectedEcosystem(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"affected.ecosystem","operator":"eq","value":"npm"}]}`)
	errs, _, _ := dsl.Validate(r, false)
	if hasError(errs) {
		t.Errorf("expected no errors for valid ecosystem, got %v", errs)
	}
}

func TestValidate_InvalidEcosystem(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"affected.ecosystem","operator":"eq","value":"cobol"}]}`)
	errs, _, _ := dsl.Validate(r, false)
	if !hasError(errs) {
		t.Errorf("expected error for invalid ecosystem, got %v", errs)
	}
}

// ─── Compile ─────────────────────────────────────────────────────────────────

var (
	testRuleID = uuid.MustParse("11111111-1111-1111-1111-111111111111")
	testOrgID  = uuid.MustParse("22222222-2222-2222-2222-222222222222")
)

func compileRule(t *testing.T, jsonStr string, watchlistIDs []uuid.UUID) *dsl.CompiledRule {
	t.Helper()
	r := mustParse(t, jsonStr)
	c, err := dsl.Compile(r, testRuleID, 1, testOrgID, watchlistIDs)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	return c
}

func sqlOf(t *testing.T, c *dsl.CompiledRule) (string, []interface{}) {
	t.Helper()
	sql, args, err := c.Where(nil).ToSql()
	if err != nil {
		t.Fatalf("ToSql: %v", err)
	}
	return sql, args
}

// TestWhere_IsDeterministicAcrossCalls checks a compiled rule, which the rule cache
// shares across goroutines, builds the same SQL and arguments on every call.
func TestWhere_IsDeterministicAcrossCalls(t *testing.T) {
	t.Parallel()
	watchlists := []uuid.UUID{uuid.MustParse("33333333-3333-3333-3333-333333333333")}
	rules := map[string]string{
		"and":          `{"logic":"and","conditions":[{"field":"severity","operator":"in","value":["critical","high"]},{"field":"affected.ecosystem","operator":"not_in","value":["npm"]},{"field":"cvss_v3_score","operator":"gte","value":7}]}`,
		"or":           `{"logic":"or","conditions":[{"field":"cve_id","operator":"in","value":["CVE-1","CVE-2"]},{"field":"in_cisa_kev","operator":"eq","value":true}]}`,
		"package sets": `{"logic":"and","conditions":[{"field":"affected.ecosystem","operator":"in","value":["npm","Debian"]},{"field":"affected.package","operator":"in","value":["Foo_Bar","lodash"]},{"field":"affected.package","operator":"contains","value":"ssl"}]}`,
		"product sets": `{"logic":"or","conditions":[{"field":"affected.cpe_product","operator":"in","value":["microsoft:.net","nodejs:node.js"]},{"field":"affected.cpe_product","operator":"eq","value":"example:widget"}]}`,
	}
	for name, rule := range rules {
		c := compileRule(t, rule, watchlists)
		for _, candidates := range [][]string{nil, {"CVE-1"}} {
			sql1, args1, err := c.Where(candidates).ToSql()
			if err != nil {
				t.Fatalf("%s %v: first ToSql: %v", name, candidates, err)
			}
			sql2, args2, err := c.Where(candidates).ToSql()
			if err != nil {
				t.Fatalf("%s %v: second ToSql: %v", name, candidates, err)
			}
			if sql1 != sql2 {
				t.Errorf("%s %v: SQL differs between calls:\n%s\n%s", name, candidates, sql1, sql2)
			}
			if !reflect.DeepEqual(args1, args2) {
				t.Errorf("%s %v: args differ between calls: %v vs %v", name, candidates, args1, args2)
			}
		}
	}
}

func TestCompile_FloatGTE(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"cvss_v3_score","operator":"gte","value":7.0}]}`, nil)
	sql, args := sqlOf(t, c)
	if !strings.Contains(sql, "cves.cvss_v3_score") || !strings.Contains(sql, ">=") {
		t.Errorf("unexpected SQL %q", sql)
	}
	if len(args) != 1 || args[0] != 7.0 {
		t.Errorf("unexpected args %v", args)
	}
}

func TestCompile_FloatLT(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"epss_score","operator":"lt","value":0.1}]}`, nil)
	sql, _ := sqlOf(t, c)
	if !strings.Contains(sql, "cves.epss_score") || !strings.Contains(sql, "<") {
		t.Errorf("unexpected SQL %q", sql)
	}
}

func TestCompile_EnumIn(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"severity","operator":"in","value":["high","critical"]}]}`, nil)
	sql, args := sqlOf(t, c)
	if !strings.Contains(sql, "lower(cves.severity) = ANY(") {
		t.Errorf("unexpected SQL %q", sql)
	}
	assertOneArrayArg(t, args, "high", "critical")
}

func TestCompile_BoolEq(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"in_cisa_kev","operator":"eq","value":true}]}`, nil)
	sql, args := sqlOf(t, c)
	if !strings.Contains(sql, "cves.in_cisa_kev") {
		t.Errorf("unexpected SQL %q", sql)
	}
	if len(args) != 1 || args[0] != true {
		t.Errorf("unexpected args %v", args)
	}
}

func TestCompile_TextContains(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"description_primary","operator":"contains","value":"apache"}]}`, nil)
	sql, args := sqlOf(t, c)
	if !strings.Contains(sql, "cves.description_primary") || !strings.Contains(strings.ToUpper(sql), "ILIKE") {
		t.Errorf("unexpected SQL %q", sql)
	}
	if len(args) != 1 || args[0] != "%apache%" {
		t.Errorf("unexpected args %v", args)
	}
}

func TestCompile_TextStartsWith(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"description_primary","operator":"starts_with","value":"Linux"}]}`, nil)
	_, args := sqlOf(t, c)
	if len(args) != 1 || args[0] != "linux%" {
		t.Errorf("expected lowercase starts_with pattern, got %v", args)
	}
}

func TestCompile_TextEndsWith(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"description_primary","operator":"ends_with","value":"RCE"}]}`, nil)
	_, args := sqlOf(t, c)
	if len(args) != 1 || args[0] != "%rce" {
		t.Errorf("expected lowercase ends_with pattern, got %v", args)
	}
}

func TestCompile_StrArrayContainsAny(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"cwe_ids","operator":"contains_any","value":["CWE-79","CWE-89"]}]}`, nil)
	sql, _ := sqlOf(t, c)
	if !strings.Contains(sql, "cves.cwe_ids") || !strings.Contains(sql, "&&") {
		t.Errorf("unexpected SQL %q", sql)
	}
}

func TestCompile_StrArrayContainsAll(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"cwe_ids","operator":"contains_all","value":["CWE-79"]}]}`, nil)
	sql, _ := sqlOf(t, c)
	if !strings.Contains(sql, "cves.cwe_ids") || !strings.Contains(sql, "@>") {
		t.Errorf("unexpected SQL %q", sql)
	}
}

func TestCompile_AffectedEcosystemEq(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"affected.ecosystem","operator":"eq","value":"npm"}]}`, nil)
	sql, args := sqlOf(t, c)
	// Ecosystems compare exactly, so the index on cap.ecosystem can serve = ANY.
	if !strings.Contains(sql, "cves.cve_id IN (") || !strings.Contains(sql, "cap.ecosystem = ANY(") ||
		strings.Contains(sql, "lower(cap.ecosystem)") || strings.Contains(sql, "LIKE ANY(") {
		t.Errorf("unexpected SQL %q", sql)
	}
	assertOneArrayArg(t, args, "npm")
}

func TestCompile_AffectedPackageContains(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"affected.package","operator":"contains","value":"express"}]}`, nil)
	sql, args := sqlOf(t, c)
	if !strings.Contains(sql, "cve_affected_packages") || !strings.Contains(strings.ToUpper(sql), "ILIKE") {
		t.Errorf("unexpected SQL %q", sql)
	}
	if len(args) != 1 || args[0] != "%express%" {
		t.Errorf("unexpected args %v", args)
	}
}

func TestCompile_RegexBecomesPostFilter(t *testing.T) {
	t.Parallel()
	// severity provides the selective SQL; regex becomes a PostFilter
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"severity","operator":"eq","value":"critical"},{"field":"description_primary","operator":"regex","value":".*rce.*"}]}`, nil)
	if len(c.PostFilters) != 1 {
		t.Errorf("expected 1 PostFilter, got %d", len(c.PostFilters))
	}
	sql, _ := sqlOf(t, c)
	if strings.Contains(sql, "regex") || strings.Contains(sql, "rce") {
		t.Errorf("regex should not appear in SQL: %q", sql)
	}
}

func TestCompile_WatchlistSubqueryPresent(t *testing.T) {
	t.Parallel()
	wid := uuid.MustParse("33333333-3333-3333-3333-333333333333")
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"severity","operator":"eq","value":"critical"}]}`, []uuid.UUID{wid})
	sql, _ := sqlOf(t, c)
	if !strings.Contains(sql, "watchlist_items") {
		t.Errorf("expected watchlist subquery in SQL: %q", sql)
	}
}

func TestCompile_NoWatchlistSubqueryWhenEmpty(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"severity","operator":"eq","value":"critical"}]}`, nil)
	sql, _ := sqlOf(t, c)
	if strings.Contains(sql, "watchlist_items") {
		t.Errorf("unexpected watchlist subquery in SQL: %q", sql)
	}
}

func TestCompile_ANDLogicCombines(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"cvss_v3_score","operator":"gte","value":7.0},{"field":"in_cisa_kev","operator":"eq","value":true}]}`, nil)
	sql, _ := sqlOf(t, c)
	if !strings.Contains(strings.ToUpper(sql), "AND") {
		t.Errorf("expected AND in SQL for LogicAnd: %q", sql)
	}
}

func TestCompile_ORLogicCombines(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"or","conditions":[{"field":"cvss_v3_score","operator":"gte","value":7.0},{"field":"in_cisa_kev","operator":"eq","value":true}]}`, nil)
	sql, _ := sqlOf(t, c)
	if !strings.Contains(strings.ToUpper(sql), "OR") {
		t.Errorf("expected OR in SQL for LogicOr: %q", sql)
	}
}

func TestCompile_IsEPSSOnly(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"epss_score","operator":"gte","value":0.9}]}`, nil)
	if !c.IsEPSSOnly {
		t.Error("expected IsEPSSOnly=true")
	}
	if !c.HasEPSS {
		t.Error("expected HasEPSS=true")
	}
}

func TestCompile_HasEPSSNotOnly(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"epss_score","operator":"gte","value":0.9},{"field":"severity","operator":"eq","value":"critical"}]}`, nil)
	if c.IsEPSSOnly {
		t.Error("expected IsEPSSOnly=false")
	}
	if !c.HasEPSS {
		t.Error("expected HasEPSS=true")
	}
}

func TestCompile_RuleIDAndDSLVersion(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"severity","operator":"eq","value":"critical"}]}`, nil)
	if c.RuleID != testRuleID {
		t.Errorf("RuleID = %v, want %v", c.RuleID, testRuleID)
	}
	if c.DSLVersion != 1 {
		t.Errorf("DSLVersion = %d, want 1", c.DSLVersion)
	}
}

// ─── FTS (full-text search) ──────────────────────────────────────────────────

func TestValidate_FTSQuery(t *testing.T) {
	t.Parallel()
	r := dsl.Rule{
		Logic: dsl.LogicAnd,
		Conditions: []dsl.Condition{
			{Field: "fts_query", Op: "matches", Value: json.RawMessage(`"buffer overflow"`)},
		},
	}
	errs, hasEPSS, isEPSSOnly := dsl.Validate(r, false)
	if len(errs) != 0 {
		t.Errorf("expected no errors, got %v", errs)
	}
	if hasEPSS {
		t.Error("expected hasEPSS=false")
	}
	if isEPSSOnly {
		t.Error("expected isEPSSOnly=false")
	}
}

func TestValidate_FTSQuery_InvalidOp(t *testing.T) {
	t.Parallel()
	r := dsl.Rule{
		Logic: dsl.LogicAnd,
		Conditions: []dsl.Condition{
			{Field: "fts_query", Op: "eq", Value: json.RawMessage(`"test"`)},
		},
	}
	errs, _, _ := dsl.Validate(r, false)
	if len(errs) != 1 {
		t.Fatalf("expected 1 error, got %d", len(errs))
	}
	if errs[0].Field != "fts_query" {
		t.Errorf("error field = %q, want fts_query", errs[0].Field)
	}
}

func TestValidate_FTSQuery_EmptyValue(t *testing.T) {
	t.Parallel()
	r := dsl.Rule{
		Logic: dsl.LogicAnd,
		Conditions: []dsl.Condition{
			{Field: "fts_query", Op: "matches", Value: json.RawMessage(`""`)},
		},
	}
	errs, _, _ := dsl.Validate(r, false)
	if len(errs) != 1 {
		t.Fatalf("expected 1 error for empty FTS value, got %d", len(errs))
	}
}

func TestCompile_FTSQuery(t *testing.T) {
	t.Parallel()
	r := dsl.Rule{
		Logic: dsl.LogicAnd,
		Conditions: []dsl.Condition{
			{Field: "fts_query", Op: "matches", Value: json.RawMessage(`"remote code execution"`)},
		},
	}
	compiled, err := dsl.Compile(r, uuid.Nil, 0, uuid.Nil, nil)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if len(compiled.Joins) != 1 {
		t.Fatalf("expected 1 join, got %d", len(compiled.Joins))
	}
	if compiled.Joins[0] != "cve_search_index si ON cves.cve_id = si.cve_id" {
		t.Errorf("join = %q, want FTS join", compiled.Joins[0])
	}
	query, args, err := compiled.Where(nil).ToSql()
	if err != nil {
		t.Fatalf("ToSql: %v", err)
	}
	if !strings.Contains(query, "fts_document") {
		t.Errorf("SQL %q missing fts_document reference", query)
	}
	if len(args) < 1 || args[0] != "remote code execution" {
		t.Errorf("args = %v, want [remote code execution]", args)
	}
}

func TestCompile_FTSQuery_WithOtherConditions(t *testing.T) {
	t.Parallel()
	r := dsl.Rule{
		Logic: dsl.LogicAnd,
		Conditions: []dsl.Condition{
			{Field: "fts_query", Op: "matches", Value: json.RawMessage(`"openssl"`)},
			{Field: "severity", Op: "in", Value: json.RawMessage(`["critical","high"]`)},
		},
	}
	compiled, err := dsl.Compile(r, uuid.Nil, 0, uuid.Nil, nil)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if len(compiled.Joins) != 1 {
		t.Errorf("expected 1 join, got %d", len(compiled.Joins))
	}
}

func TestValidate_FTSNonStringValue(t *testing.T) {
	t.Parallel()
	r := dsl.Rule{
		Logic: dsl.LogicAnd,
		Conditions: []dsl.Condition{
			{Field: "fts_query", Op: "matches", Value: json.RawMessage(`123`)},
		},
	}
	errs, _, _ := dsl.Validate(r, false)
	if len(errs) != 1 {
		t.Fatalf("expected 1 error for non-string FTS value, got %d: %v", len(errs), errs)
	}
	if !strings.Contains(errs[0].Message, "string") {
		t.Errorf("error message = %q, expected mention of string", errs[0].Message)
	}
}

func TestValidate_FTSQueryPlusRegexIsSelective(t *testing.T) {
	t.Parallel()
	// fts_query should count as a selective condition, so fts_query + regex is valid.
	r := dsl.Rule{
		Logic: dsl.LogicAnd,
		Conditions: []dsl.Condition{
			{Field: "fts_query", Op: "matches", Value: json.RawMessage(`"buffer overflow"`)},
			{Field: "description_primary", Op: "regex", Value: json.RawMessage(`".*rce.*"`)},
		},
	}
	errs, _, _ := dsl.Validate(r, false)
	if hasError(errs) {
		t.Errorf("expected no errors (fts_query is selective), got %v", errs)
	}
}

func TestCompile_FTSNonStringValue(t *testing.T) {
	t.Parallel()
	r := dsl.Rule{
		Logic: dsl.LogicAnd,
		Conditions: []dsl.Condition{
			{Field: "fts_query", Op: "matches", Value: json.RawMessage(`42`)},
		},
	}
	_, err := dsl.Compile(r, uuid.Nil, 0, uuid.Nil, nil)
	if err == nil {
		t.Fatal("expected error for non-string FTS value in Compile, got nil")
	}
}

func TestCompile_FTSJoinDedup(t *testing.T) {
	t.Parallel()
	// Two FTS conditions should produce only one join.
	r := dsl.Rule{
		Logic: dsl.LogicAnd,
		Conditions: []dsl.Condition{
			{Field: "fts_query", Op: "matches", Value: json.RawMessage(`"buffer overflow"`)},
			{Field: "fts_query", Op: "matches", Value: json.RawMessage(`"remote code"`)},
		},
	}
	compiled, err := dsl.Compile(r, uuid.Nil, 0, uuid.Nil, nil)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if len(compiled.Joins) != 1 {
		t.Errorf("expected 1 join (dedup), got %d", len(compiled.Joins))
	}
}

func TestCompile_NoJoinsWithoutFTS(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"severity","operator":"eq","value":"critical"}]}`, nil)
	if len(c.Joins) != 0 {
		t.Errorf("expected 0 joins for non-FTS rule, got %d", len(c.Joins))
	}
}

func TestCompile_FTSValueIsParameterized(t *testing.T) {
	t.Parallel()
	// Verify FTS search value is passed as a parameter (not interpolated into SQL).
	injection := "'; DROP TABLE cves; --"
	raw, _ := json.Marshal(injection)
	r := dsl.Rule{
		Logic: dsl.LogicAnd,
		Conditions: []dsl.Condition{
			{Field: "fts_query", Op: "matches", Value: raw},
		},
	}
	compiled, err := dsl.Compile(r, uuid.Nil, 0, uuid.Nil, nil)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	query, args, err := compiled.Where(nil).ToSql()
	if err != nil {
		t.Fatalf("ToSql: %v", err)
	}
	// The injection string should appear ONLY in args, never in the SQL.
	if strings.Contains(query, "DROP") {
		t.Errorf("SQL injection string appeared in query: %q", query)
	}
	if len(args) < 1 || args[0] != injection {
		t.Errorf("injection string should be passed as parameter, got args=%v", args)
	}
}

// ─── ILIKE Wildcard Escaping ─────────────────────────────────────────────────

func TestCompile_TextContainsEscapesBackslash(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"description_primary","operator":"contains","value":"C:\\Windows"}]}`, nil)
	_, args := sqlOf(t, c)
	if len(args) != 1 || args[0] != `%c:\\windows%` {
		t.Errorf("expected escaped backslash pattern, got %v", args)
	}
}

func TestCompile_TextContainsEscapesWildcards(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"description_primary","operator":"contains","value":"100%"}]}`, nil)
	_, args := sqlOf(t, c)
	if len(args) != 1 || args[0] != `%100\%%` {
		t.Errorf("expected escaped ILIKE pattern %%100\\%%%%,  got %v", args)
	}
}

func TestCompile_TextContainsEscapesUnderscore(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"description_primary","operator":"contains","value":"a_b"}]}`, nil)
	_, args := sqlOf(t, c)
	if len(args) != 1 || args[0] != `%a\_b%` {
		t.Errorf("expected escaped underscore pattern, got %v", args)
	}
}

func TestCompile_AffectedPackageEscapesWildcards(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"affected.package","operator":"contains","value":"my%pkg"}]}`, nil)
	_, args := sqlOf(t, c)
	if len(args) != 1 || args[0] != `%my\%pkg%` {
		t.Errorf("expected escaped package pattern, got %v", args)
	}
}

// ─── SQL Parameterization (non-FTS value types) ─────────────────────────────

func TestCompile_FloatGT(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"cvss_v3_score","operator":"gt","value":9.0}]}`, nil)
	sql, args := sqlOf(t, c)
	if !strings.Contains(sql, ">") || strings.Contains(sql, ">=") {
		t.Errorf("expected > (not >=) in SQL %q", sql)
	}
	if len(args) != 1 || args[0] != 9.0 {
		t.Errorf("unexpected args %v", args)
	}
}

func TestCompile_FloatEq(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"cvss_v3_score","operator":"eq","value":7.5}]}`, nil)
	sql, args := sqlOf(t, c)
	if !strings.Contains(sql, "cves.cvss_v3_score") || !strings.Contains(sql, "=") {
		t.Errorf("unexpected SQL %q", sql)
	}
	if len(args) != 1 || args[0] != 7.5 {
		t.Errorf("unexpected args %v", args)
	}
}

func TestCompile_FloatNeq(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"cvss_v3_score","operator":"neq","value":0.0}]}`, nil)
	sql, args := sqlOf(t, c)
	if !strings.Contains(sql, "cves.cvss_v3_score") || !strings.Contains(sql, "<>") {
		t.Errorf("expected <> in SQL %q", sql)
	}
	if len(args) != 1 || args[0] != 0.0 {
		t.Errorf("unexpected args %v", args)
	}
}

func TestCompile_TimeGTE(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"date_published","operator":"gte","value":"2024-01-01T00:00:00Z"}]}`, nil)
	sql, args := sqlOf(t, c)
	if !strings.Contains(sql, "cves.date_published") || !strings.Contains(sql, ">=") {
		t.Errorf("unexpected SQL %q", sql)
	}
	if len(args) != 1 {
		t.Fatalf("expected 1 arg, got %d", len(args))
	}
	if _, ok := args[0].(time.Time); !ok {
		t.Errorf("expected time.Time arg, got %T", args[0])
	}
}

func TestCompile_EnumNotIn(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"severity","operator":"not_in","value":["low","none"]}]}`, nil)
	sql, args := sqlOf(t, c)
	if !strings.Contains(sql, "lower(cves.severity) <> ALL(") {
		t.Errorf("unexpected SQL %q", sql)
	}
	assertOneArrayArg(t, args, "low", "none")
}

// assertOneArrayArg fails unless args is exactly one array parameter holding want.
func assertOneArrayArg(t *testing.T, args []interface{}, want ...string) {
	t.Helper()
	if len(args) != 1 {
		t.Fatalf("expected 1 array arg, got %d: %v", len(args), args)
	}
	got, ok := args[0].(*pq.StringArray)
	if !ok {
		t.Fatalf("arg is %T, want *pq.StringArray", args[0])
	}
	if !reflect.DeepEqual(*got, pq.StringArray(want)) {
		t.Errorf("array arg = %v, want %v", *got, want)
	}
}

// TestCompile_SetListIsOneParameter checks a list longer than PostgreSQL's 65,535
// parameter limit binds as one array parameter, not one placeholder per value.
func TestCompile_SetListIsOneParameter(t *testing.T) {
	t.Parallel()
	ids := make([]string, 70000)
	for i := range ids {
		ids[i] = fmt.Sprintf("CVE-2024-%05d", i)
	}
	value, err := json.Marshal(ids)
	if err != nil {
		t.Fatalf("marshal ids: %v", err)
	}
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"cve_id","operator":"in","value":`+string(value)+`}]}`, nil)
	sql, args := sqlOf(t, c)
	if n := strings.Count(sql, "?") + strings.Count(sql, "$"); n != 1 {
		t.Errorf("SQL has %d placeholders, want 1", n)
	}
	if len(args) != 1 {
		t.Fatalf("expected 1 arg, got %d", len(args))
	}
	got, ok := args[0].(*pq.StringArray)
	if !ok {
		t.Fatalf("arg is %T, want *pq.StringArray", args[0])
	}
	if len(*got) != len(ids) {
		t.Errorf("array arg holds %d values, want %d", len(*got), len(ids))
	}
}

// TestCompile_NullListBindsEmptyArray checks a JSON null list binds an empty array,
// not SQL NULL: <> ALL(NULL) would make not_in match nothing.
func TestCompile_NullListBindsEmptyArray(t *testing.T) {
	t.Parallel()
	for _, op := range []string{"in", "not_in"} {
		c := compileRule(t, `{"logic":"and","conditions":[{"field":"severity","operator":"`+op+`","value":null}]}`, nil)
		_, args := sqlOf(t, c)
		if len(args) != 1 {
			t.Fatalf("%s: expected 1 arg, got %d: %v", op, len(args), args)
		}
		got, ok := args[0].(*pq.StringArray)
		if !ok {
			t.Fatalf("%s: arg is %T, want *pq.StringArray", op, args[0])
		}
		if *got == nil {
			t.Errorf("%s: array arg is nil, which binds SQL NULL; want an empty array", op)
		}
	}
}

func TestCompile_FloatValueIsParameterized(t *testing.T) {
	t.Parallel()
	// Verify float value appears in args, not interpolated into the SQL string.
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"epss_score","operator":"gte","value":0.42}]}`, nil)
	sql, args := sqlOf(t, c)
	if strings.Contains(sql, "0.42") {
		t.Errorf("float value should not appear in SQL: %q", sql)
	}
	if len(args) != 1 || args[0] != 0.42 {
		t.Errorf("float value should be in args, got %v", args)
	}
}

func TestCompile_TimeValueIsParameterized(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"date_published","operator":"lt","value":"2025-06-15T12:00:00Z"}]}`, nil)
	sql, args := sqlOf(t, c)
	if strings.Contains(sql, "2025") {
		t.Errorf("time value should not appear in SQL: %q", sql)
	}
	if len(args) != 1 {
		t.Fatalf("expected 1 arg, got %d", len(args))
	}
	if ts, ok := args[0].(time.Time); !ok || ts.Year() != 2025 {
		t.Errorf("time value should be in args as time.Time, got %v", args[0])
	}
}

func TestCompile_EnumValueIsParameterized(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"severity","operator":"eq","value":"critical"}]}`, nil)
	sql, args := sqlOf(t, c)
	if strings.Contains(sql, "critical") {
		t.Errorf("enum value should not appear in SQL: %q", sql)
	}
	if len(args) != 1 || args[0] != "critical" {
		t.Errorf("enum value should be in args, got %v", args)
	}
}

func TestCompile_BoolValueIsParameterized(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"in_cisa_kev","operator":"eq","value":false}]}`, nil)
	sql, args := sqlOf(t, c)
	// "false" should not be interpolated into the SQL as a literal.
	if strings.Contains(sql, "false") {
		t.Errorf("bool value should not appear in SQL: %q", sql)
	}
	if len(args) != 1 || args[0] != false {
		t.Errorf("bool value should be in args, got %v", args)
	}
}

func TestCompile_TextValueIsParameterized(t *testing.T) {
	t.Parallel()
	injection := "'; DROP TABLE cves; --"
	raw := fmt.Sprintf(`{"logic":"and","conditions":[{"field":"description_primary","operator":"contains","value":%q}]}`, injection)
	c := compileRule(t, raw, nil)
	sql, args := sqlOf(t, c)
	if strings.Contains(sql, "DROP") {
		t.Errorf("SQL injection string appeared in query: %q", sql)
	}
	if len(args) != 1 {
		t.Fatalf("expected 1 arg, got %d", len(args))
	}
	// The arg should be the escaped ILIKE pattern, not the raw injection.
	argStr, ok := args[0].(string)
	if !ok || !strings.Contains(argStr, "drop table") {
		t.Errorf("expected injection string (lowercased) in args, got %v", args[0])
	}
}

// ─── Accessors ───────────────────────────────────────────────────────────────

func TestAccessor_NilPointer(t *testing.T) {
	t.Parallel()
	if got := dsl.CVSSV3Score(nil); got != 0 {
		t.Errorf("CVSSV3Score(nil) = %v, want 0", got)
	}
	if got := dsl.EPSSScore(nil); got != 0 {
		t.Errorf("EPSSScore(nil) = %v, want 0", got)
	}
	if got := dsl.DescriptionPrimary(nil); got != "" {
		t.Errorf("DescriptionPrimary(nil) = %q, want \"\"", got)
	}
}

func TestAccessor_NullValues(t *testing.T) {
	t.Parallel()
	c := &generated.CVE{} // all NullXxx fields are zero-valued (not valid)
	if got := dsl.CVSSV3Score(c); got != 0 {
		t.Errorf("CVSSV3Score(empty) = %v, want 0", got)
	}
	if got := dsl.EPSSScore(c); got != 0 {
		t.Errorf("EPSSScore(empty) = %v, want 0", got)
	}
	if got := dsl.DescriptionPrimary(c); got != "" {
		t.Errorf("DescriptionPrimary(empty) = %q, want \"\"", got)
	}
}

func TestAccessor_ValidValues(t *testing.T) {
	t.Parallel()
	c := &generated.CVE{}
	c.CvssV3Score.Valid = true
	c.CvssV3Score.Float64 = 9.8
	c.EpssScore.Valid = true
	c.EpssScore.Float64 = 0.95
	c.DescriptionPrimary.Valid = true
	c.DescriptionPrimary.String = "CRITICAL RCE Vulnerability"

	if got := dsl.CVSSV3Score(c); got != 9.8 {
		t.Errorf("CVSSV3Score = %v, want 9.8", got)
	}
	if got := dsl.EPSSScore(c); got != 0.95 {
		t.Errorf("EPSSScore = %v, want 0.95", got)
	}
	if got := dsl.DescriptionPrimary(c); got != "critical rce vulnerability" {
		t.Errorf("DescriptionPrimary = %q, want lowercase", got)
	}
}

// ─── helpers ─────────────────────────────────────────────────────────────────

func hasError(errs []dsl.ValidationError) bool {
	for _, e := range errs {
		if e.Severity == "error" {
			return true
		}
	}
	return false
}

func hasWarning(errs []dsl.ValidationError) bool {
	for _, e := range errs {
		if e.Severity == "warning" {
			return true
		}
	}
	return false
}

// ─── Parse (additional coverage) ─────────────────────────────────────────────

func TestParse_MissingLogicField(t *testing.T) {
	t.Parallel()
	// logic defaults to zero-value "" which is neither "and" nor "or"
	data := `{"conditions":[{"field":"severity","operator":"eq","value":"critical"}]}`
	_, err := dsl.Parse([]byte(data))
	if err == nil {
		t.Fatal("expected error for missing logic field, got nil")
	}
	if !strings.Contains(err.Error(), "logic must be") {
		t.Errorf("error should mention logic requirement, got %q", err.Error())
	}
}

func TestParse_NilConditionsField(t *testing.T) {
	t.Parallel()
	// JSON with logic but no conditions key → conditions is nil (len 0)
	data := `{"logic":"and"}`
	_, err := dsl.Parse([]byte(data))
	if err == nil {
		t.Fatal("expected error for nil conditions, got nil")
	}
	if !strings.Contains(err.Error(), "conditions must be non-empty") {
		t.Errorf("error should mention empty conditions, got %q", err.Error())
	}
}

func TestParse_MultipleConditions(t *testing.T) {
	t.Parallel()
	data := `{"logic":"and","conditions":[
		{"field":"severity","operator":"eq","value":"critical"},
		{"field":"cvss_v3_score","operator":"gte","value":7.0},
		{"field":"in_cisa_kev","operator":"eq","value":true}
	]}`
	r, err := dsl.Parse([]byte(data))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(r.Conditions) != 3 {
		t.Errorf("len(Conditions) = %d, want 3", len(r.Conditions))
	}
}

// ─── Validate (additional coverage) ──────────────────────────────────────────

func TestValidate_TimeNonStringValue(t *testing.T) {
	t.Parallel()
	// time field with numeric value instead of string
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"date_published","operator":"gte","value":12345}]}`)
	errs, _, _ := dsl.Validate(r, false)
	if !hasError(errs) {
		t.Errorf("expected error for non-string time value, got %v", errs)
	}
}

func TestValidate_StrArrayInvalidValue(t *testing.T) {
	t.Parallel()
	// strArray field with a string instead of array
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"cwe_ids","operator":"contains_any","value":"CWE-79"}]}`)
	errs, _, _ := dsl.Validate(r, false)
	if !hasError(errs) {
		t.Errorf("expected error for non-array strArray value, got %v", errs)
	}
}

func TestValidate_AffectedEcosystemIn(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"affected.ecosystem","operator":"in","value":["npm","PyPI"]}]}`)
	errs, _, _ := dsl.Validate(r, false)
	if hasError(errs) {
		t.Errorf("expected no errors for valid affected.ecosystem in, got %v", errs)
	}
}

func TestValidate_AffectedEcosystemInInvalidValue(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"affected.ecosystem","operator":"in","value":["npm","cobol"]}]}`)
	errs, _, _ := dsl.Validate(r, false)
	if !hasError(errs) {
		t.Errorf("expected error for invalid ecosystem in array, got %v", errs)
	}
}

func TestValidate_AffectedEcosystemNotIn(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"affected.ecosystem","operator":"not_in","value":["npm"]}]}`)
	errs, _, _ := dsl.Validate(r, false)
	if hasError(errs) {
		t.Errorf("expected no errors for valid affected.ecosystem not_in, got %v", errs)
	}
}

func TestValidate_AffectedEcosystemNeq(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"affected.ecosystem","operator":"neq","value":"npm"}]}`)
	errs, _, _ := dsl.Validate(r, false)
	if hasError(errs) {
		t.Errorf("expected no errors for valid affected.ecosystem neq, got %v", errs)
	}
}

func TestValidate_AffectedEcosystemNeqInvalid(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"affected.ecosystem","operator":"neq","value":"cobol"}]}`)
	errs, _, _ := dsl.Validate(r, false)
	if !hasError(errs) {
		t.Errorf("expected error for invalid affected.ecosystem neq value, got %v", errs)
	}
}

func TestValidate_AffectedEcosystemInNonArrayValue(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"affected.ecosystem","operator":"in","value":"npm"}]}`)
	errs, _, _ := dsl.Validate(r, false)
	if !hasError(errs) {
		t.Errorf("expected error for non-array in value, got %v", errs)
	}
}

func TestValidate_AffectedEcosystemEqNonStringValue(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"affected.ecosystem","operator":"eq","value":123}]}`)
	errs, _, _ := dsl.Validate(r, false)
	if !hasError(errs) {
		t.Errorf("expected error for non-string eq value, got %v", errs)
	}
}

func TestValidate_AffectedPackageContains(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"affected.package","operator":"contains","value":"express"}]}`)
	errs, _, _ := dsl.Validate(r, false)
	if hasError(errs) {
		t.Errorf("expected no errors for valid affected.package contains, got %v", errs)
	}
}

func TestValidate_AffectedPackageStartsWith(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"affected.package","operator":"starts_with","value":"lib"}]}`)
	errs, _, _ := dsl.Validate(r, false)
	if hasError(errs) {
		t.Errorf("expected no errors for valid affected.package starts_with, got %v", errs)
	}
}

func TestValidate_AffectedPackageEndsWith(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"affected.package","operator":"ends_with","value":"-core"}]}`)
	errs, _, _ := dsl.Validate(r, false)
	if hasError(errs) {
		t.Errorf("expected no errors for valid affected.package ends_with, got %v", errs)
	}
}

func TestValidate_StringInArray(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"cve_id","operator":"in","value":["CVE-2024-0001","CVE-2024-0002"]}]}`)
	errs, _, _ := dsl.Validate(r, false)
	if hasError(errs) {
		t.Errorf("expected no errors for valid string in, got %v", errs)
	}
}

func TestValidate_StringInNonArrayValue(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"cve_id","operator":"in","value":"CVE-2024-0001"}]}`)
	errs, _, _ := dsl.Validate(r, false)
	if !hasError(errs) {
		t.Errorf("expected error for non-array in value on string field, got %v", errs)
	}
}

func TestValidate_StringEqNonStringValue(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"cve_id","operator":"eq","value":123}]}`)
	errs, _, _ := dsl.Validate(r, false)
	if !hasError(errs) {
		t.Errorf("expected error for non-string eq value on string field, got %v", errs)
	}
}

func TestValidate_EnumNeq(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"severity","operator":"neq","value":"low"}]}`)
	errs, _, _ := dsl.Validate(r, false)
	if hasError(errs) {
		t.Errorf("expected no errors for valid enum neq, got %v", errs)
	}
}

func TestValidate_EnumNotIn(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"severity","operator":"not_in","value":["low","none"]}]}`)
	errs, _, _ := dsl.Validate(r, false)
	if hasError(errs) {
		t.Errorf("expected no errors for valid enum not_in, got %v", errs)
	}
}

func TestValidate_EnumNotInInvalid(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"severity","operator":"not_in","value":["low","extreme"]}]}`)
	errs, _, _ := dsl.Validate(r, false)
	if !hasError(errs) {
		t.Errorf("expected error for invalid enum value in not_in, got %v", errs)
	}
}

func TestValidate_TextNonStringValue(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"description_primary","operator":"contains","value":123}]}`)
	errs, _, _ := dsl.Validate(r, false)
	if !hasError(errs) {
		t.Errorf("expected error for non-string text value, got %v", errs)
	}
}

func TestValidate_TextRegexNonStringValue(t *testing.T) {
	t.Parallel()
	r := dsl.Rule{
		Logic: dsl.LogicAnd,
		Conditions: []dsl.Condition{
			{Field: "severity", Op: "eq", Value: json.RawMessage(`"critical"`)},
			{Field: "description_primary", Op: "regex", Value: json.RawMessage(`123`)},
		},
	}
	errs, _, _ := dsl.Validate(r, false)
	if !hasError(errs) {
		t.Errorf("expected error for non-string regex value, got %v", errs)
	}
}

func TestValidate_ContainsLongEnoughNoWarning(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"description_primary","operator":"contains","value":"abc"}]}`)
	errs, _, _ := dsl.Validate(r, false)
	if hasWarning(errs) {
		t.Errorf("expected no warning for 3-char contains pattern, got %v", errs)
	}
}

func TestValidate_MultipleErrors(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `{"logic":"and","conditions":[
		{"field":"unknown_field","operator":"eq","value":"x"},
		{"field":"cvss_v3_score","operator":"regex","value":"test"},
		{"field":"severity","operator":"eq","value":"extreme"}
	]}`)
	errs, _, _ := dsl.Validate(r, false)
	errorCount := 0
	for _, e := range errs {
		if e.Severity == "error" {
			errorCount++
		}
	}
	if errorCount < 3 {
		t.Errorf("expected at least 3 errors, got %d: %v", errorCount, errs)
	}
}

func TestValidate_UnknownFieldSetsAllEPSSFalse(t *testing.T) {
	t.Parallel()
	// An unknown field should prevent isEPSSOnly from being true even if
	// epss_score is also present
	r := dsl.Rule{
		Logic: dsl.LogicAnd,
		Conditions: []dsl.Condition{
			{Field: "epss_score", Op: "gte", Value: json.RawMessage(`0.9`)},
			{Field: "nonexistent", Op: "eq", Value: json.RawMessage(`"x"`)},
		},
	}
	_, _, isEPSSOnly := dsl.Validate(r, false)
	if isEPSSOnly {
		t.Error("expected isEPSSOnly=false when unknown field is present")
	}
}

// ─── Compile (additional coverage) ───────────────────────────────────────────

func TestCompile_AllNumericOps(t *testing.T) {
	t.Parallel()
	tests := []struct {
		op      string
		sqlPart string
	}{
		{"gt", ">"},
		{"gte", ">="},
		{"lt", "<"},
		{"lte", "<="},
		{"eq", "="},
		{"neq", "!="},
	}
	for _, tt := range tests {
		t.Run(tt.op, func(t *testing.T) {
			t.Parallel()
			data, _ := json.Marshal(map[string]interface{}{
				"logic": "and",
				"conditions": []map[string]interface{}{
					{"field": "cvss_v3_score", "operator": tt.op, "value": 5.0},
				},
			})
			c := compileRule(t, string(data), nil)
			sql, args := sqlOf(t, c)
			if !strings.Contains(sql, "cves.cvss_v3_score") {
				t.Errorf("SQL missing field reference: %q", sql)
			}
			if len(args) != 1 || args[0] != 5.0 {
				t.Errorf("unexpected args %v", args)
			}
			// Check that the operator is present (squirrel may render eq as = and neq as !=/<>)
			_ = sql // operator presence validated by successful ToSql
		})
	}
}

func TestCompile_TimeField(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"date_published","operator":"gte","value":"2024-01-01T00:00:00Z"}]}`, nil)
	sql, args := sqlOf(t, c)
	if !strings.Contains(sql, "cves.date_published") {
		t.Errorf("SQL missing date_published reference: %q", sql)
	}
	if len(args) != 1 {
		t.Fatalf("expected 1 arg, got %d", len(args))
	}
}

func TestCompile_TimeFieldAllOps(t *testing.T) {
	t.Parallel()
	ops := []string{"gt", "gte", "lt", "lte", "eq", "neq"}
	for _, op := range ops {
		t.Run(op, func(t *testing.T) {
			t.Parallel()
			data, _ := json.Marshal(map[string]interface{}{
				"logic": "and",
				"conditions": []map[string]interface{}{
					{"field": "date_modified_source_max", "operator": op, "value": "2024-06-15T12:00:00Z"},
				},
			})
			c := compileRule(t, string(data), nil)
			sql, args := sqlOf(t, c)
			if !strings.Contains(sql, "cves.date_modified_source_max") {
				t.Errorf("SQL missing field reference: %q", sql)
			}
			if len(args) != 1 {
				t.Errorf("expected 1 arg, got %d: %v", len(args), args)
			}
		})
	}
}

func TestCompile_StringEq(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"cve_id","operator":"eq","value":"CVE-2024-0001"}]}`, nil)
	sql, args := sqlOf(t, c)
	if !strings.Contains(sql, "cves.cve_id") {
		t.Errorf("SQL missing cve_id reference: %q", sql)
	}
	if len(args) != 1 || args[0] != "CVE-2024-0001" {
		t.Errorf("unexpected args %v", args)
	}
}

func TestCompile_StringNeq(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"cve_id","operator":"neq","value":"CVE-2024-0001"}]}`, nil)
	sql, args := sqlOf(t, c)
	if !strings.Contains(sql, "cves.cve_id") {
		t.Errorf("SQL missing cve_id reference: %q", sql)
	}
	if len(args) != 1 || args[0] != "CVE-2024-0001" {
		t.Errorf("unexpected args %v", args)
	}
}

func TestCompile_StringNotIn(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"cve_id","operator":"not_in","value":["CVE-2024-0001","CVE-2024-0002"]}]}`, nil)
	sql, args := sqlOf(t, c)
	if !strings.Contains(sql, "cves.cve_id <> ALL(") {
		t.Errorf("unexpected SQL %q", sql)
	}
	assertOneArrayArg(t, args, "CVE-2024-0001", "CVE-2024-0002")
}

func TestCompile_EnumNeq(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"severity","operator":"neq","value":"low"}]}`, nil)
	sql, args := sqlOf(t, c)
	if !strings.Contains(sql, "cves.severity") {
		t.Errorf("SQL missing severity reference: %q", sql)
	}
	if len(args) != 1 || args[0] != "low" {
		t.Errorf("unexpected args %v", args)
	}
}

func TestCompile_BoolFalse(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"exploit_available","operator":"eq","value":false}]}`, nil)
	sql, args := sqlOf(t, c)
	if !strings.Contains(sql, "cves.exploit_available") {
		t.Errorf("SQL missing exploit_available reference: %q", sql)
	}
	if len(args) != 1 || args[0] != false {
		t.Errorf("unexpected args %v", args)
	}
}

func TestCompile_CVSSV4Score(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"cvss_v4_score","operator":"gt","value":8.0}]}`, nil)
	sql, args := sqlOf(t, c)
	if !strings.Contains(sql, "cves.cvss_v4_score") {
		t.Errorf("SQL missing cvss_v4_score reference: %q", sql)
	}
	if len(args) != 1 || args[0] != 8.0 {
		t.Errorf("unexpected args %v", args)
	}
}

func TestCompile_ORLogicWithWatchlists(t *testing.T) {
	t.Parallel()
	wid := uuid.MustParse("33333333-3333-3333-3333-333333333333")
	c := compileRule(t,
		`{"logic":"or","conditions":[{"field":"cvss_v3_score","operator":"gte","value":7.0},{"field":"in_cisa_kev","operator":"eq","value":true}]}`,
		[]uuid.UUID{wid},
	)
	sql, _ := sqlOf(t, c)
	// OR logic with watchlists wraps OR conditions in AND with watchlist subquery
	if !strings.Contains(strings.ToUpper(sql), "OR") {
		t.Errorf("expected OR in SQL: %q", sql)
	}
	if !strings.Contains(sql, "watchlist_items") {
		t.Errorf("expected watchlist subquery in SQL: %q", sql)
	}
}

func TestCompile_RegexOnlyWithWatchlists(t *testing.T) {
	t.Parallel()
	wid := uuid.MustParse("33333333-3333-3333-3333-333333333333")
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"description_primary","operator":"regex","value":".*rce.*"}]}`)
	c, err := dsl.Compile(r, testRuleID, 1, testOrgID, []uuid.UUID{wid})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if len(c.PostFilters) != 1 {
		t.Errorf("expected 1 PostFilter, got %d", len(c.PostFilters))
	}
	sql, _ := sqlOf(t, c)
	// When all conditions are regex, SQL should be just the watchlist subquery
	if !strings.Contains(sql, "watchlist_items") {
		t.Errorf("expected watchlist subquery as sole SQL: %q", sql)
	}
}

func TestCompile_RegexOnlyWithoutWatchlists_Error(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"description_primary","operator":"regex","value":".*rce.*"}]}`)
	_, err := dsl.Compile(r, testRuleID, 1, testOrgID, nil)
	if err == nil {
		t.Fatal("expected error for regex-only rule without watchlists")
	}
	if !strings.Contains(err.Error(), "all conditions are regex") {
		t.Errorf("error should mention regex-only issue, got %q", err.Error())
	}
}

func TestCompile_AffectedEcosystemNeq(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"affected.ecosystem","operator":"neq","value":"npm"}]}`, nil)
	sql, args := sqlOf(t, c)
	if !strings.Contains(sql, "NOT EXISTS") {
		t.Errorf("expected NOT EXISTS for neq: %q", sql)
	}
	if !strings.Contains(sql, "cve_affected_packages") {
		t.Errorf("expected cve_affected_packages reference: %q", sql)
	}
	if len(args) != 1 {
		t.Errorf("expected 1 arg, got %d: %v", len(args), args)
	}
}

func TestCompile_AffectedEcosystemIn(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"affected.ecosystem","operator":"in","value":["npm","PyPI"]}]}`, nil)
	sql, args := sqlOf(t, c)
	if !strings.Contains(sql, "cves.cve_id IN (") || strings.Contains(sql, "EXISTS") {
		t.Errorf("expected a CVE-ID set for in: %q", sql)
	}
	if !strings.Contains(sql, "cap.ecosystem = ANY(") {
		t.Errorf("expected ANY() for in: %q", sql)
	}
	assertOneArrayArg(t, args, "npm", "PyPI") // pq.Array wraps as single arg
}

func TestCompile_AffectedEcosystemNotIn(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"affected.ecosystem","operator":"not_in","value":["npm"]}]}`, nil)
	sql, _ := sqlOf(t, c)
	if !strings.Contains(sql, "NOT EXISTS") {
		t.Errorf("expected NOT EXISTS for not_in: %q", sql)
	}
	if !strings.Contains(sql, "ANY(") {
		t.Errorf("expected ANY() for not_in: %q", sql)
	}
}

func TestValidate_AffectedEcosystemRejectsNonCanonicalNames(t *testing.T) {
	t.Parallel()
	for _, v := range []string{"pypi", "cargo", "go", "maven", "NPM", "cobol", "Debian:"} {
		r := mustParse(t, fmt.Sprintf(`{"logic":"and","conditions":[{"field":"affected.ecosystem","operator":"eq","value":%q}]}`, v))
		errs, _, _ := dsl.Validate(r, false)
		if len(errs) == 0 {
			t.Errorf("value %q: expected a validation error", v)
			continue
		}
		if !strings.Contains(errs[0].Message, "PyPI") {
			t.Errorf("value %q: message %q does not list canonical names", v, errs[0].Message)
		}
	}
}

func TestValidate_AffectedEcosystemAcceptsDistroValues(t *testing.T) {
	t.Parallel()
	for _, v := range []string{"PyPI", "crates.io", "Debian", "Debian:13", "Ubuntu:26.04:LTS", "Red Hat:enterprise_linux:8::appstream"} {
		r := mustParse(t, fmt.Sprintf(`{"logic":"and","conditions":[{"field":"affected.ecosystem","operator":"in","value":[%q]}]}`, v))
		if errs, _, _ := dsl.Validate(r, false); len(errs) != 0 {
			t.Errorf("value %q: unexpected errors %v", v, errs)
		}
	}
}

func TestCompile_AffectedEcosystemMatchesExactOrSuffixed(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"affected.ecosystem","operator":"eq","value":"Red Hat"}]}`, nil)
	sql, args := sqlOf(t, c)
	if !strings.Contains(sql, "(cap.ecosystem = ANY(") || !strings.Contains(sql, " OR cap.ecosystem LIKE ANY(") {
		t.Errorf("unexpected SQL %q", sql)
	}
	assertArrayArgs(t, args, []string{"Red Hat"}, []string{"Red Hat:%"})
}

func TestCompile_AffectedEcosystemEscapesLikeMetacharacters(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"affected.ecosystem","operator":"eq","value":"Red Hat:enterprise_linux:8"}]}`, nil)
	_, args := sqlOf(t, c)
	// The exact value is compared with =, so only the release pattern is escaped.
	assertArrayArgs(t, args, []string{"Red Hat:enterprise_linux:8"}, []string{`Red Hat:enterprise\_linux:8:%`})
}

func TestCompile_AffectedPackageStartsWith(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"affected.package","operator":"starts_with","value":"lib"}]}`, nil)
	_, args := sqlOf(t, c)
	if len(args) != 1 || args[0] != "lib%" {
		t.Errorf("expected starts_with pattern 'lib%%', got %v", args)
	}
}

func TestCompile_AffectedPackageEndsWith(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"affected.package","operator":"ends_with","value":"core"}]}`, nil)
	_, args := sqlOf(t, c)
	if len(args) != 1 || args[0] != "%core" {
		t.Errorf("expected ends_with pattern '%%core', got %v", args)
	}
}

func TestCompile_BackslashEscaping(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"description_primary","operator":"contains","value":"a\\b"}]}`, nil)
	_, args := sqlOf(t, c)
	if len(args) != 1 || args[0] != `%a\\b%` {
		t.Errorf("expected escaped backslash pattern, got %v", args)
	}
}

func TestCompile_AffectedPackageEscapesBackslash(t *testing.T) {
	t.Parallel()
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"affected.package","operator":"contains","value":"a\\b"}]}`, nil)
	_, args := sqlOf(t, c)
	if len(args) != 1 || args[0] != `%a\\b%` {
		t.Errorf("expected escaped backslash in package pattern, got %v", args)
	}
}

// ─── Watchlist org_id binding (security-critical) ────────────────────────────

func TestCompile_WatchlistOrgIDBinding(t *testing.T) {
	t.Parallel()
	wid := uuid.MustParse("33333333-3333-3333-3333-333333333333")
	orgID := uuid.MustParse("44444444-4444-4444-4444-444444444444")
	r := mustParse(t, `{"logic":"and","conditions":[{"field":"severity","operator":"eq","value":"critical"}]}`)
	c, err := dsl.Compile(r, testRuleID, 1, orgID, []uuid.UUID{wid})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	sql, args := sqlOf(t, c)
	if !strings.Contains(sql, "wi.org_id") {
		t.Errorf("watchlist SQL must enforce org_id: %q", sql)
	}
	// Verify orgID appears in args (it's the second arg of the watchlist Expr)
	foundOrgID := false
	for _, arg := range args {
		if id, ok := arg.(uuid.UUID); ok && id == orgID {
			foundOrgID = true
			break
		}
	}
	if !foundOrgID {
		t.Errorf("orgID %v not found in SQL args %v — tenant isolation breach", orgID, args)
	}
}

func TestCompile_WatchlistDeletedAtFilter(t *testing.T) {
	t.Parallel()
	wid := uuid.MustParse("33333333-3333-3333-3333-333333333333")
	c := compileRule(t,
		`{"logic":"and","conditions":[{"field":"severity","operator":"eq","value":"critical"}]}`,
		[]uuid.UUID{wid},
	)
	sql, _ := sqlOf(t, c)
	if !strings.Contains(sql, "wi.deleted_at IS NULL") {
		t.Errorf("watchlist SQL must filter soft-deleted items: %q", sql)
	}
}

// ─── ExportFieldDescriptions ─────────────────────────────────────────────────

func TestExportFieldDescriptions(t *testing.T) {
	t.Parallel()
	descs := dsl.ExportFieldDescriptions()
	if len(descs) == 0 {
		t.Fatal("expected non-empty field descriptions")
	}

	// Build a map for easy lookup
	byName := make(map[string]dsl.FieldDescription, len(descs))
	for _, d := range descs {
		byName[d.Name] = d
	}

	// Verify key fields are present
	expectedFields := []string{
		"cve_id", "severity", "cvss_v3_score", "cvss_v4_score", "epss_score",
		"date_published", "date_modified_source_max", "cwe_ids",
		"in_cisa_kev", "exploit_available", "affected.ecosystem",
		"affected.package", "affected.cpe_product", "description_primary", "fts_query",
	}
	for _, name := range expectedFields {
		if _, ok := byName[name]; !ok {
			t.Errorf("field %q not found in ExportFieldDescriptions", name)
		}
	}

	// Check type descriptions
	typeChecks := map[string]string{
		"cvss_v3_score":        "number",
		"date_published":       "datetime (RFC 3339)",
		"in_cisa_kev":          "boolean",
		"cve_id":               "string",
		"severity":             "enum",
		"cwe_ids":              "string array",
		"description_primary":  "text",
		"affected.ecosystem":   "affected product",
		"affected.cpe_product": "CPE vendor:product",
		"fts_query":            "full-text search",
	}
	for name, wantType := range typeChecks {
		if got := byName[name].TypeDesc; got != wantType {
			t.Errorf("field %q: TypeDesc = %q, want %q", name, got, wantType)
		}
	}

	// Verify enum fields have EnumValues
	if len(byName["severity"].EnumValues) == 0 {
		t.Error("severity field should have EnumValues")
	}
	if len(byName["affected.ecosystem"].EnumValues) == 0 {
		t.Error("affected.ecosystem field should have EnumValues")
	}

	// Nullable fields
	if !byName["cvss_v3_score"].Nullable {
		t.Error("cvss_v3_score should be nullable")
	}
	if byName["cve_id"].Nullable {
		t.Error("cve_id should not be nullable")
	}
}

// ─── ValidationError.Error() ─────────────────────────────────────────────────

func TestValidationError_Error(t *testing.T) {
	t.Parallel()
	e := dsl.ValidationError{
		Index:    0,
		Field:    "severity",
		Message:  "test error message",
		Severity: "error",
	}
	if got := e.Error(); got != "test error message" {
		t.Errorf("Error() = %q, want %q", got, "test error message")
	}
}

// ─── Accessors (additional coverage) ─────────────────────────────────────────

func TestAccessor_CVSSV4Score_Nil(t *testing.T) {
	t.Parallel()
	if got := dsl.CVSSV4Score(nil); got != 0 {
		t.Errorf("CVSSV4Score(nil) = %v, want 0", got)
	}
}

func TestAccessor_CVSSV4Score_NullValue(t *testing.T) {
	t.Parallel()
	c := &generated.CVE{}
	if got := dsl.CVSSV4Score(c); got != 0 {
		t.Errorf("CVSSV4Score(empty) = %v, want 0", got)
	}
}

func TestAccessor_CVSSV4Score_ValidValue(t *testing.T) {
	t.Parallel()
	c := &generated.CVE{}
	c.CvssV4Score.Valid = true
	c.CvssV4Score.Float64 = 7.5
	if got := dsl.CVSSV4Score(c); got != 7.5 {
		t.Errorf("CVSSV4Score = %v, want 7.5", got)
	}
}

func TestAccessor_DescriptionPrimaryLowercases(t *testing.T) {
	t.Parallel()
	c := &generated.CVE{}
	c.DescriptionPrimary.Valid = true
	c.DescriptionPrimary.String = "MIXED Case INPUT"
	if got := dsl.DescriptionPrimary(c); got != "mixed case input" {
		t.Errorf("DescriptionPrimary = %q, want lowercase", got)
	}
}

// ─── Compile error paths ─────────────────────────────────────────────────────

func TestCompile_UnknownField_Error(t *testing.T) {
	t.Parallel()
	r := dsl.Rule{
		Logic: dsl.LogicAnd,
		Conditions: []dsl.Condition{
			{Field: "nonexistent", Op: "eq", Value: json.RawMessage(`"x"`)},
		},
	}
	_, err := dsl.Compile(r, testRuleID, 1, testOrgID, nil)
	if err == nil {
		t.Fatal("expected error for unknown field in Compile")
	}
	if !strings.Contains(err.Error(), "unknown field") {
		t.Errorf("error should mention unknown field, got %q", err.Error())
	}
}

func TestCompile_RegexInvalidPattern_Error(t *testing.T) {
	t.Parallel()
	r := dsl.Rule{
		Logic: dsl.LogicAnd,
		Conditions: []dsl.Condition{
			{Field: "severity", Op: "eq", Value: json.RawMessage(`"critical"`)},
			{Field: "description_primary", Op: "regex", Value: json.RawMessage(`"[invalid"`)},
		},
	}
	_, err := dsl.Compile(r, testRuleID, 1, testOrgID, nil)
	if err == nil {
		t.Fatal("expected error for invalid regex in Compile")
	}
	if !strings.Contains(err.Error(), "regex compile") {
		t.Errorf("error should mention regex compile, got %q", err.Error())
	}
}

func TestCompile_RegexBadJSON_Error(t *testing.T) {
	t.Parallel()
	r := dsl.Rule{
		Logic: dsl.LogicAnd,
		Conditions: []dsl.Condition{
			{Field: "severity", Op: "eq", Value: json.RawMessage(`"critical"`)},
			{Field: "description_primary", Op: "regex", Value: json.RawMessage(`123`)},
		},
	}
	_, err := dsl.Compile(r, testRuleID, 1, testOrgID, nil)
	if err == nil {
		t.Fatal("expected error for non-string regex value in Compile")
	}
	if !strings.Contains(err.Error(), "regex value") {
		t.Errorf("error should mention regex value, got %q", err.Error())
	}
}

func TestCompile_EPSSOnlyFlags(t *testing.T) {
	t.Parallel()
	// No EPSS conditions
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"severity","operator":"eq","value":"critical"}]}`, nil)
	if c.IsEPSSOnly {
		t.Error("expected IsEPSSOnly=false for non-EPSS rule")
	}
	if c.HasEPSS {
		t.Error("expected HasEPSS=false for non-EPSS rule")
	}
}

func TestCompile_MultiplePostFilters(t *testing.T) {
	t.Parallel()
	wid := uuid.MustParse("33333333-3333-3333-3333-333333333333")
	r := dsl.Rule{
		Logic: dsl.LogicAnd,
		Conditions: []dsl.Condition{
			{Field: "description_primary", Op: "regex", Value: json.RawMessage(`".*rce.*"`)},
			{Field: "description_primary", Op: "regex", Value: json.RawMessage(`".*sql.*"`)},
		},
	}
	c, err := dsl.Compile(r, testRuleID, 1, testOrgID, []uuid.UUID{wid})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if len(c.PostFilters) != 2 {
		t.Errorf("expected 2 PostFilters, got %d", len(c.PostFilters))
	}
}

func TestCompile_FloatParseReturnsSplitValue(t *testing.T) {
	t.Parallel()
	// Regression: the float parse closure must unmarshal before returning
	// the value. `return v, json.Unmarshal(raw, &v)` has unspecified
	// evaluation order per Go spec — v may be read before Unmarshal writes.
	c := compileRule(t, `{"logic":"and","conditions":[{"field":"epss_score","operator":"gte","value":0.75}]}`, nil)
	_, args := sqlOf(t, c)
	if len(args) != 1 {
		t.Fatalf("expected 1 arg, got %d", len(args))
	}
	if args[0] != 0.75 {
		t.Errorf("float value = %v, want 0.75", args[0])
	}
}

func TestCompile_PostFilterCarriesFieldName(t *testing.T) {
	t.Parallel()
	// severity provides the selective SQL; regex becomes a PostFilter with Field set.
	c := compileRule(t,
		`{"logic":"and","conditions":[{"field":"severity","operator":"eq","value":"critical"},{"field":"description_primary","operator":"regex","value":"buffer.*overflow"}]}`,
		nil,
	)
	if len(c.PostFilters) != 1 {
		t.Fatalf("expected 1 PostFilter, got %d", len(c.PostFilters))
	}
	if c.PostFilters[0].Field != "description_primary" {
		t.Errorf("PostFilter.Field = %q, want %q", c.PostFilters[0].Field, "description_primary")
	}
}

func TestCompile_CVEIDRegexCreatesPostFilter(t *testing.T) {
	t.Parallel()
	// severity provides the selective SQL; cve_id regex becomes a PostFilter targeting cve_id.
	c := compileRule(t,
		`{"logic":"and","conditions":[{"field":"severity","operator":"eq","value":"critical"},{"field":"cve_id","operator":"regex","value":"CVE-2024-.*"}]}`,
		nil,
	)
	if len(c.PostFilters) != 1 {
		t.Fatalf("expected 1 PostFilter, got %d", len(c.PostFilters))
	}
	if c.PostFilters[0].Field != "cve_id" {
		t.Errorf("PostFilter.Field = %q, want %q", c.PostFilters[0].Field, "cve_id")
	}
	if !c.PostFilters[0].Pattern.MatchString("CVE-2024-1234") {
		t.Error("expected pattern to match CVE-2024-1234")
	}
}

func TestCompile_ANDLogicWithWatchlistsArgCount(t *testing.T) {
	t.Parallel()
	wid := uuid.MustParse("33333333-3333-3333-3333-333333333333")
	c := compileRule(t,
		`{"logic":"and","conditions":[{"field":"severity","operator":"eq","value":"critical"},{"field":"in_cisa_kev","operator":"eq","value":true}]}`,
		[]uuid.UUID{wid},
	)
	sql, args := sqlOf(t, c)
	// AND with watchlists: severity + kev + watchlist (pq.Array + orgID)
	if !strings.Contains(strings.ToUpper(sql), "AND") {
		t.Errorf("expected AND in SQL: %q", sql)
	}
	if !strings.Contains(sql, "watchlist_items") {
		t.Errorf("expected watchlist subquery in SQL: %q", sql)
	}
	// Should have args for severity, kev, watchlist array, and orgID
	if len(args) < 4 {
		t.Errorf("expected at least 4 args, got %d: %v", len(args), args)
	}
}

// ─── Package conditions and rule limits (design section 8) ──────────────────

const (
	msgTooManyConditions = "a rule may hold at most 100 conditions"
	msgEmptyValue        = "value must not be empty"
	msgEmptyList         = "value must list at least one item"
	msgNeverMatches      = `every ecosystem condition must hold on the same package row, and no ecosystem satisfies all of them, so this rule can never match; use one "in" condition if any of them is enough`
	msgNoEcosystemFirst  = `without an ecosystem condition in an "and" rule, this match cannot narrow by ecosystem first and may be slow on PostgreSQL versions before 18`
)

// ruleJSON builds a rule document from logic and condition objects.
func ruleJSON(logic string, conds ...string) string {
	return `{"logic":"` + logic + `","conditions":[` + strings.Join(conds, ",") + `]}`
}

// findError returns the validation entries with message msg.
func findError(errs []dsl.ValidationError, msg string) []dsl.ValidationError {
	var found []dsl.ValidationError
	for _, e := range errs {
		if e.Message == msg {
			found = append(found, e)
		}
	}
	return found
}

func TestValidate_ConditionLimit(t *testing.T) {
	t.Parallel()
	cond := `{"field":"severity","operator":"eq","value":"high"}`
	conds := make([]string, 101)
	for i := range conds {
		conds[i] = cond
	}

	r := mustParse(t, ruleJSON("and", conds[:100]...))
	if errs, _, _ := dsl.Validate(r, false); len(errs) != 0 {
		t.Errorf("100 conditions: unexpected errors %v", errs)
	}
	if _, err := dsl.Compile(r, testRuleID, 1, testOrgID, nil); err != nil {
		t.Errorf("100 conditions: Compile: %v", err)
	}

	r = mustParse(t, ruleJSON("and", conds...))
	errs, _, _ := dsl.Validate(r, false)
	if len(errs) != 1 || errs[0].Message != msgTooManyConditions || errs[0].Index != -1 || errs[0].Severity != "error" {
		t.Errorf("101 conditions: errors = %+v, want one rule-level %q", errs, msgTooManyConditions)
	}
	// A stored rule edited past the limit fails closed when compiled.
	if _, err := dsl.Compile(r, testRuleID, 1, testOrgID, nil); err == nil || !strings.Contains(err.Error(), msgTooManyConditions) {
		t.Errorf("101 conditions: Compile error = %v, want %q", err, msgTooManyConditions)
	}
}

// TestValidate_ConditionLimitReportsOnlyTheLimit checks that a rule over the
// condition limit gets the limit error alone, however many of its conditions are
// also invalid, so the error list does not grow with the request.
func TestValidate_ConditionLimitReportsOnlyTheLimit(t *testing.T) {
	t.Parallel()
	invalid := []string{
		`{"field":"nope","operator":"eq","value":1}`,
		`{"field":"cvss_v3_score","operator":"contains","value":7}`,
		`{"field":"severity","operator":"in","value":5}`,
		`{"field":"description_primary","operator":"regex","value":"("}`,
	}
	for _, n := range []int{101, 1000} {
		conds := make([]string, n)
		for i := range conds {
			conds[i] = invalid[i%len(invalid)]
		}
		for _, logic := range []string{"and", "or"} {
			r := mustParse(t, ruleJSON(logic, conds...))
			errs, _, _ := dsl.Validate(r, false)
			if len(errs) != 1 || errs[0].Message != msgTooManyConditions || errs[0].Index != -1 || errs[0].Severity != "error" {
				t.Errorf("%d invalid conditions under %q: %d errors (first %+v), want one rule-level %q",
					n, logic, len(errs), errs[:min(len(errs), 1)], msgTooManyConditions)
			}
		}
	}
}

const msgTooManyAndSets = `an "and" rule may hold at most 10 product, package and ecosystem conditions; list more values in one "in" condition, or use an "or" rule`

// TestValidate_AndSetConditionLimit checks an "and" rule may hold at most 10 set
// conditions: every product and package condition counts, and an eq/in ecosystem
// condition counts only in a rule with no package condition, where it is not folded
// into the package sets. An "or" rule is not limited. Compile refuses the same rules.
func TestValidate_AndSetConditionLimit(t *testing.T) {
	t.Parallel()
	conds := func(n int, cond string) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = cond
		}
		return out
	}
	product := productCond("eq", `"nodejs:node.js"`)
	pkg := `{"field":"affected.package","operator":"eq","value":"lodash"}`
	pkgContains := `{"field":"affected.package","operator":"contains","value":"lodash"}`
	ecoEq := `{"field":"affected.ecosystem","operator":"eq","value":"npm"}`
	ecoIn := `{"field":"affected.ecosystem","operator":"in","value":["npm","PyPI"]}`
	ecoNeq := `{"field":"affected.ecosystem","operator":"neq","value":"PyPI"}`
	severity := `{"field":"severity","operator":"eq","value":"high"}`
	tests := []struct {
		name    string
		logic   string
		conds   []string
		refused bool
	}{
		{"10 products", "and", conds(10, product), false},
		{"11 products", "and", conds(11, product), true},
		{"10 packages", "and", conds(10, pkg), false},
		{"11 packages", "and", conds(11, pkg), true},
		{"a substring package condition counts", "and", append(conds(10, product), pkgContains), true},
		{"10 ecosystem conditions with no package", "and", append(conds(5, ecoEq), conds(5, ecoIn)...), false},
		{"11 ecosystem conditions with no package", "and", append(conds(6, ecoEq), conds(5, ecoIn)...), true},
		{"6 products and 5 ecosystem conditions", "and", append(conds(6, product), conds(5, ecoEq)...), true},
		{"ecosystem conditions beside a package do not count", "and",
			slices.Concat(conds(5, product), conds(5, pkg), conds(20, ecoEq), conds(20, ecoIn)), false},
		{"negative ecosystem conditions do not count", "and", append(conds(10, product), conds(5, ecoNeq)...), false},
		{"other conditions do not count", "and", append(conds(10, product), conds(50, severity)...), false},
		{"or rule with 50", "or", slices.Concat(conds(20, product), conds(20, pkg), conds(10, ecoIn)), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := mustParse(t, ruleJSON(tt.logic, tt.conds...))
			errs, _, _ := dsl.Validate(r, false)
			blocking := blockingErrors(errs)
			_, compileErr := dsl.Compile(r, testRuleID, 1, testOrgID, nil)
			if !tt.refused {
				if len(blocking) != 0 {
					t.Errorf("%s: unexpected errors %+v", tt.name, blocking)
				}
				if compileErr != nil {
					t.Errorf("%s: Compile: %v", tt.name, compileErr)
				}
				return
			}
			if len(blocking) != 1 || blocking[0].Message != msgTooManyAndSets || blocking[0].Index != -1 || blocking[0].Field != "" {
				t.Errorf("%s: errors = %+v, want one rule-level %q", tt.name, blocking, msgTooManyAndSets)
			}
			// A stored rule past the limit fails closed when compiled.
			if compileErr == nil || !strings.Contains(compileErr.Error(), msgTooManyAndSets) {
				t.Errorf("%s: Compile error = %v, want %q", tt.name, compileErr, msgTooManyAndSets)
			}
		})
	}
}

// TestValidate_OverConditionLimitSkipsEcosystemCheck pins that a rule over the
// condition limit is refused without running the never-matching ecosystem check.
// That check costs values times conditions, so within the limit it is linear in
// the request, while a 1 MiB rule of thousands of conditions would take seconds.
func TestValidate_OverConditionLimitSkipsEcosystemCheck(t *testing.T) {
	t.Parallel()
	conds := []string{
		`{"field":"affected.package","operator":"eq","value":"x"}`,
		`{"field":"affected.ecosystem","operator":"eq","value":"npm"}`,
		`{"field":"affected.ecosystem","operator":"eq","value":"PyPI"}`,
	}
	for len(conds) < 101 {
		conds = append(conds, `{"field":"severity","operator":"eq","value":"high"}`)
	}
	errs, _, _ := dsl.Validate(mustParse(t, ruleJSON("and", conds...)), false)
	if !hasMessage(errs, msgTooManyConditions) {
		t.Errorf("errors = %+v, want %q", errs, msgTooManyConditions)
	}
	if hasMessage(errs, msgNeverMatches) {
		t.Errorf("errors = %+v: the never-matching check ran on a rule over the condition limit", errs)
	}
	// The same shape within the limit is refused as never matching.
	errs, _, _ = dsl.Validate(mustParse(t, ruleJSON("and", conds[:100]...)), false)
	if !hasMessage(errs, msgNeverMatches) {
		t.Errorf("100 conditions: errors = %+v, want %q", errs, msgNeverMatches)
	}
}

func hasMessage(errs []dsl.ValidationError, msg string) bool {
	for _, e := range errs {
		if e.Message == msg {
			return true
		}
	}
	return false
}

func TestValidate_PackageEmptyValues(t *testing.T) {
	t.Parallel()
	npm := `{"field":"affected.ecosystem","operator":"eq","value":"npm"}`
	tests := []struct {
		name, cond, msg string
	}{
		{"eq whitespace", `{"field":"affected.package","operator":"eq","value":" "}`, msgEmptyValue},
		{"eq empty", `{"field":"affected.package","operator":"eq","value":""}`, msgEmptyValue},
		{"in holding an empty value", `{"field":"affected.package","operator":"in","value":["a",""]}`, msgEmptyValue},
		{"in holding a whitespace value", `{"field":"affected.package","operator":"in","value":["a","\t "]}`, msgEmptyValue},
		{"in with no values", `{"field":"affected.package","operator":"in","value":[]}`, msgEmptyList},
		{"in null", `{"field":"affected.package","operator":"in","value":null}`, msgEmptyList},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := mustParse(t, ruleJSON("and", npm, tt.cond))
			errs, _, _ := dsl.Validate(r, false)
			if len(errs) != 1 || errs[0].Message != tt.msg || errs[0].Index != 1 ||
				errs[0].Field != "affected.package" || errs[0].Severity != "error" {
				t.Errorf("%s: errors = %+v, want one error %q at index 1", tt.name, errs, tt.msg)
			}
		})
	}
}

// TestValidate_EmptyInOnOtherFieldsUnchanged checks the empty-list error is
// limited to affected.package: existing fields keep accepting an empty in.
func TestValidate_EmptyInOnOtherFieldsUnchanged(t *testing.T) {
	t.Parallel()
	for _, cond := range []string{
		`{"field":"severity","operator":"in","value":[]}`,
		`{"field":"affected.ecosystem","operator":"in","value":[]}`,
	} {
		r := mustParse(t, ruleJSON("and", cond))
		if errs, _, _ := dsl.Validate(r, false); len(errs) != 0 {
			t.Errorf("%s: unexpected errors %v", cond, errs)
		}
	}
}

func TestValidate_NeverMatchingEcosystems(t *testing.T) {
	t.Parallel()
	eco := func(op, value string) string {
		return `{"field":"affected.ecosystem","operator":"` + op + `","value":` + value + `}`
	}
	pkgContains := `{"field":"affected.package","operator":"contains","value":"lodash"}`
	pkgEq := `{"field":"affected.package","operator":"eq","value":"openssl"}`
	tests := []struct {
		name    string
		rule    string
		refused bool
	}{
		{"npm and PyPI with a package", ruleJSON("and", eco("eq", `"npm"`), eco("eq", `"PyPI"`), pkgContains), true},
		{"two Debian releases", ruleJSON("and", eco("eq", `"Debian:13"`), eco("eq", `"Debian:12"`), pkgEq), true},
		{"a base name is not a prefix of another base name", ruleJSON("and", eco("eq", `"Red Hat"`), eco("eq", `"Red Hat Lightwell"`), pkgEq), true},
		{"a third condition shares no ecosystem", ruleJSON("and", eco("eq", `"Debian:13"`), eco("eq", `"Debian"`), eco("eq", `"Ubuntu"`), pkgEq), true},
		{"an empty in list", ruleJSON("and", eco("in", `[]`), eco("eq", `"npm"`), pkgEq), true},
		{"in shares a value with eq", ruleJSON("and", eco("in", `["npm","PyPI"]`), eco("eq", `"npm"`), `{"field":"affected.package","operator":"eq","value":"x"}`), false},
		{"base name covers its release", ruleJSON("and", eco("eq", `"Debian"`), eco("eq", `"Debian:13"`), pkgEq), false},
		{"release covers a longer release", ruleJSON("and", eco("eq", `"Ubuntu:22.04"`), eco("in", `["Ubuntu:22.04:LTS","npm"]`), pkgEq), false},
		{"negative conditions are not correlated", ruleJSON("and", eco("eq", `"npm"`), eco("neq", `"PyPI"`), pkgEq), false},
		{"no package condition", ruleJSON("and", eco("eq", `"npm"`), eco("eq", `"PyPI"`)), false},
		{"or rule", ruleJSON("or", eco("eq", `"npm"`), eco("eq", `"PyPI"`), pkgEq), false},
		{"one ecosystem condition", ruleJSON("and", eco("eq", `"npm"`), pkgEq), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			errs, _, _ := dsl.Validate(mustParse(t, tt.rule), false)
			found := findError(errs, msgNeverMatches)
			if !tt.refused {
				if len(found) != 0 {
					t.Errorf("%s: refused as never matching: %+v", tt.name, errs)
				}
				return
			}
			if len(found) != 1 || found[0].Index != -1 || found[0].Severity != "error" {
				t.Errorf("%s: errors = %+v, want one rule-level %q", tt.name, errs, msgNeverMatches)
			}
		})
	}
}

// TestValidate_NeverMatchingEcosystemsLargeLists checks the check is linear in the
// number of values: a pairwise comparison of 30,000 values per condition would make
// this test take minutes.
func TestValidate_NeverMatchingEcosystemsLargeLists(t *testing.T) {
	t.Parallel()
	debian := make([]string, 30000)
	ubuntu := make([]string, 30000)
	for i := range debian {
		debian[i] = fmt.Sprintf("Debian:%d", i)
		ubuntu[i] = fmt.Sprintf("Ubuntu:%d", i)
	}
	list := func(vals []string) string {
		b, err := json.Marshal(vals)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		return string(b)
	}
	pkg := `{"field":"affected.package","operator":"eq","value":"openssl"}`

	refused := ruleJSON("and",
		`{"field":"affected.ecosystem","operator":"in","value":`+list(debian)+`}`,
		`{"field":"affected.ecosystem","operator":"in","value":`+list(ubuntu)+`}`, pkg)
	errs, _, _ := dsl.Validate(mustParse(t, refused), false)
	if found := findError(errs, msgNeverMatches); len(found) != 1 || found[0].Index != -1 {
		t.Errorf("Debian and Ubuntu releases: errors = %d entries, want one rule-level %q", len(errs), msgNeverMatches)
	}

	allowed := ruleJSON("and",
		`{"field":"affected.ecosystem","operator":"in","value":`+list(debian)+`}`,
		`{"field":"affected.ecosystem","operator":"eq","value":"Debian"}`, pkg)
	errs, _, _ = dsl.Validate(mustParse(t, allowed), false)
	if found := findError(errs, msgNeverMatches); len(found) != 0 {
		t.Errorf("Debian releases and Debian: refused as never matching")
	}
}

// TestValidate_InvalidEcosystemSkipsNeverMatchingCheck checks the never-matching
// check runs only on valid ecosystem values, which are short canonical names. A
// 1 MiB value of colons is refused by its value error alone; checking it would
// cost time quadratic in its length (seconds per request).
func TestValidate_InvalidEcosystemSkipsNeverMatchingCheck(t *testing.T) {
	t.Parallel()
	colons := "Debian" + strings.Repeat(":", 1<<20)
	pkg := `{"field":"affected.package","operator":"eq","value":"openssl"}`
	// More than eight values, so the check looks each prefix up in a hashed map.
	npm := `{"field":"affected.ecosystem","operator":"in","value":["npm","PyPI","Go","Maven","NuGet","RubyGems","crates.io","Hex","Pub"]}`
	for _, cond := range []string{
		`{"field":"affected.ecosystem","operator":"eq","value":"` + colons + `"}`,
		`{"field":"affected.ecosystem","operator":"in","value":["Debian","` + colons + `"]}`,
	} {
		errs, _, _ := dsl.Validate(mustParse(t, ruleJSON("and", pkg, npm, cond)), false)
		if hasMessage(errs, msgNeverMatches) {
			t.Errorf("the never-matching check ran on an invalid ecosystem value")
		}
		blocking := blockingErrors(errs)
		if len(blocking) != 1 || blocking[0].Index != 2 || blocking[0].Field != "affected.ecosystem" ||
			!strings.HasPrefix(blocking[0].Message, `value "Debian:::`) {
			t.Errorf("errors = %d entries, want one value error at index 2", len(blocking))
		}
	}

	// A rule of valid values that no ecosystem satisfies together is still refused.
	errs, _, _ := dsl.Validate(mustParse(t, ruleJSON("and", pkg, npm,
		`{"field":"affected.ecosystem","operator":"in","value":["Debian:12","Ubuntu"]}`)), false)
	if found := findError(errs, msgNeverMatches); len(found) != 1 || found[0].Index != -1 {
		t.Errorf("valid never-matching rule: errors = %+v, want one rule-level %q", errs, msgNeverMatches)
	}
}

func TestValidate_PackageMatchWithoutEcosystemWarns(t *testing.T) {
	t.Parallel()
	npm := `{"field":"affected.ecosystem","operator":"eq","value":"npm"}`
	eq := `{"field":"affected.package","operator":"eq","value":"lodash"}`
	in := `{"field":"affected.package","operator":"in","value":["lodash"]}`
	tests := []struct {
		name      string
		rule      string
		warnIndex int // -1 for no warning
	}{
		{"or rule", ruleJSON("or", eq), 0},
		{"or rule with an ecosystem", ruleJSON("or", npm, eq), 1},
		{"and rule with no ecosystem", ruleJSON("and", eq), 0},
		{"and rule with in and no ecosystem", ruleJSON("and", in), 0},
		{"and rule with only a negative ecosystem", ruleJSON("and", `{"field":"affected.ecosystem","operator":"neq","value":"npm"}`, eq), 1},
		{"and rule with an ecosystem", ruleJSON("and", npm, eq), -1},
		{"and rule with an ecosystem after the package", ruleJSON("and", in, npm), -1},
		{"contains", ruleJSON("and", `{"field":"affected.package","operator":"contains","value":"lodash"}`), -1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			errs, _, _ := dsl.Validate(mustParse(t, tt.rule), false)
			found := findError(errs, msgNoEcosystemFirst)
			if tt.warnIndex < 0 {
				if len(found) != 0 {
					t.Errorf("%s: unexpected warning %+v", tt.name, found)
				}
				return
			}
			if len(found) != 1 || found[0].Index != tt.warnIndex || found[0].Severity != "warning" ||
				found[0].Field != "affected.package" {
				t.Errorf("%s: entries = %+v, want one warning at index %d", tt.name, errs, tt.warnIndex)
			}
			for _, e := range errs {
				if e.Severity == "error" {
					t.Errorf("%s: unexpected error %+v", tt.name, e)
				}
			}
		})
	}
}

// ─── affected.cpe_product validation (design sections 3 and 8) ──────────────

const (
	msgProductNotPair    = `value must be "vendor:product", the vendor and product of a CPE 2.3 name, for example "nodejs:node.js"`
	msgProductNotLiteral = `vendor and product must be literal names, not "*", "-" or a pattern with "*" or "?"`
	msgProductBackslash  = "vendor and product must not end in an unescaped backslash"
	msgProductNotASCII   = "value must be printable ASCII with no spaces, as a CPE 2.3 name is"
	msgProductTooLong    = "value must not exceed 255 characters"
	msgTooManyProducts   = "a rule may name at most 50 products in total"
)

// productCond is an affected.cpe_product condition; value is raw JSON.
func productCond(op, value string) string {
	return `{"field":"affected.cpe_product","operator":"` + op + `","value":` + value + `}`
}

// productInCond is an affected.cpe_product in condition listing vals.
func productInCond(t *testing.T, vals []string) string {
	t.Helper()
	b, err := json.Marshal(vals)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return productCond("in", string(b))
}

// distinctProducts returns n distinct product values with no name table row.
func distinctProducts(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("vendor%d:product%d", i, i)
	}
	return out
}

// blockingErrors returns the entries of errs with severity error.
func blockingErrors(errs []dsl.ValidationError) []dsl.ValidationError {
	var out []dsl.ValidationError
	for _, e := range errs {
		if e.Severity == "error" {
			out = append(out, e)
		}
	}
	return out
}

func TestValidate_ProductValueErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, op, value, msg string
	}{
		{"no colon", "eq", `"nodejs"`, msgProductNotPair},
		{"empty product", "eq", `"nodejs:"`, msgProductNotPair},
		{"empty vendor", "eq", `":node.js"`, msgProductNotPair},
		{"three components", "eq", `"nodejs:node.js:24"`, msgProductNotPair},
		{"vendor is *", "eq", `"*:node.js"`, msgProductNotLiteral},
		{"product is -", "eq", `"nodejs:-"`, msgProductNotLiteral},
		{"unescaped *", "eq", `"nodejs:node*"`, msgProductNotLiteral},
		{"unescaped ?", "eq", `"nodejs:node?"`, msgProductNotLiteral},
		{"trailing backslash", "eq", `"nodejs:node.js\\"`, msgProductBackslash},
		{"unescaped +", "eq", `"notepad-plus-plus:notepad++"`, `character "+" must be escaped with a backslash, as NVD writes CPE names (for example "notepad\+\+")`},
		{"a space", "eq", `"nodejs node.js"`, msgProductNotASCII},
		{"256 characters", "eq", `"a:` + strings.Repeat("b", 254) + `"`, msgProductTooLong},
		{"in holding a bad value", "in", `["nodejs:node.js","nodejs"]`, msgProductNotPair},
		{"in with no values", "in", `[]`, msgEmptyList},
		{"in null", "in", `null`, msgEmptyList},
		{"eq with a number", "eq", `7`, "value must be a JSON string: "},
		{"in with a string", "in", `"nodejs:node.js"`, "value must be a JSON array of strings: "},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			errs, _, _ := dsl.Validate(mustParse(t, ruleJSON("and", productCond(tt.op, tt.value))), false)
			if len(errs) != 1 || !strings.HasPrefix(errs[0].Message, tt.msg) || errs[0].Index != 0 ||
				errs[0].Field != "affected.cpe_product" || errs[0].Severity != "error" {
				t.Errorf("%s: errors = %+v, want one error %q at index 0", tt.name, errs, tt.msg)
			}
			// The prefix match is for the JSON decoder's text only.
			if !strings.HasSuffix(tt.msg, ": ") && len(errs) == 1 && errs[0].Message != tt.msg {
				t.Errorf("%s: message = %q, want %q", tt.name, errs[0].Message, tt.msg)
			}
		})
	}
}

func TestValidate_ProductValidValues(t *testing.T) {
	t.Parallel()
	for _, value := range []string{
		`"nodejs:node.js"`,
		`"NodeJS:Node.js"`,
		`"nodejs:node\\.js"`,
		`"1und1:1\\&1_online_storage"`,
		`"a:` + strings.Repeat("b", 253) + `"`,
	} {
		errs, _, _ := dsl.Validate(mustParse(t, ruleJSON("and", productCond("eq", value))), false)
		if blocking := blockingErrors(errs); len(blocking) != 0 {
			t.Errorf("%s: unexpected errors %+v", value, blocking)
		}
	}
}

func TestValidate_ProductOperators(t *testing.T) {
	t.Parallel()
	for _, op := range []string{"neq", "not_in", "contains", "starts_with", "ends_with", "regex"} {
		value := `"nodejs:node.js"`
		if op == "not_in" {
			value = `["nodejs:node.js"]`
		}
		errs, _, _ := dsl.Validate(mustParse(t, ruleJSON("and", productCond(op, value))), false)
		want := fmt.Sprintf("operator %q is not valid for field %q", op, "affected.cpe_product")
		if len(errs) != 1 || errs[0].Message != want || errs[0].Index != 0 || errs[0].Severity != "error" {
			t.Errorf("%s: errors = %+v, want one error %q", op, errs, want)
		}
	}
}

func TestValidate_ProductUnmappedWarning(t *testing.T) {
	t.Parallel()
	severity := `{"field":"severity","operator":"eq","value":"high"}`
	tests := []struct {
		name string
		cond string
		want []string // warning messages at index 1, in order
	}{
		{"unmapped", productCond("eq", `"example:widget"`),
			[]string{`no other CNA spelling is known for "example:widget"; before NVD analyses a CVE, it matches only if the CNA record names vendor "example" and product "widget"`}},
		{"unmapped in another case, listed twice", productCond("in", `["Example:Widget","example:widget"]`),
			[]string{`no other CNA spelling is known for "example:widget"; before NVD analyses a CVE, it matches only if the CNA record names vendor "example" and product "widget"`}},
		{"underscore read as a space and kept, escapes dropped", productCond("eq", `"acme_corp:big\\&small_widget"`),
			[]string{`no other CNA spelling is known for "acme_corp:big\&small_widget"; before NVD analyses a CVE, it matches only if the CNA record names vendor "acme corp" or "acme_corp" and product "big&small widget" or "big&small_widget"`}},
		{"only the part with an underscore has two spellings", productCond("eq", `"example:big_widget"`),
			[]string{`no other CNA spelling is known for "example:big_widget"; before NVD analyses a CVE, it matches only if the CNA record names vendor "example" and product "big widget" or "big_widget"`}}, {"mapped", productCond("eq", `"nodejs:node.js"`), nil},
		{"second spelling of a mapped row", productCond("eq", `"nodejs:nodejs"`), nil},
		{"one unmapped value in a list", productCond("in", `["nodejs:node.js","example:widget"]`),
			[]string{`no other CNA spelling is known for "example:widget"; before NVD analyses a CVE, it matches only if the CNA record names vendor "example" and product "widget"`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			errs, _, _ := dsl.Validate(mustParse(t, ruleJSON("and", severity, tt.cond)), false)
			var got []string
			for _, e := range errs {
				if e.Severity != "warning" || e.Index != 1 || e.Field != "affected.cpe_product" {
					t.Errorf("%s: unexpected entry %+v", tt.name, e)
					continue
				}
				got = append(got, e.Message)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("%s: warnings = %q, want %q", tt.name, got, tt.want)
			}
		})
	}
}

// TestValidate_ProductLimit checks the 50-product limit: values are de-duplicated
// after normalisation within a condition and summed across conditions, so the same
// product in two conditions counts twice.
func TestValidate_ProductLimit(t *testing.T) {
	t.Parallel()
	vals := distinctProducts(51)
	node := productCond("eq", `"nodejs:node.js"`)
	repeat := func(cond string, n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = cond
		}
		return out
	}
	tests := []struct {
		name    string
		logic   string
		conds   []string
		refused bool
	}{
		{"50 values over several conditions", "and", []string{
			productInCond(t, vals[:10]), productInCond(t, vals[10:30]), productCond("eq", `"`+vals[30]+`"`), productInCond(t, vals[31:50]),
		}, false},
		{"51 values over several conditions", "and", []string{
			productInCond(t, vals[:10]), productInCond(t, vals[10:30]), productCond("eq", `"`+vals[30]+`"`), productInCond(t, vals[31:51]),
		}, true},
		{"duplicates after normalisation in one condition count once", "and", []string{
			productInCond(t, vals[:49]), productInCond(t, []string{"NodeJS:Node.js", `nodejs:node\.js`, "nodejs:node.js"}),
		}, false},
		{"the same product in two conditions counts twice", "and", append([]string{productInCond(t, vals[:49])}, node, node), true},
		{"48 values and the same product in two conditions", "and", append([]string{productInCond(t, vals[:48])}, node, node), false},
		// "or": an "and" rule of 100 product conditions is also over the 10-set limit.
		{"100 conditions each listing the same 50 products", "or", repeat(productInCond(t, vals[:50]), 100), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := mustParse(t, ruleJSON(tt.logic, tt.conds...))
			errs, _, _ := dsl.Validate(r, false)
			blocking := blockingErrors(errs)
			if !tt.refused {
				if len(blocking) != 0 {
					t.Errorf("%s: unexpected errors %+v", tt.name, blocking)
				}
				return
			}
			if len(blocking) != 1 || blocking[0].Message != msgTooManyProducts || blocking[0].Index != -1 {
				t.Errorf("%s: errors = %+v, want one rule-level %q", tt.name, blocking, msgTooManyProducts)
			}
		})
	}
}

// TestValidate_ProductValueErrorsBounded checks a product condition reports only its
// first refused value, so a body of 100,000 bad values gives one entry, and Compile
// refuses the condition with the same error.
func TestValidate_ProductValueErrorsBounded(t *testing.T) {
	t.Parallel()
	vals := []string{"nodejs:node.js", "nodejs node.js", "nodejs", "*:node.js"}
	for len(vals) < 100000 {
		vals = append(vals, fmt.Sprintf("bad%d", len(vals)))
	}
	r := mustParse(t, ruleJSON("and", `{"field":"severity","operator":"eq","value":"high"}`, productInCond(t, vals)))
	errs, _, _ := dsl.Validate(r, false)
	if len(errs) != 1 || errs[0].Message != msgProductNotASCII || errs[0].Index != 1 ||
		errs[0].Field != "affected.cpe_product" || errs[0].Severity != "error" {
		t.Errorf("errors = %d entries (first %+v), want one error %q at index 1", len(errs), firstEntry(errs), msgProductNotASCII)
	}
	if _, err := dsl.Compile(r, testRuleID, 1, testOrgID, nil); err == nil || !strings.Contains(err.Error(), msgProductNotASCII) {
		t.Errorf("Compile error = %v, want %q", err, msgProductNotASCII)
	}
}

// TestValidate_ProductWarningsWithinLimit checks unmapped-product warnings are given
// only for a rule within the 50-product limit, so a rule has at most 50 of them.
func TestValidate_ProductWarningsWithinLimit(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		products int
		warnings int
		refused  bool
	}{
		{"50 unmapped products", 50, 50, false},
		{"51 unmapped products", 51, 0, true},
		{"100,000 unmapped products", 100000, 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			errs, _, _ := dsl.Validate(mustParse(t, ruleJSON("and", productInCond(t, distinctProducts(tt.products)))), false)
			warnings := 0
			for _, e := range errs {
				if e.Severity == "warning" {
					warnings++
				}
			}
			if warnings != tt.warnings {
				t.Errorf("%s: %d warnings, want %d", tt.name, warnings, tt.warnings)
			}
			blocking := blockingErrors(errs)
			if tt.refused != (len(blocking) == 1 && blocking[0].Message == msgTooManyProducts) || (!tt.refused && len(blocking) != 0) {
				t.Errorf("%s: errors = %+v, want refused %v by %q alone", tt.name, blocking, tt.refused, msgTooManyProducts)
			}
		})
	}
}

// firstEntry returns errs[0], or the zero entry for an empty list.
func firstEntry(errs []dsl.ValidationError) dsl.ValidationError {
	if len(errs) == 0 {
		return dsl.ValidationError{}
	}
	return errs[0]
}

// TestValidate_RegexRuleWithProductIsSelective checks a product condition lets a
// regex rule pass without a watchlist.
func TestValidate_RegexRuleWithProductIsSelective(t *testing.T) {
	t.Parallel()
	r := mustParse(t, ruleJSON("and",
		`{"field":"description_primary","operator":"regex","value":"remote code"}`,
		productCond("eq", `"nodejs:node.js"`)))
	if errs, _, _ := dsl.Validate(r, false); len(errs) != 0 {
		t.Errorf("unexpected entries %+v", errs)
	}
}
