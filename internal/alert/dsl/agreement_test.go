// ABOUTME: Checks that Validate and Compile give the same answer for generated rules, and that neither panics.
// ABOUTME: The refusals that only Validate makes are listed, so that another one is not added by accident.
package dsl_test

import (
	"encoding/json"
	"math/rand/v2"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/alert/dsl"
)

// onlyValidateRefuses are the messages for values and rules that Compile reads as they are:
// the condition has one plain reading, or the refusal is about cost. Every other refusal is
// one of both.
var onlyValidateRefuses = []*regexp.Regexp{
	regexp.MustCompile(`(?s)^value ".*"(\.\.\.)? is not valid for "(severity|affected\.ecosystem)"; valid: `),
	regexp.MustCompile(`^and \d+ more values? (is|are) not valid for `),
	regexp.MustCompile(`(?s)^value ".*"(\.\.\.)? must not start or end with white space$`),
	regexp.MustCompile(`^value must not be empty$`),
	regexp.MustCompile(`^FTS query must not be empty$`),
	regexp.MustCompile(`^a regex rule needs a condition that narrows `),
	regexp.MustCompile(`^value(\[\d+\])? must not exceed \d+ characters$`),
	regexp.MustCompile(`^value must list at most \d+ items$`),
	regexp.MustCompile(`^a rule may name at most 1000 ecosystems in total$`),
	regexp.MustCompile(`^a rule may hold at most 10 text search conditions: `),
	regexp.MustCompile(`^every ecosystem condition must hold on the same package row, `),
}

// generatedValues are condition values that a query's JSON can hold, sound and not, and a value
// that is missing.
var generatedValues = []string{
	``, `null`, ` null `, `[]`, `[ ]`, `[null]`, `["high",null]`, `[[]]`, `[["high"]]`, `[{}]`, `{}`, `{"a":[1]}`, `[1]`, `[1e400]`,
	`5`, `-0`, `1e308`, `1e400`, `-1e400`, `1e-400`, `123456789012345678901234567890`, `true`, `false`,
	`""`, `" "`, `[""]`, `"high"`, `["high"]`, `["high","high"]`, `"high "`, `["high\u00a0"]`, `"\u200bhigh"`, `"HIGH"`, `"\u0000"`, `["a\u0000"]`,
	`"npm"`, `["npm"]`, `["npm","PyPI"]`, `"Debian:13"`, `"npm:"`, `"lodash"`, `["lodash",""]`, `"nodejs:node.js"`, `["nodejs:node.js"]`, `"a:b:c"`,
	`"2024-01-01T00:00:00Z"`, `"0000-01-01T00:00:00Z"`, `"9999-12-31T23:59:59-23:59"`, `"2024-01-01"`, `"%_\\"`,
	`"heap.*"`, `"heap["`, `"x{1001}"`, `"` + strings.Repeat("a", 257) + `"`, `"` + strings.Repeat("(", 256) + `"`, `"CVE-2024-3094"`, `["CWE-79"]`,
	`"` + strings.Repeat("a", 1001) + `"`, `["` + strings.Repeat("a", 256) + `"]`, `[` + strings.Repeat(`"npm",`, 600) + `"npm"]`, `[` + strings.Repeat(`"npm",`, 1000) + `"npm"]`,
}

// checkAgreement validates and compiles rule, with and without a watchlist.
func checkAgreement(t *testing.T, rule dsl.Rule) {
	t.Helper()
	for _, watchlists := range [][]uuid.UUID{nil, {testRuleID}} {
		errs, _, _ := dsl.Validate(rule, len(watchlists) > 0)
		refusals := blockingErrors(errs)
		compiled, err := dsl.Compile(rule, testRuleID, 1, testOrgID, watchlists)
		if err != nil {
			if len(refusals) == 0 {
				t.Errorf("%+v, %d watchlists: Validate accepts, Compile refuses: %v", rule, len(watchlists), err)
			}
			continue
		}
		if _, _, err := compiled.Where(nil).ToSql(); err != nil {
			t.Errorf("%+v: ToSql: %v", rule, err)
		}
		for _, refusal := range refusals {
			if !slices.ContainsFunc(onlyValidateRefuses, func(only *regexp.Regexp) bool { return only.MatchString(refusal.Message) }) {
				t.Errorf("%+v, %d watchlists: Compile accepts, Validate refuses: %+v", rule, len(watchlists), refusal)
			}
		}
	}
}

func TestValidateAndCompileAgree(t *testing.T) {
	t.Parallel()
	fields := dsl.ExportFieldDescriptions()
	for _, field := range fields {
		for _, op := range field.ValidOps {
			for _, value := range generatedValues {
				for _, logic := range []dsl.Logic{dsl.LogicAnd, dsl.LogicOr} {
					checkAgreement(t, dsl.Rule{Logic: logic, Conditions: []dsl.Condition{{Field: field.Name, Op: op, Value: json.RawMessage(value)}}})
				}
			}
		}
	}

	// Rules of several conditions, with some operators that the field does not take.
	const seed = 612
	r := rand.New(rand.NewPCG(seed, seed)) //nolint:gosec // G404: repeatable test input, not a secret
	for range 20000 {
		rule := dsl.Rule{Logic: []dsl.Logic{dsl.LogicAnd, dsl.LogicOr}[r.IntN(2)]}
		for range 2 + r.IntN(3) {
			field, other := fields[r.IntN(len(fields))], fields[r.IntN(len(fields))]
			ops := field.ValidOps
			if r.IntN(20) == 0 {
				ops = append([]string{"", "EQ"}, other.ValidOps...)
			}
			rule.Conditions = append(rule.Conditions, dsl.Condition{
				Field: field.Name, Op: ops[r.IntN(len(ops))], Value: json.RawMessage(generatedValues[r.IntN(len(generatedValues))]),
			})
		}
		checkAgreement(t, rule)
	}
}

// FuzzParseValidateCompile gives any text to the parsers. The shared refused queries are its seeds.
func FuzzParseValidateCompile(f *testing.F) {
	for _, q := range loadRefusedQueries(f) {
		f.Add([]byte(q.raw))
	}
	f.Add([]byte(`{"logic":"or","conditions":[{"field":"affected.package","operator":"in","value":["a","b"]},{"field":"fts_query","operator":"matches","value":"heap"}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		rule, err := dsl.Parse(data)
		if err != nil {
			if dsl.LocateParseError(err).Message == "the query is not valid" {
				t.Errorf("%q: no words for %v", data, err)
			}
			return
		}
		checkAgreement(t, rule)
	})
}
