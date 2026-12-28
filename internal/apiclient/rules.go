// ABOUTME: Checks on the four alert rule answers (rule pages, validations, dry-runs and their look-back blocks), the
// ABOUTME: raw-body validate and unsaved dry-run entry points, and each listed rule's conditions as the server sent them.
package apiclient

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/scarson/cvert-ops/internal/apiclient/gen"
)

// Bounds of a dry-run answer, as internal/alert/evaluator.go and lookback.go produce it.
const (
	// dryRunCandidateCap is the evaluator's candidateCap: a query that finds more candidates
	// stops and reports candidateCap+1 of them, with nothing matched.
	dryRunCandidateCap = 5000
	// dryRunSampleLimit is the most sample CVE IDs either list holds.
	dryRunSampleLimit = 10
	// lookbackMaxWeeks is the most ISO weeks a 365-day window spans.
	lookbackMaxWeeks = 54
	// minLookbackDays and maxLookbackDays bound the look-back the server accepts.
	minLookbackDays = 1
	maxLookbackDays = 365
)

// alertRuleListRules are the members of a rule page, as openapi.json declares them.
var alertRuleListRules = map[string]objectRule{
	"": {schema: "SpecListAlertRulesOutputBody", required: []string{"items"}, optional: []string{"$schema", "next_cursor"}},
	"items[]": {schema: "AlertRuleEntry",
		required: []string{"id", "name", "logic", "conditions", "watchlist_ids", "has_epss_condition", "is_epss_only", "status", "created_at", "updated_at"},
		optional: []string{"$schema"}},
}

// validateRuleRules are the members of a validation.
var validateRuleRules = map[string]objectRule{
	"": {schema: "ValidateRuleResponse", required: []string{"valid", "errors", "warnings", "is_epss_only", "has_epss_condition"},
		optional: []string{"$schema"}},
	"errors[]":   {schema: "DslErrorEntry", required: []string{"index", "field", "message", "severity"}},
	"warnings[]": {schema: "DslErrorEntry", required: []string{"index", "field", "message", "severity"}},
}

// dryRunRules are the members of a dry-run and its look-back block.
var dryRunRules = map[string]objectRule{
	"": {schema: "DryRunResponse", required: []string{"match_count", "candidates_evaluated", "partial", "sample_cves"},
		optional: []string{"$schema", "lookback"}},
	"lookback": {schema: "DryRunLookback", required: []string{"days", "since", "basis", "partial"},
		optional: []string{"by_severity", "in_cisa_kev", "per_week", "samples", "total"}},
	"lookback.by_severity": {schema: "DryRunSeverityCounts", required: []string{"critical", "high", "medium", "low", "none", "unknown"}},
	"lookback.per_week[]":  {schema: "DryRunWeekCount", required: []string{"week_start", "count"}},
}

// lookbackCounts are the members of a complete look-back block, all absent from a partial one.
var lookbackCounts = []string{"total", "by_severity", "in_cisa_kev", "per_week", "samples"}

// alertRuleListAnswer checks a rule page. Every entry's conditions must be a JSON array.
// The column holding them is unconstrained JSONB, so a malformed rule stored long ago can
// make its page unreadable here: refusing it is a deliberate contract of this client, since
// a rule whose conditions are not a list cannot be shown as a definition.
var alertRuleListAnswer = answerCheck[gen.SpecListAlertRulesOutputBody]{
	shape: shapeCheck{rules: alertRuleListRules, noNullEntries: map[string]bool{"items[].watchlist_ids": true}},
	check: func(_ *gen.SpecListAlertRulesOutputBody, body []byte) error {
		conditions, err := ListedConditions(body)
		if err != nil {
			return err
		}
		for i, c := range conditions {
			if t := bytes.TrimSpace(c); len(t) == 0 || t[0] != '[' {
				return fmt.Errorf("items[%d].conditions is not an array", i)
			}
		}
		return nil
	},
}

// validationAnswer checks a validation: it is valid exactly when it lists no error, and no
// diagnostic marked error is among its warnings. An unfamiliar severity is kept and
// reported as an unknown value; a structural diagnostic has index -1 and an empty field.
var validationAnswer = answerCheck[gen.ValidateRuleResponse]{
	shape: shapeCheck{rules: validateRuleRules},
	check: func(v *gen.ValidateRuleResponse, _ []byte) error {
		if v.Valid != (len(v.Errors) == 0) {
			return fmt.Errorf("valid is %v with %d errors", v.Valid, len(v.Errors))
		}
		for i, w := range v.Warnings {
			if w.Severity == gen.DslErrorEntrySeverityError {
				return fmt.Errorf("warnings[%d] is marked error", i)
			}
		}
		return nil
	},
}

// dryRunAnswer checks a dry-run whose request asked for a look-back of *want days, or for
// none when want is nil. known is false when the request's look-back could not be read,
// and then no answer is accepted: its look-back block could not be checked.
func dryRunAnswer(want *int64, known bool) answerCheck[gen.DryRunResponse] {
	shape := shapeCheck{rules: dryRunRules, noNullEntries: map[string]bool{"sample_cves": true, "lookback.samples": true}}
	if known && want == nil {
		shape.absent = map[string][]string{"": {"lookback"}}
	}
	return answerCheck[gen.DryRunResponse]{shape: shape, check: func(v *gen.DryRunResponse, body []byte) error {
		if !known {
			return errors.New("the request's lookback_days could not be read, so the answer's look-back cannot be checked")
		}
		if err := checkCorpusCounts(v); err != nil {
			return err
		}
		if want == nil {
			return nil
		}
		return checkLookback(v, *want, body)
	}}
}

// checkCorpusCounts checks the whole-corpus part of a dry-run. The evaluator stops a query
// that finds more than dryRunCandidateCap candidates and reports exactly one more than the
// cap, with no match and no sample; a complete query read at most the cap. A partial answer
// called complete would read as "this rule matches nothing".
func checkCorpusCounts(v *gen.DryRunResponse) error {
	samples := int64(len(v.SampleCves))
	switch {
	case v.MatchCount < 0 || v.CandidatesEvaluated < 0:
		return fmt.Errorf("a count is negative: match_count %d, candidates_evaluated %d", v.MatchCount, v.CandidatesEvaluated)
	case samples > dryRunSampleLimit:
		return fmt.Errorf("sample_cves has %d entries, more than %d", samples, dryRunSampleLimit)
	case v.MatchCount > v.CandidatesEvaluated:
		return fmt.Errorf("match_count %d is more than candidates_evaluated %d", v.MatchCount, v.CandidatesEvaluated)
	case v.Partial && (v.CandidatesEvaluated != dryRunCandidateCap+1 || v.MatchCount != 0 || samples != 0):
		return fmt.Errorf("a partial answer has candidates_evaluated %d, match_count %d and %d samples, not %d, 0 and none",
			v.CandidatesEvaluated, v.MatchCount, samples, dryRunCandidateCap+1)
	case !v.Partial && v.CandidatesEvaluated > dryRunCandidateCap:
		return fmt.Errorf("a complete answer has candidates_evaluated %d, more than %d", v.CandidatesEvaluated, dryRunCandidateCap)
	case !v.Partial && samples != min(v.MatchCount, dryRunSampleLimit):
		return fmt.Errorf("a complete answer has %d samples for match_count %d", samples, v.MatchCount)
	}
	return nil
}

// checkLookback checks the look-back block of a dry-run that asked for days. A complete
// block has every count member, and a partial one none, null included. Both queries share
// one snapshot, and the look-back adds date predicates to the whole-corpus query, so a
// complete whole-corpus answer never comes with a partial look-back, and never counts
// fewer matches than a complete look-back's total.
func checkLookback(v *gen.DryRunResponse, days int64, body []byte) error {
	lb := v.Lookback
	if lb == nil {
		return errors.New("lookback is missing, and the request asked for one")
	}
	if lb.Days != days {
		return fmt.Errorf("lookback.days is %d, not the %d asked for", lb.Days, days)
	}
	if lb.Partial {
		var raw struct {
			Lookback map[string]json.RawMessage `json:"lookback"`
		}
		if err := json.Unmarshal(body, &raw); err != nil {
			return err
		}
		for _, name := range lookbackCounts {
			if _, present := raw.Lookback[name]; present {
				return fmt.Errorf("a partial lookback has %s", name)
			}
		}
		if !v.Partial {
			return errors.New("a complete whole-corpus answer comes with a partial lookback")
		}
		return nil
	}
	if lb.Total == nil || lb.BySeverity == nil || lb.InCisaKev == nil || lb.PerWeek == nil || lb.Samples == nil {
		return errors.New("a complete lookback lacks one of total, by_severity, in_cisa_kev, per_week and samples")
	}
	total := *lb.Total
	if total < 0 || total > dryRunCandidateCap {
		return fmt.Errorf("lookback.total %d is not between 0 and %d", total, dryRunCandidateCap)
	}
	sev := lb.BySeverity
	if err := checkBreakdown("lookback.by_severity", total, []int64{sev.Critical, sev.High, sev.Medium, sev.Low, sev.None, sev.Unknown}); err != nil {
		return err
	}
	weeks, samples := len(*lb.PerWeek), int64(len(*lb.Samples))
	if weeks < 1 || weeks > lookbackMaxWeeks {
		return fmt.Errorf("lookback.per_week has %d weeks, not 1 to %d", weeks, lookbackMaxWeeks)
	}
	weekCounts := make([]int64, weeks)
	for i, w := range *lb.PerWeek {
		weekCounts[i] = w.Count
	}
	if err := checkBreakdown("lookback.per_week", total, weekCounts); err != nil {
		return err
	}
	switch {
	case *lb.InCisaKev < 0 || *lb.InCisaKev > total:
		return fmt.Errorf("lookback.in_cisa_kev %d is not between 0 and total %d", *lb.InCisaKev, total)
	case samples != min(total, dryRunSampleLimit):
		return fmt.Errorf("lookback has %d samples for total %d", samples, total)
	case !v.Partial && v.MatchCount < total:
		return fmt.Errorf("match_count %d is less than lookback.total %d", v.MatchCount, total)
	}
	return nil
}

// checkBreakdown checks that counts, a breakdown of a look-back's total (already checked to
// be between 0 and the cap), sum to it. Each count is checked against what remains of the
// total before it is added, so no sum can overflow.
func checkBreakdown(name string, total int64, counts []int64) error {
	remaining := total
	for _, n := range counts {
		if n < 0 || n > remaining {
			return fmt.Errorf("a %s count of %d is negative or more than the %d left of total %d", name, n, remaining, total)
		}
		remaining -= n
	}
	if remaining != 0 {
		return fmt.Errorf("%s sums to %d, not total %d", name, total-remaining, total)
	}
	return nil
}

// ValidateAlertRuleBody validates the rule in body, which is sent unchanged: a file's own
// bytes, unknown members and all, for the server to judge. Its answer is held to the
// checks ValidateAlertRule's is.
func (c *Client) ValidateAlertRuleBody(exec *Execution, orgID openapi_types.UUID, body []byte) (*Result[gen.ValidateRuleResponse], error) {
	return runChecked(c, exec, OpValidateAlertRule, 0, func(ctx context.Context, gc *gen.Client, ed ...gen.RequestEditorFn) (*http.Response, error) {
		return gc.ValidateAlertRuleWithBody(ctx, orgID, jsonContentType, bytes.NewReader(body), ed...)
	}, validationAnswer)
}

// DryRunUnsavedAlertRuleBody evaluates the unsaved rule in body, which is sent unchanged,
// never rewritten. The look-back its answer must carry is derived from body itself, so no
// separate value can disagree with what was sent:
//   - no lookback_days member, or null: no look-back is expected, and an answer with a
//     look-back block is a *DecodeError;
//   - a JSON number that is exactly an integer from 1 to 365, in any legal spelling (30,
//     30.0, 3e1, 300e-1), decided exactly on the literal and never through a float: that
//     many days are expected;
//   - anything else (a fraction such as 30.000000000000000000001, a value out of range
//     such as 1e400 or 0, a string, an object), or a body that is not strict JSON: the body
//     is sent anyway, for the server to refuse (400 for a non-integer, 422 out of range),
//     and its problem is returned as received; a 2xx answer to it is a *DecodeError.
func (c *Client) DryRunUnsavedAlertRuleBody(exec *Execution, orgID openapi_types.UUID, body []byte) (*Result[gen.DryRunResponse], error) {
	want, known := requestedLookback(body)
	return runChecked(c, exec, OpDryRunUnsavedAlertRule, 0, func(ctx context.Context, gc *gen.Client, ed ...gen.RequestEditorFn) (*http.Response, error) {
		return gc.DryRunUnsavedAlertRuleWithBody(ctx, orgID, jsonContentType, bytes.NewReader(body), ed...)
	}, dryRunAnswer(want, known))
}

// jsonNumber splits a JSON number into its sign, integer digits, fraction digits and
// exponent.
var jsonNumber = regexp.MustCompile(`^(-?)([0-9]+)(?:\.([0-9]+))?(?:[eE]([+-]?[0-9]+))?$`)

// requestedLookback reads the look-back an unsaved dry-run body asks for, as the server
// reads it: an absent or null lookback_days asks for none, and a number that is exactly an
// integer from minLookbackDays to maxLookbackDays, in any JSON spelling (30, 30.0, 3e1,
// 300e-1, 3e+000001), asks for that many days. known is false when the body is not strict
// JSON (a repeated member included), or lookback_days is any other value: zero in any
// spelling, a fraction, a number out of range, a string or an object.
func requestedLookback(body []byte) (days *int64, known bool) {
	if !jsontext.Value(body).IsValid() {
		return nil, false
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(body, &members); err != nil {
		return nil, false
	}
	raw, present := members["lookback_days"]
	text := string(bytes.TrimSpace(raw))
	if !present || text == "null" {
		return nil, true
	}
	n, ok := integralDays(text)
	if !ok {
		return nil, false
	}
	return &n, true
}

// integralDays reads a JSON number literal exactly, as decimal digits and an exponent, never
// through a float, and returns its value when that is an integer from minLookbackDays to
// maxLookbackDays. The arithmetic is the server's (integralValue in internal/api): the value
// is the significant digits, trailing zeros removed, times ten to a scale, and the work is
// linear in the literal's length whatever its exponent.
func integralDays(text string) (int64, bool) {
	m := jsonNumber.FindStringSubmatch(text)
	if m == nil {
		return 0, false
	}
	digits := strings.TrimLeft(m[2]+m[3], "0")
	significant := strings.TrimRight(digits, "0")
	// Zero in any spelling and a negative number are not a number of days.
	if significant == "" || m[1] == "-" {
		return 0, false
	}
	// significant ends in a nonzero digit, so the value is an integer exactly when scale is not
	// negative. exponentValue saturates, and the lengths are bounded by the literal's, so
	// scale cannot overflow.
	scale := exponentValue(m[4]) - int64(len(m[3])) + int64(len(digits)-len(significant))
	// A fraction, or more than three digits in all (over maxLookbackDays), is refused before
	// any zero is written.
	if scale < 0 || scale > 3-int64(len(significant)) {
		return 0, false
	}
	n, err := strconv.ParseInt(significant+strings.Repeat("0", int(scale)), 10, 64)
	if err != nil || n < minLookbackDays || n > maxLookbackDays {
		return 0, false
	}
	return n, true
}

// maxLookbackExponent bounds the exponents integralDays works with. It is far beyond the
// length of any literal, so a larger exponent leaves the value out of range, or a fraction,
// exactly as maxLookbackExponent does.
const maxLookbackExponent = 1 << 40

// exponentValue reads the exponent of a JSON number, its digits with an optional sign,
// saturating at plus or minus maxLookbackExponent. An empty exponent is 0.
func exponentValue(exp string) int64 {
	neg := strings.HasPrefix(exp, "-")
	exp = strings.TrimLeft(strings.TrimLeft(exp, "+-"), "0")
	// An exponent with fewer digits than maxLookbackExponent is smaller than it.
	var n int64 = maxLookbackExponent
	if len(exp) < len(strconv.FormatInt(maxLookbackExponent, 10)) {
		n = 0
		for _, c := range exp {
			n = n*10 + int64(c-'0')
		}
	}
	if neg {
		return -n
	}
	return n
}

// ListedConditions returns each rule's conditions from an accepted rule page (a
// Result's Raw), in page order, as the server sent them: a large integer in a condition
// keeps every digit, which a decoded value would round.
func ListedConditions(page []byte) ([]json.RawMessage, error) {
	var p struct {
		Items []struct {
			Conditions json.RawMessage `json:"conditions"`
		} `json:"items"`
	}
	if err := json.Unmarshal(page, &p); err != nil {
		return nil, err
	}
	out := make([]json.RawMessage, len(p.Items))
	for i, item := range p.Items {
		out[i] = item.Conditions
	}
	return out, nil
}
