// ABOUTME: Tests of the checks on the four alert rule answers: the members each must carry, validity agreeing with its
// ABOUTME: errors, dry-run counts and look-back blocks that cannot contradict each other, and the raw-body entry points.
package apiclient_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/scarson/cvert-ops/internal/apiclient"
)

// listedRule is a rule page entry with the given members replaced; members maps a name to
// its JSON value, and the value "-" removes the member.
func listedRule(members map[string]string) string {
	entry := map[string]string{
		"id": `"2b3c4d5e-6f7a-4b8c-9d0e-1f2a3b4c5d6e"`, "name": `"r"`, "logic": `"and"`,
		"conditions":    `[{"field":"cve_id","operator":"eq","value":9007199254740993}]`,
		"watchlist_ids": `[]`, "has_epss_condition": `false`, "is_epss_only": `false`, "status": `"active"`,
		"created_at": `"2026-12-01T00:00:00Z"`, "updated_at": `"2026-12-01T00:00:00Z"`,
	}
	for k, v := range members {
		if v == "-" {
			delete(entry, k)
			continue
		}
		entry[k] = v
	}
	var parts []string
	for _, k := range []string{"id", "name", "logic", "conditions", "watchlist_ids", "has_epss_condition", "is_epss_only", "status", "created_at", "updated_at"} {
		if v, ok := entry[k]; ok {
			parts = append(parts, fmt.Sprintf("%q:%s", k, v))
		}
	}
	return "{" + strings.Join(parts, ",") + "}"
}

// weeks returns n per_week buckets whose counts are counts, padded with zeros.
func weeks(n int, counts ...int) string {
	var parts []string
	for i := range n {
		c := 0
		if i < len(counts) {
			c = counts[i]
		}
		parts = append(parts, fmt.Sprintf(`{"week_start":"2026-11-%02d","count":%d}`, 1+i%28, c))
	}
	return "[" + strings.Join(parts, ",") + "]"
}

// samples returns n sample CVE IDs as a JSON array.
func samples(n int) string {
	var parts []string
	for i := range n {
		parts = append(parts, fmt.Sprintf(`"CVE-2026-%04d"`, i+1))
	}
	return "[" + strings.Join(parts, ",") + "]"
}

// completeLookback is a complete look-back block of days days with total matches, all of
// them critical, none in CISA KEV, in the first of buckets weeks.
func completeLookback(days, total, buckets int) string {
	return fmt.Sprintf(`{"days":%d,"since":"2026-11-01T00:00:00Z","basis":"current_data_published_in_window","partial":false,"total":%d,`+
		`"by_severity":{"critical":%d,"high":0,"medium":0,"low":0,"none":0,"unknown":0},"in_cisa_kev":0,"per_week":%s,"samples":%s}`,
		days, total, total, weeks(buckets, total), samples(min(total, 10)))
}

// partialLookback is a partial look-back block of days days.
const partialLookbackFmt = `{"days":%d,"since":"2026-11-01T00:00:00Z","basis":"current_data_published_in_window","partial":true}`

// dryRun is a dry-run answer with the given counts and, when lookback is not empty, that block.
func dryRun(matches, candidates int, partial bool, sampleCount int, lookback string) string {
	body := fmt.Sprintf(`{"match_count":%d,"candidates_evaluated":%d,"partial":%v,"sample_cves":%s`, matches, candidates, partial, samples(sampleCount))
	if lookback != "" {
		body += `,"lookback":` + lookback
	}
	return body + "}"
}

func TestRuleResponseShapes(t *testing.T) {
	rule := apiclient.Rule{Logic: "and", Conditions: json.RawMessage(`[{"field":"cve_id","operator":"eq","value":"CVE-2021-44228"}]`)}
	list := func(c *apiclient.Client) error { _, err := c.ListAlertRules(exec(t), orgID, nil); return err }
	validate := func(c *apiclient.Client) error { _, err := c.ValidateAlertRule(exec(t), orgID, rule); return err }
	unsaved := func(days *int64) func(c *apiclient.Client) error {
		return func(c *apiclient.Client) error {
			_, err := c.DryRunUnsavedAlertRule(exec(t), orgID, rule, days)
			return err
		}
	}
	saved := func(days *int64) func(c *apiclient.Client) error {
		return func(c *apiclient.Client) error { _, err := c.DryRunAlertRule(exec(t), orgID, ruleID, days); return err }
	}
	rawDryRun := func(body string) func(c *apiclient.Client) error {
		return func(c *apiclient.Client) error {
			_, err := c.DryRunUnsavedAlertRuleBody(exec(t), orgID, []byte(body))
			return err
		}
	}
	page := func(entries ...string) string {
		return `{"items":[` + strings.Join(entries, ",") + `],"next_cursor":"c"}`
	}
	diag := func(severity string) string {
		return fmt.Sprintf(`{"index":-1,"field":"","message":"m","severity":%q}`, severity)
	}
	validation := func(valid bool, errs, warns string) string {
		return fmt.Sprintf(`{"valid":%v,"errors":[%s],"warnings":[%s],"is_epss_only":false,"has_epss_condition":false}`, valid, errs, warns)
	}
	ruleBody := `{"logic":"and","conditions":[{"field":"cve_id","operator":"eq","value":"CVE-2021-44228"}],"watchlist_ids":[]`
	thirty := ptr(int64(30))

	cases := []struct {
		name     string
		call     func(c *apiclient.Client) error
		body     string
		accepted bool
	}{
		// list
		{"a rule page", list, page(listedRule(nil)), true},
		{"an empty rule page", list, `{"items":[]}`, true},
		{"an empty object for a page", list, `{}`, false},
		{"a rule without conditions", list, page(listedRule(map[string]string{"conditions": "-"})), false},
		{"a rule with null conditions", list, page(listedRule(map[string]string{"conditions": "null"})), false},
		{"a rule whose conditions are an object", list, page(listedRule(map[string]string{"conditions": `{"field":"cve_id"}`})), false},
		{"a rule without watchlist_ids", list, page(listedRule(map[string]string{"watchlist_ids": "-"})), false},
		{"a rule with null watchlist_ids", list, page(listedRule(map[string]string{"watchlist_ids": "null"})), false},
		{"a rule with a null watchlist ID", list, page(listedRule(map[string]string{"watchlist_ids": `[null]`})), false},
		{"a rule without created_at", list, page(listedRule(map[string]string{"created_at": "-"})), false},
		{"a rule without is_epss_only", list, page(listedRule(map[string]string{"is_epss_only": "-"})), false},
		{"a rule of an unknown status", list, page(listedRule(map[string]string{"status": `"archived"`})), true},

		// validate
		{"a valid rule", validate, validation(true, "", ""), true},
		{"a valid rule with a warning", validate, validation(true, "", diag("warning")), true},
		{"an invalid rule", validate, validation(false, diag("error"), ""), true},
		{"an empty object for a validation", validate, `{}`, false},
		{"a validation without is_epss_only", validate, `{"valid":true,"errors":[],"warnings":[],"has_epss_condition":false}`, false},
		{"valid beside an error", validate, validation(true, diag("error"), ""), false},
		{"invalid with no error", validate, validation(false, "", diag("warning")), false},
		{"an error among the warnings", validate, validation(true, "", diag("error")), false},
		{"an unfamiliar severity", validate, validation(false, diag("fatal"), ""), true},
		{"a diagnostic without a message", validate, validation(false, `{"index":0,"field":"x","severity":"error"}`, ""), false},
		{"a null diagnostic", validate, validation(false, "null", ""), false},

		// dry-run, whole corpus
		{"a complete dry-run", unsaved(nil), dryRun(2, 10, false, 2, ""), true},
		{"a complete dry-run with no match", unsaved(nil), dryRun(0, 10, false, 0, ""), true},
		{"a capped dry-run", unsaved(nil), dryRun(0, 5001, true, 0, ""), true},
		{"an empty object for a dry-run", unsaved(nil), `{}`, false},
		{"a dry-run without partial", unsaved(nil), `{"match_count":0,"candidates_evaluated":0,"sample_cves":[]}`, false},
		{"a capped count called complete", unsaved(nil), dryRun(0, 5001, false, 0, ""), false},
		{"a complete dry-run over the cap", unsaved(nil), dryRun(1, 5001, false, 1, ""), false},
		{"a partial dry-run under the cap", unsaved(nil), dryRun(0, 4000, true, 0, ""), false},
		{"a partial dry-run with a match", unsaved(nil), dryRun(1, 5001, true, 1, ""), false},
		{"more matches than candidates", unsaved(nil), dryRun(11, 10, false, 10, ""), false},
		{"eleven samples", unsaved(nil), dryRun(11, 20, false, 11, ""), false},
		{"fewer samples than matches allow", unsaved(nil), dryRun(5, 20, false, 2, ""), false},
		{"more samples than matches", unsaved(nil), dryRun(1, 20, false, 2, ""), false},
		{"a negative count", unsaved(nil), dryRun(-1, 20, false, 0, ""), false},
		{"a null sample", unsaved(nil), `{"match_count":1,"candidates_evaluated":1,"partial":false,"sample_cves":[null]}`, false},
		{"a look-back not asked for", unsaved(nil), dryRun(2, 10, false, 2, completeLookback(30, 2, 5)), false},
		{"a null look-back not asked for", saved(nil), dryRun(2, 10, false, 2, "null"), false},
		{"a saved dry-run with no look-back", saved(nil), dryRun(2, 10, false, 2, ""), true},

		// dry-run, look-back
		{"a complete look-back", unsaved(thirty), dryRun(2, 10, false, 2, completeLookback(30, 2, 5)), true},
		{"a saved complete look-back", saved(thirty), dryRun(2, 10, false, 2, completeLookback(30, 2, 5)), true},
		{"a look-back asked for and missing", unsaved(thirty), dryRun(2, 10, false, 2, ""), false},
		{"a look-back asked for and null", saved(thirty), dryRun(2, 10, false, 2, "null"), false},
		{"another number of days", unsaved(thirty), dryRun(2, 10, false, 2, completeLookback(7, 2, 5)), false},
		{"a complete look-back beside a partial corpus answer", unsaved(thirty), dryRun(0, 5001, true, 0, completeLookback(30, 3, 5)), true},
		{"a partial look-back beside a partial corpus answer", unsaved(thirty), dryRun(0, 5001, true, 0, fmt.Sprintf(partialLookbackFmt, 30)), true},
		{"a partial look-back beside a complete corpus answer", unsaved(thirty), dryRun(2, 10, false, 2, fmt.Sprintf(partialLookbackFmt, 30)), false},
		{"a partial look-back with a total", unsaved(thirty), dryRun(0, 5001, true, 0,
			`{"days":30,"since":"2026-11-01T00:00:00Z","basis":"current_data_published_in_window","partial":true,"total":0}`), false},
		{"a partial look-back with a null total", unsaved(thirty), dryRun(0, 5001, true, 0,
			`{"days":30,"since":"2026-11-01T00:00:00Z","basis":"current_data_published_in_window","partial":true,"total":null}`), false},
		{"a complete look-back without samples", unsaved(thirty), dryRun(2, 10, false, 2, strings.Replace(completeLookback(30, 2, 5), `,"samples":["CVE-2026-0001","CVE-2026-0002"]`, "", 1)), false},
		{"a complete look-back with null in_cisa_kev", unsaved(thirty), dryRun(2, 10, false, 2, strings.Replace(completeLookback(30, 2, 5), `"in_cisa_kev":0`, `"in_cisa_kev":null`, 1)), false},
		{"5,000 matches in the window", unsaved(thirty), dryRun(0, 5001, true, 0, completeLookback(30, 5000, 5)), true},
		{"5,001 matches in the window", unsaved(thirty), dryRun(0, 5001, true, 0, completeLookback(30, 5001, 5)), false},
		{"a severity breakdown short of the total", unsaved(thirty), dryRun(2, 10, false, 2, strings.Replace(completeLookback(30, 2, 5), `"critical":2`, `"critical":1`, 1)), false},
		{"weeks short of the total", unsaved(thirty), dryRun(2, 10, false, 2, strings.Replace(completeLookback(30, 2, 5), `"count":2`, `"count":1`, 1)), false},
		// Counts whose int64 sum wraps around to the total.
		{"a severity breakdown that wraps to the total", unsaved(thirty), dryRun(0, 10, false, 0, strings.Replace(completeLookback(30, 0, 1),
			`"critical":0,"high":0,"medium":0`, `"critical":9223372036854775807,"high":9223372036854775807,"medium":2`, 1)), false},
		{"weeks that wrap to the total", unsaved(thirty), dryRun(0, 10, false, 0, strings.Replace(completeLookback(30, 0, 3),
			`"count":0},{"week_start":"2026-11-02","count":0},{"week_start":"2026-11-03","count":0}`,
			`"count":9223372036854775807},{"week_start":"2026-11-02","count":9223372036854775807},{"week_start":"2026-11-03","count":2}`, 1)), false},
		{"a negative week", unsaved(thirty), dryRun(2, 10, false, 2, strings.Replace(completeLookback(30, 2, 5), `"count":0}`, `"count":-1}`, 1)), false},
		{"no week", unsaved(thirty), dryRun(0, 10, false, 0, completeLookback(30, 0, 0)), false},
		{"54 weeks", unsaved(thirty), dryRun(2, 10, false, 2, completeLookback(30, 2, 54)), true},
		{"55 weeks", unsaved(thirty), dryRun(2, 10, false, 2, completeLookback(30, 2, 55)), false},
		{"more KEV matches than matches", unsaved(thirty), dryRun(2, 10, false, 2, strings.Replace(completeLookback(30, 2, 5), `"in_cisa_kev":0`, `"in_cisa_kev":3`, 1)), false},
		{"fewer window samples than the total allows", unsaved(thirty), dryRun(2, 10, false, 2,
			strings.Replace(completeLookback(30, 2, 5), `"samples":["CVE-2026-0001","CVE-2026-0002"]`, `"samples":["CVE-2026-0001"]`, 1)), false},
		{"a null window sample", unsaved(thirty), dryRun(2, 10, false, 2,
			strings.Replace(completeLookback(30, 2, 5), `"samples":["CVE-2026-0001","CVE-2026-0002"]`, `"samples":["CVE-2026-0001",null]`, 1)), false},
		{"a window total above the corpus count", unsaved(thirty), dryRun(1, 10, false, 1, completeLookback(30, 2, 5)), false},

		// The raw-body unsaved dry-run reads the look-back from the body it sends.
		{"a file-only look-back", rawDryRun(ruleBody + `,"lookback_days":30}`), dryRun(2, 10, false, 2, completeLookback(30, 2, 5)), true},
		{"a file-only look-back left unanswered", rawDryRun(ruleBody + `,"lookback_days":30}`), dryRun(2, 10, false, 2, ""), false},
		{"an exponent look-back", rawDryRun(ruleBody + `,"lookback_days":3e1}`), dryRun(2, 10, false, 2, completeLookback(30, 2, 5)), true},
		{"a fractional exponent look-back", rawDryRun(ruleBody + `,"lookback_days":300e-1}`), dryRun(2, 10, false, 2, completeLookback(30, 2, 5)), true},
		{"a decimal look-back", rawDryRun(ruleBody + `,"lookback_days":30.0}`), dryRun(2, 10, false, 2, completeLookback(30, 2, 5)), true},
		{"a null look-back", rawDryRun(ruleBody + `,"lookback_days":null}`), dryRun(2, 10, false, 2, ""), true},
		{"a look-back the null body did not ask for", rawDryRun(ruleBody + `,"lookback_days":null}`), dryRun(2, 10, false, 2, completeLookback(30, 2, 5)), false},
		{"a look-back the body did not ask for", rawDryRun(ruleBody + `}`), dryRun(2, 10, false, 2, completeLookback(30, 2, 5)), false},
		{"a look-back of other days than the body's", rawDryRun(ruleBody + `,"lookback_days":3e1}`), dryRun(2, 10, false, 2, completeLookback(31, 2, 5)), false},
		// A lookback_days the server refuses is sent anyway; a success answer to it is a contradiction.
		{"a fractional look-back answered", rawDryRun(ruleBody + `,"lookback_days":30.000000000000000000001}`), dryRun(2, 10, false, 2, ""), false},
		{"a fractional look-back answered with 30 days", rawDryRun(ruleBody + `,"lookback_days":30.000000000000000000001}`),
			dryRun(2, 10, false, 2, completeLookback(30, 2, 5)), false},
		{"an exponent beyond int64 answered", rawDryRun(ruleBody + `,"lookback_days":1e9223372036854775807}`), dryRun(2, 10, false, 2, ""), false},
		{"an exponent beyond int64 answered with 30 days", rawDryRun(ruleBody + `,"lookback_days":3e9223372036854775807}`),
			dryRun(2, 10, false, 2, completeLookback(30, 2, 5)), false},
		{"a negative exponent beyond int64 answered", rawDryRun(ruleBody + `,"lookback_days":30e-9223372036854775808}`), dryRun(2, 10, false, 2, ""), false},
		{"a huge look-back answered", rawDryRun(ruleBody + `,"lookback_days":1e400}`), dryRun(2, 10, false, 2, ""), false},
		{"a zero look-back answered", rawDryRun(ruleBody + `,"lookback_days":0}`), dryRun(2, 10, false, 2, ""), false},
		{"a 366-day look-back answered", rawDryRun(ruleBody + `,"lookback_days":366}`), dryRun(2, 10, false, 2, completeLookback(366, 2, 5)), false},
		{"a string look-back answered", rawDryRun(ruleBody + `,"lookback_days":"30"}`), dryRun(2, 10, false, 2, completeLookback(30, 2, 5)), false},
		{"an object look-back answered", rawDryRun(ruleBody + `,"lookback_days":{"days":30}}`), dryRun(2, 10, false, 2, ""), false},
		{"a 365-day look-back", rawDryRun(ruleBody + `,"lookback_days":365}`), dryRun(2, 10, false, 2, completeLookback(365, 2, 5)), true},
		{"a one-day look-back", rawDryRun(ruleBody + `,"lookback_days":1e0}`), dryRun(2, 10, false, 2, completeLookback(1, 2, 5)), true},
		// The server's own edge cases: exponents with leading zeros and long exact spellings are 30 days;
		// zero in any spelling, 1e-400 and 1e400 are refused, so a success answer to them is a contradiction.
		{"an exponent with leading zeros", rawDryRun(ruleBody + `,"lookback_days":3e+000001}`), dryRun(2, 10, false, 2, completeLookback(30, 2, 5)), true},
		{"a negative exponent with leading zeros", rawDryRun(ruleBody + `,"lookback_days":300e-000001}`), dryRun(2, 10, false, 2, completeLookback(30, 2, 5)), true},
		{"thirty with many zeros and a matching exponent", rawDryRun(ruleBody + `,"lookback_days":30000000000000000000000000000000000000000000000000000000000000e-60}`), dryRun(2, 10, false, 2, completeLookback(30, 2, 5)), true},
		{"minus zero answered", rawDryRun(ruleBody + `,"lookback_days":-0}`), dryRun(2, 10, false, 2, ""), false},
		{"minus zero point zero answered", rawDryRun(ruleBody + `,"lookback_days":-0.0}`), dryRun(2, 10, false, 2, ""), false},
		{"zero with a huge exponent answered", rawDryRun(ruleBody + `,"lookback_days":0e400}`), dryRun(2, 10, false, 2, ""), false},
		{"a tiny fraction answered", rawDryRun(ruleBody + `,"lookback_days":1e-400}`), dryRun(2, 10, false, 2, ""), false},
	}
	for _, tc := range cases {
		c, rc := recordingClient(t, 200, tc.body)
		err := tc.call(c)
		var de *apiclient.DecodeError
		switch {
		case tc.accepted && err != nil:
			t.Errorf("%s: err = %v, want the answer accepted", tc.name, err)
		case !tc.accepted && !errors.As(err, &de):
			t.Errorf("%s: err = %v, want a DecodeError", tc.name, err)
		}
		if n := len(rc.all()); n != 1 {
			t.Errorf("%s: %d requests, want 1", tc.name, n)
		}
	}
}

func TestRuleRawBodiesSentUnchanged(t *testing.T) {
	body := `{"logic":"and" , "conditions":[{"field":"epss_score","operator":"gt","value":123456789012345678901234567890}],` +
		`"watchlist_ids":null,"note":"kept","lookback_days":3e1}`
	c, rc := recordingClient(t, 200, `{"valid":true,"errors":[],"warnings":[],"is_epss_only":true,"has_epss_condition":true}`)
	if _, err := c.ValidateAlertRuleBody(exec(t), orgID, []byte(body)); err != nil {
		t.Fatal(err)
	}
	c2, rc2 := recordingClient(t, 200, dryRun(0, 3, false, 0, completeLookback(30, 0, 5)))
	if _, err := c2.DryRunUnsavedAlertRuleBody(exec(t), orgID, []byte(body)); err != nil {
		t.Fatal(err)
	}
	for name, rec := range map[string]*recorder{"validate": rc, "dry-run": rc2} {
		if got := rec.all(); len(got) != 1 || got[0].body != body {
			t.Errorf("%s sent %+v, want the body unchanged", name, got)
		}
	}
	// A look-back the server refuses reaches it byte for byte, and its problem comes back as
	// received: 400 at body for a fraction, 422 at body.lookback_days for an integer out of range
	// (internal/api/alert_rules_dry_run_unsaved_test.go).
	fraction := `{"title":"Bad Request","status":400,"detail":"cannot decode the body","errors":[{"location":"body","message":"lookback_days is not an integer"}]}`
	outOfRange := `{"title":"Unprocessable Entity","status":422,"detail":"validation failed","errors":[{"location":"body.lookback_days","message":"lookback_days must be between 1 and 365"}]}`
	for _, tc := range []struct {
		lookback, answer string
		status           int
		location         string
	}{
		{`30.000000000000000000001`, fraction, 400, "body"},
		{`1e-400`, fraction, 400, "body"},
		{`1e400`, outOfRange, 422, "body.lookback_days"},
		{`1e9223372036854775807`, outOfRange, 422, "body.lookback_days"},
	} {
		refused := `{"logic":"and","conditions":[],"watchlist_ids":[],"lookback_days":` + tc.lookback + `}`
		c3, rc3 := recordingClient(t, tc.status, tc.answer)
		_, err := c3.DryRunUnsavedAlertRuleBody(exec(t), orgID, []byte(refused))
		var p *apiclient.Problem
		if !errors.As(err, &p) || p.Status != tc.status || len(p.Errors) != 1 || p.Errors[0].Location != tc.location {
			t.Errorf("lookback_days %s: err = %v, want the server's %d problem at %s", tc.lookback, err, tc.status, tc.location)
		}
		if got := rc3.all(); len(got) != 1 || got[0].body != refused {
			t.Errorf("lookback_days %s: sent %+v, want the body unchanged", tc.lookback, got)
		}
	}
}

func TestListedConditionsKeepLargeIntegers(t *testing.T) {
	c, _ := recordingClient(t, 200, `{"items":[`+listedRule(nil)+`]}`)
	res, err := c.ListAlertRules(exec(t), orgID, nil)
	if err != nil {
		t.Fatal(err)
	}
	conds, err := apiclient.ListedConditions(res.Raw)
	if err != nil || len(conds) != 1 {
		t.Fatalf("ListedConditions = %v, %v; want one entry", conds, err)
	}
	if want := []byte(`9007199254740993`); !bytes.Contains(conds[0], want) {
		t.Errorf("conditions %s lost the exact integer %s", conds[0], want)
	}
}
