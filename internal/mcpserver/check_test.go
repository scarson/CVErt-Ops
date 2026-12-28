// ABOUTME: Tests of check_components' results: the projection, unknown values, absence clearing nothing,
// ABOUTME: the evidence spread, the worst-case sizes, answers withheld for size, partial runs and the log.
package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/scarson/cvert-ops/internal/apiclient"
	"github.com/scarson/cvert-ops/internal/apiclient/gen"
)

// checkSession connects a session whose check requests go to s.
func checkSession(t *testing.T, s *checkServer) (*Catalog, *logBuffer, *mcp.ClientSession) {
	t.Helper()
	c, logs := newTestCatalog(t)
	return c, logs, connect(t, c, dataCall(t, s))
}

// testCheckResults covers check results whose run the wrapper completed.
func testCheckResults(t *testing.T) {
	t.Run("an answered item keeps its compact answer and evidence", func(t *testing.T) {
		t.Parallel()
		_, _, session := checkSession(t, &checkServer{})
		res := callToolArgs(t, session, ToolCheckComponents, checkItems("web-1"))
		got := assertPartition(t, res, 1)
		if got["data_complete"] != true || got["answered"] != float64(1) || got["priority_epss_threshold"] != 0.1 {
			t.Errorf("root = %v, want complete, one answered, threshold 0.1", got)
		}
		if feeds, ok := got["incomplete_feeds"].([]any); !ok || len(feeds) != 0 {
			t.Errorf("incomplete_feeds = %v, want an empty list", got["incomplete_feeds"])
		}
		exploit, _ := got["exploit_data"].(map[string]any)
		if exploit["stale"] != false || exploit["epss_score_date"] != "2026-12-14" {
			t.Errorf("exploit_data = %v, want fresh, score date 2026-12-14", exploit)
		}
		item := got["results"].([]any)[0].(map[string]any)
		for k, want := range map[string]any{"index": float64(0), "id": "web-1", "status": "affected", "reason": nil,
			"priority": "other", "data_complete": true, "advisories_truncated": false, "error": nil, "advisories_omitted": float64(0)} {
			if v, present := item[k]; !present || v != want {
				t.Errorf("%s = %v (present %v), want %v", k, v, present, want)
			}
		}
		if comp, _ := item["component"].(map[string]any); comp["name"] != "pkg-web-1" || comp["version"] != "1.0.0" {
			t.Errorf("component = %v, want the server's component", item["component"])
		}
		adv := item["advisories"].([]any)[0].(map[string]any)
		if adv["advisory_id"] != "GHSA-web-1-000" || adv["url"] != "https://cvert.example.test/cves/GHSA-web-1-000" ||
			adv["fixed_version"] != "1.0.1" || adv["fix_major"] != "same" || adv["matched_ranges_total"] != float64(1) {
			t.Errorf("advisory = %v", adv)
		}
		for _, k := range []string{"epss", "in_cisa_kev", "severity", "cvss_v3", "reason", "fix_ecosystem"} {
			if v, present := adv[k]; !present || v != nil {
				t.Errorf("advisory %s = %v (present %v), want null", k, v, present)
			}
		}
	})

	t.Run("an unknown value is kept as received and counted, never read as cleared", func(t *testing.T) {
		t.Parallel()
		_, _, session := checkSession(t, &checkServer{answer: func(id string) gen.CheckItemResult {
			r := notAffectedItem(id)
			r.Status = "quarantined"
			return r
		}})
		got := assertPartition(t, callToolArgs(t, session, ToolCheckComponents, checkItems("a")), 1)
		item := got["results"].([]any)[0].(map[string]any)
		if item["status"] != "quarantined" || item["unsupported_values"] != float64(1) || got["unsupported_values"] != float64(1) {
			t.Errorf("status %v, item unsupported_values %v, root %v; want quarantined, 1, 1", item["status"], item["unsupported_values"], got["unsupported_values"])
		}
	})

	t.Run("an advisory missing from a shortened list clears nothing", func(t *testing.T) {
		t.Parallel()
		// The server lists its 100 most important advisories of more; the tool lists 20.
		_, _, session := checkSession(t, &checkServer{answer: func(id string) gen.CheckItemResult {
			r := affectedItem(id, 100)
			r.Counts.Affected = 140
			r.AdvisoriesTruncated = true
			return r
		}})
		got := assertPartition(t, callToolArgs(t, session, ToolCheckComponents, checkItems("a")), 1)
		item := got["results"].([]any)[0].(map[string]any)
		listed := item["advisories"].([]any)
		if len(listed) != checkMaxAdvisories || item["advisories_omitted"] != float64(100-checkMaxAdvisories) || item["advisories_truncated"] != true {
			t.Errorf("listed %d, advisories_omitted %v, advisories_truncated %v; want %d, %d, true",
				len(listed), item["advisories_omitted"], item["advisories_truncated"], checkMaxAdvisories, 100-checkMaxAdvisories)
		}
		if item["status"] != "affected" {
			t.Errorf("status = %v, want affected", item["status"])
		}
		// The listed advisories are the server's first 20, in its order; none reads as cleared.
		for k, e := range listed {
			a := e.(map[string]any)
			if a["advisory_id"] != fmt.Sprintf("GHSA-a-%03d", k) || a["verdict"] != "affected" {
				t.Errorf("advisory %d = %v %v, want GHSA-a-%03d affected", k, a["advisory_id"], a["verdict"], k)
			}
		}
		text := resultText(t, callToolArgs(t, session, ToolCheckComponents, checkItems("a")))
		for _, cleared := range []string{`"status":"not_affected"`, `"verdict":"not_affected"`, `"status":"no_advisory_found"`} {
			if strings.Contains(text, cleared) {
				t.Errorf("the result holds %s for an item whose advisories were cut", cleared)
			}
		}
	})

	t.Run("matched ranges are cut to five with the server's total kept", func(t *testing.T) {
		t.Parallel()
		_, _, session := checkSession(t, &checkServer{answer: func(id string) gen.CheckItemResult {
			r := affectedItem(id, 1)
			for range 19 {
				r.Advisories[0].MatchedRanges = append(r.Advisories[0].MatchedRanges, r.Advisories[0].MatchedRanges[0])
			}
			r.Advisories[0].MatchedRangesTotal = 37
			return r
		}})
		got := assertPartition(t, callToolArgs(t, session, ToolCheckComponents, checkItems("a")), 1)
		adv := got["results"].([]any)[0].(map[string]any)["advisories"].([]any)[0].(map[string]any)
		if n := len(adv["matched_ranges"].([]any)); n != checkMaxRanges || adv["matched_ranges_total"] != float64(37) {
			t.Errorf("matched_ranges %d, total %v; want %d, 37", n, adv["matched_ranges_total"], checkMaxRanges)
		}
	})

	t.Run("evidence is spread round-robin by item, each item in the server's order", func(t *testing.T) {
		t.Parallel()
		c, _ := newTestCatalog(t)
		ids := []*string{}
		run := &apiclient.CheckRun{DataComplete: true, Unanswered: []apiclient.UnansweredItem{}}
		for i := range checkMaxItems {
			id := fmt.Sprintf("item-%02d", i)
			ids = append(ids, &id)
			r := affectedItem(id, 100)
			// Long fixed versions make each advisory large, so that the budget runs short.
			for k := range r.Advisories {
				r.Advisories[k].FixedVersion = strPtr(strings.Repeat("9", 400))
			}
			r.Index = int64(i)
			run.Results = append(run.Results, r)
		}
		out := c.presentCheck(context.Background(), run, nil, nil, ids)
		res, oc := renderOutcome(out)
		got := assertPartition(t, res, checkMaxItems)
		if oc.kind != outcomeOK.kind {
			t.Fatalf("outcome %v, want ok", oc)
		}
		counts := []int{}
		for _, e := range got["results"].([]any) {
			item := e.(map[string]any)
			listed := item["advisories"].([]any)
			counts = append(counts, len(listed))
			if int(item["advisories_omitted"].(float64))+len(listed) != 100 {
				t.Errorf("item %v: listed %d + omitted %v != 100", item["index"], len(listed), item["advisories_omitted"])
			}
			for k, a := range listed {
				if a.(map[string]any)["advisory_id"] != fmt.Sprintf("GHSA-%s-%03d", item["id"], k) {
					t.Errorf("item %v: advisory %d is %v, out of the server's order", item["index"], k, a.(map[string]any)["advisory_id"])
				}
			}
		}
		// Round-robin: no item has two more advisories than another, and the earlier items
		// have the extra one.
		if slices.Max(counts)-slices.Min(counts) > 1 || !slices.IsSortedFunc(counts, func(a, b int) int { return b - a }) {
			t.Errorf("advisories per item = %v, want an even spread with earlier items first", counts)
		}
		if slices.Max(counts) >= checkMaxAdvisories || slices.Min(counts) == 0 {
			t.Errorf("advisories per item = %v, want the budget to cut some but leave each item some", counts)
		}
	})

	t.Run("worst-case sizes fit the budget", func(t *testing.T) {
		t.Parallel()
		testCheckWorstCase(t)
	})

	t.Run("target blocks are shown whole or their answers withheld", func(t *testing.T) {
		t.Parallel()
		testCheckTargets(t)
	})

	t.Run("an answer too large to present is unanswered with no verdict", func(t *testing.T) {
		t.Parallel()
		c, _ := newTestCatalog(t)
		for _, tc := range []struct {
			name      string
			oversized []int
		}{{"one of three", []int{1}}, {"every answer", []int{0, 1, 2}}} {
			run := &apiclient.CheckRun{DataComplete: true, Unanswered: []apiclient.UnansweredItem{},
				Feeds: []gen.CheckFeedStatus{{Name: "osv", Complete: true}}, ExploitData: &gen.CheckExploitData{}, PriorityEpssThreshold: floatPtr(0.1)}
			var ids []*string
			for i := range 3 {
				id := fmt.Sprintf("i%d", i)
				ids = append(ids, &id)
				r := notAffectedItem(id)
				r.Index = int64(i)
				if slices.Contains(tc.oversized, i) {
					// An unknown reason key the wrapper does not judge, past the reserve.
					r.Status = gen.CheckItemResultStatusCannotEvaluate
					r.Counts = gen.CheckCounts{CannotEvaluate: 1, CannotEvaluateByReason: map[string]int64{strings.Repeat("r", 3000): 1}}
				}
				run.Results = append(run.Results, r)
			}
			res, _ := partialResult(c.presentCheck(context.Background(), run, nil, nil, ids), outcome{kind: kindPartial})
			got := assertPartition(t, res, 3)
			if !slices.Equal(indexesOf(got["unanswered"]), tc.oversized) {
				t.Errorf("%s: unanswered %v, want %v", tc.name, indexesOf(got["unanswered"]), tc.oversized)
			}
			for _, u := range got["unanswered"].([]any) {
				if cause := causeOf(t, got, u); cause["kind"] != kindResultTooLarge || cause["code"] != "compact_answer_too_large" {
					t.Errorf("%s: cause %v, want result_too_large with code compact_answer_too_large", tc.name, cause)
				}
			}
			if strings.Contains(resultText(t, res), strings.Repeat("r", 100)) {
				t.Errorf("%s: the withheld answer's content is in the result", tc.name)
			}
		}
	})

	t.Run("no key, raw body or argument in the result or the log", func(t *testing.T) {
		t.Parallel()
		body := fmt.Sprintf(`{"type":"urn:cvert:error:key_scope","title":"Forbidden","status":403,"detail":"key %s refused","marker":"RAW-BODY-MARKER"}`, testKey)
		c, logs := newTestCatalog(t)
		session := connect(t, c, dataCall(t, jsonResponse(http.StatusForbidden, body, "X-Secret-Header", "HEADER-MARKER")))
		res := callToolArgs(t, session, ToolCheckComponents, map[string]any{"items": []any{
			map[string]any{"id": "INVENTORY-ID-MARKER", "purl": "pkg:npm/inventory-marker@1.0.0"}}})
		text := resultText(t, res)
		for _, secret := range []string{testKey, strings.TrimPrefix(testKey, "cvo_"), "RAW-BODY-MARKER", "HEADER-MARKER"} {
			if strings.Contains(text, secret) {
				t.Errorf("tool result holds %q", secret)
			}
		}
		for _, secret := range []string{testKey, strings.TrimPrefix(testKey, "cvo_"), "RAW-BODY-MARKER", "HEADER-MARKER",
			"INVENTORY-ID-MARKER", "inventory-marker", "refused"} {
			if strings.Contains(logs.String(), secret) {
				t.Errorf("log holds %q:\n%s", secret, logs.String())
			}
		}
		line := decodeObject(t, strings.TrimSpace(logs.String()))
		if line["tool"] != ToolCheckComponents || line["outcome"] != "problem" || line["status"] != float64(403) ||
			line["problem_type"] != "urn:cvert:error:key_scope" {
			t.Errorf("log line = %v, want check_components, problem, 403, key_scope", line)
		}
	})
}

// worstCompactAnswer returns an answer at index i whose compact part is exactly
// checkCompactAnswerChars: a caller id of 128 characters that escape to six each, every item
// reason with a five-digit count, a warning, the largest counts, an unknown value and an
// error message padded to the reserve. It carries a component and 100 advisories, which only
// fill what room is left.
func worstCompactAnswer(t *testing.T, c *Catalog, i int) gen.CheckItemResult {
	t.Helper()
	id := strings.Repeat("<", checkMaxID)
	r := affectedItem(fmt.Sprintf("w%d", i), 100)
	r.Index, r.Id = int64(i), &id
	r.Status = gen.CheckItemResultStatusCannotEvaluate
	reason := gen.CheckItemResultReasonSdkVersionNotComparable
	priority := gen.CheckItemResultPriorityKevRansomware
	r.Reason, r.Priority = &reason, &priority
	r.AdvisoriesTruncated, r.DataComplete = true, false
	r.Warnings = []gen.CheckItemResultWarnings{gen.CheckItemResultWarningsCnaProductNotMapped}
	r.Counts = gen.CheckCounts{Affected: 99_999, NotAffected: 99_999, Retracted: 99_999, CannotEvaluateByReason: map[string]int64{}}
	for _, reason := range checkItemReasons {
		r.Counts.CannotEvaluateByReason[reason] = 99_999
		r.Counts.CannotEvaluate += 99_999
	}
	r.Error = &gen.CheckItemError{Code: gen.CheckItemErrorCodeUnsupportedPurlNamespace}
	a, _, _ := c.compactAnswer(r, 99)
	pad := checkCompactAnswerChars - encodedLen(a)
	if pad < 0 {
		t.Fatalf("the worst realistic compact answer is %d characters, over the %d reserved", encodedLen(a), checkCompactAnswerChars)
	}
	r.Error.Message = strings.Repeat("m", pad)
	if a, _, _ := c.compactAnswer(r, 99); encodedLen(a) != checkCompactAnswerChars {
		t.Fatalf("padded compact answer is %d characters, want %d", encodedLen(a), checkCompactAnswerChars)
	}
	return r
}

// testCheckWorstCase builds the largest results the size figures allow, through the real
// renderer, and checks each fits ResultBudget with its shape and partition intact.
func testCheckWorstCase(t *testing.T) {
	c, _ := newTestCatalog(t)
	worstFeeds := []gen.CheckFeedStatus{}
	for i := range 60 {
		worstFeeds = append(worstFeeds, gen.CheckFeedStatus{Name: fmt.Sprintf("feed-with-a-long-name-%02d", i), LastSuccessAt: &testFeedTime})
	}
	exploit := &gen.CheckExploitData{KevLastSuccessAt: &testFeedTime, EpssLastSuccessAt: &testFeedTime, EpssScoreDate: dateOf(testFeedTime), Stale: true}
	worstID := strings.Repeat("<", checkMaxID)
	huge := strings.Repeat("&", 20_000)
	var hugeErrors []apiclient.ProblemError
	for range 50 {
		hugeErrors = append(hugeErrors, apiclient.ProblemError{Location: huge, Message: huge})
	}
	problem := func(status int, typ string, retry bool) *apiclient.Problem {
		p := &apiclient.Problem{Operation: apiclient.OpCheckComponents, Status: status, Type: typ, Title: huge, Detail: huge,
			Errors: hugeErrors, RequestID: strings.Repeat("r", 5_000)}
		if retry {
			p.RetryAfter, p.HasRetryAfter = 7*time.Second, true
		}
		return p
	}
	rateLimited := problem(429, apiclient.ProblemTypeRateLimited, true)
	causes := []error{
		problem(422, apiclient.ProblemTypeCandidateLimit, false),
		problem(503, apiclient.ProblemTypeCheckTimeLimit, false),
		&apiclient.DecodeError{Operation: apiclient.OpCheckComponents, Status: 200, RequestID: strings.Repeat("d", 5_000), Err: errors.New(huge)},
		&apiclient.TransportError{Operation: apiclient.OpCheckComponents, Err: errors.New(huge)},
		problem(500, strings.Repeat("t", 200), false),
		rateLimited,
	}

	// The largest target blocks: the longest target_id, whose characters escape to six each,
	// with no record, and with the five records a target can match, each with a long fix.
	worstTarget := strings.Repeat("<", checkMaxTargetID)
	recordsTarget := &gen.CheckTarget{Id: worstTarget, Evaluated: true, Records: []gen.CheckTargetRecord{}}
	for _, prefix := range []string{"", "UBUNTU-", "DEBIAN-", "ALPINE-", "BELL-"} {
		priority := gen.CheckTargetRecordPriorityKevRansomware
		major := gen.CheckTargetRecordFixMajorDifferent
		recordsTarget.Records = append(recordsTarget.Records, gen.CheckTargetRecord{AdvisoryId: prefix + worstTarget, CveIds: []string{worstTarget},
			Disposition: gen.CheckTargetRecordDispositionAffected, FixedVersion: strPtr(strings.Repeat("&", 500)), FixMajor: &major,
			FixEcosystem: strPtr(strings.Repeat(">", 128)), Priority: &priority})
	}

	for _, variant := range []struct {
		name   string
		target *gen.CheckTarget
	}{
		{"no target_id", nil},
		{"target blocks with no record", &gen.CheckTarget{Id: worstTarget, Evaluated: true, Records: []gen.CheckTargetRecord{}}},
		{"target blocks with five records", recordsTarget},
	} {
		for _, tc := range []struct {
			name       string
			answered   int
			unanswered int
		}{
			{"sixteen answers", 16, 0},
			{"fifteen answers and one item stopped, with two distinct causes", 15, 1},
			{"ten answers and six items stopped by distinct failures", 10, 6},
			{"no answer, sixteen items stopped", 0, 16},
		} {
			name := variant.name + ", " + tc.name
			run := &apiclient.CheckRun{Feeds: worstFeeds, ExploitData: exploit, PriorityEpssThreshold: floatPtr(0.1), Unanswered: []apiclient.UnansweredItem{}}
			var ids []*string
			for i := range tc.answered + tc.unanswered {
				ids = append(ids, &worstID)
				if i < tc.answered {
					r := worstCompactAnswer(t, c, i)
					r.Target = variant.target
					run.Results = append(run.Results, r)
					continue
				}
				run.Unanswered = append(run.Unanswered, apiclient.UnansweredItem{Index: i, ID: &worstID, Sent: true,
					Cause: causes[(i-tc.answered)%len(causes)]})
			}
			var stop error
			if tc.unanswered > 0 {
				stop = rateLimited
			}
			var stopBody *errorBody
			if stop != nil {
				b := describeError(context.Background(), stop)
				stopBody = &b
			}
			out := c.presentCheck(context.Background(), run, stop, stopBody, ids)
			var res *mcp.CallToolResult
			if len(out.Unanswered) > 0 {
				res, _ = partialResult(out, outcome{kind: kindPartial})
			} else {
				res, _ = renderOutcome(out)
			}
			text := resultText(t, res)
			got := assertPartition(t, res, tc.answered+tc.unanswered)
			t.Logf("%s: %d characters (compact base %d), %v answered", name, utf16Len(text), encodedLen(withoutFill(out)), got["answered"])
			if variant.target == nil && got["answered"] != float64(tc.answered) {
				t.Errorf("%s: answered %v, want %d (none withheld)", name, got["answered"], tc.answered)
			}
			if variant.target == nil && strings.Contains(text, `"target"`) {
				t.Errorf("%s: a result with no target_id holds a target member", name)
			}
			if variant.target != nil {
				assertTargets(t, got, run)
				// Every answer the server gave is shown whole or withheld for the targets.
				for _, u := range got["unanswered"].([]any) {
					entry := u.(map[string]any)
					if int(entry["index"].(float64)) >= tc.answered || entry["cause_omitted"] == true {
						continue
					}
					if code := causeCode(t, got, u); code != "target_budget_exceeded" {
						t.Errorf("%s: answered item %v withheld with code %q, want target_budget_exceeded", name, entry["index"], code)
					}
				}
			}
			if tc.unanswered == 0 {
				continue
			}
			causeList := got["causes"].([]any)
			if n := encodedLen(causeList); n > checkCauseListChars {
				t.Errorf("%s: cause list is %d characters, over %d", name, n, checkCauseListChars)
			}
			// The cause that stopped the run is first and keeps what the caller acts on.
			first := causeList[0].(map[string]any)
			if first["type"] != apiclient.ProblemTypeRateLimited || first["status"] != float64(429) || first["retry_after_seconds"] != float64(7) {
				t.Errorf("%s: first cause %v, want the 429 with retry_after_seconds 7", name, first)
			}
		}
	}
}

// withoutFill returns out with no component echo and no evidence: its compact base.
func withoutFill(out checkResult) checkResult {
	base := out
	base.Results = slices.Clone(out.Results)
	for i := range base.Results {
		base.Results[i].Advisories = []checkAdvisory{}
		if len(base.Results[i].Component) > 0 && string(base.Results[i].Component) != "null" {
			base.Results[i].Component, base.Results[i].ComponentOmitted = nil, true
		}
	}
	return base
}

// testCheckPartialRuns covers the runs the wrapper leaves partial, each through the whole
// tool, and the two inputs the body never sees.
func testCheckPartialRuns(t *testing.T) {
	t.Run("a candidate-limit split with single items over the limit", func(t *testing.T) {
		t.Parallel()
		_, _, session := checkSession(t, &checkServer{})
		got := assertPartition(t, callToolArgs(t, session, ToolCheckComponents, checkItems("a0", "big1", "a2", "big3", "a4")), 5)
		if !slices.Equal(indexesOf(got["results"]), []int{0, 2, 4}) || !slices.Equal(indexesOf(got["unanswered"]), []int{1, 3}) {
			t.Errorf("answered %v, unanswered %v; want [0 2 4], [1 3]", indexesOf(got["results"]), indexesOf(got["unanswered"]))
		}
		for _, u := range got["unanswered"].([]any) {
			cause := causeOf(t, got, u)
			if cause["type"] != apiclient.ProblemTypeCandidateLimit || u.(map[string]any)["sent"] != true {
				t.Errorf("unanswered %v cause %v, want sent with the candidate limit", u, cause)
			}
		}
		if len(got["causes"].([]any)) != 1 {
			t.Errorf("causes %v, want the one candidate-limit cause stored once", got["causes"])
		}
		if got["exploit_data"] == nil {
			t.Error("exploit_data absent although items were answered")
		}
	})

	t.Run("nothing answered", func(t *testing.T) {
		t.Parallel()
		_, _, session := checkSession(t, &checkServer{})
		got := assertPartition(t, callToolArgs(t, session, ToolCheckComponents, checkItems("big0")), 1)
		if got["answered"] != float64(0) {
			t.Errorf("answered %v, want 0", got["answered"])
		}
	})

	t.Run("a time-limit refusal leaves a sibling split to run", func(t *testing.T) {
		t.Parallel()
		_, _, session := checkSession(t, &checkServer{})
		got := assertPartition(t, callToolArgs(t, session, ToolCheckComponents, checkItems("big0", "slow1", "a2", "a3")), 4)
		if !slices.Equal(indexesOf(got["results"]), []int{2, 3}) || !slices.Equal(indexesOf(got["unanswered"]), []int{0, 1}) {
			t.Errorf("answered %v, unanswered %v; want [2 3], [0 1]", indexesOf(got["results"]), indexesOf(got["unanswered"]))
		}
		unanswered := got["unanswered"].([]any)
		if c := causeOf(t, got, unanswered[0]); c["type"] != apiclient.ProblemTypeCandidateLimit {
			t.Errorf("item 0 cause %v, want the candidate limit", c)
		}
		if c := causeOf(t, got, unanswered[1]); c["type"] != apiclient.ProblemTypeCheckTimeLimit {
			t.Errorf("item 1 cause %v, want the time limit", c)
		}
	})

	t.Run("a stopping decode failure keeps the valid siblings", func(t *testing.T) {
		t.Parallel()
		_, logs, session := checkSession(t, &checkServer{answer: func(id string) gen.CheckItemResult {
			r := notAffectedItem(id)
			if id == "bad1" {
				// A clean verdict on incomplete data is not an answer the server gives.
				r.DataComplete = false
			}
			return r
		}})
		got := assertPartition(t, callToolArgs(t, session, ToolCheckComponents, checkItems("a0", "bad1", "a2")), 3)
		if !slices.Equal(indexesOf(got["results"]), []int{0, 2}) || !slices.Equal(indexesOf(got["unanswered"]), []int{1}) {
			t.Errorf("answered %v, unanswered %v; want [0 2], [1]", indexesOf(got["results"]), indexesOf(got["unanswered"]))
		}
		cause := causeOf(t, got, got["unanswered"].([]any)[0])
		if cause["kind"] != kindUndecodable || strings.Contains(fmt.Sprint(cause), "incomplete data") {
			t.Errorf("cause %v, want undecodable with the fixed text only", cause)
		}
		if !strings.Contains(logs.String(), `"outcome":"undecodable"`) {
			t.Errorf("log %s, want outcome undecodable", logs.String())
		}
	})

	t.Run("mixed causes after the call was cancelled", func(t *testing.T) {
		t.Parallel()
		c, logs := newTestCatalog(t)
		parent, cancel := context.WithCancel(context.Background())
		defer cancel()
		// The single-item request of big1 ends the call; the run then stops before its next
		// request. The result is built after the call's context has ended.
		s := &checkServer{onBatch: func(ids []string) {
			if slices.Equal(ids, []string{"big1"}) {
				cancel()
			}
		}}
		call := dataCall(t, s)
		call.Client = newTestClient(t, recordedTransport(s))
		in := checkInput{}
		for _, id := range []string{"a0", "big1", "a2", "a3"} {
			in.Items = append(in.Items, checkItemInput{ID: strPtr(id), Purl: strPtr("pkg:npm/" + id + "@1")})
		}
		res := c.run(parent, ToolCheckComponents, call, func(_ context.Context, exec *apiclient.Execution) (*mcp.CallToolResult, outcome) {
			return c.checkComponents(exec, call, in)
		})
		got := assertPartition(t, res, 4)
		if !slices.Equal(indexesOf(got["results"]), []int{0}) {
			t.Errorf("answered %v, want [0]", indexesOf(got["results"]))
		}
		unanswered := got["unanswered"].([]any)
		if c := causeOf(t, got, unanswered[0]); c["kind"] != kindProblem || c["type"] != apiclient.ProblemTypeCandidateLimit {
			t.Errorf("big1's cause %v, want the candidate-limit problem it was", c)
		}
		for _, u := range unanswered[1:] {
			if c := causeOf(t, got, u); c["kind"] != kindCanceled {
				t.Errorf("unanswered %v cause %v, want canceled", u, c)
			}
			// The first request held every item, so each was sent.
			if u.(map[string]any)["sent"] != true {
				t.Errorf("unanswered %v, want sent true: the first request held it", u)
			}
		}
		if first := got["causes"].([]any)[0].(map[string]any); first["kind"] != kindCanceled {
			t.Errorf("first cause %v, want the cancellation that stopped the run", first)
		}
		if !strings.Contains(logs.String(), `"outcome":"canceled"`) {
			t.Errorf("log %s, want outcome canceled", logs.String())
		}
	})

	t.Run("a deadline the transport reports during dispatch is the stop's kind; an earlier refusal keeps its own", func(t *testing.T) {
		t.Parallel()
		c, logs := newTestCatalog(t)
		s := &checkServer{}
		served := 0
		call := dataCall(t, s)
		call.Client = newTestClient(t, roundTripFunc(func(r *http.Request) (*http.Response, error) {
			served++
			if served <= 2 {
				return handlerTransport(s).RoundTrip(r)
			}
			// The clock reaches the call's deadline during the third request, which the
			// transport then refuses, as the in-process transport does, before any timer fires.
			c.now = func() time.Time { return time.Now().Add(2 * c.callTimeout) }
			return nil, context.DeadlineExceeded
		}))
		in := checkInput{}
		for _, id := range []string{"big0", "a1", "a2"} {
			in.Items = append(in.Items, checkItemInput{ID: strPtr(id), Purl: strPtr("pkg:npm/" + id + "@1")})
		}
		res := c.run(context.Background(), ToolCheckComponents, call, func(_ context.Context, exec *apiclient.Execution) (*mcp.CallToolResult, outcome) {
			return c.checkComponents(exec, call, in)
		})
		got := assertPartition(t, res, 3)
		causes := got["causes"].([]any)
		if first := causes[0].(map[string]any); first["kind"] != kindDeadlineExceeded {
			t.Errorf("first cause %v, want deadline_exceeded, as the log names it", first)
		}
		unanswered := got["unanswered"].([]any)
		if c := causeOf(t, got, unanswered[0]); c["kind"] != kindProblem || c["type"] != apiclient.ProblemTypeCandidateLimit {
			t.Errorf("big0's cause %v, want the candidate-limit problem recorded before the deadline", c)
		}
		for _, u := range unanswered[1:] {
			if at := u.(map[string]any)["cause"]; at != float64(0) {
				t.Errorf("unanswered %v points at cause %v, want 0, the deadline that stopped the run", u, at)
			}
		}
		if !strings.Contains(logs.String(), `"outcome":"deadline_exceeded"`) {
			t.Errorf("log %s, want outcome deadline_exceeded", logs.String())
		}
	})

	t.Run("an outer disconnect the transport sees before the call's context does is a cancellation", func(t *testing.T) {
		t.Parallel()
		c, logs := newTestCatalog(t)
		s := &checkServer{}
		served := 0
		// The disconnect reaches the call's context only asynchronously; this one never does,
		// so the call's context stays live while the transport reports the outer request's end.
		gone := &errOnlyContext{Context: context.Background()}
		call := dataCall(t, s)
		call.Disconnect = gone
		call.Client = newTestClient(t, roundTripFunc(func(r *http.Request) (*http.Response, error) {
			served++
			if served <= 2 {
				return handlerTransport(s).RoundTrip(r)
			}
			gone.end(context.Canceled)
			return nil, fmt.Errorf("the MCP request ended: %w", context.Canceled)
		}))
		in := checkInput{}
		for _, id := range []string{"big0", "a1", "a2"} {
			in.Items = append(in.Items, checkItemInput{ID: strPtr(id), Purl: strPtr("pkg:npm/" + id + "@1")})
		}
		res := c.run(context.Background(), ToolCheckComponents, call, func(_ context.Context, exec *apiclient.Execution) (*mcp.CallToolResult, outcome) {
			return c.checkComponents(exec, call, in)
		})
		got := assertPartition(t, res, 3)
		if first := got["causes"].([]any)[0].(map[string]any); first["kind"] != kindCanceled {
			t.Errorf("first cause %v, want canceled, the outer request's end", first)
		}
		unanswered := got["unanswered"].([]any)
		if c := causeOf(t, got, unanswered[0]); c["type"] != apiclient.ProblemTypeCandidateLimit {
			t.Errorf("big0's cause %v, want the candidate-limit problem recorded before the disconnect", c)
		}
		for _, u := range unanswered[1:] {
			if at := u.(map[string]any)["cause"]; at != float64(0) {
				t.Errorf("unanswered %v points at cause %v, want 0", u, at)
			}
		}
		if !strings.Contains(logs.String(), `"outcome":"canceled"`) {
			t.Errorf("log %s, want outcome canceled", logs.String())
		}
	})

	t.Run("a run that stopped with nothing unanswered is an error that names the stop", func(t *testing.T) {
		t.Parallel()
		c, _ := newTestCatalog(t)
		run := &apiclient.CheckRun{DataComplete: true, Unanswered: []apiclient.UnansweredItem{}, ExploitData: &gen.CheckExploitData{},
			PriorityEpssThreshold: floatPtr(0.1)}
		var ids []*string
		for i := range 2 {
			id := fmt.Sprintf("a%d", i)
			ids = append(ids, &id)
			r := notAffectedItem(id)
			r.Index = int64(i)
			run.Results = append(run.Results, r)
		}
		stop := &apiclient.DecodeError{Operation: apiclient.OpCheckComponents, Status: 200, Err: errors.New("bad")}
		res, oc := c.checkResult(context.Background(), Call{}, run, stop, ids)
		got := checkPartition(t, res, 2, true)
		if !res.IsError || got["answered"] != float64(2) || oc.kind != kindUndecodable {
			t.Errorf("result %v (error %v), outcome %v; want an error with both answers and the stop as outcome", got, res.IsError, oc)
		}
		if first := got["causes"].([]any)[0].(map[string]any); first["kind"] != kindUndecodable {
			t.Errorf("causes %v, want the stop first", got["causes"])
		}
	})

	t.Run("a call cancelled before the body starts is an ordinary error", func(t *testing.T) {
		t.Parallel()
		c, _ := newTestCatalog(t)
		parent, cancel := context.WithCancel(context.Background())
		cancel()
		ran := false
		res := c.run(parent, ToolCheckComponents, Call{}, func(context.Context, *apiclient.Execution) (*mcp.CallToolResult, outcome) {
			ran = true
			return nil, outcomeOK
		})
		if got := decodeObject(t, resultText(t, res)); ran || !res.IsError || got["kind"] != kindCanceled || got["unanswered"] != nil {
			t.Errorf("result %v (body ran %v), want the canceled error result alone", got, ran)
		}
	})

	t.Run("an input the schema refuses never reaches the body", func(t *testing.T) {
		t.Parallel()
		s := &checkServer{}
		_, logs, session := checkSession(t, s)
		res, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: ToolCheckComponents, Arguments: map[string]any{"items": []any{}}})
		if err == nil && !res.IsError {
			t.Error("an empty item list was accepted")
		}
		if len(s.batches) != 0 || logs.String() != "" {
			t.Errorf("batches %v, log %q; want no request and no tool call", s.batches, logs.String())
		}
	})

	t.Run("a target_id the server refuses stops the run with its problem", func(t *testing.T) {
		t.Parallel()
		s := &checkServer{}
		_, _, session := checkSession(t, s)
		args := checkItems("a0", "a1", "a2")
		args["target_id"] = "CVE-2026-1/sources"
		res := callToolArgs(t, session, ToolCheckComponents, args)
		got := checkPartition(t, res, 3, true)
		if !res.IsError || got["kind"] != kindPartial || got["answered"] != float64(0) || got["data_complete"] != false ||
			len(got["results"].([]any)) != 0 {
			t.Errorf("result %v (error %v), want a partial error with no answer and data_complete false", got, res.IsError)
		}
		for _, u := range got["unanswered"].([]any) {
			if entry := u.(map[string]any); entry["sent"] != true || entry["cause"] != float64(0) {
				t.Errorf("unanswered %v, want sent, pointing at the first cause", entry)
			}
		}
		first := got["causes"].([]any)[0].(map[string]any)
		errs, _ := first["errors"].([]any)
		_, typed := first["type"]
		if first["kind"] != kindProblem || first["status"] != float64(422) || typed || len(errs) != 1 ||
			errs[0].(map[string]any)["location"] != "body.target_id" {
			t.Errorf("first cause %v, want the 422 problem with no type at body.target_id", first)
		}
		// The problem is not a candidate-limit refusal: the batch is neither split nor sent again.
		if len(s.batches) != 1 {
			t.Errorf("batches %v, want the one request", s.batches)
		}
	})
}

// testCheckTargets covers check_components with target_id: each answer's target block is
// shown exactly as the client accepted it, or the answer is withheld whole.
func testCheckTargets(t *testing.T) {
	t.Run("each answer carries the accepted block exactly; without target_id none does", func(t *testing.T) {
		t.Parallel()
		const target = "CVE-2026-00001"
		answer := func(id string) gen.CheckItemResult {
			switch {
			case strings.HasPrefix(id, "a"):
				return affectedItem(id, 2) // its second advisory names the target
			case strings.HasPrefix(id, "n"):
				return notAffectedItem(id)
			case strings.HasPrefix(id, "inv"):
				return gen.CheckItemResult{Id: strPtr(id), Status: gen.CheckItemResultStatusInvalid,
					Counts:     gen.CheckCounts{CannotEvaluateByReason: map[string]int64{}},
					Error:      &gen.CheckItemError{Code: gen.CheckItemErrorCodeInvalidPurl, Message: "not a package URL"},
					Advisories: []gen.CheckAdvisory{}, Warnings: []gen.CheckItemResultWarnings{}}
			}
			return affectedItem(id, 1) // no advisory names the target
		}
		// A not_affected item's block holds the record that does not report the version
		// affected, every nullable member null.
		block := func(res gen.CheckItemResult, targetID string) *gen.CheckTarget {
			if res.Status != gen.CheckItemResultStatusNotAffected {
				return targetFor(res, targetID)
			}
			return &gen.CheckTarget{Id: targetID, Evaluated: true, Records: []gen.CheckTargetRecord{{AdvisoryId: targetID,
				CveIds: []string{targetID}, Disposition: gen.CheckTargetRecordDispositionNotAffected}}}
		}
		s := &checkServer{answer: answer, target: block}
		_, _, session := checkSession(t, s)
		ids := []string{"a0", "n1", "x2", "inv3"}
		args := checkItems(ids...)
		args["target_id"] = target
		got := assertPartition(t, callToolArgs(t, session, ToolCheckComponents, args), len(ids))
		if !strings.Contains(s.bodies[0], `"target_id":"`+target+`"`) {
			t.Errorf("request body %s, want target_id %s", s.bodies[0], target)
		}
		for _, e := range got["results"].([]any) {
			item := e.(map[string]any)
			i := int(item["index"].(float64))
			res := answer(ids[i])
			want := decodeJSON(t, block(res, target))
			if !reflect.DeepEqual(item["target"], want) {
				t.Errorf("answer %d target = %v, want the server's block %v", i, item["target"], want)
			}
		}
		// The blocks the test relies on: a record, a record of nulls, no match, not evaluated.
		blocks := map[string]any{}
		for _, e := range got["results"].([]any) {
			item := e.(map[string]any)
			blocks[item["id"].(string)] = item["target"]
		}
		for id, want := range map[string]string{
			"a0":   `{"id":"CVE-2026-00001","evaluated":true,"records":[{"advisory_id":"GHSA-a0-001","cve_ids":["CVE-2026-00001"],"disposition":"affected","reason":null,"fixed_version":"1.0.1","fix_major":"same","fix_ecosystem":null,"priority":"other"}]}`,
			"n1":   `{"id":"CVE-2026-00001","evaluated":true,"records":[{"advisory_id":"CVE-2026-00001","cve_ids":["CVE-2026-00001"],"disposition":"not_affected","reason":null,"fixed_version":null,"fix_major":null,"fix_ecosystem":null,"priority":null}]}`,
			"x2":   `{"id":"CVE-2026-00001","evaluated":true,"records":[]}`,
			"inv3": `{"id":"CVE-2026-00001","evaluated":false,"records":[]}`,
		} {
			if !reflect.DeepEqual(blocks[id], decodeObject(t, want)) {
				t.Errorf("answer %s target = %v, want %s", id, blocks[id], want)
			}
		}

		plain := assertPartition(t, callToolArgs(t, session, ToolCheckComponents, checkItems(ids...)), len(ids))
		for _, e := range plain["results"].([]any) {
			if _, has := e.(map[string]any)["target"]; has {
				t.Errorf("answer %v has a target member without target_id", e.(map[string]any)["index"])
			}
		}
		if strings.Contains(s.bodies[1], "target_id") {
			t.Errorf("request body %s holds target_id, which the call did not send", s.bodies[1])
		}
	})

	// present renders run through the real renderer and checks the partition and every
	// answer's target block.
	// presentStopped renders run, which stop ended when it is not nil, as the tool does
	// (checkResult), so the result's error flag and kind are the tool's own.
	presentStopped := func(t *testing.T, run *apiclient.CheckRun, stop error, ids []*string) (map[string]any, string, *mcp.CallToolResult) {
		t.Helper()
		c, _ := newTestCatalog(t)
		res, _ := c.checkResult(context.Background(), Call{}, run, stop, ids)
		got := checkPartition(t, res, len(ids), stop != nil)
		assertTargets(t, got, run)
		return got, resultText(t, res), res
	}
	present := func(t *testing.T, run *apiclient.CheckRun, ids []*string) (map[string]any, string) {
		t.Helper()
		got, text, _ := presentStopped(t, run, nil, ids)
		return got, text
	}
	withheld := func(t *testing.T, got map[string]any, want []int) {
		t.Helper()
		if !slices.Equal(indexesOf(got["unanswered"]), want) {
			t.Errorf("unanswered %v, want %v", indexesOf(got["unanswered"]), want)
		}
		for _, u := range got["unanswered"].([]any) {
			if cause := causeOf(t, got, u); cause["kind"] != kindResultTooLarge || cause["code"] != "target_budget_exceeded" ||
				u.(map[string]any)["sent"] != true {
				t.Errorf("unanswered %v cause %v, want sent, result_too_large with code target_budget_exceeded", u, cause)
			}
		}
	}

	t.Run("answers that fit alone but not together: the largest targets are withheld first", func(t *testing.T) {
		t.Parallel()
		run, ids := targetRun(t, 20_000, 15_000, 21_000, 14_000)
		got, _ := present(t, run, ids)
		withheld(t, got, []int{0, 2})
		if causes, _ := got["causes"].([]any); len(causes) != 1 ||
			!strings.Contains(fmt.Sprint(causes[0].(map[string]any)["message"]), "same target_id") {
			t.Errorf("causes %v, want the one cause with the recovery that names the same target_id", got["causes"])
		}
	})

	t.Run("one oversized target among small siblings withholds only its answer", func(t *testing.T) {
		t.Parallel()
		run, ids := targetRun(t, 60_000, 400, 400, 400)
		got, _ := present(t, run, ids)
		withheld(t, got, []int{0})
	})

	t.Run("every target oversized: no answer, every item withheld", func(t *testing.T) {
		t.Parallel()
		run, ids := targetRun(t, 60_000, 60_000, 60_000)
		got, text := present(t, run, ids)
		withheld(t, got, []int{0, 1, 2})
		if got["answered"] != float64(0) || utf16Len(text) > ResultBudget {
			t.Errorf("answered %v, %d characters; want none answered within the budget", got["answered"], utf16Len(text))
		}
	})

	t.Run("a single answer uses the shared room beyond its reservation", func(t *testing.T) {
		t.Parallel()
		run, ids := targetRun(t, 30_000)
		got, _ := present(t, run, ids)
		withheld(t, got, nil)
		if !slices.Equal(indexesOf(got["results"]), []int{0}) {
			t.Errorf("answered %v, want [0]", indexesOf(got["results"]))
		}
		if n := encodedLen(got["results"].([]any)[0]); n <= checkCompactAnswerChars {
			t.Errorf("the answer is %d characters, inside the reservation: the test needs one past it", n)
		}
	})

	t.Run("a withheld middle answer takes its own component and evidence", func(t *testing.T) {
		t.Parallel()
		run, ids := targetRun(t, 400, 60_000, 400)
		got, _ := present(t, run, ids)
		withheld(t, got, []int{1})
		for _, e := range got["results"].([]any) {
			item := e.(map[string]any)
			id := item["id"].(string)
			if comp, _ := item["component"].(map[string]any); comp["name"] != "pkg-"+id {
				t.Errorf("answer %s component %v, want its own, pkg-%s", id, item["component"], id)
			}
			listed := item["advisories"].([]any)
			if len(listed) != 2 {
				t.Errorf("answer %s lists %d advisories, want its two", id, len(listed))
			}
			for k, a := range listed {
				if a.(map[string]any)["advisory_id"] != fmt.Sprintf("GHSA-%s-%03d", id, k) {
					t.Errorf("answer %s advisory %d is %v, not its own", id, k, a.(map[string]any)["advisory_id"])
				}
			}
		}
	})

	t.Run("of two equal targets that cannot both fit, the higher index is withheld", func(t *testing.T) {
		t.Parallel()
		run, ids := targetRun(t, 30_000, 30_000)
		got, _ := present(t, run, ids)
		withheld(t, got, []int{1})
	})

	t.Run("the exact budget boundary, with escaped and supplementary characters", func(t *testing.T) {
		t.Parallel()
		// json.Marshal writes <, > and & as six characters each; the emoji is two UTF-16 code
		// units and four UTF-8 bytes. The target_id holds them too, so every block's id does.
		const special = "<>&\U0001F600"
		targetID := "CVE-2026-" + special
		build := func(first int) (*apiclient.CheckRun, []*string) {
			run, ids := targetRun(t, 400, 400, 400)
			for i := range run.Results {
				// No component and no evidence: nothing fills, so the result is its compact part.
				run.Results[i].Component, run.Results[i].Advisories, run.Results[i].Counts.Affected = nil, []gen.CheckAdvisory{}, 0
				run.Results[i].Target = sizedTarget(t, targetID, special, 2_000)
			}
			run.Results[0].Target = sizedTarget(t, targetID, special, first)
			return run, ids
		}
		run, ids := build(10_000)
		_, text := present(t, run, ids)
		first := 10_000 + ResultBudget - utf16Len(text)
		run, ids = build(first)
		got, text := present(t, run, ids)
		if n := utf16Len(text); n != ResultBudget || got["answered"] != float64(3) {
			t.Fatalf("at the boundary: %d characters, %v answered; want %d with every answer kept", n, got["answered"], ResultBudget)
		}
		run, ids = build(first + 1)
		got, text = present(t, run, ids)
		withheld(t, got, []int{0})
		if n := utf16Len(text); n > ResultBudget {
			t.Errorf("one past the boundary: %d characters, over %d", n, ResultBudget)
		}
	})

	t.Run("both size causes in one result, each with its code", func(t *testing.T) {
		t.Parallel()
		run, ids := targetRun(t, 400, 60_000, 400)
		// An unknown reason key the wrapper does not judge, past the reservation.
		run.Results[0].Status = gen.CheckItemResultStatusCannotEvaluate
		run.Results[0].Counts = gen.CheckCounts{CannotEvaluate: 1, CannotEvaluateByReason: map[string]int64{strings.Repeat("r", 3000): 1}}
		got, _ := present(t, run, ids)
		if !slices.Equal(indexesOf(got["unanswered"]), []int{0, 1}) || len(got["causes"].([]any)) != 2 {
			t.Fatalf("unanswered %v, causes %v; want [0 1] with two causes", indexesOf(got["unanswered"]), got["causes"])
		}
		unanswered := got["unanswered"].([]any)
		for k, want := range []string{"compact_answer_too_large", "target_budget_exceeded"} {
			if cause := causeOf(t, got, unanswered[k]); cause["kind"] != kindResultTooLarge || cause["code"] != want {
				t.Errorf("unanswered %v cause %v, want result_too_large with code %s", unanswered[k], cause, want)
			}
		}
	})

	t.Run("a wrapper refusal beside a budget-withheld answer: two causes", func(t *testing.T) {
		t.Parallel()
		// Index 0 is the oversized target; index 1 is the result the wrapper refused.
		run, ids := targetRun(t, 60_000, 400, 400)
		run.Results = slices.Delete(run.Results, 1, 2)
		// The wrapper records the refused result's own decode cause for its item, and stops the
		// run with a second decode error that counts the refused results.
		run.Unanswered = []apiclient.UnansweredItem{{Index: 1, ID: ids[1], Sent: true,
			Cause: &apiclient.DecodeError{Operation: apiclient.OpCheckComponents, Status: 200, Err: errors.New("results[1]: target block refused")}}}
		stop := &apiclient.DecodeError{Operation: apiclient.OpCheckComponents, Status: 200, Err: errors.New("1 of 3 results were refused")}
		got, _, res := presentStopped(t, run, stop, ids)
		if !res.IsError || got["kind"] != kindPartial || !slices.Equal(indexesOf(got["results"]), []int{2}) {
			t.Errorf("result (error %v) kind %v, answered %v; want a partial error answering index 2", res.IsError, got["kind"], indexesOf(got["results"]))
		}
		causes := got["causes"].([]any)
		unanswered := got["unanswered"].([]any)
		if !slices.Equal(indexesOf(unanswered), []int{0, 1}) || len(causes) != 2 {
			t.Fatalf("unanswered %v, causes %v; want [0 1] with two causes", indexesOf(unanswered), causes)
		}
		if first := causes[0].(map[string]any); first["kind"] != kindUndecodable {
			t.Errorf("first cause %v, want the stopping decode error", first)
		}
		// The refused item's decode cause has the stop's kind and status, so it is the stop's
		// entry; the withheld item points at the budget cause after it.
		if cause := causeOf(t, got, unanswered[0]); cause["kind"] != kindResultTooLarge || cause["code"] != "target_budget_exceeded" {
			t.Errorf("item 0 cause %v, want result_too_large with code target_budget_exceeded", cause)
		}
		if cause := causeOf(t, got, unanswered[1]); cause["kind"] != kindUndecodable {
			t.Errorf("item 1 cause %v, want undecodable", cause)
		}
		for k, want := range []float64{1, 0} {
			if at := unanswered[k].(map[string]any)["cause"]; at != want {
				t.Errorf("item %d points at cause %v, want %v", k, at, want)
			}
		}
	})

	t.Run("an advisory cut from the listing keeps its target record whole", func(t *testing.T) {
		t.Parallel()
		// The server lists 100 advisories, CVE-2026-00000 to CVE-2026-00099, each stored under
		// the CVE ID it names, so the evaluator's advisory_id order is the listing's order; the
		// tool shows 20. The target is the 43rd.
		const target = "CVE-2026-00042"
		s := &checkServer{answer: func(id string) gen.CheckItemResult {
			r := affectedItem(id, 100)
			for k := range r.Advisories {
				r.Advisories[k].AdvisoryId = fmt.Sprintf("CVE-2026-%05d", k)
			}
			r.Counts.Affected = 140
			r.AdvisoriesTruncated = true
			return r
		}}
		_, _, session := checkSession(t, s)
		args := checkItems("a")
		args["target_id"] = target
		got := assertPartition(t, callToolArgs(t, session, ToolCheckComponents, args), 1)
		item := got["results"].([]any)[0].(map[string]any)
		listed := item["advisories"].([]any)
		if len(listed) != checkMaxAdvisories || item["advisories_omitted"] != float64(80) {
			t.Errorf("listed %d, advisories_omitted %v; want %d and 80", len(listed), item["advisories_omitted"], checkMaxAdvisories)
		}
		for _, a := range listed {
			if a.(map[string]any)["advisory_id"] == target {
				t.Error("the target's advisory is among those shown; the test needs it cut")
			}
		}
		want := decodeObject(t, `{"id":"CVE-2026-00042","evaluated":true,"records":[{"advisory_id":"CVE-2026-00042","cve_ids":["CVE-2026-00042"],`+
			`"disposition":"affected","reason":null,"fixed_version":"1.0.1","fix_major":"same","fix_ecosystem":null,"priority":"other"}]}`)
		if !reflect.DeepEqual(item["target"], want) {
			t.Errorf("target = %v, want the whole record of the cut advisory %v", item["target"], want)
		}
	})

	t.Run("a block's records keep their order", func(t *testing.T) {
		t.Parallel()
		// Two records of one target in advisory_id order: the CVE record does not report the
		// version affected, and the distribution's tracker record is retracted.
		const target = "CVE-2026-00007"
		s := &checkServer{
			answer: func(id string) gen.CheckItemResult {
				r := notAffectedItem(id)
				r.Counts.Retracted = 1
				return r
			},
			target: func(_ gen.CheckItemResult, targetID string) *gen.CheckTarget {
				return &gen.CheckTarget{Id: targetID, Evaluated: true, Records: []gen.CheckTargetRecord{
					{AdvisoryId: targetID, CveIds: []string{targetID}, Disposition: gen.CheckTargetRecordDispositionNotAffected},
					{AdvisoryId: "UBUNTU-" + targetID, CveIds: []string{targetID}, Disposition: gen.CheckTargetRecordDispositionRetracted},
				}}
			},
		}
		_, _, session := checkSession(t, s)
		args := checkItems("n0")
		args["target_id"] = target
		got := assertPartition(t, callToolArgs(t, session, ToolCheckComponents, args), 1)
		block, _ := got["results"].([]any)[0].(map[string]any)["target"].(map[string]any)
		records, _ := block["records"].([]any)
		var order []string
		for _, r := range records {
			order = append(order, fmt.Sprint(r.(map[string]any)["advisory_id"], " ", r.(map[string]any)["disposition"]))
		}
		if want := []string{target + " not_affected", "UBUNTU-" + target + " retracted"}; !slices.Equal(order, want) {
			t.Errorf("records %v, want %v in the server's order", order, want)
		}
	})
}
