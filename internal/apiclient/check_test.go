// ABOUTME: Tests of check batching: batch bounds by count and encoded size, candidate-limit and time-limit splits per
// ABOUTME: policy, the stop rule with per-item causes, response validation, and one test per row of the merged-result table.
package apiclient_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/apiclient"
	"github.com/scarson/cvert-ops/internal/apiclient/gen"
)

// checkCall is one check request a scripted server received.
type checkCall struct {
	body []byte
	req  gen.CheckRequest
}

// checkServer answers each check request with respond(call number, request).
type checkServer struct {
	mu      sync.Mutex
	calls   []checkCall
	respond func(n int, req gen.CheckRequest, r *http.Request) (*http.Response, error)
}

func (s *checkServer) RoundTrip(r *http.Request) (*http.Response, error) {
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	var req gen.CheckRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, fmt.Errorf("check request does not decode: %w", err)
	}
	s.mu.Lock()
	n := len(s.calls)
	s.calls = append(s.calls, checkCall{body: raw, req: req})
	s.mu.Unlock()
	return s.respond(n, req, r)
}

func (s *checkServer) sizes() []int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]int, len(s.calls))
	for i, c := range s.calls {
		out[i] = len(c.req.Items)
	}
	return out
}

// batchOpts shapes one answered batch.
type batchOpts struct {
	dataComplete *bool
	feeds        []map[string]any
	exploit      map[string]any
	threshold    *float64
	results      func(results []map[string]any)
}

// okBody answers every item of req: index, the item's id, and a fixed verdict.
func okBody(req gen.CheckRequest, o batchOpts) string {
	results := make([]map[string]any, len(req.Items))
	for i, item := range req.Items {
		results[i] = map[string]any{
			"index": i, "id": item.Id, "status": "no_advisory_found", "reason": nil, "priority": nil,
			"component": nil, "data_complete": true,
			"counts":     map[string]any{"affected": 0, "cannot_evaluate": 0, "not_affected": 0, "retracted": 0, "cannot_evaluate_by_reason": map[string]any{}},
			"advisories": []any{}, "advisories_truncated": false, "warnings": []any{}, "error": nil,
			"purl_echo": item.Purl,
		}
	}
	if o.results != nil {
		o.results(results)
	}
	dataComplete := true
	if o.dataComplete != nil {
		dataComplete = *o.dataComplete
	}
	feeds := o.feeds
	if feeds == nil {
		feeds = []map[string]any{{"name": "osv", "complete": true, "last_success_at": "2026-12-01T00:00:00Z"}}
	}
	exploit := o.exploit
	if exploit == nil {
		exploit = map[string]any{"kev_last_success_at": "2026-12-10T00:00:00Z", "epss_last_success_at": "2026-12-10T00:00:00Z", "epss_score_date": "2026-12-10", "stale": false}
	}
	threshold := 0.1
	if req.EpssThreshold != nil {
		threshold = *req.EpssThreshold
	}
	if o.threshold != nil {
		threshold = *o.threshold
	}
	raw, _ := json.Marshal(map[string]any{
		"data_complete": dataComplete, "feeds": feeds, "exploit_data": exploit,
		"priority_epss_threshold": threshold, "results": results,
	})
	return string(raw)
}

func okResponse(r *http.Request, req gen.CheckRequest, o batchOpts) *http.Response {
	return jsonResponse(r, http.StatusOK, okBody(req, o))
}

// purlItems returns n items with distinct purls and ids.
func purlItems(n int) []gen.CheckItem {
	items := make([]gen.CheckItem, n)
	for i := range items {
		items[i] = gen.CheckItem{Purl: ptr(fmt.Sprintf("pkg:npm/p%d@1.0.0", i)), Id: ptr(fmt.Sprintf("id-%d", i))}
	}
	return items
}

func runCheck(t *testing.T, s *checkServer, p apiclient.Policy, req gen.CheckRequest) (*apiclient.CheckRun, error) {
	t.Helper()
	c := inProcessClient(t, s)
	return c.CheckComponents(apiclient.NewExecution(t.Context(), testPolicy(p, newFakeClock())), orgID, req)
}

// allAnswered answers every request in full.
func allAnswered() *checkServer {
	return &checkServer{respond: func(_ int, req gen.CheckRequest, r *http.Request) (*http.Response, error) {
		return okResponse(r, req, batchOpts{}), nil
	}}
}

// candidateLimitAbove answers 422 candidate_limit_exceeded to a batch with more
// than max items and answers smaller ones.
func candidateLimitAbove(maxItems int) *checkServer {
	return &checkServer{respond: func(_ int, req gen.CheckRequest, r *http.Request) (*http.Response, error) {
		if len(req.Items) > maxItems {
			return problemResponse(r, 422, apiclient.ProblemTypeCandidateLimit, ""), nil
		}
		return okResponse(r, req, batchOpts{}), nil
	}}
}

func answeredIndexes(run *apiclient.CheckRun) []int64 {
	var out []int64
	for _, r := range run.Results {
		out = append(out, r.Index)
	}
	return out
}

func unansweredIndexes(run *apiclient.CheckRun) []int {
	var out []int
	for _, u := range run.Unanswered {
		out = append(out, u.Index)
	}
	return out
}

func TestCheckEmptyInputRefused(t *testing.T) {
	s := allAnswered()
	for _, items := range [][]gen.CheckItem{nil, {}} {
		_, err := runCheck(t, s, apiclient.MCPPolicy(), gen.CheckRequest{Items: items})
		var ie *apiclient.InputError
		if !errors.As(err, &ie) {
			t.Errorf("items %v: err = %v, want an InputError", items, err)
		}
	}
	if len(s.sizes()) != 0 {
		t.Fatalf("an empty check sent %d requests", len(s.sizes()))
	}
}

func TestCheckBatchesByItemCount(t *testing.T) {
	for _, tc := range []struct {
		n     int
		sizes []int
	}{{500, []int{500}}, {501, []int{500, 1}}, {1001, []int{500, 500, 1}}} {
		s := allAnswered()
		run, err := runCheck(t, s, apiclient.CLIPolicy(time.Minute), gen.CheckRequest{Items: purlItems(tc.n)})
		if err != nil {
			t.Fatalf("%d items: %v", tc.n, err)
		}
		if !slices.Equal(s.sizes(), tc.sizes) {
			t.Errorf("%d items: batch sizes %v, want %v", tc.n, s.sizes(), tc.sizes)
		}
		if len(run.Results) != tc.n || len(run.Unanswered) != 0 {
			t.Fatalf("%d items: %d results, %d unanswered", tc.n, len(run.Results), len(run.Unanswered))
		}
		for i, r := range run.Results {
			if r.Index != int64(i) || r.Id == nil || *r.Id != fmt.Sprintf("id-%d", i) {
				t.Fatalf("%d items: result %d has index %d id %v", tc.n, i, r.Index, r.Id)
			}
		}
	}
}

func TestCheckBatchSizeMeasuredOnEncodedRequest(t *testing.T) {
	// Items of about 2 KiB each: the 900 KiB bound, not the 500-item one, cuts.
	items := make([]gen.CheckItem, 1000)
	for i := range items {
		items[i] = gen.CheckItem{Purl: ptr(fmt.Sprintf("pkg:npm/%s@%d", strings.Repeat("a", 2000+i%7), i)), Id: ptr(fmt.Sprintf("<%d>&", i))}
	}
	s := allAnswered()
	run, err := runCheck(t, s, apiclient.CLIPolicy(time.Minute), gen.CheckRequest{Items: items, EpssThreshold: ptr(0.25)})
	if err != nil {
		t.Fatal(err)
	}
	if len(run.Results) != len(items) {
		t.Fatalf("%d results, want %d", len(run.Results), len(items))
	}
	s.mu.Lock()
	calls := append([]checkCall(nil), s.calls...)
	s.mu.Unlock()
	if len(calls) < 2 {
		t.Fatalf("%d requests, want the size bound to cut several", len(calls))
	}
	next := 0
	for i, call := range calls {
		if len(call.body) > apiclient.MaxCheckBatchBytes {
			t.Errorf("request %d has %d bytes, over the %d bound", i, len(call.body), apiclient.MaxCheckBatchBytes)
		}
		if call.req.EpssThreshold == nil || *call.req.EpssThreshold != 0.25 {
			t.Errorf("request %d lost the request-level epss_threshold", i)
		}
		next += len(call.req.Items)
		if i < len(calls)-1 {
			one, _ := json.Marshal(items[next])
			if len(call.body)+1+len(one) <= apiclient.MaxCheckBatchBytes {
				t.Errorf("request %d (%d bytes) had room for the next item (%d bytes)", i, len(call.body), len(one))
			}
		}
	}
}

func TestCheckItemOverSizeBoundAloneUnanswered(t *testing.T) {
	items := purlItems(3)
	items[1].Purl = ptr("pkg:npm/" + strings.Repeat("b", apiclient.MaxCheckBatchBytes) + "@1")
	s := allAnswered()
	run, err := runCheck(t, s, apiclient.CLIPolicy(time.Minute), gen.CheckRequest{Items: items})
	if err != nil {
		t.Fatalf("err = %v, want none: an item over the bound alone is unanswered, not a stop", err)
	}
	if !slices.Equal(answeredIndexes(run), []int64{0, 2}) || len(run.Unanswered) != 1 {
		t.Fatalf("answered %v, unanswered %+v", answeredIndexes(run), run.Unanswered)
	}
	u := run.Unanswered[0]
	var ie *apiclient.InputError
	if u.Index != 1 || u.Sent || u.ID == nil || *u.ID != "id-1" || !errors.As(u.Cause, &ie) {
		t.Fatalf("unanswered = %+v, want index 1, its id, not sent, an InputError", u)
	}
	for _, size := range s.sizes() {
		if size != 2 {
			t.Fatalf("batch sizes %v, want one batch of the two small items", s.sizes())
		}
	}
}

func TestCheckResultsOnlyIndexRewritten(t *testing.T) {
	s := candidateLimitAbove(1)
	run, err := runCheck(t, s, apiclient.CLIPolicy(time.Minute), gen.CheckRequest{Items: purlItems(3)})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(answeredIndexes(run), []int64{0, 1, 2}) {
		t.Fatalf("indexes %v, want 0 1 2 in input order", answeredIndexes(run))
	}
	for i, r := range run.Results {
		var single gen.CheckResults
		_ = json.Unmarshal([]byte(okBody(gen.CheckRequest{Items: purlItems(3)[i : i+1]}, batchOpts{})), &single)
		want := single.Results[0]
		want.Index = int64(i)
		gotJSON, _ := json.Marshal(r)
		wantJSON, _ := json.Marshal(want)
		if string(gotJSON) != string(wantJSON) {
			t.Errorf("result %d = %s, want the server's item with only index changed: %s", i, gotJSON, wantJSON)
		}
	}
}

func TestCheckInvalidResultIndexesAreAClientError(t *testing.T) {
	cases := map[string]func(results []map[string]any) []map[string]any{
		"duplicate": func(rs []map[string]any) []map[string]any { rs[1]["index"] = 0; return rs },
		"missing":   func(rs []map[string]any) []map[string]any { return rs[:1] },
		"extra":     func(rs []map[string]any) []map[string]any { return append(rs, rs[0]) },
		"out of range": func(rs []map[string]any) []map[string]any {
			rs[1]["index"] = 5
			return rs
		},
		"no index": func(rs []map[string]any) []map[string]any { delete(rs[0], "index"); return rs },
		"null index": func(rs []map[string]any) []map[string]any {
			rs[0]["index"] = nil
			return rs
		},
	}
	for name, change := range cases {
		s := &checkServer{respond: func(_ int, req gen.CheckRequest, r *http.Request) (*http.Response, error) {
			var body map[string]any
			_ = json.Unmarshal([]byte(okBody(req, batchOpts{})), &body)
			rs := make([]map[string]any, 0)
			for _, x := range body["results"].([]any) {
				rs = append(rs, x.(map[string]any))
			}
			body["results"] = change(rs)
			raw, _ := json.Marshal(body)
			return jsonResponse(r, 200, string(raw)), nil
		}}
		run, err := runCheck(t, s, apiclient.CLIPolicy(time.Minute), gen.CheckRequest{Items: purlItems(2)})
		var de *apiclient.DecodeError
		if !errors.As(err, &de) {
			t.Errorf("%s: err = %v, want a DecodeError", name, err)
			continue
		}
		if run == nil || len(run.Results) != 0 || len(run.Unanswered) != 2 || !run.Unanswered[0].Sent {
			t.Errorf("%s: run = %+v, want both items unanswered and sent", name, run)
		}
	}
}

func TestCheckMissingTopLevelFieldsAreAClientError(t *testing.T) {
	for _, field := range []string{"data_complete", "feeds", "exploit_data", "priority_epss_threshold", "results"} {
		s := &checkServer{respond: func(_ int, req gen.CheckRequest, r *http.Request) (*http.Response, error) {
			var body map[string]any
			_ = json.Unmarshal([]byte(okBody(req, batchOpts{})), &body)
			delete(body, field)
			raw, _ := json.Marshal(body)
			return jsonResponse(r, 200, string(raw)), nil
		}}
		_, err := runCheck(t, s, apiclient.CLIPolicy(time.Minute), gen.CheckRequest{Items: purlItems(1)})
		var de *apiclient.DecodeError
		if !errors.As(err, &de) {
			t.Errorf("no %s: err = %v, want a DecodeError", field, err)
		}
	}
	for _, change := range []func(b batchOpts) batchOpts{
		func(b batchOpts) batchOpts { b.exploit = map[string]any{"kev_last_success_at": nil}; return b },
		func(b batchOpts) batchOpts { b.feeds = []map[string]any{{"name": "osv"}}; return b },
	} {
		s := &checkServer{respond: func(_ int, req gen.CheckRequest, r *http.Request) (*http.Response, error) {
			return okResponse(r, req, change(batchOpts{})), nil
		}}
		_, err := runCheck(t, s, apiclient.CLIPolicy(time.Minute), gen.CheckRequest{Items: purlItems(1)})
		var de *apiclient.DecodeError
		if !errors.As(err, &de) {
			t.Errorf("missing stale or feed complete: err = %v, want a DecodeError", err)
		}
	}
}

func TestCheckCandidateLimitSplitsInHalvesRecursively(t *testing.T) {
	for name, p := range map[string]apiclient.Policy{"mcp": apiclient.MCPPolicy(), "cli": apiclient.CLIPolicy(time.Minute)} {
		s := candidateLimitAbove(1)
		run, err := runCheck(t, s, p, gen.CheckRequest{Items: purlItems(4)})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if want := []int{4, 2, 1, 1, 2, 1, 1}; !slices.Equal(s.sizes(), want) {
			t.Errorf("%s: batch sizes %v, want %v", name, s.sizes(), want)
		}
		if len(run.Results) != 4 || len(run.Unanswered) != 0 {
			t.Errorf("%s: %d answered, %d unanswered", name, len(run.Results), len(run.Unanswered))
		}
	}
}

func TestCheckSingleItemOverCandidateLimitUnanswered(t *testing.T) {
	s := &checkServer{respond: func(_ int, req gen.CheckRequest, r *http.Request) (*http.Response, error) {
		for _, it := range req.Items {
			if *it.Id == "id-1" {
				return problemResponse(r, 422, apiclient.ProblemTypeCandidateLimit, ""), nil
			}
		}
		return okResponse(r, req, batchOpts{}), nil
	}}
	run, err := runCheck(t, s, apiclient.MCPPolicy(), gen.CheckRequest{Items: purlItems(4)})
	if err != nil {
		t.Fatalf("err = %v, want none", err)
	}
	if !slices.Equal(answeredIndexes(run), []int64{0, 2, 3}) || !slices.Equal(unansweredIndexes(run), []int{1}) {
		t.Fatalf("answered %v unanswered %v", answeredIndexes(run), unansweredIndexes(run))
	}
	if u := run.Unanswered[0]; !u.Sent || !apiclient.IsCandidateLimit(u.Cause) || *u.ID != "id-1" {
		t.Fatalf("unanswered = %+v", u)
	}
}

func TestCheckTimeLimitUnderMCPPolicyNeverSplits(t *testing.T) {
	s := &checkServer{respond: func(_ int, _ gen.CheckRequest, r *http.Request) (*http.Response, error) {
		return problemResponse(r, 503, apiclient.ProblemTypeCheckTimeLimit, "1"), nil
	}}
	run, err := runCheck(t, s, apiclient.MCPPolicy(), gen.CheckRequest{Items: purlItems(4)})
	if err != nil {
		t.Fatalf("err = %v, want none: time-limited items are unanswered", err)
	}
	if !slices.Equal(s.sizes(), []int{4}) {
		t.Fatalf("batch sizes %v, want exactly one request", s.sizes())
	}
	if len(run.Unanswered) != 4 {
		t.Fatalf("%d unanswered, want 4", len(run.Unanswered))
	}
	for _, u := range run.Unanswered {
		if !u.Sent || !apiclient.IsCheckTimeLimit(u.Cause) {
			t.Errorf("unanswered %+v, want sent with the time-limit problem", u)
		}
	}
}

func TestCheckTimeLimitUnderCLIPolicySplitsOncePerBranch(t *testing.T) {
	s := &checkServer{respond: func(_ int, req gen.CheckRequest, r *http.Request) (*http.Response, error) {
		if len(req.Items) > 1 {
			return problemResponse(r, 503, apiclient.ProblemTypeCheckTimeLimit, ""), nil
		}
		return okResponse(r, req, batchOpts{}), nil
	}}
	run, err := runCheck(t, s, apiclient.CLIPolicy(time.Minute), gen.CheckRequest{Items: purlItems(4)})
	if err != nil {
		t.Fatal(err)
	}
	if want := []int{4, 2, 2}; !slices.Equal(s.sizes(), want) {
		t.Fatalf("batch sizes %v, want %v: each half is not split again", s.sizes(), want)
	}
	if len(run.Results) != 0 || len(run.Unanswered) != 4 {
		t.Fatalf("%d answered, %d unanswered", len(run.Results), len(run.Unanswered))
	}
}

func TestCheckCandidateSplitDoesNotRestoreTimeSplit(t *testing.T) {
	// 8 items: time limit at 8, candidate limit at 4, time limit again at 2.
	s := &checkServer{respond: func(_ int, req gen.CheckRequest, r *http.Request) (*http.Response, error) {
		switch len(req.Items) {
		case 8, 2:
			return problemResponse(r, 503, apiclient.ProblemTypeCheckTimeLimit, ""), nil
		case 4:
			return problemResponse(r, 422, apiclient.ProblemTypeCandidateLimit, ""), nil
		}
		return okResponse(r, req, batchOpts{}), nil
	}}
	run, err := runCheck(t, s, apiclient.CLIPolicy(time.Minute), gen.CheckRequest{Items: purlItems(8)})
	if err != nil {
		t.Fatal(err)
	}
	if want := []int{8, 4, 2, 2, 4, 2, 2}; !slices.Equal(s.sizes(), want) {
		t.Fatalf("batch sizes %v, want %v", s.sizes(), want)
	}
	if len(run.Unanswered) != 8 {
		t.Fatalf("%d unanswered, want 8", len(run.Unanswered))
	}
}

func TestCheckTimeSplitAllowedAfterCandidateSplit(t *testing.T) {
	s := &checkServer{respond: func(_ int, req gen.CheckRequest, r *http.Request) (*http.Response, error) {
		switch len(req.Items) {
		case 4:
			return problemResponse(r, 422, apiclient.ProblemTypeCandidateLimit, ""), nil
		case 2:
			return problemResponse(r, 503, apiclient.ProblemTypeCheckTimeLimit, ""), nil
		}
		return okResponse(r, req, batchOpts{}), nil
	}}
	run, err := runCheck(t, s, apiclient.CLIPolicy(time.Minute), gen.CheckRequest{Items: purlItems(4)})
	if err != nil {
		t.Fatal(err)
	}
	if want := []int{4, 2, 1, 1, 2, 1, 1}; !slices.Equal(s.sizes(), want) {
		t.Fatalf("batch sizes %v, want %v", s.sizes(), want)
	}
	if len(run.Results) != 4 {
		t.Fatalf("%d answered, want 4", len(run.Results))
	}
}

func TestCheckOtherFailuresStopTheRun(t *testing.T) {
	cases := map[string]func(r *http.Request) *http.Response{
		"proxy 503":   func(r *http.Request) *http.Response { return textResponse(r, 503, "text/html", "<h1>down</h1>") },
		"untyped 503": func(r *http.Request) *http.Response { return problemResponse(r, 503, "", "") },
		"500 candidate type": func(r *http.Request) *http.Response {
			return problemResponse(r, 500, apiclient.ProblemTypeCandidateLimit, "")
		},
		"422 other type": func(r *http.Request) *http.Response { return problemResponse(r, 422, "about:blank", "") },
		"401":            func(r *http.Request) *http.Response { return problemResponse(r, 401, "", "") },
	}
	for name, respond := range cases {
		s := &checkServer{respond: func(_ int, _ gen.CheckRequest, r *http.Request) (*http.Response, error) {
			return respond(r), nil
		}}
		run, err := runCheck(t, s, apiclient.CLIPolicy(time.Minute), gen.CheckRequest{Items: purlItems(501)})
		var p *apiclient.Problem
		if !errors.As(err, &p) {
			t.Errorf("%s: err = %v, want the problem", name, err)
			continue
		}
		if !slices.Equal(s.sizes(), []int{500}) {
			t.Errorf("%s: batch sizes %v, want one request and no split", name, s.sizes())
		}
		if run == nil || len(run.Unanswered) != 501 {
			t.Errorf("%s: run %+v, want every item unanswered", name, run)
			continue
		}
		for _, u := range run.Unanswered {
			if u.Sent != (u.Index < 500) || !errors.Is(u.Cause, err) {
				t.Errorf("%s: unanswered %d sent %v cause %v", name, u.Index, u.Sent, u.Cause)
				break
			}
		}
	}
}

func TestCheckStopKeepsAnsweredItemsAndEachCause(t *testing.T) {
	// [0..3] 422; [0,1] 422; [0] answered; [1] 422 alone; [2,3] 401: stop.
	s := &checkServer{respond: func(_ int, req gen.CheckRequest, r *http.Request) (*http.Response, error) {
		ids := ""
		for _, it := range req.Items {
			ids += *it.Id + ","
		}
		switch ids {
		case "id-0,id-1,id-2,id-3,", "id-0,id-1,", "id-1,":
			return problemResponse(r, 422, apiclient.ProblemTypeCandidateLimit, ""), nil
		case "id-2,id-3,":
			return problemResponse(r, 401, "", ""), nil
		}
		return okResponse(r, req, batchOpts{}), nil
	}}
	run, err := runCheck(t, s, apiclient.CLIPolicy(time.Minute), gen.CheckRequest{Items: purlItems(4)})
	var p *apiclient.Problem
	if !errors.As(err, &p) || p.Status != 401 {
		t.Fatalf("err = %v, want the 401", err)
	}
	if run == nil {
		t.Fatal("a stopped run returned no merged result")
	}
	if !slices.Equal(answeredIndexes(run), []int64{0}) || !slices.Equal(unansweredIndexes(run), []int{1, 2, 3}) {
		t.Fatalf("answered %v unanswered %v", answeredIndexes(run), unansweredIndexes(run))
	}
	if !apiclient.IsCandidateLimit(run.Unanswered[0].Cause) {
		t.Errorf("item 1 cause = %v, want the candidate limit", run.Unanswered[0].Cause)
	}
	for _, u := range run.Unanswered[1:] {
		if !errors.Is(u.Cause, err) || !u.Sent || u.ID == nil {
			t.Errorf("item %d: %+v, want the 401, sent, with its id", u.Index, u)
		}
	}
	if run.DataComplete {
		t.Error("data_complete is true with unanswered items")
	}
}

func TestCheckLaterBatchesOfAStoppedRunAreNotSent(t *testing.T) {
	s := &checkServer{respond: func(n int, req gen.CheckRequest, r *http.Request) (*http.Response, error) {
		if n == 1 {
			return problemResponse(r, 403, apiclient.ProblemTypeKeyScope, ""), nil
		}
		return okResponse(r, req, batchOpts{}), nil
	}}
	run, err := runCheck(t, s, apiclient.CLIPolicy(time.Minute), gen.CheckRequest{Items: purlItems(1001)})
	if !apiclient.IsKeyScope(err) || !slices.Equal(s.sizes(), []int{500, 500}) {
		t.Fatalf("err %v, sizes %v", err, s.sizes())
	}
	if len(run.Results) != 500 || len(run.Unanswered) != 501 {
		t.Fatalf("%d answered, %d unanswered", len(run.Results), len(run.Unanswered))
	}
	last := run.Unanswered[len(run.Unanswered)-1]
	if last.Index != 1000 || last.Sent || !errors.Is(last.Cause, err) {
		t.Fatalf("last unanswered = %+v, want index 1000, not sent, the stopping error", last)
	}
	if !run.Unanswered[0].Sent {
		t.Fatalf("an item of the refused batch is not marked sent")
	}
}

func TestCheckContextCheckedBeforeSplit(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := &checkServer{respond: func(_ int, _ gen.CheckRequest, r *http.Request) (*http.Response, error) {
		cancel()
		return problemResponse(r, 503, apiclient.ProblemTypeCheckTimeLimit, ""), nil
	}}
	c := inProcessClient(t, s)
	run, err := c.CheckComponents(apiclient.NewExecution(ctx, testPolicy(apiclient.CLIPolicy(time.Minute), newFakeClock())), orgID, gen.CheckRequest{Items: purlItems(4)})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if !slices.Equal(s.sizes(), []int{4}) || run == nil || len(run.Unanswered) != 4 {
		t.Fatalf("sizes %v run %+v, want one request and every item unanswered", s.sizes(), run)
	}
}

func TestCheckBusyRetriedUnderMCPPolicy(t *testing.T) {
	s := &checkServer{respond: func(n int, req gen.CheckRequest, r *http.Request) (*http.Response, error) {
		if n == 0 {
			return problemResponse(r, 503, apiclient.ProblemTypeCheckBusy, "1"), nil
		}
		return okResponse(r, req, batchOpts{}), nil
	}}
	run, err := runCheck(t, s, apiclient.MCPPolicy(), gen.CheckRequest{Items: purlItems(3)})
	if err != nil || len(run.Results) != 3 || !slices.Equal(s.sizes(), []int{3, 3}) {
		t.Fatalf("err %v sizes %v, want the busy batch resent whole and answered", err, s.sizes())
	}
}

func TestCheckRateLimitByPolicy(t *testing.T) {
	limited := func() *checkServer {
		return &checkServer{respond: func(n int, req gen.CheckRequest, r *http.Request) (*http.Response, error) {
			if n == 0 {
				return problemResponse(r, 429, apiclient.ProblemTypeRateLimited, "2"), nil
			}
			return okResponse(r, req, batchOpts{}), nil
		}}
	}
	s := limited()
	run, err := runCheck(t, s, apiclient.MCPPolicy(), gen.CheckRequest{Items: purlItems(2)})
	var p *apiclient.Problem
	if !apiclient.IsRateLimited(err) || !errors.As(err, &p) || p.RetryAfter != 2*time.Second || len(s.sizes()) != 1 {
		t.Fatalf("MCP: err %v after %d requests, want the 429 at once with Retry-After 2s", err, len(s.sizes()))
	}
	if run == nil || len(run.Unanswered) != 2 {
		t.Fatalf("MCP: run %+v, want the items unanswered", run)
	}
	s = limited()
	run, err = runCheck(t, s, apiclient.CLIPolicy(time.Minute), gen.CheckRequest{Items: purlItems(2)})
	if err != nil || len(run.Results) != 2 || len(s.sizes()) != 2 {
		t.Fatalf("CLI: err %v after %d requests, want the 429 waited for and answered", err, len(s.sizes()))
	}
}

func TestCheckConnectionFailureRetriedOnce(t *testing.T) {
	s := &checkServer{respond: func(n int, req gen.CheckRequest, r *http.Request) (*http.Response, error) {
		if n == 0 {
			return refused()(r)
		}
		return okResponse(r, req, batchOpts{}), nil
	}}
	run, err := runCheck(t, s, apiclient.MCPPolicy(), gen.CheckRequest{Items: purlItems(2)})
	if err != nil || !run.Retried || len(run.Results) != 2 || len(s.sizes()) != 2 {
		t.Fatalf("err %v retried %v after %d requests", err, run != nil && run.Retried, len(s.sizes()))
	}
}

func TestCheckResponseOverLimit(t *testing.T) {
	s := &checkServer{respond: func(_ int, _ gen.CheckRequest, r *http.Request) (*http.Response, error) {
		return sizedResponse(r, 503, `{"type":"urn:cvert:error:check_busy"}`, apiclient.MaxCheckResponseBytes+1, nil), nil
	}}
	run, err := runCheck(t, s, apiclient.CLIPolicy(time.Minute), gen.CheckRequest{Items: purlItems(2)})
	var tl *apiclient.BodyTooLargeError
	if !errors.As(err, &tl) || tl.Limit != apiclient.MaxCheckResponseBytes {
		t.Fatalf("err = %v, want BodyTooLargeError at the check limit", err)
	}
	if len(s.sizes()) != 1 || run == nil || len(run.Unanswered) != 2 {
		t.Fatalf("%d requests, run %+v; want one request and both items unanswered", len(s.sizes()), run)
	}
}

func TestCheckUnknownEnumKeptAndReported(t *testing.T) {
	s := &checkServer{respond: func(_ int, req gen.CheckRequest, r *http.Request) (*http.Response, error) {
		return okResponse(r, req, batchOpts{results: func(rs []map[string]any) {
			rs[1]["status"] = "probably_fine"
			rs[1]["priority"] = "urgent"
		}}), nil
	}}
	run, err := runCheck(t, s, apiclient.MCPPolicy(), gen.CheckRequest{Items: purlItems(2)})
	if err != nil {
		t.Fatal(err)
	}
	if string(run.Results[1].Status) != "probably_fine" {
		t.Fatalf("status = %q, want it kept as received", run.Results[1].Status)
	}
	want := []apiclient.UnsupportedValue{{Path: "results[1].priority", Value: "urgent"}, {Path: "results[1].status", Value: "probably_fine"}}
	if !slices.Equal(sortedUnsupported(run.Unsupported), want) {
		t.Fatalf("Unsupported = %v, want %v", run.Unsupported, want)
	}
}

// Merged-result table, one test per row.

// twoBatches answers two items in two batches (the first request is refused
// with the candidate limit), shaping each batch with opts[i].
func twoBatches(t *testing.T, opts [2]batchOpts) (*apiclient.CheckRun, error) {
	t.Helper()
	s := &checkServer{respond: func(_ int, req gen.CheckRequest, r *http.Request) (*http.Response, error) {
		if len(req.Items) > 1 {
			return problemResponse(r, 422, apiclient.ProblemTypeCandidateLimit, ""), nil
		}
		batch := 0
		if *req.Items[0].Id == "id-1" {
			batch = 1
		}
		return okResponse(r, req, opts[batch]), nil
	}}
	return runCheck(t, s, apiclient.CLIPolicy(time.Minute), gen.CheckRequest{Items: purlItems(2)})
}

func TestCheckMergeResults(t *testing.T) {
	run, err := twoBatches(t, [2]batchOpts{})
	if err != nil || !slices.Equal(answeredIndexes(run), []int64{0, 1}) {
		t.Fatalf("err %v, indexes %v", err, answeredIndexes(run))
	}
}

func TestCheckMergeDataComplete(t *testing.T) {
	no := false
	run, err := twoBatches(t, [2]batchOpts{})
	if err != nil || !run.DataComplete {
		t.Errorf("all batches complete: data_complete %v (err %v), want true", run.DataComplete, err)
	}
	run, err = twoBatches(t, [2]batchOpts{{}, {dataComplete: &no}})
	if err != nil || run.DataComplete {
		t.Errorf("one batch incomplete: data_complete %v (err %v), want false", run.DataComplete, err)
	}
	s := &checkServer{respond: func(_ int, req gen.CheckRequest, r *http.Request) (*http.Response, error) {
		if len(req.Items) > 1 || *req.Items[0].Id == "id-1" {
			return problemResponse(r, 422, apiclient.ProblemTypeCandidateLimit, ""), nil
		}
		return okResponse(r, req, batchOpts{}), nil
	}}
	run, err = runCheck(t, s, apiclient.CLIPolicy(time.Minute), gen.CheckRequest{Items: purlItems(2)})
	if err != nil || run.DataComplete || len(run.Unanswered) != 1 {
		t.Errorf("complete batch with an unanswered item: data_complete %v (err %v), want false", run.DataComplete, err)
	}
}

func TestCheckMergeFeeds(t *testing.T) {
	run, err := twoBatches(t, [2]batchOpts{
		{feeds: []map[string]any{
			{"name": "osv", "complete": true, "last_success_at": "2026-12-05T00:00:00Z"},
			{"name": "nvd", "complete": true, "last_success_at": "2026-12-03T00:00:00Z"},
		}},
		{feeds: []map[string]any{
			{"name": "osv", "complete": false, "last_success_at": "2026-12-04T00:00:00Z"},
			{"name": "ghsa", "complete": true, "last_success_at": nil},
			{"name": "nvd", "complete": true, "last_success_at": "2026-12-06T00:00:00Z"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	type feed struct {
		name     string
		complete bool
		last     string
	}
	var got []feed
	for _, f := range run.Feeds {
		last := "null"
		if f.LastSuccessAt != nil {
			last = f.LastSuccessAt.UTC().Format(time.RFC3339)
		}
		got = append(got, feed{f.Name, f.Complete, last})
	}
	want := []feed{
		{"ghsa", true, "null"},
		{"nvd", true, "2026-12-03T00:00:00Z"},
		{"osv", false, "2026-12-04T00:00:00Z"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("feeds = %v, want %v", got, want)
	}
}

func TestCheckMergeExploitStale(t *testing.T) {
	stale := map[string]any{"kev_last_success_at": "2026-12-10T00:00:00Z", "epss_last_success_at": "2026-12-10T00:00:00Z", "epss_score_date": "2026-12-10", "stale": true}
	run, err := twoBatches(t, [2]batchOpts{{}, {exploit: stale}})
	if err != nil || run.ExploitData == nil || !run.ExploitData.Stale {
		t.Fatalf("one batch stale: %+v (err %v), want stale true", run.ExploitData, err)
	}
	run, err = twoBatches(t, [2]batchOpts{})
	if err != nil || run.ExploitData == nil || run.ExploitData.Stale {
		t.Fatalf("no batch stale: %+v (err %v), want stale false", run.ExploitData, err)
	}
}

func TestCheckMergeExploitTimestamps(t *testing.T) {
	a := map[string]any{"kev_last_success_at": "2026-12-09T00:00:00Z", "epss_last_success_at": "2026-12-11T00:00:00Z", "epss_score_date": "2026-12-08", "stale": false}
	b := map[string]any{"kev_last_success_at": "2026-12-10T00:00:00Z", "epss_last_success_at": "2026-12-07T00:00:00Z", "epss_score_date": "2026-12-09", "stale": false}
	run, err := twoBatches(t, [2]batchOpts{{exploit: a}, {exploit: b}})
	if err != nil {
		t.Fatal(err)
	}
	e := run.ExploitData
	if e.KevLastSuccessAt.UTC().Format(time.DateOnly) != "2026-12-09" || e.EpssLastSuccessAt.UTC().Format(time.DateOnly) != "2026-12-07" || e.EpssScoreDate.String() != "2026-12-08" {
		t.Fatalf("exploit data = kev %v epss %v date %v, want the earliest of each", e.KevLastSuccessAt, e.EpssLastSuccessAt, e.EpssScoreDate)
	}
	b = map[string]any{"kev_last_success_at": nil, "epss_last_success_at": "2026-12-07T00:00:00Z", "epss_score_date": nil, "stale": false}
	run, err = twoBatches(t, [2]batchOpts{{exploit: a}, {exploit: b}})
	if err != nil {
		t.Fatal(err)
	}
	if e := run.ExploitData; e.KevLastSuccessAt != nil || e.EpssScoreDate != nil || e.EpssLastSuccessAt == nil {
		t.Fatalf("exploit data = %+v, want kev and score date null because one batch said null", e)
	}
}

func TestCheckMergeThreshold(t *testing.T) {
	run, err := twoBatches(t, [2]batchOpts{})
	if err != nil || run.PriorityEpssThreshold == nil || *run.PriorityEpssThreshold != 0.1 {
		t.Fatalf("threshold = %v (err %v), want 0.1", run.PriorityEpssThreshold, err)
	}
	run, err = twoBatches(t, [2]batchOpts{{}, {threshold: ptr(0.2)}})
	var de *apiclient.DecodeError
	if !errors.As(err, &de) {
		t.Fatalf("differing thresholds: err = %v, want a DecodeError", err)
	}
	if run == nil || len(run.Results) != 1 || len(run.Unanswered) != 1 {
		t.Fatalf("differing thresholds: run %+v, want the first batch kept and the second unanswered", run)
	}
}

func TestCheckMergeUnanswered(t *testing.T) {
	s := &checkServer{respond: func(_ int, req gen.CheckRequest, r *http.Request) (*http.Response, error) {
		if len(req.Items) > 1 || *req.Items[0].Id == "id-0" {
			return problemResponse(r, 422, apiclient.ProblemTypeCandidateLimit, ""), nil
		}
		return okResponse(r, req, batchOpts{}), nil
	}}
	run, err := runCheck(t, s, apiclient.CLIPolicy(time.Minute), gen.CheckRequest{Items: purlItems(2)})
	if err != nil {
		t.Fatal(err)
	}
	if len(run.Unanswered) != 1 {
		t.Fatalf("unanswered = %+v", run.Unanswered)
	}
	u := run.Unanswered[0]
	if u.Index != 0 || u.ID == nil || *u.ID != "id-0" || !u.Sent || !apiclient.IsCandidateLimit(u.Cause) {
		t.Fatalf("unanswered = %+v, want index 0, id-0, sent, the candidate-limit problem", u)
	}
	raw, err := json.Marshal(run)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"unanswered":[{"index":0,"id":"id-0","sent":true}]`) {
		t.Fatalf("JSON = %s", raw)
	}
}

func TestCheckNoAnsweredBatchLeavesExploitAndThresholdAbsent(t *testing.T) {
	s := &checkServer{respond: func(_ int, _ gen.CheckRequest, r *http.Request) (*http.Response, error) {
		return problemResponse(r, 422, apiclient.ProblemTypeCandidateLimit, ""), nil
	}}
	run, err := runCheck(t, s, apiclient.MCPPolicy(), gen.CheckRequest{Items: purlItems(1)})
	if err != nil {
		t.Fatal(err)
	}
	if run.ExploitData != nil || run.PriorityEpssThreshold != nil || run.DataComplete || len(run.Results) != 0 {
		t.Fatalf("run = %+v, want no exploit data, no threshold", run)
	}
	raw, _ := json.Marshal(run)
	if strings.Contains(string(raw), "exploit_data") || strings.Contains(string(raw), "priority_epss_threshold") {
		t.Fatalf("JSON has the absent fields: %s", raw)
	}
}

// rawCheckServer answers every check request with body(req).
func rawCheckServer(body func(req gen.CheckRequest) string) *checkServer {
	return &checkServer{respond: func(_ int, req gen.CheckRequest, r *http.Request) (*http.Response, error) {
		return jsonResponse(r, 200, body(req)), nil
	}}
}

// withResults replaces the results array of a valid answer to req.
func withResults(req gen.CheckRequest, results string) string {
	var body map[string]json.RawMessage
	_ = json.Unmarshal([]byte(okBody(req, batchOpts{})), &body)
	body["results"] = json.RawMessage(results)
	raw, _ := json.Marshal(body)
	return string(raw)
}

const resultFields = `"id":null,"status":"no_advisory_found","reason":null,"priority":null,"component":null,"data_complete":true,` +
	`"counts":{"affected":0,"cannot_evaluate":0,"not_affected":0,"retracted":0,"cannot_evaluate_by_reason":{}},` +
	`"advisories":[],"advisories_truncated":false,"warnings":[],"error":null`

func TestCheckAmbiguousMemberNamesRefused(t *testing.T) {
	cases := map[string]func(req gen.CheckRequest) string{
		"index in two cases": func(req gen.CheckRequest) string {
			return withResults(req, `[{"index":0,"INDEX":1,`+resultFields+`},{"index":1,"INDEX":0,`+resultFields+`}]`)
		},
		"index only in another case": func(req gen.CheckRequest) string {
			return withResults(req, `[{"Index":0,`+resultFields+`},{"Index":1,`+resultFields+`}]`)
		},
		"repeated index": func(req gen.CheckRequest) string {
			return withResults(req, `[{"index":0,"index":1,`+resultFields+`},{"index":1,`+resultFields+`}]`)
		},
		"results in two cases": func(req gen.CheckRequest) string {
			body := withResults(req, `[{"index":0,`+resultFields+`},{"index":1,`+resultFields+`}]`)
			return strings.TrimSuffix(body, "}") + `,"Results":[{"index":1,` + resultFields + `},{"index":0,` + resultFields + `}]}`
		},
		"data_complete in two cases": func(req gen.CheckRequest) string {
			return withResults(req, `[{"index":0,`+resultFields+`,"Data_Complete":false},{"index":1,`+resultFields+`}]`)
		},
	}
	for name, body := range cases {
		s := rawCheckServer(body)
		run, err := runCheck(t, s, apiclient.CLIPolicy(time.Minute), gen.CheckRequest{Items: purlItems(2)})
		var de *apiclient.DecodeError
		if !errors.As(err, &de) {
			t.Errorf("%s: err = %v, want a DecodeError", name, err)
			continue
		}
		if run == nil || len(run.Results) != 0 || len(run.Unanswered) != 2 {
			t.Errorf("%s: run = %+v, want no answer kept and both items unanswered", name, run)
		}
	}
}

// TestCheckResultCountBoundedBeforeDecoding sends a body whose results array
// holds more entries than items, followed by bytes that are not JSON: the
// count is refused while the array is read, before any result is decoded and
// before the broken tail is reached.
func TestCheckResultCountBoundedBeforeDecoding(t *testing.T) {
	s := rawCheckServer(func(req gen.CheckRequest) string {
		// Map keys marshal sorted, so results is the last member.
		valid := withResults(req, "[]")
		head := strings.TrimSuffix(valid, "]}")
		entry := `{"index":0,` + resultFields + `}`
		return head + entry + "," + entry + "," + entry + ", this is not JSON"
	})
	run, err := runCheck(t, s, apiclient.MCPPolicy(), gen.CheckRequest{Items: purlItems(2)})
	var de *apiclient.DecodeError
	if !errors.As(err, &de) || !strings.Contains(err.Error(), "more than 2 entries") {
		t.Fatalf("err = %v, want a DecodeError for the count, found before the tail", err)
	}
	if run == nil || len(run.Unanswered) != 2 {
		t.Fatalf("run = %+v, want both items unanswered", run)
	}
}

// checkWithResult answers two items; item 1's result is changed by change.
func checkWithResult(t *testing.T, change func(r map[string]any)) (*apiclient.CheckRun, error) {
	t.Helper()
	s := &checkServer{respond: func(_ int, req gen.CheckRequest, r *http.Request) (*http.Response, error) {
		return okResponse(r, req, batchOpts{results: func(rs []map[string]any) { change(rs[1]) }}), nil
	}}
	return runCheck(t, s, apiclient.CLIPolicy(time.Minute), gen.CheckRequest{Items: purlItems(2)})
}

// wantItemOneUnanswered checks that the run stopped with a DecodeError, item
// 0 (a valid sibling) was kept as answered and item 1 left unanswered with a
// decode cause.
func wantItemOneUnanswered(t *testing.T, name string, run *apiclient.CheckRun, err error) {
	t.Helper()
	var stop *apiclient.DecodeError
	if !errors.As(err, &stop) {
		t.Errorf("%s: err = %v, want a stopping DecodeError", name, err)
		return
	}
	if !slices.Equal(answeredIndexes(run), []int64{0}) || !slices.Equal(unansweredIndexes(run), []int{1}) {
		t.Errorf("%s: answered %v unanswered %v, want 0 answered and 1 unanswered", name, answeredIndexes(run), unansweredIndexes(run))
		return
	}
	var de *apiclient.DecodeError
	if u := run.Unanswered[0]; !u.Sent || !errors.As(u.Cause, &de) {
		t.Errorf("%s: unanswered = %+v, want sent with a DecodeError cause", name, u)
	}
	if run.DataComplete {
		t.Errorf("%s: data_complete is true with an unanswered item", name)
	}
}

func TestCheckResultMissingRequiredFieldIsUnanswered(t *testing.T) {
	cases := map[string]func(r map[string]any){
		"no advisories_truncated":   func(r map[string]any) { delete(r, "advisories_truncated") },
		"null advisories_truncated": func(r map[string]any) { r["advisories_truncated"] = nil },
		"no counts":                 func(r map[string]any) { delete(r, "counts") },
		"no counts.not_affected":    func(r map[string]any) { delete(r["counts"].(map[string]any), "not_affected") },
		"no warnings":               func(r map[string]any) { delete(r, "warnings") },
		"no priority":               func(r map[string]any) { delete(r, "priority") },
		"no status":                 func(r map[string]any) { delete(r, "status") },
		"null data_complete":        func(r map[string]any) { r["data_complete"] = nil },
		"advisory without matched_ranges_total": func(r map[string]any) {
			r["status"], r["advisories"] = "affected", []any{map[string]any{"advisory_id": "CVE-1", "cve_ids": []any{}, "verdict": "affected",
				"reason": nil, "fixed_version": nil, "fix_major": nil, "fix_ecosystem": nil, "matched_ranges": []any{},
				"severity": nil, "cvss_v3_score": nil, "epss_score": nil, "in_cisa_kev": nil, "priority": "other"}}
			r["counts"].(map[string]any)["affected"] = 1
		},
	}
	for name, change := range cases {
		run, err := checkWithResult(t, change)
		wantItemOneUnanswered(t, name, run, err)
	}
}

func TestCheckContradictoryFavourableVerdictIsUnanswered(t *testing.T) {
	counts := func(r map[string]any) map[string]any { return r["counts"].(map[string]any) }
	cases := map[string]func(r map[string]any){
		"not_affected with incomplete data": func(r map[string]any) {
			r["status"], r["data_complete"] = "not_affected", false
			counts(r)["not_affected"] = 1
		},
		"not_affected with no not-affected record": func(r map[string]any) { r["status"] = "not_affected" },
		"not_affected with an affected count": func(r map[string]any) {
			r["status"] = "not_affected"
			counts(r)["not_affected"], counts(r)["affected"] = 1, 1
		},
		"not_affected with an unresolved count": func(r map[string]any) {
			r["status"] = "not_affected"
			counts(r)["not_affected"], counts(r)["cannot_evaluate"] = 1, 1
		},
		"no_advisory_found with incomplete data":       func(r map[string]any) { r["data_complete"] = false },
		"no_advisory_found with a not-affected record": func(r map[string]any) { counts(r)["not_affected"] = 2 },
		"no_advisory_found with a priority":            func(r map[string]any) { r["priority"] = "kev" },
		"no_advisory_found with an advisory listed": func(r map[string]any) {
			r["advisories"] = []any{map[string]any{"advisory_id": "CVE-1", "cve_ids": []any{}, "verdict": "affected",
				"reason": nil, "fixed_version": nil, "fix_major": nil, "fix_ecosystem": nil, "matched_ranges": []any{},
				"matched_ranges_total": 0, "severity": nil, "cvss_v3_score": nil, "epss_score": nil, "in_cisa_kev": nil, "priority": "other"}}
		},
	}
	for name, change := range cases {
		run, err := checkWithResult(t, change)
		wantItemOneUnanswered(t, name, run, err)
	}

	run, err := checkWithResult(t, func(r map[string]any) {
		r["status"] = "not_affected"
		counts(r)["not_affected"], counts(r)["retracted"] = 1, 3
	})
	if err != nil || len(run.Results) != 2 {
		t.Fatalf("a consistent not_affected answer: err %v, %d answered; want both answered", err, len(run.Results))
	}
}

func TestCheckNestedUnknownEnumsReported(t *testing.T) {
	s := &checkServer{respond: func(_ int, req gen.CheckRequest, r *http.Request) (*http.Response, error) {
		return okResponse(r, req, batchOpts{results: func(rs []map[string]any) {
			rs[0]["status"], rs[0]["reason"], rs[0]["priority"] = "affected", "moon_phase", "other"
			rs[0]["warnings"] = []any{"cna_product_not_mapped", "solar_flare"}
			rs[0]["component"] = map[string]any{"kind": "container", "version": "1"}
			rs[0]["counts"].(map[string]any)["affected"] = 1
			rs[0]["advisories"] = []any{map[string]any{"advisory_id": "CVE-1", "cve_ids": []any{}, "verdict": "affected",
				"reason": nil, "fixed_version": "2", "fix_major": "next_decade", "fix_ecosystem": nil,
				"matched_ranges":       []any{map[string]any{"evidence": "rumour", "introduced": "0"}},
				"matched_ranges_total": 1, "severity": nil, "cvss_v3_score": nil, "epss_score": nil, "in_cisa_kev": nil, "priority": "other"}}
		}}), nil
	}}
	run, err := runCheck(t, s, apiclient.MCPPolicy(), gen.CheckRequest{Items: purlItems(1)})
	if err != nil {
		t.Fatal(err)
	}
	want := []apiclient.UnsupportedValue{
		{Path: "results[0].advisories[0].fix_major", Value: "next_decade"},
		{Path: "results[0].advisories[0].matched_ranges[0].evidence", Value: "rumour"},
		{Path: "results[0].component.kind", Value: "container"},
		{Path: "results[0].reason", Value: "moon_phase"},
		{Path: "results[0].warnings[1]", Value: "solar_flare"},
	}
	if !slices.Equal(sortedUnsupported(run.Unsupported), want) {
		t.Fatalf("Unsupported = %v, want %v", run.Unsupported, want)
	}
}

func TestCheckNullObjectsAreNotAnswers(t *testing.T) {
	cases := map[string]func(req gen.CheckRequest) string{
		"null result":             func(req gen.CheckRequest) string { return withResults(req, `[null]`) },
		"result that is a number": func(req gen.CheckRequest) string { return withResults(req, `[7]`) },
		"null feed entry": func(req gen.CheckRequest) string {
			return strings.Replace(okBody(req, batchOpts{}), `"feeds":[`, `"feeds":[null,`, 1)
		},
		"null advisory": func(req gen.CheckRequest) string {
			return okBody(req, batchOpts{results: func(rs []map[string]any) {
				rs[0]["status"], rs[0]["priority"], rs[0]["advisories"] = "affected", "other", []any{nil}
				rs[0]["counts"].(map[string]any)["affected"] = 1
			}})
		},
		"null matched range": func(req gen.CheckRequest) string {
			return okBody(req, batchOpts{results: func(rs []map[string]any) {
				rs[0]["status"], rs[0]["priority"] = "affected", "other"
				rs[0]["counts"].(map[string]any)["affected"] = 1
				rs[0]["advisories"] = []any{map[string]any{"advisory_id": "CVE-1", "cve_ids": []any{}, "verdict": "affected",
					"reason": nil, "fixed_version": nil, "fix_major": nil, "fix_ecosystem": nil, "matched_ranges": []any{nil},
					"matched_ranges_total": 1, "severity": nil, "cvss_v3_score": nil, "epss_score": nil, "in_cisa_kev": nil, "priority": "other"}}
			}})
		},
		"null body": func(gen.CheckRequest) string { return `null` },
	}
	for name, body := range cases {
		run, err := runCheck(t, rawCheckServer(body), apiclient.MCPPolicy(), gen.CheckRequest{Items: purlItems(1)})
		if run == nil || len(run.Results) != 0 || len(run.Unanswered) != 1 {
			t.Errorf("%s: run = %+v (err %v), want the item unanswered", name, run, err)
			continue
		}
		var de *apiclient.DecodeError
		if !errors.As(run.Unanswered[0].Cause, &de) {
			t.Errorf("%s: cause = %v, want a DecodeError", name, run.Unanswered[0].Cause)
		}
	}
	// A nullable object member may be null.
	run, err := runCheck(t, allAnswered(), apiclient.MCPPolicy(), gen.CheckRequest{Items: purlItems(1)})
	if err != nil || len(run.Results) != 1 || run.Results[0].Component != nil || run.Results[0].Error != nil {
		t.Fatalf("null component and error: err %v, run %+v; want the item answered", err, run)
	}
}

func TestCheckWhollyRefusedBatchStopsWithoutMetadata(t *testing.T) {
	s := &checkServer{respond: func(_ int, req gen.CheckRequest, r *http.Request) (*http.Response, error) {
		no := false
		return okResponse(r, req, batchOpts{results: func(rs []map[string]any) {
			for _, res := range rs {
				res["data_complete"] = false // contradicts no_advisory_found
			}
		}, dataComplete: &no}), nil
	}}
	run, err := runCheck(t, s, apiclient.CLIPolicy(time.Minute), gen.CheckRequest{Items: purlItems(2)})
	var de *apiclient.DecodeError
	if !errors.As(err, &de) {
		t.Fatalf("err = %v, want a stopping DecodeError", err)
	}
	if len(run.Results) != 0 || run.ExploitData != nil || run.PriorityEpssThreshold != nil || len(run.Feeds) != 0 || run.DataComplete {
		t.Fatalf("run = %+v, want no result and no batch metadata", run)
	}
	if len(run.Unanswered) != 2 {
		t.Fatalf("unanswered = %+v, want both items", run.Unanswered)
	}
	for _, u := range run.Unanswered {
		var cause *apiclient.DecodeError
		if !u.Sent || !errors.As(u.Cause, &cause) {
			t.Errorf("unanswered %+v, want sent with a decode cause", u)
		}
	}
}

func TestCheckRefusedItemStopsBeforeTheNextBatch(t *testing.T) {
	s := &checkServer{respond: func(_ int, req gen.CheckRequest, r *http.Request) (*http.Response, error) {
		return okResponse(r, req, batchOpts{results: func(rs []map[string]any) {
			if len(rs) > 1 {
				delete(rs[1], "advisories_truncated")
			}
		}}), nil
	}}
	run, err := runCheck(t, s, apiclient.CLIPolicy(time.Minute), gen.CheckRequest{Items: purlItems(501)})
	var de *apiclient.DecodeError
	if !errors.As(err, &de) {
		t.Fatalf("err = %v, want a stopping DecodeError", err)
	}
	if !slices.Equal(s.sizes(), []int{500}) {
		t.Fatalf("batch sizes %v, want the second batch never sent", s.sizes())
	}
	if len(run.Results) != 499 || len(run.Unanswered) != 2 {
		t.Fatalf("%d answered, unanswered %+v; want 499 and items 1 and 500", len(run.Results), run.Unanswered)
	}
	refused, unsent := run.Unanswered[0], run.Unanswered[1]
	var cause *apiclient.DecodeError
	if refused.Index != 1 || !refused.Sent || !errors.As(refused.Cause, &cause) {
		t.Errorf("refused item = %+v, want index 1, sent, a decode cause", refused)
	}
	if unsent.Index != 500 || unsent.Sent || !errors.Is(unsent.Cause, err) {
		t.Errorf("unsent item = %+v, want index 500, not sent, the stopping error", unsent)
	}
	if run.ExploitData == nil || run.PriorityEpssThreshold == nil {
		t.Errorf("the batch with accepted results did not contribute its metadata")
	}
}

func TestCheckImpossibleCountsAndFlagsAreUnanswered(t *testing.T) {
	counts := func(r map[string]any) map[string]any { return r["counts"].(map[string]any) }
	cases := map[string]func(r map[string]any){
		"not_affected with a negative not-affected count": func(r map[string]any) {
			r["status"] = "not_affected"
			counts(r)["not_affected"] = -1
		},
		"no_advisory_found with a negative retracted count": func(r map[string]any) { counts(r)["retracted"] = -1 },
		"no_advisory_found with a negative count by reason": func(r map[string]any) {
			counts(r)["cannot_evaluate_by_reason"] = map[string]any{"invalid_range": -1}
		},
		"affected with a negative unresolved count": func(r map[string]any) {
			r["status"], r["priority"] = "affected", "other"
			counts(r)["affected"], counts(r)["cannot_evaluate"] = 1, -1
		},
		"not_affected with an item error": func(r map[string]any) {
			r["status"] = "not_affected"
			counts(r)["not_affected"] = 1
			r["error"] = map[string]any{"code": "invalid_purl", "message": "m"}
		},
		"no_advisory_found with an item error": func(r map[string]any) {
			r["error"] = map[string]any{"code": "invalid_purl", "message": "m"}
		},
		"no_advisory_found with truncated advisories": func(r map[string]any) { r["advisories_truncated"] = true },
		"not_affected with a positive unresolved-reason count": func(r map[string]any) {
			r["status"] = "not_affected"
			counts(r)["not_affected"] = 1
			counts(r)["cannot_evaluate_by_reason"] = map[string]any{"invalid_range": 1}
		},
		"unresolved whose reason counts do not sum to cannot_evaluate": func(r map[string]any) {
			r["status"] = "unresolved"
			counts(r)["cannot_evaluate"] = 2
			counts(r)["cannot_evaluate_by_reason"] = map[string]any{"invalid_range": 1}
		},
		"not_affected with truncated advisories": func(r map[string]any) {
			r["status"], r["advisories_truncated"] = "not_affected", true
			counts(r)["not_affected"] = 1
		},
		"not_affected with reason distro_package_not_found": func(r map[string]any) {
			r["status"], r["reason"] = "not_affected", "distro_package_not_found"
			counts(r)["not_affected"] = 1
		},
		"cannot_evaluate distro_package_not_found with an advisory counted": func(r map[string]any) {
			r["status"], r["reason"] = "cannot_evaluate", "distro_package_not_found"
			counts(r)["retracted"] = 1
		},
		"not_affected with reason distro_lists_fixes_only": func(r map[string]any) {
			r["status"], r["reason"] = "not_affected", "distro_lists_fixes_only"
			counts(r)["not_affected"] = 1
		},
		"affected item below its listed advisory's tier": func(r map[string]any) {
			r["status"], r["priority"], r["advisories"] = "affected", "other", []any{listedCVE("CVE-2026-000002", "kev")}
			counts(r)["affected"] = 1
		},
		"affected item above every affected advisory, all listed": func(r map[string]any) {
			r["status"], r["priority"], r["advisories"] = "affected", "kev", []any{listedCVE("CVE-2026-000002", "other")}
			counts(r)["affected"] = 1
		},
		"listed cannot_evaluate advisory with a fix": func(r map[string]any) {
			adv := listedCannot("CVE-2026-000002", "invalid_range")
			adv["fixed_version"], adv["fix_major"] = "2.0", "different"
			r["status"], r["advisories"] = "unresolved", []any{adv}
			counts(r)["cannot_evaluate"] = 1
			counts(r)["cannot_evaluate_by_reason"] = map[string]any{"invalid_range": 1}
		},
		"listed cannot_evaluate advisory with no reason": func(r map[string]any) {
			r["status"], r["advisories"] = "unresolved", []any{listedCannot("CVE-2026-000002", nil)}
			counts(r)["cannot_evaluate"] = 1
			counts(r)["cannot_evaluate_by_reason"] = map[string]any{"invalid_range": 1}
		},
		"not_affected with reason distro_stream_incomplete": func(r map[string]any) {
			r["status"], r["reason"] = "not_affected", "distro_stream_incomplete"
			counts(r)["not_affected"] = 1
		},
		"no_advisory_found with reason too_many_candidates": func(r map[string]any) {
			r["reason"] = "too_many_candidates"
		},
		"unresolved with an affected count and a listed affected advisory": func(r map[string]any) {
			r["status"], r["advisories"] = "unresolved", []any{listedCVE("CVE-2026-000002", "kev")}
			counts(r)["affected"] = 1
		},
		"an item tier above every listed one, the listing cut": func(r map[string]any) {
			r["status"], r["priority"], r["advisories_truncated"] = "affected", "kev", true
			r["advisories"] = []any{listedCVE("CVE-2026-000002", "other")}
			counts(r)["affected"] = 101
		},
		"distro_package_not_found with a count on a status the client does not know": func(r map[string]any) {
			r["status"], r["reason"] = "future_status", "distro_package_not_found"
			counts(r)["retracted"] = 1
		},
		"listed cannot_evaluate advisory whose reason has no count": func(r map[string]any) {
			r["status"], r["advisories"] = "unresolved", []any{listedCannot("CVE-2026-000002", "too_many_ranges")}
			counts(r)["cannot_evaluate"] = 1
			counts(r)["cannot_evaluate_by_reason"] = map[string]any{"invalid_range": 1}
		},
		"fixes-only distribution cleared without a reason": func(r map[string]any) {
			r["status"] = "not_affected"
			r["component"] = map[string]any{"kind": "package", "ecosystem": "Alpine:v3.22", "name": "openssl", "version": "3.3.2-r0"}
			counts(r)["not_affected"] = 1
		},
		"Ubuntu sub-stream cleared without a reason": func(r map[string]any) {
			r["status"] = "not_affected"
			r["component"] = map[string]any{"kind": "package", "ecosystem": "Ubuntu:Pro:FIPS-updates:22.04:LTS", "name": "openssl", "version": "3.0.2-0ubuntu1.10+Fips1"}
			counts(r)["not_affected"] = 1
		},
		"Ubuntu FIPS build cleared under the plain release": func(r map[string]any) {
			r["status"] = "not_affected"
			r["component"] = map[string]any{"kind": "package", "ecosystem": "Ubuntu:18.04:LTS", "name": "openssl", "version": "1.1.1-1ubuntu2.fips.2.1~18.04.23.3"}
			counts(r)["not_affected"] = 1
		},
		"vendor's rebuild cleared under the distribution's release": func(r map[string]any) {
			r["status"] = "not_affected"
			r["component"] = map[string]any{"kind": "package", "ecosystem": "Debian:12", "name": "nginx", "version": "1.22.1-9+deb12u10.aikido.9"}
			counts(r)["not_affected"] = 1
		},
		"affected KEV advisory and item both ranked other": func(r map[string]any) {
			a := listedCVE("CVE-2026-000002", "other")
			a["in_cisa_kev"] = true
			r["status"], r["priority"] = "affected", "other"
			r["advisories"] = []any{a}
			counts(r)["affected"] = 1
		},
		"unresolved with a too_many_ranges count": func(r map[string]any) {
			r["status"], r["advisories"] = "unresolved", []any{listedCannot("CVE-2026-000002", "too_many_ranges")}
			counts(r)["cannot_evaluate"] = 1
			counts(r)["cannot_evaluate_by_reason"] = map[string]any{"too_many_ranges": 1}
		},
	}
	for name, change := range cases {
		run, err := checkWithResult(t, change)
		wantItemOneUnanswered(t, name, run, err)
	}

	for name, change := range map[string]func(r map[string]any){
		"reason counts that sum to cannot_evaluate": func(r map[string]any) {
			r["status"] = "unresolved"
			counts(r)["cannot_evaluate"] = 3
			counts(r)["cannot_evaluate_by_reason"] = map[string]any{"invalid_range": 2, "commit_ranges_only": 1}
		},
		"a distro package with no advisory record": func(r map[string]any) {
			r["status"], r["reason"] = "cannot_evaluate", "distro_package_not_found"
		},
		"a fixes-only distribution with records not affected": func(r map[string]any) {
			r["status"], r["reason"] = "unresolved", "distro_lists_fixes_only"
			counts(r)["not_affected"] = 1
		},
		"a truncated listing whose highest tier is the item's": func(r map[string]any) {
			r["status"], r["priority"], r["advisories_truncated"] = "affected", "kev", true
			r["advisories"] = []any{listedCVE("CVE-2026-000002", "kev"), listedCVE("CVE-2026-000003", "other")}
			counts(r)["affected"] = 3
		},
		"distro_package_not_found with no count on a status the client does not know": func(r map[string]any) {
			r["status"], r["reason"] = "future_status", "distro_package_not_found"
		},
		"an item tier equal to the highest listed": func(r map[string]any) {
			r["status"], r["priority"] = "affected", "kev"
			r["advisories"] = []any{listedCVE("CVE-2026-000002", "kev"), listedCVE("CVE-2026-000003", "other")}
			counts(r)["affected"] = 2
		},
		"an item tier the client does not know": func(r map[string]any) {
			r["status"], r["priority"], r["advisories"] = "affected", "future_tier", []any{listedCVE("CVE-2026-000002", "kev")}
			counts(r)["affected"] = 1
		},
		"a listed tier the client does not know": func(r map[string]any) {
			r["status"], r["priority"], r["advisories"] = "affected", "other", []any{listedCVE("CVE-2026-000002", "future_tier")}
			counts(r)["affected"] = 1
		},
		"cannot_evaluate with a too_many_ranges count": func(r map[string]any) {
			r["status"], r["reason"], r["advisories"] = "cannot_evaluate", "too_many_ranges", []any{listedCannot("CVE-2026-000002", "too_many_ranges")}
			counts(r)["cannot_evaluate"] = 1
			counts(r)["cannot_evaluate_by_reason"] = map[string]any{"too_many_ranges": 1}
		},
		"affected with a too_many_ranges count": func(r map[string]any) {
			r["status"], r["priority"] = "affected", "other"
			r["advisories"] = []any{listedCVE("CVE-2026-000002", "other"), listedCannot("CVE-2026-000003", "too_many_ranges")}
			counts(r)["affected"], counts(r)["cannot_evaluate"] = 1, 1
			counts(r)["cannot_evaluate_by_reason"] = map[string]any{"too_many_ranges": 1}
		},
	} {
		if run, err := checkWithResult(t, change); err != nil || len(run.Results) != 2 {
			t.Errorf("%s: err %v, %d answered; want both answered", name, err, len(run.Results))
		}
	}
}

const advisoryEntry = `{"advisory_id":"CVE-1","cve_ids":[],"verdict":"affected","reason":null,"fixed_version":null,"fix_major":null,` +
	`"fix_ecosystem":null,"matched_ranges":[],"matched_ranges_total":0,"severity":null,"cvss_v3_score":null,"epss_score":null,` +
	`"in_cisa_kev":null,"priority":"other"}`

const affectedHead = `{"index":0,"id":null,"status":"affected","reason":null,"priority":"other","component":null,"data_complete":true,` +
	`"counts":{"affected":1,"cannot_evaluate":0,"not_affected":0,"retracted":0,"cannot_evaluate_by_reason":{}},` +
	`"advisories_truncated":false,"warnings":[],"error":null,`

// bodyWithResultTail is a valid one-item answer whose results array holds one
// result made of affectedHead and tail, with nothing after tail.
func bodyWithResultTail(req gen.CheckRequest, tail string) string {
	valid := withResults(req, "[]") // results is the last member
	return strings.TrimSuffix(valid, "]}") + affectedHead + tail
}

func repeatJoined(entry string, n int) string {
	return strings.TrimSuffix(strings.Repeat(entry+",", n), ",")
}

func TestCheckNestedListsBoundedBeforeDecoding(t *testing.T) {
	cases := map[string]struct {
		tail string
		want string
	}{
		"101 advisories": {`"advisories":[` + repeatJoined(advisoryEntry, 101) + `, not JSON`, "more than 100 entries"},
		"21 matched ranges": {`"advisories":[` + strings.Replace(advisoryEntry, `"matched_ranges":[]`,
			`"matched_ranges":[`+repeatJoined(`{"evidence":"package","introduced":"0"}`, 21)+`, not JSON`, 1), "more than 20 entries"},
	}
	for name, tc := range cases {
		s := rawCheckServer(func(req gen.CheckRequest) string { return bodyWithResultTail(req, tc.tail) })
		run, err := runCheck(t, s, apiclient.MCPPolicy(), gen.CheckRequest{Items: purlItems(1)})
		var de *apiclient.DecodeError
		if !errors.As(err, &de) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want a DecodeError saying %q, found before the tail", name, err, tc.want)
			continue
		}
		if len(run.Results) != 0 || len(run.Unanswered) != 1 {
			t.Errorf("%s: run = %+v, want the item unanswered", name, run)
		}
	}

	ranges := repeatJoined(`{"evidence":"package","introduced":"0"}`, 20)
	full := strings.Replace(advisoryEntry, `"matched_ranges":[],"matched_ranges_total":0`, `"matched_ranges":[`+ranges+`],"matched_ranges_total":20`, 1)
	s := rawCheckServer(func(req gen.CheckRequest) string {
		return bodyWithResultTail(req, `"advisories":[`+repeatJoined(full, 100)+`]}]}`)
	})
	run, err := runCheck(t, s, apiclient.MCPPolicy(), gen.CheckRequest{Items: purlItems(1)})
	if err != nil || len(run.Results) != 1 || len(run.Results[0].Advisories) != 100 {
		t.Fatalf("100 advisories of 20 ranges: err %v, run %+v; want the item answered", err, run)
	}
}

// wantEveryItemSettled checks that each of n items is in exactly one of
// Results and Unanswered.
func wantEveryItemSettled(t *testing.T, name string, run *apiclient.CheckRun, n int) {
	t.Helper()
	seen := make([]int, n)
	for _, r := range run.Results {
		seen[r.Index]++
	}
	for _, u := range run.Unanswered {
		seen[u.Index]++
	}
	for i, k := range seen {
		if k != 1 {
			t.Errorf("%s: item %d is in %d of Results and Unanswered, want exactly 1", name, i, k)
		}
	}
}

func TestCheckResultCountCannotComeFromAnotherMember(t *testing.T) {
	one := func(req gen.CheckRequest) string {
		return withResults(req, `[{"index":0,`+resultFields+`}]`)
	}
	two := func(req gen.CheckRequest) string { return okBody(req, batchOpts{}) }
	cases := map[string]func(req gen.CheckRequest) string{
		"empty-name member after results": func(req gen.CheckRequest) string {
			return strings.TrimSuffix(one(req), "}") + `,"":` + two(req) + `}`
		},
		"empty-name member before results": func(req gen.CheckRequest) string {
			return `{"":` + two(req) + `,` + strings.TrimPrefix(one(req), "{")
		},
		"duplicated results member": func(req gen.CheckRequest) string {
			return strings.TrimSuffix(one(req), "}") + `,"results":[{"index":0,` + resultFields + `},{"index":1,` + resultFields + `}]}`
		},
		"dotted member naming the results path": func(req gen.CheckRequest) string {
			return strings.TrimSuffix(one(req), "}") + `,"x.results":[{"index":0,` + resultFields + `},{"index":1,` + resultFields + `}]}`
		},
	}
	for name, body := range cases {
		run, err := runCheck(t, rawCheckServer(body), apiclient.CLIPolicy(time.Minute), gen.CheckRequest{Items: purlItems(2)})
		var de *apiclient.DecodeError
		if !errors.As(err, &de) {
			t.Errorf("%s: err = %v, want a DecodeError", name, err)
		}
		if run == nil {
			t.Errorf("%s: no run", name)
			continue
		}
		if run.DataComplete {
			t.Errorf("%s: data_complete is true", name)
		}
		wantEveryItemSettled(t, name, run, 2)
	}
}
