// ABOUTME: Test helpers for check_components: a fake check endpoint that answers, splits or refuses each
// ABOUTME: batch by its items' ids, answer and target builders in the API's shape, and the partition assertion.
package mcpserver

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/scarson/cvert-ops/internal/apiclient"
	"github.com/scarson/cvert-ops/internal/apiclient/gen"
)

// Problem bodies the check endpoint answers with.
const (
	candidateLimitBody = `{"type":"urn:cvert:error:candidate_limit_exceeded","title":"Unprocessable Entity","status":422,"detail":"split the items"}`
	timeLimitBody      = `{"type":"urn:cvert:error:check_time_limit","title":"Service Unavailable","status":503,"detail":"took too long"}`
	// The validation problem of a target_id the server refuses: it has no type.
	badTargetBody = `{"title":"Unprocessable Entity","status":422,"detail":"validation failed",` +
		`"errors":[{"location":"body.target_id","message":"must not contain /"}]}`
)

// checkServer is a fake check endpoint. A request whose target_id holds "/" is refused with
// a validation problem at body.target_id. Otherwise a batch holding an item whose id starts
// with "big" is refused with the candidate limit; otherwise one holding an id starting with
// "slow" is refused with the time limit; otherwise each item is answered with answer(id),
// and, for a request with a target_id, the target block target gives, or targetFor's. onBatch,
// when set, runs first with the batch's ids.
type checkServer struct {
	answer  func(id string) gen.CheckItemResult
	target  func(res gen.CheckItemResult, targetID string) *gen.CheckTarget
	onBatch func(ids []string)

	mu      sync.Mutex
	batches [][]string
	bodies  []string
}

func (s *checkServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req gen.CheckRequest
	body, _ := io.ReadAll(r.Body)
	if err := json.Unmarshal(body, &req); err != nil {
		jsonResponse(http.StatusBadRequest, `{"status":400}`).ServeHTTP(w, r)
		return
	}
	ids := make([]string, len(req.Items))
	for i, it := range req.Items {
		if it.Id != nil {
			ids[i] = *it.Id
		}
	}
	s.mu.Lock()
	s.batches = append(s.batches, ids)
	s.bodies = append(s.bodies, string(body))
	s.mu.Unlock()
	if s.onBatch != nil {
		s.onBatch(ids)
	}
	if req.TargetId != nil && strings.Contains(*req.TargetId, "/") {
		jsonResponse(http.StatusUnprocessableEntity, badTargetBody).ServeHTTP(w, r)
		return
	}
	for _, id := range ids {
		if strings.HasPrefix(id, "big") {
			jsonResponse(http.StatusUnprocessableEntity, candidateLimitBody).ServeHTTP(w, r)
			return
		}
	}
	for _, id := range ids {
		if strings.HasPrefix(id, "slow") {
			jsonResponse(http.StatusServiceUnavailable, timeLimitBody).ServeHTTP(w, r)
			return
		}
	}
	answer := s.answer
	if answer == nil {
		answer = func(id string) gen.CheckItemResult { return affectedItem(id, 1) }
	}
	target := s.target
	if target == nil {
		target = targetFor
	}
	results := make([]gen.CheckItemResult, len(ids))
	for i, id := range ids {
		results[i] = answer(id)
		results[i].Index = int64(i)
		if req.TargetId != nil {
			results[i].Target = target(results[i], *req.TargetId)
		}
	}
	jsonResponse(http.StatusOK, checkResultsBody(results)).ServeHTTP(w, r)
}

// targetFor is the target block the server gives res for targetID: not evaluated, with no
// record, for an invalid item or one whose candidates were not all read; otherwise one record
// for each listed advisory that names the target, carrying the advisory's members.
func targetFor(res gen.CheckItemResult, targetID string) *gen.CheckTarget {
	tb := &gen.CheckTarget{Id: targetID, Records: []gen.CheckTargetRecord{}}
	if res.Status == gen.CheckItemResultStatusInvalid || res.Reason != nil && *res.Reason == gen.CheckItemResultReasonTooManyCandidates {
		return tb
	}
	tb.Evaluated = true
	for _, a := range res.Advisories {
		if a.AdvisoryId != targetID && !slices.Contains(a.CveIds, targetID) {
			continue
		}
		rec := gen.CheckTargetRecord{AdvisoryId: a.AdvisoryId, CveIds: a.CveIds, Disposition: gen.CheckTargetRecordDisposition(a.Verdict),
			FixedVersion: a.FixedVersion, FixEcosystem: a.FixEcosystem}
		if a.Reason != nil {
			v := gen.CheckTargetRecordReason(*a.Reason)
			rec.Reason = &v
		}
		if a.FixMajor != nil {
			v := gen.CheckTargetRecordFixMajor(*a.FixMajor)
			rec.FixMajor = &v
		}
		if a.Priority != nil {
			v := gen.CheckTargetRecordPriority(*a.Priority)
			rec.Priority = &v
		}
		tb.Records = append(tb.Records, rec)
	}
	return tb
}

// targetCheckID is the target_id of the tests that build their runs directly.
const targetCheckID = "CVE-2026-00042"

// sizedTarget is an evaluated target block for id with one affected record, padded in its
// fixed_version so that the block is exactly units characters once encoded, after prefix.
func sizedTarget(t *testing.T, id, prefix string, units int) *gen.CheckTarget {
	t.Helper()
	priority := gen.CheckTargetRecordPriorityOther
	major := gen.CheckTargetRecordFixMajorSame
	tb := &gen.CheckTarget{Id: id, Evaluated: true, Records: []gen.CheckTargetRecord{{AdvisoryId: id, CveIds: []string{id},
		Disposition: gen.CheckTargetRecordDispositionAffected, FixedVersion: strPtr(prefix), FixMajor: &major, Priority: &priority}}}
	pad := units - encodedLen(tb)
	if pad < 0 {
		t.Fatalf("a target block is %d characters before padding, over the %d asked for", encodedLen(tb), units)
	}
	*tb.Records[0].FixedVersion = prefix + strings.Repeat("9", pad)
	if n := encodedLen(tb); n != units {
		t.Fatalf("padded target block is %d characters, want %d", n, units)
	}
	return tb
}

// targetRun is a completed run for target_id targetCheckID of one affected answer per size,
// item i with id t<i>, its own component and two advisories, and a target block of sizes[i]
// characters.
func targetRun(t *testing.T, sizes ...int) (*apiclient.CheckRun, []*string) {
	t.Helper()
	run := &apiclient.CheckRun{DataComplete: true, Unanswered: []apiclient.UnansweredItem{},
		Feeds: []gen.CheckFeedStatus{{Name: "osv", Complete: true}}, ExploitData: &gen.CheckExploitData{}, PriorityEpssThreshold: floatPtr(0.1)}
	var ids []*string
	for i, size := range sizes {
		id := fmt.Sprintf("t%d", i)
		ids = append(ids, &id)
		r := affectedItem(id, 2)
		r.Index = int64(i)
		r.Target = sizedTarget(t, targetCheckID, "", size)
		run.Results = append(run.Results, r)
	}
	return run, ids
}

// decodeJSON returns v encoded and decoded again, as a result's members decode.
func decodeJSON(t *testing.T, v any) any {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return out
}

// assertTargets checks that each answer of a decoded check result carries exactly the target
// block of its input index in run, nulls included, and returns the answered indexes.
func assertTargets(t *testing.T, got map[string]any, run *apiclient.CheckRun) []int {
	t.Helper()
	want := map[int]any{}
	for _, r := range run.Results {
		want[int(r.Index)] = decodeJSON(t, r.Target)
	}
	for _, e := range got["results"].([]any) {
		item := e.(map[string]any)
		i := int(item["index"].(float64))
		if !reflect.DeepEqual(item["target"], want[i]) {
			t.Errorf("answer %d target = %.300v, want the accepted block %.300v", i, item["target"], want[i])
		}
	}
	return indexesOf(got["results"])
}

// causeCode returns the code of the cause an unanswered entry points at.
func causeCode(t *testing.T, got map[string]any, entry any) string {
	t.Helper()
	code, _ := causeOf(t, got, entry)["code"].(string)
	return code
}

// recordedTransport answers every request with h and returns the response whatever the
// request's context says, so a handler can end the call's context and still answer.
func recordedTransport(h http.Handler) http.RoundTripper {
	return roundTripFunc(func(r *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec.Result(), nil
	})
}

var testFeedTime = time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)

// checkResultsBody is a 200 check answer holding results, with complete feeds and fresh
// exploit data.
func checkResultsBody(results []gen.CheckItemResult) string {
	scoreDate := testFeedTime
	body := gen.CheckResults{
		DataComplete:          true,
		Feeds:                 []gen.CheckFeedStatus{{Name: "osv", Complete: true, LastSuccessAt: &testFeedTime}},
		PriorityEpssThreshold: 0.1,
		ExploitData: gen.CheckExploitData{KevLastSuccessAt: &testFeedTime, EpssLastSuccessAt: &testFeedTime,
			EpssScoreDate: dateOf(scoreDate), Stale: false},
		Results: results,
	}
	b, err := json.Marshal(body)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func dateOf(t time.Time) *openapi_types.Date { d := openapi_types.Date{Time: t}; return &d }

func strPtr(s string) *string { return &s }

// affectedItem is an affected package answer listing n advisories.
func affectedItem(id string, n int) gen.CheckItemResult {
	priority := gen.CheckItemResultPriorityOther
	res := gen.CheckItemResult{
		Id:           strPtr(id),
		Status:       gen.CheckItemResultStatusAffected,
		Priority:     &priority,
		DataComplete: true,
		Component:    &gen.CheckComponent{Kind: gen.CheckComponentKindPackage, Ecosystem: strPtr("npm"), Name: strPtr("pkg-" + id), Version: "1.0.0"},
		Counts:       gen.CheckCounts{Affected: int64(n), CannotEvaluateByReason: map[string]int64{}},
		Advisories:   []gen.CheckAdvisory{},
		Warnings:     []gen.CheckItemResultWarnings{},
	}
	for k := range n {
		advPriority := gen.CheckAdvisoryPriorityOther
		major := gen.CheckAdvisoryFixMajorSame
		res.Advisories = append(res.Advisories, gen.CheckAdvisory{
			AdvisoryId: fmt.Sprintf("GHSA-%s-%03d", id, k), CveIds: []string{fmt.Sprintf("CVE-2026-%05d", k)},
			Verdict: gen.CheckAdvisoryVerdictAffected, Priority: &advPriority, FixedVersion: strPtr("1.0.1"), FixMajor: &major,
			MatchedRanges:      []gen.CheckMatchedRange{{Evidence: gen.CheckMatchedRangeEvidencePackageRange, Introduced: "0", Fixed: strPtr("1.0.1")}},
			MatchedRangesTotal: 1,
		})
	}
	return res
}

// notAffectedItem is a clean answer on complete data.
func notAffectedItem(id string) gen.CheckItemResult {
	return gen.CheckItemResult{
		Id:           strPtr(id),
		Status:       gen.CheckItemResultStatusNotAffected,
		DataComplete: true,
		Component:    &gen.CheckComponent{Kind: gen.CheckComponentKindPackage, Ecosystem: strPtr("npm"), Name: strPtr("pkg-" + id), Version: "2.0.0"},
		Counts:       gen.CheckCounts{NotAffected: 2, CannotEvaluateByReason: map[string]int64{}},
		Advisories:   []gen.CheckAdvisory{},
		Warnings:     []gen.CheckItemResultWarnings{},
	}
}

// checkItems builds a check_components input of purl items with the given ids.
func checkItems(ids ...string) map[string]any {
	items := make([]any, len(ids))
	for i, id := range ids {
		items[i] = map[string]any{"id": id, "purl": "pkg:npm/" + id + "@1.0.0"}
	}
	return map[string]any{"items": items}
}

// assertPartition checks the property every check result keeps: the indexes of results and
// of unanswered are disjoint and together are 0 to n-1; anything unanswered makes the result
// an error of kind partial with data_complete false; enrichment is absent when nothing is
// answered; every unanswered item points at a cause or says it was omitted. It returns the
// decoded result. A result with every item answered must not be an error.
func assertPartition(t *testing.T, res *mcp.CallToolResult, n int) map[string]any {
	t.Helper()
	return checkPartition(t, res, n, false)
}

// checkPartition is assertPartition for a run that stopped on an error when stopped is true:
// a result with every item answered is then an error of kind partial that names the stop.
func checkPartition(t *testing.T, res *mcp.CallToolResult, n int, stopped bool) map[string]any {
	t.Helper()
	text := resultText(t, res)
	got := decodeObject(t, text)
	results, _ := got["results"].([]any)
	unanswered, ok := got["unanswered"].([]any)
	if !ok {
		t.Fatalf("result has no unanswered list: %.500s", text)
	}
	where := map[int]string{}
	place := func(list []any, name string) {
		for _, e := range list {
			idx := int(e.(map[string]any)["index"].(float64))
			if prev, dup := where[idx]; dup {
				t.Errorf("index %d is in %s and in %s", idx, prev, name)
			}
			if idx < 0 || idx >= n {
				t.Errorf("index %d in %s is not an input index", idx, name)
			}
			where[idx] = name
		}
	}
	place(results, "results")
	place(unanswered, "unanswered")
	if len(where) != n {
		t.Errorf("results and unanswered cover %d of %d indexes: %v", len(where), n, where)
	}
	if got["answered"] != float64(len(results)) {
		t.Errorf("answered = %v, results hold %d", got["answered"], len(results))
	}
	causes, _ := got["causes"].([]any)
	if len(unanswered) > 0 {
		if !res.IsError || got["kind"] != kindPartial || got["data_complete"] != false {
			t.Errorf("items are unanswered, but error %v, kind %v, data_complete %v", res.IsError, got["kind"], got["data_complete"])
		}
		for _, e := range unanswered {
			u := e.(map[string]any)
			cause, pointed := u["cause"].(float64)
			if pointed && int(cause) >= len(causes) {
				t.Errorf("unanswered %v points past the %d causes", u, len(causes))
			}
			if !pointed && u["cause_omitted"] != true {
				t.Errorf("unanswered %v has no cause", u)
			}
		}
	} else if stopped {
		if !res.IsError || got["kind"] != kindPartial || len(causes) == 0 || got["data_complete"] != false {
			t.Errorf("the run stopped, but error %v, kind %v, %d causes, data_complete %v", res.IsError, got["kind"], len(causes), got["data_complete"])
		}
	} else if res.IsError {
		t.Errorf("every item is answered, but the result is an error: %.500s", text)
	}
	if len(results) == 0 {
		for _, k := range []string{"exploit_data", "incomplete_feeds", "priority_epss_threshold"} {
			if _, present := got[k]; present {
				t.Errorf("nothing is answered, but %s is present", k)
			}
		}
	}
	if n := utf16Len(text); n > ResultBudget {
		t.Errorf("result is %d characters, over %d", n, ResultBudget)
	}
	return got
}

// indexesOf returns the index of each entry of a decoded results or unanswered list.
func indexesOf(list any) []int {
	var out []int
	entries, _ := list.([]any)
	for _, e := range entries {
		out = append(out, int(e.(map[string]any)["index"].(float64)))
	}
	return out
}

// causeOf returns the cause an unanswered entry points at.
func causeOf(t *testing.T, got map[string]any, entry any) map[string]any {
	t.Helper()
	u := entry.(map[string]any)
	at, ok := u["cause"].(float64)
	if !ok {
		t.Fatalf("unanswered %v points at no cause", u)
	}
	return got["causes"].([]any)[int(at)].(map[string]any)
}
