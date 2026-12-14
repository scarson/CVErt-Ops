// ABOUTME: Test helpers for check_components: a fake check endpoint that answers, splits or refuses each
// ABOUTME: batch by its items' ids, answer builders in the API's shape, and the index partition assertion.
package mcpserver

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/scarson/cvert-ops/internal/apiclient/gen"
)

// Problem bodies the check endpoint answers with.
const (
	candidateLimitBody = `{"type":"urn:cvert:error:candidate_limit_exceeded","title":"Unprocessable Entity","status":422,"detail":"split the items"}`
	timeLimitBody      = `{"type":"urn:cvert:error:check_time_limit","title":"Service Unavailable","status":503,"detail":"took too long"}`
)

// checkServer is a fake check endpoint. A batch holding an item whose id starts with "big"
// is refused with the candidate limit; otherwise one holding an id starting with "slow" is
// refused with the time limit; otherwise each item is answered with answer(id). onBatch,
// when set, runs first with the batch's ids.
type checkServer struct {
	answer  func(id string) gen.CheckItemResult
	onBatch func(ids []string)

	mu      sync.Mutex
	batches [][]string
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
	s.mu.Unlock()
	if s.onBatch != nil {
		s.onBatch(ids)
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
	results := make([]gen.CheckItemResult, len(ids))
	for i, id := range ids {
		results[i] = answer(id)
		results[i].Index = int64(i)
	}
	jsonResponse(http.StatusOK, checkResultsBody(results)).ServeHTTP(w, r)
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
