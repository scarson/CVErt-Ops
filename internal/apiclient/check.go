// ABOUTME: check-components with batching: batches bounded by count and encoded size, splits on the candidate limit and
// ABOUTME: (by policy) the time limit, the stop rule, and one merged result in the endpoint's shape with unanswered items.
package apiclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/scarson/cvert-ops/internal/apiclient/gen"
)

// Check batch bounds. The size bound is measured on the encoded request,
// envelope and request-level options included, and leaves room under the
// server's 1 MiB body limit.
const (
	MaxCheckBatchItems = 500
	MaxCheckBatchBytes = 900 << 10
)

// CheckRun is the merged result of a batched check, in the endpoint's
// response shape, plus the items no batch answered.
type CheckRun struct {
	// Results are the server's items in input order; only index is rewritten
	// to the item's position in the whole input.
	Results []gen.CheckItemResult `json:"results"`
	// DataComplete is true only when every answered batch said true and no
	// item is unanswered.
	DataComplete bool `json:"data_complete"`
	// Feeds is the union by name, sorted by name: complete is the AND over the
	// batches that listed the feed, last_success_at is null if any said null
	// and otherwise the earliest.
	Feeds []gen.CheckFeedStatus `json:"feeds"`
	// ExploitData and PriorityEpssThreshold are nil when no batch was
	// answered: their absence means not known. stale is true if any batch said
	// so; each timestamp is null if any batch said null, otherwise the
	// earliest.
	ExploitData           *gen.CheckExploitData `json:"exploit_data,omitempty"`
	PriorityEpssThreshold *float64              `json:"priority_epss_threshold,omitempty"`
	// Unanswered lists, by index, every item no batch answered.
	Unanswered []UnansweredItem `json:"unanswered"`
	// Unsupported lists enum values in the answers that the client does not
	// know, at paths that use the whole input's indexes.
	Unsupported []UnsupportedValue `json:"-"`
	// Requests counts the attempts that reached the transport, each retry and
	// each request of a split included.
	Requests int `json:"-"`
	// Retried is true when a batch was handed to the transport more than once
	// (after a busy slot, a rate limit or a connection failure). A split is
	// not a retry.
	Retried bool `json:"-"`
}

// UnansweredItem is an input item that no batch answered.
type UnansweredItem struct {
	// Index is the item's position in the whole input.
	Index int `json:"index"`
	// ID is the caller's id for the item, when it had one.
	ID *string `json:"id"`
	// Sent is true when the item was in at least one request that reached the
	// transport, including a batch that was refused whole.
	Sent bool `json:"sent"`
	// Cause is why the item is unanswered: a *Problem (candidate or time
	// limit, or the error that stopped the run) or a client error.
	Cause error `json:"-"`
}

// CheckComponents checks req's items in batches and merges the answers. A
// candidate-limit 422 splits a batch in halves, recursively; a check
// time-limit 503 splits once per branch of the split tree when the policy
// allows, and otherwise leaves the batch's items unanswered. An item that
// alone exceeds a limit is unanswered. Any other failure stops the run: no
// further batch is sent. A 200 answer that is malformed is such a failure: a
// *DecodeError, whether the whole body is refused or only some of its results
// (the batch's valid results are then kept, and each refused item is
// unanswered with its own decode cause). The merged result is returned
// whenever the run started, together with the error that stopped it, if any.
// Request-level options are sent unchanged on every batch. Empty input is
// refused.
func (c *Client) CheckComponents(exec *Execution, orgID openapi_types.UUID, req gen.CheckRequest) (*CheckRun, error) {
	if exec == nil || exec.ctx == nil {
		return nil, &InputError{Operation: OpCheckComponents, Field: "execution", Reason: "is nil: build one with NewExecution"}
	}
	if len(req.Items) == 0 {
		return nil, &InputError{Operation: OpCheckComponents, Field: "items", Reason: "is empty"}
	}
	r, err := newCheckRunner(c, exec, orgID, req)
	if err != nil {
		return nil, err
	}
	var stop error
	for _, batch := range r.batches() {
		if stop = r.send(batch, true); stop != nil {
			break
		}
	}
	return r.finish(stop), stop
}

type itemState int

const (
	itemPending itemState = iota
	itemAnswered
	itemUnanswered
)

// checkRunner holds one batched check's state.
type checkRunner struct {
	c        *Client
	exec     *Execution
	orgID    openapi_types.UUID
	req      gen.CheckRequest
	envelope []byte
	encoded  [][]byte
	state    []itemState
	sent     []bool
	run      CheckRun
	merge    checkMerge
}

func newCheckRunner(c *Client, exec *Execution, orgID openapi_types.UUID, req gen.CheckRequest) (*checkRunner, error) {
	env := req
	env.Items = []gen.CheckItem{}
	envBytes, err := json.Marshal(env)
	if err != nil {
		return nil, err
	}
	r := &checkRunner{
		c: c, exec: exec, orgID: orgID, req: req,
		envelope: envBytes,
		encoded:  make([][]byte, len(req.Items)),
		state:    make([]itemState, len(req.Items)),
		sent:     make([]bool, len(req.Items)),
		merge:    newCheckMerge(),
	}
	for i, item := range req.Items {
		if r.encoded[i], err = json.Marshal(item); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// batches cuts the items, in order, into batches of at most
// MaxCheckBatchItems items and MaxCheckBatchBytes encoded bytes. An item too
// large for a request of its own is left unanswered and in no batch.
func (r *checkRunner) batches() [][]int {
	var out [][]int
	var cur []int
	size := len(r.envelope)
	for i, enc := range r.encoded {
		if len(r.envelope)+len(enc) > MaxCheckBatchBytes {
			r.leave([]int{i}, &InputError{Operation: OpCheckComponents, Field: fmt.Sprintf("items[%d]", i),
				Reason: fmt.Sprintf("alone is larger than the %d-byte request bound", MaxCheckBatchBytes)})
			continue
		}
		add := len(enc)
		if len(cur) > 0 {
			add++ // the comma between items
		}
		if len(cur) == MaxCheckBatchItems || size+add > MaxCheckBatchBytes {
			out = append(out, cur)
			cur, size, add = nil, len(r.envelope), len(enc)
		}
		cur = append(cur, i)
		size += add
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	return out
}

// encode builds the request body for the items at idx: the envelope, whose
// items member is last and empty, with the encoded items placed between its
// brackets. Its length is len(envelope) + the items' lengths + the commas.
func (r *checkRunner) encode(idx []int) []byte {
	var b bytes.Buffer
	head, tail := r.envelope[:len(r.envelope)-2], r.envelope[len(r.envelope)-2:]
	b.Write(head)
	for k, i := range idx {
		if k > 0 {
			b.WriteByte(',')
		}
		b.Write(r.encoded[i])
	}
	b.Write(tail)
	return b.Bytes()
}

// send checks the items at idx and splits by the rules. A non-nil error stops
// the run. timeSplitLeft says whether this branch may still split on a time
// limit.
func (r *checkRunner) send(idx []int, timeSplitLeft bool) error {
	body := r.encode(idx)
	resp, meta, err := r.c.do(r.exec, OpCheckComponents, func(ctx context.Context, gc *gen.Client, ed ...gen.RequestEditorFn) (*http.Response, error) {
		return gc.CheckComponentsWithBody(ctx, r.orgID, jsonContentType, bytes.NewReader(body), ed...)
	})
	r.run.Requests += meta.sends
	if meta.sends > 0 {
		for _, i := range idx {
			r.sent[i] = true
		}
	}
	if meta.retried() {
		r.run.Retried = true
	}
	if _, refused := err.(*AttemptRefusedError); refused {
		// The hook refused the attempt: nothing was sent, so no split rule
		// applies, whatever the refusal wraps.
		return err
	}
	// Split rules read only a problem response that judge returned, never a
	// problem found inside another error, such as a transport failure.
	problem, _ := err.(*Problem)
	switch {
	case err == nil:
		return r.accept(idx, resp)
	case problem != nil && IsCandidateLimit(problem):
		if len(idx) == 1 {
			r.leave(idx, err)
			return nil
		}
		if cerr := r.exec.ctx.Err(); cerr != nil {
			return cerr
		}
		return r.halves(idx, timeSplitLeft)
	case problem != nil && IsCheckTimeLimit(problem):
		// The time-limit type also covers a cancelled request.
		if cerr := r.exec.ctx.Err(); cerr != nil {
			return cerr
		}
		if len(idx) == 1 || !r.exec.policy.SplitOnCheckTimeLimit || !timeSplitLeft {
			r.leave(idx, err)
			return nil
		}
		return r.halves(idx, false)
	default:
		return err
	}
}

func (r *checkRunner) halves(idx []int, timeSplitLeft bool) error {
	mid := len(idx) / 2
	if err := r.send(idx[:mid], timeSplitLeft); err != nil {
		return err
	}
	return r.send(idx[mid:], timeSplitLeft)
}

// leave marks the pending items at idx unanswered with cause.
func (r *checkRunner) leave(idx []int, cause error) {
	for _, i := range idx {
		if r.state[i] != itemPending {
			continue
		}
		r.state[i] = itemUnanswered
		r.run.Unanswered = append(r.run.Unanswered, UnansweredItem{Index: i, ID: r.req.Items[i].Id, Sent: r.sent[i], Cause: cause})
	}
}

// accept validates one answered batch and merges it. An invalid answer is a
// *DecodeError that stops the run.
func (r *checkRunner) accept(idx []int, resp *response) error {
	invalid := func(err error) error {
		return &DecodeError{Operation: OpCheckComponents, Status: resp.status, RequestID: resp.requestID, Err: r.c.red().err(err), raw: resp.body}
	}
	// The streaming pass bounds the result count, and the advisories and
	// matched ranges of each result, before the generated slices are built,
	// so a body inside the byte limit cannot make the decoder allocate more
	// entries than the server ever sends. Decoding runs after the
	// attempt's context has ended: it is bounded by the body's size limit, and
	// encoding/json does not observe a context, so a deadline could not stop it.
	shape := shapeCheck{rules: checkRules, itemArray: "results", itemKey: "index", maxItems: len(idx), arrayLimits: checkArrayLimits}
	if err := shape.walk(resp.body); err != nil {
		return invalid(err)
	}
	if shape.items != len(idx) {
		return invalid(fmt.Errorf("results has %d entries for %d items", shape.items, len(idx)))
	}
	var batch gen.CheckResults
	if err := json.Unmarshal(resp.body, &batch); err != nil {
		return invalid(err)
	}
	// The decoded results are the ones used below, so their count is checked
	// again on them: the streaming count is of what the pass read, which the
	// decoder could in principle read differently.
	if len(batch.Results) != len(idx) {
		return invalid(fmt.Errorf("results decoded to %d entries for %d items", len(batch.Results), len(idx)))
	}
	// The indexes are checked on the decoded values, the ones used below, and
	// the whole batch is checked before any item's state changes.
	seen := make([]bool, len(idx))
	for pos, res := range batch.Results {
		if res.Index < 0 || res.Index >= int64(len(idx)) {
			return invalid(fmt.Errorf("results[%d].index %d is not an item index", pos, res.Index))
		}
		if seen[res.Index] {
			return invalid(fmt.Errorf("results[%d].index %d is repeated", pos, res.Index))
		}
		seen[res.Index] = true
	}
	if r.merge.threshold != nil && *r.merge.threshold != batch.PriorityEpssThreshold {
		return invalid(fmt.Errorf("priority_epss_threshold %v differs from %v in an earlier batch", batch.PriorityEpssThreshold, *r.merge.threshold))
	}
	// A result that lacks a required member, or whose favourable verdict
	// contradicts its own data, is not an answer: its item is unanswered with
	// a decode cause and is never reported as cleared. The batch's other
	// results are independent answers and are kept, but a malformed answer
	// stops the run, and only a batch with an accepted result contributes
	// its completeness, feeds, exploit data and threshold.
	accepted := 0
	var refused []error
	for pos, res := range batch.Results {
		orig := idx[res.Index]
		fault := shape.itemFaults[pos]
		if fault == nil {
			fault = contradiction(res)
		}
		if fault != nil {
			cause := invalid(fmt.Errorf("results[%d]: %w", pos, fault))
			r.leave([]int{orig}, cause)
			refused = append(refused, cause)
			continue
		}
		res.Index = int64(orig)
		r.state[orig] = itemAnswered
		r.run.Results = append(r.run.Results, res)
		r.run.Unsupported = append(r.run.Unsupported, unknownEnums(res, fmt.Sprintf("results[%d]", orig))...)
		accepted++
	}
	if err := r.settle(idx, invalid); err != nil {
		return err
	}
	if accepted > 0 {
		r.merge.add(batch)
	}
	if len(refused) > 0 {
		return invalid(fmt.Errorf("%d of %d results were refused, the first: %w", len(refused), len(batch.Results), errors.Unwrap(refused[0])))
	}
	return nil
}

// settle is the last check on an answered batch: every item of idx must now
// be answered or unanswered. An item still pending would be in neither list
// of the merged result; it is left unanswered with a decode cause, and the
// run stops.
func (r *checkRunner) settle(idx []int, invalid func(error) error) error {
	var pending []int
	for _, i := range idx {
		if r.state[i] == itemPending {
			pending = append(pending, i)
		}
	}
	if len(pending) == 0 {
		return nil
	}
	err := invalid(fmt.Errorf("%d items of the batch were in no result", len(pending)))
	r.leave(pending, err)
	return err
}

// finish marks every item still pending unanswered with the stopping error
// and builds the merged result.
func (r *checkRunner) finish(stop error) *CheckRun {
	if stop != nil {
		for i := range r.state {
			r.leave([]int{i}, stop)
		}
	}
	run := r.run
	slices.SortFunc(run.Results, func(a, b gen.CheckItemResult) int { return int(a.Index - b.Index) })
	slices.SortFunc(run.Unanswered, func(a, b UnansweredItem) int { return a.Index - b.Index })
	if run.Results == nil {
		run.Results = []gen.CheckItemResult{}
	}
	if run.Unanswered == nil {
		run.Unanswered = []UnansweredItem{}
	}
	r.merge.apply(&run)
	return &run
}

// The server's limits on the lists nested in one check result. They are
// copied from maxListedAdvisories and maxMatchedRanges in
// internal/check/evaluate.go, which the client cannot import and which are
// unexported; TestCheckListLimitsMatchServer reads them from that file and
// fails when a copy differs.
const (
	maxAdvisoriesPerItem        = 100
	maxMatchedRangesPerAdvisory = 20
)

// checkArrayLimits bound the nested lists of a check answer in the shape
// pass, before anything is decoded.
var checkArrayLimits = map[string]int{
	"results[].advisories":                  maxAdvisoriesPerItem,
	"results[].advisories[].matched_ranges": maxMatchedRangesPerAdvisory,
}

// checkRules are the members a check answer must have, as openapi.json
// declares them (TestObjectRulesMatchOpenAPI keeps them in step). A missing
// required member would decode to a zero value that states a fact: false for
// advisories_truncated, zero counts, no priority.
var checkRules = map[string]objectRule{
	"": {schema: "CheckResults", required: []string{"data_complete", "feeds", "priority_epss_threshold", "exploit_data", "results"},
		optional: []string{"$schema"}},
	"exploit_data": {schema: "CheckExploitData", required: []string{"kev_last_success_at", "epss_last_success_at", "epss_score_date", "stale"},
		nullable: []string{"kev_last_success_at", "epss_last_success_at", "epss_score_date"}},
	"feeds[]": {schema: "CheckFeedStatus", required: []string{"name", "complete", "last_success_at"}, nullable: []string{"last_success_at"}},
	"results[]": {schema: "CheckItemResult",
		required: []string{"index", "id", "status", "reason", "priority", "component", "data_complete", "counts", "advisories", "advisories_truncated", "warnings", "error"},
		nullable: []string{"id", "reason", "priority", "component", "error"}},
	"results[].counts": {schema: "CheckCounts", required: []string{"affected", "cannot_evaluate", "not_affected", "retracted", "cannot_evaluate_by_reason"}},
	"results[].component": {schema: "CheckComponent", required: []string{"kind", "version"},
		optional: []string{"ecosystem", "name", "part", "product", "vendor"}},
	"results[].error": {schema: "CheckItemError", required: []string{"code", "message"}},
	"results[].advisories[]": {schema: "CheckAdvisory",
		required: []string{"advisory_id", "cve_ids", "verdict", "reason", "fixed_version", "fix_major", "fix_ecosystem", "matched_ranges",
			"matched_ranges_total", "severity", "cvss_v3_score", "epss_score", "in_cisa_kev", "priority"},
		nullable: []string{"reason", "fixed_version", "fix_major", "fix_ecosystem", "severity", "cvss_v3_score", "epss_score", "in_cisa_kev", "priority"}},
	"results[].advisories[].matched_ranges[]": {schema: "CheckMatchedRange", required: []string{"evidence", "introduced"},
		optional: []string{"cpe", "ecosystem", "fixed", "last_affected"}},
}

// contradiction returns why a result states what the server cannot produce,
// or nil. It follows internal/check/evaluate.go:
//   - evaluateItem's counts start at zero and are only incremented (the loop
//     over an item's advisories), so no count is negative, for any status;
//   - cannot_evaluate and the reason's cannot_evaluate_by_reason count are
//     incremented together and nowhere else (evaluateItem's advisory loop),
//     so for any status the reason counts sum to cannot_evaluate, as the
//     API's CheckCounts documents (internal/api/check.go); a favourable
//     verdict, which has no unresolved record, has no reason count;
//   - an item that could not be read returns at once with status invalid and
//     its error (the early return on item.Error), so a favourable verdict has
//     no error;
//   - advisories_truncated is set only when more than maxListedAdvisories
//     advisories are listed, and advisories are listed only when affected or
//     unresolved, so a favourable verdict lists none and is not truncated;
//   - setStatus gives not_affected only with complete data, no affected or
//     unresolved record and at least one record that does not report the
//     version affected, and no_advisory_found only with complete data and no
//     record of those three kinds; a priority is set only when affected.
func contradiction(res gen.CheckItemResult) error {
	c := res.Counts
	if c.Affected < 0 || c.CannotEvaluate < 0 || c.NotAffected < 0 || c.Retracted < 0 {
		return errors.New("a count is negative")
	}
	var byReason int64
	for reason, n := range c.CannotEvaluateByReason {
		if n < 0 {
			return fmt.Errorf("counts.cannot_evaluate_by_reason.%s is negative", reason)
		}
		byReason += n
	}
	if byReason != c.CannotEvaluate {
		return fmt.Errorf("counts.cannot_evaluate_by_reason sums to %d, not cannot_evaluate %d", byReason, c.CannotEvaluate)
	}
	switch res.Status {
	case gen.CheckItemResultStatusNotAffected:
		if c.NotAffected <= 0 {
			return errors.New("not_affected with no record that does not report the version affected")
		}
	case gen.CheckItemResultStatusNoAdvisoryFound:
		if c.NotAffected != 0 {
			return errors.New("no_advisory_found with a record that does not report the version affected")
		}
	default:
		return nil
	}
	switch {
	case !res.DataComplete:
		return fmt.Errorf("%s with incomplete data", res.Status)
	case c.Affected != 0 || c.CannotEvaluate != 0:
		return fmt.Errorf("%s with an affected or unresolved record", res.Status)
	case len(res.Advisories) != 0:
		return fmt.Errorf("%s with advisories listed", res.Status)
	case res.AdvisoriesTruncated:
		return fmt.Errorf("%s with advisories_truncated", res.Status)
	case res.Priority != nil:
		return fmt.Errorf("%s with a priority", res.Status)
	case res.Error != nil:
		return fmt.Errorf("%s with an item error", res.Status)
	}
	return nil
}

// checkMerge accumulates the batch-level fields of the answered batches.
type checkMerge struct {
	answered    int
	allComplete bool
	feeds       map[string]*feedMerge
	stale       bool
	kev         earliest[time.Time]
	epss        earliest[time.Time]
	scoreDate   earliest[openapi_types.Date]
	threshold   *float64
}

type feedMerge struct {
	complete bool
	last     earliest[time.Time]
}

// earliest keeps the earliest of several nullable values; one null makes the
// result null.
type earliest[T any] struct {
	value  *T
	null   bool
	before func(a, b T) bool
}

func (e *earliest[T]) add(v *T) {
	switch {
	case e.null:
	case v == nil:
		e.null, e.value = true, nil
	case e.value == nil || e.before(*v, *e.value):
		x := *v
		e.value = &x
	}
}

func timeBefore(a, b time.Time) bool { return a.Before(b) }

func dateBefore(a, b openapi_types.Date) bool { return a.Before(b.Time) }

func newCheckMerge() checkMerge {
	return checkMerge{
		allComplete: true,
		feeds:       map[string]*feedMerge{},
		kev:         earliest[time.Time]{before: timeBefore},
		epss:        earliest[time.Time]{before: timeBefore},
		scoreDate:   earliest[openapi_types.Date]{before: dateBefore},
	}
}

func (m *checkMerge) add(b gen.CheckResults) {
	m.answered++
	m.allComplete = m.allComplete && b.DataComplete
	for _, f := range b.Feeds {
		fm, ok := m.feeds[f.Name]
		if !ok {
			fm = &feedMerge{complete: true, last: earliest[time.Time]{before: timeBefore}}
			m.feeds[f.Name] = fm
		}
		fm.complete = fm.complete && f.Complete
		fm.last.add(f.LastSuccessAt)
	}
	m.stale = m.stale || b.ExploitData.Stale
	m.kev.add(b.ExploitData.KevLastSuccessAt)
	m.epss.add(b.ExploitData.EpssLastSuccessAt)
	m.scoreDate.add(b.ExploitData.EpssScoreDate)
	if m.threshold == nil {
		t := b.PriorityEpssThreshold
		m.threshold = &t
	}
}

func (m *checkMerge) apply(run *CheckRun) {
	run.DataComplete = m.answered > 0 && m.allComplete && len(run.Unanswered) == 0
	names := make([]string, 0, len(m.feeds))
	for name := range m.feeds {
		names = append(names, name)
	}
	slices.SortFunc(names, strings.Compare)
	run.Feeds = make([]gen.CheckFeedStatus, 0, len(names))
	for _, name := range names {
		fm := m.feeds[name]
		run.Feeds = append(run.Feeds, gen.CheckFeedStatus{Name: name, Complete: fm.complete, LastSuccessAt: fm.last.value})
	}
	if m.answered == 0 {
		return
	}
	run.ExploitData = &gen.CheckExploitData{
		Stale:             m.stale,
		KevLastSuccessAt:  m.kev.value,
		EpssLastSuccessAt: m.epss.value,
		EpssScoreDate:     m.scoreDate.value,
	}
	run.PriorityEpssThreshold = m.threshold
}
