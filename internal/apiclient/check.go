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
	"github.com/scarson/cvert-ops/internal/ecosystem"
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
//
// When req names a TargetId, every accepted result carries Target, checked
// against the rest of its result (targetFault), and a result without one is
// refused; when it names none, a result that carries the member, even as
// null, is refused. What a caller may conclude from a block: a record's
// Disposition is that one advisory record's outcome, and only the item's
// Status not_affected clears the version, so a not_affected record does not.
// Evaluated true with no record means no matching record among the item's
// candidate rows: it does not say the advisory exists or that the component is
// safe, and it says nothing about feed completeness (DataComplete does).
// Evaluated false (an invalid item, or one over its candidate limit) says
// nothing. Matching is on the stored advisory ID and the CVE that ID names,
// never a feed's alias. A Disposition the client does not know is kept as
// received and listed in Unsupported. docs/agents.md, section 3, "Asking
// about one advisory", has the rest.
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

// checkRunner holds one batched check's state. head and tail are the request
// body around its items (checkEnvelope); envelope is their combined length.
type checkRunner struct {
	c          *Client
	exec       *Execution
	orgID      openapi_types.UUID
	req        gen.CheckRequest
	head, tail []byte
	envelope   int
	encoded    [][]byte
	state      []itemState
	sent       []bool
	run        CheckRun
	merge      checkMerge
}

func newCheckRunner(c *Client, exec *Execution, orgID openapi_types.UUID, req gen.CheckRequest) (*checkRunner, error) {
	head, tail, err := checkEnvelope(req)
	if err != nil {
		return nil, err
	}
	r := &checkRunner{
		c: c, exec: exec, orgID: orgID, req: req,
		head: head, tail: tail, envelope: len(head) + len(tail),
		encoded: make([][]byte, len(req.Items)),
		state:   make([]itemState, len(req.Items)),
		sent:    make([]bool, len(req.Items)),
		merge:   newCheckMerge(),
	}
	for i, item := range req.Items {
		if r.encoded[i], err = json.Marshal(item); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// checkEnvelope returns the request body of req around its items: head opens
// the items member, which comes first, and tail closes it and holds every
// other member of req as json.Marshal encodes it, escaping included, except a
// null one: the generated TargetId has no omitempty, because target_id is
// nullable, and null means the same as absent. A body is head, the encoded
// items joined by commas, and tail, so its length is known before it is built.
func checkEnvelope(req gen.CheckRequest) (head, tail []byte, err error) {
	req.Items = []gen.CheckItem{}
	raw, err := json.Marshal(req)
	if err != nil {
		return nil, nil, err
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return nil, nil, err
	}
	delete(members, "items")
	for name, value := range members {
		if string(value) == "null" {
			delete(members, name)
		}
	}
	head, tail = []byte(`{"items":[`), []byte(`]}`)
	if len(members) == 0 {
		return head, tail, nil
	}
	options, err := json.Marshal(members) // an object, its members in name order
	if err != nil {
		return nil, nil, err
	}
	return head, append([]byte(`],`), options[1:]...), nil
}

// batches cuts the items, in order, into batches of at most
// MaxCheckBatchItems items and MaxCheckBatchBytes encoded bytes. An item too
// large for a request of its own is left unanswered and in no batch.
func (r *checkRunner) batches() [][]int {
	var out [][]int
	var cur []int
	size := r.envelope
	for i, enc := range r.encoded {
		if r.envelope+len(enc) > MaxCheckBatchBytes {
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
			cur, size, add = nil, r.envelope, len(enc)
		}
		cur = append(cur, i)
		size += add
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	return out
}

// encode builds the request body for the items at idx: the encoded items
// between the envelope's head and tail. Its length is r.envelope + the items'
// lengths + the commas.
func (r *checkRunner) encode(idx []int) []byte {
	var b bytes.Buffer
	b.Write(r.head)
	for k, i := range idx {
		if k > 0 {
			b.WriteByte(',')
		}
		b.Write(r.encoded[i])
	}
	b.Write(r.tail)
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
	shape := shapeCheck{rules: checkRules, itemArray: "results", itemKey: "index", maxItems: len(idx), arrayLimits: checkArrayLimits,
		noNullEntries: checkNoNullEntries}
	if r.req.TargetId == nil {
		shape.absent = map[string][]string{"results[]": {"target"}}
	}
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
		if fault == nil && r.req.TargetId != nil {
			fault = targetFault(res, *r.req.TargetId)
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

// checkTrackerPrefixes are the prefixes of the per-CVE distro tracker records,
// whose ID names the CVE inside it, as UBUNTU-CVE-2026-109618 names
// CVE-2026-109618. They are copied from distroCVEPrefixes in
// internal/check/advisory.go, which the client cannot import;
// TestCheckTrackerPrefixesMatchServer reads them from that file and fails when
// the copy differs.
var checkTrackerPrefixes = []string{"UBUNTU-", "DEBIAN-", "ALPINE-", "BELL-"}

// checkArrayLimits bound the nested lists of a check answer in the shape
// pass, before anything is decoded. A target block holds at most the record
// stored under the target's own ID and one tracker record per prefix that
// names it; TestCheckTargetRecordsLimitMatchesSpec compares that bound with
// the maxItems openapi.json declares.
var checkArrayLimits = map[string]int{
	"results[].advisories":                  maxAdvisoriesPerItem,
	"results[].advisories[].matched_ranges": maxMatchedRangesPerAdvisory,
	"results[].target.records":              len(checkTrackerPrefixes) + 1,
}

// checkNoNullEntries are the string arrays of a check answer that the wrapper
// compares between a listed advisory and its target record, where a null entry
// would decode to "" and hide a difference on the wire.
var checkNoNullEntries = map[string]bool{
	"results[].advisories[].cve_ids":     true,
	"results[].target.records[].cve_ids": true,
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
		nullable: []string{"id", "reason", "priority", "component", "error"},
		optional: []string{"target"}},
	"results[].target": {schema: "CheckTarget", required: []string{"id", "evaluated", "records"}},
	"results[].target.records[]": {schema: "CheckTargetRecord",
		required: []string{"advisory_id", "cve_ids", "disposition", "reason", "fixed_version", "fix_major", "fix_ecosystem", "priority"},
		nullable: []string{"reason", "fixed_version", "fix_major", "fix_ecosystem", "priority"}},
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
//     record of those three kinds; a priority is set only when affected;
//   - evaluateAdvisory sets fixed_version and fix_major together, only when
//     PickFix selects a non-empty version (and PickFix classifies the major of
//     every version it selects), and fix_ecosystem only beside them, so for
//     any status a listed advisory's fix members come together (fixFault).
func contradiction(res gen.CheckItemResult) error {
	for i, a := range res.Advisories {
		if err := fixFault(fmt.Sprintf("advisories[%d] %s", i, a.AdvisoryId), a.FixedVersion, a.FixMajor, a.FixEcosystem); err != nil {
			return err
		}
	}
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
	if err := itemStatusFault(res); err != nil {
		return err
	}
	if err := listedFault(res); err != nil {
		return err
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
	case res.Reason != nil && res.Reason.Valid():
		// An unfamiliar reason is kept for Unsupported.
		return fmt.Errorf("%s with reason %s", res.Status, *res.Reason)
	}
	if comp := res.Component; comp != nil &&
		comp.Kind == gen.CheckComponentKindPackage && comp.Ecosystem != nil {
		eco := *comp.Ecosystem
		if ecosystem.IsSubStreamBuild(eco, comp.Version) ||
			(res.Status == gen.CheckItemResultStatusNotAffected &&
				ecosystem.ListsFixesOnly(eco)) {
			return fmt.Errorf("%s contradicts coverage for ecosystem %s", res.Status, eco)
		}
	}
	return nil
}

// trackerCVE returns the CVE an advisory ID names, by the derivation of
// CVEIDsFor in internal/check/advisory.go: a CVE ID names itself, and a tracker
// ID (checkTrackerPrefixes) names the CVE inside it. known is false for an ID
// of any other form, whose CVEs the client does not derive.
func trackerCVE(advisoryID string) (cve string, known bool) {
	if strings.HasPrefix(advisoryID, "CVE-") {
		return advisoryID, true
	}
	for _, prefix := range checkTrackerPrefixes {
		if cve, ok := strings.CutPrefix(advisoryID, prefix); ok && strings.HasPrefix(cve, "CVE-") {
			return cve, true
		}
	}
	return "", false
}

// cveIDsFault returns why cve_ids differ from the CVE an advisory ID of a known
// form names, or nil.
func cveIDsFault(what, advisoryID string, cveIDs []string) error {
	cve, known := trackerCVE(advisoryID)
	if known && !slices.Equal(cveIDs, []string{cve}) {
		return fmt.Errorf("%s %s has cve_ids %v; its ID names [%s]", what, advisoryID, cveIDs, cve)
	}
	return nil
}

// sameText reports whether two nullable enum or string members hold the same
// value, or are both null.
func sameText[A, B ~string](a *A, b *B) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return string(*a) == string(*b)
}

// listedDiffers returns the first member a target record and the listed
// advisory with its ID both carry and disagree on, or "". A verdict and a
// disposition are compared as received, so a value the client does not know
// agrees only with the same value.
func listedDiffers(rec gen.CheckTargetRecord, a gen.CheckAdvisory) string {
	switch {
	case string(rec.Disposition) != string(a.Verdict):
		return "disposition " + string(rec.Disposition) + " against verdict " + string(a.Verdict)
	case !slices.Equal(rec.CveIds, a.CveIds):
		return "cve_ids"
	case !sameText(rec.Reason, a.Reason):
		return "reason"
	case !sameText(rec.FixedVersion, a.FixedVersion):
		return "fixed_version"
	case !sameText(rec.FixMajor, a.FixMajor):
		return "fix_major"
	case !sameText(rec.FixEcosystem, a.FixEcosystem):
		return "fix_ecosystem"
	case !sameText(rec.Priority, a.Priority):
		return "priority"
	}
	return ""
}

// itemStatusFault returns why an item's status, reason or counts contradict
// one another, or nil. It follows setStatus in internal/check/evaluate.go:
//   - distro_package_not_found is given only when the item grouped no
//     advisory record, so with every count zero, whatever status the answer
//     shows;
//   - for a status the client knows: distro_lists_fixes_only is given only
//     with status unresolved, and distro_package_not_found only with status
//     cannot_evaluate; an affected count (and so a listed affected advisory)
//     makes the item affected before every other rule; and an advisory with
//     too_many_ranges makes the item cannot_evaluate unless an affected one
//     makes it affected, before the rule that gives unresolved is reached.
func itemStatusFault(res gen.CheckItemResult) error {
	c := res.Counts
	reason := func(r gen.CheckItemResultReason) bool { return res.Reason != nil && *res.Reason == r }
	if reason(gen.CheckItemResultReasonDistroPackageNotFound) &&
		(c.Affected > 0 || c.CannotEvaluate > 0 || c.NotAffected > 0 || c.Retracted > 0) {
		return errors.New("item reason distro_package_not_found with an advisory record counted")
	}
	if !res.Status.Valid() {
		return nil
	}
	switch {
	case reason(gen.CheckItemResultReasonDistroListsFixesOnly) && res.Status != gen.CheckItemResultStatusUnresolved:
		return fmt.Errorf("reason distro_lists_fixes_only with status %s", res.Status)
	case reason(gen.CheckItemResultReasonDistroPackageNotFound) && res.Status != gen.CheckItemResultStatusCannotEvaluate:
		return fmt.Errorf("reason distro_package_not_found with status %s", res.Status)
	}
	if res.Status != gen.CheckItemResultStatusAffected {
		if c.Affected > 0 {
			return fmt.Errorf("status %s with an affected count", res.Status)
		}
		for i, a := range res.Advisories {
			if a.Verdict == gen.CheckAdvisoryVerdictAffected {
				return fmt.Errorf("status %s with advisories[%d] %s affected", res.Status, i, a.AdvisoryId)
			}
		}
	}
	if res.Status == gen.CheckItemResultStatusUnresolved && c.CannotEvaluateByReason[string(gen.CheckItemResultReasonTooManyRanges)] > 0 {
		return errors.New("unresolved with a too_many_ranges count")
	}
	return nil
}

// listedFault returns why a listed advisory contradicts the evaluator, or nil.
// It follows evaluateAdvisory and evaluateItem in internal/check/evaluate.go:
//   - an advisory that cannot be evaluated has a non-empty reason
//     (withFailureReason), no fix (set only in the Affected branch) and no
//     priority (advisoryPriority gives none);
//   - evaluateItem counts each advisory that cannot be evaluated under the
//     reason it carries (CannotEvaluateByReason[out.Reason]), so no reason
//     has more listed advisories than its count;
//   - the item's priority is itemPriority over every listed advisory before
//     the listing is cut, and sortAdvisories orders by tier first, with every
//     advisory that has no tier (one that cannot be evaluated) after every
//     affected one, before the listing keeps its first maxListedAdvisories;
//     so the highest tier is always listed, and when every listed verdict and
//     affected tier is known the item's tier is the highest listed one,
//     truncated or not, and no listed affected tier is above it.
//
// A tier or verdict the client does not know, or a null tier, is not judged:
// the command-line client decides for itself what an affected item with no
// priority means.
func listedFault(res gen.CheckItemResult) error {
	item := -1
	if res.Priority != nil {
		item = slices.Index(priorityTiers, string(*res.Priority))
	}
	var affected int64
	highest, allKnown := len(priorityTiers), true
	// Listed advisories that cannot be evaluated, by the reason received. A
	// target record is counted against the same counts on its own in
	// targetFault, never added to these, so an advisory that is listed and a
	// target record is not counted twice.
	perReason := map[string]int64{}
	for i, a := range res.Advisories {
		at := fmt.Sprintf("advisories[%d] %s", i, a.AdvisoryId)
		if !a.Verdict.Valid() {
			allKnown = false
		}
		switch a.Verdict {
		case gen.CheckAdvisoryVerdictCannotEvaluate:
			if a.Reason == nil || *a.Reason == "" {
				return fmt.Errorf("%s is cannot_evaluate and has no reason", at)
			}
			perReason[string(*a.Reason)]++
			for _, m := range []struct {
				name string
				set  bool
			}{
				{"fixed_version", a.FixedVersion != nil}, {"fix_major", a.FixMajor != nil},
				{"fix_ecosystem", a.FixEcosystem != nil}, {"priority", a.Priority != nil},
			} {
				if m.set {
					return fmt.Errorf("%s is cannot_evaluate and carries %s", at, m.name)
				}
			}
		case gen.CheckAdvisoryVerdictAffected:
			affected++
			tier := -1
			if a.Priority != nil {
				tier = slices.Index(priorityTiers, string(*a.Priority))
			}
			if tier < 0 {
				allKnown = false
				continue
			}
			if a.InCisaKev != nil && *a.InCisaKev &&
				*a.Priority != gen.CheckAdvisoryPriorityKev &&
				*a.Priority != gen.CheckAdvisoryPriorityKevRansomware {
				return fmt.Errorf("%s is in CISA KEV with priority %s", at, *a.Priority)
			}
			if item >= 0 && tier < item {
				return fmt.Errorf("%s priority %s is above the item's priority %s", at, *a.Priority, *res.Priority)
			}
			highest = min(highest, tier)
		}
	}
	if affected > 0 && allKnown && item >= 0 && item != highest {
		return fmt.Errorf("item priority %s is not %s, the highest tier of its listed affected advisories", *res.Priority, priorityTiers[highest])
	}
	for reason, n := range perReason {
		if count := res.Counts.CannotEvaluateByReason[reason]; n > count {
			return fmt.Errorf("%d listed cannot_evaluate advisories with reason %s, more than counts.cannot_evaluate_by_reason.%s %d",
				n, reason, reason, count)
		}
	}
	return nil
}

// priorityTiers are the priority tier values, highest first, copied from
// priorityOrder in internal/check/priority.go, which the client cannot import;
// TestCheckPriorityTiersMatchServer reads them from that file and fails when
// the copy differs.
var priorityTiers = []string{"kev_ransomware", "kev", "epss_high", "other"}

// fixFault returns why the fix members of a listed advisory or a target record
// (named by at) do not come together as the evaluator sets them, or nil: a
// fixed_version is never empty and always has a fix_major, and a fix_major or
// a fix_ecosystem never comes without a fixed_version.
func fixFault[M ~string](at string, fixed *string, major *M, eco *string) error {
	switch {
	case fixed != nil && *fixed == "":
		return fmt.Errorf("%s has an empty fixed_version", at)
	case fixed == nil && major != nil:
		return fmt.Errorf("%s has fix_major without fixed_version", at)
	case fixed != nil && major == nil:
		return fmt.Errorf("%s has fixed_version without fix_major", at)
	case fixed == nil && eco != nil:
		return fmt.Errorf("%s has fix_ecosystem without fixed_version", at)
	}
	return nil
}

// carried returns the first of names, members of a target record that hold a
// reason, a fix or a priority, that rec does not leave null, or "".
func carried(rec gen.CheckTargetRecord, names ...string) string {
	set := map[string]bool{"reason": rec.Reason != nil, "fixed_version": rec.FixedVersion != nil, "fix_major": rec.FixMajor != nil,
		"fix_ecosystem": rec.FixEcosystem != nil, "priority": rec.Priority != nil}
	for _, name := range names {
		if set[name] {
			return name
		}
	}
	return ""
}

// targetFault returns why the target block of a result to a run that asked for
// target states what the server cannot produce, or nil. Each rule follows
// internal/check/evaluate.go:
//   - evaluateItem gives the result its Target before its first return, with ID
//     the request's target_id and Records an empty, non-nil list, so the block
//     is present, names the target and holds a list;
//   - Evaluated is set only after the returns for an invalid item (item.Error)
//     and for an item over its candidate limit (overItemLimit, the only source
//     of too_many_candidates, whatever status the answer shows), and records
//     are added only in the loop after it, so an unevaluated block holds no
//     record and those items are never evaluated; an item with an error takes
//     the first of those returns, so it is never evaluated either; and since
//     those two returns are the only ones before Evaluated is set, an
//     unevaluated block comes only with status invalid, or with status
//     cannot_evaluate and reason too_many_candidates (an unknown status is
//     not judged);
//   - the loop visits each grouped advisory ID once (rows.advisories is keyed
//     by it), and Target.add records it only when MatchesTarget holds, so no
//     record repeats, no advisory is listed twice, and each record names the
//     target as its ID or among its cve_ids;
//   - Target.add uses CVEIDsFor for cve_ids, and evaluateAdvisory uses it for a
//     listed advisory, so a CVE or tracker ID's cve_ids are the CVE it names;
//   - each Target.add sits beside the count increment of its outcome
//     (Retracted, NotAffected, Affected, CannotEvaluate), and a cannot_evaluate
//     record's beside CannotEvaluateByReason[out.Reason], the reason its
//     listed form carries, so no disposition, and no reason of a
//     cannot_evaluate record, has more records than its count;
//   - evaluateAdvisory sets a fix (PickFix, fixEcosystem) only in its
//     Affected branch and a reason only outside it, and advisoryPriority
//     returns a tier for every affected advisory and nil for any other, so
//     an affected record has no reason and has a priority, and a
//     cannot_evaluate record has no fix and no priority, listed or cut;
//     withFailureReason gives every advisory that cannot be evaluated a
//     non-empty reason (evaluation_failed when it has none), so a
//     cannot_evaluate record always has one, and every record's fix members
//     come together as fixFault states;
//   - evaluateItem takes the item's priority with itemPriority, the highest
//     tier of every advisory it lists, before the listing is cut, so an item
//     with an affected record has a priority, and no affected record's tier is
//     above it (a tier the client does not know is not compared);
//   - setStatus gives distro_package_not_found only when the item grouped no
//     advisory record at all (len(rows.advisories) == 0; a retracted record
//     counts), so that reason comes with no target record (and with no
//     count, which itemStatusFault checks in every run);
//   - setStatus's first rule makes an item with an affected record affected;
//   - every listed advisory passes through Target.add with the same ID and its
//     own Advisory value, whose members the record copies, so a listed advisory
//     that names the target is a record and the two agree, the verdict and the
//     disposition included (compared as received, known or not);
//   - the listing is cut only past maxListedAdvisories, setting
//     AdvisoriesTruncated, so an affected or cannot_evaluate record is listed
//     unless the listing was cut;
//   - a retracted or not_affected record is added with no listed form (the
//     loop skips both before an advisory is listed), so it is not listed and
//     its reason, fix and priority members are null.
//
// A disposition the client does not know is kept, and the rules that read a
// disposition's meaning skip it; it still agrees with a listed verdict only
// when the two are the same value.
func targetFault(res gen.CheckItemResult, target string) error {
	for i, a := range res.Advisories {
		if err := cveIDsFault(fmt.Sprintf("advisories[%d]", i), a.AdvisoryId, a.CveIds); err != nil {
			return err
		}
	}
	tb := res.Target
	switch {
	case tb == nil:
		return errors.New("target is missing or null, and the request asked for one")
	case tb.Id != target:
		return fmt.Errorf("target.id %q is not the requested %q", tb.Id, target)
	case tb.Records == nil:
		return errors.New("target.records is null")
	case !tb.Evaluated && len(tb.Records) > 0:
		return errors.New("target is not evaluated but holds records")
	}
	tooMany := res.Reason != nil && *res.Reason == gen.CheckItemResultReasonTooManyCandidates
	if tb.Evaluated && (res.Status == gen.CheckItemResultStatusInvalid || tooMany) {
		return fmt.Errorf("target is evaluated on an item with status %s whose candidates are not read", res.Status)
	}
	if tb.Evaluated && res.Error != nil {
		return errors.New("target is evaluated on an item with an error")
	}
	notRead := res.Status == gen.CheckItemResultStatusInvalid || res.Status == gen.CheckItemResultStatusCannotEvaluate && tooMany
	if !tb.Evaluated && res.Status.Valid() && !notRead {
		return fmt.Errorf("target is not evaluated on an item with status %s, whose candidates were read", res.Status)
	}

	// itemStatusFault refuses the reason beside any count, in every run.
	if res.Reason != nil && *res.Reason == gen.CheckItemResultReasonDistroPackageNotFound && len(tb.Records) > 0 {
		return errors.New("item reason distro_package_not_found with a record in the target block")
	}

	listed := make(map[string]gen.CheckAdvisory, len(res.Advisories))
	for i, a := range res.Advisories {
		if _, dup := listed[a.AdvisoryId]; dup {
			return fmt.Errorf("advisories[%d] %s is listed twice", i, a.AdvisoryId)
		}
		listed[a.AdvisoryId] = a
	}
	seen := map[string]bool{}
	perDisposition := map[gen.CheckTargetRecordDisposition]int64{}
	perReason := map[string]int64{} // known cannot_evaluate records, by reason
	for j, rec := range tb.Records {
		at := fmt.Sprintf("target.records[%d] %s", j, rec.AdvisoryId)
		if seen[rec.AdvisoryId] {
			return fmt.Errorf("%s is repeated", at)
		}
		seen[rec.AdvisoryId] = true
		if rec.AdvisoryId != target && !slices.Contains(rec.CveIds, target) {
			return fmt.Errorf("%s names neither the target nor it among its cve_ids", at)
		}
		if err := cveIDsFault(fmt.Sprintf("target.records[%d]", j), rec.AdvisoryId, rec.CveIds); err != nil {
			return err
		}
		a, isListed := listed[rec.AdvisoryId]
		if isListed {
			if member := listedDiffers(rec, a); member != "" {
				return fmt.Errorf("%s differs from its listed advisory in %s", at, member)
			}
		}
		if rec.Disposition.Valid() {
			perDisposition[rec.Disposition]++
		}
		switch rec.Disposition {
		case gen.CheckTargetRecordDispositionAffected, gen.CheckTargetRecordDispositionCannotEvaluate:
			if !isListed && !res.AdvisoriesTruncated {
				return fmt.Errorf("%s is %s but is not listed, and the listing is not truncated", at, rec.Disposition)
			}
		case gen.CheckTargetRecordDispositionNotAffected, gen.CheckTargetRecordDispositionRetracted:
			if isListed {
				return fmt.Errorf("%s is %s but is listed", at, rec.Disposition)
			}
		}
		// The members each known disposition leaves null, also for a record cut
		// from the listing.
		var mustBeNull []string
		switch rec.Disposition {
		case gen.CheckTargetRecordDispositionAffected:
			mustBeNull = []string{"reason"}
			if rec.Priority == nil {
				return fmt.Errorf("%s is affected and has no priority", at)
			}
			if res.Priority == nil {
				return fmt.Errorf("%s is affected and the item has no priority", at)
			}
			// Both ranks are known values here only when both tiers are.
			if r, i := slices.Index(priorityTiers, string(*rec.Priority)), slices.Index(priorityTiers, string(*res.Priority)); r >= 0 && i >= 0 && r < i {
				return fmt.Errorf("%s priority %s is above the item's priority %s", at, *rec.Priority, *res.Priority)
			}
		case gen.CheckTargetRecordDispositionCannotEvaluate:
			mustBeNull = []string{"fixed_version", "fix_major", "fix_ecosystem", "priority"}
			if rec.Reason == nil || *rec.Reason == "" {
				return fmt.Errorf("%s is cannot_evaluate and has no reason", at)
			}
			perReason[string(*rec.Reason)]++
		case gen.CheckTargetRecordDispositionNotAffected, gen.CheckTargetRecordDispositionRetracted:
			mustBeNull = []string{"reason", "fixed_version", "fix_major", "fix_ecosystem", "priority"}
		}
		if member := carried(rec, mustBeNull...); member != "" {
			return fmt.Errorf("%s is %s and carries %s", at, rec.Disposition, member)
		}
		if err := fixFault(at, rec.FixedVersion, rec.FixMajor, rec.FixEcosystem); err != nil {
			return err
		}
		if rec.Disposition == gen.CheckTargetRecordDispositionAffected && res.Status != gen.CheckItemResultStatusAffected {
			return fmt.Errorf("%s is an affected record on an item with status %s", at, res.Status)
		}
	}
	for disposition, count := range map[gen.CheckTargetRecordDisposition]int64{
		gen.CheckTargetRecordDispositionAffected:       res.Counts.Affected,
		gen.CheckTargetRecordDispositionNotAffected:    res.Counts.NotAffected,
		gen.CheckTargetRecordDispositionCannotEvaluate: res.Counts.CannotEvaluate,
		gen.CheckTargetRecordDispositionRetracted:      res.Counts.Retracted,
	} {
		if perDisposition[disposition] > count {
			return fmt.Errorf("target holds %d %s records, more than counts.%s %d", perDisposition[disposition], disposition, disposition, count)
		}
	}
	for reason, n := range perReason {
		if count := res.Counts.CannotEvaluateByReason[reason]; n > count {
			return fmt.Errorf("target holds %d cannot_evaluate records with reason %s, more than counts.cannot_evaluate_by_reason.%s %d",
				n, reason, reason, count)
		}
	}
	// A listed advisory of a known ID form had its cve_ids checked above, so
	// reading them names the same match its ID does; for any other form they
	// are what the answer states, and a listed advisory that names the target
	// must then be a record too.
	for _, a := range res.Advisories {
		if (a.AdvisoryId == target || slices.Contains(a.CveIds, target)) && !seen[a.AdvisoryId] {
			return fmt.Errorf("listed advisory %s names the target and is not among the target records", a.AdvisoryId)
		}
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
