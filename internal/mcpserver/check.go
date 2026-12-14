// ABOUTME: The check_components tool: one batched check of 1 to 16 items, every item answered or listed
// ABOUTME: as unanswered with its cause; compact answers are never cut, while components and evidence fill what is left.
package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/scarson/cvert-ops/internal/apiclient"
	"github.com/scarson/cvert-ops/internal/apiclient/gen"
)

// Size figures of check_components, in characters of compact JSON after escaping, counted
// in UTF-16 code units as ResultBudget is. The worst case of a full call, which the tests
// build through the renderer, is 16 items at checkCompactAnswerChars, the shared part at its
// largest, and a cause list at checkCauseListChars:
//
//	16 × 2,560 (each item's compact answer, or its unanswered entry)  = 40,960
//	incomplete feeds, at most                                          =  1,500
//	cause list, at most                                                =  4,000
//	exploit data, threshold, counts and the envelope's names, about    =    600
//
// which leaves room inside ResultBudget for the component echo and the evidence.
const (
	// checkMaxItems is the most items one call takes.
	checkMaxItems = 16
	// checkCompactAnswerChars is reserved for each item. An answer whose compact part is
	// larger is out of what the server sends today: its item is listed as unanswered with
	// a fixed cause and no verdict.
	checkCompactAnswerChars = 2_560
	// checkFeedListChars bounds the incomplete feeds; feeds past it are counted, not listed.
	checkFeedListChars = 1_500
	// checkCauseListChars bounds the list of distinct causes, also when nothing is answered.
	checkCauseListChars = MaxErrorChars
	// checkMaxCauses is how many causes are kept once the list must be cut; checkCauseErrors
	// is how many of a cause's error entries are kept then.
	checkMaxCauses   = 4
	checkCauseErrors = 2
	// The evidence this tool lists: advisories per item, and matched ranges per advisory.
	checkMaxAdvisories = 20
	checkMaxRanges     = 5
)

// Input bounds of check_components, in characters. The server sets no limit on ecosystem;
// this one keeps a schema-valid call far inside the client's request bound.
const (
	checkMaxID        = 128
	checkMaxPurl      = 1_024
	checkMaxEcosystem = 128
	checkMaxName      = 512
	checkMaxVersion   = 256
	checkMaxCPE       = 512
)

// kindPartial is the kind of a check result that answers some items and lists the rest.
const kindPartial = "partial"

// Value lists the check_components description names, as openapi.json declares them.
var (
	checkItemStatuses = []string{"affected", "not_affected", "unresolved", "cannot_evaluate", "no_advisory_found", "invalid"}
	checkItemReasons  = []string{"unknown_version_scheme", "invalid_version", "invalid_range", "commit_ranges_only", "no_version_bounds",
		"cna_cannot_clear", "cna_indeterminate", "cna_name_uncertain", "cna_product_not_mapped", "data_incomplete",
		"distro_package_not_found", "too_many_candidates", "too_many_ranges", "evaluation_failed", "sdk_version_not_comparable",
		"distro_stream_incomplete", "distro_lists_fixes_only"}
	checkAdvisoryReasons = []string{"unknown_version_scheme", "invalid_version", "invalid_range", "commit_ranges_only", "no_version_bounds",
		"cna_cannot_clear", "cna_indeterminate", "cna_name_uncertain", "cna_product_not_mapped", "data_incomplete",
		"distro_package_not_found", "too_many_candidates", "too_many_ranges", "evaluation_failed", "sdk_version_not_comparable",
		"distro_stream_incomplete"}
	checkPriorities = []string{"kev_ransomware", "kev", "epss_high", "other"}
	checkWarnings   = []string{"cna_product_not_mapped"}
	checkErrorCodes = []string{"invalid_form", "invalid_ecosystem", "ecosystem_release_required", "invalid_purl", "unsupported_purl_type",
		"unsupported_purl_namespace", "unsupported_repository", "distro_required", "distro_not_recognised", "conflicting_distro",
		"invalid_cpe", "version_required", "conflicting_version", "value_too_long", "invalid_characters"}
	checkComponentKinds = []string{"package", "product"}
	checkVerdicts       = []string{"affected", "cannot_evaluate"}
	checkFixMajors      = []string{"same", "different", "unknown"}
	checkEvidence       = []string{"package_range", "nvd_cpe", "cna"}
)

var checkDescription = `Check whether component versions are affected by known vulnerabilities (POST /api/v1/orgs/{org_id}/check, in the key's org). The check reads the global vulnerability corpus and stores nothing. Each request it sends that the org's rate limiter admits spends one request of the org's rate limit; a request the limiter refuses spends none. That is usually one per call, more when the server refuses a batch for its candidate limit and the tool splits it, or when every check slot is busy and the tool waits and sends again within its 50-second limit.

Input:
- items: 1 to 16 components; split a larger inventory over several calls. Each item has exactly one form: {purl} with the version inside the purl; {ecosystem, name, version} with an OSV ecosystem name (a distribution ecosystem names a release, such as Debian:13 or Ubuntu:26.04:LTS); or {cpe} (a CPE 2.3 formatted string) with version, which may be left out when the CPE's own version component holds it. An optional id (up to 128 characters) is echoed as the answer's id, or null when it is empty, too long or holds a control character. Correlate answers with items by index, the item's position in items: ids can repeat.
- epss_threshold: greater than 0 and at most 1, default 0.1: the EPSS score at or above which an affected advisory not in CISA KEV has priority epss_high.

Each answer in results:
- index, id.
- status, one of: ` + strings.Join(checkItemStatuses, ", ") + `. Only not_affected clears a version.
  - affected: at least one advisory reports this version affected. Read advisories for each fix.
  - not_affected: every advisory found for the item was decided and none reports this version affected: the version is not in any analysed or CNA-named advisory the corpus holds. That is the whole coverage of the clearance; it says nothing about an advisory the corpus does not hold. It is given only when the item's data_complete is true.
  - unresolved: no advisory was established as affected, and either one or more advisories could not be decided for this version, or reason is distro_lists_fixes_only. The version is not cleared.
  - cannot_evaluate: the check could not be completed for this item. Read reason, or the listed advisories when reason is null. The version is not cleared.
  - no_advisory_found: no matching advisory was found in the searched data. That is not a statement that the component is safe. It is given only when data_complete is true.
  - invalid: the item could not be read; error says why. It says nothing about the component.
  A status this list does not name is one the server added after this tool was written: never read it as cleared.
- reason: set when an item-level rule gave the status; null when the status comes from the listed advisories, each with its own reason. Values: ` + strings.Join(checkItemReasons, ", ") + `. distro_lists_fixes_only comes with unresolved even when every advisory found was evaluated and none reports the version affected: the distribution's feed records issued fixes only, so a vulnerability it has not fixed has no record and the item is never cleared, though the answer shows that no published fix is missing for the version. data_incomplete: a feed the item depends on has not finished a full walk or has not succeeded for 7 days. distro_package_not_found: the distribution's data names no package of that name; the OSV records of Alpaquita, Alpine, Debian and Ubuntu name source packages, so send the source package name for those (php8.5, not php8.5-cli). sdk_version_not_comparable: a .NET version numbered as an SDK; send the runtime version. too_many_candidates: the item alone reads more candidate rows than one item may.
- error: {code, message} for an invalid item, null otherwise. Codes: ` + strings.Join(checkErrorCodes, ", ") + `.
- priority: the highest exploitation priority among all of the item's affected advisories, listed or not, highest first: ` + strings.Join(checkPriorities, ", ") + `; null when no advisory reports the version affected. It ranks affected advisories and says nothing about whether the version is affected.
- data_complete: every feed the item depends on has finished a full walk and succeeded within 7 days. An invalid item always has false. For a valid item with false, the status is never not_affected, unresolved or no_advisory_found.
- counts: advisory records found for the item, by verdict: affected, cannot_evaluate, not_affected, retracted (records of a rejected or withdrawn CVE, which take no part in the status), and cannot_evaluate_by_reason.
- advisories_truncated: the server listed fewer advisories than applied (it lists at most 100). status, priority and counts use all of them.
- warnings: ` + strings.Join(checkWarnings, ", ") + ` when it applies.
- component: what the item was checked as: {kind (` + strings.Join(checkComponentKinds, " or ") + `), ecosystem, name, part, vendor, product, version}; null for an invalid item. component_omitted is true when this tool left it out to fit its result budget.
- advisories: advisories that report the version affected or cannot be evaluated, in the server's order (by priority, then CISA KEV, then score), each {advisory_id, url, cve_ids, verdict, reason, priority, fixed_version, fix_major, fix_ecosystem, severity, cvss_v3, epss, in_cisa_kev, matched_ranges, matched_ranges_total}:
  - advisory_id works with get_advisory, which gives the advisory's ranges, including last_affected, and takes IDs of up to 256 characters (a longer ID cannot be read with it). cve_ids can be empty: advisory IDs and CVE IDs differ.
  - verdict: ` + strings.Join(checkVerdicts, " or ") + `. reason: why it could not be evaluated, null when affected; values: ` + strings.Join(checkAdvisoryReasons, ", ") + `.
  - fixed_version: the lowest version the advisory data no longer reports as affected; null when none is known. fix_major (` + strings.Join(checkFixMajors, ", ") + `): whether fixed_version has the version's leading number, which is not the same as a release line. fix_ecosystem: the ecosystem of the package range that names the fix; Ubuntu:Pro:<release> means the fix is published only through Ubuntu Pro.
  - epss null means not known; in_cisa_kev null means not known, not false.
  - matched_ranges: at most 5 of the ranges that contain the version, each {evidence (` + strings.Join(checkEvidence, ", ") + `), ecosystem, cpe, introduced, fixed, last_affected}. matched_ranges_total is how many ranges contain it; the verdict and the fix use all of them.
  This tool lists at most 20 advisories per item, spread across the items when its result budget is short, and advisories_omitted counts the item's listed advisories it left out, beside the server's advisories_truncated. An advisory that does not affect the version is never listed, so an advisory missing from an item's list says nothing about that advisory: it may not affect the version, or it may have been left out by the server or this tool. Only the status not_affected clears a version.
- unsupported_values, on an answer or the root: how many values in the server's answer this tool's client does not know. Each one shown is as received; one inside an advisory this tool left out, or in an answer it withheld, is counted and not shown.

Root:
- data_complete: true only when the data behind every answer given was complete and no item is unanswered. A call whose every item is invalid can have data_complete true: the server leaves invalid items out of it.
- answered: how many items have an answer in results.
- incomplete_feeds: the feeds the answered items depend on that are not complete, as {name, last_success_at}; incomplete_feeds_omitted counts any left out.
- exploit_data: {kev_last_success_at, epss_last_success_at, epss_score_date (a calendar date YYYY-MM-DD with no time; null if unknown), stale}: how fresh the CISA KEV and EPSS data behind priority is, for the batches that answered. stale is true when the KEV or EPSS feed has not succeeded within 72 hours, or the EPSS model run behind the scores is unknown or more than 72 hours old; it qualifies priority only and does not change data_complete.
- priority_epss_threshold: the threshold the answers used.
When no item is answered, incomplete_feeds, exploit_data and priority_epss_threshold are absent: their absence means not known.

When any item is unanswered, or the run stopped on an error, the result is a tool error (isError) of kind partial that still carries the answers given; when the run stopped on an error, that error is first in causes. In a result that has results and unanswered, every input index, of items sent or not, is in exactly one of the two. unanswered lists each item with no answer as {index, id (as sent), sent (whether a request holding it reached the client's transport, which does not show that the server received or evaluated it), cause (a position in causes), or cause_omitted}. An unanswered item has no verdict: never treat it as cleared. causes lists the distinct causes, each with a kind and, for kind problem, its status, type, detail, errors and retry_after_seconds:
- type urn:cvert:error:candidate_limit_exceeded: the item alone reads more candidate rows or bytes than one request may. Stop sending it, and report it with the request ID.
- type urn:cvert:error:check_time_limit: the check did not finish within its time limit, or was cancelled. Send the items later in calls of fewer items, not the same call unchanged. A single item that gets it cannot be split: stop sending it in this run and report it with the request ID; a later run can answer it.
- type urn:cvert:error:rate_limited (status 429): wait retry_after_seconds, then send the unanswered items.
- kind result_too_large: the server's answer for the item was larger than this tool can present; no verdict of it is shown.
- kind deadline_exceeded or canceled: the call ended first; send the unanswered items again.
- kind undecodable: the server's answer for the item could not be read as the documented response.

A tool error of kind deadline_exceeded or canceled with no results and no unanswered means the call reached its 50-second limit, or was cancelled, before its result was returned: no item has a verdict, and every item is to be sent again.

` + untrustedTextNote + " " + failureNote

// checkInput is check_components' input.
type checkInput struct {
	Items         []checkItemInput `json:"items"`
	EPSSThreshold *float64         `json:"epss_threshold,omitempty"`
}

type checkItemInput struct {
	ID        *string `json:"id,omitempty"`
	Purl      *string `json:"purl,omitempty"`
	Ecosystem *string `json:"ecosystem,omitempty"`
	Name      *string `json:"name,omitempty"`
	Version   *string `json:"version,omitempty"`
	CPE       *string `json:"cpe,omitempty"`
}

// checkSchema is check_components' input schema: each item is exactly one of the three
// forms, each a closed object.
var checkSchema = func() *jsonschema.Schema {
	// The SDK resolves a schema only when it is a tree, so each form has its own id schema.
	id := func() *jsonschema.Schema {
		return &jsonschema.Schema{Type: "string", MaxLength: intPtr(checkMaxID), Description: "Your identifier for the item, echoed back."}
	}
	purlForm := closedObject(map[string]*jsonschema.Schema{
		"id":   id(),
		"purl": boundedString(checkMaxPurl, "A package URL with the version, such as pkg:npm/lodash@4.17.20."),
	}, "purl")
	packageForm := closedObject(map[string]*jsonschema.Schema{
		"id":        id(),
		"ecosystem": boundedString(checkMaxEcosystem, "An OSV ecosystem name, such as PyPI or Debian:13."),
		"name":      boundedString(checkMaxName, "The package name in the ecosystem."),
		"version":   boundedString(checkMaxVersion, "The version to check."),
	}, "ecosystem", "name", "version")
	cpeForm := closedObject(map[string]*jsonschema.Schema{
		"id":      id(),
		"cpe":     boundedString(checkMaxCPE, "A CPE 2.3 formatted string."),
		"version": boundedString(checkMaxVersion, "The version; leave it out when the CPE's version component holds it."),
	}, "cpe")
	exclusive := 0.0
	most := 1.0
	return closedObject(map[string]*jsonschema.Schema{
		"items": {Type: "array", MinItems: intPtr(1), MaxItems: intPtr(checkMaxItems),
			Items:       &jsonschema.Schema{OneOf: []*jsonschema.Schema{purlForm, packageForm, cpeForm}},
			Description: "1 to 16 components, each in exactly one form."},
		"epss_threshold": {Type: "number", ExclusiveMinimum: &exclusive, Maximum: &most,
			Description: "Greater than 0 and at most 1; default 0.1."},
	}, "items")
}()

func checkComponentsTool() toolDef {
	return toolDef{
		tool: &mcp.Tool{
			Name:        ToolCheckComponents,
			Description: checkDescription,
			InputSchema: checkSchema,
			Annotations: readOnlyAnnotations(),
		},
		routes: []apiRoute{{operation: apiclient.OpCheckComponents, minRole: "viewer", watch: true}},
		add:    addTool((*Catalog).checkComponents),
	}
}

// checkFeed is a feed that is not complete.
type checkFeed struct {
	Name          string     `json:"name"`
	LastSuccessAt *time.Time `json:"last_success_at"`
}

type checkAdvisory struct {
	AdvisoryID         string                  `json:"advisory_id"`
	URL                string                  `json:"url"`
	CVEIDs             []string                `json:"cve_ids"`
	Verdict            string                  `json:"verdict"`
	Reason             *string                 `json:"reason"`
	Priority           *string                 `json:"priority"`
	FixedVersion       *string                 `json:"fixed_version"`
	FixMajor           *string                 `json:"fix_major"`
	FixEcosystem       *string                 `json:"fix_ecosystem"`
	Severity           *string                 `json:"severity"`
	CVSSv3             *float64                `json:"cvss_v3"`
	EPSS               *float64                `json:"epss"`
	InCISAKEV          *bool                   `json:"in_cisa_kev"`
	MatchedRanges      []gen.CheckMatchedRange `json:"matched_ranges"`
	MatchedRangesTotal int64                   `json:"matched_ranges_total"`
}

// checkAnswer is one answered item: its compact answer, which is never cut, then the
// component echo and the evidence, which fill the room left.
type checkAnswer struct {
	Index               int64               `json:"index"`
	ID                  *string             `json:"id"`
	Status              string              `json:"status"`
	Reason              *string             `json:"reason"`
	Priority            *string             `json:"priority"`
	DataComplete        bool                `json:"data_complete"`
	Counts              gen.CheckCounts     `json:"counts"`
	AdvisoriesTruncated bool                `json:"advisories_truncated"`
	Warnings            []string            `json:"warnings"`
	Error               *gen.CheckItemError `json:"error"`
	UnsupportedValues   int                 `json:"unsupported_values,omitempty"`
	Component           json.RawMessage     `json:"component,omitempty"`
	ComponentOmitted    bool                `json:"component_omitted,omitempty"`
	Advisories          []checkAdvisory     `json:"advisories"`
	AdvisoriesOmitted   int                 `json:"advisories_omitted"`
}

// checkUnanswered is an item with no answer.
type checkUnanswered struct {
	Index        int     `json:"index"`
	ID           *string `json:"id"`
	Sent         bool    `json:"sent"`
	Cause        *int    `json:"cause,omitempty"`
	CauseOmitted bool    `json:"cause_omitted,omitempty"`
}

// checkResult is check_components' result.
type checkResult struct {
	Kind                   string                `json:"kind,omitempty"`
	Message                string                `json:"message,omitempty"`
	DataComplete           bool                  `json:"data_complete"`
	Answered               int                   `json:"answered"`
	IncompleteFeeds        *[]checkFeed          `json:"incomplete_feeds,omitempty"`
	IncompleteFeedsOmitted int                   `json:"incomplete_feeds_omitted,omitempty"`
	ExploitData            *gen.CheckExploitData `json:"exploit_data,omitempty"`
	PriorityEPSSThreshold  *float64              `json:"priority_epss_threshold,omitempty"`
	UnsupportedValues      int                   `json:"unsupported_values,omitempty"`
	Results                []checkAnswer         `json:"results"`
	Unanswered             []checkUnanswered     `json:"unanswered"`
	Causes                 []errorBody           `json:"causes,omitempty"`
	CausesOmitted          int                   `json:"causes_omitted,omitempty"`
}

func (in checkInput) request() gen.CheckRequest {
	req := gen.CheckRequest{EpssThreshold: in.EPSSThreshold, Items: make([]gen.CheckItem, len(in.Items))}
	for i, it := range in.Items {
		req.Items[i] = gen.CheckItem{Id: it.ID, Purl: it.Purl, Ecosystem: it.Ecosystem, Name: it.Name, Version: it.Version, Cpe: it.CPE}
	}
	return req
}

func (c *Catalog) checkComponents(exec *apiclient.Execution, call Call, in checkInput) (*mcp.CallToolResult, outcome) {
	run, stop := call.Client.CheckComponents(exec, call.Caller.OrgID, in.request())
	if run == nil {
		return errorOutcome(c.describeCallError(exec.Context(), stop))
	}
	ids := make([]*string, len(in.Items))
	for i, it := range in.Items {
		ids[i] = it.ID
	}
	return c.checkResult(exec.Context(), call, run, stop, ids)
}

// checkResult renders run, which stop ended when it is not nil, for the items whose caller
// ids are ids. The error that stopped the run is described as the outcome of the whole call:
// once the call has ended (its context, the clock against its deadline, or the outer
// request's disconnect, which the transport can see before the call's context does), the
// stop is that end, so a deadline or disconnect the transport reports as a failed request
// is a deadline or a cancellation.
// Every other recorded cause is described by its own kind, through a context that cannot end,
// so the call's end does not relabel causes recorded before it. A run with anything
// unanswered, or one that stopped, is an error result that carries what was answered.
func (c *Catalog) checkResult(ctx context.Context, call Call, run *apiclient.CheckRun, stop error, ids []*string) (*mcp.CallToolResult, outcome) {
	var stopBody *errorBody
	if stop != nil {
		cause := stop
		if ended := c.callEnded(ctx, call); ended != nil {
			cause = ended
		}
		b := c.describeCallError(ctx, cause)
		stopBody = &b
	}
	out := c.presentCheck(context.WithoutCancel(ctx), run, stop, stopBody, ids)
	if stopBody == nil && len(out.Unanswered) == 0 {
		return renderOutcome(out)
	}
	oc := outcome{kind: kindPartial}
	if stopBody != nil {
		oc = outcome{kind: stopBody.Kind, status: stopBody.Status, problemType: stopBody.Type}
	}
	return partialResult(out, oc)
}

// sameError reports whether a and b are the same error value. A cause the client recorded
// for an item is the stopping error itself when the run's stop left that item unanswered.
func sameError(a, b error) bool {
	if a == nil || b == nil {
		return false
	}
	t := reflect.TypeOf(a)
	return t == reflect.TypeOf(b) && t.Comparable() && a == b
}

// tooLargeCause is the cause of an item whose compact answer is larger than this tool
// reserves for one item.
var tooLargeCause = errorBody{Kind: kindResultTooLarge, Operation: string(apiclient.OpCheckComponents),
	Message: "The server's answer for this item is larger than this tool can present within its result budget; no verdict of it is shown."}

// noAnswerCause is the cause of an item the client's merged result neither answered nor
// listed as unanswered.
var noAnswerCause = errorBody{Kind: kindInternal, Operation: string(apiclient.OpCheckComponents),
	Message: "No answer was recorded for this item."}

// presentCheck builds the result of run for the items whose caller ids are ids. Every index
// of ids is in exactly one of results and unanswered. causeCtx describes recorded causes and
// must not end. stopBody, when not nil, describes stop, the error that stopped the run: it is
// the first cause, also of each item whose recorded cause is stop itself.
func (c *Catalog) presentCheck(causeCtx context.Context, run *apiclient.CheckRun, stop error, stopBody *errorBody, ids []*string) checkResult {
	n := len(ids)
	out := checkResult{Results: []checkAnswer{}, Unanswered: []checkUnanswered{}, UnsupportedValues: len(run.Unsupported)}
	unsupported := map[int]int{}
	for _, u := range run.Unsupported {
		var i int
		if _, err := fmt.Sscanf(u.Path, "results[%d]", &i); err == nil {
			unsupported[i]++
		}
	}

	// Each unanswered item's cause, as a key into the distinct causes.
	type pending struct {
		item  checkUnanswered
		cause errorBody
	}
	var gaps []pending
	placed := make([]bool, n)
	var answers []checkAnswer
	var evidence [][]checkAdvisory
	var components []json.RawMessage
	for _, res := range run.Results {
		i := int(res.Index)
		if i < 0 || i >= n || placed[i] {
			continue
		}
		placed[i] = true
		a, comp, adv := c.compactAnswer(res, unsupported[i])
		if encodedLen(a) > checkCompactAnswerChars {
			gaps = append(gaps, pending{checkUnanswered{Index: i, ID: ids[i], Sent: true}, tooLargeCause})
			continue
		}
		answers = append(answers, a)
		components = append(components, comp)
		evidence = append(evidence, adv)
	}
	for _, u := range run.Unanswered {
		if u.Index < 0 || u.Index >= n || placed[u.Index] {
			continue
		}
		placed[u.Index] = true
		cause := noAnswerCause
		switch {
		case stopBody != nil && sameError(u.Cause, stop):
			cause = *stopBody
		case u.Cause != nil:
			cause = describeError(causeCtx, u.Cause)
		}
		gaps = append(gaps, pending{checkUnanswered{Index: u.Index, ID: u.ID, Sent: u.Sent}, cause})
	}
	for i := range n {
		if !placed[i] {
			gaps = append(gaps, pending{checkUnanswered{Index: i, ID: ids[i]}, noAnswerCause})
		}
	}
	slices.SortFunc(gaps, func(a, b pending) int { return a.item.Index - b.item.Index })

	// Distinct causes, the one that stopped the run first.
	var causes []errorBody
	keys := map[string]int{}
	addCause := func(b errorBody) int {
		k := causeKey(b)
		if at, ok := keys[k]; ok {
			return at
		}
		keys[k] = len(causes)
		causes = append(causes, bound(b))
		return len(causes) - 1
	}
	if stopBody != nil {
		addCause(*stopBody)
	}
	at := make([]int, len(gaps))
	for g := range gaps {
		at[g] = addCause(gaps[g].cause)
	}
	kept, position, omitted := boundCauses(causes)
	out.Causes, out.CausesOmitted = kept, omitted
	for g, p := range gaps {
		item := p.item
		if pos := position[at[g]]; pos >= 0 {
			item.Cause = &pos
		} else {
			item.CauseOmitted = true
		}
		out.Unanswered = append(out.Unanswered, item)
	}

	out.Results = answers
	if out.Results == nil {
		out.Results = []checkAnswer{}
	}
	out.Answered = len(answers)
	out.DataComplete = run.DataComplete && len(out.Unanswered) == 0 && stopBody == nil
	if out.Answered > 0 {
		feeds := []checkFeed{}
		size := 2
		for _, f := range run.Feeds {
			if f.Complete {
				continue
			}
			entry := checkFeed{Name: f.Name, LastSuccessAt: f.LastSuccessAt}
			if cost := encodedLen(entry) + 1; size+cost <= checkFeedListChars {
				feeds = append(feeds, entry)
				size += cost
			} else {
				out.IncompleteFeedsOmitted++
			}
		}
		out.IncompleteFeeds = &feeds
		out.ExploitData = run.ExploitData
		out.PriorityEPSSThreshold = run.PriorityEpssThreshold
	}
	switch {
	case len(out.Unanswered) > 0:
		out.Kind = kindPartial
		out.Message = fmt.Sprintf("%d of %d items were answered. Each item in unanswered has no verdict; its cause says what to do.",
			out.Answered, n)
	case stopBody != nil:
		out.Kind = kindPartial
		out.Message = "Every item was answered, but the check run stopped with the error in causes."
	}
	fillCheck(&out, components, evidence)
	return out
}

// compactAnswer returns res's compact answer, with its component left out and no evidence,
// and the component and evidence that may fill the room left.
func (c *Catalog) compactAnswer(res gen.CheckItemResult, unsupported int) (checkAnswer, json.RawMessage, []checkAdvisory) {
	a := checkAnswer{
		Index:               res.Index,
		ID:                  res.Id,
		Status:              string(res.Status),
		DataComplete:        res.DataComplete,
		Counts:              res.Counts,
		AdvisoriesTruncated: res.AdvisoriesTruncated,
		Warnings:            make([]string, 0, len(res.Warnings)),
		Error:               res.Error,
		UnsupportedValues:   unsupported,
		Advisories:          []checkAdvisory{},
		AdvisoriesOmitted:   len(res.Advisories),
	}
	if a.Counts.CannotEvaluateByReason == nil {
		a.Counts.CannotEvaluateByReason = map[string]int64{}
	}
	if res.Reason != nil {
		s := string(*res.Reason)
		a.Reason = &s
	}
	if res.Priority != nil {
		s := string(*res.Priority)
		a.Priority = &s
	}
	for _, w := range res.Warnings {
		a.Warnings = append(a.Warnings, string(w))
	}
	var comp json.RawMessage
	if res.Component == nil {
		a.Component = json.RawMessage("null")
	} else {
		a.ComponentOmitted = true
		comp, _ = json.Marshal(res.Component)
	}
	adv := make([]checkAdvisory, 0, min(len(res.Advisories), checkMaxAdvisories))
	for _, s := range res.Advisories[:min(len(res.Advisories), checkMaxAdvisories)] {
		ranges := s.MatchedRanges[:min(len(s.MatchedRanges), checkMaxRanges)]
		if ranges == nil {
			ranges = []gen.CheckMatchedRange{}
		}
		cves := s.CveIds
		if cves == nil {
			cves = []string{}
		}
		p := checkAdvisory{
			AdvisoryID: s.AdvisoryId, URL: c.advisoryURL(s.AdvisoryId), CVEIDs: cves, Verdict: string(s.Verdict),
			FixedVersion: s.FixedVersion, FixEcosystem: s.FixEcosystem, Severity: s.Severity, CVSSv3: s.CvssV3Score,
			EPSS: s.EpssScore, InCISAKEV: s.InCisaKev, MatchedRanges: ranges, MatchedRangesTotal: s.MatchedRangesTotal,
		}
		if s.Reason != nil {
			r := string(*s.Reason)
			p.Reason = &r
		}
		if s.Priority != nil {
			r := string(*s.Priority)
			p.Priority = &r
		}
		if s.FixMajor != nil {
			r := string(*s.FixMajor)
			p.FixMajor = &r
		}
		adv = append(adv, p)
	}
	return a, comp, adv
}

// fillCheck adds to out, whose answers hold their compact parts, the component echo of
// each answer in index order and then the evidence round-robin by item, each piece only when
// it fits ResultBudget. An item's evidence keeps the server's order: it stops at its first
// advisory that does not fit. If the filled result is somehow over the budget, the compact
// result is kept as it was.
func fillCheck(out *checkResult, components []json.RawMessage, evidence [][]checkAdvisory) {
	base := encodedLen(out)
	room := ResultBudget - base
	if room <= 0 {
		return
	}
	saved := make([]checkAnswer, len(out.Results))
	copy(saved, out.Results)
	componentKey := len(`"component":`) - len(`"component_omitted":true`)
	for i := range out.Results {
		a := &out.Results[i]
		if !a.ComponentOmitted {
			continue
		}
		if cost := componentKey + jsonTextLen(components[i]); cost <= room {
			a.Component, a.ComponentOmitted = components[i], false
			room -= cost
		}
	}
	stopped := make([]bool, len(out.Results))
	for r := range checkMaxAdvisories {
		for i := range out.Results {
			if stopped[i] || r >= len(evidence[i]) {
				continue
			}
			cost := encodedLen(evidence[i][r])
			if r > 0 {
				cost++
			}
			if cost > room {
				stopped[i] = true
				continue
			}
			a := &out.Results[i]
			a.Advisories = append(a.Advisories, evidence[i][r])
			a.AdvisoriesOmitted--
			room -= cost
		}
	}
	if encodedLen(out) > ResultBudget {
		copy(out.Results, saved)
	}
}

// causeKey identifies a cause by its safe structured fields, never by its text.
func causeKey(b errorBody) string {
	return b.Kind + "\x00" + strconv.Itoa(b.Status) + "\x00" + b.Type + "\x00" + strconv.FormatBool(b.TypeOmitted)
}

// boundCauses cuts the list of distinct causes to checkCauseListChars. The first cause, the
// one that stopped the run when there was one, is cut last. Cuts, in order, while the list
// is over its bound: each other cause's error entries past the first checkCauseErrors, then
// each other cause's detail, then the causes past the checkMaxCauses-th, then other causes
// from the end, then the first cause's error entries and detail. It returns the kept causes,
// each original cause's position among them (-1 when omitted), and the count omitted.
func boundCauses(causes []errorBody) ([]errorBody, []int, int) {
	kept := slices.Clone(causes)
	over := func() bool { return len(kept) > 0 && encodedLen(kept) > checkCauseListChars }
	trimErrors := func(b *errorBody, keep int) {
		if len(b.Errors) > keep {
			b.ErrorsOmitted += len(b.Errors) - keep
			b.Errors = b.Errors[:keep]
		}
	}
	dropDetail := func(b *errorBody) {
		if b.Detail != "" {
			b.Detail, b.DetailTruncated = "", true
		}
	}
	if over() {
		for i := 1; i < len(kept); i++ {
			trimErrors(&kept[i], checkCauseErrors)
		}
	}
	if over() {
		for i := 1; i < len(kept); i++ {
			dropDetail(&kept[i])
		}
	}
	if over() && len(kept) > checkMaxCauses {
		kept = kept[:checkMaxCauses]
	}
	for over() && len(kept) > 1 {
		kept = kept[:len(kept)-1]
	}
	if over() {
		trimErrors(&kept[0], checkCauseErrors)
	}
	if over() {
		dropDetail(&kept[0])
	}
	if over() {
		trimErrors(&kept[0], 0)
	}
	position := make([]int, len(causes))
	for i := range causes {
		position[i] = -1
		if i < len(kept) {
			position[i] = i
		}
	}
	return kept, position, len(causes) - len(kept)
}
