// ABOUTME: The list_rules, validate_rule and dry_run_rule tools, for full-scope keys: an org's rules, a rule's
// ABOUTME: validation and its evaluation without saving it, with the generated rule language in their descriptions.
package mcpserver

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/scarson/cvert-ops/internal/apiclient"
	"github.com/scarson/cvert-ops/internal/apiclient/gen"
	"github.com/scarson/cvert-ops/internal/apiclient/watchlistitem"
)

// Names of the rule tools.
const (
	ToolListRules    = "list_rules"
	ToolValidateRule = "validate_rule"
	ToolDryRunRule   = "dry_run_rule"
)

// Bounds of the rule tools.
const (
	// rulesMaxLimit is the rule route's largest page, and its default.
	rulesMaxLimit = 20
	// maxLookbackDays is the longest look-back window the server takes.
	maxLookbackDays = 365
	// maxWatchlistIDChars bounds each watchlist ID string a rule names.
	maxWatchlistIDChars = 256
	// Cuts of a diagnostic's text, in characters after escaping.
	maxDiagnosticField   = 256
	maxDiagnosticMessage = 1_000
)

// ruleStatuses are the statuses list_rules filters by, as openapi.json declares them.
var ruleStatuses = []string{"draft", "activating", "active", "error", "disabled"}

// reasonHoldsKey is the fixed reason of an argument that holds the connection's key.
const reasonHoldsKey = "holds the API key this connection uses; it is never sent, stored or shown"

// Sentences the rule tools share.
const (
	// ruleRateNote is the rate rule of the tools that send one request, or a busy retry.
	ruleRateNote = "Each request this tool sends that the org's rate limiter admits spends one request of the org's rate limit, a busy retry included; a request the limiter refuses spends none. A refused request is a tool error with status 429, type urn:cvert:error:rate_limited and retry_after_seconds: wait that long before you call again."
	// ruleInvalidInputNote says what kind invalid_input means for a rule tool.
	ruleInvalidInputNote = "A tool error of kind invalid_input means the tool refused the input before sending any request: either the arguments did not match the input schema (no field or reason is given, and no argument is repeated), or a value failed the tool's own checks (field and reason say which); an argument that holds the API key this connection uses is refused this way."
	// ruleInputNote describes a rule as validate_rule and dry_run_rule take it.
	ruleInputNote = `A rule is {logic, conditions, watchlist_ids}: logic is "and" or "or"; conditions is an array of objects {field, operator, value}, where value is a single JSON value or an array as the operator takes; watchlist_ids is an optional array of watchlist IDs (UUIDs), default []. The server judges fields, operators, values and how conditions combine: an unknown field or operator comes back as a validation error.`
)

const listRulesDescription = `List the org's alert rules (GET /api/v1/orgs/{org_id}/alert-rules). A full-scope key is needed; a watch-scope key is not offered this tool.

Inputs:
- cursor: the next_cursor of an earlier call, 1 to 2,048 characters.
- limit: rules per page, 1 to 20, default 20.
- status: draft, activating, active, error or disabled: only rules with this status. It is kept on every smaller page.

Result:
- items: one entry per rule:
  - id: the rule's ID (a UUID); pass it to dry_run_rule as rule_id.
  - name: written by a member of the org, with HTML tags removed, ordinary inline markdown links reduced to their text, and control and format characters other than tabs and newlines removed (other markup can remain).
  - status, logic, has_epss_condition, is_epss_only.
  - conditions: the rule's conditions exactly as stored (large integers keep every digit); watchlist_ids: the watchlists the rule is restricted to, [] for none.
  - definition_complete: true when conditions and watchlist_ids are both shown whole. When a single rule does not fit this tool's result budget, the tool withholds conditions first, with conditions_omitted (their count), and then, only if that is not enough, watchlist_ids too, with watchlist_ids_omitted; definition_complete is then false. A withheld array is absent, never shortened: never read a withheld watchlist_ids as a rule with no watchlist restriction, and never reuse a definition that is not complete. Read the whole rule through GET /api/v1/orgs/{org_id}/alert-rules/{id}.
` + continuationNote + `
A next_cursor that contains the API key this connection uses is withheld the same way, with continuation_unavailable true. In either case a missing next_cursor does not mean the listing is complete.

` + ruleInvalidInputNote + " " + memberTextNote + " " + failureNote

var validateRuleDescription = `Validate an alert rule without saving it (POST /api/v1/orgs/{org_id}/alert-rules/validate). A full-scope key is needed. ` + ruleRateNote + `

Validation checks the rule's structure and DSL. Supplying watchlist IDs can satisfy the regex narrowing requirement. Validation does not establish that those IDs are valid UUIDs or identify live watchlists in this organization. Use dry_run_rule with the unsaved rule to check the watchlists and evaluate the rule without saving it.

Input: logic, conditions and watchlist_ids, as below. ` + ruleInputNote + `

Result: valid (true exactly when there is no error), is_epss_only, has_epss_condition, error_count, warning_count, and errors then warnings, each {index (the condition's position, -1 for a rule-level diagnostic), field, message, severity}. valid false is an ordinary result, not a tool error; a request the server refuses is a tool error. Within this tool's result budget errors come before warnings: each field is cut at 256 characters and each message at 1,000, marked field_truncated or message_truncated, and errors_omitted and warnings_omitted count the diagnostics left out. A diagnostic's field and message can repeat what you sent.

` + ruleLanguageReference + `
` + ruleInvalidInputNote + " " + failureNote

var dryRunRuleDescription = `Evaluate an alert rule against the CVE corpus without saving it or writing any alert event: a saved rule by rule_id (POST /api/v1/orgs/{org_id}/alert-rules/{id}/dry-run) or an unsaved one by rule (POST /api/v1/orgs/{org_id}/alert-rules/dry-run). A full-scope key is needed. ` + ruleRateNote + ` The server runs two dry-runs at a time across all orgs: a busy answer (status 503, type urn:cvert:error:dry_run_busy) is waited for within this call. Each evaluation statement has a ten seconds limit: status 503 with type urn:cvert:error:dry_run_time_limit means narrow the rule or the look-back, not call again unchanged; status 503 with no type means evaluation is unavailable.

Input: Exactly one of rule_id and rule; lookback_days needs one of them.
- rule_id: a saved rule's ID (a UUID), from list_rules. A rule outside this org is a tool error with status 404.
- rule: an unsaved rule. ` + ruleInputNote + ` The server checks its watchlist IDs as UUIDs of watchlists in this org: a tool error with status 422 lists the locations to correct.
- lookback_days: 1 to 365: also count the rule's current matches published in that many days.

Result:
- match_count, candidates_evaluated, partial, sample_cves (up to 10, each {cve_id, url}): the whole corpus now. The candidate cap is 5,000 before regex post-filtering: partial true means the query found more candidates and stopped, so a capped query's zero matches establish nothing, and note says how to narrow the rule.
- lookback, when lookback_days was sent: {days, since, basis, partial, total, by_severity, in_cisa_kev, per_week, samples}. It counts current matches published in the window, excluding CVEs with a missing or future publication date; it does not replay past evaluations, predict notifications or count existing events. A partial look-back has days, since, basis and partial, and no counts. A partial whole-corpus result can accompany a complete look-back: read both partial flags, each kept exactly as received.
Every count and week is kept; when room runs short, whole sample entries are left out and counted in sample_cves_omitted and lookback.samples_omitted.

` + ruleLanguageReference + `
` + ruleInvalidInputNote + " " + failureNote

// listRulesInput is list_rules' input.
type listRulesInput struct {
	Cursor *string `json:"cursor,omitempty"`
	Limit  *int64  `json:"limit,omitempty"`
	Status *string `json:"status,omitempty"`
}

// ruleInput is a rule as validate_rule and dry_run_rule take it.
type ruleInput struct {
	Logic        string          `json:"logic"`
	Conditions   json.RawMessage `json:"conditions"`
	WatchlistIDs []string        `json:"watchlist_ids,omitempty"`
}

// dryRunInput is dry_run_rule's input.
type dryRunInput struct {
	RuleID       *string    `json:"rule_id,omitempty"`
	Rule         *ruleInput `json:"rule,omitempty"`
	LookbackDays *int64     `json:"lookback_days,omitempty"`
}

var listRulesSchema = func() *jsonschema.Schema {
	statuses := make([]any, len(ruleStatuses))
	for i, s := range ruleStatuses {
		statuses[i] = s
	}
	return closedObject(map[string]*jsonschema.Schema{
		"cursor": boundedString(listMaxCursor, "The next_cursor of an earlier call."),
		"limit":  pageLimit(rulesMaxLimit, "Rules per page, 1 to 20, default 20."),
		"status": {Type: "string", Enum: statuses, Description: "Only rules with this status."},
	})
}()

// ruleSchema returns a new schema of a rule. The SDK resolves a schema only when it is a
// tree, so each place a rule appears has its own.
func ruleSchema(description string) *jsonschema.Schema {
	condition := &jsonschema.Schema{
		Type:        "object",
		Description: "A condition: field, operator and value. The server judges each of them.",
		Properties: map[string]*jsonschema.Schema{
			"field":    {Type: "string", Description: "A field of the rule language."},
			"operator": {Type: "string", Description: "An operator the field takes."},
			"value":    {Description: "A single JSON value, or an array for in, not_in, contains_any and contains_all."},
		},
	}
	s := closedObject(map[string]*jsonschema.Schema{
		"logic":      {Type: "string", Description: `"and" or "or".`},
		"conditions": {Type: "array", Items: condition, Description: "The rule's conditions."},
		"watchlist_ids": {Type: "array", Items: &jsonschema.Schema{Type: "string", MaxLength: intPtr(maxWatchlistIDChars)},
			Description: "Watchlist IDs (UUIDs) the rule is restricted to; default []."},
	}, "logic", "conditions")
	s.Description = description
	return s
}

var validateRuleSchema = ruleSchema("")

// dryRunSchema is dry_run_rule's input schema: one closed object with no combinator at its
// top level. minProperties refuses {}; each of rule_id and rule forbids the other, and
// lookback_days requires one of them. The handler checks the variant again.
var dryRunSchema = func() *jsonschema.Schema {
	lookbackMin, lookbackMax := 1.0, float64(maxLookbackDays)
	s := closedObject(map[string]*jsonschema.Schema{
		"rule_id":       uuidString("A saved rule's ID, from list_rules."),
		"rule":          ruleSchema("An unsaved rule."),
		"lookback_days": {Type: "integer", Minimum: &lookbackMin, Maximum: &lookbackMax, Description: "1 to 365: count current matches published in that many days."},
	})
	s.MinProperties = intPtr(1)
	s.DependentSchemas = map[string]*jsonschema.Schema{
		"rule_id":       {Not: requiredOneOf("rule")},
		"rule":          {Not: requiredOneOf("rule_id")},
		"lookback_days": requiredOneOf("rule_id", "rule"),
	}
	return s
}()

func listRulesTool() toolDef {
	return toolDef{
		tool:           &mcp.Tool{Name: ToolListRules, Description: listRulesDescription, InputSchema: listRulesSchema, Annotations: readOnlyAnnotations()},
		routes:         []apiRoute{{operation: apiclient.OpListAlertRules, minRole: "viewer"}},
		guardArguments: true,
		add:            addTool((*Catalog).listRules),
	}
}

func validateRuleTool() toolDef {
	return toolDef{
		tool:           &mcp.Tool{Name: ToolValidateRule, Description: validateRuleDescription, InputSchema: validateRuleSchema, Annotations: readOnlyAnnotations()},
		routes:         []apiRoute{{operation: apiclient.OpValidateAlertRule, minRole: "viewer"}},
		guardArguments: true,
		add:            addTool((*Catalog).validateRule),
	}
}

func dryRunRuleTool() toolDef {
	return toolDef{
		tool: &mcp.Tool{Name: ToolDryRunRule, Description: dryRunRuleDescription, InputSchema: dryRunSchema, Annotations: readOnlyAnnotations()},
		routes: []apiRoute{{operation: apiclient.OpDryRunUnsavedAlertRule, minRole: "viewer"},
			{operation: apiclient.OpDryRunAlertRule, minRole: "viewer"}},
		guardArguments: true,
		add:            addTool((*Catalog).dryRunRule),
	}
}

// holdsKey reports whether a string or member name of the JSON value raw, decoded, holds the
// connection's key: an escaped spelling is decoded first, so it is found too. A value that
// does not decode is treated as holding it.
func holdsKey(call Call, raw []byte) bool {
	if len(raw) == 0 {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return false
		}
		if err != nil {
			return true
		}
		if s, ok := tok.(string); ok && call.Client.ContainsKey(s) {
			return true
		}
	}
}

// ruleRefusal returns why rule is refused before any request, or nil: any of its strings
// or member names holds the connection's key. prefix names the rule's place in the input.
func ruleRefusal(op apiclient.Operation, call Call, rule ruleInput, prefix string) *errorBody {
	switch {
	case call.Client.ContainsKey(rule.Logic):
		return inputRefusal(op, prefix+"logic", reasonHoldsKey)
	case holdsKey(call, rule.Conditions):
		return inputRefusal(op, prefix+"conditions", reasonHoldsKey)
	}
	for _, id := range rule.WatchlistIDs {
		if call.Client.ContainsKey(id) {
			return inputRefusal(op, prefix+"watchlist_ids", reasonHoldsKey)
		}
	}
	return nil
}

// ruleEntry is one projected rule.
type ruleEntry struct {
	ID                  string          `json:"id"`
	Name                string          `json:"name"`
	NameWithheld        bool            `json:"name_withheld,omitempty"`
	Status              string          `json:"status"`
	Logic               string          `json:"logic"`
	Conditions          json.RawMessage `json:"conditions,omitempty"`
	ConditionsOmitted   *int            `json:"conditions_omitted,omitempty"`
	WatchlistIDs        *[]string       `json:"watchlist_ids,omitempty"`
	WatchlistIDsOmitted *int            `json:"watchlist_ids_omitted,omitempty"`
	HasEPSSCondition    bool            `json:"has_epss_condition"`
	IsEPSSOnly          bool            `json:"is_epss_only"`
	DefinitionComplete  bool            `json:"definition_complete"`
}

// withholdConditions leaves e's conditions out, counted.
func (e *ruleEntry) withholdConditions() {
	var elems []json.RawMessage
	_ = json.Unmarshal(e.Conditions, &elems)
	n := len(elems)
	e.Conditions, e.ConditionsOmitted, e.DefinitionComplete = nil, &n, false
}

// withholdWatchlists leaves e's watchlist IDs out, counted.
func (e *ruleEntry) withholdWatchlists() {
	n := len(*e.WatchlistIDs)
	e.WatchlistIDs, e.WatchlistIDsOmitted, e.DefinitionComplete = nil, &n, false
}

// rulesResult is list_rules' result.
type rulesResult struct {
	Items                   []ruleEntry `json:"items"`
	NextCursor              *string     `json:"next_cursor,omitempty"`
	ContinuationUnavailable bool        `json:"continuation_unavailable,omitempty"`
	UnsupportedValues       int         `json:"unsupported_values,omitempty"`
}

// answerHoldsKey is the result of a call whose answer holds the connection's key in member,
// a member the tool cannot leave out without misreporting the answer. The wrapper accepts
// an enum value it does not know, so a key can arrive as one. Nothing of the answer is shown.
func answerHoldsKey(op apiclient.Operation, status int, requestID, member string) errorBody {
	return errorBody{Kind: kindUndecodable, Operation: string(op), Status: status, RequestID: requestID,
		Message: "The API's answer holds the API key this connection uses in " + member + ", which this tool cannot leave out, so nothing of the answer is shown."}
}

// rulesPage projects one page of rules. Conditions come from the accepted raw page, so a
// large integer keeps every digit. A definition holding the connection's key is withheld,
// never shown altered, and a name holding it is withheld; a next_cursor holding it is not
// shown, and the page is marked continuation_unavailable. A status or logic holding it
// refuses the whole page with answerHoldsKey.
func (c *Catalog) rulesPage(call Call, res *apiclient.Result[gen.SpecListAlertRulesOutputBody]) (rulesResult, *errorBody) {
	op := apiclient.OpListAlertRules
	conditions, err := apiclient.ListedConditions(res.Raw)
	if err != nil || len(conditions) != len(res.Value.Items) {
		return rulesResult{}, &errorBody{Kind: kindUndecodable, Operation: string(op), Status: res.Status, RequestID: res.RequestID,
			Message: "The API's answer could not be read as the documented response."}
	}
	out := rulesResult{Items: make([]ruleEntry, 0, len(res.Value.Items)), UnsupportedValues: len(res.Unsupported)}
	out.NextCursor, out.ContinuationUnavailable = listContinuation(res.Value.NextCursor)
	if out.NextCursor != nil && call.Client.ContainsKey(*out.NextCursor) {
		out.NextCursor, out.ContinuationUnavailable = nil, true
	}
	for i, r := range res.Value.Items {
		for _, m := range []struct{ name, value string }{{"a rule's status", string(r.Status)}, {"a rule's logic", string(r.Logic)}} {
			if call.Client.ContainsKey(m.value) {
				refused := answerHoldsKey(op, res.Status, res.RequestID, m.name)
				return rulesResult{}, &refused
			}
		}
		ids := make([]string, len(r.WatchlistIds))
		for k, id := range r.WatchlistIds {
			ids[k] = id.String()
		}
		// A rule name is at most 255 characters in the database, so cleanName's cut at
		// maxNameChars never shortens it.
		name, _ := cleanName(r.Name)
		e := ruleEntry{ID: r.Id.String(), Name: name, Status: string(r.Status), Logic: string(r.Logic), Conditions: conditions[i],
			WatchlistIDs: &ids, HasEPSSCondition: r.HasEpssCondition, IsEPSSOnly: r.IsEpssOnly, DefinitionComplete: true}
		if call.Client.ContainsKey(name) {
			e.Name, e.NameWithheld = "", true
		}
		if holdsKey(call, e.Conditions) {
			e.withholdConditions()
		}
		out.Items = append(out.Items, e)
	}
	return out, nil
}

func (c *Catalog) listRules(exec *apiclient.Execution, call Call, in listRulesInput) (*mcp.CallToolResult, outcome) {
	op := apiclient.OpListAlertRules
	if in.Cursor != nil && call.Client.ContainsKey(*in.Cursor) {
		return errorOutcome(*inputRefusal(op, "cursor", reasonHoldsKey))
	}
	limit := int64(rulesMaxLimit)
	if in.Limit != nil {
		limit = *in.Limit
	}
	params := gen.ListAlertRulesParams{Cursor: in.Cursor}
	if in.Status != nil {
		s := gen.ListAlertRulesParamsStatus(*in.Status)
		params.Status = &s
	}
	for {
		p := params
		p.Limit = &limit
		res, err := call.Client.ListAlertRules(exec, call.Caller.OrgID, &p)
		if err != nil {
			return errorOutcome(c.describeCallError(exec.Context(), err))
		}
		page, refused := c.rulesPage(call, res)
		if refused != nil {
			return errorOutcome(*refused)
		}
		if encodedLen(page) <= ResultBudget {
			return renderOutcome(page)
		}
		if len(page.Items) > 1 && limit > 1 {
			// A short page is halved from what it held, not from the limit asked for.
			limit = min(limit, int64(len(page.Items))) / 2
			continue
		}
		if len(page.Items) == 1 && fitOneRule(&page) {
			return renderOutcome(page)
		}
		return errorOutcome(errorBody{Kind: kindResultTooLarge, Operation: string(op), RequestID: res.RequestID, Message: fmt.Sprintf(
			"A rule is larger than this tool's result budget of %d characters even with its definition left out. No next_cursor is returned: "+
				"read it through GET /api/v1/orgs/{org_id}/alert-rules/{id}.", ResultBudget)})
	}
}

// fitOneRule makes a page of one rule fit ResultBudget by withholding whole arrays: its
// conditions first, then, only if that is not enough, its watchlist restriction too. It
// reports whether the page then fits; the final encoded result is measured, omission
// members and cursor included.
func fitOneRule(page *rulesResult) bool {
	e := &page.Items[0]
	if e.Conditions != nil {
		e.withholdConditions()
		if encodedLen(page) <= ResultBudget {
			return true
		}
	}
	if e.WatchlistIDs != nil {
		e.withholdWatchlists()
	}
	return encodedLen(page) <= ResultBudget
}

// diagnostic is one projected validation diagnostic.
type diagnostic struct {
	Index            int64  `json:"index"`
	Field            string `json:"field"`
	FieldTruncated   bool   `json:"field_truncated,omitempty"`
	Message          string `json:"message"`
	MessageTruncated bool   `json:"message_truncated,omitempty"`
	Severity         string `json:"severity"`
}

// validationResult is validate_rule's result.
type validationResult struct {
	Valid             bool         `json:"valid"`
	IsEPSSOnly        bool         `json:"is_epss_only"`
	HasEPSSCondition  bool         `json:"has_epss_condition"`
	ErrorCount        int          `json:"error_count"`
	WarningCount      int          `json:"warning_count"`
	Errors            []diagnostic `json:"errors"`
	ErrorsOmitted     int          `json:"errors_omitted,omitempty"`
	Warnings          []diagnostic `json:"warnings"`
	WarningsOmitted   int          `json:"warnings_omitted,omitempty"`
	UnsupportedValues int          `json:"unsupported_values,omitempty"`
}

func (c *Catalog) validateRule(exec *apiclient.Execution, call Call, in ruleInput) (*mcp.CallToolResult, outcome) {
	op := apiclient.OpValidateAlertRule
	if refused := ruleRefusal(op, call, in, ""); refused != nil {
		return errorOutcome(*refused)
	}
	res, err := call.Client.ValidateAlertRule(exec, call.Caller.OrgID, apiclient.Rule{Logic: in.Logic, Conditions: in.Conditions, WatchlistIDs: in.WatchlistIDs})
	if err != nil {
		return errorOutcome(c.describeCallError(exec.Context(), err))
	}
	return renderOutcome(validationOf(call, res.Value, len(res.Unsupported)))
}

// validationOf projects a validation within ResultBudget: validity, flags and totals always;
// errors, then warnings, while they fit, each with its text cut; a diagnostic holding the
// connection's key is left out and counted.
func validationOf(call Call, v gen.ValidateRuleResponse, unsupported int) validationResult {
	out := validationResult{Valid: v.Valid, IsEPSSOnly: v.IsEpssOnly, HasEPSSCondition: v.HasEpssCondition, ErrorCount: len(v.Errors),
		WarningCount: len(v.Warnings), Errors: []diagnostic{}, Warnings: []diagnostic{}, UnsupportedValues: unsupported}
	// The omitted counts are set at their largest while room is measured, so the
	// smaller final counts only shorten the result.
	out.ErrorsOmitted, out.WarningsOmitted = len(v.Errors), len(v.Warnings)
	room := ResultBudget - encodedLen(out)
	full := false
	add := func(list *[]diagnostic, omitted *int, d gen.DslErrorEntry) {
		if full || call.Client.ContainsKey(d.Field) || call.Client.ContainsKey(d.Message) || call.Client.ContainsKey(string(d.Severity)) {
			return
		}
		p := diagnostic{Index: d.Index, Severity: string(d.Severity)}
		p.Field, p.FieldTruncated = cutEscaped(d.Field, maxDiagnosticField)
		p.Message, p.MessageTruncated = cutEscaped(d.Message, maxDiagnosticMessage)
		cost := encodedLen(p) + 1
		if cost > room {
			full = true
			return
		}
		*list = append(*list, p)
		*omitted--
		room -= cost
	}
	for _, d := range v.Errors {
		add(&out.Errors, &out.ErrorsOmitted, d)
	}
	for _, d := range v.Warnings {
		add(&out.Warnings, &out.WarningsOmitted, d)
	}
	return out
}

// sampleCVE is a sample CVE with its page in the web UI.
type sampleCVE struct {
	CVEID string `json:"cve_id"`
	URL   string `json:"url"`
}

// lookbackResult is a dry-run's look-back block; a partial one has no counts.
type lookbackResult struct {
	Days           int64                     `json:"days"`
	Since          string                    `json:"since"`
	Basis          string                    `json:"basis"`
	Partial        bool                      `json:"partial"`
	Total          *int64                    `json:"total,omitempty"`
	BySeverity     *gen.DryRunSeverityCounts `json:"by_severity,omitempty"`
	InCISAKEV      *int64                    `json:"in_cisa_kev,omitempty"`
	PerWeek        *[]gen.DryRunWeekCount    `json:"per_week,omitempty"`
	Samples        *[]sampleCVE              `json:"samples,omitempty"`
	SamplesOmitted int                       `json:"samples_omitted,omitempty"`
}

// dryRunResult is dry_run_rule's result.
type dryRunResult struct {
	MatchCount          int64           `json:"match_count"`
	CandidatesEvaluated int64           `json:"candidates_evaluated"`
	Partial             bool            `json:"partial"`
	Note                string          `json:"note,omitempty"`
	SampleCVEs          []sampleCVE     `json:"sample_cves"`
	SampleCVEsOmitted   int             `json:"sample_cves_omitted,omitempty"`
	Lookback            *lookbackResult `json:"lookback,omitempty"`
	UnsupportedValues   int             `json:"unsupported_values,omitempty"`
}

// partialCorpusNote is the sentence a dry-run result carries beside a partial whole-corpus answer.
const partialCorpusNote = "The whole-corpus query found more than 5,000 candidate CVEs and stopped before the rule's regex conditions were applied, " +
	"so match_count 0 and the empty sample_cves are indeterminate: they do not show that the rule matches nothing. To get a count, narrow the rule " +
	"(a severity, affected.ecosystem, affected.package or affected.cpe_product condition, a later date_published) or restrict it to watchlists, " +
	"then run it again. A complete lookback, when present, still counts its whole window."

func (c *Catalog) dryRunRule(exec *apiclient.Execution, call Call, in dryRunInput) (*mcp.CallToolResult, outcome) {
	unsaved, saved := apiclient.OpDryRunUnsavedAlertRule, apiclient.OpDryRunAlertRule
	if (in.RuleID == nil) == (in.Rule == nil) {
		return errorOutcome(*inputRefusal(unsaved, "rule", "give exactly one of rule_id and rule"))
	}
	var res *apiclient.Result[gen.DryRunResponse]
	var err error
	if in.RuleID != nil {
		id, perr := watchlistitem.ParseUUID(*in.RuleID)
		if perr != nil {
			return errorOutcome(*inputRefusal(saved, "rule_id", "is not a UUID"))
		}
		res, err = call.Client.DryRunAlertRule(exec, call.Caller.OrgID, id, in.LookbackDays)
	} else {
		if refused := ruleRefusal(unsaved, call, *in.Rule, "rule."); refused != nil {
			return errorOutcome(*refused)
		}
		r := in.Rule
		res, err = call.Client.DryRunUnsavedAlertRule(exec, call.Caller.OrgID, apiclient.Rule{Logic: r.Logic, Conditions: r.Conditions, WatchlistIDs: r.WatchlistIDs},
			in.LookbackDays)
	}
	if err != nil {
		return errorOutcome(c.describeCallError(exec.Context(), err))
	}
	if lb := res.Value.Lookback; lb != nil && call.Client.ContainsKey(string(lb.Basis)) {
		op := unsaved
		if in.RuleID != nil {
			op = saved
		}
		return errorOutcome(answerHoldsKey(op, res.Status, res.RequestID, "the look-back's basis"))
	}
	return renderOutcome(c.dryRunOf(call, res.Value, len(res.Unsupported)))
}

// samplesOf projects sample IDs with their URLs, leaving out and counting any that holds the
// connection's key.
func (c *Catalog) samplesOf(call Call, ids []string) ([]sampleCVE, int) {
	out := make([]sampleCVE, 0, len(ids))
	omitted := 0
	for _, id := range ids {
		s := sampleCVE{CVEID: id, URL: c.advisoryURL(id)}
		if call.Client.ContainsKey(s.CVEID) || call.Client.ContainsKey(s.URL) {
			omitted++
			continue
		}
		out = append(out, s)
	}
	return out, omitted
}

// dryRunOf projects a dry-run within ResultBudget. Every count and week is kept, and both
// partial flags exactly as received; when room runs short, whole sample entries are left
// out from the end, the look-back's first, and counted.
func (c *Catalog) dryRunOf(call Call, v gen.DryRunResponse, unsupported int) dryRunResult {
	out := dryRunResult{MatchCount: v.MatchCount, CandidatesEvaluated: v.CandidatesEvaluated, Partial: v.Partial, UnsupportedValues: unsupported}
	out.SampleCVEs, out.SampleCVEsOmitted = c.samplesOf(call, v.SampleCves)
	if v.Partial {
		out.Note = partialCorpusNote
	}
	if lb := v.Lookback; lb != nil {
		r := &lookbackResult{Days: lb.Days, Since: formatTime(lb.Since), Basis: string(lb.Basis), Partial: lb.Partial,
			Total: lb.Total, BySeverity: lb.BySeverity, InCISAKEV: lb.InCisaKev, PerWeek: lb.PerWeek}
		if lb.Samples != nil {
			samples, omitted := c.samplesOf(call, *lb.Samples)
			r.Samples, r.SamplesOmitted = &samples, omitted
		}
		out.Lookback = r
	}
	for encodedLen(out) > ResultBudget {
		switch {
		case out.Lookback != nil && out.Lookback.Samples != nil && len(*out.Lookback.Samples) > 0:
			s := *out.Lookback.Samples
			*out.Lookback.Samples = s[:len(s)-1]
			out.Lookback.SamplesOmitted++
		case len(out.SampleCVEs) > 0:
			out.SampleCVEs = out.SampleCVEs[:len(out.SampleCVEs)-1]
			out.SampleCVEsOmitted++
		default:
			return out
		}
	}
	return out
}
