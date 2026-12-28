// ABOUTME: The list_alert_events tool: the org's alert event feed in ascending order with CVE and rule data,
// ABOUTME: smaller pages from the same position when a page does not fit, and caught_up from the limit used.
package mcpserver

import (
	"fmt"
	"unicode/utf8"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/scarson/cvert-ops/internal/apiclient"
	"github.com/scarson/cvert-ops/internal/apiclient/gen"
)

// Alert event page sizes. The route allows at most 100 events a page with expand=rule.
const (
	eventsDefaultLimit = 50
	eventsMaxLimit     = 100
	// eventsExpand is the context every request embeds in each event.
	eventsExpand = "cve,rule"
)

// kindCursorUnusable is the error kind of a page whose position is longer than the tool's
// after input accepts, so that it could not be passed back.
const kindCursorUnusable = "cursor_unusable"

// eventStateFilter maps the state input to the route's last_match_state value.
var eventStateFilter = map[string]gen.ListAlertEventsParamsLastMatchState{
	"open":   gen.ListAlertEventsParamsLastMatchStateTrue,
	"closed": gen.ListAlertEventsParamsLastMatchStateFalse,
}

// eventRecovery is the way past one event this tool cannot return, at any limit: the REST
// route without the expansions, whose matched watchlist items have no bound.
const eventRecovery = "A smaller page cannot remove any more events. Use REST to recover this event: read it through " +
	"GET /api/v1/orgs/{org_id}/alert-events?order=asc with the same after and filters (state as last_match_state=true or false), " +
	"limit=1 and no expand, or report it to the operator. Never store a position past an event you have not processed."

// eventStates are the state input's values, in the order the schema lists them.
var eventStates = []string{"open", "closed"}

const listAlertEventsDescription = `Poll the org's alert events, to keep your own copy of them in step with the server (GET /api/v1/orgs/{org_id}/alert-events?order=asc&expand=cve,rule).

How the feed works:
- The feed gives each event's current state, one entry per event; it is not a history of changes.
- Each change to an event (its first fire, a reopen, a resolve, or a move to a new CVE ID) moves its entry to a new position in the feed, and several changes you have not read yet arrive as one entry.
- Upsert each entry into your copy by its id, not by its CVE.
- Act on a page, and commit what you did, before you store its next_after, so that a crash does not skip a page.
- Pass next_after as after in the next call, with the same filters (rule_id, cve_id and state).
- caught_up is true exactly when the page holds fewer events than limit_used, the limit of the request that produced the page: you were caught up, for these filters, when the page was read.
- caught_up false means: call again with next_after and the same filters. A full page can also be the last one; only the next call shows that.
- Read caught_up, and never compare the number of entries with the limit you sent: this tool can ask the server for a smaller page than you asked for.
- A first call without after that matches nothing returns next_after null: call again later without after. A call with after always returns a next_after, also when it shows no entry; store that one.
- state filters on each event's current state: open hides resolves, and closed hides opens and reopens. A poller that must see both omits state.
- A position can advance past entries a filter excluded. An excluded event is shown later only if a later change moves it to a new position with a state the filters admit.
- A resolve changes neither first_fired_at nor last_fired_at. times_fired counts the event's fires.
- Retention deletes an event once it has been resolved for longer than the org's alert-event retention period, and an open event only if it last fired longer ago than that and can no longer resolve: its rule was deleted or switched off that long ago, its CVE ID no longer exists, or a later open event of the same rule and CVE took its place; a deletion has no feed entry. A caller that keeps open events reads the feed again without after from time to time and matches the events by id.
- An after the server cannot decode is refused with status 400 and type urn:cvert:error:invalid_cursor: start again without after and reconcile your copy by id.
- A change to the data an entry carries does not by itself advance the event's position. The CVE's severity, in_cisa_kev and epss, the rule's name and deletion, and the matched watchlist items are read when the page is read, so an entry you hold can be out of date without the feed showing it again. Alert evaluation can still act on such a change: it can resolve an open event whose CVE stops matching the rule, reopen a resolved event that matches again, or record a separate event, with its own id, at a different material hash. A caller that needs those fields current reads its open events again without after from time to time.
- ` + rateLimitNote + `
- A watch-scope key sees each event's rule name and deletion state here, though it cannot list rules.

Inputs:
- after: the next_after of an earlier call, 1 to 2,048 characters. Omit it on the first call.
- rule_id: only events of this rule (a UUID).
- cve_id: only events whose cve_id is exactly this value, compared as given: an event can name an advisory ID that is not a CVE ID.
- state: open or closed (see above).
- limit: events per page, 1 to 100, default 50.

Result:
- items: one entry per event, in feed order:
  - id: the event's ID (a UUID). The web UI has no page for an event or a rule.
  - rule_id; rule_name: the rule's name now, written by a member of the org, with HTML tags removed, ordinary inline markdown links reduced to their text, and control and format characters other than tabs and newlines removed (other markup can remain); rule_deleted: true when the rule has been deleted since the event fired. rule_name and rule_deleted are null when the server sent no rule data for the entry.
  - cve_id: the CVE or advisory ID the event is for, as stored; url: its page in the web UI.
  - severity (as stored; compare without regard to case), in_cisa_kev, and epss (an EPSS probability from 0 to 1): the CVE's data as held now, not at the fire. All three are null when the server sent no CVE data for the entry, which it does when the CVE is not in the corpus; severity and epss are also null when the CVE has none.
  - open: true while the event is open, false once it is resolved (the server's last_match_state).
  - suppress_delivery: true when the event's latest fire (its first fire or its latest reopen) was recorded with its notification suppressed, which happens for a fire recorded by the scan that runs when a rule is activated and for a fire recorded while the org was suspended; a resolve leaves it unchanged. It does not say whether the event is open, and it does not say whether any notification was delivered.
  - times_fired; first_fired_at and last_fired_at: the first and the latest fire (RFC 3339, UTC).
  - matched_watchlist_items: the items of the rule's watchlists that match the CVE now, not at the fire: an item added since the fire can appear, and one removed since does not. Each is {item_id, watchlist_id, item_type} with its type's own fields: ecosystem, package_name and namespace (when it has one) for a package item, and, when that has a version, version, verdict (affected, or cannot_evaluate: the match is not confirmed) and reason (why, with cannot_evaluate), as check_components gives them; cpe (the normalized CPE prefix) for a cpe item, cve_id for a cve item. These are this route's names: list_watchlist_items names an item's ID id and its CPE cpe_normalized. The list is [] for a rule with no watchlists.
  - matched_watchlist_items_omitted: how many matched items this tool left out, from the end, to fit its result budget; it leaves some out only when the page holds one event.
  - matched_watchlist_items and matched_watchlist_items_omitted are null when the server sent no rule data for the entry, which is not the same as a rule with no matching item ([] and 0).
- next_after: the position after the last entry shown, exactly as the server gave it; pass it as after. It is null only after a first call without after that matched nothing.
- caught_up and limit_used: as above.
- unsupported_values: present when the server's answer holds values this tool's client does not know, such as an item_type; each one shown is as received.

When a page does not fit this tool's result budget, the tool asks again from the same position, with the same filters, for half as many events, and returns that page with its own next_after and limit_used, so no entry is skipped. A response larger than the 16 MiB the client reads is a tool error of kind body_too_large, on any request, a smaller-page refetch included: call again from the same after, with the same filters and a smaller limit, down to 1. When the request that failed had limit 1, it means one event's data is over that size: ` + eventRecovery + ` An event that does not fit this tool's result budget even with every matched item left out is a tool error of kind result_too_large with no next_after: keep the after you sent. ` + eventRecovery + ` A position from the server longer than the 2,048 characters after accepts is a tool error of kind cursor_unusable with no page, because the page could not be continued from. Identifiers, ecosystems, package names, namespaces, CPEs, CVE IDs and severities are returned as stored; no result field is a feed's free-text description.

` + memberTextNote + " " + untrustedTextNote + " " + failureNote

// eventsInput is list_alert_events' input.
type eventsInput struct {
	After  *string `json:"after,omitempty"`
	RuleID *string `json:"rule_id,omitempty"`
	CVEID  *string `json:"cve_id,omitempty"`
	State  *string `json:"state,omitempty"`
	Limit  *int64  `json:"limit,omitempty"`
}

// eventsSchema is list_alert_events' input schema.
var eventsSchema = func() *jsonschema.Schema {
	states := make([]any, len(eventStates))
	for i, s := range eventStates {
		states[i] = s
	}
	return closedObject(map[string]*jsonschema.Schema{
		"after":   boundedString(listMaxCursor, "The next_after of an earlier call."),
		"rule_id": uuidString("Only events of this rule."),
		// The route compares cve_id with the stored ID as given, and an event can name an
		// advisory ID that is not a CVE ID, so it is bounded as get_advisory's id is.
		"cve_id": boundedString(advisoryMaxID, "Only events whose cve_id is exactly this value."),
		"state":  {Type: "string", Enum: states, Description: "open or closed: the event's current state."},
		"limit":  pageLimit(eventsMaxLimit, "Events per page, 1 to 100, default 50."),
	})
}()

func listAlertEventsTool() toolDef {
	return toolDef{
		tool: &mcp.Tool{
			Name:        ToolListAlertEvents,
			Description: listAlertEventsDescription,
			InputSchema: eventsSchema,
			Annotations: readOnlyAnnotations(),
		},
		routes: []apiRoute{{operation: apiclient.OpListAlertEvents, minRole: "viewer", watch: true}},
		add:    addTool((*Catalog).listAlertEvents),
	}
}

// params returns the route's query for one page of limit events from the caller's position,
// in feed order with the CVE and rule data, and false for a state the tool does not know.
func (in eventsInput) params(limit int64) (*gen.ListAlertEventsParams, bool) {
	order := gen.ListAlertEventsParamsOrderAsc
	expand := eventsExpand
	p := &gen.ListAlertEventsParams{Order: &order, Expand: &expand, After: in.After, RuleId: in.RuleID, CveId: in.CVEID, Limit: &limit}
	if in.State != nil {
		state, ok := eventStateFilter[*in.State]
		if !ok {
			return nil, false
		}
		p.LastMatchState = &state
	}
	return p, true
}

// eventMatch is one matched watchlist item, with the alert-event route's names.
type eventMatch struct {
	ItemID      string  `json:"item_id"`
	WatchlistID string  `json:"watchlist_id"`
	ItemType    string  `json:"item_type"`
	Ecosystem   *string `json:"ecosystem,omitempty"`
	PackageName *string `json:"package_name,omitempty"`
	Namespace   *string `json:"namespace,omitempty"`
	CPE         *string `json:"cpe,omitempty"`
	CVEID       *string `json:"cve_id,omitempty"`
	Version     *string `json:"version,omitempty"`
	Verdict     *string `json:"verdict,omitempty"`
	Reason      *string `json:"reason,omitempty"`
}

// eventEntry is one projected alert event. A pointer is null when the server sent no CVE or
// rule data for the event: never false, zero or empty.
type eventEntry struct {
	ID                           string       `json:"id"`
	RuleID                       string       `json:"rule_id"`
	RuleName                     *string      `json:"rule_name"`
	RuleDeleted                  *bool        `json:"rule_deleted"`
	CVEID                        string       `json:"cve_id"`
	URL                          string       `json:"url"`
	Severity                     *string      `json:"severity"`
	InCISAKEV                    *bool        `json:"in_cisa_kev"`
	EPSS                         *float64     `json:"epss"`
	Open                         bool         `json:"open"`
	SuppressDelivery             bool         `json:"suppress_delivery"`
	TimesFired                   int32        `json:"times_fired"`
	FirstFiredAt                 string       `json:"first_fired_at"`
	LastFiredAt                  string       `json:"last_fired_at"`
	MatchedWatchlistItems        []eventMatch `json:"matched_watchlist_items"`
	MatchedWatchlistItemsOmitted *int         `json:"matched_watchlist_items_omitted"`
}

// eventsResult is list_alert_events' result.
type eventsResult struct {
	Items []eventEntry `json:"items"`
	// NextAfter is the presented page's position exactly as the server gave it.
	NextAfter *string `json:"next_after"`
	// CaughtUp is true when the page holds fewer events than LimitUsed.
	CaughtUp bool `json:"caught_up"`
	// LimitUsed is the limit of the request that produced the page.
	LimitUsed         int64 `json:"limit_used"`
	UnsupportedValues int   `json:"unsupported_values,omitempty"`
}

// listAlertEvents fetches a page and, while it does not fit the budget, the page of half the
// limit from the same position with the same filters, so the position returned is that of the
// page shown and no event is skipped. caught_up is judged against the limit of the request
// that produced the page shown. A single event that does not fit has its matched items cut
// from the end; one that does not fit without them is refused with result_too_large.
func (c *Catalog) listAlertEvents(exec *apiclient.Execution, call Call, in eventsInput) (*mcp.CallToolResult, outcome) {
	limit := int64(eventsDefaultLimit)
	if in.Limit != nil {
		limit = *in.Limit
	}
	for {
		params, ok := in.params(limit)
		if !ok {
			return errorOutcome(errorBody{Kind: kindInvalidInput, Operation: string(apiclient.OpListAlertEvents), Field: "state",
				Reason: "is not open or closed", Message: "The tool refused the input before sending any request."})
		}
		res, err := call.Client.ListAlertEvents(exec, call.Caller.OrgID, params)
		if err != nil {
			body := c.describeCallError(exec.Context(), err)
			if body.Kind == kindBodyTooLarge {
				if limit > 1 {
					body.Message += " Call again from the same after, with the same filters and a smaller limit, down to 1."
				} else {
					body.Message += " At limit 1 it is one event's data. " + eventRecovery
				}
			}
			return errorOutcome(body)
		}
		page := c.eventsPage(res, limit)
		if encodedLen(page) > ResultBudget && len(page.Items) > 1 && limit > 1 {
			// A short page is halved from what it held, not from the limit asked for.
			limit = min(limit, int64(len(page.Items))) / 2
			continue
		}
		if page.NextAfter != nil && utf8.RuneCountInString(*page.NextAfter) > listMaxCursor {
			return errorOutcome(errorBody{Kind: kindCursorUnusable, Operation: string(apiclient.OpListAlertEvents), Status: res.Status,
				RequestID: res.RequestID, Message: fmt.Sprintf("The server's position after this page is longer than the %d characters after accepts, "+
					"so the page is not shown: it could not be continued from. Keep the after you sent, and report this to the operator.", listMaxCursor)})
		}
		return fitOneEvent(page, res.RequestID)
	}
}

// eventsPage projects one response, judged against the limit of its request.
func (c *Catalog) eventsPage(res *apiclient.Result[gen.SpecListAlertEventsOutputBody], limit int64) eventsResult {
	body := res.Value
	out := eventsResult{
		Items:             make([]eventEntry, 0, len(body.Items)),
		NextAfter:         body.NextCursor,
		CaughtUp:          int64(len(body.Items)) < limit,
		LimitUsed:         limit,
		UnsupportedValues: len(res.Unsupported),
	}
	// An empty position is no position: after does not accept it.
	if out.NextAfter != nil && *out.NextAfter == "" {
		out.NextAfter = nil
	}
	for _, e := range body.Items {
		entry := eventEntry{
			ID:               e.Id.String(),
			RuleID:           e.RuleId.String(),
			CVEID:            e.CveId,
			URL:              c.advisoryURL(e.CveId),
			Open:             e.LastMatchState,
			SuppressDelivery: e.SuppressDelivery,
			TimesFired:       e.TimesFired,
			FirstFiredAt:     formatTime(e.FirstFiredAt),
			LastFiredAt:      formatTime(e.LastFiredAt),
		}
		if cve := e.Cve; cve != nil {
			kev := cve.InCisaKev
			entry.Severity, entry.InCISAKEV, entry.EPSS = cve.Severity, &kev, cve.EpssScore
		}
		if rule := e.Rule; rule != nil {
			// A rule name is at most 255 characters in the database, so cleanName's cut at
			// maxNameChars never shortens it.
			name, _ := cleanName(rule.Name)
			deleted := rule.Deleted
			omitted := 0
			entry.RuleName, entry.RuleDeleted, entry.MatchedWatchlistItemsOmitted = &name, &deleted, &omitted
			entry.MatchedWatchlistItems = make([]eventMatch, 0, len(rule.MatchedWatchlistItems))
			for _, m := range rule.MatchedWatchlistItems {
				var verdict *string
				if m.Verdict != nil {
					v := string(*m.Verdict)
					verdict = &v
				}
				entry.MatchedWatchlistItems = append(entry.MatchedWatchlistItems, eventMatch{
					ItemID: m.ItemId.String(), WatchlistID: m.WatchlistId.String(), ItemType: string(m.ItemType),
					Ecosystem: m.Ecosystem, PackageName: m.PackageName, Namespace: m.Namespace, CPE: m.Cpe, CVEID: m.CveId,
					Version: m.Version, Verdict: verdict, Reason: m.Reason,
				})
			}
		}
		out.Items = append(out.Items, entry)
	}
	return out
}

// fitOneEvent returns page when it fits. Otherwise page holds one event, whose matched items
// are cut from the end, whole, to the most that fit, counted in its omitted count; an event
// that does not fit with none of them, or has none to cut, is refused with result_too_large.
func fitOneEvent(page eventsResult, requestID string) (*mcp.CallToolResult, outcome) {
	if encodedLen(page) <= ResultBudget {
		return renderOutcome(page)
	}
	tooLarge := func(what string) (*mcp.CallToolResult, outcome) {
		return errorOutcome(errorBody{Kind: kindResultTooLarge, Operation: string(apiclient.OpListAlertEvents), RequestID: requestID,
			Message: fmt.Sprintf("%s is larger than this tool's result budget of %d characters even with every matched watchlist item left out. "+
				"No next_after is returned: keep the after you sent. %s", what, ResultBudget, eventRecovery)})
	}
	if len(page.Items) != 1 {
		return tooLarge("The alert event page")
	}
	e := &page.Items[0]
	all := e.MatchedWatchlistItems
	keep := func(n int) bool {
		omitted := len(all) - n
		e.MatchedWatchlistItems, e.MatchedWatchlistItemsOmitted = all[:n], &omitted
		return encodedLen(page) <= ResultBudget
	}
	if all == nil || !keep(0) {
		return tooLarge(fmt.Sprintf("The alert event %s", e.ID))
	}
	// The most items that fit, by bisection: each kept item lengthens the result by far more
	// than the omitted count's digits shorten it. The whole list does not fit.
	lo, hi := 0, len(all)-1
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if keep(mid) {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	for !keep(lo) {
		lo--
	}
	return renderOutcome(page)
}
