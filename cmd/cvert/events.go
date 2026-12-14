// ABOUTME: cvert events list: the org's alert events in feed order (--after, for polling) or newest first (--cursor),
// ABOUTME: with each refusal's exit and advice; a position past an event the caller did not receive is never printed.
package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/scarson/cvert-ops/internal/apiclient"
	"github.com/scarson/cvert-ops/internal/apiclient/gen"
)

// maxEventPage is the largest events page with expand=rule.
const maxEventPage = 100

// eventsExpand is the context every events page embeds.
const eventsExpand = "cve,rule"

func (inv *invocation) eventsCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "events",
		Short: "Read the org's alert events",
	}
	cmd.AddCommand(inv.eventsListCommand())
	return cmd
}

// eventsFlags are the flags of events list.
type eventsFlags struct {
	after, cursor, rule, cve, since string
	open, closed, newest, all       bool
	limit                           int64
}

func (inv *invocation) eventsListCommand() *cobra.Command {
	var f eventsFlags
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List alert events: in feed order for polling (--after), or newest first (--newest, --cursor)",
		Long: "In feed order (the default) each entry is one event's current state, at the feed position of its latest\n" +
			"change. Upsert entries by event ID in the printed order, commit their effects, then store next_cursor and\n" +
			"pass it back with --after, keeping the same filters. A page shorter than its --limit means caught up.",
		Args: cobra.NoArgs,
	}
	fl := cmd.Flags()
	fl.StringVar(&f.after, "after", "", "feed order: resume after this next_cursor; empty starts from the beginning")
	fl.StringVar(&f.cursor, "cursor", "", "with --newest: continue from a next_cursor printed earlier")
	fl.BoolVar(&f.newest, "newest", false, "newest first fire first, for browsing; pages with --cursor")
	fl.StringVar(&f.rule, "rule", "", "only events of this rule ID")
	fl.StringVar(&f.cve, "cve", "", "only events of this CVE or advisory ID, compared exactly")
	fl.BoolVar(&f.open, "open", false, "only open events (hides resolves)")
	fl.BoolVar(&f.closed, "closed", false, "only resolved events")
	fl.StringVar(&f.since, "since", "", "only events whose last fire is at or after this RFC 3339 time; a resolve does not change it")
	fl.Int64Var(&f.limit, "limit", maxEventPage, "events per page, 1 to 100; not with --all, which chooses it")
	fl.BoolVar(&f.all, "all", false, "follow next_cursor and print every entry in one envelope, within the walk's bounds")
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		params, err := f.params(cmd)
		if err != nil {
			return inv.fail(err, false)
		}
		client, exec, err := inv.api()
		if err != nil {
			return inv.fail(err, false)
		}
		org, err := inv.keyOrg(client, exec)
		if err != nil {
			return err
		}
		spec := listSpec{cursorFlag: "--after", feed: !f.newest, start: params.After, pageMax: maxEventPage, all: f.all}
		if f.newest {
			spec.cursorFlag, spec.start = "--cursor", params.Cursor
		}
		if !f.all {
			spec.limit = params.Limit
		}
		spec.fetch = func(cursor *string, limit *int64) ([]byte, []apiclient.UnsupportedValue, error) {
			p := params
			if f.newest {
				p.Cursor = cursor
			} else {
				p.After = cursor
			}
			p.Limit = limit
			res, err := client.ListAlertEvents(exec, org.Id, &p)
			if err != nil {
				return nil, nil, err
			}
			return res.Raw, res.Unsupported, nil
		}
		spec.render = inv.eventRows
		spec.fail = func(err error, requested int64, resume *string) error {
			return inv.eventsFailure(err, eventsRequest{limit: requested, all: f.all, newest: f.newest, resume: resume}, org.Id.String())
		}
		return inv.runList(spec)
	}
	return cmd
}

// params checks the flags and builds the request's query. Every error is a
// *usageError: nothing has been sent.
func (f *eventsFlags) params(cmd *cobra.Command) (gen.ListAlertEventsParams, error) {
	changed := cmd.Flags().Changed
	switch {
	case f.open && f.closed:
		return gen.ListAlertEventsParams{}, &usageError{msg: "--open and --closed cannot be used together; give neither to see both"}
	case f.newest && changed("after"):
		return gen.ListAlertEventsParams{}, &usageError{msg: "--after is the feed's cursor; with --newest, continue with --cursor"}
	case !f.newest && changed("cursor"):
		return gen.ListAlertEventsParams{}, &usageError{msg: "--cursor pages --newest; in feed order, resume with --after"}
	case f.all && changed("limit"):
		return gen.ListAlertEventsParams{}, &usageError{msg: "--limit cannot be used with --all, which chooses the page size itself"}
	case f.limit < 1 || f.limit > maxEventPage:
		return gen.ListAlertEventsParams{}, &usageError{msg: fmt.Sprintf("--limit must be from 1 to %d, not %d", maxEventPage, f.limit)}
	case changed("cve") && f.cve == "":
		return gen.ListAlertEventsParams{}, &usageError{msg: "--cve is empty: give a CVE or advisory ID, or leave the flag out"}
	}
	expand := eventsExpand
	p := gen.ListAlertEventsParams{Expand: &expand, Limit: &f.limit}
	if !f.newest {
		order := gen.ListAlertEventsParamsOrderAsc
		p.Order = &order
		if f.after != "" {
			p.After = &f.after
		}
	} else if f.cursor != "" {
		p.Cursor = &f.cursor
	}
	if changed("rule") {
		id, err := uuid.Parse(f.rule)
		if err != nil {
			return gen.ListAlertEventsParams{}, &usageError{msg: fmt.Sprintf("--rule must be a rule ID (a UUID), not %q", f.rule)}
		}
		rule := id.String()
		p.RuleId = &rule
	}
	if changed("cve") {
		p.CveId = &f.cve
	}
	if f.open || f.closed {
		state := gen.ListAlertEventsParamsLastMatchStateTrue
		if f.closed {
			state = gen.ListAlertEventsParamsLastMatchStateFalse
		}
		p.LastMatchState = &state
	}
	if changed("since") {
		t, err := time.Parse(time.RFC3339, f.since)
		if err != nil {
			return gen.ListAlertEventsParams{}, &usageError{msg: fmt.Sprintf("--since must be an RFC 3339 time, such as 2026-12-01T00:00:00Z, not %q", f.since)}
		}
		p.Since = &t
	}
	return p, nil
}

// eventRows writes alert events, as the server sent them, as a table. An
// event's state comes from last_match_state alone; a missing expansion shows
// its fields as unknown (-), never as false.
func (inv *invocation) eventRows(raw []json.RawMessage) error {
	rows := make([][]string, len(raw))
	for i, r := range raw {
		var e gen.AlertEventEntry
		if err := json.Unmarshal(r, &e); err != nil {
			return err
		}
		state := "closed"
		if e.LastMatchState {
			state = "open"
		}
		severity, kev, rule := "", "", ""
		if e.Cve != nil {
			severity, kev = deref(e.Cve.Severity), yesNo(e.Cve.InCisaKev)
		}
		if e.Rule != nil {
			rule = e.Rule.Name
		}
		rows[i] = []string{e.Id.String(), state, e.CveId, rule, severity, kev, e.FirstFiredAt.UTC().Format(time.RFC3339)}
	}
	inv.writeTable([]string{"EVENT", "STATE", "CVE", "RULE", "SEVERITY", "KEV", "FIRST FIRED"}, rows)
	return nil
}

// eventsRequest describes the events request that failed: its limit, whether
// it was part of --all or of --newest, and resume, the cursor of the last
// page this command read (nil when it read none, so the position is the one
// the caller gave).
type eventsRequest struct {
	limit       int64
	all, newest bool
	resume      *string
	// generic names the position without a cursor, for when the output
	// holding resume is not delivered.
	generic bool
}

// genericResume names the position to resume from without naming a cursor.
const genericResume = "resume from your last committed cursor, or from the beginning if you have none"

// eventsFailure reports a failed events page and returns the exit. The
// advice is kept apart from the error, whose own type decides the exit code.
// Advice that names a cursor read in this command is written only when the
// output that carries that cursor is delivered; otherwise it names the
// position generically.
func (inv *invocation) eventsFailure(err error, req eventsRequest, orgID string) error {
	inv.reportError(err)
	if p, ok := err.(*apiclient.Problem); ok && apiclient.IsInvalidCursor(p) {
		if req.newest {
			fmt.Fprintln(&inv.stderr, "cvert: the server cannot use this --cursor: list again without --cursor")
		} else {
			fmt.Fprintln(&inv.stderr, "cvert: the server cannot use this --after cursor: start again without --after and "+
				"reconcile your copy by event ID; this client does not restart by itself")
		}
	}
	if advice := eventsSizeAdvice(err, req, orgID); advice != "" {
		if req.resume == nil {
			fmt.Fprintf(&inv.stderr, "cvert: %s\n", advice)
		} else {
			generic := req
			generic.generic = true
			inv.noteIfDelivered("cvert: "+advice+"\n", "cvert: "+eventsSizeAdvice(err, generic, orgID)+"\n")
		}
	}
	return exitCodeError(exitCodeFor(err, false))
}

// eventsSizeAdvice is the way past a success response larger than the client
// reads, by the failed request's own limit: a smaller page while it asked for
// more than one event, and the REST route without the expansions for one
// event. A response with an error status, or any other error, gets none.
func eventsSizeAdvice(err error, req eventsRequest, orgID string) string {
	tooLarge, ok := err.(*apiclient.BodyTooLargeError)
	if !ok || tooLarge.Status < http.StatusOK || tooLarge.Status >= http.StatusMultipleChoices {
		return ""
	}
	flag, param, query := "--after", "after", "order=asc&limit=1"
	if req.newest {
		flag, param, query = "--cursor", "cursor", "limit=1"
	}
	where := "from the same " + flag
	switch {
	case req.generic:
		where = genericResume
	case req.resume != nil:
		where = "from " + flag + " " + *req.resume
	}
	if req.limit != 1 {
		if req.all {
			return "Retry one page without --all, with the same filters and a smaller --limit, " + where + "."
		}
		return "Call again " + where + ", with the same filters and a smaller --limit."
	}
	return "A smaller page cannot remove any more events. Use REST to recover this event: read it through " +
		"GET /api/v1/orgs/" + orgID + "/alert-events?" + query + " with the same " + param + " and filters " +
		"(state as last_match_state=true or false) and no expand (" + where + "), process the event, " +
		"and only then store a position past it."
}
