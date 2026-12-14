You are an implementation agent on the CVErt-Ops agent-access work (repository `C:\Users\Sam\Code\CVErt-Ops`, owner Sam). An orchestrator session owns planning and landing. Your slice: "MCP events and watchlist reads". The MCP endpoint and five tools (`whoami`, `search_advisories`, `get_advisory`, `get_fix_status`, `check_components`) are on `dev`. You add three read-only tools: `list_alert_events`, `list_watchlists` and `list_watchlist_items`.

An agent uses `list_alert_events` to keep its own copy of an org's alert events in step with the server. A result that lets a poller believe it has caught up when it has not, or that shows an event as resolved when the server did not say so, is the worst defect this slice can have. Doing it right matters more than doing it fast.

## Test budget (Sam's hard rule; restated in full)

Dozens of agents share this machine and one Docker engine. Run the ABSOLUTE MINIMUM set of tests your task requires. Minimum means minimum, not "conveniently easy". NEVER run the full suite (`go test ./...`), never the whole `internal/api` or `internal/store` package, never a whole test file unless every test in it is one you added or changed. Run tests by exact name: `go test -count=1 -run '^(TestA|TestB)$' ./internal/api/`. Two packages were created by this work and hold only database-free tests, so each may be run whole, ONCE, after your last change to it (plus named red runs for new tests): `go test -count=1 ./internal/mcpserver/` and `go test -count=1 ./internal/apiclient/`. In `internal/api`, an invocation starts a PostgreSQL container only when a selected test calls a `testutil` database helper: of the tests you touch only `TestMCPHTTP` needs the database; keep it to ONE invocation for its red run and ONE for its green run, and put every other test and the guards in database-free invocations. One failing run that shows the new tests fail for the right reason, one passing run; do not rerun with nothing changed. Capture output with `2>&1 | tee <a file in your private scratch folder>` and read the log rather than rerunning. Do not run frontend tests, `npm ci` or `npm install`. If Docker answers `500 Internal Server Error` or hangs, do NOT restart Docker and do not disable Ryuk: stop and report. If a testcontainers reaper error appears (`unexpected container status`), rerun that one invocation once and report it.

## Setup

1. Read `CLAUDE.md` at the repository root, then `docs/handoffs/2026-12-14-agent-access/implementation-agent-rules.md` (git rules, engineering rules, the guards, the implementation log, the report format). Follow both; on test runs the rules file wins, with the exceptions above.
2. Authority, in this order. Where two differ, the earlier wins, and you report the difference:
   - `dev/plans/2026-12-14-agent-access-decisions-and-delivery-plan.md`: section 4 (the rules every client follows: "Continuation", "Capabilities", "Errors", "Feed") and decision rows 14 (text given to agents) and 18 (rate accounting) of section 3.
   - `docs/agents.md`, section 5 "Polling alert events", sentence by sentence reviewed against the handler, and the comments of `internal/api/alert_events.go` and `internal/api/watchlists.go`. For what the feed means, these win over the design. A tool description must not say more than they do.
   - `dev/plans/2026-11-13-api-client-cli-and-mcp-server-design.md`, sections 7.4 (the three tools' rows), 7.5 (input schemas), 7.6 ("Untrusted text"), 7.7 (results: the three tools' field lists, the continuation rule, IDs and links, nulls).
   - `dev/plans/2026-12-14-mcp-http-read-only-plan.md`, for how the tool package, the transport allow-list and the tests are organised.
3. First commands: `git status`, `git fetch origin dev`, `git switch -c feat/mcp-feed-and-watchlist-tools origin/dev`. Then `cp -r /c/Users/Sam/Code/CVErt-Ops/web/dist web/dist` (git-ignored; `internal/api` does not build without it; never commit it).
4. Read code only inside your own worktree. Keep scratch files in a private subfolder of your scratch directory named for this slice.

## What exists already (read it before designing anything)

If a name below is not what you find on `dev`, the code wins: report the difference and carry on.

- **`internal/mcpserver`:** `catalog.go` (a tool is a `toolDef` with its routes, minimum role and watch flag; `offers`; `Register`; `run`), `tools.go` (`addTool`, `closedObject`, `boundedString`, `readOnlyAnnotations`), `results.go` (`renderOutcome` under `ResultBudget` of 48,000 UTF-16 units, the error result, `describeCallError`, `cutEscaped`, `encodedLen`), `whoami.go` (`cleanName`), and `search.go`, the model for a paged tool: it fetches a page and, while the page does not fit, fetches again from the SAME cursor with the same filters at half the smaller of the limit and the entries shown, returns the cursor of the page shown, and at one entry cuts nested data (`fitOneSearchEntry`).
- **`internal/api/mcp_transport.go`:** the in-process transport's allow-list `mcpTransportRoutes`; the org check for a route with `{org_id}` is generic.
- **`internal/apiclient`:** `ListAlertEvents`, `ListWatchlists` and `ListWatchlistItems` in `operations.go`, with the generated types `SpecListAlertEventsOutputBody`, `SpecListWatchlistsOutputBody` and `SpecListWatchlistItemsOutputBody`. These three methods pass no shape rules today (requirement 3). `check.go` and `shape.go` show how the check's rules are declared and held against `openapi.json` by `TestObjectRulesMatchOpenAPI`.
- **The three REST routes,** all `GET /api/v1/orgs/{org_id}/...`, minimum role viewer, open to full and watch keys, each request charged one token of the org's rate limit:
  - `alert-events`: `rule_id`, `cve_id`, `last_match_state`, `since`, `order`, `after`, `cursor`, `limit`, `expand`. With `expand=rule` the limit is at most 100.
  - `watchlists`: `cursor`, `limit` (1 to 20, default 20). Ordered by creation time descending, then ID.
  - `watchlists/{id}/items`: `cursor`, `limit` (1 to 50, default 50), `item_type` (`package`, `cpe`, `cve`). Ordered by ID. A missing or deleted watchlist answers 404.
- **Bounds the database sets:** rule and watchlist names 255 characters; a watchlist description is unbounded text; package name and namespace 255 each; a CPE 512; a watchlist CVE ID 32. An alert event's matched watchlist items are an unbounded list.

## Requirements

1. **The three tools.** Each is read-only (`readOnlyAnnotations`), offered to every key the endpoint accepts (minimum role viewer, watch flag true), acts in the caller's org (`call.Caller.OrgID`), and makes only its own REST call: no second request to enrich a result.
   - `list_alert_events`: inputs `after`, `rule_id`, `cve_id`, `state` (`open` or `closed`, sent as `last_match_state` true or false), `limit` (1 to 100, default 50). It always sends `order=asc` and `expand=cve,rule`. It does not offer `since`, `cursor` or `order`.
   - `list_watchlists`: inputs `cursor`, `limit` (1 to 20, default 20).
   - `list_watchlist_items`: inputs `watchlist_id`, `cursor`, `limit` (1 to 50, default 50), `item_type`.
   Input schemas are closed objects with the server's bounds: UUID patterns for rule, watchlist and item IDs, the CVE ID pattern, bounded cursors. The value lists (`state`, `item_type`) are compared with `openapi.json` in `TestToolCatalog`, as the existing tools' lists are.

2. **Continuation, and what "caught up" means.** Follow `search.go`'s rule: when a page does not fit the result budget, fetch again from the same position with the same filters at a smaller limit; return only the position of the page shown; never return a partial page with an advanced position. Two things differ from search:
   - **The feed tells a poller it has caught up by a page shorter than its limit** (`docs/agents.md` section 5, step 5). A tool that asked for 50, shrank to 25 and shows 25 entries has NOT caught up, though 25 is less than the 50 the caller asked for. So `list_alert_events` states the answer itself: its result carries `caught_up`, true only when the page shown holds fewer entries than the limit of the request that produced it, and `limit_used`, that limit. The description tells the caller to read `caught_up` and never to compare the entry count with the limit it sent.
   - **Every refetch spends another token of the org's rate limit** and can be refused. A 429 or any other failure of a refetch is the tool's error result, with its typed recovery fields, and no page: the caller's previous position stays the one to use.
   `next_after` is the server's `next_cursor` of the page shown. A first poll that matches nothing has none: the result then has `next_after` null and says to poll again without `after`. A poll that sent `after` and got no entries returns the server's cursor as given.
   The watchlist tools return `next_cursor` only when another page follows, as the routes do.

3. **Absence is not a value.** The three wrapper methods accept any JSON object today, so a response without `items` decodes as an empty page, and an event without `last_match_state` decodes as false, which the tool would show as a resolved event. Close that in the wrapper, where the check's answers are already held to their shape: declare shape rules for the three list responses (the required members of the page and of each entry, and which are nullable, from `openapi.json`) and pass them to `run`, so that a response that lacks a required member is a `*DecodeError` and not a page. `TestObjectRulesMatchOpenAPI` must cover the new rules. Another agent is changing `internal/apiclient/check.go` at the same time: put your rules in a file of their own, touch `operations.go` only at the three methods, and add to shared test tables without reordering them. If the wrapper's shape machinery cannot express a list response without a change to `shape.go` that is more than small, stop this item and report what it lacks.

4. **`list_alert_events` result.** Per entry, in this order: `id`, `rule_id`, `rule_name`, `rule_deleted`, `cve_id`, `url` (the CVE's page), `severity`, `in_cisa_kev`, `epss`, `open`, `suppress_delivery`, `times_fired`, `first_fired_at`, `last_fired_at`, `matched_watchlist_items`, `matched_watchlist_items_omitted`; then `next_after`, `caught_up`, `limit_used`.
   - `open` is the server's `last_match_state`.
   - The expanded CVE and rule data describe what exists now, not what existed at the fire. When the server sends no CVE expansion for an entry, `severity`, `in_cisa_kev` and `epss` are null: never false, zero or an empty string. The same for the rule expansion and `rule_name`, `rule_deleted`.
   - `suppress_delivery` is passed through. It records that the notification of the fire was suppressed (an activation scan, or a fire recorded while the org was suspended). It does not say whether the event is open, and it does not say a delivery succeeded. Read `internal/store/alert_rule.go` and its queries for when it is set, and describe only that.
   - `matched_watchlist_items`: each as `{id, watchlist_id, item_type, ...}` with the type's own fields as the server names them (an event's match uses `cpe`; a watchlist item uses `cpe_normalized`: keep each route's own name and say so in the descriptions). These are the items that match now; one added after the fire can appear.
   - Timestamps are RFC 3339 in UTC.

5. **Cutting, in a fixed order.** Reduce the page first (requirement 2). Only at a page of one entry that still does not fit: cut that entry's `matched_watchlist_items` from the end, whole items only, and report the count in `matched_watchlist_items_omitted`. The entry and its position are never dropped. A response larger than the wrapper's byte limit cannot be decoded: that is the wrapper's size error for the page, shown as the tool's error, never a partial answer. Test both cases apart: a decoded page too large for the budget, and a response over the byte limit.

6. **`list_watchlists` and `list_watchlist_items` results.**
   - Watchlists: per entry `id`, `name`, `item_count`, `url` (`<web base>/watchlists/<id>`), `created_at`; and `next_cursor`. The description is not returned (unbounded user text).
   - Items: per entry `id`, `item_type`, `value` (the CVE ID, `ecosystem/package`, or the CPE), and beside it the type's own fields as stored (`ecosystem`, `package_name`, `namespace`, `cpe_normalized`, `cve_id`): `value` alone loses the namespace. Then `created_at`; and `next_cursor`.
   - A watchlist that does not exist is the route's 404 as a tool error.

7. **Text.** Rule and watchlist names are written by org members: clean them with `cleanName` and say in each description that names are untrusted text (`untrustedTextNote`). Identifiers, ecosystems, package names, namespaces, CPEs, CVE IDs and severities are returned as stored. Nothing in these results is a feed's free-text description.

8. **Descriptions.** Written for an agent that has never seen CVErt Ops, from `docs/agents.md` section 5 and the handlers, saying no more than they do. `list_alert_events` states, each as its own sentence:
   - the feed gives each event's current state, one entry per event, not a history; a fire, a reopen, a resolve or a move to a new CVE ID moves the entry to a new position, and several changes the caller has not read arrive as one entry;
   - upsert by `id`, not by CVE; act on a page before storing its `next_after`; pass `next_after` as `after` with the same filters;
   - `state` filters on the current state, a filtered poller does not see resolves, and a position can advance past entries the filter excluded;
   - a resolve changes neither fire timestamp; `times_fired` counts fires;
   - retention deletes events without a feed entry, so a caller that keeps open events reads again without `after` from time to time and matches by `id`;
   - an `after` the server cannot decode is refused with type `urn:cvert:error:invalid_cursor`: start again without `after` and reconcile by `id`;
   - each request the tool sends spends one request of the org's rate limit, a smaller-page refetch included;
   - a watch-scope key sees a rule's name and deletion state here though it cannot list rules.
   A description test asserts the sentences that carry a rule a caller must follow, as the existing tools' tests do.

9. **Reach and eligibility.** Exactly three rows are added to the transport's allow-list, with the test's `wantOps` resolved through `openapi.json`. `TestToolCatalog` compares each tool's declared routes, minimum role and watch flag with `x-min-role` and `x-api-key-scopes`. The tests that count or enumerate the tools (in `internal/mcpserver` and `internal/api`) now expect eight; find every one.

10. **Logging and secrets.** The existing log line per tool call is unchanged. Extend the test that a key echoed by the server never reaches a result or the log to the three tools.

11. **`TestMCPHTTP`.** Add cases through the real handlers: an event feed polled to its end (a first poll, a resumed poll, a filtered poll, a poll with nothing new returning the position it was given), a watchlist list, a watchlist's items by type, and a 404 for another org's watchlist ID. Seed with store methods and the helpers the existing alert-event and watchlist tests use; no raw SQL. Each test identity that lists items needs a watchlist of its own org. Keep the new cases lean: no real timer, no new database beyond the one the test already has.

12. **Two follow-ups from the data tools' last review, in `internal/mcpserver/search.go`,** small and yours because you own the package in this slice:
    - `entryTooLarge` recommends `get_advisory` for an empty ID, which that tool's schema refuses. Recommend it only for an ID the schema admits, and share the schema's own bound and pattern so the two cannot drift.
    - Add direct assertions for two boundary cases: an ordinary empty page under the budget is returned unchanged; a one-entry page of 48,001 units whose summary would fit whole only with the shorter flag value returns a shortened summary with `summary_truncated` true.

13. **Guards and lint, once at the end.** The spec and inventory guards of the rules file's section 5 that your change can break, in one database-free invocation (you add no route and change no spec text, so `openapi.json` must be unchanged: confirm with `git diff --ignore-cr-at-eol --stat`). `golangci-lint run --allow-parallel-runners ./internal/mcpserver/... ./internal/api/... ./internal/apiclient/...`: 0 issues. No new module; `go.mod` unchanged.

14. **Report.** As the rules file's section 7 asks, plus: the worst-case size of one event entry before its matches, in characters; what the MCP write tools slice (`add_watchlist_item`, `remove_watchlist_item`) can reuse; anything about the feed the guide does not say and a tool description needed.

## Not in this slice

The write tools, the rule tools, any change to a REST route or to `openapi.json`, `cmd/cvert`, and the `target_id` input of `check_components` (another agent is changing the check endpoint and the wrapper's check code now; do not edit `internal/apiclient/check.go` or `internal/mcpserver/check.go`).
