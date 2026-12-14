# Agent access: decisions and delivery plan

Date: 2026-12-14. Author: Claude, for Sam, with an independent assessment by Codex (`gpt-6.3-astra`). Status: in execution.

This document settles the open decisions of the API client CLI and MCP server design (`dev/plans/2026-11-13-api-client-cli-and-mcp-server-design.md`, sections 12 "Decisions for Sam" and 13 "Delivery") and replaces that design's three-pull-request delivery with smaller slices. The design stays the reference for everything this document does not change. Section 9 assigns every remaining assessment finding to a slice. Section 10 lists the statements in the design that the code on `dev` has overtaken; where the two documents differ, this one is right.

Sam delegated the decisions on 2026-12-14: "You own the assessment, any planning for next tasks, and execution." Sam accepted three stale transitive modules the same day (section 7). One requirements check stays with Sam (section 8).

## 1. Where the work stood

The goal is in the README ("Main Goal: Easy for AI Agents to Use"): an agent that patches software can look up CVEs, check component versions, poll alert events and maintain watchlists with an API key and no browser session.

On 2026-12-14, at `dev` commit `36c52358`:

- The design was merged (pull request 235) and stopped on 17 open decisions. No implementation existed: no `cmd/cvert`, `internal/apiclient` or `internal/mcpserver`.
- The server-side groundwork had landed: `GET /whoami` (pull request 232), `expand=cve,rule` on alert events (233), the ascending alert-event feed (234, 237), strict JSON and DSL validation (250, 252), non-nullable arrays in the spec (268), scoped API keys with a `watch` scope (284), KEV fields (286), version-check priority tiers (289), dry-run look-back (290), distribution fix status (291) and org suspension (305).

## 2. Assessment: what would hurt an agent today

Claude and Codex each read the handlers as an agent holding a viewer or watch-scoped key would use them. The findings, most harmful first:

1. **Scanner-driven watchlist replacement can delete unrelated items.** The design proposed `PUT .../watchlists/{id}/items?item_type=cve`. The handler ignores unknown query parameters, so that request against a server without the feature, or with the parameter misspelt, replaces the whole list.
2. **The design's acceptance question cannot be answered in general.** "Is component X at version V affected by CVE Y, and which version fixes it on the same release line" fails in four ways: the check lists only affected and undecidable advisories, so an absent CVE Y is ambiguous (not affected, retracted, past the listing limit, or not linked); advisory IDs and CVE IDs differ (`cve_ids` can be empty); the advisory detail omitted `last_affected`; and `fix_major: same` compares leading numbers, which is not a release line.
3. **The alert feed promised more than it stores.** Each event is one row that moves to a new feed position on every change, so a poller gets each event's current state. Open, resolved, reopened between two polls arrives as one open entry. The spec text said a poller sees each change exactly once.
4. **A result size budget can skip data.** An MCP tool that fetches 100 events, returns the 35 that fit, and passes on the server's cursor skips 65 events.
5. **A key's role does not say what it can call.** A watch-scoped key cannot list, validate or dry-run rules, and could not have called the MCP endpoint, because the watch allow-list (`internal/api/key_scope.go`) refuses routes it does not name. A suspended org's key is refused on `whoami` itself.
6. **Filters that silently mean something else.** `last_match_state=open` selected closed events; `package_name` without `ecosystem` applied no filter; a date-only `date_to` excluded that day; `item_type` and rule `status` filters accepted any string; four score filters on `/cves` were missing from the spec.
7. **Watchlists and version checks answer different questions.** A package item has no version; it matches advisories that name the package. Adding or removing a package or CPE item starts no scan of the CVEs already in the corpus and resolves nothing at once: an existing CVE is evaluated against the changed list only when some other path selects it (it changes, or it falls inside the two-minute window the batch and EPSS scans re-read behind their cursors). That is intended (PLAN.md §9, "This applies to CVE items only": adding a package would otherwise alert on its whole history), but the served spec states only the CVE case, so a scanner author would not know.
8. **Input requirements live in prose.** A check item has three forms and a DSL condition has a field and operator vocabulary, neither expressed in the schemas. A watchlist item's required fields depend on `item_type`, which the schema does not say, and the handler ignores fields that belong to another type instead of refusing them.
9. **Errors lose the information an agent needs to recover.** Several distinct outcomes shared a status with no problem type: check time limit against check busy, a duplicate item against other conflicts, a refused cursor against other bad requests. The org rate limit answered `Retry-After: 60` for a bucket that refills in about a second.
10. **Limits are learned by hitting them.**

The check endpoint's own documentation of statuses, reasons and completeness is the strongest part of the API and is kept as it is.

## 3. Decisions

Item numbers are those of the design's section 12.

| Item | Decision | Note |
|---|---|---|
| 1. Requirements coverage | Stays with Sam (section 8) | The requirements are private. The public goal in the README is covered. |
| 2. Binary | A separate `cvert` binary, also copied into the container image | As recommended. |
| 3. Client code | Generated with `oapi-codegen`, filtered to the operations used, under a hand-written wrapper; the generator in its own `tools/go.mod` | As recommended, generated from the OpenAPI 3.1 `openapi.json`; no 3.0 document is committed. A scratch experiment on 2026-12-14 generated the 17 client operations with `oapi-codegen` v2.9.0 with no warnings and passed nine `httptest` tests of nullable fields, arrays, query parameters, raw DSL bodies, dates, problem responses and enums. It needs two settings, listed with the wrapper's obligations under "Facts about the generated client" in section 9. |
| 4. MCP SDK | `github.com/modelcontextprotocol/go-sdk`, the official SDK | As recommended, at the current release (section 7). |
| 5. Streamable HTTP | Primary transport | Decided by Sam on 2026-11-13. |
| 6. Tool set and write switch | Write tools named one by one. The tool list depends on the caller's effective role and key scope. `get_fix_status` is added. | Changed: scope joins role, because a watch key cannot call the rule routes. |
| 7. Exit codes | 0 for an empty list, 3 for a single-resource 404, 10 for `valid: false`, 11 for `--fail-on <tier>`; operational failures take precedence over 11 | As recommended, plus the priority-tier exit the design proposed in its section 5.4. |
| 8. Transport security | `CVERT_CA_FILE`; no plain HTTP beyond loopback | As recommended. |
| 9. Org setting | None; the org comes from `whoami` | As recommended. |
| 10. Audit of item writes | Added | As recommended. |
| 11. Scanner-fed watchlists | A distinct operation, `PUT /orgs/{org_id}/watchlists/{id}/cve-items`. A duplicate single add answers 409 with problem type `urn:cvert:error:watchlist_item_exists`, and clients read only that type as "already present". | Changed from a query parameter, which the whole-list replace would ignore (section 2, the first finding). The route needs member or above, is on the watch-scope allow-list, refuses anything but CVE IDs, and leaves package and CPE rows untouched. The CLI refuses an empty CVE list unless told the scan really found nothing. |
| 12. DSL reference | Decided when the rule tools are built; first option is a generated, store-free catalog from `ExportFieldDescriptions()` | Deferred: the first MCP delivery has no rule tools. |
| 13. Pacing | Long org-scoped runs are paced from `whoami`'s rate, counted on requests actually sent | As recommended, simplified. |
| 14. Text given to agents | Full cleaning on free-text descriptions. Identifiers and version strings are returned unaltered when representable and flagged when altered. References stay structured. `Sanitize` moves to a store-free package. | Changed: no blanket 512-character cap on identifiers an agent passes back. |
| 15. PLAN.md | A short normative section is added | As recommended. |
| 16. OAuth profile | Deferred; static `cvo_` keys | As recommended. |
| 17. Endpoint default | Ships disabled (`MCP_ENABLED=false`); switched on by default in the pull request that passes the real-host checks with Claude Code and Codex | Changed: off only until the checks pass. |
| 18. Rate accounting | Inner API requests are charged as today. An MCP request whose method is not `tools/call` spends one token of the caller's org bucket. | Changed: discovery loops are metered without charging a tool call twice. The `/cves` routes are outside the org limiter on REST, so the tools that call only them (`search_advisories`, `get_advisory`, `get_fix_status`) spend no token either; that parity is kept and documented. |

Order of priority: REST contract fixes, then the generated client, then read-only MCP over HTTP, then the CLI. The design built the whole CLI first; agents need none of it to use the HTTP endpoint. Once the client wrapper exists, the MCP and CLI slices may be built in parallel in separate worktrees; the MCP slice is started first and reviewed first.

The design's acceptance criterion (its section 11, second bullet) is narrowed: an agent with a viewer or watch key learns from one `check_components` call whether component X at version V is affected, the highest-priority advisories that affect it with each one's candidate fix, and how many more exist than were listed (the server lists at most 100 advisories per item and reports `advisories_truncated`; the tool lists fewer and reports its own omitted count). It reads an advisory's ranges, including `last_affected`, in a second call. The call does not promise every affecting advisory's ID.

**Targeted advisory answer (decided: built right after the first MCP delivery).** `POST /check` gains an optional request-level `target_id`, an advisory or CVE ID that applies to every item. Each result then carries `target: {id, evaluated, records: [{advisory_id, disposition, ...}]}`, with one record per stored advisory record whose ID is the target or whose CVE IDs include it, and `disposition` one of `affected`, `not_affected`, `cannot_evaluate`, `retracted`. `evaluated` is false, and `records` empty, for an item whose candidates were not all read: an invalid item, or one over a candidate limit (the evaluator returns before it groups such an item's rows, and the store can cut rows past its per-key limit). Only `evaluated: true` with empty `records` means no matching record among that item's candidate rows, and even that says nothing about whether the advisory exists or the component is safe. A disposition is one advisory record's verdict; the item's `status` stays the overall verdict and still accounts for incomplete feeds and distribution coverage. The existing evaluator produces every disposition (it already computes the not-affected and retracted outcomes and discards them before listing), so the change reads no extra rows and runs no extra query. This restores the "is X at V affected by CVE Y" question without a second version comparator in any client.

## 4. Rules every client slice follows

- **Continuation.** A cursor a tool returns never points past an entry the caller did not receive. A tool that cannot fit a page asks the server again for a smaller one and returns that page's cursor. At a page of one entry it stops shrinking: it returns that entry and its cursor, cuts the entry's nested data (an alert event's matched watchlist items have no server-side limit) and reports how many nested entries it cut. It never loops and never drops the entry. Every list route a tool pages has a `limit` parameter for this: the contract follow-ups slice adds one to the three routes that had a fixed page size. A response larger than the client wrapper's byte limit cannot be decoded and so cannot be cut down; the tool reports a size error for that page instead of a partial answer.
- **Minimum result.** Every admitted check item keeps a compact answer (status, reason, priority, counts, completeness flags) whatever the size budget; only nested evidence is cut, with a count of what was cut. The MCP item limit is chosen so that this always fits, and is lower than the REST limit of 500.
- **Capabilities.** The tool list is built from the caller's effective role and key scope. A caller is never offered a tool the server would refuse.
- **Errors.** Clients keep the problem's `type`, `status`, `detail`, each error's `location` and `message`, `Retry-After`, and the request ID. Recovery keys on the problem type, never on message text.
- **Feed.** Pollers upsert by event `id`, commit a page's effects before its cursor, and do not filter on state when they must see resolves.
- **Verdicts.** Only `not_affected` clears a version. `priority` ranks affected advisories and says nothing about affectedness. `exploit_data.stale` qualifies priority independently of `data_complete`.
- **Credentials.** Both clients act only through the HTTP API with the caller's key. No service key exists.

## 5. Delivery slices

Each row is one pull request into `dev`, reviewed by Codex before it lands.

| Slice | Holds | Depends on |
|---|---|---|
| Search and check contract | Score filters in the spec; `package_name` requires `ecosystem`; date-only `date_to` covers the day; problem types `check_time_limit` and `check_busy`; `last_affected` on advisory detail | — |
| Alert feed contract | Strict `last_match_state`; problem type `invalid_cursor`; a cursor without a position refused; spec text for current-state semantics and for when `next_cursor` is absent; rule `status` filter validated; problem type `dry_run_busy` | — |
| Watchlist items | Audit rows for single add and remove; the typed duplicate 409; `item_type` filter validated; 413 for an oversized body; the CVE-only replace operation | — |
| Rate limit and identity | `Retry-After` computed from the bucket; problem type `rate_limited`; the server's build version in `whoami` | — |
| Contract follow-ups | Every row of section 9 assigned to it: fields of another item type refused on a watchlist item add; one status and an accurate message for invalid dates; a `limit` on the three fixed-size list routes; a malformed query string refused on every route; `invalid_cursor` on the remaining cursor refusals; the push-ingest refusals; `uuid`, `date-time` and enum annotations in the spec; false comments corrected | The search and check, alert feed, watchlist items, and rate limit and identity slices |
| Agent guide | `docs/agents.md`, served at `/api/v1/agents.md` and linked from the OpenAPI description: keys and `whoami`, the viewer and watch capability matrix, check examples and the verdict table, the polling recipe, safe watchlist upkeep, errors and recovery; the spec text, examples, `x-api-key-scopes` and declared error responses that section 9 assigns to it | Contract follow-ups (it documents their behaviour) |
| Design revision | The 2026-11-13 design's text edited so that it agrees with the decisions of section 3 and the corrections of section 10; the PLAN.md section on the API client and MCP server | — |
| Generated client | `tools/go.mod`, the filtered generated client, the in-step check (`dev/plans/2026-12-14-generated-client-and-wrapper-plan.md` has the detail of this slice and the next) | Contract follow-ups, whose `uuid`, `date-time`, enum and `limit` changes alter generated Go types |
| Client wrapper | `internal/apiclient`: transport, structured problem errors, retries, check batching | Generated client |
| MCP over HTTP, read-only | `internal/mcpserver` and `internal/api/mcp.go` with `whoami`, `search_advisories`, `get_advisory`, `check_components`, `get_fix_status`; scope-aware tool list; the watch allow-list entry; disabled by default. Built as three pull requests (groundwork; endpoint and identity; advisory and component tools), specified in `dev/plans/2026-12-14-mcp-http-read-only-plan.md` | Client wrapper (the groundwork pull request needs only the contract follow-ups) |
| Targeted advisory answer | `target_id` on `POST /check` and the `target` block in each result (section 3); then the same parameter on `check_components` | MCP over HTTP |
| MCP events and watchlist reads | `list_alert_events`, `list_watchlists`, `list_watchlist_items` | MCP over HTTP |
| CLI foundation | `cmd/cvert`: configuration, exit codes, `whoami`, `cves`, `check` with purl and JSON input; the image and CI build | Client wrapper |
| CLI events and watchlists | `events list`, `watchlists` commands including `--cves` replace through the CVE-only operation; Trivy input | CLI foundation; watchlist items slice |
| Rule tools and commands | The DSL catalog decision; `list_rules`, `validate_rule`, `dry_run_rule` with look-back and unsaved rules | MCP over HTTP; CLI foundation |
| MCP write tools | `add_watchlist_item`, `remove_watchlist_item`, named per deployment | MCP events and watchlist reads |
| Real-host checks and default on | Claude Code and Codex against a running server; `MCP_ENABLED` default becomes true | MCP over HTTP |
| stdio | `cvert mcp` | CLI foundation; MCP over HTTP |

Slices with no dependency between them are built in parallel in separate worktrees. `openapi.json` and `web/src/lib/api/schema.d.ts` are generated, so the second of two spec-changing pull requests to land merges `dev` and regenerates them.

**Status, as observed 2026-12-14T09:49Z with `origin/dev` at `1f3f275b`.** Landed: search and check contract (pull request 331, merge commit `1de302e9`), alert feed contract (332, `9f3346d1`), rate limit and identity (333, `e49d155c`), watchlist items (335, `3d28add3`), design revision (344, `4d29e6ec`), this plan with the generated client and wrapper plan (329, `0dcde7bb`), the MCP endpoint plan with three briefs (365, `f5859b13`), the contract follow-ups (369, `b6f0bcd1`), the MCP groundwork (382, `c27cdd4e`: `internal/textclean` and `lookupAPIKeyIdentity` in `internal/api/whoami.go`), the generated client (385, `de49409d`: `internal/apiclient/gen` and `tools/go.mod`), and the agent guide (386, `1f3f275b`: `docs/agents.md` served at `GET /api/v1/agents.md`, `x-api-key-scopes`, declared error responses). In review, pull request 395: the client wrapper (branch `feat/api-client-wrapper`, package `internal/apiclient`); CI passed on its first head, and it must merge `dev` once more because the agent guide regenerated the Go client. Next, not started: the MCP endpoint and identity, from `docs/handoffs/2026-12-14-agent-access/mcp-endpoint-brief.md`, when the wrapper is on `dev`; then the advisory and component tools, whose brief is written from the endpoint's reported surface. Not started: every later row. Before starting any slice, look for its branch, worktree or pull request: one may exist. For anything later than that time, read the latest handoff under `docs/handoffs/` (the third, `2026-12-14-agent-access-orchestration-handoff-3.md`, was written at 08:36Z, so earlier than this paragraph) and check the pull requests themselves.

## 6. Verification

**Since pull request 355 merged on 2026-12-14, CI runs on pull requests into `dev`** (`.github/workflows/ci.yml`: lint, builds, the Go tests in shards, the web tests, the production compose stack, the vulnerability scan), on GitHub's runners and not on the shared machine. From the contract follow-ups pull request on, a pull request of this work lands only when its CI has passed, and the orchestrator reads the result with `gh pr checks`; the five pull requests landed before that (329, 331, 332, 333, 335) had none. What follows is the rule for runs on the shared machine, which CI does not change. Sam's rule for this work is the smallest test run that covers the change, never the full suite, because many agents share the machine and its Docker engine. This is an exception, for this work, to CLAUDE.md's rule that the full suite runs before any merge to `dev`. Each slice therefore runs, by name, the tests it adds or changes, and once, in one invocation, the five guards a spec or route change can break, none of which starts a database container: `TestOpenAPISpec` (drift against `openapi.json`), `TestOpenAPISpec_MatchesRoutes`, `TestOpenAPISecurity_TableCoversEveryOperation`, `TestKeyScopeRouteInventory` and `TestResponseEncoding`. A slice that adds a route also runs `TestOpenAPISecurity_MatchesEnforcement`, which needs the database and proves the declared minimum role is the enforced one. `GENERATE_OPENAPI` must be unset for the drift test: any non-empty value, `0` included, makes it rewrite the file. Each completion report ends with `Full suite: not run since <sha>`. The full suite runs when `dev` goes to `main`.

Each pull request is reviewed by Codex, which did not write it and is told that the author ran a minimal set of tests, so callers and tests elsewhere that depend on changed behaviour are its first concern.

Acceptance cases the client slices prove with tests before the agent work is called complete:

1. A viewer key and a watch key each get the right tool list; neither is offered a tool the server would refuse.
2. A suspended org's key gets a recognisable suspension error at start and on a later call.
3. The check tool tells apart affected, not affected, unresolved, invalid, incomplete data and stale priority data.
4. Non-affectedness is never inferred from absence. For a named advisory, the tests tell apart four cases: a record evaluated as `not_affected`, an affecting record that the ordinary listing cut, no matching record, and an item that was not evaluated.
5. A distribution fix-status answer keeps the package kind and the release stream.
6. An event resolved and reopened between two polls arrives as its current state.
7. Replaying a page after an interrupted poll converges.
8. Cutting a result to its size budget never skips a top-level entry.
9. A CVE-only replace keeps the watchlist's package and CPE items.
10. A CVE-only replace sent to a server without that route cannot become a whole-list replace.
11. An empty scanner input does not clear a watchlist unless the caller said the scan found nothing.
12. A caller without permission is not offered a write tool because the deployment named it.

## 7. Dependencies, checked 2026-12-14

| Module | Version | Status |
|---|---|---|
| `github.com/modelcontextprotocol/go-sdk` | v1.9.1 | Use. Fixes advisory GHSA-gmc3-mcxv-gqgv (client-side redirects, below v1.9.0) and a v1.9.0 regression in integer tool arguments. Stateless mode is read as building the server once per request, so the design's memoised `getServer` is not needed. The design's 2026-11-13 read of v1.8.0 found two `getServer` calls per request, so the MCP slice confirms the count at v1.9.1 before relying on it. `ServerOptions.SetCacheable` sets `cacheScope` on `tools/list`. |
| `github.com/oapi-codegen/oapi-codegen/v2` (build tool) | v2.9.0 | Use. v2.8.2, the design's pin, links a `kin-openapi` version with a known vulnerability (GO-2026-6789). v2.9.0 drops the archived `gopkg.in/yaml.v3`. Pin `schema-merging-behavior: v2`. |
| `github.com/oapi-codegen/runtime` | v1.10.0 | Use. Query strings now encode a space as `%20`. |
| `github.com/yosida95/uritemplate/v3` | v3.0.2 | Accepted by Sam on 2026-12-14. No commit since 2022-04; linked by the SDK, unreachable while no resource template is registered. |
| `github.com/segmentio/asm` | v1.1.3 | Accepted by Sam on 2026-12-14. No commit since 2023-11, and it is on the SDK's JSON parsing path, so authenticated MCP request bodies reach it, after the 1 MiB body limit. Its parent `segmentio/encoding` is maintained (released 2026-03). The design called `asm` active; it is not. |
| `github.com/apapsch/go-jsonmerge/v2` | v2.0.0 | Accepted by Sam on 2026-12-14. Last push 2021-11; imported by the generated client's runtime, never called by the filtered client. |

All three fail the dependency rule's 24-month maintenance check, have no advisory, and cannot be avoided with the chosen SDK and generator. Sam's acceptance covers them as transitive modules of those two libraries; a slice that registers an MCP resource template, or generates a union type, makes one of the unreachable two reachable and needs the question asked again.

MCP protocol 2026-07-28 is still the current revision; the next is planned for 2027-03-30. The Events extension (SEP-3415) merged as final on 2026-11-19, and the Go SDK does not implement it yet, so `list_alert_events` stays an ordinary tool.

Agent host facts for the MCP slices: Codex's default tool timeout is 300 seconds in its source (its documentation says 60), so the design's 50-second deadline holds under either. Claude Code saves a text result longer than 50,000 characters to a file whatever its token count, so the result budget is set in characters and below that. Whether either host sends an `Origin` header is not established and is checked against a running server before the endpoint is on by default.

## 8. Open

- **Sam: requirements coverage** (design section 12 item 1).
- **Real-host checks:** request headers and time limits of Claude Code and Codex against a running endpoint.
- **A first poll that matches nothing returns no cursor.** Feed positions of events that existed before the feed are negative, so no fixed "start" cursor exists. Clients poll again without `after`. A server-side start-of-feed cursor would remove the special case; not planned.

## 9. Assessment findings and the slice that takes each

Findings from the 2026-12-14 assessment, and defects the contract slices' authors and reviewers reported outside their tasks, that the four contract slices of section 5 do not cover. None is dropped; each names where it lands. Ownership rule: a change to what a handler, a query or a store method does, to a spec schema (formats, enums, parameters), or to a source comment is built in the contract follow-ups slice. The agent guide slice owns `docs/agents.md`, the route that serves it at `/api/v1/agents.md` with that route's security-table, watch-scope and inventory entries, operation descriptions and examples in the spec, the `x-api-key-scopes` extension, and the declared error responses. Where a row needs both, both slices are named.

| Finding | Lands in |
|---|---|
| The served spec states the list-change behaviour for CVE items only. It must also say what holds for package and CPE items: adding or removing one starts no scan of CVEs already in the corpus and resolves nothing at once, and an existing CVE is evaluated against the changed list only when some other path selects it (it changes, or it falls inside the two-minute window the batch and EPSS scans re-read behind their cursors). This is the wording of section 2, finding 7 (PLAN.md §9). | Agent guide slice (spec text for the item add, whole-list replace and CVE-only replace operations, and the guide) |
| No operation says which key scopes may call it. Add an `x-api-key-scopes` extension to each operation, derived from the watch allow-list in `internal/api/key_scope.go`, beside the existing `x-min-role`. | Agent guide slice |
| Check items have three mutually exclusive forms (purl; ecosystem, name and version; CPE with a version that may be embedded) that the schema lists as six optional fields. Add examples of each form to the spec, and state the three outcomes for a bad item: a body that is not valid JSON, or a member of the wrong JSON type, refuses the whole request with 400; an unknown member refuses it with 422; an item that decodes but is not a valid component form is answered in a 200 with that item's status `invalid`. | Agent guide slice |
| The watchlist item create body requires only `item_type` in the schema; the handler requires more per type and applies limits (package names to 255 characters, where the check accepts 512). Document per type. Package uniqueness is by ecosystem and name, while identity includes the namespace. | Agent guide slice |
| A single watchlist item add ignores fields that belong to another item type: `item_type: "cve"` with a valid `cve_id` and a `package_name` succeeds, and the package name is dropped silently. | Contract follow-ups slice: refuse fields of another type with 422, on the single add and on each item of the whole-list replace, and say so in both operations' spec text |
| `severity=unknown` matches only a stored text "unknown", and no filter selects CVEs that have no severity; `none`, which NVD sends, works but was not a listed value. | Contract follow-ups slice: list `none` in the parameter's text. No value that selects CVEs with no severity is added. |
| An invalid `date_from` or `date_to` answers 400 with "use ISO 8601 format", while every other search filter error answers 422 with a location; the detail also overstates what is accepted (RFC 3339 with an offset, or `YYYY-MM-DD`). | Contract follow-ups slice: 422 at the parameter's location, with a message naming the two accepted forms |
| `severity=a&severity=b` keeps only the first value, because the parameter is comma-separated; the score filters accept hex floats such as `0x1p-2`. | Contract follow-ups slice refuses hex floats if the change is small and otherwise reports; the agent guide documents the comma-separated form |
| The comment on the CVSS filter in `internal/store/cve.go` says the `COALESCE` keeps rows with NULL scores, which is false: a CVE with neither score is dropped. A test doc comment in `internal/api/cves_test.go` sits above the wrong test. Three doc strings say a severity is given "as the feed sent it" (`internal/api/check.go`, `internal/api/alert_events.go`, `internal/store/alert_rule.go`), though adapters uppercase it and the GHSA adapter drops `unknown`. | Contract follow-ups slice (false comments and doc strings) |
| Severity is taken from CVSS v3 first by the NVD and MITRE adapters, while the CVSS filters prefer the v4 score, so a severity filter and a score filter can disagree for one CVE. | Documented in the agent guide; no change planned |
| An empty item list does not prove the watchlist exists: the list endpoint answers 200 with no items for a deleted watchlist, while the detail and replace endpoints answer 404. | Contract follow-ups slice: answer 404 if the handler can learn it with one cheap read, and otherwise report; the agent guide documents whichever holds |
| `validate` checks a rule's structure and counts its watchlist IDs; it does not check that the watchlists exist and belong to the org, which the unsaved dry-run does. | Rule tools and commands slice (tool descriptions) |
| `conditions` is unconstrained JSON in the spec; the DSL has a field and operator vocabulary and limits (100 conditions, 50 products, ten set conditions in an AND rule). | Rule tools and commands slice (the DSL catalog decision) |
| The agent operations declare a success response and `default` only. Declare the statuses whose recovery differs (401, 403, 404, 409, 413, 422, 429, 503) with their problem types and `Retry-After`. | Agent guide slice, for the operations the clients call. This changes the generated client's response accessors: the pull request that lands second of this one and the generated client regenerates the client, and the wrapper does not depend on those accessors (see "Facts about the generated client"). |
| Limits are not discoverable: candidate rows and bytes per check, evidence limits (100 advisories, 20 matched ranges), page sizes. | The agent guide lists them. The watchlist items slice documented the item list's page size; the contract follow-ups slice documents the other two with the `limit` parameter it adds (next row). |
| Three list routes have a fixed page size and no `limit` parameter: watchlists (20), watchlist items (50), alert rules (20). A client that must fit a result into a size budget cannot ask them for a smaller page, so the continuation rule of section 4 could not be followed there. | Contract follow-ups slice: an optional `limit` on each, minimum 1, maximum and default equal to today's page size |
| Handlers read the query string in a way that drops a malformed pair silently (`?severity=high;critical`, a bad percent escape), so the request runs without that filter. The alert feed slice refuses a malformed query string on the alert event and alert rule lists. | Contract follow-ups slice: one middleware refuses a malformed query string with 400 on every `/api/v1` route |
| The other `invalid cursor` refusals (watchlists, watchlist items, rules, CVE search) carry no problem type; only the alert-event cursors get `invalid_cursor`. | Contract follow-ups slice, reusing the alert feed slice's constant |
| The push-ingest route spends one bucket token per patch: the per-request check spends the first and an additional charge spends the rest, and that charge's 429 has no `Retry-After` and no problem type (`internal/api/ingest.go`). A batch with more patches than the bucket's burst can never be admitted, and is answered 429 for ever. | Contract follow-ups slice. A batch larger than the org's burst is refused with 422, naming the largest batch the org's limit admits. Any other refusal of the additional charge answers 429 with `rate_limited` and a `Retry-After` of the whole seconds until the bucket holds enough for the whole batch sent again (every patch, the first included). |
| The other 429s carry no problem type, and most no `Retry-After`: the per-IP limit (fixed 60), the sign-in limit, account lockout, email one-time codes, the daily AI quota (header: seconds to midnight UTC), the delivery replay limit. | Not agent-facing except the AI quota and replay limit; documented in the agent guide for those two. No change planned. |
| The account lockout 429 puts the remaining seconds in `errors[].value`, and the shared problem writer clears every `errors[].value`, so the client probably never receives the wait. Found by reading, not tested. | Outside this work (browser sign-in). Listed for Sam; needs its own fix and test. |
| A tier override of `-1` or `0` for `api_rate_limit` gives a bucket that allows one request and then refuses for ever, where `-1` means unlimited for other limits. | Outside this work (tier configuration). Listed for Sam; needs a decision on what `-1` means here. |
| In `internal/api/check.go`, the comment on `problemTypeCheckTimeLimit` and the `check_time_limit` response detail written by `writeCheckFailure` say "retry, or split the items". The agent guide and the declared 503 response say not to resend the same request unchanged. Found in the agent guide's review. | A small handler change with its test, in the next slice that touches `check.go` or in a contract fix of its own. The agent guide could not make it: it changes no handler behaviour. |
| `ChannelEntry.created_at` and `updated_at` lack `format: date-time` in the OpenAPI document. Found by the contract follow-ups agent. | Not agent-facing (notification channels are outside the eighteen operations). A one-line spec fix for whoever next touches channels. |
| `golangci-lint` warns on every run that the `exhaustruct` linter in `.golangci.yml` is deprecated since v2.13.0 in favour of `exhaustruct_v5`. Reported by two agents. | Outside this work. Listed for Sam. Not a one-line change: `.golangci.yml` names the linter in its enabled list, its settings and its test exclusions, and about 156 source lines carry a `nolint` directive that names it. |
| `api_keys.role` and `org_members.role` are plain text columns with no database constraint (`api_keys.scope` has one). The handlers validate what they write, but `parseRole` reads any other stored string as viewer. A test fixture shows that the handlers' rule does not govern stored values: `newSecurityFixture` creates an owner key through the store, which key creation over HTTP refuses (`parseRole` recognises owner, so that key does not exercise the viewer fallback). Found by both Codex sessions reading the migrations and the tests, not tested. | The MCP endpoint refuses an identity whose stored key role, scope or membership role is not one the application writes; REST and `whoami` keep the fallback. Adding the two constraints is a migration outside this work, and it would need the fixture changed first. Listed for Sam. |
| The container images built by `docker/compose.yml` do not pass the `VERSION` build argument, so they report `dev` in `whoami`. | When a release pipeline exists. Not in the contract follow-ups slice: no version source exists at build time today. |
| The README says a viewer key gives read-only access. A full-scope viewer key can still call routes that are not reads (revoking its own creator's credentials, creating an org). | Agent guide slice: describe the MCP viewer tool set as read-only, and correct the README sentence |
| A whole-list or CVE-only replace with an empty list is valid and clears items; a failed scanner pipeline that outputs nothing looks the same as a clean scan. | Client wrapper slice: a nil list is refused before any request, and only an explicitly supplied empty list is sent. CLI events and watchlists slice: the CLI refuses an empty list without an explicit flag. |
| A Trivy report that lists only vulnerable packages, or packages without purls, checks a subset. The result must carry machine-readable input coverage (entries seen, usable, skipped, submitted, answered, unanswered, and whether the input was a full inventory), not only a stderr summary. | CLI events and watchlists slice |
| Retention deletes events, open ones included, with no feed entry, so a poller that kept an open event never sees it close. | Alert feed contract slice (documented: such a poller reconciles). A server-side marker is not planned. |
| Comments in `internal/store/alert_rule.go` (on `ListAlertEventsParams.Ascending`) and `internal/store/alert_event_feed_test.go` still say a poller sees each fire exactly once. | Alert feed contract slice (reworded in the same pull request) |
| PLAN.md Appendix B's alert-events entry says a feed poller sees each change exactly once. | Design revision slice |
| A CVE rename that collides with an existing event closes the original event instead of moving it. | Agent guide slice (documented in the polling recipe) |
| A comment in `internal/api/check.go` said `decodeJSON` would report the request size limit as malformed JSON, which the shared 413 made false. An item of a soft-deleted watchlist could be deleted through the API. | Both done in the watchlist items slice, at its review: the comment is corrected, and the single-item delete takes the watchlist lock and answers 404 when the watchlist is not live. |
| IDs in list responses are untyped strings in the spec (`AlertEventEntry.id`, `rule_id`, `WatchlistEntry.id`, `WatchlistItemEntry.id`, `watchlist_ids`), while path parameters are `uuid`. | Contract follow-ups slice: add `format: uuid` to those fields (spec only) |
| Many timestamps carry no `date-time` format in the spec (`first_fired_at`, `created_at`, `date_modified`, `date_first_seen`, `date_published`, `ingested_at`, the `since` query parameter), while the check, fix-status and `whoami` schemas do. | Contract follow-ups slice (spec only) |
| `AlertRuleEntry.status`, `AlertRuleEntry.logic` and `DslErrorEntry.severity` are untyped in the spec, though each has a fixed value set. (The alert feed slice already publishes the enum of the `alert-rules?status` query parameter.) | Contract follow-ups slice: publish the three response enums (spec only) |
| Four list responses have schema names that come from the spec registration types (`SpecListAlertEventsOutputBody` and the same for rules, watchlists and items), which become generated type names. | Not planned. Renaming them changes published schema names and the generated TypeScript for no behaviour. |
| `list-alert-events` declares `limit` with maximum 1000, while at most 100 applies with `expand=rule`. | Done in the alert feed slice, whose description says which limit applies when. |

Facts about the MCP SDK (v1.9.1) for the MCP slices, from the 2026-12-14 source read:

- The server is built per request in stateless mode, so set `ServerOptions.SchemaCache`, or every request resolves every tool schema again.
- The `SetCacheable` hook runs with the server's mutex held and must not call back into the server.
- The SDK requires `Accept` to list both `application/json` and `text/event-stream`, and `Content-Type: application/json`, even in JSON response mode.
- v1.9.0 has a regression that rejects integer arguments written as `3.0` after validation; v1.9.1 fixes it. Do not pin v1.9.0.
- A tool can raise Claude Code's 50,000-character file threshold for its own results with `_meta["anthropic/maxResultSizeChars"]` in `tools/list` (ceiling 500,000). Not planned; the budget stays below the default.

Facts about the generated client, from the 2026-12-14 scratch experiment (`oapi-codegen` v2.9.0 against the 143-operation `openapi.json`, 17 operations kept). The generated client slice starts from these and does not repeat the experiment:

- **Generator settings.** `generate: {models: true, client: true}`, `compatibility: {schema-merging-behavior: v2, always-prefix-enum-values: true}`, and `output-options.include-operation-ids` listing the kept operations. Without `always-prefix-enum-values`, 26 constants are emitted with no type prefix (`Full`, `Watch`, `Asc`), and adding an operation later can rename existing constants.
- **One overlay action.** For a nullable enum whose `enum` lists `null`, the generator emits a constant with the value `"<nil>"`, which `Valid()` then accepts. Six enums are affected. An overlay with the single action `target: $..[?@.enum && @.type && @.type[1] == 'null'].enum[?@ == null]`, `remove: true` removes it and changes nothing else. The Go fields stay pointers.
- **Tools module.** `go get -tool github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen@v2.9.0` in `tools/go.mod`, run as `go tool -modfile=<path to tools/go.mod> oapi-codegen -config oapi-codegen.yaml <path to openapi.json>` from the generated package's directory, because the output and overlay paths resolve against the working directory.
- **Base URL.** Spec paths are relative to `/api/v1`, so the client's server URL is `https://host/api/v1`.
- **What links.** The generated file imports only the standard library, `oapi-codegen/runtime` and `runtime/types`. `google/uuid` and `go-jsonmerge` come with the runtime. The client contains no union and no call into `go-jsonmerge`.
- **A nil slice is sent as JSON `null`.** For the two replace lists (`items`, `cve_ids`) the wrapper refuses a nil list before any request and sends only an explicitly supplied list, empty or not: turning nil into `[]` would let a missing input clear a watchlist. For a rule's `watchlist_ids`, where empty is harmless, the wrapper sends `[]`.
- **The wrapper must keep the body of a response that fails to decode.** The generated `...WithResponse` parsers keep `Body` and `HTTPResponse` for any status, except that a JSON body that does not decode into the typed field returns `nil, err` and loses the bytes; they also read the whole body with no bound. The wrapper therefore calls the generated methods that return `*http.Response`, and reads, bounds and decodes the body itself.
- **Problems.** In the experiment no operation declared a per-status error, so each response had one `ApplicationproblemJSONDefault *ErrorModel`. That shape is an experiment result, not a contract: the agent guide slice declares per-status error responses, which changes those accessors. The wrapper decodes a problem from the raw body by content type, for declared and default statuses alike, and reads `Retry-After` from the response header.
- **Null and absent decode alike** (both to nil). The server never uses both forms for one field among these operations, so nothing is lost. `nullable-type: true` would tell them apart at the cost of another module and is not used.
- **Raw DSL conditions** are `any`. Decoding into `any` turns large integers into `float64`. To pass a rule through unchanged, use the `...WithBody` request form with the caller's bytes.
- **The saved-rule dry run's typed method always sends a body** (`{"lookback_days":null}` by default). The `WithBody` form with a nil reader sends none. The server accepts both.
- **No value lists are generated for enums,** only constants and `Valid()`. The MCP tool schemas' value lists are written by hand and checked against the spec in a test.

## 10. Corrections to the design

Statements in `dev/plans/2026-11-13-api-client-cli-and-mcp-server-design.md` that `dev` has overtaken. The design revision slice applies them.

- **Watch scope (sections 7.3, 7.4, 7.9).** Identity is effective role and key scope. The unconditional read-tool set is wrong for a watch key. `POST /api/v1/mcp` needs an entry in the watch allow-list and in the route inventory test.
- **Suspension (sections 5.4, 7.9).** A suspended org's key gets 403 with `urn:cvert:error:org_suspended` on every route including `whoami`. A disabled key creator gets 401.
- **Feed (sections 2, 5.2, 7.7, 10).** Current-state synchronisation, not one entry per change; the facts of section 4 above.
- **Scoped replace (sections 5.2, 12 item 11).** The distinct `cve-items` operation.
- **Check (sections 5.4, 6, 7.4, 7.7).** Priority tiers, `epss_threshold` and `exploit_data` are implemented, not proposed. The candidate limit counts bytes as well as rows. An embedded CPE version is accepted.
- **Search (sections 5.2, 7.4).** `kev_ransomware_use` and `kev_added_since` filters exist. `GET /cves/{cve_id}/fix-status` exists and gets a command and a tool.
- **Dry-run (sections 5.2, 7.4).** Look-back and unsaved rules are served and get parameters.
- **Result budget (section 7.7).** The continuation and minimum-result rules of section 4 above; the budget is in characters.
- **Links (section 7.7).** `FRONTEND_URL`, when absolute, is the web base, ahead of `EXTERNAL_URL`.
- **SDK (sections 4.1, 7.3, 9.3).** v1.9.1; no memoised `getServer`; request cancellation propagation is set explicitly and tested.
- **Generator (section 4.2).** v2.9.0; the generator's module list changed, and the spec holds more operations than the 140 measured then (143 at `36c52358`, before the contract slices).
- **Dependencies (section 4.1).** `segmentio/asm` is not active.
- **Events extension (section 7.4).** Merged as final; not in the Go SDK.
- **Text (section 12 item 14), defaults (item 17), accounting (item 18).** As decided in section 3 above.
- **Rate accounting test (section 9.3).** `tools/list` spends an org token, so it does not succeed against a spent bucket.
- **Delivery (section 13).** Replaced by section 5 above.

One statement in PLAN.md §9 is also overtaken: "Listing a CVE again with no material change does not alert again." The match upsert reopens a resolved event at the same rule, CVE and material hash (`RecordAlertEvent`, `internal/store/queries/alert_rules.sql`), and a reopened event is delivered when it is an unsuppressed fire in normal evaluation. A reopen recorded by a rule's activation scan, or in a suspended org, stays silent, as PLAN.md's activation and suspension rules say. The design revision slice corrects the sentence after confirming the behaviour with the evaluator's tests (`internal/alert/reopen_event_test.go`).
