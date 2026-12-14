# Agent access: decisions and delivery plan

Date: 2026-12-14. Author: Claude, for Sam, with an independent assessment by Codex (`gpt-6.3-astra`). Status: in execution.

This document settles the open decisions of the API client CLI and MCP server design (`dev/plans/2026-11-13-api-client-cli-and-mcp-server-design.md`, sections 12 "Decisions for Sam" and 13 "Delivery") and replaces that design's three-pull-request delivery with smaller slices. The design stays the reference for everything this document does not change. Section 9 lists the statements in the design that the code on `dev` has overtaken; where the two documents differ, this one is right.

Sam delegated the decisions on 2026-12-14: "You own the assessment, any planning for next tasks, and execution." Three dependency sign-offs and one requirements check stay with Sam (section 8).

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
7. **Watchlists and version checks answer different questions.** A package item has no version; it matches advisories that name the package. Adding a package or CPE item does not evaluate the CVEs already in the corpus until each next changes, and removing one does not resolve its past matches. That is intended (PLAN.md §9, "This applies to CVE items only": adding a package would otherwise alert on its whole history), but the served spec states only the CVE case, so a scanner author would not know.
8. **Input alternatives live in prose.** Check items, watchlist items and DSL conditions each have mutually exclusive forms the schemas do not express.
9. **Errors lose the information an agent needs to recover.** Several distinct outcomes shared a status with no problem type: check time limit against check busy, a duplicate item against other conflicts, a refused cursor against other bad requests. The org rate limit answered `Retry-After: 60` for a bucket that refills in about a second.
10. **Limits are learned by hitting them.**

The check endpoint's own documentation of statuses, reasons and completeness is the strongest part of the API and is kept as it is.

## 3. Decisions

Item numbers are those of the design's section 12.

| Item | Decision | Note |
|---|---|---|
| 1. Requirements coverage | Stays with Sam (section 8) | The requirements are private. The public goal in the README is covered. |
| 2. Binary | A separate `cvert` binary, also copied into the container image | As recommended. |
| 3. Client code | Generated with `oapi-codegen`, filtered to the operations used, under a hand-written wrapper; the generator in its own `tools/go.mod` | As recommended. Generation is tried from the OpenAPI 3.1 document first; the 3.0 document is committed only if 3.1 generation fails on nullable enums, optional bodies, raw DSL conditions or absent scores. |
| 4. MCP SDK | `github.com/modelcontextprotocol/go-sdk`, the official SDK | As recommended, at the current release (section 7). |
| 5. Streamable HTTP | Primary transport | Decided by Sam on 2026-11-13. |
| 6. Tool set and write switch | Write tools named one by one. The tool list depends on the caller's effective role and key scope. `get_fix_status` is added. | Changed: scope joins role, because a watch key cannot call the rule routes. |
| 7. Exit codes | 0 for an empty list, 3 for a single-resource 404, 10 for `valid: false`, 11 for `--fail-on <tier>`; operational failures take precedence over 11 | As recommended, plus the priority-tier exit the design proposed in its section 5.4. |
| 8. Transport security | `CVERT_CA_FILE`; no plain HTTP beyond loopback | As recommended. |
| 9. Org setting | None; the org comes from `whoami` | As recommended. |
| 10. Audit of item writes | Added | As recommended. |
| 11. Scanner-fed watchlists | A distinct operation, `PUT /orgs/{org_id}/watchlists/{id}/cve-items`. A duplicate single add answers 409 with problem type `urn:cvert:error:watchlist_item_exists`, and clients read only that type as "already present". | Changed from a query parameter: see finding 1. The CLI refuses an empty CVE list unless told the scan really found nothing. |
| 12. DSL reference | Decided when the rule tools are built; first option is a generated, store-free catalog from `ExportFieldDescriptions()` | Deferred: the first MCP delivery has no rule tools. |
| 13. Pacing | Long org-scoped runs are paced from `whoami`'s rate, counted on requests actually sent | As recommended, simplified. |
| 14. Text given to agents | Full cleaning on free-text descriptions. Identifiers and version strings are returned unaltered when representable and flagged when altered. References stay structured. `Sanitize` moves to a store-free package. | Changed: no blanket 512-character cap on identifiers an agent passes back. |
| 15. PLAN.md | A short normative section is added | As recommended. |
| 16. OAuth profile | Deferred; static `cvo_` keys | As recommended. |
| 17. Endpoint default | Ships disabled (`MCP_ENABLED=false`); switched on by default in the pull request that passes the real-host checks with Claude Code and Codex | Changed: off only until the checks pass. |
| 18. Rate accounting | Inner API requests are charged as today. An MCP request whose method is not `tools/call` spends one token of the caller's org bucket. | Changed: discovery loops are metered without charging a tool call twice. The `/cves` routes are outside the org limiter on REST, so the tools that call only them (`search_advisories`, `get_advisory`, `get_fix_status`) spend no token either; that parity is kept and documented. |

Order of delivery: REST contract fixes, then the generated client, then read-only MCP over HTTP, then the CLI. The design built the whole CLI first; agents need none of it to use the HTTP endpoint.

The design's acceptance criterion (its section 11, second bullet) is narrowed: an agent with a viewer or watch key answers "which advisories affect component X at version V, and what is each one's candidate fix" in one `check_components` call, and reads an advisory's ranges, including `last_affected`, in a second.

**Targeted advisory answer (decided: built right after the first MCP delivery).** `POST /check` gains an optional request-level `target_id`, an advisory or CVE ID that applies to every item. Each result then carries `target: {id, records: [{advisory_id, disposition, ...}]}`, with one record per stored advisory record whose ID is the target or whose CVE IDs include it, and `disposition` one of `affected`, `not_affected`, `cannot_evaluate`, `retracted`. An empty `records` means no matching record among that item's candidate rows; it says nothing about whether the advisory exists or the component is safe. The existing evaluator produces every disposition (it already computes the not-affected and retracted outcomes and discards them before listing), so the change reads no extra rows and runs no extra query. This restores the "is X at V affected by CVE Y" question without a second version comparator in any client.

## 4. Rules every client slice follows

- **Continuation.** A cursor a tool returns never points past an entry the caller did not receive. A tool that cannot fit a page asks the server again for a smaller one and returns that page's cursor.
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
| Agent guide | `docs/agents.md`, served at `/api/v1/agents.md` and linked from the OpenAPI description: keys and `whoami`, the viewer and watch capability matrix, check examples and the verdict table, the polling recipe, safe watchlist upkeep, errors and recovery | The four slices above |
| Design fold | The corrections of section 9 applied to the design; the PLAN.md section | — |
| Generated client | `tools/go.mod`, the filtered generated client, the regeneration check | The contract slices; Sam's sign-off on `go-jsonmerge` |
| Client wrapper | `internal/apiclient`: transport, structured problem errors, retries, check batching | Generated client |
| MCP over HTTP, read-only | `internal/mcpserver` and `internal/api/mcp.go` with `whoami`, `search_advisories`, `get_advisory`, `check_components`, `get_fix_status`; scope-aware tool list; the watch allow-list entry; disabled by default | Client wrapper; Sam's sign-off on the SDK's two stale modules |
| Targeted advisory answer | `target_id` on `POST /check` and the `target` block in each result (section 3); then the same parameter on `check_components` | MCP over HTTP |
| MCP events and watchlist reads | `list_alert_events`, `list_watchlists`, `list_watchlist_items` | MCP over HTTP |
| CLI foundation | `cmd/cvert`: configuration, exit codes, `whoami`, `cves`, `check` with purl and JSON input; the image and CI build | Client wrapper |
| CLI events and watchlists | `events list`, `watchlists` commands including `--cves` replace through the CVE-only operation; Trivy input | CLI foundation; watchlist items slice |
| Rule tools and commands | The DSL catalog decision; `list_rules`, `validate_rule`, `dry_run_rule` with look-back and unsaved rules | MCP over HTTP; CLI foundation |
| MCP write tools | `add_watchlist_item`, `remove_watchlist_item`, named per deployment | MCP events and watchlist reads |
| Real-host checks and default on | Claude Code and Codex against a running server; `MCP_ENABLED` default becomes true | MCP over HTTP |
| stdio | `cvert mcp` | CLI foundation; MCP over HTTP |

Slices with no dependency between them are built in parallel in separate worktrees. `openapi.json` and `web/src/lib/api/schema.d.ts` are generated, so the second of two spec-changing pull requests to land merges `dev` and regenerates them.

## 6. Verification

Pull requests into `dev` run no CI: `.github/workflows/ci.yml` triggers on `main` only. Sam's rule for this work is the smallest test run that covers the change, never the full suite, because many agents share the machine and its Docker engine. This is an exception, for this work, to CLAUDE.md's rule that the full suite runs before any merge to `dev`. Each slice therefore runs, by name, the tests it adds or changes, and once, in one invocation, the five guards a spec or route change can break, none of which starts a database container: `TestOpenAPISpec` (drift against `openapi.json`), `TestOpenAPISpec_MatchesRoutes`, `TestOpenAPISecurity_TableCoversEveryOperation`, `TestKeyScopeRouteInventory` and `TestResponseEncoding`. A slice that adds a route also runs `TestOpenAPISecurity_MatchesEnforcement`, which needs the database and proves the declared minimum role is the enforced one. `GENERATE_OPENAPI` must be unset for the drift test: any non-empty value, `0` included, makes it rewrite the file. Each completion report ends with `Full suite: not run since <sha>`. The full suite runs when `dev` goes to `main`.

The first cold reader of each pull request is Codex, told that the author ran a minimal set of tests, so callers and tests elsewhere that depend on changed behaviour are its first concern.

## 7. Dependencies, checked 2026-12-14

| Module | Version | Status |
|---|---|---|
| `github.com/modelcontextprotocol/go-sdk` | v1.9.1 | Use. Fixes advisory GHSA-gmc3-mcxv-gqgv (client-side redirects, below v1.9.0) and a v1.9.0 regression in integer tool arguments. Stateless mode builds the server once per request, so the design's memoised `getServer` is not needed. `ServerOptions.SetCacheable` sets `cacheScope` on `tools/list`. |
| `github.com/oapi-codegen/oapi-codegen/v2` (build tool) | v2.9.0 | Use. v2.8.2, the design's pin, links a `kin-openapi` version with a known vulnerability (GO-2026-6789). v2.9.0 drops the archived `gopkg.in/yaml.v3`. Pin `schema-merging-behavior: v2`. |
| `github.com/oapi-codegen/runtime` | v1.10.0 | Use. Query strings now encode a space as `%20`. |
| `github.com/yosida95/uritemplate/v3` | v3.0.2 | Needs Sam's sign-off: no commit since 2022-04; linked by the SDK, unreachable while no resource template is registered. |
| `github.com/segmentio/asm` | v1.1.3 | Needs Sam's sign-off: no commit since 2023-11, and it is on the SDK's JSON parsing path, so authenticated MCP request bodies reach it. The design called it active; it is not. |
| `github.com/apapsch/go-jsonmerge/v2` | v2.0.0 | Needs Sam's sign-off: last push 2021-11; imported by the generated client's runtime, never called by the filtered client. |

MCP protocol 2026-07-28 is still the current revision; the next is planned for 2027-03-30. The Events extension (SEP-3415) merged as final on 2026-11-19, and the Go SDK does not implement it yet, so `list_alert_events` stays an ordinary tool.

Agent host facts for the MCP slices: Codex's default tool timeout is 300 seconds in its source (its documentation says 60), so the design's 50-second deadline holds under either. Claude Code saves a text result longer than 50,000 characters to a file whatever its token count, so the result budget is set in characters and below that. Whether either host sends an `Origin` header is not established and is checked against a running server before the endpoint is on by default.

## 8. Open

- **Sam: the three stale modules of section 7.** The generated-client and MCP slices wait on them.
- **Sam: requirements coverage** (design section 12 item 1).
- **Real-host checks:** request headers and time limits of Claude Code and Codex against a running endpoint.
- **A first poll that matches nothing returns no cursor.** Feed positions of events that existed before the feed are negative, so no fixed "start" cursor exists. Clients poll again without `after`. A server-side start-of-feed cursor would remove the special case; not planned.

## 9. Corrections to the design

Statements in `dev/plans/2026-11-13-api-client-cli-and-mcp-server-design.md` that `dev` has overtaken. The design fold slice applies them.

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
- **Generator (section 4.2).** v2.9.0; the spec holds 170 operations; the generator's module list changed.
- **Dependencies (section 4.1).** `segmentio/asm` is not active.
- **Events extension (section 7.4).** Merged as final; not in the Go SDK.
- **Text (section 12 item 14), defaults (item 17), accounting (item 18).** As decided in section 3 above.
- **Rate accounting test (section 9.3).** `tools/list` spends an org token, so it does not succeed against a spent bucket.
- **Delivery (section 13).** Replaced by section 5 above.

One statement in PLAN.md §9 is also overtaken: "Listing a CVE again with no material change does not alert again." The match upsert reopens a resolved event at the same rule, CVE and material hash (`RecordAlertEvent`, `internal/store/queries/alert_rules.sql`), and a reopened event fans out. The design fold slice corrects it after confirming the behaviour with the evaluator's tests.
