# Design: an API client CLI and an MCP server (CLI-1, MCP-1)

Date: 2026-11-13, revised 2026-12-14. Author: Claude, for Sam. Status: decided, in delivery. Section 12 records the decisions and section 13 points at the delivery order.

**Revised on 2026-12-14** to agree with `dev/plans/2026-12-14-agent-access-decisions-and-delivery-plan.md` (the agent access decisions and delivery plan: its section 3 decides each item of section 12 below, its section 4 sets the rules every client follows, its section 5 orders the delivery slices, and its section 10 lists the statements of this design that landed work had overtaken, all of which this revision applies). That plan remains the authority for decisions and delivery order; this design holds the detail of commands, tools, schemas, limits and tests. Behaviour that the plan's REST contract slices add (problem types, the CVE-only replace route, the computed `Retry-After`, the server version in `whoami`, `last_affected` on advisory detail) is described here as the contract, whether or not its pull request has landed yet.

Review ledger: `dev/plans/reviews/2026-11-13-api-client-cli-and-mcp-server-design.ledger.md`.

## 1. Goal and scope

Two clients of the CVErt Ops HTTP API, for machines that hold an API key and no browser session:

- **CLI-1, a command-line client** for scripts on a timer: look up CVEs, check component versions, poll alert events, inspect and test alert rules, and maintain watchlist items. Scripts read its JSON output with `jq`. The requirement asks for JSON by default with a table option, for `check` input as purls or a Trivy JSON report, and for exit codes that tell no results, authentication failure, rate limiting and server errors apart.
- **MCP-1, an MCP server** for AI agents that patch software: most of the same reads as tools, with narrow input schemas and compact results. The requirement asks for a stdio server, with streamable HTTP optional; Sam reversed the priority. The primary transport is streamable HTTP, served by `cvert-ops serve` at `/api/v1/mcp` with the caller's API key on every request (section 7.2). stdio is the second transport, for the requirement's locally run server and for agent hosts that cannot send an HTTP header (section 7.9).

The MCP protocol revision targeted is 2026-07-28, read from the specification at modelcontextprotocol.io on 2026-11-13; on 2026-12-14 it was still the current revision, with the next planned for 2027-03-30. It removed sessions and the `initialize` handshake: every request is an independent POST that carries its protocol version and client capabilities in `_meta`. That makes the HTTP endpoint an ordinary authenticated, stateless request handler, which is why it can be the primary transport.

The requirements come from the private homelab integration requirements (section 7.7, as amended by its section 9 decisions). Those decisions dropped inventory and findings, so this design has no `inventory push`, `findings list` or `findings set-state` command and no `list_findings` or `set_finding_state` tool. The requirement's `annotate` tool needs triage notes on alert events (requirement INV-4), which are not built, so it is out of scope too.

Requirement IDs in this document (CLI-1, MCP-1, AUTH-3 and the like) are the private requirements' labels. Several collide with entries in `dev/implementation-pitfalls.md` that mean something else, so the document writes "requirement AUTH-3" for a requirement and "implementation pitfall NOTIFY-20" for a pitfall.

**Not in scope:** MCP resources and prompts (requirement MCP-2), the MCP authorization profile based on OAuth 2.1 (section 7.10), rule creation or editing from either client, key rotation (requirement AUTH-6), private advisories (requirement INV-3), a non-interactive bootstrap command (requirement OPS-2), and the MCP Events extension (tracked in section 7.4).

**Key scopes.** An API key has a role and a scope (`dev/plans/2026-12-10-scoped-api-keys-plan.md`, scoped API keys). A `full` key may call every route its role allows. A `watch` key is a member key limited to the routes in the watch allow-list (`watchScopeRoutes` in `internal/api/key_scope.go`): `whoami`, the `/cves` reads, watchlist reads and item upkeep, the alert-event list and the version check. It cannot list, validate or dry-run rules. Both clients therefore treat a caller's identity as its effective role and its key scope together (sections 7.3 and 7.4). A viewer key is offered only read tools, which is how an agent is made read-only through MCP; on REST a full-scope viewer key can still call a few routes that are not reads, such as revoking its creator's credentials.

**Depends on other work.** Three API changes from a parallel session, all on `dev`: `GET /api/v1/whoami` (requirement AUTH-5, pull request 232), `expand=cve,rule` on alert events (requirement FEED-2, pull request 233), and the ascending alert-event feed with an `after` cursor (requirement FEED-1, pull request 234). Section 10 records what this design uses from each. The four REST contract slices of the plan's section 5 (search and check, alert feed, watchlist items, rate limit and identity) come before any client code.

**Evidence.** Code was read at `origin/dev` commit `5598af6` and, for `whoami` and `expand`, at `7d3571c`. The MCP SDK was built and scanned from a scratch module, and a client was generated from the served spec, both on 2026-11-13 (section 4). Repository status for every candidate dependency was read from the GitHub API and web searches on 2026-11-13. The revision of 2026-12-14 rests on code at `dev` commit `36c52358`, the SDK source at v1.9.1, and a client generated with `oapi-codegen` v2.9.0 in a scratch experiment (the plan's section 9, "Facts about the MCP SDK" and "Facts about the generated client").

## 2. Findings that shaped the design

| Finding | Evidence | Consequence |
|---|---|---|
| The server binary cannot be installed with `go install`. `web/embed.go` embeds `all:dist`, and `web/dist` is git-ignored, so a build from the module proxy fails with "no matching files found". | `web/embed.go`, `web/.gitignore`; CLAUDE.md records the same failure in fresh worktrees. | A client inside `cvert-ops` can only be had by building the frontend first or pulling the container image (section 3). |
| The container image is distroless and its entrypoint is `/cvert-ops`. | `docker/Dockerfile` | A second binary can be copied into the same image at no cost to the server. |
| MCP 2026-07-28 is stateless: no sessions, no `initialize`, `server/discover` for version selection; each message is its own POST answered by one JSON object or a request-scoped SSE stream; closing the stream cancels the request; `MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name` headers must match the body; a server must answer 403 to a request whose `Origin` header is present and invalid. | Specification 2026-07-28: changelog, Streamable HTTP. | The endpoint needs no session store and fits behind the existing middleware chain (section 7.2). |
| MCP authorization is optional. An HTTP server that supports it SHOULD follow the OAuth 2.1 profile, which then requires Protected Resource Metadata. A server MUST NOT accept or pass on tokens not issued for it. A stdio server SHOULD take credentials from its environment. `tools/list` must not vary per connection, MAY vary by the request's authorization, and SHOULD be in a deterministic order. | Specification 2026-07-28: Authorization, Security Best Practices, Tools. | Static `cvo_` keys are allowed but do not follow the OAuth profile (section 7.10). The tool list can depend on the key's role (section 7.4). |
| `go-sdk` negotiates 2026-07-28 as its newest version and older ones back to 2024-11-05. It has a stateless mode, a localhost DNS-rebinding check (on by default), a request body limit, and in stateless mode builds a server for each request from `getServer(*http.Request)`. v1.9.1 is the release to use: v1.9.0 fixed a client-side redirect advisory and broke integer tool arguments, which v1.9.1 fixed. | Module source, read at v1.8.0 on 2026-11-13 and at v1.9.1 on 2026-12-14: `mcp/streamable.go` (`StreamableHTTPOptions`, `NewStreamableHTTPHandler`); the plan's section 9, "Facts about the MCP SDK". | Each request gets a server bound to that request's credential, built once for that request (section 7.3). |
| A key's scope limits what it can call. A watch-scoped key gets 403 with problem type `urn:cvert:error:key_scope` on any route outside the watch allow-list, which holds no rule route and, until the MCP slice adds it, not `/api/v1/mcp`. A key of a suspended org gets 403 with `urn:cvert:error:org_suspended` on every route, `whoami` included, before any scope check. A key whose creator is disabled gets 401. | `internal/api/key_scope.go` (`watchScopeRoutes`), `internal/api/contract.go` (`writeOrgSuspended`), the API key security scheme in `internal/api/openapi_security.go`. | The tool list depends on role and scope (section 7.4); the MCP route needs an allow-list entry and a row in the route inventory test (section 7.2); both clients report suspension as its own error (sections 5.4 and 7.9). |
| The version check takes at most 500 items, under the global 1 MiB body limit. Each item is a purl, an OSV ecosystem, name and version, or a CPE with a version given separately or embedded in the CPE. One check runs at a time on the whole server; a second request gets 503 with `Retry-After: 1` and problem type `urn:cvert:error:check_busy`. A request that reads too many candidate rows or bytes gets 422 with problem type `urn:cvert:error:candidate_limit_exceeded`. A check that runs past 30 seconds, or a statement timeout, gets 503 without `Retry-After` and with problem type `urn:cvert:error:check_time_limit`. Each affected advisory and item carries a priority tier, the request takes an optional `epss_threshold`, and the response reports `exploit_data` (PLAN.md §16, "Version check priority tiers"). | `internal/api/check.go` (`maxCheckItems`, `maxConcurrentChecks = 1`, `checkTimeout`, `writeCheckFailure`); the plan's section 5, search and check contract slice. | Batching must be sequential, must split on 422, and splits only on the time-limit type (section 6). A free slot is taken without a queue, so one org's long run of checks can make another org's checks wait. This design leaves the slot as it is. |
| Org routes share one token bucket per org: 60 requests a minute on the free tier, with a burst of 10. A refused request gets 429 with problem type `urn:cvert:error:rate_limited` and a `Retry-After` computed from the bucket's refill (about one second on the free tier). `/cves` routes are authenticated but not under the org limiter; `/whoami` is under it. | `internal/api/middleware_tier.go`, `internal/api/cves.go` `registerCVERoutes`, `internal/api/whoami.go`; the plan's section 5, rate limit and identity slice. | Every client request counts against a budget shared with the web UI and other keys. The clients never send requests in parallel, they retry 429 only within a time budget, and the CLI paces long runs (section 5.5). |
| Alert events list newest first by default, or in feed order with `order=asc&after=` (requirement FEED-1, pull requests 234 and 237). The feed is current-state synchronisation: each event is one row, and every change to it (first fire, reopen, resolve, move to a new CVE ID) moves that row to a new feed position, so a poller receives each event's current state, not a history of its transitions. An event opened, resolved and reopened between two polls arrives as one open entry. `last_match_state` accepts only `true` and `false`. A poll without `after` that matches nothing returns no cursor. In both orders `limit` is at most 1,000, and 100 with `expand=rule`. | `internal/api/alert_events.go`; the plan's section 5, alert feed contract slice, and its section 8 on the missing start cursor. | `events list` and `list_alert_events` poll in feed order and upsert by event `id`, so a poller sees alerts close as well as fire; `--newest` lists newest first for a person browsing (sections 5.2 and 10). |
| Dry-run takes a saved rule's ID (`POST /orgs/{org_id}/alert-rules/{id}/dry-run`) or an unsaved rule's body `{logic, conditions, watchlist_ids}` (`POST /orgs/{org_id}/alert-rules/dry-run`); both need viewer or above. Both take an optional `lookback_days` (1 to 365) and then return a `lookback` block; the whole-corpus result lists at most 10 sample CVE IDs. At most 2 dry-runs, of saved and unsaved rules together, run at once on the whole server; a request beyond that gets 503 with `Retry-After: 1` and problem type `urn:cvert:error:dry_run_busy`. A dry-run statement that runs past 10 seconds gets 503 with problem type `urn:cvert:error:dry_run_time_limit`. A watch-scoped key gets 403: neither route is on its allow-list. `validate` returns 200 with `valid: false` for an invalid rule; it checks structure and counts watchlist IDs, and does not check that the watchlists exist and belong to the org, which the unsaved dry-run does. | `internal/api/alert_rules.go` (`dryRunHandler`, `dryRunUnsavedRuleHandler`, `maxConcurrentDryRuns = 2`, `writeDryRunSlotsBusy`, `writeDryRunFailure`, `validateAlertRuleHandler`), `internal/alert/dryrun_tx.go` (`dryRunStatementTimeoutMS`), `internal/alert/lookback.go` (`dryRunSampleLimit`), `internal/api/key_scope.go` (`watchScopeRoutes`). | `rules dry-run` and `dry_run_rule` take a saved rule's ID or an unsaved rule, and a look-back (sections 5.2 and 7.4). Section 5.5 retries a busy slot only for `/check`, so either dry-run 503 is reported at once (exit 7). `rules validate` maps `valid: false` to exit 10 (section 5.4). |
| Watchlist items are added one per `POST`, removed by item ID, replaced as a whole list (`PUT .../items`, at most 10,000 items), or have only their CVE items replaced (`PUT /orgs/{org_id}/watchlists/{id}/cve-items`, member or above, on the watch allow-list, CVE IDs only, package and CPE rows left untouched). A single add of an item already present answers 409 with problem type `urn:cvert:error:watchlist_item_exists`. Item add and remove write audit rows. An oversized body answers 413. | `internal/api/server.go` routes, `internal/api/watchlists.go`; the plan's section 5, watchlist items slice. | `items add` sends one request per item; `items replace --cves` uses the CVE-only route, the path for a list taken from a scanner. A 10,000-item list of long package names can exceed the 1 MiB body limit; the CLI checks the encoded size before sending. |
| The web UI has pages for `/cves/:cveId` and `/watchlists/:id`, and none for alert rules or events. | `web/src/router/index.ts` | Results link CVEs and watchlists to the UI. Rules and events carry stable IDs and no link (section 7.7). |
| The DSL package imports `internal/store/generated` directly, in `accessor.go` only. The field catalog (`FieldDescription`, `ExportFieldDescriptions()` in `field.go`) imports only `internal/ecosystem`, and `internal/ai/schema.go` already uses it. | `internal/alert/dsl/*.go` imports | The MCP package cannot import the DSL package without linking store code. How the rule tools get a DSL reference is decided when they are built; the first option is a generated, store-free catalog from `ExportFieldDescriptions()` (section 7.6, section 12 item 12). |
| The `/cves` filters `cvss_min`, `cvss_max`, `epss_min` and `epss_max` were read from the raw query string and missing from the served spec. Search also has `kev_ransomware_use` and `kev_added_since` filters. `package_name` without `ecosystem` applied no filter, and a date-only `date_to` excluded that day. `GET /cves/{cve_id}/fix-status` answers per distribution release whether a fix shipped (PLAN.md §9.4). | `internal/api/cves.go`; the plan's section 5, search and check contract slice. | The search and check contract slice declares the four score filters in the spec, refuses `package_name` without `ecosystem`, and makes a date-only `date_to` cover the whole day. The CLI and the search tool expose the KEV filters, and fix status gets a command and a tool (sections 5.2 and 7.4). |
| The check endpoint's time-limit 503 was written with the generic problem writer: status text as title, no problem type, and its busy 503 had none either. Only the candidate-limit 422 had a type. | `internal/api/check.go` `writeCheckFailure`; `internal/api/contract.go` `writeProblem`. | A proxy's 503 with a problem body would look the same. The search and check contract slice gives the time-limit 503 the type `urn:cvert:error:check_time_limit` and the busy 503 the type `urn:cvert:error:check_busy`, and the clients key on those types (sections 5.5 and 6.2). |
| Creating and deleting a single watchlist item wrote no audit row, while watchlist create, update, delete and whole-list replace did. | `internal/api/watchlists.go` | Decided: the watchlist items slice adds audit rows for single item add and remove (section 12 item 10), so item writes through either client are audited under the key. |
| A client generated by `oapi-codegen` v2.8.2 from the served 3.0 document, limited to the 14 operations the clients call, was 4,293 lines, built and vetted clean, and kept the raw response body beside the typed one. On 2026-12-14, `oapi-codegen` v2.9.0 generated the 17 client operations from the OpenAPI 3.1 `openapi.json` with no warnings, and the result passed nine `httptest` tests of nullable fields, arrays, query parameters, raw DSL bodies, dates, problem responses and enums. | Measured 2026-11-13 and 2026-12-14 (section 4.2; the plan's section 3 item 3 and its section 9, "Facts about the generated client"). | Decided: the generated client (section 4.2). |

## 3. Decision: a separate `cvert` binary

**Decided (section 12 item 2): a new command `cmd/cvert`, built as the binary `cvert`, holding the CLI and the stdio MCP server (`cvert mcp`). The container image carries it too, at `/cvert`.** The HTTP MCP endpoint is part of `cvert-ops serve` (section 7.2); an agent host that uses it needs no binary at all.

| | Separate `cvert` binary | `cvert-ops client ...` and `cvert-ops mcp` |
|---|---|---|
| Install on a script host or workstation | `go install github.com/scarson/cvert-ops/cmd/cvert@<commit or branch>` is expected to work (checked below; the plan's first task proves it), because `cmd/cvert` does not import `web` (enforced, section 8.2). | Fails from the module proxy (section 2). Needs a source checkout with Node and `npm run build`, or the container image. |
| What is linked | The generated API client and its wrapper, cobra, the MCP SDK. | Everything the server links: pgx, feed adapters, the SPA, huma. |
| Attack surface on a script or agent host | No database code and no server configuration in the binary. | The whole server, idle. |
| Container image | Both binaries in one image; `docker run --entrypoint /cvert ...` runs the client. | One binary; `docker run ... client ...`. |
| Cost | A second build target in CI and the Dockerfile. | None beyond the commands. |

The server reads its configuration only inside `serve`, `worker` and the other server commands, so a subcommand would not trip over missing database settings. That is not a reason either way. The deciding facts are `go install` and the size of what a script host has to run.

What has been checked about `go install` (2026-11-13): the repository is public, `go.mod` has no `replace` directive, and the module proxy resolves the lower-case module path `github.com/scarson/cvert-ops` (`go list -m -json github.com/scarson/cvert-ops@latest` returns a pseudo-version). The repository has no release tags, so an install names a commit or a branch until releases exist. An end-to-end `go install github.com/scarson/cvert-ops/cmd/cvert@<branch>` from a clean module cache is the plan's first task; if it fails, the fallback is the container image, which carries `/cvert` either way.

Prebuilt release binaries would remove the Go toolchain from script hosts and would make the server binary installable without Node too. No release pipeline exists, and building one is not part of this work; if one is built later, it ships `cvert` beside the server.

## 4. Dependencies

### 4.1 MCP SDK

**Decided (section 12 item 4): `github.com/modelcontextprotocol/go-sdk` v1.9.1**, the official SDK. Do not pin v1.9.0, which rejects integer arguments written as `3.0` after validation. Sam accepted its two stale transitive modules (`yosida95/uritemplate`, `segmentio/asm`, below) on 2026-12-14; the plan's section 7 (dependencies checked 2026-12-14, with the reason each was accepted) is the record.

The checks below were made on 2026-11-13 against v1.8.0; the rows the 2026-12-14 check changed are updated.

| Check | Result | Notes |
|---|---|---|
| Repository status | OK | Not archived. Official SDK of the MCP project, maintained with Google. |
| Last commit | OK | 2026-11-10 at the first check. |
| Last release | OK | v1.9.1 on 2026-12-14. |
| Open issues | OK | 80 open on 2026-11-13; active triage. |
| Known vulnerabilities | OK for v1.9.1 | Four high-severity advisories in 2026 fixed by v1.4.1: case-insensitive JSON field matching (GHSA-wvj2-96wp-fq3f, fixed 1.3.1), mishandled NUL characters in JSON (GHSA-q382-vc8q-7jhj, fixed 1.4.1), cross-site tool execution on HTTP servers without authorization (GHSA-89xv-2j6f-qhc8, fixed 1.4.1) and DNS rebinding protection off by default on localhost HTTP servers (GHSA-xw59-hvm2-8pj6, fixed 1.4.0). The last two concern the HTTP transport this design makes primary; section 7.2 states how the endpoint stands without relying on either fix. Client-side redirects (GHSA-gmc3-mcxv-gqgv) are fixed in v1.9.0. |
| Protocol support | OK | Negotiates 2026-07-28 as its newest revision. |
| Canonical location | OK | `github.com/modelcontextprotocol/go-sdk`. |
| License | OK | Apache-2.0 for new contributions, MIT for older ones not yet relicensed. Both compatible. |
| Transitive modules | Accepted by Sam on 2026-12-14 | Linked by a stdio server (measured with `go list -deps` on v1.8.0): `google/jsonschema-go` v0.4.3 (MIT, released 2026-04), `segmentio/encoding` v0.5.4 (MIT, maintained), `segmentio/asm` v1.1.3 (MIT-0, **no commit since 2023-11**, and on the SDK's JSON parsing path, so authenticated MCP request bodies reach it after the 1 MiB body limit), `yosida95/uritemplate/v3` v3.0.2 (BSD-3-Clause, **last commit and release 2022-04**), and `golang.org/x/oauth2`, `x/time`, `x/sync`, which `go.mod` already requires. The HTTP handler is in the same `mcp` package, so the list is the same for the server. |
| Go module status | OK | On pkg.go.dev; minor releases about monthly. |

Measured from a scratch stdio server with one tool on v1.8.0: it builds, and the binary is 11.5 MB (Windows amd64, default flags). `govulncheck` finds no reachable vulnerability in the SDK or its modules; it reports one in `golang.org/x/sys` v0.41.0, which this repository's `go.mod` already overrides with v0.49.0.

`uritemplate` and `asm` fail the age rule of the `dependency-check` skill (no commit in 24 months). `uritemplate` is linked because the SDK supports resource templates. `mcp-go`, the other SDK considered below, depends on it too, so neither avoids it. This design registers no resource or resource template (MCP-2 is out of scope), so no input reaches it. Sam's acceptance covers both as transitive modules of the SDK; a change that registers a resource template makes `uritemplate` reachable and needs the question asked again.

The SDK facts the MCP slices build on are listed in the plan's section 9, "Facts about the MCP SDK" (per-request servers and `ServerOptions.SchemaCache`, the `SetCacheable` hook, the `Accept` and `Content-Type` requirements, the integer regression, the per-tool result size key). Sections 7.2 and 7.3 apply them.

Alternatives considered:

- `github.com/mark3labs/mcp-go` v1.5.0 (MIT, active, released 2026-10-30; it also documents 2026-07-28). One high advisory in 2026, in its OAuth client (GHSA-xf6j-693p-wqxx, fixed 1.2.1). Its `go.mod` adds `spf13/cast` and `santhosh-tekuri/jsonschema`, and it also depends on `uritemplate`. It has fewer advisories, but it parses JSON with its own code, which this review did not examine, while the official SDK's two 2026 parsing advisories are fixed in the versions this design would use. For a server this project would maintain for years, the official SDK's backing by the protocol's maintainers decides it.
- Writing the JSON-RPC and MCP layer by hand. Rejected: protocol version negotiation across two eras, header validation, cancellation and schema generation are a lot of code to own, and the official SDK's own 2026 advisories (JSON field case, NUL handling) show where a hand-written parser goes wrong.

### 4.2 API client: generated, with a thin wrapper

**Decided (section 12 item 3): generate the client with `oapi-codegen` v2.9.0 from the committed OpenAPI 3.1 document, `openapi.json`, limited to the operations the clients call, and wrap it in a small hand-written package for retries, batching, pacing and exit codes. The runtime is `oapi-codegen/runtime` v1.10.0. No 3.0 document is committed.** A hand-written client was the earlier recommendation; Sam asked for very strong justification of its benefits over a generated one. Measuring the generated option removed each benefit claimed for hand-writing.

v2.8.2, the version first measured, links a `kin-openapi` version with a known vulnerability (GO-2026-6789); v2.9.0 drops the archived `gopkg.in/yaml.v3`. The generator settings (models and client, `schema-merging-behavior: v2`, `always-prefix-enum-values: true`, `include-operation-ids`), the one overlay action that removes the `"<nil>"` constant of nullable enums, how the tool is run from `tools/go.mod`, the base URL, and what the wrapper must do (send `[]` and never a nil slice, keep the body of a response that fails to decode, read `Retry-After` from the response header, pass raw DSL bodies through the `...WithBody` form) are in the plan's section 9, "Facts about the generated client". The generated client slice starts from them.

Measured on 2026-11-13, with v2.8.2, from the 3.0 document the server serves (dumped by a temporary test, since deleted). The 2026-12-14 experiment with v2.9.0 kept 17 of the 143 operations of `openapi.json`:

| | Generated, filtered (`include-operation-ids`, 14 operations) | Generated, unfiltered (140 operations) |
|---|---|---|
| Size | 4,293 lines, 173 functions | 29,521 lines |
| `go build`, `go vet` | clean | — |
| Linked modules | `oapi-codegen/runtime` (v1.9.0 then, v1.10.0 decided), `apapsch/go-jsonmerge/v2` v2.0.0, `google/uuid` (already required) | same |

What the generated client gives that a hand-written one would have to rebuild or go without:

- **Types checked by the compiler for every field**, not only the fields the client reads. A renamed field or a changed type fails the build of the next regeneration, not a runtime decode.
- **Raw bytes kept.** Each response type has `Body []byte` beside the typed `JSON200` and the problem body, so the CLI still prints the server's JSON unchanged (section 5.3). The one exception is a JSON body that does not decode into its typed field, which returns `nil, err` and loses the bytes; the wrapper therefore captures every body in its own `HttpRequestDoer`.
- **Transport stays ours.** The client takes any `HttpRequestDoer` and `RequestEditorFn`s, so the wrapper supplies the key, the retry and pacing rules, the one-request-at-a-time lane and, in the server, the in-process transport of section 7.3.
- **Enumerations as typed constants** (`CheckItemResultStatusAffected` and the others), with the server's field documentation as comments, and a `Valid()` method per enumeration. The generator emits no list of an enumeration's values, so the value lists the MCP schemas and descriptions need are written beside them, and a test compares each list with the enumeration in `openapi.json` (sections 7.5 and 7.6). With `always-prefix-enum-values`, every constant carries its type's prefix, so adding an operation later cannot rename an existing constant.
- **No hand-maintained conformance table.** The earlier design needed a test listing each operation's parameters and fields against `openapi.json`; regeneration replaces it.

What it costs:

- **Two runtime modules.** `oapi-codegen/runtime` v1.10.0 (Apache-2.0, no advisories; it encodes a space in a query string as `%20`). It imports `apapsch/go-jsonmerge/v2` v2.0.0 (MIT, no advisories, **last push 2021-11**), which fails the dependency-check age rule. `runtime` uses it only to merge union types (`runtime/jsonmerge.go`); the filtered client contains no union and never calls it. Like `uritemplate`, it is linked but unreachable from our code; Sam accepted it on 2026-12-14 (the plan's section 7). A later change that generates a union type makes it reachable and needs the question asked again.
- **A build-time tool and its modules.** The generator has at least ten advisories in 2026, nearly all code injection from a crafted spec; its input is the spec this repository generates from its own Go types, so those need an attacker who can already change the server's code. That argument covers the generator's input, not its dependencies' code, which runs on developer machines and in CI. Measured with v2.8.2 on 2026-11-13, a `tool` directive in the main `go.mod` added fourteen requirements, including the archived `gopkg.in/yaml.v3` and `dprotaso/go-yit` pinned to a 2022 commit; v2.9.0's module list differs and no longer holds `yaml.v3`. Decided: the generator lives in its own module, `tools/go.mod` (`go get -tool github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen@v2.9.0`), run with `go tool -modfile=<path to tools/go.mod> oapi-codegen` from the generated package's directory, which keeps its modules out of the server's module graph and out of what `govulncheck` reports for it.
- **Several thousand committed generated lines** (4,293 for 14 operations in the first measurement), which a reviewer skims rather than reads, as with `sqlc` output today.
- **Reach of the choice.** The generated types are used by `cmd/cvert` and `internal/mcpserver` as well as by the wrapper, so reversing the choice later touches all three packages, not only `internal/apiclient`.

**Keeping it in sync.** The existing spec test writes `openapi.json` when `GENERATE_OPENAPI=1` is set, and the existing drift test checks it against the served spec. `go generate ./internal/apiclient/...` regenerates the client from that file with the overlay. A regeneration check fails on a difference (`git diff --exit-code`), beside the existing `schema.d.ts` check.

**Alternatives considered.**

- *Hand-written client with a conformance test* (the earlier recommendation). Its remaining advantages are no runtime modules and no generated code to review. The conformance test it needed checks only the fields the client reads and is itself hand-maintained, and the passthrough output it was meant to enable is available from the generated `Body`. Not recommended.
- *`ogen` v1.24.0* (Apache-2.0, active, released 2026-08-07, no advisories). Its generated code imports `go-faster/jx`, `go-faster/errors` and OpenTelemetry, a heavier runtime than `oapi-codegen`'s, for a client this small. Not recommended.
- *Request and response types moved to a shared package* imported by both server and client. Compiled agreement with no generator, but most handler types the client needs are unexported chi-handler structs (`alertEventEntry`, `watchlistItemEntry`, `alertRuleEntry`), and it ties the client to the server's Go types instead of the published contract. Not recommended.

## 5. The CLI

### 5.1 Configuration

| Setting | Source | Rules |
|---|---|---|
| Server URL | `CVERT_URL`, or `--url` | Base URL of the server, such as `https://cvert.example.internal`. The client appends `/api/v1`. `http://` is refused unless the host is a loopback address, because the key would cross the network in clear text. The server has no TLS listener, so remote use needs a TLS-terminating proxy, as the production compose stack's Caddy provides. No plain HTTP is allowed beyond loopback, to a named host or otherwise (section 12 item 8). |
| Private CA | `CVERT_CA_FILE` | Optional. Names a PEM file whose certificates are added to the system roots for every request `cvert` makes, CLI and `cvert mcp` alike, for a server behind a proxy with a certificate from a private CA. A file that cannot be read or holds no certificate is a configuration error (exit 2). |
| API key | `CVERT_API_KEY`, or `CVERT_API_KEY_FILE` naming a file that holds it | Exactly one of the two. Both set, or neither, is a configuration error (exit 2). There is no flag for the key, so it never appears in argv or shell history. A file's content is trimmed of surrounding whitespace. The key must match `cvo_` and 64 hex characters before anything is sent; an error message never repeats the value. |
| Web UI base | `CVERT_WEB_URL` | Optional. Defaults to the server URL, where the server serves the SPA. Used only for links (section 7.7). |
| Organisation | `GET /whoami` | Not configured (section 12 item 9). A key belongs to one org; a command that calls an org-scoped endpoint asks `whoami` once per process (section 10); the `cves` commands need no org and do not ask. The same answer gives the key's scope and the org's rate, which pacing uses (section 5.5). A `CVERT_ORG_ID` setting would save that request, but it could disagree with the key and turn every call into a 403 that names the wrong cause. A key of a suspended org gets 403 `urn:cvert:error:org_suspended` on `whoami` itself, which the CLI reports as suspension (exit 5). |

The wrapper's HTTP client sends the key as `Authorization: Bearer`, keeps no cookie jar, does not follow redirects (a redirect is reported as an error), and sets a `User-Agent` of `cvert/<version>`. Per-request timeout: 60 seconds, which covers the check endpoint's 30-second limit and its 30-second write deadline. Every response body is read to the end and closed, and read through a size limit, 64 MiB for a check response and 16 MiB for anything else; a larger response is an error (exit 1). A 500-item check whose items each list 100 advisories can approach tens of megabytes, which sets the first limit.

`<version>` comes from `runtime/debug.ReadBuildInfo`: the module version for a `go install` of a tagged or pseudo version, otherwise the VCS revision Go records when it builds inside a git checkout. A build without `.git`, such as the container image (`.dockerignore` excludes it), has neither, so the Dockerfile passes the commit as a build argument into linker flags, which override `ReadBuildInfo`. `whoami` reports the server's build version (the plan's rate limit and identity slice); a server build that sets no version reports `dev`, as the images built by `docker/compose.yml` do while they pass no version build argument (the plan's section 9).

The client never logs a request body or the key. Check items describe what an org runs, and the server does not log them either (`checkComponentsHandler`).

### 5.2 Commands

| Command | Request | Notes |
|---|---|---|
| `whoami` | `GET /whoami` | Prints the server's response (section 10). |
| `cves search [flags]` | `GET /cves` | Flags mirror the endpoint's filters: `--q`, `--severity` (repeatable; sent as one comma-separated value, because the server reads only the first of repeated `severity` parameters), `--date-from`, `--date-to`, `--cwe`, `--ecosystem`, `--package` (needs `--ecosystem`; the server refuses `package_name` without `ecosystem`), `--kev`, `--kev-ransomware`, `--kev-added-since`, `--exploit`, `--cvss-min`, `--cvss-max`, `--epss-min`, `--epss-max`, `--limit`, `--cursor`, `--all`. |
| `cves get <id>` | `GET /cves/{id}` | Takes any stored record ID, including the advisory IDs the check endpoint returns. Package ranges carry `last_affected`. |
| `cves sources <id>` | `GET /cves/{id}/sources` | |
| `cves fix-status <id>` | `GET /cves/{id}/fix-status` | Fix status per distribution release (PLAN.md §9.4). Prints the server's response; each package entry keeps its `package_kind` and its release's ecosystem, which names the release stream. |
| `check [--input purls\|json\|trivy] [--epss-threshold X] [--fail-on kev_ransomware\|kev\|epss_high] [FILE\|-]` | `POST /orgs/{org}/check`, batched | Section 6. `--epss-threshold` is sent with every batch. `--fail-on` exits 11 when any answered item's `priority` is that tier or higher (section 5.4). |
| `events list [--after CURSOR] [--rule ID] [--cve ID] [--open \| --closed] [--since TIME] [--limit N] [--all]` | `GET /orgs/{org}/alert-events?order=asc&after=...&expand=cve,rule` | Current-state synchronisation (section 10): each entry is one event's current state, at the feed position of its latest change. An event that changed several times since the last poll arrives once, in its current state; a script upserts by event `id` and does not count entries as transitions. `--open` and `--closed` send `last_match_state=true` or `false`. A filtered poll skips non-matching changes for good, because the cursor moves past them: a poller that closes tickets on resolves must not filter on state. A poll without `--after` that matches nothing returns no cursor; the next run polls again without `--after` (section 5.3). `--limit` is at most 100, the endpoint's limit with `expand=rule`. |
| `events list --newest [the same filters] [--cursor C] [--all]` | `GET /orgs/{org}/alert-events?expand=cve,rule` | The endpoint's default order, newest first fire first, for a person browsing. |
| `rules list [--cursor C] [--all]` | `GET /orgs/{org}/alert-rules` | |
| `rules validate [FILE\|-]` | `POST /orgs/{org}/alert-rules/validate` | Body `{logic, conditions, watchlist_ids}`, sent as the caller's bytes. `valid: false` exits 10. Validation does not check that the watchlists exist; an unsaved dry-run does. |
| `rules dry-run (<rule-id> \| --file RULE.json) [--lookback-days N]` | `POST /orgs/{org}/alert-rules/{id}/dry-run`, or `POST /orgs/{org}/alert-rules/dry-run` for an unsaved rule | `--file` takes an unsaved rule's body `{logic, conditions, watchlist_ids}`, sent as the caller's bytes. `--lookback-days` (1 to 365) adds the server's `lookback` block. |
| `watchlists list [--cursor C] [--all]` | `GET /orgs/{org}/watchlists` | Added so a script can find a watchlist ID. |
| `watchlists items list <watchlist-id> [--cursor C] [--all]` | `GET .../watchlists/{id}/items` | Added so a script can find an item ID to remove. |
| `watchlists items add <watchlist-id> (--cve ID \| --package ECO/NAME \| --cpe CPE)...` | `POST .../watchlists/{id}/items`, one per item | Repeatable flags; one request each, sequentially. `--package` splits at the first `/`, which no OSV ecosystem name contains, so `npm/@scope/name` is ecosystem `npm` and package `@scope/name`. Prints `{"added": [...], "already_present": [...]}`: the server's item for each request that succeeded, and the requested item (type and value, without an ID, because the 409 carries none) for each that answered 409 with problem type `urn:cvert:error:watchlist_item_exists`. Only that type is read as "already present"; any other 409 is a failure. The command stops at the first failed request, still prints what was added before it, and exits with that failure's code. |
| `watchlists items remove <watchlist-id> <item-id>...` | `DELETE .../items/{item_id}` | Prints `{"removed": [...]}` with the item IDs removed. Stops at the first failure, as `add` does. A 404 is a failure (exit 8): the server answers it alike for an item already gone, a mistyped ID and an item on another watchlist. |
| `watchlists items replace <watchlist-id> --file ITEMS.json` | `PUT .../watchlists/{id}/items` | Replaces the whole list. `--file` takes the endpoint's own body, `{"items": [...]}`. Refused locally, with exit 2, above 10,000 items or 1 MiB encoded. |
| `watchlists items replace <watchlist-id> --cves FILE\|- [--allow-empty]` | `PUT /orgs/{org}/watchlists/{id}/cve-items` | Replaces only the watchlist's CVE items and leaves its package and CPE items untouched, inside the server's one transaction (section 12 item 11). Reads one CVE ID per line, the shape `jq -r` produces from a scanner report: each line is trimmed and upper-cased, blank lines are skipped, duplicates are sent once, and a line that is not a CVE ID fails the command with exit 2 before anything is sent (the server would refuse the whole request). An input with no CVE ID is refused with exit 2 unless `--allow-empty` says the scan really found nothing, because a failed scanner pipeline that prints nothing looks the same as a clean scan. Refused locally, with exit 2, above 10,000 items or 1 MiB encoded. The route is distinct from the whole-list replace, so a server without it answers 404 or 405 (exit 8) and the request can never become a whole-list replace. |

Every list command takes `--cursor`, to continue from a `next_cursor` it printed, and `--all`; `events list` in feed order takes `--after` in place of `--cursor`. Each page asks for the endpoint's largest page (`/cves` 100, events 100 with `expand=rule`; watchlists, rules and items have fixed pages of 20, 20 and 50). `--all` follows `next_cursor` until the server returns none or returns an empty page, and prints one envelope `{"items": [...], "next_cursor": ...}` holding every item and the cursor to continue from.

`--all` stops after 10,000 items, so `cves search --all` with no filter cannot walk the whole corpus by accident. It then prints the items it has, `next_cursor` and `"truncated": true`, and exits 0, so a poller behind by more than 10,000 events catches up over several runs. If a page fails part-way (429 after the retry budget, 5xx, a network error), it prints the items fetched so far with the `next_cursor` of the last page it read, and exits with that failure's code; a run that cannot finish within the rate budget still makes progress. One envelope, rather than one JSON object per line, keeps every command's output a single JSON document, so the same `jq` filter works with and without `--all`. `cves search` pages by modification date, newest first, so a CVE modified while `--all` walks the pages moves above the walk and is missed; a script that needs every change polls with `--date-from` and an overlap.

### 5.3 Output

`--output json` is the default. A single-resource command prints the server's response body unchanged (the generated client's `Body`), followed by a newline. A list command without `--all` prints the server's `{items, next_cursor}` envelope unchanged. `events list` in feed order always prints `next_cursor`. The endpoint returns one on every page in that order, including an empty one, except on a poll without `after` that matches nothing, where the CLI prints `null`. No fixed "start of feed" cursor exists, because events that existed before the feed hold negative positions (the plan's section 8). An empty `--after` means "omit `after`", so a script stores `jq -r '.next_cursor // empty'` and passes it back unchanged, and a first poll that found nothing simply polls from the start again. A poller commits the effects of a page before it stores that page's cursor, so a replay after an interruption converges. `check` prints the merged result of its batches in the server's response shape (section 6.3).

`--output table` prints fixed columns for a person at a terminal. It is not a stable interface; scripts use JSON. Table cells replace every control character with `?`, because values such as rule names are written by org members and a raw escape sequence would act on the terminal. Columns:

| Command | Columns |
|---|---|
| `cves search` | CVE, severity, CVSS v3, EPSS, KEV, modified |
| `cves get` | One row per affected range: ecosystem or CPE, package or product, introduced, fixed |
| `check` | One row per listed advisory: item index, component, status, advisory, verdict, priority, fixed version |
| `events list` | Event ID, CVE, rule name, severity, KEV, first fired |
| `rules list` | Rule ID, name, status, logic, condition count |
| `watchlists items list` | Item ID, type, value |

The other commands print JSON whatever `--output` says, with a note on stderr, because their output is one small object.

Errors go to stderr as one line, `cvert: <message>`, followed by the server's problem `type`, `title` and `detail` when there is one, each error's `location` and `message`, `Retry-After` when sent, and the request ID. Nothing but the result goes to stdout. The client decides what to do on a problem by its `type`, never by its message text.

### 5.4 Exit codes

| Code | Meaning | When |
|---|---|---|
| 0 | Success | The request succeeded, including a search or list that returned no items, and including the 409 `watchlist_item_exists` of `items add`, reported as already present. |
| 1 | Unexpected failure | Network error, a response the client cannot decode or that exceeds its size limit, a redirect. |
| 2 | Usage, configuration or client limit | Bad flags, missing `CVERT_URL`, both or neither key setting, malformed key, an unreadable `CVERT_CA_FILE` or one with no certificate, unreadable or empty input (an empty `--cves` input without `--allow-empty` included), input over a limit the client checks, or an unknown name given to `--enable-write-tool`. No request was sent. |
| 3 | Not found | A single-resource lookup got 404: `cves get`, `cves sources` or `cves fix-status`. |
| 4 | Authentication failed | 401: the key is unknown, revoked or expired, or its creator is disabled. |
| 5 | Permission denied | 403: the key's role is too low for the request, the route is outside the key's scope (`urn:cvert:error:key_scope`), the key's creator is no longer a member of the org, or the org is suspended (`urn:cvert:error:org_suspended`, reported as suspension). |
| 6 | Rate limited | 429, or the check endpoint stayed busy, after the retry budget ran out (section 5.5). |
| 7 | Server error | 5xx other than those retried. |
| 8 | Request rejected | 400, 404 on a path other than a lookup, 405, 409 other than `watchlist_item_exists`, 413, 422. |
| 9 | Partial result | `check` answered some items, and every item it could not answer was left unanswered by the splits of section 6.2 (a candidate-limit or time-limit failure the splits could not get past). The merged output is still printed. |
| 10 | Rule invalid | `rules validate` answered `valid: false`; the output holds the errors. |
| 11 | Priority tier reached | `check --fail-on <tier>`: an answered item's `priority` is that tier or higher. |

These codes are decided (section 12 item 7). An empty list exits 0, so a quiet poll of `events list` on a timer is not a failure; this narrows the requirement's "no results" exit code to single-resource lookups. An operational failure (exit 1 or 4 to 9) takes precedence over 11: `--fail-on` speaks only for a run that answered every item it was given.

`check` exits 0 whatever the statuses of its items, unless `--fail-on` is given. A flag that fails the command on an item status was considered and left out: which statuses should fail differs per script (`unresolved` is a failure for some and not others), and `jq -e` expresses each choice in one line. `--fail-on` does not reopen that question: a tier exists only on an item whose status is `affected`, so "fail at or above a tier" has one meaning for every script. Distinguishing 401 from 403 matters to a script's operator: 401 means replace the key or re-enable its creator; 403 means the key's role or scope is too narrow, the key's creator has lost membership of the org, or the org is suspended.

**Priority tiers.** The check endpoint gives each affected advisory and each item a `priority` (`kev_ransomware`, `kev`, `epss_high`, `other`; PLAN.md §16, "Version check priority tiers"), takes an optional `epss_threshold`, and reports `exploit_data` with a `stale` flag. The CLI prints `priority` in its table output, passes `--epss-threshold` through, and offers `--fail-on`. `priority` ranks affected advisories and says nothing about affectedness; `exploit_data.stale` qualifies the tiers independently of `data_complete`. The merged output's rules for these fields are in section 6.3.

### 5.5 Retries

Requests are never sent in parallel. The org shares one rate bucket and the server runs one version check at a time, so parallel requests would only produce 429s and 503s for this client and everyone else.

**Pacing (section 12 item 13).** The CLI paces long org-scoped runs, to leave room in the org's bucket for the web UI and other keys. The rate comes from `whoami` (`org.rate_limit.requests_per_minute` and `burst`). The pacer counts the org-scoped requests the command has actually sent: the first half-burst goes at once, and after that the command sends at most one request every 2 × 60 / `requests_per_minute` seconds, half the org's rate. A short command never reaches the threshold and is never slowed. `/cves` requests are outside the org limiter and are not paced, and the `cves` commands do not call `whoami`. Pacing waits do not count against `--max-wait`, which bounds only waits on 429 and busy slots. The MCP tools do not pace: a tool call is one request, or a few for a 422 split.

- **429 with problem type `urn:cvert:error:rate_limited`:** wait for `Retry-After` and retry, while the wait fits in the remaining budget. `--max-wait` sets the budget for the whole command, default 2 minutes. The server computes `Retry-After` from the bucket's refill, about one second on the free tier.
- **503 from `/check` with problem type `urn:cvert:error:check_busy`:** the check slot was busy. Wait for `Retry-After` plus up to 500 ms of jitter and retry, within the same budget.
- **503 from `/check` with problem type `urn:cvert:error:check_time_limit`:** the server's check time limit (section 6.2). Any other 503, such as a proxy's own page while the server is down, with or without a problem body, is a server error (exit 7) and is never split or retried.
- **Connection failure before a response:** retry once, only for requests whose repeat gives the same answer: `GET`, `PUT`, the check `POST`, and the `rules validate` and `rules dry-run` `POST`s, which change nothing. A watchlist item `POST` is not retried, and neither is `DELETE`: a repeat of a delete that succeeded gets 404, which the client could not tell from a wrong ID.
- **Everything else** is reported at once.

### 5.6 Compatibility

The application has no users besides its developers, so the JSON output and exit codes carry no compatibility promise until a release says otherwise; `docs/client.md` says so. The client is generated from the spec of its own commit. A client calling a server from another commit may send a parameter the server no longer accepts, which the server rejects (exit 8), or read a field the server has renamed, which shows up as a missing value and not as an error. Nothing in this design detects version skew. `cvert --version` prints the client's version and `whoami` returns the server's (section 10), so an operator can compare the two; a server build that sets no version reports `dev`.

The same holds for the MCP tool set: tool names, input schemas and result fields may change between commits until a release. Over HTTP the tools are served by the server itself, so they always match it. Over stdio they come from the `cvert` build, which can be older or newer than the server. A tool that is renamed or removed disappears from the tool list, which an agent host reports as an unknown tool, not as a wrong answer. A write tool's name is also deployment configuration (`MCP_WRITE_TOOLS`, `--enable-write-tool`); an unknown name stops the server or `cvert mcp` at startup (section 7.4), so a rename shows up at the next restart, not as a silently missing tool.

## 6. Batching `check`

### 6.1 Input

| `--input` | Format | Becomes |
|---|---|---|
| `purls` (default) | Text, one package URL per line. Blank lines and lines starting with `#` are skipped. Input with no purl left fails with exit 2. | One `{purl}` item per line. |
| `json` | `{"items": [...]}` or a bare array, each element in the endpoint's item shape: exactly one of a purl; an ecosystem, name and version; or a CPE with a version given separately or embedded in the CPE. | Passed through. A malformed item is answered by the server with status `invalid`; a member the item shape does not have refuses the whole request with 422. |
| `trivy` | A Trivy JSON report. | One item per distinct package (below). |

**Trivy reports.** For each entry of `Results`, the CLI reads `Packages` when the report has them (Trivy writes them with `--list-all-pkgs`), and otherwise `Vulnerabilities`, which lists only packages with known vulnerabilities; it then prints a warning to stderr saying so. A package's purl is `Identifier.PURL`, or `PkgIdentifier.PURL` in a vulnerability entry. Packages with no purl are skipped. Such a report checks a subset of what the host runs, so the result carries machine-readable input coverage (section 6.3), not only a stderr summary.

For a `deb` or `apk` purl with a `SrcName`, the CLI substitutes the source package: name from `SrcName`, version `[SrcEpoch:]SrcVersion[-SrcRelease]` (Trivy keeps the Debian revision in `SrcRelease`, separate from `SrcVersion`), keeping the purl's `distro` qualifier and dropping its `epoch` qualifier, which belongs to the binary package. The check endpoint looks up distro packages by source name and answers `cannot_evaluate` with reason `distro_package_not_found` for a binary name (version check design, `dev/plans/2026-11-08-version-check-endpoint-design.md` section 6, distro answers). The new purl is built with `packageurl-go`, which the module already uses, so the server does the ecosystem mapping and the CLI does not repeat it. Identical purls are sent once.

Purl types the endpoint does not support, such as `rpm` from Red Hat, AlmaLinux, Rocky Linux or SUSE hosts, are still sent: the server answers them `invalid` with `unsupported_purl_type`, and the stderr summary counts them, so the server stays the one authority on what it supports.

The field names and the version rule above come from Trivy's report type and its dpkg analyzer, not from a captured report. The plan's first `check` task captures reports from the Trivy version in use, from a Debian and an Alpine image, with and without `--list-all-pkgs`, as golden fixtures, and asserts the full substituted purl for each package, version string included.

Trivy's native report was chosen over a scanner-neutral CycloneDX document because the requirement names it, and because the source package fields the substitution needs are in Trivy's native report and only in Trivy-specific properties in its CycloneDX output. CycloneDX input can be added later as another `--input` value.

**Item identity.** `index` in the output is the item's position among the items sent: for `purls`, the position among the purl lines after blank and comment lines are skipped; for `json`, the position in the input array; for `trivy`, the position in the deduplicated list. For `trivy` input the CLI sets each item's `id` to Trivy's package `ID` (such as `libc6@2.36-9+deb12u4`) when it fits the server's 128-character limit, so a result can be traced to its package; for `purls` input it sets none, because a purl can exceed that limit and the `index` and `component` identify the item.

### 6.2 Batches

1. Split the items, in order, into batches of at most 500 items and at most 900 KiB encoded, leaving room under the 1 MiB body limit.
2. Send the batches one after another.
3. On 422 with problem type `urn:cvert:error:candidate_limit_exceeded` (too many candidate rows or bytes), split the batch in two halves and send each, recursively.
4. On the server's time-limit 503 (problem type `urn:cvert:error:check_time_limit`, section 5.5), split the batch in two halves and send each. A half that hits the time limit again is not split further: all of its items are unanswered. A batch that came from a 422 split can be split again on a timeout, and the reverse; each response is handled by its own rule.
5. An item that alone gets 422 for the candidate limit, or alone hits the time limit, is unanswered.
6. Items left unanswered by steps 3 to 5 are listed in `unanswered` (section 6.3). If those were the only failures, the command prints the merged output and exits 9.
7. Any other failure (401, 403, 400, 413, a 422 of another problem type, 5xx, a network error, or the retry budget running out on 429 or a busy slot) stops the run: no further batch is sent, the merged output of what was answered is printed with every remaining item in `unanswered`, and the command exits with that failure's code (4, 5, 8, 7, 1 or 6), which takes precedence over 9.

A batch is never resent whole after a timeout: the server's message says to retry or split, and a batch that took 30 seconds once will usually take 30 seconds again. Each request is bounded by the server's 30-second limit, and each split level at most doubles the requests for a batch, so a batch that keeps hitting both limits costs a few minutes; the retry budget of section 5.5 covers waits, not splits.

### 6.3 Merged output

The merged output has the endpoint's response shape, plus two fields:

- `results`: every batch's results, each `index` rewritten to the item's position in the whole input.
- `data_complete`: true only if every batch said true.
- `feeds`: one entry per feed name. Where batches disagree, `complete` is true only if every batch said true, and `last_success_at` is null if any batch reported null, and otherwise the earliest value reported.
- `priority_epss_threshold`: the value sent with every batch.
- `exploit_data`: per field, the earliest time or date any batch reported (null if any reported null), and `stale` true if any batch said true.
- `unanswered`: added by the client, `[{index, id, problem}]`, where `problem` is the server's problem `detail` (its `title` is only the HTTP status text), or the client's own message for a failure with no problem body. Empty when every item was answered.
- `input_coverage`: added by the client, `{entries_seen, usable, skipped, submitted, answered, unanswered, full_inventory}`. For `trivy` input, `entries_seen` counts package entries read, `skipped` those with no purl, and `full_inventory` is false when the report had no `Packages` and only `Vulnerabilities` were read. For `purls` and `json` input, `full_inventory` is null, because the client cannot know.

Nothing in a result is changed except `index`. The meaning of every status and reason is the server's.

## 7. The MCP server

### 7.1 Two transports, one tool package

The tools live in one package, `internal/mcpserver`, built from four inputs: an API client (the generated client and its wrapper), the caller's identity (org ID, effective role and key scope), the set of write tools the deployment names, and a version string. It takes no database pool, no store and no server configuration. Two transports serve it:

| | Streamable HTTP (primary) | stdio |
|---|---|---|
| Where it runs | Inside `cvert-ops serve`, at `POST /api/v1/mcp` | `cvert mcp`, a child process the agent host starts |
| Credential | The caller's `cvo_` key in `Authorization: Bearer` on every request | `CVERT_API_KEY_FILE` or `CVERT_API_KEY` in the process environment, as the specification asks of stdio servers |
| How a tool reaches the API | In process, through the server's own router (section 7.3) | Over HTTPS to `CVERT_URL` |
| Where the identity comes from | The authenticated request, by the same code `whoami` uses; no API request (section 7.3) | One `whoami` call at startup (section 7.9) |
| Tools offered | Built from the caller's effective role and key scope; write tools also named by the deployment (section 7.4) | The same rule, with write tools named on the host's command line (section 7.9) |
| Version skew with the server | None: the server serves its own tools | Possible (section 5.6) |
| Needs on the agent host | The server URL and a key in the host's MCP configuration | The `cvert` binary, the URL and a key file |

HTTP is primary because the agent needs nothing installed, the tools always match the server, and the server's own middleware sees every call. stdio remains because the requirement asks for a locally run stdio server; it also serves agent hosts that cannot send a header with an HTTP MCP server, and use against a server that has the endpoint turned off. Every host this design names can use HTTP, so MCP over HTTP is built before the CLI and stdio is the last slice (section 13); section 12 item 5 records why stdio is kept.

### 7.2 The HTTP endpoint

- **Route.** `POST /api/v1/mcp`, registered on the API router like `/whoami`: authenticated, not under `/orgs/{org_id}`, because a key belongs to one org and the tools take the org from the key. `GET` and `DELETE` get 405, as the specification asks of servers that support only 2026-07-28's shape; the SDK's stateless mode does this. The route is added to the watch allow-list (`watchScopeRoutes` in `internal/api/key_scope.go`) and to the key-scope route inventory test, because otherwise a watch-scoped key gets 403 `key_scope` before the SDK runs. A key of a suspended org gets 403 `urn:cvert:error:org_suspended` here as on every route.
- **API keys only.** A request authenticated by a browser session cookie gets 403. Agents do not hold cookies, and a page in the user's browser must never drive tools with the user's session. This also removes the condition of the SDK's cross-site tool execution advisory, which needed an HTTP server without authorization.
- **Origin.** A request with any `Origin` header gets 403 before the SDK reads it, with a problem body that names the cause ("requests with an Origin header are not accepted on this endpoint"). Browsers always send `Origin` on a cross-origin POST. The specification requires 403 for an invalid `Origin`, and no browser origin is valid for this endpoint. That agent hosts send no `Origin` is an assumption, not yet established: the real-host checks slice (the plan's section 5) captures the request headers that Claude Code and Codex send to a running endpoint before the endpoint is on by default, and a host that runs its MCP client in a browser or a desktop renderer would be refused with that message.
- **DNS rebinding.** The SDK's localhost check refuses a request that arrives from a loopback address with a non-localhost `Host`. That is exactly how a reverse proxy on the same host forwards requests, so the check is turned off (`DisableLocalhostProtection`). The attack it defends against is a browser page reaching a local server; here every request needs a Bearer key that such a page cannot hold, cookies are refused, and any `Origin` is refused.
- **Stateless, JSON responses.** `Stateless: true` and `JSONResponse: true`: each request is answered by one JSON object, with no session store and no SSE stream. No tool sends progress notifications. The SDK serves older clients that still send `initialize` with a temporary session per request. Even in JSON response mode the SDK requires `Accept` to list both `application/json` and `text/event-stream`, and `Content-Type: application/json`; `docs/client.md` says so for hand-written clients.
- **Limits.** The global 1 MiB body limit applies, and the SDK's `MaxRequestBodyBytes` is set to the same value; a `check_components` call at its item limit (section 7.4) fits. The handler sets a 90-second write deadline per request, because the server sets no global `WriteTimeout` and a tool call can run 50 seconds (section 7.8).
- **Rate accounting (section 12 item 18).** Each API request a tool makes is charged exactly as it would be from a script. An MCP request whose method is not `tools/call` (`tools/list`, `server/discover`, `initialize` from an older client, and the rest) spends one token of the caller's org bucket, so a host that lists tools in a loop is metered; a refused one gets 429 `rate_limited` with `Retry-After`. A `tools/call` request spends no token of its own, so a tool call is never charged twice. The `/cves` routes are outside the org limiter on REST, so a call of a tool that calls only them (`search_advisories`, `get_advisory`, `get_fix_status`) spends no token either; that parity with REST is kept and documented. Working out the caller's identity spends nothing (section 7.3).
- **Logging and metrics.** The server has no per-request access log today; the context logger only tags log lines with a request ID. So the tool layer writes one log line per tool call: tool name, key ID, outcome and duration, never the arguments, because check items describe what an org runs. It takes the tool name from the call it is handling, not from the `Mcp-Name` header, which clients older than 2026-07-28 do not send. Inner API requests appear in the HTTP metrics as ordinary API calls under their own route patterns.
- **Configuration (section 12 item 17).** `MCP_ENABLED`, default false. The default becomes true in the pull request that passes the real-host checks with Claude Code and Codex against a running server (the plan's section 5). With the endpoint off, the route is not registered. The endpoint exposes nothing a key cannot already reach through the REST API, and the SDK parses a body only after authentication has passed, so unauthenticated traffic never reaches it. `MCP_WRITE_TOOLS` names the write tools the deployment offers, default empty (section 7.4).

### 7.3 Acting only with the caller's key

For each HTTP request, the SDK calls `getServer(r)`, and the handler builds an MCP server for that request. In v1.9.1's stateless mode the SDK builds the server once per request, so the handler needs no memoisation of its own. Because a server is built for every request, the handler sets `ServerOptions.SchemaCache`, or every request resolves every tool schema again. `tools/list` is marked `cacheScope: private` through `ServerOptions.SetCacheable`; that hook runs with the server's mutex held and must not call back into the server.

**Identity.** The handler takes the org ID, the key's effective role (the key's role lowered to its creator's current org role) and the key's scope from the authenticated request, with the same code `whoami` uses, and passes them to `internal/mcpserver`. This costs no API request and no rate-limit token. `getServer` cannot return an error (a nil server becomes a bare 400), so if the role lookup fails, the handler builds a server that offers only the read tools a watch-scoped viewer could call (section 7.4); each tool's API request then fails or succeeds on its own merits, and the server is never made to offer a tool its key could not call.

**Transport.** The server's API client uses an in-process transport: an `HttpRequestDoer` that hands each API request to the server's own router. The inner request gets a fresh context that carries none of the outer request's values. The outer context holds chi's routing state, which would make the router route the inner request with the outer request's path and method and answer 404 (shown by a probe against chi v5.5.0), and the outer authentication values, which the inner authentication must set for itself. The fresh context is cancelled when the tool call's context ends, which happens when the client closes the request or the tool call's deadline passes (section 7.8). Because the inner context is not derived from the outer one, that cancellation is wired explicitly, and a test proves it (section 9.3). The inner request carries:

- the outer request's `Authorization` header and no other credential;
- the outer request's peer address and forwarding headers, so the client-IP and trusted-proxy rules give the same address;
- the outer request's ID in the `X-Request-Id` header, so log lines join.

The API request then runs the full middleware chain: authentication, the suspension check, the key's role cap and scope check, the membership check, the org rate limit, the body limit and the audit log, exactly as for a script with the same key. No service key exists. The transport accepts only a fixed list of method and path templates: exactly the operations the tools of section 7.4 call, which leaves out the CLI-only operations (`GET /cves/{id}/sources`, the whole-list `PUT .../items` and the CVE-only `PUT .../cve-items`). A test checks the list against `openapi.json`. A tool therefore cannot reach `/api/v1/mcp` itself or an admin route. The transport records the response in memory through the size limits of section 5.1. The handler it dispatches to is a constructor argument, the server's router in production, so tests can put an observation point in front of it (section 9.3).

This is not the token passthrough the specification forbids. A `cvo_` key is issued by this server for this server, it is checked by the server's own middleware, and it never leaves the process. Loopback HTTP to the server's own listen address was rejected: the inner request would arrive from `127.0.0.1`, so the client-IP rules would give the loopback address unless `TRUSTED_PROXIES` trusted loopback for forwarded headers, which changes those rules for every request; and it would add a connection per API request for nothing the in-process call lacks.

Over stdio the same package gets the network client of section 5.1 instead, and every tool call is an HTTPS request with the key from the environment.

Audit entries come from the API request, not from the tool: the server audits single item add and remove (section 12 item 10), so a tool's item write appears in the audit log under the caller's key.

Five things keep the package honest:

1. A `depguard` rule refuses, in the non-test files of `cmd/cvert`, `internal/apiclient` and `internal/mcpserver`, any import of `internal/store`, `internal/api`, `internal/config`, `web`, `github.com/jackc/pgx`, and `database/sql`. Test files may import them, because the end-to-end tests start a real server (section 9). The in-process transport lives in `internal/api` and is passed in as an `HttpRequestDoer`, so `internal/mcpserver` never holds the router.
2. `depguard` sees only each file's own imports, so a package that imported `internal/alert/dsl` or `internal/ai`, which import `internal/store/generated` themselves, would link store code without tripping it. So a test runs `go list -deps` on `./cmd/cvert` and on `./internal/mcpserver` and fails when either list holds a denied package.
3. A CI step builds `./cmd/cvert` in a checkout with no `web/dist`, which fails if anything it imports reaches `web`.
4. The tool set (section 7.4) excludes everything a viewer key could read but an agent does not need, including channels and API keys.
5. The in-process transport's path allowlist (above).

### 7.4 Tools

**The tool list is built from the caller's effective role and key scope (section 12 item 6).** A caller is never offered a tool the server would refuse. A tool is offered only when every API route it calls is open to the caller: its effective role meets the route's minimum role, and, for a watch-scoped key, the route is on the watch allow-list. A watch key is therefore not offered `list_rules`, `validate_rule` or `dry_run_rule`, whose routes are not on that list. A write tool is offered only when, in addition, the deployment names it (`MCP_WRITE_TOOLS` over HTTP, `--enable-write-tool` over stdio) and the caller's effective org role is at least member (section 7.3 over HTTP, `whoami` over stdio). A viewer key therefore never sees a write tool, however the deployment is configured, and the server would refuse it with 403 anyway; the role and scope checks keep the guarantee where the deployment setting is wrong. A tool that is not offered is not registered on the server built for the request, so calling it by name gets the SDK's unknown-tool error and sends no API request; this matters for a member key, whose write the REST API would accept. A name in `MCP_WRITE_TOOLS` or `--enable-write-tool` that is not a write tool stops the server (or `cvert mcp`, with exit 2) at startup. The specification allows the tool list to vary by the request's authorization; because it does, `tools/list` is marked `cacheScope: private` through `ServerOptions.SetCacheable`, and tools are listed in a fixed order.

| Tool | API calls | Input | Offered to | Annotations |
|---|---|---|---|---|
| `whoami` | `GET /whoami` | none | every key | read-only |
| `search_advisories` | `GET /cves` | `query`, `severity[]`, `in_cisa_kev`, `kev_ransomware_use`, `kev_added_since`, `ecosystem`, `package_name` (needs `ecosystem`), `cwe_id`, `modified_since`, `min_cvss`, `min_epss`, `limit` (1 to 50, default 20), `cursor` | every key | read-only |
| `get_advisory` | `GET /cves/{id}` | `id` | every key | read-only |
| `get_fix_status` | `GET /cves/{id}/fix-status` | `cve_id` | every key | read-only |
| `check_components` | `POST /orgs/{org}/check`, as in section 6 with the limits of section 7.8 | `items[]`, 1 to the MCP item limit (below the REST limit of 500, set so that every item's compact answer fits the result budget, section 7.7), each exactly one of `{purl}`, `{ecosystem, name, version}`, `{cpe, version}` or `{cpe}` with the version embedded, with an optional `id` of at most 128 characters; `epss_threshold`; after the targeted advisory slice, `target_id` (below) | every key | read-only |
| `list_alert_events` | `GET /orgs/{org}/alert-events?order=asc&expand=cve,rule` | `after`, `rule_id`, `cve_id`, `state` (`open` or `closed`; the description says a state filter skips other changes for good, so a caller that must see resolves does not filter on state), `limit` (1 to 100, default 50) | every key | read-only |
| `list_rules` | `GET /orgs/{org}/alert-rules` | `cursor` | full-scope keys | read-only |
| `validate_rule` | `POST .../alert-rules/validate` | `logic` (`and`, `or`), `conditions[]`, `watchlist_ids[]` | full-scope keys | read-only |
| `dry_run_rule` | `POST .../alert-rules/{id}/dry-run`, or `POST .../alert-rules/dry-run` for an unsaved rule | exactly one of `rule_id` or an unsaved rule `{logic, conditions[], watchlist_ids[]}`; `lookback_days` (1 to 365) | full-scope keys | read-only |
| `list_watchlists` | `GET .../watchlists` | `cursor` | every key | read-only |
| `list_watchlist_items` | `GET .../watchlists/{id}/items` | `watchlist_id`, `cursor` | every key | read-only |
| `add_watchlist_item` | `POST .../watchlists/{id}/items` | `watchlist_id`, exactly one of `cve_id`, `{ecosystem, package_name}`, `cpe` | member role or above, full or watch scope, named by the deployment | write; not destructive |
| `remove_watchlist_item` | `DELETE .../items/{item_id}` | `watchlist_id`, `item_id` | member role or above, full or watch scope, named by the deployment | write; destructive |

"Every key" is every key the endpoint accepts: a viewer or member, of full or watch scope. The tools arrive in the order of the plan's section 5: the first MCP delivery holds `whoami`, `search_advisories`, `get_advisory`, `check_components` and `get_fix_status`; the event and watchlist reads, the rule tools and the write tools follow in their own slices.

**Targeted advisory answer.** `POST /check` gains an optional request-level `target_id`, an advisory or CVE ID, and each result then carries a `target` block with one record per stored advisory record that is the target or names it among its CVE IDs, each with a disposition (`affected`, `not_affected`, `cannot_evaluate`, `retracted`), and an `evaluated` flag that is false when the item's candidates were not all read. `check_components` takes the same `target_id` once the endpoint has it. This answers "is component X at version V affected by CVE Y" without a version comparator in any client. The rules for reading `target` (what `evaluated: false` and an empty `records` list do and do not say, and that the item's `status` stays the overall verdict) are in the plan's section 3, "Targeted advisory answer", and the tool description restates them.

`get_fix_status` was added to the requirement's list because a distribution package's fix depends on the release stream, which neither the check nor the advisory detail states per release (PLAN.md §9.4). `list_watchlists` and `list_watchlist_items` are not in the requirement's list either. Without them an agent cannot find the IDs that the write tools take, or see which components the org watches, which the requirement's orientation use case asks for. Replacing a whole watchlist, and replacing its CVE items, are CLI-only: one wrong call could empty a list of 10,000 items, and a scanner script, not an agent, is the caller.

Write tools are named one by one rather than switched on together, so a write tool a later release adds is not offered until someone names it. This answers the requirement's "a server flag enables them per deployment" over HTTP, where the deployment is the server (section 12 item 6).

**Tracked, not built: the MCP Events extension.** [SEP-3415](https://github.com/modelcontextprotocol/modelcontextprotocol/pull/3415), "Events Extension", gives agents a standard way to list event streams and receive their events. On 2026-11-14 its pull request was open and labelled `accepted`; it merged as final on 2026-11-19. The Go SDK does not implement it yet (checked on 2026-12-14), so `list_alert_events` stays an ordinary tool. It defines `events/list` and three optional delivery modes:
- **Poll** (`events/poll`): the client passes an opaque cursor and the server keeps no state per client. It fits the stateless server of section 7.2 and could be served from the same feed as `list_alert_events`, so `list_alert_events` keeps its cursor opaque and forward-only.
- **Stream** (`events/stream`): one SSE response per request. It conflicts with answering every request with one JSON object (section 7.2) and holds a connection open per agent.
- **Webhook** (`events/subscribe`): the server stores each subscription with its callback URL, secret and expiry, and must check the callback for SSRF at delivery. That is new durable state, and it duplicates the notification channels (PLAN.md §11).

Poll mode is added when the MCP SDK (section 4.1) implements the extension. Webhook mode is considered only if agents subscribe through it and a user needs updates faster than a polling interval without configuring a channel. Drasi, a CNCF sandbox project that turns database changes into agent events and has an MCP integration, was evaluated on 2026-11-14 and is not used. It reads PostgreSQL through logical replication, which gives its role every org's rows outside both tenant-isolation layers, and its MCP output has no authentication or per-client filtering.

### 7.5 Input schemas

Input schemas are narrow: enumerations are enumerated, numbers have bounds, strings have the server's length limits, IDs have patterns (`^CVE-\d{4}-\d{4,}$` where only a CVE ID is valid, UUID patterns for rule, watchlist and item IDs), and no object accepts properties it does not list. The SDK's schema inference reads only a `jsonschema` tag, as a description (`jsonschema-go` v0.4.3, `infer.go`), so these constraints cannot come from tags. Each tool sets its `InputSchema` explicitly: the schema inferred from its Go input struct, with the constraints added in code beside the struct. The SDK infers a schema only when none is set (`go-sdk`, `server.go`), and validates input against the one it has; v1.9.1 accepts an integer argument written as `3.0`, which v1.9.0 refused after validation. The generated client emits no value lists for enumerations, so each enumeration's values are written by hand beside its schema, and a test compares each list with the enumeration in `openapi.json` (section 4.2), so a schema cannot offer a value the API does not accept and fails a test when the API adds one. The rule tools' `conditions` items need the DSL's field and operator enumerations, which the rule tools slice decides (section 12 item 12); until a store-free catalog exists, each condition is an object with string `field`, `operator` and a `value`, checked by the server's validation. A test sends each tool out-of-range, wrong-enum and extra-property input and expects a refusal. No parameter is mirrored into a header (`x-mcp-header`): none is useful to an intermediary, and each one is a header the client must send and the server must check.

### 7.6 Descriptions

Each tool description states what the tool answers, the units and ranges of its numbers, and its enumerations. They are written for an agent that has never seen CVErt Ops. Key content:

- **Units.** CVSS scores are 0.0 to 10.0, and `min_cvss` compares the CVSS v4 score where a CVE has one and the v3 score otherwise; the NVD and MITRE adapters take severity from CVSS v3 first, so a severity filter and a score filter can disagree for one CVE. EPSS is a probability from 0 to 1, not a percentage. Dates are RFC 3339 in UTC. `modified_since` compares the date of the CVE's last material change: its status, severity, CVSS, CWEs, KEV or exploit flag, affected packages or affected CPEs. A change to EPSS, the description, NVD's CPE version ranges or the CNA's product data alone does not move it.
- **`check_components` statuses.** Only `not_affected` clears a version. `affected`: at least one advisory reports the version affected. `unresolved`: nothing was established as affected, but the data leaves at least one advisory undecided for this version, so this is not a clean result. `cannot_evaluate`: the check could not be completed; read `reason`. `no_advisory_found`: no advisory names the component in the data searched, which is not a statement that it is safe. `invalid`: the item could not be read; read `error`. `data_complete: false` means a feed the item depends on has not finished a full walk or has not succeeded for 7 days, so absence of an advisory means less.
- **`check_components` priority.** `priority` ranks affected advisories (`kev_ransomware`, `kev`, `epss_high`, `other`) and says nothing about whether the component is affected. `exploit_data.stale` qualifies the tiers independently of `data_complete`. The tool lists fewer advisories than the server's 100 and reports how many it left out; the listed ones are the highest-tier ones. The call does not promise every affecting advisory's ID: an advisory absent from the list is not evidence that it does not affect the component, and only the targeted advisory answer (section 7.4) settles one named advisory.
- **`check_components` reasons**, one line each, including: distro packages are named by source package (`php8.5`, not `php8.5-cli`); a .NET SDK version must be sent as the runtime version; `fix_ecosystem` of the form `Ubuntu:Pro:<release>` means the fix ships only through Ubuntu Pro; `distro_lists_fixes_only` means the distribution's feed records issued fixes only, so a clean answer is never given for it; `fix_major: same` compares leading version numbers, which is not the same as a release line.
- **`get_advisory` ranges.** Package ranges from the detail endpoint carry `introduced`, `fixed` and `last_affected`. Advisory IDs and CVE IDs differ: an advisory's `cve_ids` can be empty.
- **`get_fix_status`.** Each release is one distribution ecosystem, sub-streams included (`Ubuntu:Pro:FIPS-updates:22.04:LTS`), and each package entry has a `package_kind` (`source` or `unknown`). `lists_fixes_only` means a package the release does not list is not evidence that it is unaffected. The status vocabulary is PLAN.md §9.4's.
- **Rule tools:** the DSL's fields, operators, enumerated values and limits (100 conditions, 50 products, ten set conditions in an AND rule), from the catalog the rule tools slice decides on, so an agent can write a rule without another call; and that `validate_rule` does not check that the watchlists exist, which `dry_run_rule` with an unsaved rule does.
- **Untrusted text.** Feeds write advisory descriptions, references, CNA vendor, product and version strings, package names and CPEs; org members write rule, watchlist and key names. Every tool whose result holds such text (`get_advisory`, `search_advisories`, `get_fix_status`, `check_components`, `list_alert_events`, `list_rules`, `list_watchlists`, `list_watchlist_items`, `dry_run_rule`, `whoami`) says so, so the agent treats it as data. Cleaning is decided (section 12 item 14): free-text descriptions get the full cleaning of implementation pitfall ARCH-13 (markdown link syntax, HTML tags and control characters stripped); identifiers and version strings are returned unaltered when they can be represented, and flagged when the tool had to alter one; references stay structured URLs. `Sanitize` moves from `internal/ai` to a package that imports no store code, and both use it.

The check endpoint's own field documentation (`internal/api/check.go`) stays the authoritative text. Tests keep the descriptions from drifting: one fails when a check status, reason, warning or error code in `openapi.json` is missing from the `check_components` description, and, once the rule tools exist, one fails when a DSL field, operator or enumerated value in the DSL field catalog is missing from the `validate_rule` description. The descriptions summarise; they do not copy the server's text.

### 7.7 Results

Results are compact JSON in the MCP result's structured content, with the same JSON as one text block, as the specification asks for compatibility. A field the server can return as null keeps its null, because the server uses null to mean "not known" (`in_cisa_kev` and `epss_score` on a check advisory, for example) and that is not the same as false or zero. Where the server omits an unknown value instead (`/cves` omits a missing score), the tool writes null. Booleans are always present. Only empty lists and optional strings with no value are omitted.

**Size.** Claude Code saves a text result longer than 50,000 characters to a file instead of passing it to the model, whatever its token count. So each result has a budget set in characters, below 50,000; the MCP slice sets the exact figure and tests it. The `_meta["anthropic/maxResultSizeChars"]` key that would raise Claude Code's threshold for a tool is not used. Every list in a result carries the number of entries it omitted. Two rules from the plan's section 4 govern every cut:

- **Continuation.** A cursor a tool returns never points past an entry the caller did not receive. A list tool that cannot fit a page asks the server again for a smaller page and returns that page's cursor, never the server's cursor of the larger page. At a page of one entry it stops shrinking: it returns that entry and its cursor, cuts the entry's nested data (an alert event's matched watchlist items, which have no server-side limit) and reports how many nested entries it cut. It never loops and never drops the entry.
- **Minimum result.** Every admitted `check_components` item keeps its compact answer (`status`, `reason`, `priority`, `counts`, the completeness flags) whatever the budget; only nested evidence (listed advisories, their matched ranges) is cut, item by item, with a count of what was cut. The MCP item limit (section 7.4) is chosen so that the compact answers of a full call always fit.

`get_advisory` shortens its lists in a fixed order (references, CNA entries, CPE matches, package ranges) until it fits.

Every result carries stable IDs and, where the web UI has a page, a link:

- CVEs and advisories: `id` and `url` (`<web base>/cves/<id>`).
- Watchlists: `id` and `url` (`<web base>/watchlists/<id>`).
- Rules and alert events: `id` only. The web UI has no page for either.

Over HTTP, `<web base>` is `FRONTEND_URL` when it is an absolute URL, and otherwise the server's configured external URL (`EXTERNAL_URL`, which defaults to `http://localhost:8080`, so a deployment that has set neither gets links to localhost; `docs/client.md` says to set them); over stdio it is `CVERT_WEB_URL` (section 5.1).

Per tool:

- `whoami`: `org_id`, `org_name`, `role` (effective), `key_scope`, `tier`, `requests_per_minute`, `burst`, `key_name`, `key_expires_at`, `server_version`, and `write_tools_offered`, the write tools this caller is offered.
- `search_advisories`: per item `id`, `severity`, `cvss_v3`, `cvss_v4`, `epss`, `in_cisa_kev`, `exploit_available`, `modified`, `summary` (the description cut at 300 characters, with `summary_truncated`), `url`; and `next_cursor`.
- `get_advisory`: the list fields with the full description cut at 4,000 characters; `cve_ids`; `cwe_ids`; up to 50 affected package ranges as `{ecosystem, package, range_type, introduced, fixed, last_affected}`; up to 50 NVD CPE matches with their range bounds; up to 20 CNA product entries, each with up to 20 versions; up to 20 references as `{url, tags}`. Each list carries the number of entries it omitted.
- `check_components`: `data_complete`, the feeds that are not complete, `priority_epss_threshold`, `exploit_data`, and per item the compact answer `index`, `id`, `status`, `reason`, `error`, `priority`, `data_complete`, `component`, `counts`, then `warnings` and up to 20 advisories as `{advisory_id, cve_ids, verdict, reason, priority, fixed_version, fix_major, fix_ecosystem, severity, cvss_v3, epss, in_cisa_kev, url, matched_ranges, matched_ranges_total}`, with `advisories_omitted` (the tool's own count) beside the server's `advisories_truncated`, kept as is. `matched_ranges` holds up to 5 of the advisory's matching ranges with every bound (`introduced`, `fixed`, `last_affected`) and its evidence; `matched_ranges_total` is the server's count, so an agent can tell when ranges were left out. With `target_id`, the item's `target` block as the server returns it. `unanswered` lists only items a 422 split could not answer (section 7.8), never items cut for size.
- `get_fix_status`: `cve_id`, `cve_status`, `sources_unavailable`, and per release its ecosystem (which names the release stream), `status`, `lists_fixes_only`, `days_unfixed`, and its package entries as `{name, package_kind, source, status, fixed_version, fixed_at, fixed_at_source}`. The package kind and the release stream are never dropped.
- `list_alert_events`: per entry `id`, `rule_id`, `rule_name`, `rule_deleted`, `cve_id`, `severity`, `in_cisa_kev`, `epss`, `open`, `times_fired`, `first_fired_at`, `last_fired_at`, `matched_watchlist_items` with `matched_watchlist_items_omitted`, `url` of the CVE; and `next_after`, the cursor to pass as `after` next time. The endpoint returns a cursor on every page in feed order except a poll without `after` that matches nothing, where `next_after` is null and the agent omits `after` next time. The feed is current-state synchronisation: each entry is an event's current state after one or more changes, so the same `id` comes back after a reopen (`open: true`, a later `last_fired_at`), a resolve (`open: false`), or a move to a new CVE ID (a different `cve_id`), and several changes the agent has not read yet arrive as one entry (section 10). The description says so: an agent upserts by `id`, not by CVE, acts on a page before it stores the page's cursor, and does not filter on state when it must see resolves.
- `list_rules`: per rule `id`, `name`, `status`, `logic`, `conditions`, `watchlist_ids`; and `next_cursor`.
- `validate_rule`: `valid`, `errors` and `warnings` as `{index, field, message}`, and `is_epss_only`. An invalid rule is an ordinary result with `valid: false`, not a tool error, so the agent can read the errors and correct the rule.
- `dry_run_rule`: `match_count`, `candidates_evaluated`, `partial`, the sample CVE IDs with URLs (at most 10, the server's limit), and with `lookback_days` the server's `lookback` block.
- `list_watchlists`: per watchlist `id`, `name`, `item_count`, `url`; and `next_cursor`.
- `list_watchlist_items`: per item `id`, `item_type`, and `value` (the CVE ID, `ecosystem/package`, or the CPE); and `next_cursor`.
- `add_watchlist_item`: `item` as in `list_watchlist_items`. When the server answers 409 with problem type `urn:cvert:error:watchlist_item_exists`, `already_present: true` and the requested item's type and value, without an ID (section 12 item 11). Any other 409 is a tool error.
- `remove_watchlist_item`: `removed_item_id`.

A failed API call returns a tool error (`isError: true`), not a protocol error, with a fixed sentence naming the HTTP status, and the problem's `type`, `status`, `detail`, each error's `location` and `message`, `Retry-After` when sent, and the request ID as structured fields. The tool decides on recovery by the problem type, never by its message text, and the agent is told to do the same. A suspended org's problem (`urn:cvert:error:org_suspended`) is passed through unchanged, so the agent can tell suspension from a wrong key. The key never appears in a result.

### 7.8 Limits inside a tool call

A tool call must not stall the agent: a call that blocks for a minute looks to the agent like a hang, with no explanation. So, on both transports:

- **A deadline per call.** Every tool call has a total deadline of 50 seconds, so the agent gets this design's explanation and not the host's timeout. Codex's default tool timeout is 300 seconds in its source and 60 seconds in its documentation (`tool_timeout_sec`, read on 2026-12-14); 50 seconds is below either. When the deadline passes, the call returns a tool error saying the server is busy and to retry.
- **Sequential requests within a call.** A tool's API requests run one after another.
- **Retries.** A busy check slot (`check_busy`, `Retry-After: 1`) is retried inside the call while the deadline allows. A 429 (`rate_limited`) is returned at once as a tool error that carries the server's `Retry-After`.
- **`check_components`.** Its input is at most the MCP item limit (section 7.4), so it is one request. It splits on the candidate-limit 422 as in section 6.2, within the deadline. If the deadline passes during the splits, the call returns the items answered so far with the rest in `unanswered` and the problem "the candidate limit needs smaller calls; send these items in calls of fewer items", because the same items would split the same way on a retry. On the server's time-limit 503 it does not split: it returns a tool error that says to retry with fewer items, because a split could take another 30 seconds per half.

Over stdio, one process serves one agent host, so the process also sends one API request at a time across concurrent tool calls, in arrival order. A call whose host cancels it while it waits leaves the queue and never sends its request; a call cancelled while its request is in flight cancels that request; waiting time counts toward the call's deadline. Over HTTP, separate MCP requests may come from separate keys and orgs, so no lane is shared between them; the org rate limit and the check slot govern them as they govern any API traffic.

A tool call costs one API request, plus busy-slot retries and the requests of any 422 split; a request to a `/cves` route spends no org token, as on REST. Over stdio, the process also spends one `whoami` request at startup, repeated by the first tool call that needs the org if it failed. Over HTTP, building the server spends nothing, because the identity comes from the authenticated request (section 7.3); every MCP request that is not `tools/call` spends one org token (section 7.2); the `whoami` tool itself is an ordinary tool call and spends one, for its inner request.

### 7.9 stdio: `cvert mcp`

`cvert mcp [--enable-write-tool NAME]...` serves the package over stdio with the network client and the lane of section 7.8. `stdout` carries only MCP messages; logs go to stderr. At startup it calls `whoami`, which gives the org, the effective role and the key's scope, and builds the tool list from them as in section 7.4. A 401 or 403 there ends the process with exit code 4 or 5 and a message on stderr, which the agent host shows; a 403 with `urn:cvert:error:org_suspended` says the org is suspended, and a 401 covers a key whose creator is disabled. The server does not start in a state where every tool fails. Any other failure there (a network error, a 5xx, a 429) does not stop it: the server starts with the read tools a watch-scoped viewer could call, and the first tool call that needs the org retries `whoami` and returns its error to the agent if it fails again. An org suspended after startup gives every later call the same `org_suspended` tool error. An agent host may start before the network or the server is up, and a process that exits then stays down until the host restarts it. Write tools are registered only from a successful startup `whoami`; a process that started without one stays read-only until the host restarts it, because hosts do not reliably re-read the tool list.

A stdio bridge to the HTTP endpoint was considered in place of running the tools locally: one tool implementation, never out of step with the server. It was not chosen because it would make stdio depend on the endpoint being enabled and would add a forwarding layer that re-lists and re-dispatches every tool. Running the same package locally costs only the version skew of section 5.6.

### 7.10 Authorization profile

The endpoint authenticates the existing `cvo_` API keys as Bearer tokens. A 401 carries `WWW-Authenticate: Bearer`, without the `resource_metadata` parameter, because no Protected Resource Metadata document exists. This follows the specification's rule that authorization is optional, and does not follow its OAuth 2.1 profile, which an HTTP server SHOULD follow when it supports authorization. The consequence: agent hosts that can send a static header (Claude Code and Codex do) can connect; a host whose remote connectors only run the OAuth discovery flow cannot. Adopting the profile means CVErt Ops acting as an OAuth resource server for an authorization server, either one built into CVErt Ops or an external identity provider issuing tokens with this server as their audience. It is deferred (section 12 item 16): this work uses static `cvo_` keys. The SDK's `auth.RequireBearerToken` and `auth.ProtectedResourceMetadataHandler` would carry it when it comes.

## 8. Code layout

### 8.1 Packages

| Path | Holds |
|---|---|
| `cmd/cvert/` | cobra commands, configuration loading, output formatting, exit codes, and `cvert mcp`. |
| `internal/apiclient/gen/` | The generated client (section 4.2), committed, with its `oapi-codegen.yaml` and overlay. |
| `internal/apiclient/` | The wrapper: configuration checks (including `CVERT_CA_FILE`), the network transport that captures every response body, the stdio lane, problem-detail decoding, the error type that maps to exit codes, retries, pacing of long runs, check batching and merging. |
| `internal/apiclient/trivy/` | Trivy report reading (section 6.1). |
| `internal/mcpserver/` | Tool definitions, input structs and schemas with their enumeration value lists, result shaping and the result budget, descriptions, and the per-call log line. Built from an API client, the caller's identity, the enabled write tools and the version (section 7.1). |
| `internal/api/mcp.go` | The HTTP endpoint: route, key-only and `Origin` checks, the org token for requests that are not `tools/call`, the identity lookup (role and scope), the per-request `getServer`, and the in-process transport with its path allowlist (sections 7.2 and 7.3). The route's watch allow-list entry is in `internal/api/key_scope.go`. |

The CLI and both MCP transports share batching, retry mechanics and error mapping in `internal/apiclient`, so they cannot disagree on how a status is read. Their policies differ where section 7.8 says so, and each passes its policy to the wrapper as a value with these fields: the wait budget (2 minutes for the CLI, bounded by the call's deadline for MCP), the overall deadline (none for the CLI, 50 seconds for MCP), whether to wait on a 429 (CLI) or return it at once (MCP), whether to split on the time-limit 503 (CLI only), whether to pace long runs (CLI only, section 5.5), and whether to use the one-request lane (stdio only).

### 8.2 Build and image

- `.golangci.yml`: the `depguard` rule of section 7.3. The `go list -deps` test is a Go test in `cmd/cvert`.
- The generator in its own module, `tools/go.mod` (section 4.2); `go generate` regenerates `internal/apiclient/gen` from `openapi.json`.
- CI: build `./cmd/cvert` in a job that has no `web/dist`; regenerate the client and fail on a difference; run the tests with the Go tests. CI runs on `main` only, so each slice into `dev` runs these checks by name before it lands (the plan's section 6, verification).
- `docker/Dockerfile`: build `/cvert` beside `/cvert-ops` in the builder stage, with the commit passed in as a build argument (section 5.1), and copy it into the distroless stage. The entrypoint stays `/cvert-ops`.
- Version from `runtime/debug.ReadBuildInfo` (section 5.1); `cvert --version` prints it, and the MCP server reports it in its server info.

### 8.3 Documentation

`docs/client.md`: installation, configuration, the command list, exit codes, a scanner-to-watchlist example with `jq`, and agent host configuration examples: the HTTP endpoint with the key in an `Authorization` header, and `cvert mcp` with `CVERT_API_KEY_FILE`, so the key sits in a file of its own rather than in the host's configuration. Example host names use `example.internal`. It also says that `MCP_ENABLED` is off by default until the real-host checks pass, and how to turn it on.

The agent guide, `docs/agents.md`, served at `/api/v1/agents.md` and linked from the OpenAPI description, is the reader-facing text for agents using the REST API directly: keys and `whoami`, the viewer and watch capability matrix, check examples and the verdict table, the polling recipe, safe watchlist upkeep, errors and recovery. It is its own slice in the plan's section 5; tool descriptions summarise it and do not replace it.

## 9. Tests

Every test that reaches the API runs against a real server: the production handler from `internal/api`, a testcontainers PostgreSQL database from `testutil.NewTestDB`, CVEs from `testutil.SeedCorpus`, and users, orgs and keys created through the store, served over loopback by `httptest.NewServer`. No end-to-end test uses a mock. The server is built with the dependencies the tested routes need, which an empty `ServerDeps{}` (as in `internal/api/smoke_test.go`) does not give: an alert evaluator, without which `dry-run` answers 503, and an audit writer, flushed before any assertion on the audit log because it writes asynchronously. The org rate limiter's clock is injected, so a rate-limit test does not race the token refill; if `ServerDeps` has no way in, the plan adds a test hook.

### 9.1 No database

- **Generated client in step:** regenerating from the committed `openapi.json` produces no difference, and `openapi.json` matches the served spec (the existing drift test).
- **Wrapper obligations** (section 4.2): `items`, `cve_ids` and `watchlist_ids` are sent as `[]`, never `null`; the body of a response that fails to decode is kept; `Retry-After` is read from the response header.
- **Import boundary** (section 7.3): `go list -deps` of `./cmd/cvert` and `./internal/mcpserver` holds no denied package.
- **Configuration.** Both key settings set, neither set, a malformed key, `http://` to a non-loopback host, an unreadable key file, an unreadable `CVERT_CA_FILE` or one with no certificate: each exits 2 and sends no request. No command defines a flag whose name contains `key`.
- **Trivy reading** against golden reports (section 6.1): deduplication, the full substituted purl for `deb` and `apk` packages, `id` from the package ID, skipped packages, the warning for a report without `Packages`, and the `input_coverage` counts for each.
- **Batch splitting and merging**, as unit tests of the splitting logic: 500 and 501 items, the 900 KiB size bound, index rewriting, feed merging including a null `last_success_at`, and the `exploit_data` merge.
- **Exit code precedence:** `--fail-on` gives 11 only for a run with no operational failure; a partial or failed run keeps its own code.
- **Pacing** (section 5.5): with an injected clock, a run stays at full speed for half the burst and then at half the org's rate; a `/cves` walk is not paced.
- **Retry policy, the 422 and 503 splits, and the stop rule of section 6.2**, against an `httptest` server that returns scripted statuses. These are unit tests of the client's reaction to statuses the real server cannot be made to return on demand (a candidate-limit overrun needs more candidate rows than the seeded corpus holds; a 30-second timeout would make the test take 30 seconds), including a proxy-style 503 with no problem body, which must not split, and a 503 without a problem type, which is never read as `check_busy`.
- **Client policy:** a redirect is refused and not followed; no cookie is stored or sent; an over-limit response body is refused.
- **Input schemas** (section 7.5): each tool refuses out-of-range, wrong-enum and extra-property input; each enumeration value list equals the enumeration in `openapi.json`.
- **Descriptions** (section 7.6): every check status, reason, warning and error code in `openapi.json`, and, once the rule tools exist, every DSL field, operator and enumerated value, appears in its tool description.
- **Transport allowlist** (section 7.3): the list holds exactly the operations the MCP tools call, each present in `openapi.json`; `GET /cves/{id}/sources`, the whole-list `PUT .../items` and the CVE-only `PUT .../cve-items` are absent.
- **Result budget** (section 7.7): a `check_components` result built from a large synthetic response stays under the character budget and keeps every item's compact answer, with cut counts for its evidence; a list tool given a page too large for the budget returns a smaller page's cursor and never skips an entry; at a page of one entry it returns that entry with its nested data cut and counted.

### 9.2 CLI against a real server

The CLI's commands run in process through a `run(args, env, stdin, stdout, stderr) int` function, so tests assert the exit code and both streams.

- Each command's success path, with output compared to the server's response.
- `check` with 501 items in one input: two requests, one merged result, indexes 0 to 500.
- `check --input trivy` with a golden report against the seeded corpus.
- Exit codes on the real server: a revoked key (4), a viewer key adding a watchlist item (5), a watch key listing rules (5), a key of a suspended org on `whoami` (5, reported as suspension), an empty search (0), `cves get` of an unknown ID (3), an invalid rule in `rules validate` (10), `check --fail-on kev` with a KEV-listed affected item (11), and a request refused by the rate limit with `--max-wait 0` (6), with the limiter's clock held still. An org-scoped command spends a token on `whoami` before its own request, so the test spends the bucket down to exactly one token first and asserts that the command's own request, not its `whoami`, is the one refused (testing-pitfalls section 5, rate limit accounting).
- `events list` in feed order: a first run with no `--after` reads from the start and prints `next_cursor`; a first run that matches nothing prints `null`; a second run with that cursor prints only newer changes; a resolved event appears again with `last_match_state: false`; an event resolved and reopened between two runs appears once, open; replaying a page after an interrupted run converges; an empty run prints the same cursor back.
- `watchlists items replace --cves -` from stdin, then the same list again, reporting all unchanged; the watchlist's package and CPE items are still there afterwards. An empty input exits 2 and sends nothing; the same with `--allow-empty` clears the CVE items. Against a server without the `cve-items` route, the command fails and the watchlist is unchanged.
- `watchlists items add` of an item already on the list reports it in `already_present` and exits 0.
- In every test, a helper fails the test if the key appears in stdout or stderr.

### 9.3 MCP over HTTP against a real server

An MCP client from the SDK, using its streamable HTTP client transport with protocol 2026-07-28, against the real test server's `/api/v1/mcp`.

The acceptance cases of the plan's section 6 (twelve cases, from the tool list per key to write tools a caller may not use) are each proved by a test below or in sections 9.2 and 9.4 before the agent work is called complete.

- Each tool is called and its result checked: compact fields present, nulls kept, URLs formed, truncation counts right.
- The second acceptance criterion of section 11 as a test: for a package and version in the seeded corpus with a known affecting advisory, `check_components` alone returns whether it is affected, the highest-priority affecting advisories with each one's candidate fix and the count of those not listed, and `get_advisory` on an advisory's ID returns its ranges, `last_affected` included. Statuses `affected`, `not_affected`, `unresolved`, `invalid`, incomplete data and stale priority data are each told apart.
- A named advisory that the ordinary listing would omit is never reported as not affecting the component: without `target_id` the result says only how many advisories were not listed; with it, the `target` block gives that advisory's disposition, and `evaluated: false` for an item whose candidates were not all read.
- `get_fix_status` for a CVE with distribution data keeps each entry's `package_kind` and its release's ecosystem, sub-stream included.
- Authentication: no key gives 401 with `WWW-Authenticate: Bearer`; a revoked key gives 401; a browser session cookie gives 403; a request with an `Origin` header gives 403 and never reaches a tool; a key of a suspended org gets 403 `org_suspended` on `tools/list` and on a later `tools/call`.
- Tool list by authorization: a viewer key and a watch key each get exactly the tools of section 7.4 that their role and scope allow, and the watch key is not offered the rule tools; with `MCP_WRITE_TOOLS` empty, no key sees a write tool; with it set, a viewer key sees none and a member key (full or watch scope) sees the named ones, in the same order on every call. A watch key's `tools/list` succeeds, which proves the allow-list entry.
- Write tools at call time: with `MCP_WRITE_TOOLS` empty, a member key's `tools/call` of each write tool by name gets the unknown-tool error and the watchlist is unchanged; with one write tool named, the other is refused the same way. An unknown name in `MCP_WRITE_TOOLS` stops the server at startup.
- The guarantee of section 7.3, observed where the server records it: the org rate limit counts each tool's API requests (with the bucket spent down, a `check_components` call returns a 429 tool error, and `tools/list`, which spends an org token, is refused with 429 too); a member key's `add_watchlist_item` adds the item and the audit log has a row with the key's `api_key_id`; a session cookie's identity never reaches a tool. A tool's API client cannot reach a path outside the allowlist.
- Identity and accounting: building the server makes no `whoami` request; a `tools/list` spends exactly one org token; a `get_advisory` call spends none, as `GET /cves/{id}` spends none on REST.
- Cancellation: the test wraps the in-process transport's target handler with a gate that holds the check request until released; a client that closes the MCP request while it is held cancels the held request's context.
- Older clients: a client using 2025-11-25 with `initialize` still gets answers.
- `GET /api/v1/mcp` gives 405; with `MCP_ENABLED` unset (its default, false) the route is absent.

### 9.4 MCP over stdio

- An SDK client connected in memory to `internal/mcpserver` built with the network client, against the real test server: the same tool checks as 9.3 on a subset, write tools offered only with `--enable-write-tool` and a member key, and an unoffered write tool refused by name at call time.
- A startup with a revoked key exits 4 without serving; a startup with a key of a suspended org exits 5 with a message that names the suspension; a startup with a watch key offers no rule tool; a startup with the server unreachable serves only the read tools a watch-scoped viewer could call, and the first tool call returns the connection error.
- Two concurrent tool calls send their requests one after the other, and a call cancelled while queued sends nothing, observed by a gate in front of the test server's handler that holds the first request.
- One test builds `cvert` and runs `cvert mcp` as a child process over real stdio, to check that stdout carries only MCP messages and logs go to stderr.

### 9.5 Run cost

Go builds one test binary per package, and each test binary that calls `testutil.NewTestDB` starts one PostgreSQL container, with a cloned database per test. The CLI tests (`cmd/cvert`), the HTTP MCP tests (`internal/api`, which already starts one) and the stdio MCP tests (`internal/mcpserver`) add two containers to a full test run.

## 10. What this design needs from the parallel session

| Work here | Needs | Exact need |
|---|---|---|
| Every org-scoped CLI command, and stdio MCP startup | Requirement AUTH-5 `GET /whoami` — landed (pull request 232; `internal/api/whoami.go`) | Landed: accepts an API key and returns `api_key {id, name, role, expires_at}` and `org {id, name, role, tier, rate_limit {scope, requests_per_minute, burst}}`; applies the org membership check, so a key whose creator has left the org fails here. `api_key.scope` (`full` or `watch`) and `org.suspended` were added with scoped keys and org suspension; a key of a suspended org gets 403 `urn:cvert:error:org_suspended` on `whoami` itself. The rate limit and identity slice adds the server's build version (`dev` for a build that sets none). It counts against the org rate limit, so each org-scoped CLI invocation spends one request of the org's budget on it; `docs/client.md` says so. The HTTP MCP endpoint does not call it to learn the caller's identity; it uses the same code in process (section 7.3). Only the `whoami` tool calls it, as one ordinary request. |
| `events list` in feed order, `list_alert_events` | Requirement FEED-1, the ascending feed — landed (pull request 234, `9bcf4ab`; made a change feed by pull request 237, `43b5e2b`; `internal/api/alert_events.go`) | Landed: `order=asc&after=<cursor>&limit=<n>` lists events by `feed_seq`, a per-org position drawn from a sequence only while holding the org's transaction-scoped advisory lock. Postgres makes a commit visible before it releases the lock, so positions become visible in order and a poller that stores `next_cursor` never misses an event's latest change, with no overlap window. This avoids the out-of-order commit failure that implementation pitfall API-12 describes for sequence cursors (implementation pitfall NOTIFY-20 is the timestamp form of the same flaw, in the alert evaluator, and is not changed by this). The feed is current-state synchronisation, not a history: each event is one row, and every change to it (first fire, reopen, resolve, and the move to a new CVE ID when late binding renames an advisory) moves that row to a new position, so changes a poller has not read yet collapse into one entry showing the event's current state (`last_match_state`, `times_fired`). A poller upserts by event `id`, commits a page's effects before storing its cursor, and does not filter on state when it must see resolves. With no `after`, the feed starts from its beginning; events that existed before the feed were backfilled at negative positions, so no fixed start cursor exists. `next_cursor` is returned on every page in this order, including an empty one, except on a poll without `after` that matches nothing; the clients then poll again without `after` (sections 5.3 and 7.7). A CVE rename that collides with an existing event closes the original event instead of moving it. Retention deletes events, open ones included, with no feed entry, so a poller that kept an open event never sees it close and reconciles by listing. `limit` is at most 1,000, and 100 with `expand=rule`. `last_match_state` (only `true` or `false`; any other value is refused) and `since` are accepted in this order; a filter that excludes an entry still lets the cursor move past it (section 5.2). The cursor carries a format version, so a cursor from a later, incompatible scheme, or one without a position, is refused with 400 and problem type `urn:cvert:error:invalid_cursor` rather than misread; that is exit 8, not a distinct code, and a poller that gets it restarts from a cursor it chooses. PLAN.md now requires, before tenants who do not trust each other share an instance, that the cursor stop revealing other orgs' event volume (its value comes from one sequence shared by all orgs): either encrypted cursors or per-org positions under cursor version 2. If version 2 comes, every stored cursor is refused once, so `docs/client.md` tells poller authors how to restart. |
| Event context in `events list` and `list_alert_events` | Requirement FEED-2 `expand=cve,rule` — landed (pull request 233) | Landed: `cve {status, severity, cvss_v3_score, cvss_v4_score, in_cisa_kev, epss_score}` and `rule {name, deleted, matched_watchlist_items}`, which covers severity, KEV, EPSS and the rule name. |

All three have landed, so nothing in this design waits on the parallel session. The client slices wait on the four REST contract slices of the plan's section 5 (search and check, alert feed, watchlist items, rate limit and identity), whose behaviour this design describes as the contract.

## 11. Acceptance

Adapted from the requirement, whose example question depended on per-host findings, which section 9 of the private requirements dropped.

- A script on a timer, with only `cvert` and `jq`, can check a list of purls, poll alert events with a stored cursor, and set a watchlist's CVE items from a scanner report, without writing HTTP code.
- An agent configured with the server's MCP URL and a viewer or watch key learns from one `check_components` call whether component X at version V is affected, the highest-priority advisories that affect it with each one's candidate fix, and how many more exist than were listed (the server lists at most 100 per item and reports `advisories_truncated`; the tool lists fewer and reports its own omitted count). It reads an advisory's ranges, `last_affected` included, with a second call, `get_advisory`. The call does not promise every affecting advisory's ID; "is it affected by CVE Y" for one named advisory is answered by the targeted advisory answer (section 7.4) once that slice lands. A viewer key is offered no tool that changes anything. Section 9.3 tests this against the seeded corpus. This criterion is the plan's section 3 narrowing of the earlier one, which asked for the fix "on the same release line" and could not be answered in general.
- With write tools named in the deployment, the same agent with a viewer key is still offered none and changes nothing. With a member key, of full or watch scope, its writes succeed and appear in the audit log under its key.
- The same holds over stdio with `cvert mcp`.

## 12. Decisions

Sam delegated the open decisions on 2026-12-14. The plan's section 3 (its decision table, one row per item below, with a note on each change from this design's first recommendation) settled every item but the first. Each item gives its question in one line, then the decision. Where this design holds the detail, the item names the section.

1. **Requirements coverage.** Do sections 1 and 5 to 7 cover requirements CLI-1 and MCP-1 as amended?
   *Open with Sam* (the plan's section 8). The requirements are private, so reviewers could not check this design against them in full. The public goal in the README ("Main Goal: Easy for AI Agents to Use") is covered.

2. **Binary.** A separate `cvert` binary, or subcommands of `cvert-ops`?
   *Decided:* a separate `cvert` binary, also copied into the container image (section 3). Script hosts without Docker need a binary that `go install` can build, and the server binary cannot be built without Node.

3. **Client code.** Generated, hand-written with a conformance test, or shared types; and where does the generator run?
   *Decided:* generated with `oapi-codegen` v2.9.0 from the OpenAPI 3.1 `openapi.json`, filtered to the operations used, under a hand-written wrapper, with `oapi-codegen/runtime` v1.10.0 and the generator in its own `tools/go.mod` (section 4.2). No 3.0 document is committed. The generator settings and the wrapper's obligations are in the plan's section 9, "Facts about the generated client".

4. **MCP SDK.** The official `go-sdk`, or `mcp-go`?
   *Decided:* `github.com/modelcontextprotocol/go-sdk` v1.9.1 (section 4.1). Sam accepted its stale transitive modules on 2026-12-14 (the plan's section 7).

5. **Streamable HTTP.** Which transport is primary, and is stdio kept?
   *Decided by Sam on 2026-11-13:* streamable HTTP is primary (sections 7.1 to 7.3). stdio is kept, as the last slice, because the requirement asks for it (section 7.9).

6. **Tool set and the write switch.** Which tools are offered, and how are write tools enabled?
   *Decided:* the tools of section 7.4, with `get_fix_status` added. The tool list depends on the caller's effective role and key scope, because a watch key cannot call the rule routes. Write tools are named one by one (`MCP_WRITE_TOOLS`, `--enable-write-tool`) and offered only to callers whose role and scope allow them. Whole-list and CVE-only replace stay CLI-only.

7. **Exit codes.** What does an empty list exit with, and what does an invalid rule exit with?
   *Decided:* 0 for an empty list; 3 only for a single-resource 404; 10 for `rules validate` answering `valid: false`; 11 for `check --fail-on <tier>`; an operational failure takes precedence over 11 (section 5.4).

8. **Transport security.** How does `cvert` trust a private CA, and is plain HTTP allowed to a named host?
   *Decided:* `CVERT_CA_FILE` names a PEM file added to the system roots; no plain HTTP beyond loopback (section 5.1).

9. **Org setting.** Does the CLI take the org from configuration or from `whoami`?
   *Decided:* from `whoami` only; there is no `CVERT_ORG_ID` (section 5.1).

10. **Audit of item writes.** Are single watchlist item add and remove audited?
    *Decided:* yes, in the watchlist items slice (section 2).

11. **Watchlists fed by a scanner.** How does a scanner set a watchlist's CVE items without removing its other items, and how is a duplicate add reported?
    *Decided:* a distinct operation, `PUT /orgs/{org_id}/watchlists/{id}/cve-items` (member or above, on the watch allow-list, CVE IDs only, package and CPE rows untouched). It replaces the `?item_type=cve` query parameter this design first proposed, which the whole-list replace handler would ignore, so a server without the feature, or a misspelt parameter, would replace the whole list. A duplicate single add answers 409 with problem type `urn:cvert:error:watchlist_item_exists`, and clients read only that type as "already present". The CLI refuses an empty CVE list unless told the scan found nothing. `items remove` keeps the 404 (sections 5.2 and 7.7).

12. **DSL reference for the rule tools.** Where do the rule tools' DSL fields, operators and limits come from?
    *Deferred:* decided when the rule tools are built, since the first MCP delivery has no rule tools. The first option is a generated, store-free catalog from `ExportFieldDescriptions()` (sections 7.5 and 7.6).

13. **Sharing the org's request budget.** Do the clients pace below the org's rate?
    *Decided:* the CLI paces long org-scoped runs from `whoami`'s rate, counted on requests actually sent; the MCP tools do not pace (section 5.5).

14. **Text given to agents.** How is feed and member text cleaned before it reaches an agent?
    *Decided:* the full cleaning of implementation pitfall ARCH-13 on free-text descriptions; identifiers and version strings returned unaltered when they can be represented, and flagged when altered; references kept structured; `Sanitize` moved to a store-free package (section 7.6). There is no blanket 512-character cap on identifiers, which this design first proposed, because a cap could alter an identifier an agent passes back.

15. **PLAN.md.** Does PLAN.md gain a section on the clients?
    *Decided:* yes, a short normative section, PLAN.md §16.2 (API client CLI and MCP server, planned), with this design as the detail.

16. **MCP authorization profile.** The OAuth 2.1 profile now, or static keys?
    *Deferred:* static `cvo_` keys now (section 7.10).

17. **The endpoint's default.** Is `MCP_ENABLED` on or off by default?
    *Decided:* off (`MCP_ENABLED=false`) until the pull request that passes the real-host checks with Claude Code and Codex, which switches it on (section 7.2).

18. **Rate accounting of MCP requests.** Is an MCP request charged to the org's bucket?
    *Decided:* inner API requests are charged as today; an MCP request whose method is not `tools/call` spends one org token; the tools that call only `/cves` routes spend none, as on REST (section 7.2).

## 13. Delivery

Delivery follows the plan's section 5, a table with one row per pull request into `dev`: the slice, what it holds, and which slices it depends on. The order is REST contract fixes first, then the generated client and its wrapper, then read-only MCP over HTTP, then the CLI; the remaining MCP tools, CLI commands, the real-host checks and stdio come after those.
