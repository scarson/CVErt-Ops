# Plan: the read-only MCP endpoint over HTTP

Written 2026-12-14 by the orchestrating Claude session from the Codex collaborator's positions (its fourth reply, with file and line evidence from `origin/dev` and from the MCP Go SDK source at v1.9.1). It covers the delivery slice "MCP over HTTP, read-only" of `dev/plans/2026-12-14-agent-access-decisions-and-delivery-plan.md` section 5. That plan remains the authority for decisions and order. The 2026-11-13 design (`dev/plans/2026-11-13-api-client-cli-and-mcp-server-design.md`, sections 7.1 to 7.8, 8.1, 9.1, 9.3) holds the detail this plan refers to: what each tool answers, its result fields and its description. Where this plan and the design differ, this plan wins for this slice, and the last section lists each difference. The client it is built on is `internal/apiclient`, specified in `dev/plans/2026-12-14-generated-client-and-wrapper-plan.md`.

Nothing in this plan was run. Statements about the SDK come from reading its source, not from a probe; each pull request below confirms the ones it relies on with a test.

## What is delivered

`POST /api/v1/mcp` inside `cvert-ops serve`: streamable HTTP, stateless, one JSON object per call that expects a response. Five tools: `whoami`, `search_advisories`, `get_advisory`, `get_fix_status`, `check_components`. API keys only. The tool list is built from the caller's effective role and key scope. Registered only when `MCP_ENABLED` is true; the default is false until the real-host checks pass (their own slice).

## Three pull requests

| Pull request | Holds | Starts when |
|---|---|---|
| Groundwork | Two refactors with live callers and no new behaviour: the text cleaning function `Sanitize` moves from `internal/ai` to a package that imports no store code, with its tests, and `internal/ai` calls it there; the identity lookup that `whoami` performs for an API key (org, creator's membership, effective role, rate limit) becomes one function that `whoami` calls and the endpoint will call | The contract follow-ups are on `dev` (they edit `internal/api/whoami.go`) |
| Endpoint and identity | `internal/api/mcp.go`: route, configuration, guards, authentication, identity, rate accounting, the in-process transport, SDK construction. `internal/mcpserver`: the package foundation, the tool eligibility rule, the result renderer and the error result, and the `whoami` tool. The transport admits `GET /api/v1/whoami` only. The SDK dependency | The client wrapper is on `dev` or its branch is stable; the groundwork is on `dev` |
| Advisory and component tools | The four data tools, their projections, budgets, continuation, enum and description tests; the transport's list grows to five operations; the acceptance cases against the seeded corpus | The endpoint pull request is on `dev` |

The split puts the authentication and transport boundary in a review of its own. Both later pull requests leave the endpoint disabled by default.

## The endpoint (`internal/api/mcp.go`)

### Construction

- One `mcp.StreamableHTTPHandler` is built when the router is built. `getServer` builds a fresh `mcp.Server` per request and registers exactly the tools the caller is offered. The SDK at v1.9.1 calls `getServer` once per stateless POST that passes its initial HTTP checks (`mcp/streamable.go`; the second call in the source is the stateful path), so nothing is memoised. A test counts the calls.
- `getServer` cannot return an error, and a nil server becomes a bare refusal. So everything that can refuse happens before the SDK is called, and the resolved identity and the request's API client reach `getServer` through a private context value.
- `Server.Handler()` assigns the root `*chi.Mux` to `srv.rootRouter` before it registers routes and must not be called twice (`internal/api/server.go`). The endpoint's constructor is given that same root pointer while routes are registered; the routing tree is complete before any request is dispatched.

| Option | Setting | Why |
|---|---|---|
| `StreamableHTTPOptions.Stateless` | true | No session store |
| `JSONResponse` | true | One JSON object per answered call |
| `PropagateRequestCancellation` | true | The SDK's default is false. It propagates only for protocol revision 2026-07-28 and later, so the handler also links cancellation itself (below) |
| `MaxRequestBodyBytes` | `1 << 20` | Equal to the global body limit |
| `DisableLocalhostProtection` | true | See "Changes to earlier text" for the corrected reason |
| Session store, session timeout, keepalive | unset | |
| `ServerOptions.SchemaCache` | one `mcp.NewSchemaCache()` for the endpoint's lifetime | A server is built per request |
| `ServerOptions.SetCacheable` | sets `CacheScope = "private"` and `TTLMs = 0`, assigns fields only | The hook runs with the server's mutex held |
| `ServerOptions.Capabilities` | tools only, `ListChanged: false`, no logging capability | The SDK's defaults advertise logging and list-change support, which this endpoint does not have |
| `SupportedProtocolVersions` | the SDK's defaults | Older clients are served |

**The schema cache keys an explicit schema by pointer and never evicts.** Each tool's explicit `*jsonschema.Schema` is therefore built once, at package initialisation or endpoint construction, and the same pointer is registered on every request's server. A schema built inside `getServer` would add a cache entry per request without bound. A test registers the tools twice and compares the pointers.

The handler sets a 90-second write deadline per request with `http.ResponseController`, because the server has no global `WriteTimeout` and a tool call may run 50 seconds.

### Order of checks for one request

1. The common middleware every `/api/v1` route has: request ID, client IP, body size, metrics, the malformed-query refusal.
2. **Origin guard.** Any `Origin` header, an empty one included: 403 with a problem body that says requests with an `Origin` header are not accepted on this endpoint.
3. **Cookie guard.** An `access_token` cookie, even beside a bearer key: 403 saying the endpoint takes API keys only.
4. **Authentication, bearer only.** The endpoint has its own entry point that calls `tryAPIKeyAuth` (`internal/api/middleware_auth.go`) and never falls back to the cookie path. A missing, invalid, expired or revoked key: 401 with `WWW-Authenticate: Bearer`, which the ordinary `RequireAuthenticated` 401 does not send. `tryAPIKeyAuth` already refuses a suspended org (403 `urn:cvert:error:org_suspended`) and applies the key scope check (403 `urn:cvert:error:key_scope`); the route is added to the watch allow-list so that check passes for a watch key.
5. **Identity.** The groundwork's shared lookup, with no inner request and no rate-limit token. The key's context values are validated first: `parseRole` maps an unknown string to viewer and `capToKeyRole` reads an empty key role as a session (`internal/api/role.go`), and neither fallback may establish an MCP identity. The freshly described org's suspension is checked again.
6. **Rate accounting** (below).
7. **SDK dispatch.**

Guards 2 and 3 sit before `csrfProtect`, or a cookie would get a generic CSRF refusal first. The route is registered beside `/whoami`, outside the org route group.

| Condition | Answer |
|---|---|
| `Origin` header present | 403, explanatory detail, no problem type of its own |
| Session cookie present | 403, explanatory detail, no problem type of its own |
| No usable key | 401, `WWW-Authenticate: Bearer` |
| Org suspended | 403 `urn:cvert:error:org_suspended` (existing) |
| Scope refusal | 403 `urn:cvert:error:key_scope` (existing) |
| Creator's membership missing or deactivated, org deleted, or key context incomplete | 403 `urn:cvert:error:mcp_identity_unavailable` |
| The identity lookup fails for an operational reason | 500 `urn:cvert:error:mcp_identity_unavailable` |
| Endpoint disabled | The route is not registered: 404 |
| `GET` or `DELETE` with the endpoint enabled | 405 |

`mcp_identity_unavailable` is the one new problem type. The status tells a caller whether retrying can help: 403 will not change until someone restores the membership; 500 may. Database errors that `tryAPIKeyAuth` already answers keep their existing responses.

### Rate accounting

Decision row 18 of the delivery plan: an MCP request whose method is not `tools/call` spends one token of the caller's org bucket, and inner API requests are charged as on REST.

After identity is resolved, the handler reads the body through the existing 1 MiB limit (an over-limit body stays a 413), classifies it with the SDK's public decoder `jsonrpc.DecodeMessage`, charges, and gives the SDK a fresh reader over the same bytes. The charge is `srv.allowOrgRequest(w, orgID, orgRateLimitFromPerMinute(...))`, the call `whoami` makes, so the limiter, the 429, its `rate_limited` type and its computed `Retry-After` are the ones REST uses. The SDK has no hook that could refuse with an HTTP 429 before dispatch (`OnRequestSummary` returns nothing and runs too late).

| Request | Outer cost | Then |
|---|---:|---|
| A single `tools/call` request (a call, with an ID) | 0 | dispatched |
| Any other single request or accepted notification (`tools/list`, `initialize`, `ping`, and the rest) | 1 | dispatched |
| A notification whose method is `tools/call` | 1 | refused |
| A JSON-RPC batch | 1 | the whole batch refused with 400 |
| A body that is not a JSON-RPC message | 1 | refused |
| `subscriptions/listen` | 1 | refused with a JSON-RPC "method not found" error by the handler |
| A refusal at steps 2 to 5, or a body over the size limit | 0 | |

- Batches are refused whatever protocol version the client names: the SDK still accepts them for some old versions, and one HTTP request could otherwise hold several chargeable operations.
- `subscriptions/listen` is refused because in the SDK it forces a server-sent event stream even in JSON response mode and can wait without end. The endpoint promises no stream. The pull request confirms the method's name and behaviour in the SDK source before writing the refusal.
- A `tools/call` naming a tool the caller is not offered spends nothing: the SDK answers it as an unknown tool and no inner request is made. This follows from the decision as written and is documented, not corrected with a second tool registry.
- Inner requests: `whoami` and `check` spend their ordinary tokens on each attempt; the three `/cves` tools spend none.

### The in-process transport

An `http.RoundTripper` in `internal/api`, given the root router for route matching, an `http.Handler` to dispatch to (the same router in production; a separate parameter so tests can put an observation point in front), and the outer request's forwarding facts.

**The inner request is built new.** It takes the method, path, query and body the wrapper produced and sets `RequestURI` consistently. It carries: the caller's `Authorization` header and no other credential; the API media headers; the outer `RemoteAddr`, `X-Forwarded-For` values and forwarded protocol, so the client-IP and trusted-proxy rules give the same address; `X-Request-Id` set from `middleware.GetReqID` of the outer context, also when the server generated the ID. It does not carry: cookies, `Origin`, any MCP protocol header, the outer `Host`, the outer chi route context, or the outer authentication context values.

**Context.** The inner context starts from a clean background context with the attempt's deadline. Cancellation is linked into it from two sources with `context.AfterFunc` (with cleanup, and a check for a context that is already cancelled): the wrapper's attempt context, and the outer HTTP request's context. It is not derived from either, because that would keep their values. The earliest deadline wins. The outer link is what makes a disconnect cancel the inner request for a client on a protocol revision older than 2026-07-28, for which the SDK does not propagate cancellation. The tool call's own context is linked to the outer request in the same way, so a disconnect during a retry wait prevents the next attempt.

**Allow-list.** A request is dispatched only when `matchedRoutePattern` (`internal/api/key_scope.go`) matches it and the method and pattern are in the transport's explicit set. `keyScopeAllows` is not used for this: it treats unmatched routes differently, and the watch allow-list holds more operations than the tools call. A request to `/orgs/{org_id}/check` is refused unless `org_id` is the authenticated key's org.

| Method and matched pattern | Operation | Admitted from |
|---|---|---|
| `GET /api/v1/whoami` | `whoami` | Endpoint pull request |
| `GET /api/v1/cves` | `list-cves` | Tools pull request |
| `GET /api/v1/cves/{cve_id}` | `get-cve` | Tools pull request |
| `GET /api/v1/cves/{cve_id}/fix-status` | `get-cve-fix-status` | Tools pull request |
| `POST /api/v1/orgs/{org_id}/check` | `check-components` | Tools pull request |

**Response bound.** A small response writer records the headers and the first status and buffers the body up to one byte more than the wrapper's largest response limit (`internal/apiclient` exports its limits as constants). When a write would pass that cap, the writer keeps what fits, sets a sticky flag, cancels the inner context and returns an error to the handler. The transport then returns the response it has, status, headers and the capped body. The wrapper's own bounded read sees a body longer than the operation's limit and returns its over-limit error: one detection path, already tested in the wrapper, and never a decoded prefix. Because the transport returns a response and not an error, the wrapper cannot mistake the overflow for a failed connection and send the request again. `httptest.ResponseRecorder` is not used: it has no bound.

## The tool package (`internal/mcpserver`)

Inputs, as the design's section 7.1 says: an `*apiclient.Client`, the caller's identity (org ID, effective role, key scope), the write tools the deployment names (none exist in this slice), the web base URL for links, and a version string. No store, no database pool, no server configuration. No second client abstraction is defined: the package uses the wrapper's type.

### Eligibility

The role-and-scope predicate of the design's section 7.4 is implemented now and is what registers tools, though in this slice every valid effective role with scope `full` or `watch` gets the same five. There is no fallback list. A tool that is not offered is not registered, so calling it gets the SDK's unknown-tool answer and no inner request.

### One execution per tool call

Each tool call creates one wrapper `Execution` under one 50-second context that covers every request, wait, smaller-page request and split. The policy for MCP: a 429 `rate_limited` is returned at once; `check_busy` is retried within bounds; a candidate-limit 422 splits; a check time-limit 503 never splits. When the 50 seconds pass, the call returns a tool error that says the server is busy and to retry, with whatever partial result the tool's rules allow.

### Results

- **Budget: 48,000 characters,** measured on the compact JSON text of the result after escaping, counted in UTF-16 code units, which is what an agent host counts. The structured content and the one text block hold the same JSON, marshalled once. A final assertion on the size runs after every field and omission count is filled in.
- **Typed input, untyped output.** Tools are registered with `mcp.AddTool[In, any]` and no output schema, and return a nil typed output so the SDK leaves the rendered result as it is. The SDK infers and validates an output schema for any other output type, which would have to cover complete, partial and error shapes at once.
- **An API problem is a tool result, not a Go error.** `IsError: true`, a nil Go error, and as structured fields: the problem's `type`, `status`, `title`, `detail`, each error's `location` and `message`, `retry_after_seconds` (absent when the header was absent, zero when it was a valid zero), and `request_id`. Never the raw body, a forwarded header or the key. The wrapper's other error kinds (over-limit, undecodable, transport) each get their own stable `kind` in the same shape. A plain Go error from a handler would become an unstructured text error and lose the recovery contract.
- **What stays outside that contract:** the SDK's own input-validation and unknown-tool answers are its protocol behaviour. The tool descriptions do not promise that every refusal is an API problem.
- Nulls, omitted fields, links and text cleaning follow the design's section 7.7 and decision row 14.

### `check_components`

**Item limit: 16.** The arithmetic, from the response types in `internal/api/check.go` and the input bounds in `internal/check/input.go`:

| Part of one item's compact answer | Allowance in characters |
|---|---:|
| Caller `id`, 128 characters at up to six characters each once escaped | 768 |
| `cannot_evaluate_by_reason`, 17 keys of up to 32 characters with five-digit counts | 698 |
| Every other field name, `status`, `reason`, `priority`, the four scalar counts, a fixed error code and message, a warning, the flags and the omission counts | 561 |
| Total of a worst-case example | 2,027 |
| Reserved per item | 2,560 |

16 × 2,560 = 40,960, which leaves 7,040 of the 48,000 for the shared part: feed completeness, `exploit_data`, the threshold, the envelope, and shared failure information. The figure is a calculation from the source. The tools pull request proves it with a test that builds the worst case through the real renderer; if that test shows a larger worst case, the limit is lowered. The compact answer is never cut to keep a limit.

- **The compact answer** of every admitted item always holds `index`, the caller's `id`, `status`, `reason`, `priority`, `data_complete`, every count, `advisories_truncated`, warnings and the item's error. The root always holds the incomplete feeds and `exploit_data`.
- **The component echo is outside the guarantee.** The design lists `component` in the compact answer, but its size has no proof: the ecosystem input has no length limit, and a name and version can grow sixfold when escaped. The full normalised component is included when it fits; otherwise the item carries `component_omitted: true`. A name or version is never shortened.
- **Evidence** is cut after all compact answers are reserved: at most 20 advisories per item and 5 matched ranges per advisory, spread across items before any one item gets its lower-priority evidence. `advisories_omitted` counts what the tool cut and stays separate from the server's `advisories_truncated`; `matched_ranges_total` is kept when ranges are cut.
- **A stopped split** keeps the answered items and lists the unanswered ones with index, `id`, whether each was sent, and a reference to one shared copy of the failure, not sixteen copies.
- The evaluator leaves `not_affected` records out of the advisory list on purpose (`internal/check/evaluate.go`). An advisory absent from the list says nothing, and the description says so.

### `search_advisories`

Inputs: `query` (sent as `q`), `severity` (a list, sent comma-separated), `in_cisa_kev`, `kev_ransomware_use`, `kev_added_since` (`YYYY-MM-DD`), `ecosystem`, `package_name` (requires `ecosystem`), `cwe_id`, `modified_since` (sent as `date_from`: a date or an RFC 3339 timestamp with an offset), `min_cvss` (0 to 10, sent as `cvss_min`), `min_epss` (0 to 1, sent as `epss_min`), `limit` (1 to 50, default 20), `cursor`. The tool formats the numbers and sends an explicit zero or false. Left out: `date_to`, both score maxima, `exploit_available`.

`severity` is not an enumeration: the server compares stored feed text without regard to case, `unknown` is a literal value, and no value selects a CVE with no severity. The items are bounded strings and the description lists the documented values. Ecosystems and release streams are strings for the same reason.

Continuation: when a page does not fit the budget, the tool asks again with the same cursor and a smaller `limit` until it fits, and returns the cursor of the page it presents. At one entry it cuts that entry's nested content with counts.

### `get_advisory`

Input: `id`, which may be an advisory ID that is not a CVE ID. The result has no `cve_ids`: the detail endpoint does not return them, and the check result carries them per advisory. Lists are shortened in the design's fixed order, each with its omitted count.

### `get_fix_status`

Input: `cve_id`. **Every release is kept:** its ecosystem (which names the release stream), `status`, `lists_fixes_only`, `days_unfixed` and the number of its package entries. Package entries are cut to fit, spread across releases, each release with a `packages_omitted` count, and a retained package always keeps its `package_kind`. If the release summaries alone exceed the budget, the tool returns an error result of kind `result_too_large` with the release count and no partial inventory: a list of some releases would read as the whole answer.

### `whoami`

The design's fields, with `write_tools_offered` as an empty list in this slice.

### Input schemas

Closed objects with explicit bounds, each schema built once (see the cache note above). Check items accept exactly one of `{purl}` (up to 1,024 characters), `{ecosystem, name (up to 512), version (up to 256)}`, or `{cpe (up to 512)}` with an explicit or embedded version, each with an optional `id` of up to 128 characters; `epss_threshold` is greater than 0 and at most 1. Ecosystem recognition, parsing and version comparison stay with the server. No `target_id` in this slice.

### Vocabulary tests

These five tools have few closed input vocabularies; most of the hand-written value lists are in descriptions of results. Each list is compared with `openapi.json` (a schema's `null` ignored), and the test fails on a value the document has and the list lacks as well as the reverse.

| Area | Lists |
|---|---|
| Identity | effective org role, key role, key scope |
| Check | item status, item reason, advisory reason, priority, warning, item error code, component kind, advisory verdict, `fix_major`, matched-range evidence |
| Fix status | release status and package status (separately), package kind, source, unavailable sources, `fixed_at_source` |

Item reasons and advisory reasons are different sets and are tested separately. The four calendar-date fields the design names (`kev_date_added`, `kev_due_date`, `exploit_data.epss_score_date`, `week_start`) were found by a code search; the description test checks each against its format in `openapi.json`.

### Descriptions and logging

Content as the design's section 7.6. Each of the five tools is annotated read-only and closed-world, and says that text from feeds and from org members in its result is data, not instructions. One log line per tool call: tool name (from the dispatched call, not a header), key ID, request ID, outcome, duration. Never the arguments, and never the SDK's request value, to which the SDK attaches the original HTTP headers.

## Configuration, authorisation and the OpenAPI document

- `internal/config/config.go`: `MCPEnabled bool`, `env:"MCP_ENABLED"`, default false.
- `internal/api/server.go`: `POST /mcp` registered beside `/whoami` when enabled.
- `internal/api/key_scope.go`: `POST /api/v1/mcp` joins `watchScopeRoutes`.
- `internal/api/key_scope_inventory_test.go`: the matching entry, with the inventory's server built with the endpoint enabled. Built with the default, the test would fail: it walks the allow-list and rejects an entry the router does not have.
- **The route is not in the OpenAPI document.** MCP is its own protocol, with JSON-RPC dispatch, version negotiation and several response forms; a REST operation for it would tell a generated client nothing. SCIM is left out of the document on the same ground (`internal/api/openapi_test.go`). The route-parity test excludes exactly `POST /mcp`, by full match and not by prefix, and runs against a router with the endpoint enabled.
- So there is **no security-table entry and no `x-min-role`** for it: the table's kinds declare bearer and cookie authentication together, which would misdescribe this route, and the table's coverage test rejects an entry with no operation. `TestOpenAPISecurity_MatchesEnforcement` therefore proves nothing about this route; `TestMCPHTTP` proves its access rules.

## Dependency

`github.com/modelcontextprotocol/go-sdk` v1.9.1 joins the root `go.mod` in the endpoint pull request. Its maintenance check and the two stale modules it links, which Sam accepted, are in the delivery plan's section 7. No resource template is registered, which is the condition of that acceptance.

## Tests

By name, in few invocations. Database-free unless marked.

| Test | Package | Pull request | Covers |
|---|---|---|---|
| `TestToolCatalog` | `internal/mcpserver` | Endpoint, extended by tools | The exact tool set per role and scope, fixed order, annotations, no write tool, schema pointers reused, vocabulary lists, descriptions |
| `TestToolResults` | `internal/mcpserver` | Endpoint (`whoami`, errors), extended by tools | Projections, nulls, cleaning, links, structured and text content equal, typed problems, check verdicts and freshness, worst-case sizes |
| `TestResultContinuation` | `internal/mcpserver` | Tools | Smaller pages from the same cursor, the cursor of the presented page, one oversized entry, no skipped entry, partial check results |
| `TestDependencyBoundary` | `internal/mcpserver` | Endpoint | `go list -deps` reaches no store or server package |
| `TestMCPTransport` | `internal/api` | Endpoint, extended by tools | The allow-list equal to an independent list of operation IDs resolved through `openapi.json`; refused before dispatch: sources, the endpoint itself, both replaces, an admin route, an unmatched route, a wrong method, another org; a clean inner context; peer address and request ID forwarded; the response cap; cancellation from both links |
| `TestMCPProtocol` | `internal/api` | Endpoint | Enabled and disabled registration; the Origin and cookie guards and their order against the CSRF check; classification and cost of each row of the accounting table; batch and notification handling; the SDK's media-type and protocol-header refusals; the count of `getServer` calls |
| `TestMCPHTTP` | `internal/api`, **database** | Endpoint (identity, accounting, `whoami`), extended by tools | Below |

`TestMCPHTTP` is one test with subtests over one real server, one database and, from the tools pull request on, the seeded corpus. The server is configured before its single `Handler()` call. The success path uses the pinned SDK's own client, because a request under the 2026-07-28 revision must carry protocol headers that match its body; raw HTTP is used only for requests that are malformed on purpose.

1. Viewer, watch and higher-role keys each list exactly the five tools and call each one. A tool that does not exist is refused.
2. No key, a revoked key, a key whose creator lost membership, an injected lookup failure, an org suspended at the start, and an org suspended between a list and a call.
3. A seeded affected component with its candidate fix, and the advisory's detail with `last_affected`. Not affected, unresolved, invalid, incomplete feeds, stale exploit data.
4. An advisory missing from a deliberately shortened list never reads as cleared.
5. A distribution's fix status keeps the release stream and the package kind.
6. One discovery request spends one token; identity spends none; an advisory read spends none; `whoami` and a check spend their inner tokens; an outer refusal is an HTTP 429 and an inner one is a tool error carrying `Retry-After`.
7. An inner request held at a gate, the outer client disconnects, the inner request is cancelled: once under the current protocol revision and once under 2025-11-25.
8. A current-revision exchange and a 2025-11-25 `initialize`, list and call.

Acceptance cases of the delivery plan's section 6 that this slice proves: 1, 2, 3, 5 and 8. **Case 4 is proved only in its negative half** (absence from a list never clears): telling apart its four named-advisory outcomes needs `target_id`, which is the next slice, and the tools pull request says so.

Each pull request also runs once, in the same invocation as its own tests and with `GENERATE_OPENAPI` unset, the five spec and inventory guards (`TestOpenAPISpec`, `TestOpenAPISpec_MatchesRoutes`, `TestOpenAPISecurity_TableCoversEveryOperation`, `TestKeyScopeRouteInventory`, `TestResponseEncoding`). Only `TestMCPHTTP` needs a container.

## Changes this plan makes to earlier text

- **The design's reason for turning off the SDK's localhost check (section 7.2) is wrong in one detail.** The check reads `http.LocalAddrContextKey`, the server's own address on the connection, not the peer's. It refuses a request when the server listens on loopback and the `Host` is not a localhost name, which is the case of a backend bound to loopback behind a proxy that keeps the public `Host`. A proxy that connects to a non-loopback listener does not trigger it. The setting stays (`DisableLocalhostProtection: true`), because that deployment is supported and every request needs a bearer key while cookies and any `Origin` are refused; the design's sentence is corrected in the same pull request as this plan, and the endpoint pull request tests the proxy case.
- **The delivery plan's handoff note expected a security-table entry for the route.** There is none, because the route is not in the OpenAPI document.
- **The design's compact check answer includes `component`.** It is outside the size guarantee and may be replaced by `component_omitted`.
- **The design gives `get_fix_status` no rule for a result over the budget.** This plan adds one: every release kept, packages cut with counts, an explicit error when the release summaries alone do not fit.
- **The design says the endpoint answers every call with one JSON object and opens no stream.** That needs the explicit refusal of `subscriptions/listen` and the explicit capabilities above; the SDK's defaults would not give it.
- **The design links cancellation through `PropagateRequestCancellation` and qualifies it by protocol revision.** This plan adds the handler's own link from the outer request, which removes the qualification for the inner request: a disconnect cancels it under any revision.
- **The client plan** gains one line for the wrapper: its response limits are exported constants, which the in-process transport reads.

## Open, for the pull requests to settle and report

- The name and exact behaviour of `subscriptions/listen` in the SDK at v1.9.1.
- Whether the worst-case test confirms 2,560 characters per item.
- Whether a 2025-11-25 client, served through the SDK's temporary session, meets any difference in the accounting table.
- The request headers and timeouts of Claude Code and Codex against a running endpoint belong to the real-host checks slice, not to this one.
