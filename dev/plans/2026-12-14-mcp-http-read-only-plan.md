# Plan: the read-only MCP endpoint over HTTP

Written 2026-12-14 by the orchestrating Claude session from the Codex collaborator's positions (its fourth reply, with file and line evidence from `origin/dev` and from the MCP Go SDK source at v1.9.1). It covers the delivery slice "MCP over HTTP, read-only" of `dev/plans/2026-12-14-agent-access-decisions-and-delivery-plan.md` section 5. That plan remains the authority for decisions and order. The 2026-11-13 design (`dev/plans/2026-11-13-api-client-cli-and-mcp-server-design.md`, sections 7.1 to 7.8, 8.1, 9.1, 9.3) holds the detail this plan refers to: what each tool answers, its result fields and its description. Where this plan and the design differ, this plan wins for this slice, and the last section lists each difference. The client it is built on is `internal/apiclient`, specified in `dev/plans/2026-12-14-generated-client-and-wrapper-plan.md`.

Nothing in this plan was run. Statements about the SDK come from reading its source, not from a probe; each pull request below confirms the ones it relies on with a test.

## What is delivered

`POST /api/v1/mcp` inside `cvert-ops serve`: streamable HTTP, stateless, one JSON object per call that expects a response. Five tools: `whoami`, `search_advisories`, `get_advisory`, `get_fix_status`, `check_components`. API keys only. The tool list is built from the caller's effective role and key scope. Registered only when `MCP_ENABLED` is true; the default is false until the real-host checks pass (their own slice).

## Three pull requests

| Pull request | Holds | Starts when |
|---|---|---|
| Groundwork | Two refactors with live callers and no new behaviour: the text cleaning function `Sanitize` moves from `internal/ai` (which defines and tests it) to a package that imports no store code, its tests move with it, and its production caller, `internal/api/ai.go`, calls it there; the identity lookup that `whoami` performs for an API key (org, creator's membership, effective role, rate limit) becomes one function that `whoami` calls and the endpoint will call | The contract follow-ups are on `dev` (they edit `internal/api/whoami.go`) |
| Endpoint and identity | `internal/api/mcp.go`: route, configuration, guards, authentication, identity, rate accounting, the in-process transport, SDK construction. `internal/mcpserver`: the package foundation, the tool eligibility rule, the result renderer and the error result, and the `whoami` tool. The transport admits `GET /api/v1/whoami` only. The SDK dependency | The client wrapper is on `dev` or its branch is stable; the groundwork is on `dev` |
| Advisory and component tools | The four data tools, their projections, budgets, continuation, enum and description tests; the transport's list grows to five operations; the acceptance cases against the seeded corpus | The endpoint pull request is on `dev` |

The split puts the authentication and transport boundary in a review of its own. Both later pull requests leave the endpoint disabled by default.

**The groundwork's identity extraction is small.** `describeOrg` (`internal/api/whoami.go`) already reads the membership, the org, the role and the rate limit. What is extracted is the step before it, collecting and validating the authenticated key's context values, and the shared call with outcomes a caller can tell apart: found; no key context; identity unavailable (membership missing or deactivated, or org gone, as one outcome, because the membership query joins the organisation and the two causes cannot be told apart reliably); lookup failed. Three things stay with their callers and do not move into the shared function: the `allowOrgRequest` charge, `whoami`'s second key lookup for the key's name and expiry, and any HTTP response. `whoami` answers exactly as before, including the deactivated-membership case its tests cover.

**The shared lookup does not judge stored role strings; the endpoint does.** Neither `api_keys.role` nor `org_members.role` has a database constraint, only the HTTP handlers validate what they write, and `whoami` today describes a key whose stored role is not a key role through the fallbacks (a test fixture creates an owner key through the store and expects 200). So a found identity carries the key's role, its scope and the creator's membership role as stored, beside the effective role, and the endpoint pull request applies the strict rule to them: a key role and scope that key creation accepts, together, and a membership role that is one of the four. A found identity that fails the rule is the 500 row of the table below. Two things come before that rule: a suspended org found by the lookup answers the suspension 403 first, and a stored scope that is not a scope at all never reaches identity, because `tryAPIKeyAuth`'s scope check answers 403 `urn:cvert:error:key_scope` (only a recognised scope stored with a role that key creation would not pair with it gets the 500). The brief for the groundwork is `docs/handoffs/2026-12-14-agent-access/mcp-groundwork-brief.md`. `Sanitize` keeps its behaviour, the cases its tests document as unhandled included, and no forwarding function is left behind. Nothing else moves ahead of the endpoint pull request: the bounded writer, the schemas, the classification and the configuration switch would have no caller.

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

1. The first common middleware every request passes: request ID, client IP, body size, metrics.
2. **Origin guard.** Any `Origin` header, an empty one included: 403 with a problem body that says requests with an `Origin` header are not accepted on this endpoint.
3. **Cookie guard.** An `access_token` cookie, even beside a bearer key: 403 saying the endpoint takes API keys only.
4. The rest of the common middleware, as for every route: `csrfProtect`, then the two query-string refusals, each a 400 before any route is matched: `rejectAPIKeyQueryParams` (`internal/api/middleware_apikey_query.go`, a credential in the query string) and the malformed-query refusal the contract follow-ups add beside it.
5. **Authentication, bearer only.** The endpoint has its own entry point that calls `tryAPIKeyAuth` (`internal/api/middleware_auth.go`) and never falls back to the cookie path. A missing, invalid, expired or revoked key: 401 with `WWW-Authenticate: Bearer`, which the ordinary `RequireAuthenticated` 401 does not send. `tryAPIKeyAuth` already refuses a suspended org (403 `urn:cvert:error:org_suspended`) and applies the key scope check (403 `urn:cvert:error:key_scope`); the route is added to the watch allow-list so that check passes for a watch key.
6. **Identity.** The groundwork's shared lookup, with no inner request and no rate-limit token. The lookup checks first that the key's five context values are present and of the right types. The stored key role, scope and membership role are judged only after the lookup reports a found identity, so a key with an invalid stored role whose creator's membership is gone gets the 403, not the 500: `parseRole` maps an unknown string to viewer and `capToKeyRole` reads an empty key role as a session (`internal/api/role.go`), and neither fallback may establish an MCP identity. The freshly described org's suspension is checked again.
7. **Rate accounting** (below).
8. **SDK dispatch.**

Guards 2 and 3 sit before `csrfProtect`, or a cookie would get a generic CSRF refusal first. `csrfProtect` is global middleware, so the two guards are one middleware registered ahead of it that acts only on `POST /api/v1/mcp` and only when the endpoint is enabled; every other request, and every request while the endpoint is disabled, passes through it untouched. The route is registered beside `/whoami`, outside the org route group. Steps 5 to 8 are the route's own handler chain.

| Condition | Answer |
|---|---|
| `Origin` header present | 403, explanatory detail, no problem type of its own |
| Session cookie present | 403, explanatory detail, no problem type of its own |
| No usable key | 401, `WWW-Authenticate: Bearer` |
| Org suspended | 403 `urn:cvert:error:org_suspended` (existing) |
| Scope refusal | 403 `urn:cvert:error:key_scope` (existing) |
| Creator's membership missing or deactivated, or org deleted | 403 `urn:cvert:error:mcp_identity_unavailable` |
| The identity lookup fails for an operational reason, the authenticated key's context is incomplete, or a stored key role, scope or membership role is not one the application writes (server invariants, not something a caller can restore) | 500 `urn:cvert:error:mcp_identity_lookup_failed` |
| A query string the common middleware refuses (a credential parameter, or malformed) | 400, before authentication and before routing, enabled or not |
| Endpoint disabled, and the common middleware accepted the request | The route is not registered: 404 |
| `GET` or `DELETE` with the endpoint enabled, and the common middleware accepted the request | 405 |

These are the two new problem types. `mcp_identity_unavailable` will not change until someone restores the membership; `mcp_identity_lookup_failed` may succeed on a retry. They are two types and not one type with two statuses because the shared problem writer takes a problem's title from its status (`internal/api/contract.go`), and RFC 9457 asks for one stable title and one documented status per type. Neither detail carries a database error. Database errors that `tryAPIKeyAuth` already answers keep their existing responses.

### Rate accounting

Decision row 18 of the delivery plan: an MCP request whose method is not `tools/call` spends one token of the caller's org bucket, and inner API requests are charged as on REST.

After identity is resolved, the handler reads the body through the existing 1 MiB limit (an over-limit body stays a 413), classifies it with the SDK's public decoder `jsonrpc.DecodeMessage`, charges, and gives the SDK a fresh reader over the same bytes. The charge is `srv.allowOrgRequest(w, orgID, orgRateLimitFromPerMinute(...))`, the call `whoami` makes, so the limiter, the 429, its `rate_limited` type and its computed `Retry-After` are the ones REST uses. The SDK has no hook that could refuse with an HTTP 429 before dispatch (`OnRequestSummary` returns nothing and runs too late).

| Request | Outer cost | Then |
|---|---:|---|
| A single `tools/call` request (a call, with an ID) | 0 | dispatched |
| Any other single request or accepted notification (`tools/list`, `initialize`, `ping`, and the rest) | 1 | dispatched |
| A notification whose method is `tools/call` | 1 | refused |
| A JSON-RPC batch | 1 | the whole batch refused with 400 |
| A JSON-RPC response (an object with an ID and no method, which the decoder returns as its own type) | 1 | refused with 400 |
| A body that is not a JSON-RPC message | 1 | refused |
| `subscriptions/listen` | 1 | refused by the handler as an unsupported method (below) |
| A refusal at steps 2 to 6, or a body over the size limit | 0 | |

The classification switches on the decoded message's type and treats anything that is not a request as refused: a decode that succeeds is not always a request.

- Batches are refused whatever protocol version the client names: the SDK still accepts them for some old versions, and one HTTP request could otherwise hold several chargeable operations.
- `subscriptions/listen` (`mcp/protocol.go` in the SDK) is refused because the SDK answers it with a server-sent event stream even in JSON response mode (`mcp/streamable.go`), and the endpoint promises no stream. With the capabilities above the SDK would acknowledge an empty subscription and return at once, not wait; the stream alone is the reason. The refusal follows the SDK's own mapping for an unknown method: for a call under protocol revision 2026-07-28 or later, HTTP 404 with `Content-Type: application/json` and a JSON-RPC error `-32601` that echoes the request's ID in its original JSON type; for a call under an older revision, HTTP 400, as the SDK's preflight answers unknown legacy methods; for a notification, an HTTP refusal with no JSON-RPC response object, because a response must not be invented for a message without an ID. The token is spent first, so an empty bucket still answers 429. An SDK client connecting to this endpoint does not send the method, because the endpoint advertises nothing to subscribe to.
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

**Response bound.** A small response writer buffers what the handler writes, up to one byte more than the wrapper's limit for the operation being dispatched: the transport knows the operation from its allow-list, and `internal/apiclient` exports its two limits as constants (64 MiB for a check, 16 MiB otherwise). The transport then returns the response it has, and the wrapper's own bounded read sees a body one byte longer than the limit and returns its over-limit error. That is one detection path, the same one a network response takes, and never a decoded prefix. Because the transport returns a response and not an error, the wrapper cannot mistake the overflow for a failed connection and send the request again. The writer's rules:

- The buffer grows with the writes. Nothing is allocated at the cap in advance.
- The first status and the headers at that moment are committed; a write with no status commits 200; a later `WriteHeader` changes nothing. (After a failed or cancelled write huma tries to set status 499, which must not replace a committed 200.)
- The byte at limit plus one is kept: without it a truncated body would appear to fit.
- After the cap is reached the writer discards further bytes and reports them as written, so the handler does not log a write failure for an expected refusal, and it cancels the inner dispatch context only. It does not cancel the wrapper's attempt or the tool call, or the wrapper would report a cancellation in place of the size error. The returned body stays readable after that cancellation.
- chi's `Recoverer` on the root router turns an ordinary handler panic into a 500, which the rules above carry. It re-panics `http.ErrAbortHandler`, and here the dispatch runs in a goroutine of the SDK, not of the HTTP server, so the transport recovers that one value at the dispatch boundary. If the cap had been reached, the over-limit response stands. Otherwise the transport returns an error that says the handler aborted, which the wrapper never retries (it is not a network failure), and never a partial body that could read as a success.
- The cap bounds the transport's buffer, not the handler's own memory: both response paths marshal the whole value before the first write (`internal/api/contract.go`, `internal/api/openapi_spec.go`), and a check releases its slot before it writes. The endpoint pull request says so in a comment and does not claim more.

`httptest.ResponseRecorder` is not used: it has no bound.

## The tool package (`internal/mcpserver`)

Inputs, as the design's section 7.1 says: an `*apiclient.Client`, the caller's identity (org ID, effective role, key scope), the write tools the deployment names (none exist in this slice), the web base URL for links, and a version string. For its log line it is also given, as plain values, the key ID and the outer request's ID; it does not read API-private values out of a context. No store, no database pool, no server configuration. No second client abstraction is defined: the package uses the wrapper's type.

### Eligibility

The role-and-scope predicate of the design's section 7.4 is implemented now and is what registers tools, though in this slice every valid effective role with scope `full` or `watch` gets the same five. There is no fallback list. A tool that is not offered is not registered, so calling it gets the SDK's unknown-tool answer and no inner request.

### One execution per tool call

Each tool call creates one wrapper `Execution` under one 50-second context that covers every request, wait, smaller-page request and split. The policy for MCP: a 429 `rate_limited` is returned at once; `check_busy` is retried within bounds; a candidate-limit 422 splits; a check time-limit 503 never splits. When the 50 seconds pass, the call returns a tool error that says the server is busy and to retry, with whatever partial result the tool's rules allow. A check run can also end with a nil Go error and unanswered items: under this policy an unsplit time-limit 503 is recorded in `CheckRun.Unanswered` with its cause and the batch runner returns nil. The check tool therefore reads `Unanswered` on every run, never the error alone, before it reports any item.

### Results

- **Budget: 48,000 characters,** measured on the compact JSON text of the result after escaping, counted in UTF-16 code units, which is what an agent host counts. The structured content and the one text block hold the same JSON, marshalled once. A final assertion on the size runs after every field and omission count is filled in.
- **Typed input, untyped output.** Tools are registered with `mcp.AddTool[In, any]` and no output schema, and return a nil typed output so the SDK leaves the rendered result as it is. The SDK infers and validates an output schema for any other output type, which would have to cover complete, partial and error shapes at once.
- **An API problem is a tool result, not a Go error.** `IsError: true`, a nil Go error, and as structured fields: the problem's `type`, `status`, `title`, `detail`, each error's `location` and `message`, `retry_after_seconds` (absent when the header was absent, zero when it was a valid zero), and `request_id`. Never the raw body, a forwarded header or the key. The wrapper's other error kinds each get their own stable `kind` in the same shape: as built, there are six typed kinds besides the problem (`TransportError`, `BodyTooLargeError`, `RedirectError`, `DecodeError`, `InputError`, `AttemptRefusedError`), and a bare `context.Canceled` or `context.DeadlineExceeded`, which the wrapper returns directly. A plain Go error from a handler would become an unstructured text error and lose the recovery contract.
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

- **The compact answer** of every answered item always holds `index`, the caller's `id`, `status`, `reason`, `priority`, `data_complete`, every count, `advisories_truncated`, warnings and the item's error. An item the server did not answer has no verdict to keep: it is listed in `unanswered` (next bullets), never given a made-up status.
- **The root** holds the incomplete feeds, `exploit_data` and `priority_epss_threshold` when at least one batch was answered. When none was (one component over the candidate limit is enough), the wrapper's merged result has no such fields and the tool result omits them too, with `answered: 0`; their absence then means "not known", and the description says so.
- **Failure information is bounded, and a partial check result is not a standalone error result.** A partial check result is an error result too (`IsError: true`), but its envelope has the whole 48,000-character budget, of which 4,000 are reserved for its list of causes, also when no item was answered; the 4,000-character limit on a whole result applies only to an error result that carries no answers. Every such standalone error result, and the cause list of a stopped run, is cut to at most 4,000 characters: `request_id` to 128 characters (the server echoes a caller-supplied `X-Request-Id` unchanged, so it has no bound of its own), `detail` to 1,000, at most ten `errors` entries with `location` and `message` cut to 256 and 512, each cut marked by a `..._truncated` flag or an `errors_omitted` count. This is what makes the 7,040-character shared allowance a bound; the worst-case test covers a full call that stopped with the largest failure.
- **The component echo is outside the guarantee.** The design lists `component` in the compact answer, but its size has no proof: the ecosystem input has no length limit, and a name and version can grow sixfold when escaped. The full normalised component is included when it fits; otherwise the item carries `component_omitted: true`. A name or version is never shortened.
- **Evidence** is cut after all compact answers are reserved: at most 20 advisories per item and 5 matched ranges per advisory, spread across items before any one item gets its lower-priority evidence. `advisories_omitted` counts what the tool cut and stays separate from the server's `advisories_truncated`; `matched_ranges_total` is kept when ranges are cut.
- **Items are unanswered for more reasons than a candidate-limit split,** which is the only one the design names: the wrapper as built also leaves items unanswered after a time limit that may not be split (a sibling split can still run), after a response it refuses to decode (valid siblings kept, the run stopped), and after an operational stop. In every case the result is an error result (`IsError: true`) that still carries the answered items, and the indexes of the answered and the unanswered items are disjoint and together are the indexes sent. A compact answer too large to present is treated the same way: that item is unanswered with a fixed cause, and no verdict of it is shown.
- **A stopped run** keeps the answered items and lists the unanswered ones with index, `id`, whether each was sent, and a reference into a list of distinct causes. A split can end with several different failures (single items over the candidate limit, then an operational stop), so the causes are a list, identical ones stored once, and each unanswered item points at its own. The list as a whole is cut to the 4,000 characters above, in a fixed order with a count for each cut (error entries past the first two of a cause, then each `detail`, then causes past the fourth, whose items then point at an "omitted" marker); the tools pull request sets the per-field figures and the worst-case test proves the total.
- The evaluator leaves `not_affected` records out of the advisory list on purpose (`internal/check/evaluate.go`). An advisory absent from the list says nothing, and the description says so.

### `search_advisories`

Inputs: `query` (sent as `q`), `severity` (a list, sent comma-separated), `in_cisa_kev`, `kev_ransomware_use`, `kev_added_since` (`YYYY-MM-DD`), `ecosystem`, `package_name` (requires `ecosystem`), `cwe_id`, `modified_since` (sent as `date_from`: a date or an RFC 3339 timestamp with an offset), `min_cvss` (0 to 10, sent as `cvss_min`), `min_epss` (0 to 1, sent as `epss_min`), `limit` (1 to 50, default 20), `cursor`. The tool formats the numbers and sends an explicit zero or false. Left out: `date_to`, both score maxima, `exploit_available`.

`severity` is not an enumeration: the server compares stored feed text without regard to case, `unknown` is a literal value, and no value selects a CVE with no severity. The items are bounded strings and the description lists the documented values. Ecosystems and release streams are strings for the same reason.

Continuation: when a page does not fit the budget, the tool asks again with the same cursor and a smaller `limit` until it fits, and returns the cursor of the page it presents. At one entry it cuts that entry's nested content with counts.

### `get_advisory`

Input: `id`, which may be an advisory ID that is not a CVE ID. The result has no `cve_ids`: the detail endpoint does not return them, and the check result carries them per advisory. Lists are shortened in the design's fixed order, each with its omitted count.

### `get_fix_status`

Input: `cve_id`. The server sets no bound on the number of releases (one per distinct ecosystem among the CVE's source rows, `internal/fixstatus/assemble.go`), so the result needs rules for a large one:

1. **Every release is kept:** its ecosystem (which names the release stream), `status`, `lists_fixes_only`, `days_unfixed` and `package_entry_count`, the number of its package entries (entries, not distinct package names: one package can have a statement from each source). The root keeps `cve_status` and `sources_unavailable`.
2. Package entries are cut to fit. A release's status is the worst status among its entries, and entries are ordered by name, so an alphabetical prefix could show only fixed packages under a release marked as affected with no fix. The cut therefore keeps first, for each release, at least one entry that explains the release's status, then spreads the remaining room across releases, keeping the entries of one package together where it can: two sources can disagree about one package, and showing one statement alone could read as settled.
3. A retained entry always keeps its `package_kind` and `source`.
4. When anything is cut, the root says so (`packages_omitted_total`) as well as each release (`packages_omitted`), and the description says that an omitted package's status cannot be inferred from its release's status and that `GET /api/v1/cves/{id}/fix-status` returns the whole inventory.
5. If the release summaries alone exceed the budget, the tool returns an error result of kind `result_too_large` with the release count and no partial inventory: a list of some releases would read as the whole answer.

The tool takes no package argument in this slice, as the REST operation takes none.

### `whoami`

The design's fields, with `write_tools_offered` as an empty list in this slice. `org_name` and `key_name` are free text with no bound of their own (key creation requires only a non-blank name, and the column is unbounded text), so each is cleaned and cut at 256 characters with an `org_name_truncated` or `key_name_truncated` flag; the "Failure information is bounded" rule under `check_components` covers this tool's error results as it does every tool's.

### Input schemas

Closed objects with explicit bounds, each schema built once (see the cache note above). Check items accept exactly one of `{purl}` (up to 1,024 characters), `{ecosystem (up to 128), name (up to 512), version (up to 256)}`, or `{cpe (up to 512)}` with an explicit or embedded version, each with an optional `id` of up to 128 characters; `epss_threshold` is greater than 0 and at most 1. The server sets no length limit on `ecosystem`; the tool's schema does, because without one a single schema-valid item could exceed the wrapper's 900 KiB request bound. With every field bounded, sixteen items at six characters per escaped character come to about 108 KiB for the package URLs and IDs alone (16 × (1,024 + 128) × 6 bytes), far inside that bound and the 1 MiB body limit. Ecosystem recognition, parsing and version comparison stay with the server. No `target_id` in this slice.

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
- `internal/api/openapi_security_test.go`: `TestOpenAPISecurity_APIKeyScopesMatchEnforcement`, added with the agent guide, requires every allow-list entry to be published on an OpenAPI operation; it excepts exactly `POST /api/v1/mcp`, by full match.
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
| `TestMCPTransport` | `internal/api` | Endpoint, extended by tools | The allow-list equal to an independent list of operation IDs resolved through `openapi.json`; refused before dispatch: sources, the endpoint itself, both replaces, an admin route, an unmatched route, a wrong method, another org; a clean inner context; peer address and request ID forwarded; cancellation from both links; the response writer with small injected limits: a body of exactly the limit, of the limit plus one, an overflow in the middle of a write, a status change after the first write, a write after cancellation, a panic after the cap, `http.ErrAbortHandler` before and after the cap, an over-limit body with a 429 or 503 status; and what the overflow leaves in the logs and the HTTP metrics |
| `TestProblemTypesMatchClient` | `internal/api` | Endpoint | Each problem type string the wrapper copied (its recovery predicates) equals the server constant that declares it. The wrapper cannot import server packages, so its own test only finds the strings in `openapi.json`; this test, which imports both, is the one that fails when a server constant is renamed |
| `TestMCPProtocol` | `internal/api` | Endpoint | Enabled and disabled registration; the Origin and cookie guards and their order against the CSRF check; and, calling the classification and SDK-dispatch helpers directly with an identity already resolved (authentication and the identity lookup need the database and are proved in `TestMCPHTTP`): the class and cost of each row of the accounting table, batch, response-shaped and notification handling, the three answers to `subscriptions/listen`, the SDK's media-type and protocol-header refusals, the count of `getServer` calls |
| `TestMCPHTTP` | `internal/api`, **database** | Endpoint (identity, accounting, `whoami`), extended by tools | Below |

`TestMCPHTTP` is one test with subtests over one real server, one database and, from the tools pull request on, the seeded corpus. The server is configured before its single `Handler()` call. The success path uses the pinned SDK's own client, because a request under the 2026-07-28 revision must carry protocol headers that match its body; raw HTTP is used only for requests that are malformed on purpose.

1. Viewer, watch and higher-role keys each list exactly the five tools and call each one. A tool that does not exist is refused.
2. No key, a revoked key, a key whose creator lost membership, an injected lookup failure, an org suspended at the start, and an org suspended between a list and a call.
3. A seeded affected component with its candidate fix, and the advisory's detail with `last_affected`. Not affected, unresolved, invalid, incomplete feeds, stale exploit data.
4. An advisory missing from a deliberately shortened list never reads as cleared.
5. A distribution's fix status keeps the release stream and the package kind.
6. Accounting, asserted as a token difference per classified message over the HTTP exchanges actually observed, not per SDK call: connecting an SDK client is itself one or more exchanges (`server/discover` under the current revision; `initialize` and its notification under an older one, selected with `ClientSessionOptions.ProtocolVersion`). Each non-call message spends one token; identity spends none; an advisory read spends none; `whoami` and a check spend their inner tokens; an outer refusal is an HTTP 429 and an inner one is a tool error carrying `Retry-After`.
7. An inner request held at a gate, the outer client disconnects, the inner request is cancelled: once under the current protocol revision and once under 2025-11-25. The endpoint pull request proves it with the inner `whoami` request, so that the transport boundary is reviewed with a real SDK disconnect; the tools pull request repeats it for a check.
8. A current-revision exchange and a 2025-11-25 `initialize`, list and call.

Acceptance cases of the delivery plan's section 6 that this slice proves: 1, 2, 3, 5 and 8. **Case 4 is proved only in its negative half** (absence from a list never clears): telling apart its four named-advisory outcomes needs `target_id`, which is the next slice, and the tools pull request says so.

Each pull request also runs once, in the same invocation as its own tests and with `GENERATE_OPENAPI` unset, the five spec and inventory guards (`TestOpenAPISpec`, `TestOpenAPISpec_MatchesRoutes`, `TestOpenAPISecurity_TableCoversEveryOperation`, `TestKeyScopeRouteInventory`, `TestResponseEncoding`). Only `TestMCPHTTP` needs a container. The agents' rules file asks a pull request that adds a route to run `TestOpenAPISecurity_MatchesEnforcement` as well; that test walks the operations of the OpenAPI document, this route is not one, and so it is not run for this route: `TestMCPHTTP` is the proof of its access rules. The rules file is reworded to say "a route that is in the OpenAPI document".

## Changes this plan makes to earlier text

- **The design's reason for turning off the SDK's localhost check (section 7.2) is wrong in one detail.** The check reads `http.LocalAddrContextKey`, the server's own address on the connection, not the peer's. It refuses a request when the server listens on loopback and the `Host` is not a localhost name, which is the case of a backend bound to loopback behind a proxy that keeps the public `Host`. A proxy that connects to a non-loopback listener does not trigger it. The setting stays (`DisableLocalhostProtection: true`), because that deployment is supported and every request needs a bearer key while cookies and any `Origin` are refused; the design's sentence is corrected in the same pull request as this plan, and the endpoint pull request tests the proxy case.
- **The delivery plan's handoff note expected a security-table entry for the route.** There is none, because the route is not in the OpenAPI document.
- **The design's compact check answer includes `component`.** It is outside the size guarantee and may be replaced by `component_omitted`.
- **The design gives `get_fix_status` no rule for a result over the budget.** This plan adds one: every release kept, packages cut with counts, an explicit error when the release summaries alone do not fit.
- **The design says the endpoint answers every call with one JSON object and opens no stream.** That needs the explicit refusal of `subscriptions/listen` and the explicit capabilities above; the SDK's defaults would not give it.
- **The design links cancellation through `PropagateRequestCancellation` and qualifies it by protocol revision.** This plan adds the handler's own link from the outer request, which removes the qualification for the inner request: a disconnect cancels it under any revision.
- **The client plan** gains, for the wrapper, what this endpoint relies on: its two response limits as exported constants; size judged before status and decoding; a 3xx as its own refusal; a hook that can refuse an attempt and is told when the attempt ends; a stopped check run returned with its partial result; the meaning of "sent"; and `conditions` carried as raw JSON.
- **The agents' rules file** said no CI runs on pull requests into `dev` and asked every new route for the security enforcement test. CI runs there since pull request 355, and that test applies only to routes in the OpenAPI document.

## Open, for the pull requests to settle and report

- Whether the July 2026 MCP specification asks anything more of a server that advertises no subscriptions than the refusal above. The SDK's mapping was read; the specification's text on subscriptions was not.
- Whether the worst-case test confirms 2,560 characters per item.
- How large real fix-status answers are. No corpus measurement was made; about 240 to 320 release summaries fit the budget.
- Whether a 2025-11-25 client, served through the SDK's temporary session, meets any difference in the accounting table.
- The request headers and timeouts of Claude Code and Codex against a running endpoint belong to the real-host checks slice, not to this one.
