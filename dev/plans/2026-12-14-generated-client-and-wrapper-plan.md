# Plan: the generated API client and its wrapper

Written 2026-12-14 by the orchestrating Claude session, checked by the Codex collaborator (its positions are folded in; where this plan departs from the first draft, the collaborator's check is the reason). It covers two delivery slices of `dev/plans/2026-12-14-agent-access-decisions-and-delivery-plan.md` section 5: "Generated client" and "Client wrapper". That plan remains the authority for decisions and order; the 2026-11-13 design (`dev/plans/2026-11-13-api-client-cli-and-mcp-server-design.md`, sections 4.2, 5.5, 6, 7.3, 7.8, 8.1, 9.1) holds the detail this plan refers to.

## Order

1. The four contract pull requests land.
2. The contract follow-ups pull request lands. It adds `format: uuid`, `format: date-time` and enums to the spec, and a `limit` parameter to three list routes. Each changes generated Go types, so the client is generated after it, from the spec on `dev`.
3. Generated client pull request.
4. Client wrapper pull request, started on the generated client's branch while that one is in review.

The agent guide slice declares per-status error responses in the spec, which changes the generated response accessors. Neither slice below depends on those accessors (see "Problems" under the wrapper), so the guide may land before or after.

## Slice 1: generated client

One pull request, almost no hand-written code.

- **`tools/go.mod` and `tools/go.sum`.** Module `github.com/scarson/cvert-ops/tools`, the root module's Go version, one `tool` directive: `github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen` at v2.9.0. Not referenced from the root `go.mod`. No `go.work`.
- **`internal/apiclient/gen/`.** `generate.go` (the `//go:generate` line), `oapi-codegen.yaml`, `overlay.yaml`, and the committed `client.gen.go`. Settings as the delivery plan's section 9 list "Facts about the generated client", with one change: the YAML has no `output:` key, and the generate line passes `-o client.gen.go`. The pinned generator uses the command-line output name only when the configuration has none, and without the key the in-step test can run the same configuration and read the result from standard output without writing into the checkout.
- **Operations kept (18):** `whoami`, `list-cves`, `get-cve`, `get-cve-sources`, `get-cve-fix-status`, `check-components`, `list-alert-events`, `list-alert-rules`, `validate-alert-rule`, `dry-run-unsaved-alert-rule`, `dry-run-alert-rule`, `list-watchlists`, `get-watchlist`, `list-watchlist-items`, `create-watchlist-item`, `replace-watchlist-items`, `replace-watchlist-cve-items`, `delete-watchlist-item`.
- **Root `go.mod`** gains `github.com/oapi-codegen/runtime` v1.10.0.
- **`.gitattributes`** pins LF for `internal/apiclient/gen/client.gen.go`, so the in-step comparison does not depend on the checkout's line-ending setting.
- **Tests, all database-free, in `internal/apiclient/gen`:**
  - *In step.* One named test runs the pinned generator (`go tool -modfile=<tools/go.mod>`) against the committed `openapi.json` with the committed configuration and compares standard output with `client.gen.go`. It always runs. It is the named guard for any change to `openapi.json`, the configuration, the overlay or the tool version, and the agents' rules file gains a third regeneration step (`go generate ./internal/apiclient/gen/`).
  - *Operation IDs.* Every configured ID is unique and resolves to exactly one operation in `openapi.json`, and the configured set equals the eighteen listed above, written out a second time in the test, so a configuration that loses one fails.
  - *No union merge.* `client.gen.go` contains no call into the runtime's JSON merge. Sam's acceptance of `go-jsonmerge` rests on it staying unreachable.
  - *Behaviour the wrapper relies on,* as assertions, not logs: nullable fields decode to nil; every nullable enum rejects `"<nil>"`; an absent score bound sends no parameter and an explicit zero sends `0`; `severity` is comma-separated; an explicit `false` is sent; both replace requests go to their own paths with their own bodies; fixtures carry `server.version`, the fix-status release stream and package kind, and `sources_unavailable`; a success body that does not decode and an empty 204 behave as the wrapper expects. These tests do not name the generated accessor for the default problem response.
  - *Import boundary.* A `go list -deps` assertion that `internal/apiclient/...` reaches no server package (`internal/api`, `internal/store`, `internal/merge`, and the rest of the design's section 7.3 list) and not `database/sql` itself. `database/sql/driver` is allowed: `google/uuid` imports it. A `depguard` rule for direct imports is added beside it.
- **Not done:** renaming the four response schemas whose names come from spec registration types. It would change published schema names and the generated TypeScript for no behaviour.

## Slice 2: client wrapper (`internal/apiclient`)

### Construction

- The wrapper owns its `http.Client`. Callers may inject an `http.RoundTripper`, nothing wider, so redirect, cookie and timeout policy cannot be bypassed.
- Two constructors. The network one takes a deployment URL, a key, an optional private CA file and a user agent. It validates the key's format, refuses URL userinfo, a query string or a fragment, keeps a path prefix, appends `/api/v1` exactly once, and requires `https://` except to a loopback host. The in-process one takes a `RoundTripper` and a key, uses a fixed synthetic origin, and cannot reach the network.
- Neither constructor sends a request. The key is redacted in every formatting of the configuration, the client and its errors.
- The generated request builders resolve paths against a base URL that must end in a slash. The wrapper normalises this once and a test covers a base with and without a path prefix.

### One request

- The wrapper calls the generated methods that return `*http.Response`, reads the body once through a bounded reader, keeps the bytes, and decodes into the generated model. It does not use the generated `...WithResponse` parsers, which read the whole body unbounded and drop it when decoding fails.
- Limits, from the design's section 5.1: 64 MiB for a check response, 16 MiB otherwise, 60 seconds per request. Overflow is detected by reading one byte past the limit and is an explicit error, never a decoded prefix. The two byte limits are exported constants: the in-process transport of the MCP endpoint (`dev/plans/2026-12-14-mcp-http-read-only-plan.md`, "Response bound") caps what a handler may write at one byte more than the operation's limit and returns the capped body, so that this read is the one place an oversized response is detected. Size comes first: a body over the limit is the over-limit error whatever its status, a 429 or a 503 included, and is checked before any decoding of a success or a problem and before any retry decision. A 3xx is refused as a redirect, with its own client error: it is neither a success nor a `*Problem`.
- No redirect is followed. No cookie is stored or sent.
- Every result and every error carries its own status, request ID and raw body. The client holds no "last response" state, because MCP requests run concurrently on one client.
- Success bodies are validated where a Go zero value would read as a fact: identity and scope on `whoami`, the result array and its indexes on a check, `exploit_data`, completeness flags. An unknown enum value is kept and reported as unsupported, never mapped to a favourable outcome.

### Problems

- `*Problem`: `Status`, `Type`, `Title`, `Detail`, `Errors` (location and message), `RetryAfter` with a flag saying whether the header was present and valid, `RequestID`, and the raw body behind an explicit accessor that formatting and JSON output never use.
- Problems are decoded by the wrapper from the raw body, by content type, not through the generated per-status fields.
- The HTTP status is authoritative. A recovery predicate requires the expected status and the expected problem type together: `IsRateLimited` (429), `IsCheckBusy` and `IsCheckTimeLimit` (503), `IsCandidateLimit` (422), `IsDryRunBusy`, `IsDryRunTimeLimit`, `IsOrgSuspended` and `IsKeyScope` (403), `IsInvalidCursor` (400), `IsWatchlistItemExists` (409). A 500 carrying a candidate-limit type never starts a split.
- An error response that is HTML, empty or malformed still yields a `*Problem` with status and headers.
- Distinct client error types for: a success body that does not decode, a body over the limit, a transport failure. None is a `*Problem`.

### Policy and execution

- `Policy` is immutable: whether to wait on a rate limit, whether to split on the check time limit, the wait budget.
- The remaining wait budget belongs to an `Execution`, created by the caller for one CLI command or one MCP tool call and passed to every method. A command that calls `whoami`, then pages a list, spends one budget. The overall deadline is the caller's context deadline; the per-request timeout can shorten it and never restarts it.
- A hook runs immediately before each actual attempt, retries and splits included. The stdio lane attaches there. This slice ships the hook and no scheduler. Pacing does not attach to the hook, which runs inside the attempt's timeout: the CLI pacing slice added an optional `Policy.OrgPacer`, asked for a delay before each org-rate-limited attempt, outside and before that timeout, and told of each send just before transport dispatch. The hook receives a cancellable context and the attempt's operation (enough to tell an org-charged request from a `/cves` one), may refuse the attempt before anything is sent, and returns a function the wrapper calls when the attempt has finished: a lane that lets one request run at a time needs to know when the request ends, not only when it starts.
- A caller builds an `Execution` from a policy and a context and passes the same one to several operation calls. The in-process constructor has no network fallback, and a nil transport fails construction.
- Retry rules: design section 5.5 with these amendments. `rate_limited` waits `Retry-After` when the policy says so and the budget allows; MCP's policy returns it at once. `check_busy` and `dry_run_busy` wait `Retry-After` plus jitter. `check_time_limit` and `dry_run_time_limit` are never resent whole. Attempts are bounded by count as well as by time, so a zero or malformed `Retry-After` cannot spin. A connection failure before any response is retried once, only when the failure is plausibly transient, the context is live and the body can be replayed, and only for GET, PUT, the check POST and the three rule POSTs that change nothing. A write is never replayed because its response failed to decode. A result says whether a retry happened: a replace that was retried reports the counts of the last response, which may all be "unchanged".
- Waits use an injected clock and jitter source. No test sleeps.

### Operation methods

- One thin method per operation the two clients call, taking generated parameter and body types and an org ID where the route has one, returning the generated success model in a common result envelope. All go through one execution function.
- Org IDs are always supplied by the caller. The wrapper never discovers identity.
- **A nil list on either replace method is refused locally.** Only an explicitly supplied empty list clears. A nil `watchlist_ids` on a rule request is sent as `[]`. Empty check input is refused.
- The rule methods build the request's outer object themselves (`logic`, `watchlist_ids`, `lookback_days`) and carry the caller's `conditions` as raw JSON, byte for byte: decoding them into `any` would turn a large integer into a float. Only `conditions` has that guarantee.

### Check batching

Design section 6.2, with these additions:

- The size bound is measured on the encoded request, envelope and options included. One item over the bound alone is unanswered, with a reason.
- A 200 whose results have missing or duplicate indexes is a client error, not an answer.
- The one allowed time-limit split is tracked per branch of the split tree. A candidate-limit split does not restore it.
- Before any split, the caller's context is checked: the time-limit type also covers a cancelled request.
- Request-level options (`epss_threshold`, later `target_id`) are sent unchanged on every batch.
- The wrapper never cuts a check answer to fit a presentation budget. That is the MCP layer's job.
- A run that stops returns the merged result of what was answered together with the stopping error, never the error alone. Each unanswered item carries its own cause. "Sent" means the item appeared in at least one request that was transmitted: an item of a batch that was refused whole was sent, even if no smaller batch holding it followed.

Merged result (a wrapper-owned type holding generated leaf types):

| Field | Rule |
|---|---|
| `results` | Server items in input order, only `index` rewritten |
| `data_complete` | True only if every answered batch said true and nothing is unanswered |
| `feeds` | Union by name in a fixed order. `complete` is the AND. `last_success_at` is null if any batch said null, otherwise the earliest |
| `exploit_data.stale` | True if any answered batch said true |
| KEV and EPSS timestamps, EPSS score date | Null if any batch said null, otherwise the earliest |
| `priority_epss_threshold` | The same on every batch. Differing echoed values are a client error |
| `unanswered` | Index, the caller's `id` if any, the structured problem or client error, and whether the item was sent at all |

With no answered batch, the exploit and threshold fields are absent, not zero.

### Tests

All database-free, against scripted `httptest` servers or a scripted `RoundTripper`. They are unit tests of the client's reaction to statuses the real server cannot be made to return on demand (a candidate-limit overrun needs more candidate rows than the seeded corpus holds; a 30-second time limit would make a test take 30 seconds):

- **Client policy.** A redirect is refused and not followed. No cookie is stored or sent.
- **Bodies.** An over-limit body (64 MiB for a check, 16 MiB otherwise, detected one byte past the limit) is an explicit error, never a decoded prefix. A success body that does not decode is a client error that keeps the raw bytes.
- **Problems.** A problem is decoded from the raw body by content type; an HTML, empty or malformed error body still yields a `*Problem` with status and headers. `Retry-After` is read from the response header, with the flag saying whether it was present and valid. A recovery predicate needs the expected status and problem type together: a 503 with no problem type is never read as `check_busy`, and a 500 carrying the candidate-limit type never starts a split.
- **Retry policy.** A 429 `rate_limited` waits `Retry-After` when the policy says so and the budget allows, and is returned at once under MCP's policy. `check_busy` and `dry_run_busy` wait `Retry-After` plus jitter. `check_time_limit` and `dry_run_time_limit` are never resent whole. A zero or malformed `Retry-After` cannot make the client spin: attempts are bounded by count. A budget is shared across two methods of one execution. Cancellation during a wait ends the wait. A connection failure is retried once only for the allowed methods, with a replayed request body, and a retried replace reports the last response's counts.
- **Check splits and the stop rule** (the design's section 6.2). A candidate-limit 422 splits a batch in halves, recursively. A time-limit 503 splits once per branch of the split tree, and a candidate-limit split does not restore that split. A proxy-style 503 with no problem body never splits. An item that alone exceeds a limit is unanswered. Any other failure stops the run: no further batch is sent and every remaining item is unanswered, marked as not sent.
- **Check batching and merging.** 500 and 501 items give one and two batches; the 900 KiB size bound is measured on the encoded request, envelope and options included; indexes are rewritten to the whole input; missing or duplicate result indexes are a client error. Feed merging, including a null `last_success_at` in one batch; the `exploit_data` merge (timestamps null if any batch said null, otherwise the earliest; `stale` true if any batch said so); differing echoed thresholds are a client error; with no answered batch, the exploit and threshold fields are absent.
- **Operation methods.** A nil list on either replace is refused before any request and an explicitly empty one is sent; a rule request's nil `watchlist_ids` is sent as `[]`.
- **Concurrency.** Concurrent calls on one client receive their own responses.

No test in this slice starts a container. The wrapper first meets the production handler in the MCP slice.

### Not in this slice

Trivy input, output formatting, exit codes (CLI slices). The in-process `RoundTripper`, which lives in `internal/api` and is built with the MCP endpoint: it captures the already-built production router once, admits only the operations the tools call, gives the inner request a fresh context that keeps cancellation and the deadline and drops the outer routing and authentication values, and bounds the response while the handler writes it.

## Changes this plan makes to earlier text

- The delivery plan's "Facts about the generated client" says the wrapper sends `[]` and never a nil slice for `items`, `cve_ids` and `watchlist_ids`. That is right only for `watchlist_ids`. For the two replace lists a nil is refused locally.
- The delivery plan's continuation rule asks a tool to request a smaller page. Three list routes had a fixed page size; the contract follow-ups slice adds `limit` to them.
- The design's section 7.3 offers a guessed set of read tools when identity lookup fails. The tool list is instead refused with a recognisable error, as the delivery plan's capabilities rule requires.
- An alert event's matched watchlist items have no server-side bound. A response over the wrapper's byte limit cannot be decoded and so cannot be cut down; the tool reports a size error for that entry's page. A server-side bound on the expansion is not planned.
