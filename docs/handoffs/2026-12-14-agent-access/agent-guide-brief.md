You are an implementation agent on the CVErt-Ops agent-access work (repository `C:\Users\Sam\Code\CVErt-Ops`, owner Sam). An orchestrator session owns planning and landing. Your slice: "Agent guide". It writes the document an AI agent reads before it uses the REST API, serves it from the API, and makes the OpenAPI document say what the guide says: operation text, examples, which key scopes may call each operation, and the error responses whose recovery differs.

## Test budget (Sam's hard rule; restated in full)

Dozens of agents share this machine and one Docker engine. Run the ABSOLUTE MINIMUM set of tests your task requires. Minimum means minimum, not "conveniently easy". NEVER run the full suite (`go test ./...`), never a whole package (`go test ./internal/api/`), never a whole test file unless every test in it is one you added or changed. Run tests by exact name (`go test -count=1 -run '^(TestA|TestB)$' ./internal/api/`). An invocation of `internal/api` starts a PostgreSQL container when the first selected test calls `NewTestDB`; an invocation that selects only database-free tests starts none. Almost everything in this slice can be proved without a database: write those tests database-free, and batch them into one red run and one green run. Do not rerun with nothing changed. Do not run frontend tests, `npm ci` or `npm install`. If Docker answers 500 or hangs, do NOT restart it; stop and report.

## Setup

1. Read `CLAUDE.md` at the repository root, then `docs/handoffs/2026-12-14-agent-access/implementation-agent-rules.md` (git rules, spec artifact regeneration, the guard tests, the implementation log, the report format). Follow both; on test runs the rules file wins.
2. Authority: `dev/plans/2026-12-14-agent-access-decisions-and-delivery-plan.md`. Section 2 (what would hurt an agent today), section 4 (rules every client follows), section 5 (your row, "Agent guide"), and every row of the section 9 table whose right-hand column names the agent guide. Section 9's first paragraph states the ownership rule: you change no handler behaviour, no schema format or enum, and no source comment. If a row seems to need one, stop that item and report.
3. First commands: `git status`, `git fetch origin dev`, `git switch -c docs/agent-guide origin/dev`, then `cp -r /c/Users/Sam/Code/CVErt-Ops/web/dist web/dist`.
4. The contract follow-ups pull request (branch `fix/agent-contract-follow-ups`) has merged into `dev` before you start. You document the behaviour on `dev` as you find it, by reading the handlers, not as any plan describes it. Where a plan and the code differ, the code wins and you report the difference.

## What "true" means here

Every sentence of the guide and of the spec text you write is a contract an agent will act on. Earlier reviews of this work found most defects in sentences that promised more than the code does. So:

- Verify each statement against the handler, the store query or the constant that makes it true, and state the condition under which it holds.
- Say nothing about what an upstream feed "never" or "always" sends.
- Give numbers (limits, page sizes, time limits) only by reading the constant, and name the constant's file in your report so the reviewer can check it.
- This is a public repository. Private integration requirements exist outside it: do not quote, describe or allude to them, and do not write that anything "is required by" or "was asked for by" anyone. Describe the product.

## Requirements

### 1. The guide: `docs/agents.md`

Written for an AI agent (and the person configuring one) that calls the REST API directly with an API key. Plain, literal English: short sentences, one meaning per sentence, no metaphor. Sections, in this order:

1. **Keys and identity.** How an API key is sent. What `GET /api/v1/whoami` returns and what to take from it before any other call: the org ID, the key's effective role, its scope, the org's rate limit, the server version. What a suspended org's key receives.
2. **What a key can do.** A table of the agent-facing operations against a full-scope viewer key, a full-scope member key and a watch-scope key. Derive it from the security table (`internal/api/openapi_security.go`) and the watch allow-list (`internal/api/key_scope.go`), never from memory. State that a watch key is issued with the member role and that its effective role is the lower of member and its creator's current org role (`internal/api/apikeys.go`, `internal/api/role.go`): a creator promoted to admin leaves the key at member, and a creator lowered to viewer takes the key's watchlist writes away. The table carries that condition. State that "read-only" describes the operations in this table for a viewer key, and name the non-read routes a full-scope viewer key can still call (section 9 names two; verify them).
3. **Checking components.** The three mutually exclusive item forms with one example each. The three outcomes for a bad item (section 9 row on check items; verify each status against `internal/api/check.go`). The verdict table: every `status` value, what it means, and what an agent may conclude from it. Only `not_affected` clears a version. `priority` ranks affected advisories and says nothing about affectedness. `data_complete`, `exploit_data.stale`, `advisories_truncated` and what each one qualifies. Limits, each with its unit: items per request, candidate rows and bytes, advisories listed per item, matched ranges listed per advisory. The problem types `check_busy`, `check_time_limit` and the candidate-limit type, with the recovery for each.
4. **Searching advisories.** Filters and their forms: comma-separated `severity` (a repeated parameter keeps only the first value), the documented severity values, the score filters and which CVSS version they prefer against which version severity is taken from (section 9 row: they can disagree for one CVE), the two accepted date forms, `package_name` needing `ecosystem`. Pagination: `limit`, `next_cursor`, when the cursor is absent.
5. **Polling alert events.** The recipe from section 4's feed rule: upsert by event `id`, commit a page's effects before storing its cursor, do not filter on state when resolves must be seen, keep filters unchanged between polls that share a cursor. A first poll that matches nothing returns no cursor, and the next poll is sent without one. An event resolved and reopened between two polls arrives once, in its current state. Retention deletes events without a feed entry, so a poller that keeps open events reconciles. A CVE rename that collides with an existing event closes the original event (section 9 row; verify in the store). The limit that applies with `expand=rule`.
6. **Keeping a watchlist in step with a scanner.** The CVE-only replace operation and what it leaves untouched. The whole-list replace and what it removes. An empty list is valid and clears: never send one because a scan produced no output. The typed 409 on a duplicate single add and that only that type means "already present". Per item type: the required fields, the limits (package names: read the limit, and note the check accepts longer names), that fields of another item type are refused, and that package uniqueness is by ecosystem and name while identity includes the namespace. What a list change does to alerts: the section 9 row on list-change behaviour gives the wording for CVE items and for package and CPE items. What the item list answers for a deleted watchlist (whatever `dev` does now).
7. **Errors and recovery.** The problem document's members an agent should keep (`type`, `status`, `detail`, each error's `location` and `message`, the `Retry-After` header, the request ID header). A table of every `urn:cvert:error:*` type an agent-facing operation can return: status, meaning, what to do. Recovery keys on the type, never on message text. Rate limiting: which requests spend the org's bucket and which do not (the `/cves` routes), what `Retry-After` means on `rate_limited`, and the two other 429s an agent can meet (the daily AI quota and the delivery replay limit) with what each sends. A malformed query string is refused with 400.
8. **Limits in one place.** One table of every number given above, each with the operation it applies to.

Keep it one file. Do not describe the CLI or the MCP server, which do not exist yet. Do not copy the OpenAPI document's schemas into it: point at `/api/v1/openapi.json` for shapes and give examples only where a shape is easy to get wrong.

### 2. Serve it: `GET /api/v1/agents.md`

- The served bytes are the repository file, embedded at build time. Go cannot embed a file from a parent directory, so the embed directive lives in a small package beside the file (`web/embed.go` is the precedent for a non-`internal` package that only embeds). Do not keep two copies of the text. The container image is built with `COPY . .` and `.dockerignore` excludes Markdown files by a pattern: read both, and add a narrow exception for `docs/agents.md` so the image build cannot lose the embedded file, whatever directories that pattern matches.
- Register `GET /agents.md` directly on the API router (the one mounted at `/api/v1`), and write the embedded bytes as they are, with no JSON encoding.
- Response: 200, `Content-Type: text/markdown; charset=utf-8`, the security headers every other response gets.
- **Public, with no authentication,** like the OpenAPI document that links to it: an agent, or the person setting one up, reads it before a key exists, and its text is public in the repository. Register it the way the OpenAPI document's own route is registered, behind the same middleware that route has and nothing more: the per-IP limiter is attached to selected routes, not globally, so add it only if the OpenAPI document's route has it. A public route never reaches the API key authentication, so the key scope check does not apply to it: do NOT add it to the watch allow-list. In the route inventory (`internal/api/key_scope_inventory_test.go`) it gets the entry the public OpenAPI routes have (`scopeDeny`), and in the security table (`internal/api/openapi_security.go`) the public kind.
- It must be in the OpenAPI document as an operation (`TestOpenAPISpec_MatchesRoutes` compares routes with operations), with a `text/markdown` response.
- Link it from the OpenAPI document's `info.description` (set in `internal/api/openapi_spec.go`), in one sentence that says what the guide is for.
- Tests, database-free: the route answers 200 with the content type and a body equal to the embedded file, for a request with no credential and for a request that carries an `Authorization: Bearer` header (the header is ignored, whatever key it holds); the body is not empty and starts with the guide's title. Also run `TestOpenAPISecurity_MatchesEnforcement` once (it needs the database): it calls every public operation of the document without a credential, so it covers this route.

### 3. `x-api-key-scopes` on every operation

Beside the existing `x-min-role` extension (set in `internal/api/openapi_security.go`, near the `setOperationExtension` call), add `x-api-key-scopes`: the list of key scopes that may call the operation. The published list is the intersection of two things, and neither alone: whether the operation accepts an API key at all (the security table's kind for it: an operation that only a browser session can call, or that is public, accepts none), and what the scope check allows (`watchScopeRoutes` in `internal/api/key_scope.go`, through the same route normalisation the enforcement uses). So an operation that takes API keys and is on the watch allow-list publishes `full` and `watch`; one that takes API keys and is not publishes `full`; a session-only or public operation publishes an empty list. Applying the scope predicate alone would publish `full` for session-only operations, which is false. Document the extension's meaning in the guide's section 2. Test, database-free: for every operation, the published scopes equal that intersection computed from the security table and the allow-list. Read `internal/api/openapi_security_test.go` first and extend its existing table walk; do not write a second walker.

### 4. Declared error responses

The agent-facing operations declare a success response and `default` only. For these eighteen operations (the ones the generated client keeps): `whoami`, `list-cves`, `get-cve`, `get-cve-sources`, `get-cve-fix-status`, `check-components`, `list-alert-events`, `list-alert-rules`, `validate-alert-rule`, `dry-run-unsaved-alert-rule`, `dry-run-alert-rule`, `list-watchlists`, `get-watchlist`, `list-watchlist-items`, `create-watchlist-item`, `replace-watchlist-items`, `replace-watchlist-cve-items`, `delete-watchlist-item`, declare each status the operation can actually return among 400, 401, 403, 404, 409, 413, 422, 429 and 503, with the problem schema, a description that names the problem types it carries, and the `Retry-After` header on 429 and on a 503 that sends one.

- Declare a status only where the handler or its middleware can produce it. Read the code path; do not declare all nine everywhere.
- **A 503 is not one thing.** The check and the two dry-run operations answer 503 in three ways: a typed busy response that carries `Retry-After` and is worth retrying, a typed time-limit response that must not be resent unchanged, and an untyped unavailable response (`internal/api/check.go`, `internal/api/alert_rules.go`). The declared `Retry-After` header on a 503 is optional, and the description says which type sends it and what to do on each. Nothing in the spec or the guide may read as "retry any 503".
- **The API key security scheme's own description** (`internal/api/openapi_security.go`, the text that says a suspended org's key gets 403 on every route and a watch key gets 403 outside its allow-list) is true only for routes that authenticate the key. Qualify both sentences: a public route, this guide's included, answers whatever key is sent.
- Keep `default`.
- Confirm the operation IDs against `openapi.json`; if one differs from this list, use the real one and report it.
- Do it in one place that takes a table (operation ID, status, description, whether `Retry-After` applies), so the table can be reviewed, in the style of the existing security table. Do not scatter per-handler edits.
- Test, database-free: each of the eighteen operations declares the statuses in your table and no others besides its success statuses and `default`; every problem type constant named in a description exists in the code (search for the `urn:cvert:error:` constants and compare).
- This changes the generated TypeScript (`schema.d.ts`). Read its diff: only response members are added. If any frontend call site stops compiling in principle (a response type that narrowed), report it; do not run the frontend build.

### 5. Operation text and examples in the spec

Only where section 9 assigns it to this slice:

- The list-change behaviour on the item add, the whole-list replace and the CVE-only replace, for CVE items and for package and CPE items, in section 9's wording.
- Examples of the three check item forms on `check-components`, and the three bad-item outcomes in its description.
- The watchlist item create body: required fields and limits per item type, in the operation's description (the schema's `required` list stays as it is: changing it is a schema change, which is not yours).
- `severity` on CVE search: the comma-separated form.

If the follow-ups pull request already wrote one of these, leave its text and report that it was there.

### 6. README

The README says a viewer-role key gives an agent read-only access. Correct that sentence so it is true (see the guide's section 2), and link the guide.

### 7. A guard that the guide and the code agree

One database-free test that fails when the guide goes stale in the ways that would mislead an agent most: every `urn:cvert:error:*` constant that your error-response table names appears in the guide, and each number in the guide's limits table equals the constant it was read from (compare against the constants by name; do not parse prose beyond a table you control the format of). Keep it small. If the limits half cannot be done without exporting unexported constants across packages, do the problem-type half and report.

## Not in this slice

Handler behaviour, schema formats, enums, parameters, source comments (all were the contract follow-ups slice's: if you find one still wrong, report it). `validate` and DSL documentation (the rule tools slice). Anything under `internal/testutil`. Changes to the generated Go client's configuration or tests. The account-lockout 429 and the `api_rate_limit` override of `-1`.

## Constraints

- Regenerate `openapi.json` and `web/src/lib/api/schema.d.ts` as the rules file's section 4 says; both diffs must hold only your changes.
- **The generated Go client.** Another agent is building `internal/apiclient/gen` at the same time, and whichever of your two pull requests lands second must leave the client in step with the document. Your declared error responses change the client's generated accessors. So: if `internal/apiclient/gen` exists on your branch (at the start, or after any merge of `origin/dev` the orchestrator asks for), run `go generate ./internal/apiclient/gen/` after your last change to `openapi.json`, commit `client.gen.go`, and run that package's in-step test by name. If the directory does not exist, do nothing and say so in your report; the other pull request then regenerates.
- At the end, once, in one invocation with `GENERATE_OPENAPI` unset, run by name: `TestOpenAPISpec`, `TestOpenAPISpec_MatchesRoutes`, `TestOpenAPISecurity_TableCoversEveryOperation`, `TestKeyScopeRouteInventory`, `TestResponseEncoding`, `TestOpenAPISecurity_MatchesEnforcement`, together with your own named tests. Then `golangci-lint run --allow-parallel-runners` limited to the packages you changed.
- If a requirement turns out wrong, unsafe or much larger than it reads, stop that item and report; finish the others. Do not improvise a different design.
- Commit small logical units; push; open a pull request into `dev` with `gh pr create --base dev`. Do NOT merge.

## Final report

As the rules file's section 7: pull request URL, branch, absolute worktree path, commits; each numbered requirement done, changed or not done with the reason; exact test commands and results; tests that exist and were deliberately not run; for each number and each "an agent may conclude" statement in the guide, the file and symbol it was verified against; decisions the brief left open; anything wrong you saw outside the task. End with `Full suite: not run since <sha>`.
