You are an implementation agent on the CVErt-Ops agent-access work (repository `C:\Users\Sam\Code\CVErt-Ops`, owner Sam). An orchestrator session owns planning and landing. Your slice: "Contract follow-ups", a set of small REST contract corrections that four earlier pull requests (now merged into `dev`) left for one pass.

## Test budget (Sam's hard rule; restated in full)

Dozens of agents share this machine and one Docker engine. Run the ABSOLUTE MINIMUM set of tests your task requires. Minimum means minimum, not "conveniently easy". NEVER run the full suite (`go test ./...`), never a whole package (`go test ./internal/api/`), never a whole test file unless every test in it is one you added or changed. Run tests by exact name (`go test -count=1 -run '^(TestA|TestB)$' ./internal/api/`). Every `go test` invocation of `internal/api` or `internal/store` starts a PostgreSQL container, so batch named tests into as few invocations as you can: one red run that shows the new tests fail for the right reason, one green run. Do not rerun with nothing changed. Prefer database-free tests where they prove the behaviour. Do not run frontend tests, `npm ci` or `npm install`. If Docker answers 500 or hangs, do NOT restart it; stop and report.

## Setup

1. Read `CLAUDE.md` at the repository root, then `docs/handoffs/2026-12-14-agent-access/implementation-agent-rules.md` (git rules, spec artifact regeneration, the guard tests, the implementation log, the report format). Follow both; on test runs the rules file wins.
2. Authority for what the contract should be: `dev/plans/2026-12-14-agent-access-decisions-and-delivery-plan.md`, section 9 (the table of findings; each row below comes from it).
3. First commands: `git status`, `git fetch origin dev`, `git switch -c fix/agent-contract-follow-ups origin/dev`, then `cp -r /c/Users/Sam/Code/CVErt-Ops/web/dist web/dist`.

## Requirements

Handler behaviour (test first, each one):

1. **Watchlist item add refuses fields of another item type.** `POST /orgs/{org_id}/watchlists/{id}/items` with `item_type: "cve"`, a valid `cve_id` and a `package_name` succeeds today and drops the package name. Refuse with 422 and an error located at the foreign field (`body.package_name`, and so on), for all three item types. The whole-list replace (`PUT .../items`) parses items through the same function (`parseWatchlistItem` in `internal/api/watchlists.go`): it gets the same refusal, located at `body.items[i].<field>`. Say so in both operations' spec text.
2. **Invalid `date_from` / `date_to` on CVE search** answer 400 with "use ISO 8601 format", while every other search filter error answers 422 with a location. Make them 422 with the error located at `query.date_from` / `query.date_to` and a message that names the two accepted forms (a `YYYY-MM-DD` date, or an RFC 3339 timestamp). Update the spec text that says 400.
3. **Score filters refuse hexadecimal floats** (`0x1p-2` parses today) if that is a small change in the existing parse function: 422 at the parameter, like NaN. If it is not small, document that they are accepted and report.
4. **Push ingest's org-bucket 429** (`internal/api/ingest.go`, the additional charge after the request was admitted) sends no `Retry-After` and no problem type. Give it the computed `Retry-After` and `urn:cvert:error:rate_limited`, through the same code the per-request check uses (`allowOrgRequest` / the limiter's wait in `internal/api/middleware_tier.go` and `org_ratelimit.go`). The wait for N tokens is not the wait for one: compute it for the tokens this request still needs, or, if the limiter cannot report that without spending, send the wait for one token and say so in the description. Then correct the `rate_limit` description in `internal/api/whoami.go`, which was scoped to exclude this case.
5. (Done in the watchlist items pull request: deleting an item of a soft-deleted watchlist answers 404. Confirm it by reading `DeleteWatchlistItem` in `internal/store/watchlist.go`; if it is not so on `dev`, report it and do nothing.)
6. **Listing the items of a soft-deleted or missing watchlist** answers 200 with an empty list, while the detail and replace endpoints answer 404. Make the list answer 404, if the handler can learn that in the same transaction or with one cheap extra read. If it needs a larger change, leave it and report.
7. **The other "invalid cursor" refusals** (watchlist list, watchlist item list, alert rule list, CVE search) carry no problem type. Give each `urn:cvert:error:invalid_cursor` by reusing the existing constant `problemTypeInvalidCursor` (declared in `internal/api/alert_events.go`); do not declare a second constant. Statuses stay as they are.

7a. **Malformed query strings are dropped silently, API-wide.** Handlers read `r.URL.Query()`, which discards parse errors, so `?severity=high;critical` or a bad percent escape removes that parameter and the request runs unfiltered. The alert event list and alert rule list already refuse this through a helper in `internal/api/contract.go` (added by the alert feed pull request). Make it one rule for every `/api/v1` route: a middleware, registered beside the other global request checks in `internal/api/server.go`, that answers 400 (untyped problem, detail saying the query string is malformed) when `url.ParseQuery(r.URL.RawQuery)` fails, and then remove the per-handler helper calls it makes redundant. Before writing it, Grep the test tree for requests that carry `;` or a malformed escape in a query string and expect success; list them in your report. The middleware test needs no database.

7b. **An optional `limit` on three list routes that have a fixed page size:** the watchlist list (20 per page), the watchlist item list (50), the alert rule list (20). A client that must fit a result into a size budget has to be able to ask for a smaller page, and a cursor must never point past an entry the caller did not receive. Add `limit` as an optional integer query parameter on each: minimum 1, maximum and default equal to today's page size, refused with 422 at `query.limit` outside the range or when not an integer (follow how the alert event list or CVE search validates its `limit`, and reuse that code if it is shared). `next_cursor` is present when a full page of the requested size was returned, exactly as today with the fixed size. Publish the parameter with its minimum, maximum and default in the spec.

Spec only (no behaviour change; the schema must describe what the server already sends):

8. `format: uuid` on the ID fields of list entries that lack it: `AlertEventEntry.id` and `rule_id`, `WatchlistEntry.id`, `WatchlistItemEntry.id`, `AlertRuleEntry.id` and `watchlist_ids`, and any sibling ID field of those types you find without it.
9. `format: date-time` on timestamp fields that lack it and are always RFC 3339 on the wire: `first_fired_at`, `created_at`, `updated_at`, `date_modified`, `date_first_seen`, `date_published`, `ingested_at` and their siblings on the types used by the CVE, alert event, alert rule and watchlist operations, and the `since` query parameter. Verify each against how the handler formats it before adding the format; a field that can be an empty string or a date-only value does not get it. `TestResponseEncoding` and the drift test must still pass.
10. Enums in the spec for fields with a fixed value set: the `status` query parameter of the alert rule list (the five database values the handler already validates), `AlertRuleEntry.status`, `AlertRuleEntry.logic`, `DslErrorEntry.severity`. Take each value set from the code that produces it, not from memory.
11. Severity filter text on CVE search: add `none` (NVD sends it) to the documented values. Do not add a value that selects CVEs with no severity.

False comments (correct the text; change no behaviour):

12. `internal/store/cve.go`: the comment on the CVSS filter says the `COALESCE` keeps rows with NULL scores. It does not: a CVE with neither score is dropped.
13. `internal/api/cves_test.go`: a test doc comment sits above the wrong test. Find it (a comment whose description does not match the function below it, near the date and package filter tests) and move or correct it.
14. Three doc strings say a severity is given "as the feed sent it": `CheckAdvisory.Severity` in `internal/api/check.go` (near line 140), a field in `internal/api/alert_events.go` (near line 36), and a comment in `internal/store/alert_rule.go` (near line 86). Adapters uppercase the value and the GHSA adapter drops `unknown`, so the stored value is not always the feed's text. Say "the severity stored for the advisory" (or the CVE, as fits) instead.

Not in this slice: `docs/agents.md`, per-status error responses in the spec, `x-api-key-scopes`, examples for check items (the agent guide slice takes them); anything under `internal/testutil` (another session owns it: if you think you need a change there, stop and report); the account-lockout 429 and the `api_rate_limit` override of `-1`.

## Constraints

- If a requirement turns out wrong, unsafe or much larger than it reads, stop that item and report; finish the others. Do not improvise a different design.
- Regenerate `openapi.json` and `web/src/lib/api/schema.d.ts` as the rules file's section 4 says; both diffs must hold only your changes.
- At the end, once, in one invocation with `GENERATE_OPENAPI` unset, run by name the guards your change can break: `TestOpenAPISpec`, `TestOpenAPISpec_MatchesRoutes`, `TestOpenAPISecurity_TableCoversEveryOperation`, `TestKeyScopeRouteInventory`, `TestResponseEncoding`, together with your own named tests where possible. Then `golangci-lint run --allow-parallel-runners ./internal/api/... ./internal/store/...`.
- Existing tests that assert the behaviour you change (a 400 for a bad date, a 200 for the item list of a deleted watchlist, a successful add with a foreign field): find them with Grep, update them, and run those by name. Name each in your report.
- Commit small logical units; push; open a pull request into `dev` with `gh pr create --base dev`. Do NOT merge.

## Final report

As the rules file's section 7: pull request URL, branch, absolute worktree path, commits; each numbered requirement done, changed or not done with the reason; exact test commands and results; tests that exist and were deliberately not run; decisions the brief left open; anything wrong you saw outside the task. End with `Full suite: not run since <sha>`.
