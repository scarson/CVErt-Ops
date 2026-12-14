You are an implementation agent on the CVErt-Ops agent-access work (repository `C:\Users\Sam\Code\CVErt-Ops`, owner Sam). An orchestrator session owns planning and landing. Your slice: "MCP targeted check". The check endpoint's optional request-level `target_id`, and its per-result `target` block, are on `dev` (pull request 462). You add the `target_id` input to the MCP tool `check_components` and present each answer's `target` block.

An agent uses this to ask "is this component version affected by this CVE". The `target` block's `evaluated: true` with an empty `records` list means "no candidate record of this item matches the target". A block shown with a record missing would say that falsely. The worst defect this slice can have is a result that shows a target block that is cut, rebuilt or partly omitted. Doing it right matters more than doing it fast.

## Test budget (Sam's hard rule; restated in full)

Dozens of agents share this machine and one Docker engine. Run the ABSOLUTE MINIMUM set of tests your task requires. Minimum means minimum, not "conveniently easy". NEVER run the full suite (`go test ./...`), never the whole `internal/api` or `internal/store` package, never a whole test file unless every test in it is one you added or changed. Run tests by exact name: `go test -count=1 -run '^(TestA|TestB)$' ./internal/api/`. `internal/mcpserver` was created by this work and holds only database-free tests, so it may be run whole, ONCE, after your last change to it (plus named red runs for new tests): `go test -count=1 ./internal/mcpserver/`. In `internal/api`, of the tests you touch only `TestMCPHTTP` needs the database: ONE invocation for its red run and ONE for its green run, with every other test and the guards in database-free invocations. One failing run that shows the new tests fail for the right reason, one passing run; do not rerun with nothing changed. Capture output with `2>&1 | tee <a file in your private scratch folder>` and read the log rather than rerunning. Do not run frontend tests, `npm ci` or `npm install`. If Docker answers `500 Internal Server Error` or hangs, do NOT restart Docker and do not disable Ryuk: stop and report. If a testcontainers reaper error appears (`unexpected container status`), rerun that one invocation once and report it. The Docker VM's clock was running 1 to 5 percent fast on 2026-12-14 after a host resume: a timing test that fails locally and is not one you touched is the environment; report it, do not chase it.

## Setup

1. Read `CLAUDE.md` at the repository root, then `docs/handoffs/2026-12-14-agent-access/implementation-agent-rules.md` (git rules, engineering rules, the guards, the implementation log, the report format). Follow both; on test runs the rules file wins, with the exceptions above.
2. Authority, in this order. Where two differ, the earlier wins, and you report the difference:
   - The check endpoint as built: `internal/api/check.go` (the `target_id` request field and the `CheckTarget` and `CheckTargetRecord` doc texts), `internal/check/evaluate.go` and `internal/check/advisory.go`, and `openapi.json`.
   - `docs/agents.md`, the section on asking about one advisory or CVE (`target_id`, the table of what a block means, and the paragraph after it). A tool description must not say more than it does.
   - `dev/plans/2026-12-14-agent-access-decisions-and-delivery-plan.md`, section 4 (the rules every client follows).
   - The existing tool: `internal/mcpserver/check.go` and `results.go`. This brief changes how the tool presents answers. Where the brief and the code differ about something the brief does not change, the code wins.
3. First commands: `git status`, `git fetch origin dev`, `git switch -c feat/mcp-check-target origin/dev`. Then `cp -r /c/Users/Sam/Code/CVErt-Ops/web/dist web/dist` (git-ignored; `internal/api` does not build without it; never commit it).
4. Read code only inside your own worktree. Keep scratch files in a private subfolder of your scratch directory named for this slice.

## What exists already (read it before designing anything)

If a name below is not what you find on `dev`, the code wins: report the difference and carry on.

- **`internal/mcpserver/check.go`.** `checkComponents` builds a `gen.CheckRequest` and calls the wrapper's `CheckComponents`, which batches, retries and accepts each result on its own. `presentCheck` puts every input index in exactly one of `results` and `unanswered`. Each answer's compact part (`compactAnswer`) is reserved `checkCompactAnswerChars` (2,560 UTF-16 units). An answer whose compact part is larger goes to `unanswered` with `tooLargeCause` (kind `result_too_large`). Then `fillCheck` adds the component echoes and, round-robin by item, the evidence, each piece only while it fits `ResultBudget` (48,000 units, `results.go`). The size table at the top of the file is the worst case the tests build through the renderer. A result with anything unanswered is an error result of kind `partial` that still carries the answers.
- **The wrapper** (`internal/apiclient/check.go`): when the request has `TargetId`, every accepted result carries a `Target` it has held to the evaluator's rules (`targetFault`). A result whose block breaks them is refused: it reaches the tool as an unanswered item with an `undecodable` cause, never as an answer. So every `Target` the tool receives was accepted, and the tool must show it exactly as received.
- **The block** (`gen.CheckTarget`): `id` (the request's `target_id` as sent), `evaluated`, `records` (at most `check.MaxTargetRecords()`, 5), each record `{advisory_id, cve_ids, disposition, reason, fixed_version, fix_major, fix_ecosystem, priority}` with explicit nulls. The request's `target_id` is 1 to 256 characters with no whitespace, control character or `/`. The server refuses another value with 422 at `body.target_id`. `fixed_version` and `fix_ecosystem` have no bound.
- **Sizes.** A `target_id` of 256 `<` characters escapes to 1,536 units by itself (`json.Marshal` writes `\u003c`). Identifiers repeat across the block's `id` and up to five records. So a block has no useful fixed maximum, and no item cap can guarantee a fit.

## Requirements

1. **Input.** `target_id`: an optional string with the bounds `openapi.json` declares for the request field (`minLength` 1, `maxLength` 256). Add a pattern only if the spec declares one. The server's own refusal is the tool's error for the call (the whole request is refused, so every item is unanswered or the call fails as the wrapper reports it; follow what `presentCheck` already does for a run that stopped). `TestToolCatalog` compares the bounds with `openapi.json`, as it does for the other inputs. Pass the value through `checkInput.request()` as `TargetId`. An absent input sends no `target_id` (the wrapper already drops null request members).

2. **The invariant, stated in the description and held by tests:** when `target_id` is supplied, every entry in `results` carries the complete `target` the client accepted, every record and every nullable member included. The tool never shortens, omits, reorders or rebuilds any part of it. An item whose complete answer cannot be shown within the result budget is unanswered and carries no verdict. Without `target_id`, no answer has a `target` member. `target` is part of an answer's compact part for presentation purposes: it is never traded against the component echo or evidence, which still fill what is left after it.

3. **Selection before filling.** Keep the 16-item cap and the per-item `checkCompactAnswerChars` reservation for the compact part without `target`. When targets are present, they share the room left in `ResultBudget` after the compact parts and the result's other members:
   - Start with every compact answer and its complete target. Measure the actual encoded result, `unanswered`, `causes` and root members included, through the renderer's own measure (`encodedLen`). Do not add up estimates.
   - While it does not fit, move the answer with the largest target to `unanswered` (ties: the highest input index), with `sent: true` and the size cause below. Then measure again: moving an item adds an unanswered entry, and may add a cause.
   - Output keeps input order. Cache each target's encoded size so a large string is not marshalled again on every step.
   - Then `fillCheck` as today. It assumes its starting result fits: keep that true.
   - Update the size comment at the top of `check.go` to say how targets take their room.
   An item whose compact part without target is over `checkCompactAnswerChars` keeps today's handling.

4. **Causes.** Two `result_too_large` causes, told apart by their message only (they share kind and key):
   - Today's, for an answer that is over the per-item reservation by itself: unchanged.
   - A new one for an item withheld because the targets of the call did not all fit: "The answers of this call, with their complete target blocks, are larger than this tool's result budget; this item's answer was withheld whole and has no verdict. Send the withheld items again in smaller calls with the same target_id. If an item sent alone is still withheld, read it through POST /api/v1/orgs/{org_id}/check." Adjust the wording to the description's voice, but keep each instruction. `causeKey` keys causes by kind, status and type, so the two would merge into one cause entry. Give the new one a distinct key (for example a `Type` the tool owns, or a key that includes a fixed cause code). Check that `boundCauses` and the description's cause list stay correct. Add the cause to the description's list.

5. **Description.** Add, saying no more than the spec texts and the guide do:
   - The input: what `target_id` is (an advisory or CVE ID, compared exactly, case included, with stored advisory IDs and with the CVE each ID names; an ID the corpus does not hold is answered like any other), that it applies to every item, and its bounds.
   - The block: present on every answer, invalid items included, when `target_id` is sent; absent otherwise. `id`. `evaluated`, with the guide's meanings: false for an invalid item and for an item whose candidates were not all read (status `cannot_evaluate`, reason `too_many_candidates`), when `records` is empty and says nothing. True says the candidate records were read and grouped, not that the feeds are complete. True with an empty `records` means no candidate record of the item matches the target: that does not say whether the advisory exists, and it does not say the component is safe.
   - `records`: at most 5, every match listed; each record's members as the spec gives them. It never replaces `status`: only `not_affected` clears a version.
   - The invariant of requirement 2, in the caller's terms: a target block is never cut; an item whose complete answer did not fit is in `unanswered`.
   A description test asserts the sentences that carry a rule a caller must follow, as the existing tests do.

6. **Tests, database-free, through the real renderer** (`internal/mcpserver/check_test.go`; extend the existing fakes):
   - With `target_id`: every answered index's `target` equals the accepted block exactly (compare the decoded JSON, nulls included). Without it: no answer has the member.
   - Aggregate overflow where each answer fits alone: the largest targets are withheld first, the rest are exact, and every index is in exactly one of `results` and `unanswered`.
   - One oversized target among small siblings: only that item is withheld.
   - Every target oversized: no answer, every item withheld with the new cause, and the result is still within budget.
   - A single item whose answer fits only by using the shared room beyond its 2,560-unit reservation: answered.
   - A wrapper refusal (an `undecodable` unanswered item) beside a budget-withheld one: two distinct causes, each item pointing at its own.
   - The worst case of the size comment, rebuilt with targets, stays inside `ResultBudget`.
   - The input bounds against `openapi.json` in `TestToolCatalog`.

7. **`TestMCPHTTP`, through the real handlers.** Add one check case with `target_id` over a small item set from the seeded corpus: an affected item whose block holds its record, an item with no matching record (`evaluated` true, `records` empty), and an invalid item (`evaluated` false). This also covers the wrapper accepting the server's real unevaluated block. Keep it inside the one database the test already has; no new seeding beyond what the existing check cases use, unless a record you need is not there.

8. **One follow-up from the MCP list tools' last review, in `internal/mcpserver/events.go`.** It is small and yours because you own the package in this slice. The description says `body_too_large` occurs "before any smaller page is asked for", but the client's 16 MiB bound applies to every request, a smaller-page refetch included. Replace that with "on any request, a smaller-page refetch included", and describe limit 1 as the limit of the request that failed. Adjust the assertion in `catalog_data_test.go`.

9. **Guards and lint, once at the end.** The spec and inventory guards of the rules file's section 5 that your change can break, in one database-free invocation. You change no route and no spec text, so `openapi.json` must be unchanged: confirm with `git diff --ignore-cr-at-eol --stat`. `golangci-lint run --allow-parallel-runners ./internal/mcpserver/... ./internal/api/...`: 0 issues. No new module; `go.mod` unchanged.

10. **Report.** As the rules file's section 7 asks, plus: the measured size of the worst case with targets; how many items of the seeded `TestMCPHTTP` case's real blocks fit, and their sizes; anything in the guide or spec texts about `target` that a tool description needed and could not say.

## Not in this slice

Any change to `internal/apiclient` (the wrapper's acceptance rules are another pull request's: four findings of 462's last review and positive acceptance tests), any change to a REST route or `openapi.json`, `cmd/cvert`, and the MCP write and rule tools.
