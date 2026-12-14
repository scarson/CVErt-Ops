# Handoff: agent access orchestration (CLI, MCP, REST contract fixes)

Written 2026-12-14, about 07:40 UTC, by the orchestrating Claude session, before a context compaction. For that same session after compaction, or any agent that takes the orchestration over.

## Read these first

1. `dev/plans/2026-12-14-agent-access-decisions-and-delivery-plan.md` — the authority: the assessment (section 2), the decision table (3), the rules every client slice follows (4), the delivery slices (5), verification (6), dependencies and Sam's acceptance of three stale modules (7), open items (8), the slice each remaining finding lands in (9), corrections to the older design (10).
2. This file — who is running, how to drive them, what to do next.
3. `docs/handoffs/2026-12-14-agent-access/implementation-agent-rules.md` — the common rules given to every implementation agent (test budget, worktree and git rules, spec artifacts, guards, report format).
4. `docs/handoffs/2026-12-14-agent-access/codex-reviewer-standing-brief.md` — the standing brief the Codex reviewer session was started with.

## What Sam asked for (2026-12-14, his words, shortened only where marked)

- Assess the state of "make CVErt Ops software agents love to use" and the general agentic accessibility plans; "You own the assessment, any planning for next tasks, and execution."
- "Collaborate with a persistent Codex --yolo gpt-6.3-astra high session with the new codex-collab toolsmith tool ... be very proactive working with codex."
- "Codex review required on PRs, up to 3 rounds addressing valid findings between, re-use the same reviewer codex session (don't use your main collaborator codex for this), land PRs unless there is an *exceptionally* good reason to hold them open."
- "act as an orchestrator and use sensible model routing (Opus 5.5 high is a good default for agents doing substantiative work)."
- "There are *many* agents working on this machine; dozens. Do NOT run the full test suite. Do not even run full test files unless strictly necessary. Agents should run the *absolute minimum set of tests* required for their task, and minimum means minimum, not 'conveniently easy'. Every subagent invocation must include instructions to that effect."
- On the three stale transitive modules: "Yes, accept all three".
- Sam offered this handoff and compaction; the orchestrator chose to do it.

## Headline state

- Repository `scarson/CVErt-Ops`. `origin/dev` was `36c52358` when the work started and `8dadfc5e` at this writing (other sessions land pull requests continuously).
- Orchestrator worktree: `C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\distracted-diffie-6a7ca1`, on branch `docs/agent-access-delivery-plan`.
- Open pull request from this session: [scarson/CVErt-Ops#329](https://github.com/scarson/CVErt-Ops/pull/329) (the decisions and delivery plan, docs only). Its first commit is `ed317dee`; the commit that adds this handoff, Sam's dependency acceptance and section 9 of the plan follows it on the same branch. The Codex reviewer's first round on it was still running at this writing.
- The reviewer's first round on pull request 329 returned 11 findings (verdict: land after fixes); all were judged valid and applied in the second commit. Its second round has not been run.
- No implementation code has landed yet. Two implementation pull requests are open and unreviewed: [scarson/CVErt-Ops#331](https://github.com/scarson/CVErt-Ops/pull/331) (search and check contract, from `contract-search-check`) and [scarson/CVErt-Ops#332](https://github.com/scarson/CVErt-Ops/pull/332) (alert feed contract, from `contract-alert-feed`). The other two agents were still building.
- **Update, about 08:10 UTC.** Three implementation pull requests are open: 331 (reviewer round 1 running), 332 (the comment rewording below is done, commit `0cf85736`; reviewer round 1 queued behind 331 with `--wait`), and [scarson/CVErt-Ops#333](https://github.com/scarson/CVErt-Ops/pull/333) (rate limit and server version, from `contract-ratelimit-identity`, worktree `agent-ad22d2f9b3235b709`; not yet sent to the reviewer). `contract-watchlist-items` and `client-generation-experiment` were still running. Review message files for each round are in the session scratch folder as `review-<number>-r<round>.md`.
- **Update, about 08:50 UTC, after the compaction.** All five agents have reported. A fourth implementation pull request is open: [scarson/CVErt-Ops#335](https://github.com/scarson/CVErt-Ops/pull/335) (watchlist items and the CVE-only replace, from `contract-watchlist-items`, worktree `agent-a4f6ddeaa7325325a`). Reviewer state: 331 round 1 returned four findings (an over-exhaustive check description, date text that promises stricter parsing than exists, no HTTP test of the score-filter binding, an unenforced claim about feed severity values), all judged valid and sent to `contract-search-check`; 332 round 1 running; 333 and 335 round 1 queued behind it. The client-generation experiment's verdict (generate from the 3.1 document, two generator settings, one overlay action) is in the plan's decision row 3 and its section 9 list "Facts about the generated client"; its scratch files are under the session scratch folder's `clientgen\` and are not needed again.
- **Update, about 10:10 UTC.** Merged into `dev`: pull request 331 (merge commit `1de302e9`) and 333 (`e49d155c`), each after two reviewer rounds. Pull request 332: reviewer verdict LAND at round 2; its agent is doing a last merge of `dev` and regeneration, then it is merged. Pull request 335: six round-1 findings fixed, round 2 queued. Pull request 329: round 2 returned ten findings on the plan, the handoff and the rules attachment, all applied; it is landed without a third round, and the design revision's review reads the plan again. The collaborator's turn 3 corrected the client plan in four places (nil replace lists refused, the wait budget scoped to one command or tool call, merge rules for priority data, `limit` on fixed-size list routes).
- **Coordination with another orchestrator.** Session `local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52` ("Test suite audit and performance plan") is changing test files across the repository. Agreed with it, and confirmed by Sam: its sessions leave the test files in our open pull requests alone until each merges; after each merge into `dev`, send it one line (`SendMessage` to that session id); do not change anything in `internal/testutil` without asking it first; message it before any `docker desktop restart`. It was told which behaviours pull requests 331, 332 and the watchlist one change.
- The earlier note, kept for the record: review feedback owed to `contract-alert-feed` before its pull request lands (since done): reword the comments in `internal/store/alert_rule.go` (on `ListAlertEventsParams.Ascending`) and `internal/store/alert_event_feed_test.go` that still say a poller sees each fire exactly once. Its brief had kept it out of `internal/store`; comment-only edits there are now allowed.
- Each agent's report listed defects outside its task. They are in the plan's section 9 table with the slice that takes each; nothing from those reports lives only in the conversation.

## What exists now that did not this morning

| Artifact | What it is |
|---|---|
| `dev/plans/2026-12-14-agent-access-decisions-and-delivery-plan.md` | Decisions, slices, verification, dependency status, finding-to-slice table |
| Note under the title of `dev/plans/2026-11-13-api-client-cli-and-mcp-server-design.md` | Says that design's sections 12 and 13 are superseded and where |
| "Gate answers (2026-12-14 ...)" in `dev/plans/reviews/2026-11-13-api-client-cli-and-mcp-server-design.ledger.md` | Sam's delegation and dependency acceptance in his words; why the design review closes without its closure reads |
| `PLAN.md` open-work line, `README.md` agent section | Status moved from "waiting for a decision" to "in progress" |
| `dev/implementation-log/2026-12-14T0703Z-agent-access-decisions-and-delivery-plan.md` | Log entry for the plan |
| Codex collaborator replies | `C:\Users\Sam\.local\state\codex-collab\cvert-agent-ux-collab\turn-001.reply.md` (independent assessment, 993 lines: ranked findings with file and line evidence, staleness table, positions on each decision, slicing) and `turn-002.reply.md` (corrections to the first briefs, the `target_id` design with the exact evaluator lines to change, the package and CPE watchlist trace, the five guard tests). Read these before planning a slice they bear on; the plan summarises them and does not copy their evidence. |

## In flight

### Implementation agents (Agent tool, `subagent_type: general-purpose`, `model: opus`, `effort: high`, `isolation: worktree`, background)

Each was told to branch from `origin/dev`, follow the common rules, open a pull request into `dev`, not merge, and send a final report. Each received a second message with Codex's corrections before finishing. Reach one with `SendMessage` to its name; a send resumes a finished agent with its context intact.

| Agent name | Branch | Worktree under `C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\` | Holds |
|---|---|---|---|
| `contract-search-check` | `fix/search-and-check-contract` | `agent-a3babd7f176ce798f` | Score filters in the spec (NaN refused); `package_name` requires `ecosystem`; date-only `date_to` as an exclusive next-midnight bound; severity and score docs; problem types `check_time_limit` and `check_busy`; `last_affected` on advisory detail |
| `contract-alert-feed` | `fix/alert-feed-contract` | `agent-a8aefc675dd31e72d` | Strict `last_match_state` (empty and repeated values refused too); problem type `invalid_cursor` (Go constant `problemTypeInvalidCursor` in `alert_events.go`); a cursor body without a position refused; spec text for current-state semantics; rule `status` filter limited to the five database values; problem type `dry_run_busy` for slot exhaustion only |
| `contract-watchlist-items` | `feat/watchlist-cve-items-replace` | `agent-a4f6ddeaa7325325a` | Audit rows for single add and remove; `watchlist_item_exists` only when the full item identity matches (a same-package, different-namespace conflict stays an untyped 409); `item_type` filter validated; 413 for an oversized body in the shared decode path; `PUT /orgs/{org_id}/watchlists/{id}/cve-items` with body `{"cve_ids": [...]}`, its watch-scope, security-table and route-inventory entries |
| `contract-ratelimit-identity` | `fix/rate-limit-retry-after-and-server-version` | `agent-ad22d2f9b3235b709` | `Retry-After` computed from the org bucket; problem type `rate_limited`; server build version in `whoami` (reuse `srv.versionInfo` if it already carries it); a version build argument in `docker/Dockerfile`, checked by building the binary with the linker flag, not by building the image |
| `client-generation-experiment` | none (scratch only, no worktree) | `C:\Users\Sam\AppData\Local\Temp\claude\s\841093568769\scratchpad\clientgen\` | Measures whether `oapi-codegen` v2.9.0 generates a fit client from the OpenAPI 3.1 `openapi.json` for the 17 operations the clients call; reports config, operation IDs, and fitness on nine points. Its report decides whether a 3.0 artifact is committed. |

One change the first brief asked for was withdrawn: the alert feed does NOT return a cursor on a first empty page, because pre-existing events have negative feed positions and no fixed start cursor exists.

### Codex sessions (tool: `/c/Users/Sam/.local/share/toolsmith/tools/bin/codex-collab`, run every `start` and `send` as a background Bash task; it blocks until Codex exits and ends with `STATUS:` and `REPLY:` lines)

| Name | Role | State |
|---|---|---|
| `cvert-agent-ux-collab` | The persistent collaborator: design positions, plan checks, second opinions. Two turns done, both `OK`. | Idle |
| `cvert-agent-ux-reviewer` | The pull request reviewer, one session reused for every pull request. Turn 1 is the review of pull request 329. | Running at this writing |

Other names in `codex-collab list` (`cvert-testaudit-*`, `ic-*`, `ut-*`) belong to other sessions. Do not send to them.

Usage:

```
codex-collab send --name cvert-agent-ux-collab --message <file> --timeout-min 45
codex-collab send --name cvert-agent-ux-reviewer --message <file> --cwd <worktree that has the PR branch checked out> --timeout-min 40
codex-collab reply --name <name>          # print the last turn's final message
codex-collab status --name <name>
```

A round counts only when `STATUS: OK`. `DEAD` with "model is at capacity" or "flagged for possible cybersecurity risk": relaunch the same message after a few minutes; phrase reviews as correctness and regression review, never as attack. Both sessions were told: read-only, no tests, no builds, no Docker, no scratch copies of the repository. After a turn, `codex-collab scratch --name <name>` lists any temp directories its log names; clean only ones that turn created.

## Landing procedure for each implementation pull request

1. The agent's final report arrives as a message from its name. Read it; read the diff yourself (`gh pr diff <n>`), at least the handler and test changes.
2. Reviewer round 1: write a message file giving the pull request number, the agent's worktree path, the base, and the intended behaviours as a list (take them from the brief plus the corrections); `codex-collab send --name cvert-agent-ux-reviewer --cwd <agent worktree> ...` in the background.
3. Judge each finding yourself (the project's `superpowers:receiving-code-review` discipline: verify before agreeing). Send the valid ones to the agent by `SendMessage`, with the test-budget rule restated. The agent fixes, pushes, reports.
4. Up to three reviewer rounds in total. Land when the verdict is LAND or the remaining findings are ones you have judged invalid or deferred with a written reason in the pull request.
5. Merge with a merge commit, as the repository's history does: `gh pr merge <n> --merge`. Sam's standing preference (memory `feedback_land_work_bias_to_action`) is to land instructed work without asking. Then send one line naming the merged pull request to the test-suite audit session (see "Coordination with another orchestrator" under the headline state).
6. The next spec-changing pull request then conflicts in `openapi.json` and `web/src/lib/api/schema.d.ts`. Tell its agent: merge `origin/dev`, regenerate both files (rules section 4), rerun the five guards by name with `GENERATE_OPENAPI` unset, push. Then check that the package still compiles together (a duplicate Go constant across two pull requests only shows after both land): the five guards compile `internal/api`, which is enough.
7. After each landing, tell the collaborator nothing unless a decision changed; update the plan's slice table only if scope changed.

Suggested merge order: whichever passes review first, but land `feat/watchlist-cve-items-replace` last of the four if it is still in review, because it is the largest and touches the most shared files (`server.go`, `key_scope.go`, `openapi_security.go`, `contract.go`).

## Queue after the four contract pull requests (plan section 5 has the full table)

0. **Contract follow-ups slice.** Every row of the plan's section 9 assigned to it (handler, query, schema and comment changes, including a `limit` on three list routes and a middleware that refuses a malformed query string). Needs the four contract pull requests landed, because it changes their code. Its brief is drafted in the session scratch folder as `brief-contract-followups.md`; if that folder is gone, rebuild the brief from section 9's rows. It must land before the agent guide and before the client is generated.
1. **Agent guide slice.** `docs/agents.md`, the route serving it at `/api/v1/agents.md` (with its security-table, watch-scope and inventory entries), the link from the OpenAPI description, and every row of the plan's section 9 assigned to it (spec text for package and CPE item behaviour, `x-api-key-scopes`, check item examples, watchlist item body rules, declared error statuses, the README's "read-only" sentence). Needs the contract follow-ups landed, since it documents their behaviour. It changes no handler other than adding its own route.
2. **Design revision slice.** Done as [scarson/CVErt-Ops#344](https://github.com/scarson/CVErt-Ops/pull/344) by agent `design-revision` (worktree `agent-ab67d9a8c133cf9cb`, branch `docs/agent-access-design-revision`, cut from the plan's branch). Not yet reviewed. Owed to it before review: PLAN.md Appendix B's "sees each change exactly once"; no guessed tool list when the identity lookup fails (the tool list is refused with a recognisable error); agreement with `dev/plans/2026-12-14-generated-client-and-wrapper-plan.md`.
3. **Generated client slice.** Planned in `dev/plans/2026-12-14-generated-client-and-wrapper-plan.md` (checked by the collaborator in its turn 3; reply at `C:\Users\Sam\.local\state\codex-collab\cvert-agent-ux-collab\turn-003.reply.md`). The generation experiment is finished and is not repeated: its settings are in the plan's section 9 list "Facts about the generated client". Generate only after the contract follow-ups land, from the spec on `dev`. Dependency status was verified 2026-12-14 (plan section 7).
4. **Client wrapper slice** (`internal/apiclient`), per the same plan file; start it on the generated client's branch while that one is in review. Then, in parallel: **MCP over HTTP, read-only** (five tools, scope-aware tool list, watch allow-list entry for `POST /api/v1/mcp`, disabled by default, non-tool MCP requests spend one org token) and **CLI foundation**.
5. **Targeted advisory answer** (`target_id` on `POST /check`): right after the first MCP delivery. The collaborator's turn 2 reply names the evaluator lines.
6. Then: MCP events and watchlist reads; CLI events and watchlists with Trivy input; rule tools and commands; MCP write tools; real-host checks and default on; stdio.

Before building any slice from item 3 on: a short written plan, checked by the collaborator. The 2026-11-13 design has the detail (tool schemas, limits, exit codes, the in-process transport); the plan's sections 4 and 10 say where it is wrong.

## Operational guardrails established this session

- **Test budget** as Sam stated it; it is in the rules file and must be restated inside every agent prompt, not only by reference.
- **Pull requests into `dev` run no CI** (`.github/workflows/ci.yml` triggers on `main` only). Verification is: the agent's named tests; the five database-free guards (`TestOpenAPISpec`, `TestOpenAPISpec_MatchesRoutes`, `TestOpenAPISecurity_TableCoversEveryOperation`, `TestKeyScopeRouteInventory`, `TestResponseEncoding`); `TestOpenAPISecurity_MatchesEnforcement` (database) when a route is added; and the Codex reviewer, told that untested callers are its first concern.
- **`GENERATE_OPENAPI` must be unset** when running the drift test as a check; any non-empty value, `0` included, makes it rewrite `openapi.json`.
- **Spec artifacts** are regenerated with `GENERATE_OPENAPI=1 go test -count=1 -run '^TestOpenAPISpec$' ./internal/api/` and `/c/Users/Sam/Code/CVErt-Ops/web/node_modules/.bin/openapi-typescript openapi.json -o web/src/lib/api/schema.d.ts`; agents must not run `npm ci`.
- **A fresh worktree needs `web/dist`** copied from the main checkout before `internal/api` builds, even for database-free tests.
- **The Agent tool's `isolation: "worktree"` works here**: it creates `.claude/worktrees/agent-<id>` (locked), and the agent can run git there. Agents were told to `git fetch origin dev` and `git switch -c <branch> origin/dev` first.
- **Problem type URIs** use `urn:cvert:error:<snake_case>`, each constant declared in its own handler file.
- **Shared files** (`openapi_spec.go`, `openapi_security.go`, `key_scope.go`, `server.go`, `contract.go`) get one owner per batch; parallel agents were given disjoint handler files.
- **If Docker answers 500**: agents stop and report; the orchestrator checks no other session is mid-run before `docker desktop restart`, and first saves `docker desktop diagnose` output (Sam's global instruction).
- **Dependency acceptance is scoped**: the three stale modules are accepted as transitive modules of the MCP SDK and the generator runtime. Registering an MCP resource template or generating a union type makes one of the two unreachable modules reachable; ask Sam again then.

## Seams

- **Four parallel pull requests, two generated files.** Covered in the landing procedure, step 6.
- **`problemTypeInvalidCursor`** is declared by the alert-feed pull request. The plan's section 9 proposes reusing it for the other cursor refusals later; nobody else declares it in this batch.
- **`contract.go`** is edited by the watchlist pull request (413 in the shared decode path). That changes the status every `decodeJSON` caller gives for an oversized body: the reviewer must look for tests elsewhere asserting 400 for that case.
- **The plan pull request (329) and the reviewer.** The handoff commit was added while the reviewer's first round was reading the branch. Its findings may refer to the first commit only; tell it in round 2 what the second commit added (Sam's acceptance, section 9, this handoff and the two attachment files).
- **Other sessions** are landing pull requests into `dev` all day (test-audit work, among others). Always `git fetch origin dev` before judging a conflict; never assume `dev` is where it was.
- **Design versus plan.** Until the design fold slice lands, an implementer who reads only the 2026-11-13 design will build the wrong thing in about twenty places. Every brief must name the plan as the authority.
- **The collaborator saw an earlier draft of the plan** (before section 9 and the dependency acceptance). Tell it when asking for the next plan check.

## Things not yet done that are easy to lose

- Commit on `docs/agent-access-delivery-plan` and push (done by the commit that adds this file); answer the reviewer's findings on pull request 329; land it.
- (Done.) The `client-generation-experiment` verdict is in the plan's decision table row 3: generate from the 3.1 document.
- The rate-limit agent's report lists what every other 429 site sends; decide per the plan's section 9 row.
- Real-host checks (does Claude Code or Codex send an `Origin` header; time limits) need a running server with the MCP endpoint; nothing is scheduled until the endpoint exists.
- Journal: a project note was written at the start of the session (state found, the watch-scope catch, tool paths). Add one at the end of the session with what was learned about orchestrating with `codex-collab`.
- No papercuts were hit that cost more than a few minutes; nothing to log there so far.

## Continuation prompt

> You are the orchestrator of the CVErt-Ops agent-access work (REST contract fixes, a generated API client, an MCP endpoint over HTTP, a CLI), acting for Sam with full ownership of planning and execution. Read `docs/handoffs/2026-12-14-agent-access-orchestration-handoff.md` first, then `dev/plans/2026-12-14-agent-access-decisions-and-delivery-plan.md`. Work in the worktree `C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\distracted-diffie-6a7ca1`. Four Opus implementation agents (`contract-search-check`, `contract-alert-feed`, `contract-watchlist-items`, `contract-ratelimit-identity`) and one experiment agent (`client-generation-experiment`) were running in the background; their reports arrive as messages, and `SendMessage` to a name resumes it. Two Codex sessions exist under the `codex-collab` tool: `cvert-agent-ux-collab` (collaborator; consult it proactively on plans and decisions) and `cvert-agent-ux-reviewer` (pull request reviews only, up to three rounds each, one session reused). For each pull request follow the handoff's landing procedure and merge it into `dev` when review passes. Rules that never bend: never run the full test suite or whole test files; every subagent prompt restates the minimum-test rule; pull requests into `dev` have no CI, so the five named guard tests and the Codex review are the checks; address Sam by name and report honestly what was and was not verified. When the four contract pull requests have landed, dispatch the contract follow-ups slice; when that has landed, dispatch the agent guide slice and the generated client slice (planned in `dev/plans/2026-12-14-generated-client-and-wrapper-plan.md`), then the client wrapper. The handoff's headline state says which of these have already happened.

## Review of this handoff

Rounds run on the written draft, in order; findings were fixed before the next round.

- **Round 1 — naive fresh agent (3 findings applied).** The tool path for `codex-collab` was missing from the usage block's context (added to the section heading); "the rules file" was ambiguous between the scratch copy and the repository copy (the repository copy is now the only one named); the landing procedure did not say how to merge (merge commit, with the command).
- **Round 2 — recency bias (2 findings applied).** The withdrawn "cursor on every page" requirement, decided mid-session, was absent (added under the agent table); the collaborator's two reply files, read early and holding evidence the plan only summarises, were not pointed at (added to the artifact table).
- **Round 3 — seams (2 findings applied).** The `contract.go` 413 change reaching every `decodeJSON` caller was not called out for the reviewer; the collaborator having read an earlier draft of the plan was not recorded.
- **Round 4 — operational guardrails (1 finding applied).** The agent rules and the reviewer brief lived only in a session scratch folder that a reboot clears; both are now copied into `docs/handoffs/2026-12-14-agent-access/`.
- **Round 5 — loss-averse (1 finding applied).** Sixteen assessment findings that no dispatched slice covers existed only in the collaborator's reply and this conversation; they are now the plan's section 9, each with the slice that takes it. Five SDK facts for the MCP slices were added below that table.
- **Round 6 — delegated-authority provenance (session-specific: Sam delegated decisions and gave one sign-off in chat, and later agents will act on them) (1 finding applied).** Sam's instructions and his dependency acceptance are quoted in his words in this file and in the design's review ledger, and the acceptance's scope is stated so a later slice cannot stretch it. Added the quoted "What Sam asked for" section.
- **Round 7 — shared-machine safety (session-specific: dozens of agents share Docker and the Codex state directory) (1 finding applied).** The list of Codex session names includes other sessions' names; added the warning not to send to them, and the rule to clean only scratch a turn of ours created.
- **Second pass through rounds 1 to 7 (1 finding applied).** While the draft was being reviewed, the Codex reviewer's findings on the plan and two agents' final reports arrived, which made the headline state stale. The headline state, the feedback owed to the alert-feed agent, and the pointer to where the agents' out-of-task findings went were added. A re-read after that found nothing further.

These rounds were run by the author in one sitting, not by separate reviewers; treat them as a structured self-check.
