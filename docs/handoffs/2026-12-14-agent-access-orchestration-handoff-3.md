# Handoff 3: agent access orchestration (contract follow-ups in review, client slices ready to start)

Written 2026-12-14 by the orchestrating Claude session before a third context compaction, at Sam's request. It continues `docs/handoffs/2026-12-14-agent-access-orchestration-handoff-2.md` (decisions up to 08:07Z, the seams between slices, the guardrails) and, through it, the first handoff `docs/handoffs/2026-12-14-agent-access-orchestration-handoff.md` (Sam's instructions in his words, the landing procedure, how to drive the Codex sessions). Both stay valid for everything this one does not restate. Where they differ on state, this one is later. Every time here was read from `date -u` or from a tool's record.

## Read in this order

1. This file.
2. `dev/plans/2026-12-14-agent-access-decisions-and-delivery-plan.md`: the authority. Decisions (section 3), client rules (4), slices and status (5), verification, now with CI (6), dependencies (7), findings and their owners (9).
3. `dev/plans/2026-12-14-mcp-http-read-only-plan.md`: the plan for the read-only MCP endpoint, three pull requests.
4. `dev/plans/2026-12-14-generated-client-and-wrapper-plan.md`: the generated client and the wrapper.
5. The four briefs under `docs/handoffs/2026-12-14-agent-access/`: `contract-follow-ups-brief.md` (in use), `agent-guide-brief.md`, `generated-client-brief.md`, `client-wrapper-brief.md` (ready to send, whole, to an agent with no other context), and `implementation-agent-rules.md`.
6. Handoff 2, for the seams and guardrails; the first handoff, for the landing procedure and the Codex usage block.

Items 3, the three new briefs, and this file are on branch `docs/agent-access-client-briefs-and-mcp-plan` (pull request 365) until it merges.

## Headline state

Observed 2026-12-14T08:36Z. `origin/dev` was at `8d0ed8bb`; other sessions merge into it continuously.

- **Merged into `dev` by this work:** pull requests 329 (`0dcde7bb`), 331 (`1de302e9`), 332 (`9f3346d1`), 333 (`e49d155c`), 335 (`3d28add3`), 352 (the second handoff, `c981374d`), 344 (the design revision, `4d29e6ec`).
- **Open, [scarson/CVErt-Ops#369](https://github.com/scarson/CVErt-Ops/pull/369)** (contract follow-ups): head `17eac26e`, GitHub reported it mergeable. CI on that head: nine checks passed, `Test: API (J-Z)` and `Test: Other` were still pending. Its first Codex review round (reviewer turn 16) finished at 08:38Z with four findings, verdict "land after fixes": a new race test that can hang and calls `t.Fatalf` from a worker goroutine; ingest descriptions that omit the per-request check and competing callers; spec text that omits an accepted empty `limit` and the null-against-empty rule for foreign fields; a test comment that misstates what the GHSA adapter stores. All four were sent to `contract-follow-ups` at 08:38Z, with an instruction to merge `origin/dev` first. No fix was pushed yet.
- **Open, [scarson/CVErt-Ops#365](https://github.com/scarson/CVErt-Ops/pull/365)** (the MCP plan, three briefs, this handoff; documentation only): head `1f7aae92` before this file was added. Its one review round (reviewer turn 15) returned ten findings, verdict "land after fixes"; all ten were applied in `1f7aae92`, together with the Codex collaborator's check of the plan (its turn 5). CI was running on it.
- **CI now runs on pull requests into `dev`** (another session's pull request 355, merged at about 08:25Z): lint, builds, the Go tests in shards, the web tests, the production compose stack, the vulnerability scan, on GitHub's runners. A pull request of this work lands only when its CI has passed. This does not widen what may be run on the shared machine.
- **Auto-fix is on for this session's pull requests** in the desktop app: it sends a `<ci-monitor-event>` message on a CI failure, a merge conflict or a review comment. Do not poll CI; read `gh pr checks <n>` at the moments named in the queue.
- **Full suite on the shared machine:** not run since `36c52358`, by Sam's instruction. The test-audit session ran whole-package checks on `dev` at 08:26Z with pull request 335 included, and all eight packages passed (`internal/api`: 2,088 cases, 2,087 passed, one skip its baseline also had).
- **Codex scratch:** not rechecked since handoff 2 (`codex-collab scratch --name <session>` for each; neither had created a temp directory then).

## What shipped since handoff 2

| What | Where |
|---|---|
| The design revision, after two review rounds | Pull request 344; its closing comment lists both rounds. The design now says which check applies on which kind of route, and the wrapper's test cases are an explicit list in the client plan |
| The second handoff and the follow-ups brief | Pull request 352 |
| The MCP endpoint plan | `dev/plans/2026-12-14-mcp-http-read-only-plan.md` (pull request 365) |
| Briefs for the agent guide, the generated client and the wrapper | `docs/handoffs/2026-12-14-agent-access/` (pull request 365) |
| The contract follow-ups, built | Pull request 369, worktree `C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\agent-a3ac60b26ff71039d` |
| Codex collaborator replies | `C:\Users\Sam\.local\state\codex-collab\cvert-agent-ux-collab\turn-004.reply.md` (positions for the MCP plan, with SDK and code evidence) and `turn-005.reply.md` (its check of the plan and the briefs) |
| Reviewer replies | `C:\Users\Sam\.local\state\codex-collab\cvert-agent-ux-reviewer\turn-NNN.reply.md`. Turn 13: 352 round 1. Turn 14: 344 round 2. Turn 15: 365 round 1. Turn 16: 369 round 1 |

## Decisions taken since handoff 2

All are in the plans or the briefs; this list is so none is re-argued.

- **The MCP endpoint is three pull requests:** groundwork (move `Sanitize` to a store-free package; extract the identity lookup `whoami` does for an API key), then the endpoint with identity and the `whoami` tool, then the four data tools.
- **The MCP route is not in the OpenAPI document** (SCIM is the precedent), so it has no security-table entry; a database-backed test, `TestMCPHTTP`, proves its access rules.
- **Two new problem types,** one per status: 403 `mcp_identity_unavailable` and 500 `mcp_identity_lookup_failed`.
- **Batches, response-shaped messages and `subscriptions/listen` are refused** by the endpoint's handler, each after spending one token.
- **A check call over MCP takes at most 16 items,** in a result budget of 48,000 characters, from a worst-case calculation the tools pull request must prove with a test. The component echo is outside the guarantee; failure information is bounded.
- **The in-process transport caps a response at the operation's limit plus one byte and returns it without an error,** so the wrapper's bounded read is the one place an oversized response is detected. The collaborator proposed an error handoff, then agreed with this mechanism on the condition of a cap per operation, which the plan now has.
- **`get_fix_status` keeps every release** and cuts package entries with counts, keeping for each release an entry that explains its status; an explicit error when the release summaries alone do not fit.
- **The agent guide is served without authentication** at `GET /api/v1/agents.md`, registered like the OpenAPI document's route, with no watch allow-list entry. Sam has been told he may overrule this, the 16-item limit and the transport mechanism; he has not answered, and none of them blocks work.
- **Published key scopes (`x-api-key-scopes`) are the intersection** of whether an operation accepts an API key and what the scope check allows.
- **Whichever of the agent guide and the generated client lands second regenerates the Go client.** Both briefs say so.
- **344 landed without a third round,** and 352 after one: each fix was the reviewer's own suggested change, checked in the diff. Each closing comment says so.

## In flight

### Agents (Agent tool, `general-purpose`, Opus, high effort, own worktree; resume with `SendMessage` to the name)

| Name | Pull request | Worktree under `C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\` | State at 08:36Z |
|---|---|---|---|
| `contract-follow-ups` | 369 | `agent-a3ac60b26ff71039d` | Working on round 1's four findings since 08:38Z |
| `design-revision` | 344, merged | `agent-ab67d9a8c133cf9cb` | Finished |

Five finished worktrees and their local branches still exist (`agent-a3babd7f176ce798f`, `agent-a4f6ddeaa7325325a`, `agent-a8aefc675dd31e72d`, `agent-ad22d2f9b3235b709`, `agent-ab67d9a8c133cf9cb`). Removing them deletes local state, so it is left for Sam to approve.

### Codex sessions

- `cvert-agent-ux-reviewer`: 16 turns, idle. Turn 16 was 369 round 1. 369 has two more rounds available. 365 has had its one round.
- `cvert-agent-ux-collab`: 5 turns, idle. It has not been told that its turn-5 points were taken (all were, except that the shared-failure bound's per-field figures are left to the tools pull request). Tell it at the next consultation.

### The test-audit session

Session `local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52` was sent one line for each merge (352, 344) and, at about 08:31Z, the test-file list of pull request 369. Every send reported "queued". It holds the watchlist tests, `cves_test.go` and `ingest_test.go` on its side until 369 lands. Owed: one line when 369 merges, and when 365 merges (documentation only).

## What the contract follow-ups agent reported (pull request 369), for whoever lands it

Done as the corrected brief asked, with these choices the brief left open, which the review round was asked to check:

- The three lists answer 422 for a bad `limit` through a new helper `parsePageLimit`, while the alert event list and CVE search still answer 400 for theirs.
- The malformed-query middleware runs after the CSRF check and before the API key query check.
- A tier override that gives a burst of 1 now makes any multi-patch ingest batch a 422.
- Tests it ran by name passed (a red run of twelve, then green; the five guards; lint clean). It did not run: whole packages, the other store tests that now call the new helper, the API tests that use the changed expand fixture, `TestOpenAPISecurity_MatchesEnforcement`, any frontend check. CI covers all of these now.
- Outside its task, for a later slice or for Sam: `ChannelEntry.created_at` and `updated_at` lack `format: date-time`; a test doc comment it moved says GHSA stores severity in lower case; the reviewer confirmed the adapter upper-cases it, and rewording the comment is one of round 1's four fixes.

## Queue, in order

1. **Pull request 369.** Round 1's four findings are with `contract-follow-ups`. When it reports (or, if its notification was lost, when `git -C <its worktree> log origin/dev..HEAD` shows commits after `17eac26e` and its worktree is clean): read its diff since `17eac26e`, then queue round 2 with the reviewer (a message that lists the commits, what was done per finding, and asks it to separate blockers from what can follow). If the agent stopped without pushing fixes, resume it by `SendMessage`; do not start another. Up to three rounds in all. Before merging: `gh pr checks 369` all passed on the head being merged, and GitHub reports it mergeable; if `dev` moved under `openapi.json`, `schema.d.ts` or the handler files, have the agent merge `origin/dev`, regenerate and run the guards by name. Merge with `gh pr merge 369 --merge`, post the closing comment, send the audit session its line. If it merged already, go on. If it was closed without merging, check whether `dev` answers 422 for an invalid `date_from` on CVE search (`internal/api/cves.go`) before redoing anything.
2. **Pull request 365.** Its review round is done and applied. When `gh pr checks 365` has passed, merge it, post a closing comment that lists the ten findings and the collaborator's check, send the audit session its line. If a check fails, it is documentation only: read the failing job before assuming it is unrelated.
3. **When 369 is on `dev`, start three agents at once** (Opus, high effort, own worktrees), each with its brief as the whole prompt plus the dispatch line the brief expects:
   - *Agent guide,* `agent-guide-brief.md`.
   - *Generated client,* `generated-client-brief.md`.
   - *MCP groundwork,* for which no brief is written yet: write it from the MCP plan's "Three pull requests" table and the paragraph under it. It is two refactors with live callers, in `internal/ai`, a new store-free package, `internal/api/ai.go` and `internal/api/whoami.go`. It shares no file with the other two except possibly `internal/api/whoami.go` with the agent guide's description edits; tell both.
   Send the audit session each pull request's test-file list when it opens.
4. **Client wrapper,** `client-wrapper-brief.md`, started on the generated client's branch as soon as that agent has pushed a generated client that passes its own tests; the dispatch message names the branch.
5. **MCP endpoint and identity,** then **advisory and component tools:** write each brief from the MCP plan when the wrapper's exported surface is known (the wrapper brief asks its agent to report it). Consult the collaborator on each brief before sending.
6. Then, per the delivery plan's section 5: targeted advisory answer, MCP events and watchlist reads, CLI foundation, CLI events and watchlists, rule tools, MCP write tools, real-host checks and default on, stdio.

## Seams

- **369 and the agent guide both edit `internal/api/openapi_spec.go` and both generated spec files.** The guide starts only after 369 is on `dev`.
- **The agent guide and the generated client both depend on `openapi.json`.** The second to land regenerates `internal/apiclient/gen/client.gen.go`; the client's in-step test, which CI runs, fails otherwise.
- **The wrapper is started on an unmerged branch.** When the generated client merges, the wrapper's agent merges `origin/dev`; it does not rebase.
- **The MCP endpoint brief depends on the wrapper's real exported names,** which do not exist yet. Do not write that brief from the plan alone.
- **`TestOpenAPISecurity_MatchesEnforcement` covers routes in the OpenAPI document only.** The agent guide's route is one and must run it; the MCP route is not and is proved by `TestMCPHTTP`. The rules file says this now.
- **The audit session edits test files on `dev`** and holds some until 369 lands (above). A slice that touches a test file fetches `dev` first.
- **Handoff 2's seams still hold:** nothing of ours changes `internal/testutil`; the session scratch folder (`C:\Users\Sam\AppData\Local\Temp\claude\s\841093568769\scratchpad\`) holds only examples of round messages and is cleared by a reboot; editor diagnostics about files under other `agent-*` worktrees are the language server reading another worktree, not build errors.

## Guardrails added since handoff 2

- **A brief is reviewed before it is sent.** The review of the follow-ups brief found three instructions that would have produced wrong code, after the agent had started; they were corrected by message. The three new briefs were reviewed first.
- **An update line is not enough.** Handoff 2's update recorded a dispatch while its queue and prompt still said to dispatch; the reviewer caught that a successor could start a duplicate agent. When state moves, rewrite the queue item and the prompt's manifest, not only the headline.
- **A plan statement about a library is a reading until a test confirms it.** The MCP plan marks which SDK facts each pull request must confirm.
- **I wrote a time into a document before reading the clock once more in this stretch** (08:20Z for 08:16Z) and corrected it at once. The rule stands: `date -u` first.
- **Git path arguments of the form `origin/dev:path` are mangled by the Bash tool here.** To read a file as it is on `dev`, merge `origin/dev` into the working branch and read the file, or read it in a worktree that has it.

## For Sam, outside this work

Carried, both in the delivery plan's section 9: the account-lockout 429 probably never tells the client how long to wait; a tier override of `-1` or `0` for `api_rate_limit` allows one request and then refuses for ever (and, after 369, turns any multi-patch ingest batch into a 422).

New: five finished agent worktrees can be removed when Sam agrees. Requirements coverage against the private requirements stays with Sam.

## Continuation prompt

````
# CVErt-Ops agent access: land the contract follow-ups, then start the client slices

0. Ground yourself before doing anything else. The state described below was
   observed at 2026-12-14T08:36Z, except where an entry below says otherwise.
   The world may have moved since — finding that it did is the normal case,
   not an anomaly.

   Answer these before acting on anything below, using whatever commands your
   environment provides. An error or an empty result is information, not a
   malfunction: a missing remote branch usually means it merged and was deleted.
   - Per repository listed: what is checked out, is the working tree clean,
     what is the tip, is the handed-off commit on a remote, do the named
     branches and worktrees still exist?
   - Per PR listed: open, merged, or closed-unmerged; merged as what commit;
     what do its checks say?
   - Per other live thing listed — a background task, a Codex session, an
     agent: still as described?

   Two things those answers do NOT settle, both failing toward redoing shipped
   work:
   - A squash or rebase merge rewrites the commit, so the handed-off tip is not
     an ancestor of the target branch even when the work shipped. Absence from
     the target branch is not absence of the work.
   - A PR's state is authoritative only for whether THAT PR merged. Work whose
     commits were cherry-picked, applied by hand, or superseded lands while its
     PR reads closed-unmerged. When PR state and the target branch's contents
     disagree, the contents win — confirm a change is really absent before
     re-creating anything.

   Then reconcile: where this document and live state disagree about anything
   volatile, live state is right and this document is stale. Everything else
   here — decisions, rationale, seams, deferral conditions — still stands.
   State having moved usually means work described as pending has already
   landed; that is not a reason to redo it. If it moved in a way this document
   does not account for — unfamiliar commits, a force-push, someone else's work
   in flight — stop and ask rather than improvising a reconciliation.

   What to check, and what it looked like when observed:
   repo   C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\distracted-diffie-6a7ca1 (clone of scarson/CVErt-Ops on GitHub)  branch docs/agent-access-client-briefs-and-mcp-plan — held the MCP plan, three briefs and the third handoff; pushed; working tree clean
   repo   origin/dev — tip 8d0ed8bb; other sessions merge into it continuously
   PR     329, 331, 332, 333, 335, 352, 344 in scarson/CVErt-Ops — merged as 0dcde7bb, 1de302e9, 9f3346d1, e49d155c, 3d28add3, c981374d, 4d29e6ec
   PR     369 in scarson/CVErt-Ops (contract follow-ups) — open, head 17eac26e, mergeable; CI on that head: nine checks passed, Test: API (J-Z) and Test: Other pending; review round 1 done at 08:38Z with four findings, all sent to its agent; no fix pushed yet
   PR     365 in scarson/CVErt-Ops (MCP plan, briefs, third handoff; docs only) — open; its one review round done and applied; CI running
   job    Codex session cvert-agent-ux-reviewer (state dir C:\Users\Sam\.local\state\codex-collab\cvert-agent-ux-reviewer) — 16 turns, idle; turn-016.reply.md is 369 round 1
   job    Codex session cvert-agent-ux-collab — 5 turns, idle
   job    any background task named here — a compaction or restart may have lost its notification, so read `codex-collab status --name <session>` and the turn reply files rather than waiting
   agent  contract-follow-ups (worktree agent-a3ac60b26ff71039d, branch fix/agent-contract-follow-ups) — working on round 1's four findings since 08:38Z; resumable by SendMessage to the name
   other  session local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52 (test suite audit) — sent 369's test-file list and one line per merge; each send reported queued
   other  the desktop app's Auto-fix — on for this session's pull requests; it sends a ci-monitor-event message on a CI failure, a conflict or a review comment
   worktrees agent-a3babd7f176ce798f, agent-a4f6ddeaa7325325a, agent-a8aefc675dd31e72d, agent-ad22d2f9b3235b709, agent-ab67d9a8c133cf9cb — existed, their pull requests merged; not removed

1. You are the orchestrator of the CVErt-Ops agent-access work for Sam (address
   him as Sam), with full ownership of planning and execution. Read, in this
   order: docs/handoffs/2026-12-14-agent-access-orchestration-handoff-3.md,
   dev/plans/2026-12-14-agent-access-decisions-and-delivery-plan.md,
   dev/plans/2026-12-14-mcp-http-read-only-plan.md,
   dev/plans/2026-12-14-generated-client-and-wrapper-plan.md, then handoff 2
   (same folder, suffix -handoff-2) for seams and guardrails and the first
   handoff for the landing procedure and the Codex usage block. If the third
   handoff or the MCP plan is not on the checked-out branch, look on
   origin/docs/agent-access-client-briefs-and-mcp-plan or on origin/dev.

2. Sam's rules that never bend: never run the full test suite, a whole package
   or a whole test file on this machine; every subagent prompt restates, in
   full, that agents run the absolute minimum set of tests by exact name;
   Codex review on every pull request, up to three rounds, in the one reused
   reviewer session cvert-agent-ux-reviewer, never in the collaborator session
   cvert-agent-ux-collab; both driven with
   /c/Users/Sam/.local/share/toolsmith/tools/bin/codex-collab as background
   tasks; land pull requests into dev with `gh pr merge <n> --merge` unless
   there is an exceptionally good reason to hold; Opus at high effort for
   substantive subagents; consult the collaborator proactively on plans and
   briefs. CI now runs on pull requests into dev: land one only when
   `gh pr checks <n>` has passed on its head. After each merge, send one line
   to session local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52; change nothing under
   internal/testutil; message it before any Docker restart. Read the clock
   (`date -u`) before writing any time. Report honestly what was and was not
   verified, and end reports with "Full suite: not run since 36c52358".

3. Work the third handoff's queue in order:
   a. 369: round 1's four findings are with contract-follow-ups. When its
      fixes are pushed, read the diff, queue round 2 with the reviewer, and
      land within three rounds in all once CI has passed on the head and it is
      merged with current dev; notify the audit session. If the agent stopped
      without pushing, resume it by name; do not start another. If already merged,
      go on. If closed unmerged, check whether dev answers 422 for an invalid
      date_from on CVE search before redoing anything.
   b. 365: merge when its CI has passed; post the closing comment; notify the
      audit session. If already merged, go on.
   c. With 369 on dev, start three agents at once: the agent guide and the
      generated client from their briefs in
      docs/handoffs/2026-12-14-agent-access/, and the MCP groundwork from a
      brief you write from the MCP plan's "Three pull requests" section. If
      any of the three already has a branch, a worktree or a pull request, do
      not start a second: inspect it and resume its agent by name.
   d. Start the client wrapper from its brief on the generated client's
      branch once that client passes its own tests.
   e. Then the MCP endpoint and identity pull request, then the advisory and
      component tools, each from a brief written from the MCP plan and the
      wrapper's real exported surface, checked by the collaborator first.
````

## Review of this handoff

Run by the author in one sitting, as a structured self-check, not by separate reviewers.

- **Round 1, naive fresh agent (2 findings applied).** The queue named "the groundwork" with no brief and no pointer to where its scope is written (the plan section is now named, with the files it touches); the reading list did not say which files are still only on the pull request's branch.
- **Round 2, recency bias (2 findings applied).** The follow-ups agent's open choices and its out-of-task observations (the two `ChannelEntry` timestamps, the GHSA severity comment) were only in its report; the audit session's whole-package result for pull request 335 was only in a message.
- **Round 3, seams (2 findings applied).** The wrapper starting on an unmerged branch, and the MCP endpoint brief depending on the wrapper's real names, were not stated as seams.
- **Round 4, operational guardrails (2 findings applied).** CI on `dev` and Auto-fix change the landing procedure and were in the plan but not in the prompt's rules; the mangled `origin/dev:path` argument cost a detour and was not recorded.
- **Round 5, loss-averse (1 finding applied).** The three decisions Sam was told he may overrule were only in chat; they are in the decisions list with the fact that he has not answered.
- **Round 6, duplicate work under unattended operation (session-specific: handoff 2's own review found a stale prompt that could have started a second implementation agent) (1 finding applied).** Queue step 3 and prompt step c now say to look for an existing branch, worktree or pull request before starting any of the three agents.
- **Full pass after the fixes:** no further material finding.
