# Handoff 6: agent access orchestration (read-only MCP and the CLI's first slice landed; two slices being built)

This is the sixth handoff of one orchestration session on 2026-12-14. It records what changed after handoff 5 (state at 11:38Z). Handoff 5 and handoff 4 stay valid for everything this file does not restate: the landing procedure, how the two Codex sessions are driven, the guardrails, and what cannot be verified from git.

## Read in this order

1. This file.
2. `dev/plans/2026-12-14-agent-access-decisions-and-delivery-plan.md`: the authority. Section 5 is the slice table; section 9 lists findings and who takes each.
3. The two briefs in use: `docs/handoffs/2026-12-14-agent-access/check-target-brief.md` (targeted advisory answer: endpoint, spec, client wrapper) and `docs/handoffs/2026-12-14-agent-access/mcp-feed-tools-brief.md` (three MCP list tools), with `implementation-agent-rules.md` in the same folder.
4. `docs/handoffs/2026-12-14-agent-access-orchestration-handoff-5.md` for its guardrails and its continuation prompt's step 2 (Sam's rules), then handoff 4 for seams and for what a successor cannot verify.

## Headline state

Observed 2026-12-14T15:29Z. `origin/dev` was at `829cbb82`; other sessions merge into it continuously.

- **Merged into `dev` by this work, twenty-three pull requests.** The eighteen of handoff 5, and since then: 433 (handoff 5, `902d66f0`), 439 (CLI foundation brief, `c528172e`), 443 (MCP advisory and component tools, `90bd6af3`), 450 (CLI foundation, `531cefb9`), 454 (the two briefs in use, `829cbb82`). Each has a closing comment that lists its review rounds, and the test-audit session was sent a line for each.
- **Open from this work at 15:29Z:** nothing. This handoff's own pull request, 458, was opened after that, at about 15:31Z.
- **Being built since 15:28Z, no pull request yet:** agent `check-target` on branch `feat/check-target-id`, and agent `mcp-feed-tools` on branch `feat/mcp-feed-and-watchlist-tools`.
- **Full suite on the shared machine:** not run since `36c52358`, by Sam's instruction. CI on GitHub has run the whole suite on every pull request into `dev` since it was introduced for them on 2026-12-14 (the delivery plan's section 6 says which earlier merges had none).
- The workstation slept from about 12:20Z to 14:45Z, so nothing happened in that interval.

## What is on `dev` now, beyond handoff 5's table

| What | Where | Notes |
|---|---|---|
| Four MCP data tools | `internal/mcpserver`: `search.go`, `advisory.go`, `fixstatus.go`, `check.go`, `tools.go` | 443, three review rounds. With `whoami` the read-only endpoint offers five tools; it stays disabled by default (`MCP_ENABLED=false`) until the real-host checks. `check_components` takes 1 to 16 items; a result with anything unanswered, or a run that stopped, is an error result of kind `partial` that still carries the answers. `search.go` is the model for a paged tool |
| The `cvert` CLI, first slice | `cmd/cvert`; `docs/client.md`; a second binary in `docker/Dockerfile`; one build step in `.github/workflows/ci.yml` | 450, three review rounds. `run(args, env, stdin, stdout, stderr) int` buffers both streams and withholds a stream that holds a supplied credential value. Exit codes are one table in `exit.go`. No pacing yet (the delivery plan's "CLI pacing" row) |
| An optional limiter clock | `ServerDeps.OrgRateLimitClock` in `internal/api/server.go` | 450. Defaults to `time.Now`; no production configuration sets it |

## Decisions taken since handoff 5

- **A check that becomes late while its result is rendered stays a standalone deadline or cancellation error,** with no answered and unanswered lists. The reviewer asked for the lists to be kept; the description states the case instead (no item has a verdict, send every item again), because the replacement of a late success is a reviewed decision of the endpoint slice. The reviewer accepted that in the next round.
- **The stopping error of a check run is described as the outcome of the whole call,** with the call's context and its disconnect signal, in the result and in the log. Causes recorded before the stop keep their own description.
- **The CLI compares its output with every supplied credential-like value of 8 bytes or more,** well formed or not: the key variable, the raw value of the key-file variable, the file's content, each also trimmed, by line, and in the form `%q` prints; and it reads stdout as JSON to compare decoded strings. Other encodings (base64) are outside the guarantee, and `docs/client.md` says so.
- **`--fail-on`, in order:** an operational failure or an unanswered item decides first; then any known item at the tier or above gives 11, even when another item cannot be read; otherwise an unknown priority, an affected item with no priority, or an unknown status with no priority is undecidable and gives 1. An explicitly empty `--fail-on`, `--epss-threshold` or `--url` is a usage error.
- **The targeted advisory answer is two pull requests.** The first is the endpoint, the spec, the generated client and the wrapper. The `target_id` input of the `check_components` tool is the second, after the list tools are on `dev`, because both change `internal/mcpserver`. It must remeasure that tool's 16-item budget with a `target` block per item.
- **The list tools slice adds an optional logger to `ServerDeps`,** used for the MCP endpoint's two error records and passed to the tool package, so that `TestMCPHTTP` captures and asserts the six error records it provokes. The test-audit session asked for a logger a test can supply; making that test serial was the alternative and costs 3 to 18 seconds of package time. **Sam was told and has not answered;** if he overrules the production change, tell the agent and the test-audit session.
- **After a last review round that says "land" with small findings, the findings are recorded as follow-ups and the pull request lands without a new commit,** when a new commit would restart CI on a head the reviewer has cleared. Done for 443 and 450; the follow-ups are assigned in the delivery plan's section 9 and in the list tools brief. **This does not apply to a blocker.** Handoff 5's rule stands: every blocker is resolved before a merge; after round three a blocker counts as resolved only when its fix is the reviewer's own stated correction and the orchestrator has read the fix and its regression test in the diff; otherwise hold the pull request and tell Sam.

## In flight

### Agents (Agent tool, `general-purpose`, Opus, high effort, own worktree; resume with `SendMessage` to the name)

| Name | Branch | Brief | State at 15:29Z |
|---|---|---|---|
| `check-target` | `feat/check-target-id` | `check-target-brief.md` | Started 15:28Z from `origin/dev` at `829cbb82` |
| `mcp-feed-tools` | `feat/mcp-feed-and-watchlist-tools` | `mcp-feed-tools-brief.md` | Started 15:28Z from `origin/dev` at `829cbb82` |
| `mcp-data-tools`, `cli-foundation` | merged (443, 450) | | Finished; worktrees `agent-add9f32077b6fdac7`, `agent-a9e338f7b3c226e73` |

The two running agents share no production file. They share one test file, `internal/apiclient/rules_internal_test.go`, in different functions. Only `check-target` changes the spec and regenerates `openapi.json`, `web/src/lib/api/schema.d.ts` and the Go client. Both were told, and `check-target` was told to stop and report if the regenerated types break `internal/mcpserver` or `cmd/cvert`, which it must not edit. Thirteen finished agent worktrees and their local branches still exist; removing them is left for Sam to approve.

### Codex sessions

- `cvert-agent-ux-reviewer`: 41 turns, idle at 15:29Z. Reply files `C:\Users\Sam\.local\state\codex-collab\cvert-agent-ux-reviewer\turn-NNN.reply.md`: 33 is handoff 5; 34 the CLI brief; 35 to 37 are 443's three rounds; 38, 39 and 41 are 450's three rounds; 40 is the two briefs (454).
- `cvert-agent-ux-collab`: 11 turns, idle. Turn 10 read the code for the two briefs; turn 11 checked the drafts. It has not been told what was done with turn 11 (every point was taken) or what the reviewer then found (the wrapper must derive an advisory's CVE itself; a target record must agree with its listed advisory); say so at the next consultation.

### The test-audit session

Session `local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52` was sent a line for every merge through 454 and the test-file lists of 443 and 450. Owed: each new pull request's test-file list when it opens, and one line when it merges. It found a hand-made default-logger swap in `internal/api/mcp_transport_test.go` that came from this work, and fixed it: its pull request 455 merged as `6b6a8c20` at 15:15Z, before both agents branched, so the subtest already uses `testutil.CaptureDefaultLog`; keep that call. That session owns the twelve other swaps in older tests. `mcp-feed-tools` owns the logger a test can supply and the assertions in `TestMCPHTTP`; its dispatch message, written before the fix was known to have landed, tells it to merge `origin/dev` before editing that file, which is harmless. The session asked to be told if the logger decision is overruled. Open question put to it: the CLI's one database test, `TestCommandsAgainstARealServer`, took about 5 seconds on its earlier runs and 19 seconds on its last, with no change to the test; the cause is not established.

## Queue, in order

0. **This handoff's own pull request, 458.** Its one review round (reviewer turn 42) found seven things, two of them must-fix; all are applied. Finish it as any other: every check passed for the exact head, merge with `--match-head-commit`, the closing comment, the line to the audit session (documentation only). If it reads merged, check the comment and the line separately and do what is missing. If no pull request from `docs/agent-access-handoff-6` exists in any state and the file is not on `dev`, open one.
1. **The two slices being built.** The steps for each are: the agent's report; the orchestrator's read of the diff; the test-file list sent to the audit session; Codex review in the reviewer session, phrased as a defensive correctness review, up to three rounds, each on a named head; the fixes of each round pushed by the agent; every check passed for the exact head; the merge; the closing comment; the audit line. **Resume each pull request at its first step that is not done; do not wait for a notification that a restart may have lost, and do not start over.** To find where one stands: the agent's last report (ask it by name), the pull request's commits and head, the reviewer's reply files after turn 42 and the head each names, and whether the findings of the latest round are in a later commit. Rounds already spent count toward the three. If an agent stopped without reporting, resume it by name; if its branch or pull request exists, it is that agent's: do not start another. If a pull request reads merged, check the closing comment and the audit line separately.
   Every blocker is resolved before a merge. After round three, a blocker's fix is accepted only when it is the reviewer's own stated correction and you have read the fix and its regression test; otherwise hold and tell Sam. A last round that says "land" with small findings permits recorded follow-ups.
   - `check-target`: read the wrapper's acceptance of a `target` block first (`internal/apiclient/check.go`). The review's first question: can a block read as "no matching record" or "not affected" when the server did not establish it. Check by name the batch encoder with `target_id` after `items`, the CVE association derived in the wrapper, and agreement between a target record and its listed advisory.
   - `mcp-feed-tools`: read `list_alert_events` first. The review's first question: can a poller be led to believe it has caught up, or lose its position, or see an event as resolved when the server did not say so. Check by name `caught_up` against the limit of the request that produced the page shown, a refused refetch returning no page, and null against false for a missing expansion.
   - Whichever lands second merges `origin/dev`; if that is `check-target` it regenerates the spec artifacts once more.
2. **The `target_id` input of `check_components`,** after both are on `dev`: a small brief (or a direct dispatch to the agent that built the data tools, by name), with the budget remeasured. `check-target`'s report gives the size of a block.
3. **CLI pacing,** then **CLI events and watchlists** (delivery plan, section 5). Each needs a brief written, checked by the collaborator, reviewed and landed first. The next CLI slice also takes the two nits left by 450's last round (delivery plan, section 9: the 8-byte threshold on a quoted form; the quoted-form test).
4. Then: rule tools and commands, MCP write tools, real-host checks and default on, stdio.

Outside that order, **a small contract fix, its own pull request, eligible as soon as `check-target` has landed** (it edits the same handler file). It need not wait for the list tools, the CLI slices or stdio; it changes spec text, so coordinate the regeneration of the spec artifacts with any other open pull request that changes the spec: the check handler's comment and `check_time_limit` response detail still say "retry, or split" (`internal/api/check.go`); `ChannelEntry.created_at` and `updated_at` lack `format: date-time`. Both are in the delivery plan's section 9.

## Guardrails added since handoff 5

- **Review a brief in two steps: the collaborator reads the code before the brief is written, the reviewer reads the brief against the code after.** For 454 the collaborator's reading supplied two requirements no plan had (the batch encoder's positional assumption; a shrunk feed page reading as "caught up"), and the reviewer still found two must-fix gaps in the acceptance rules written from that reading.
- **Lint every package a slice touches, not only its own.** 450's first CI run failed on gosec in the one test file the slice added outside `cmd/cvert`; the agent had linted `./cmd/cvert/...` only. Fix rounds now name both paths.
- **Read the failed job before attributing a failure on a documentation-only pull request to the runner or to `dev`,** and check whether the changed document is embedded or tested: `docs/agents.md` is embedded into the binary and `internal/api/agent_guide_test.go` checks its problem types and limits, so a Markdown edit can break CI for a real reason. 433's failure was a Docker Hub pull of a test image on the runner (`gh run view <run> --job <job> --log-failed`), so re-running the failed job was right (`gh run rerun <run> --failed`).
- **A CI watch started before a push exits non-zero when the push supersedes its run.** That is not a failure; read the checks for the new head and start the watch again.
- **Read the clock before every time written, in a plan too.** A status paragraph of this session carried a time six minutes ahead of the clock until it was corrected.
- **In tests, never swap the default logger by hand.** `testutil.CaptureDefaultLog`, or a logger passed in.
- **The reviewer session is one queue.** Two pull requests in review and a brief waiting means the third waits; prepare its review brief while the session is busy, and give the collaborator the parallel work it can do (reading code for the next brief).

## For Sam, outside this work

Unchanged from handoff 5 and in the delivery plan's section 9: two unconstrained role columns; the account-lockout 429; a tier override of `-1` or `0` for `api_rate_limit`; the deprecated `exhaustruct` linter name. Unanswered decisions he may overrule: 16 check items per MCP call; the agent guide served without authentication; the in-process transport returning a capped response; the optional logger in `ServerDeps`. Thirteen finished agent worktrees can be removed when he agrees. Requirements coverage against the private requirements stays with him.

## Continuation prompt

````
# CVErt-Ops agent access: land the targeted answer and the MCP list tools

0. Ground yourself before doing anything else. The state described below was
   observed at 2026-12-14T15:29Z, except where an entry below says otherwise.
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
   repo   C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\distracted-diffie-6a7ca1 (clone of scarson/CVErt-Ops on GitHub)  branch docs/agent-access-handoff-6 — held this handoff
   repo   origin/dev — tip 829cbb82 at 15:29Z; other sessions merge into it continuously
   PR     the twenty-three merged pull requests of this work, the latest being 433, 439, 443, 450 and 454 in scarson/CVErt-Ops — merged as 902d66f0, c528172e, 90bd6af3, 531cefb9, 829cbb82, each with a closing comment
   PR     458 in scarson/CVErt-Ops (this handoff; documentation only; branch docs/agent-access-handoff-6) — opened at about 15:31Z; its one review round applied; not merged, no closing comment yet, test-audit session not yet told. Look it up in every state (open, merged, closed), and check whether the file is on origin/dev, before opening another
   PR     the targeted answer's and the list tools' — none at 15:29Z; branches feat/check-target-id and feat/mcp-feed-and-watchlist-tools existed only in their agents' worktrees
   agent  check-target (branch feat/check-target-id) — building since 15:28Z from origin/dev at 829cbb82; check by SendMessage to the name, or by the branch on origin
   agent  mcp-feed-tools (branch feat/mcp-feed-and-watchlist-tools) — building since 15:28Z from origin/dev at 829cbb82; check the same way
   job    Codex session cvert-agent-ux-reviewer (state dir C:\Users\Sam\.local\state\codex-collab\cvert-agent-ux-reviewer) — 41 turns, idle at 15:29Z; turn 42 is this handoff's review
   job    Codex session cvert-agent-ux-collab (state dir beside it) — 11 turns, idle at 15:29Z
   job    background tasks — none that matter at 15:29Z; a compaction or restart loses notifications, so read `codex-collab status --name <session>`, the turn reply files and `gh pr view <n> --json headRefOid,statusCheckRollup` rather than waiting
   other  session local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52 (test suite audit) — sent a line for every merge through 454; receipt cannot be checked from here, so resend a one-line list if in doubt
   worktrees thirteen finished agent worktrees (handoff 5's eleven, and agent-add9f32077b6fdac7 and agent-a9e338f7b3c226e73) — existed, their pull requests merged; not removed

1. You are the orchestrator of the CVErt-Ops agent-access work for Sam (address
   him as Sam), with full ownership of planning and execution. Read, in this
   order: docs/handoffs/2026-12-14-agent-access-orchestration-handoff-6.md,
   dev/plans/2026-12-14-agent-access-decisions-and-delivery-plan.md, the two
   briefs docs/handoffs/2026-12-14-agent-access/check-target-brief.md and
   mcp-feed-tools-brief.md, then handoff 5 (same folder as handoff 6, suffix
   -handoff-5) for its guardrails and handoff 4 for its seams and what cannot
   be verified from git. If the sixth handoff is not on the checked-out
   branch, look on origin/docs/agent-access-handoff-6 or on origin/dev.

2. Sam's rules that never bend: never run the full test suite, a whole package
   or a whole test file on this machine (the one kind of exception, written
   into each brief: an agent may run, once, the whole of a database-free
   package that this work created: internal/apiclient, internal/apiclient/gen,
   internal/mcpserver, internal/textclean; cmd/cvert has a database test and
   is never run whole); every subagent prompt and every message that asks an
   agent to run tests restates, in full, that agents run the absolute minimum
   set of tests by exact name, with the exception that applies; Codex review
   on every pull request, up to three rounds, in the one reused reviewer
   session cvert-agent-ux-reviewer, never in the collaborator session
   cvert-agent-ux-collab; both driven with
   /c/Users/Sam/.local/share/toolsmith/tools/bin/codex-collab as background
   tasks; phrase review briefs as defensive correctness reviews; land pull
   requests into dev with `gh pr merge <n> --merge --match-head-commit <sha>`
   unless there is an exceptionally good reason to hold; land one only when
   every check has passed for that exact head; Opus at high effort for
   substantive subagents; consult the collaborator proactively on plans and
   briefs. After each merge, as separate obligations each checked on its own
   after a restart: the closing comment, and one line to session
   local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52; send it each new pull
   request's test-file list when it opens; change nothing under
   internal/testutil; message it before any Docker restart. Read the clock
   (`date -u`) before writing any time. Report honestly what was and was not
   verified, and end reports with "Full suite: not run since 36c52358".

3. Work the sixth handoff's queue in order:
   0. Pull request 458 (the sixth handoff itself): if it is open, merge it
      when every check has passed for its exact head, post its closing
      comment, send the audit session its line. If it reads merged, check the
      comment and the line separately and do what is missing.
   a. The two slices being built. For each pull request, first recover where
      it stands: the agent's report, the test-file list sent, the reviewer's
      turns and the head each reviewed, the findings, the fixes pushed, the
      rounds left of three. Resume at the first step that is not done; do
      not wait for a notification a restart may have lost, and do not repeat
      a review round on a head already reviewed. The handoff's queue names
      what to read first and the review's first question for each. Every
      blocker is resolved before a merge; after round three a blocker's fix
      is accepted only when it is the reviewer's own stated correction and
      you have read the fix and its regression test, otherwise hold and tell
      Sam; a last round that says "land" with small findings permits
      recorded follow-ups. Land on green CI for the exact head. If an agent
      stopped without reporting, resume it by name; if its branch or pull
      request exists, it is that agent's; do not start another. Whichever
      lands second merges origin/dev first.
   b. After both are on dev: the target_id input of the check_components
      tool, with its 16-item budget remeasured.
   c. CLI pacing, then CLI events and watchlists, each from a brief that the
      collaborator checked and the reviewer reviewed; the next CLI slice also
      takes the two nits of pull request 450's last round (delivery plan,
      section 9).
   d. Then the delivery plan's section 5, in its order.
   Outside that order, eligible as soon as check-target has landed: the
   small contract fix, its own pull request.
````

## Review of this handoff

Self-check, by the perspectives the handoff procedure asks for, before the reviewer's round:

- **A fresh agent with no context:** every name used (the two agents, the two Codex sessions, the test-audit session) is introduced with where it lives and how to reach it; the briefs and the plan are named by path.
- **Recency bias:** the mid-session items are in "Decisions" (the late-success case, the stop's description, the logger) and in the delivery plan's section 9 (the two nits of 450, the logger swap), not only the last hour's merges.
- **Seams:** the shared test file and who regenerates the spec; the test-audit session's edit to a file one agent also edits; the contract fix that must wait for `check-target`; the second targeted-answer pull request that must wait for the list tools.
- **Guardrails:** seven added, each from something that happened in this session; the standing ones are left in handoffs 4 and 5 and pointed at.
- **What a loss of context would destroy:** the collaborator not yet told what became of its turn 11; the unanswered logger decision; the unexplained 19-second run of the CLI's database test.
- **Specific to this session, an orchestration of parallel agents through one reviewer:** the queue says for each running slice what to read first and what the review's first question is, so that a successor does not review either as generic code.

That self-check missed what the reviewer's round (turn 42) then found, seven things, two of them must-fix, all applied: the continuation prompt did not carry the rule for a blocker found in a last round; the queue assumed each agent would report again and did not say how to resume a pull request partway through its review; the file contradicted itself about its own pull request; a guardrail claimed a documentation-only failure is never the pull request's, which is false for an embedded and tested guide; the test-audit session's fix had already merged; the `--fail-on` decision left out that a known tier hit wins; and the two queues placed the contract fix differently.
