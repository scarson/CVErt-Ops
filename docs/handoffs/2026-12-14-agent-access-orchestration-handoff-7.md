# Handoff 7: agent access orchestration (two slices in review: the targeted answer and the MCP list tools)

This is the seventh handoff of one orchestration session on 2026-12-14. It records what changed after handoff 6 (state at 15:29Z). Handoffs 6, 5 and 4 stay valid for everything this file does not restate: the landing procedure, how the two Codex sessions are driven, the guardrails, the decisions, and what cannot be verified from git.

## Read in this order

1. This file.
2. `dev/plans/2026-12-14-agent-access-decisions-and-delivery-plan.md`: the authority. Section 5 is the slice table; section 9 lists findings and who takes each.
3. The two briefs the open pull requests were built from: `docs/handoffs/2026-12-14-agent-access/check-target-brief.md` and `docs/handoffs/2026-12-14-agent-access/mcp-feed-tools-brief.md`, with `implementation-agent-rules.md` in the same folder.
4. `docs/handoffs/2026-12-14-agent-access-orchestration-handoff-6.md` for its decisions, guardrails and the rule for a blocker found in a last review round; then handoffs 5 and 4.

## Headline state

Observed 2026-12-14T20:32Z. `origin/dev` was at `d6b1ea27`; other sessions merge into it continuously.

- **Merged into `dev` by this work, twenty-four pull requests.** The twenty-three of handoff 6, and 458 (handoff 6 itself, `7ea05469`). Each has a closing comment, and the test-audit session was sent a line for each.
- **Open from this work:** 462 (targeted advisory answer: endpoint, spec, client wrapper) and 463 (three MCP list tools). Both are in Codex review; the table under "In flight" says where each stands.
- **This session did not run from about 15:47Z to 20:13Z.** The workstation appears to have been suspended (no system log was read to confirm it). Both agents had committed nothing in that interval and resumed without a command having been cut off, by their own reports.
- **Pull request 458 was not merged by this session.** It was merged at 16:57:41Z by the repository owner's GitHub account, during that interval, at head `74567642`, which applied the review of `2f6eed0d` (no reviewer round read `74567642` itself); this session's own merge command at 20:14Z found it merged. Its closing comment says so. Sam has been told and has not said whether it was him.
- **Full suite on the shared machine:** not run since `36c52358`, by Sam's instruction. CI on GitHub runs the whole suite on every pull request into `dev`.

## In flight

### The two pull requests

| | 462, targeted advisory answer | 463, MCP list tools |
|---|---|---|
| Branch, agent | `feat/check-target-id`, agent `check-target`, worktree `agent-ace4ec51266133a16` | `feat/mcp-feed-and-watchlist-tools`, agent `mcp-feed-tools`, worktree `agent-a7a5ad14dc6dec78e` |
| Test-file list sent to the audit session | yes | yes |
| Round 1 | reviewer turn 43, on `1e688080`: land after fixes, six findings, two blockers. Fixes pushed as `6521b9fb` | reviewer turn 44, on `4d2e48d6`: land after fixes, five findings, no blocker. Fixes pushed as `3fd20c87` |
| Round 2 | reviewer turn 45, on `6521b9fb`: land after fixes, five findings (F7 to F11), one blocker (F7). **Fixes sent to the agent at 20:31Z; not yet pushed** | reviewer turn 46, on `3fd20c87`: **running at 20:32Z**; brief `review-463-r2.md` in the orchestrator's scratch folder |
| Rounds left | one (the third and last), on the head the agent pushes next | one after turn 46, if turn 46 finds something |
| CI | passed 11 of 11 on `1e688080`; not read for `6521b9fb` | passed 11 of 11 on `4d2e48d6`; not read for `3fd20c87` |
| Closing comment, audit line | owed at merge | owed at merge |

**Update observed at 2026-12-14T20:39Z, after the table was written:** 462's round-2 fixes were pushed as `03701d0a` (committed 20:35:21Z; the commit before it, `2f3182cd`, is a merge of documents only), and its third and last round was sent to the reviewer at about 20:39Z as turn 48, reading the agent's worktree. 463's round 2 (turn 46) said "land after fixes (F6, F7)": F6, the refresh advice must say that evaluation can resolve or reopen an event, or create a new one at another material hash, when expanded data changes; F7, a single expanded event over 16 MiB needs a recovery instruction at `limit=1` (REST without `expand`, or an operator); F8 and F9 are wording nits. All four were sent to `mcp-feed-tools` at about 20:39Z; its third round goes on the head it pushes. CI read at 20:38Z: 463 passed 11 of 11 on `3fd20c87`; 462 was still running on `03701d0a`.

What round 2 asked of `check-target` (its message is the only place the instructions are written besides the reviewer's reply file `turn-045.reply.md`): refuse an evaluated target whenever the item's reason is `too_many_candidates`, whatever the status (the blocker); null fix fields and priority for a known `cannot_evaluate` record, a null reason and a non-null priority for a known `affected` record, each only if the evaluator guarantees it; a record's reason held against `counts.cannot_evaluate_by_reason`; the description of `CheckCounts.Retracted` aligned with the corrected `retracted` text, with the spec artifacts regenerated; a null element in a `cve_ids` array refused in the shape pass. It was told to run named tests in `internal/apiclient`, the spec guards, and the two database-free packages whole, and not to run the database test.

One side effect of round 1 on 462 that a reader of the diff should know: marking `target_id` nullable changed the generated Go request type to `TargetId *string` with no `omitempty`, so the wrapper's envelope now drops request-level members whose value is null, and a test asserts the exact body of an untargeted run. Every production caller builds its check request through the wrapper (`cmd/cvert/check.go`, `internal/mcpserver/check.go`); only tests of the generated client call it directly.

### What the orchestrator read itself

- 462: the wrapper's changes in full at `1e688080` (`internal/apiclient/check.go`, `shape.go`). It judged the acceptance rules sound; the reviewer then found two blockers in them. One was next to a choice the orchestrator had called right: accepting a listed advisory of an unknown ID form stays correct, but the wrapper also accepted an empty target block beside such an advisory whose `cve_ids` named the target. The evaluator, the handler and the tests were not read; nor were the fixes of round 1.
- 463: `internal/mcpserver/events.go` in full at `4d2e48d6`; no defect found, and the reviewer found none in behaviour either. `watchlists.go`, the wrapper's `lists.go`, the logger change and the tests were not read; nor were the fixes of round 1 (description and error text, two tests).

### Codex sessions

- `cvert-agent-ux-reviewer`: 46 turns; turn 46 (463, round 2) running at 20:32Z, started 20:31:56Z. Reply files `C:\Users\Sam\.local\state\codex-collab\cvert-agent-ux-reviewer\turn-NNN.reply.md`: 42 is handoff 6; 43 and 45 are 462's rounds 1 and 2; 44 and 46 are 463's rounds 1 and 2.
- `cvert-agent-ux-collab`: 11 turns, idle. Still owed, from handoff 6: tell it what became of its turn 11 (every point taken) and what the reviewer then found in the briefs and in 462 (the wrapper must derive an advisory's CVE itself; a target record must agree with its listed advisory; the contradiction class kept yielding findings for three rounds).

### The test-audit session

Session `local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52` has the test-file lists of 462 and 463 and a line for every merge through 458. Owed: one line when each of 462 and 463 merges. It was told of a flaky test in its package `internal/testutil/reroute` (`TestTo_LeavesTheCallersRequestUnchanged`, "transport connection broken: CloseIdleConnections called") that failed one CI job on 458 and passed on the re-run. Two timings from that CI log are not explained: `internal/apiclient` took 46.6 seconds and `cmd/cvert` 27.9 seconds under the race detector; and `cmd/cvert`'s one database test took 19 seconds on one local run against about 5 on the others.

## Queue, in order

0. **This handoff's own pull request, 467.** It was opened without a reviewer round, because the reviewer session was busy and the context had to be freed. Its review was sent to the reviewer session at about 20:35Z as turn 47, reading the orchestrator's worktree on branch `docs/agent-access-handoff-7`: do not switch that worktree's branch while `codex-collab status --name cvert-agent-ux-reviewer` shows the turn running. Before the pull request lands: read `turn-047.reply.md` (handoffs 4, 5 and 6 each had must-fix findings their self-check missed), apply the findings, every check passed for the exact head, merge with `--match-head-commit`, the closing comment, the audit line. If it reads merged, check the comment and the line separately.
1. **462 and 463: find where each stands before sending anything.** Do not infer it from the branch head moving: the first commit on 462 after `6521b9fb` was `2f3182cd`, a merge of documents only, and the round-2 fixes came later in `03701d0a`. For each pull request, read the reviewer turns after 42: their `turn-NNN.in.md` files name the head each reviewed (they keep the original briefs even if the orchestrator's scratch folder is cleared), and their replies give the findings and the verdict. Read the agent's commits since each reviewed head, ask the agent by name for its last report, count the rounds already spent against the three, and confirm in the diff that the fixes asked for are there. Resume at the first step that is not done, and never repeat a completed review on the same head.
   A turn counts as finished when `codex-collab status` records it as ended with status OK and its reply holds a verdict. A reply file exists while a turn is still running, and a partial reply can contain a Findings heading, so read the whole reply and the status. If they disagree, reconcile them before spending another round. A turn that ended without a usable reply is a dead round: send the same brief again.
2. **Each round's fixes.** Send the findings to the pull request's agent by name, with the test budget restated in full. Read the fix diff (the blocker first), then send the next round on the new head. For 462's last round, ask by name for the next instance of the contradiction class, which has produced findings in every round (a listed advisory and a target record, or a record and the item's counts, saying different things).
3. **Before either merge, integrate.** The two share `internal/apiclient/rules_internal_test.go` (separate functions); only 462 changes the generated artifacts. If the other pull request has landed, have this one's agent merge `origin/dev` first; if this is 462, it regenerates all three spec artifacts (`openapi.json`, `web/src/lib/api/schema.d.ts`, `internal/apiclient/gen/client.gen.go`). Read the resulting diff and wait for every check to pass on the resulting head. The targeted-answer brief requires the regeneration (`check-target-brief.md`, what to do when the list tools land first).
4. **Landing, the same for both.** Every blocker is resolved before a merge. After round three, a blocker's fix is accepted only when it is the reviewer's own stated correction and the orchestrator has read the fix and its regression test; otherwise hold and tell Sam. A last round that says "land" with small findings permits recorded follow-ups without a new commit. Then: every check passed for the exact head, merge with `--match-head-commit`, the closing comment (every round, its findings, what was run), the audit line. If the pull request reads merged, check the comment and the line separately.
5. **The `target_id` input of `check_components`,** after both are on `dev`: a small brief or a direct dispatch to an agent that knows `internal/mcpserver/check.go`, with the 16-item result budget remeasured. `check-target`'s first report gives sizes: about 1,380 bytes for the bounded part of a block, by its hand calculation for the identifiers it assumed (an illustration, not a maximum), and 271 bytes for a real corpus block; `fixed_version` and `fix_ecosystem` are unbounded. The reviewer showed the estimate is not a maximum: a valid `target_id` of 256 `<` characters renders as 1,536 UTF-16 units by itself after JSON escaping, and identifiers repeat across the block's ID and up to five records. The slice measures the rendered result in UTF-16 units with maximal escaped identifiers, and decides what happens when a complete target block cannot fit.
6. **CLI pacing,** then **CLI events and watchlists**, each from a brief the collaborator checked and the reviewer reviewed. The next CLI slice also takes the two nits of 450's last round (delivery plan, section 9).
7. Then: rule tools and commands, MCP write tools, real-host checks and default on, stdio. `mcp-feed-tools`'s first report lists what the write tools can reuse.

Outside that order, eligible as soon as 462 has landed: the small contract fix, its own pull request (the check handler's comment and `check_time_limit` detail still say "retry, or split"; `ChannelEntry.created_at` and `updated_at` lack `format: date-time`).

## Decisions and facts since handoff 6

- **Most of 462's findings concerned contradictions between the target block, the ordinary listing and the item's counts.** Unknown advisory forms remain supported; a listed advisory that names the target through `cve_ids` must appear in the block. The brief's review and both implementation rounds each found a related inconsistency (the other findings were documentation, request nullability and test coverage). Round 1: an empty block was accepted beside a listed advisory of an unknown ID form whose `cve_ids` named the target; an unknown enum value let a verdict and a disposition disagree. Round 2: a `too_many_candidates` reason with another status still passed as evaluated; fix and priority members no disposition can have; a record's reason against the reason counts; a null element in `cve_ids`. Each fix closed its instance and the next round found the neighbouring one. Ask the last round for the neighbour by name.
- **463's review changed text, not behaviour.** The feed tool's position handling, `caught_up`, projection and size enforcement were verified as built. The findings were about what a caller does when it is stuck: a repeated 429 on a refetch (send a smaller `limit`), a page over the byte limit (smaller `limit`), one event too large to show (read it through REST or report it; never advance past it), and that a change to expanded data alone does not move an event in the feed. The agent wrote "gives the event no new entry" for that last point; round 2 was asked whether any listed change does move an event.
- **The injectable logger landed in 463 as `ServerDeps.MCPLogger`,** defaulting to `slog.Default()`; `TestMCPHTTP` asserts that its six provoked ERROR records are the only ones. Sam was told of this production change at about 15:15Z and has not answered.
- **The test-audit session's fix to the MCP transport test (its pull request 455) was on `dev` before both agents branched.**

## Guardrails added since handoff 6

- **After any gap, read the clock, the pull requests in every state, and each agent's last commit before acting on a notification.** A watch notification arrived four and a half hours late, and the pull request it concerned had been merged by someone else in between.
- **`gh pr merge` on an already merged pull request prints "was already merged" and exits 0.** Read `gh pr view <n> --json state,mergedAt,mergedBy,mergeCommit,headRefOid` and say in the closing comment who merged and at which head.
- **A message to an agent after a suspension tells it to check `git status` and rerun only a command that was cut off;** both agents confirmed none was.
- **An orchestrator's read that finds nothing is not a review.** On 462 the orchestrator read the acceptance rules and judged them sound, and the reviewer found two blockers in them. Keep reading the diffs, and report the read as what it is.
- **To branch for a document while a Codex turn may be reading the orchestrator's worktree, create the branch at the current commit** (`git switch -c <name>` with no start point): no file changes. This handoff's branch was made that way and is based on handoff 6's commit, not on the tip of `dev`.

## For Sam, outside this work

Unchanged from handoff 6. Unanswered: who merged 458; 16 check items per MCP call; the agent guide served without authentication; the in-process transport returning a capped response; the optional logger in `ServerDeps`. Fifteen finished or idle agent worktrees exist (handoff 6's thirteen and the two in use now, which are still needed until 462 and 463 land).

## Continuation prompt

````
# CVErt-Ops agent access: finish the reviews of PRs 462 and 463 and land them

0. Ground yourself before doing anything else. The state described below was
   observed at 2026-12-14T20:32Z, except where an entry below says otherwise.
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
   repo   C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\distracted-diffie-6a7ca1 (clone of scarson/CVErt-Ops on GitHub)  branch docs/agent-access-handoff-7, created at handoff 6's commit 74567642 — held this handoff
   repo   origin/dev — tip d6b1ea27 at 20:32Z; other sessions merge into it continuously
   PR     the twenty-four merged pull requests of this work, the latest being 450, 454 and 458 in scarson/CVErt-Ops — merged as 531cefb9, 829cbb82, 7ea05469, each with a closing comment; 458 was merged at 16:57Z by the owner's account, not by this session
   PR     467 in scarson/CVErt-Ops (this handoff; documentation only; branch docs/agent-access-handoff-7) — opened at 20:33Z; its review sent to the reviewer session at about 20:35Z as turn 47 (reply: turn-047.reply.md), not yet read or applied; do not switch the orchestrator worktree's branch while that turn runs
   PR     462 in scarson/CVErt-Ops (targeted advisory answer; branch feat/check-target-id) — open; review rounds 1 and 2 done (reviewer turns 43 and 45); at 20:39Z head 03701d0a holding the round-2 fixes, and the third and last round sent as reviewer turn 48 on that head; CI running on 03701d0a at 20:38Z
   PR     463 in scarson/CVErt-Ops (three MCP list tools; branch feat/mcp-feed-and-watchlist-tools) — open, head 3fd20c87; rounds 1 and 2 done (turns 44 and 46; round 2: land after fixes F6, F7, with nits F8, F9); those four sent to its agent at about 20:39Z; one round left, on the head it pushes; CI passed 11 of 11 on 3fd20c87
   agent  check-target (worktree agent-ace4ec51266133a16) — pushed its round-2 fixes as 03701d0a by 20:39Z, then idle; resume by SendMessage to the name
   agent  mcp-feed-tools (worktree agent-a7a5ad14dc6dec78e) — applying 463's round-2 findings since about 20:39Z; ask it by name for its report
   job    Codex session cvert-agent-ux-reviewer (state dir C:\Users\Sam\.local\state\codex-collab\cvert-agent-ux-reviewer) — turn 46 (PR 463 round 2) ended at 20:34Z and turn 47 (this handoff) at 20:38Z, both read and acted on; turn 48 (PR 462 round 3) sent at about 20:39Z; a turn is finished when its recorded status is OK and its whole reply gives a verdict (a reply file exists while a turn runs); a turn that ended without a usable reply is a dead round, to be sent again with the same brief from its turn-NNN.in.md
   job    Codex session cvert-agent-ux-collab (state dir beside it) — 11 turns, idle
   job    background tasks — a compaction or restart loses notifications, so read `codex-collab status --name <session>`, the turn reply files and `gh pr view <n> --json headRefOid,statusCheckRollup` rather than waiting
   other  session local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52 (test suite audit) — has the test-file lists of 462 and 463 and a line for every merge through 458; receipt cannot be checked from here
   files  review briefs and drafted comments in C:\Users\Sam\AppData\Local\Temp\claude\s\841093568769\scratchpad\orchestrator\ (review-462-r1.md, review-462-r2.md, review-463-r1.md, review-463-r2.md) — a scratch folder that a reboot can clear; the reviewer's reply files hold the findings either way

1. You are the orchestrator of the CVErt-Ops agent-access work for Sam (address
   him as Sam), with full ownership of planning and execution. Read, in this
   order: docs/handoffs/2026-12-14-agent-access-orchestration-handoff-7.md,
   dev/plans/2026-12-14-agent-access-decisions-and-delivery-plan.md, the two
   briefs docs/handoffs/2026-12-14-agent-access/check-target-brief.md and
   mcp-feed-tools-brief.md, then handoff 6 (same folder as handoff 7, suffix
   -handoff-6) for its decisions and guardrails, and handoffs 5 and 4 for
   theirs. If the seventh handoff is not on the checked-out branch, look on
   origin/docs/agent-access-handoff-7 or on origin/dev.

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

3. Work the seventh handoff's queue in order:
   0. Pull request 467 (the seventh handoff itself): read turn-047.reply.md,
      its review; apply the findings; merge when every check has passed for
      its exact head; closing comment; audit line. If it reads merged, check
      the comment and the line separately.
   a. Pull requests 462 and 463: before sending any review, find where each
      stands. Read the reviewer turns after 42 (their turn-NNN.in.md files
      name the head each reviewed; their replies give findings and verdict),
      the agent's commits since that head, and the agent's last report (ask
      it by name). Do not go by the branch head moving alone: a merge of
      documents can move it without the fixes. Count the rounds spent
      against the three, confirm in the diff that the fixes asked for are
      there, resume at the first step not done, and never repeat a completed
      review on the same head. A turn is finished when codex-collab status
      records it ended OK and its whole reply gives a verdict; a reply file
      exists while a turn runs; reconcile any disagreement before spending
      another round.
   b. Each round's findings go to that pull request's agent by name, with
      the test budget restated in full; read the fix diff, the blocker
      first; then the next round on the new head. For 462's last round, ask
      by name for the next instance of the contradiction class.
   c. Before either merge: if the other pull request has landed, have this
      one's agent merge origin/dev; if this is 462, it regenerates all three
      spec artifacts. Read the resulting diff and wait for every check to
      pass on the resulting head.
   d. Landing, the same for both: every blocker is resolved before a merge;
      after round three a blocker's fix is accepted only when it is the
      reviewer's own stated correction and you have read the fix and its
      regression test, otherwise hold and tell Sam; a last round that says
      "land" with small findings permits recorded follow-ups. Merge the
      exact head on green CI with --match-head-commit, then the closing
      comment (every round, findings, what was run) and the audit line. If
      a pull request reads merged, check the comment and the line
      separately.
   e. After both are on dev: the target_id input of the check_components
      tool, with its 16-item budget remeasured in UTF-16 units with maximal
      escaped identifiers.
   f. CLI pacing, then CLI events and watchlists, each from a brief that the
      collaborator checked and the reviewer reviewed; the next CLI slice also
      takes the two nits of pull request 450's last round (delivery plan,
      section 9).
   g. Then the delivery plan's section 5, in its order.
   Outside that order, eligible as soon as 462 has landed: the small
   contract fix, its own pull request.
````

## Review of this handoff

One reviewer round, turn 47, on `41a3c944`: land after fixes, seven findings, three must-fix. All are applied. The three must-fix findings: the queue could spend the last round twice, or review a merge that does not contain the fixes, because it went by the branch head moving rather than reconstructing the rounds from the reviewer's input files (handoff 6's recovery rule, now restored); the step that integrates `dev` came after the instruction to land; and 463 had no complete path from its third round to landing. The others: a round is finished by its recorded status and its whole reply, not by a Findings heading; the description of 462's first blocker was wrong (unknown advisory forms are still accepted; the defect was an empty block beside one whose `cve_ids` named the target); the 1,380-byte figure is an estimate, not a maximum; 458's head `74567642` applied a review and was not itself reviewed.

The self-check written before that round, by the perspectives the handoff procedure asks for:

- **A fresh agent with no context:** each pull request has one column that says, step by step, what is done and what is owed; the agents, the Codex sessions and the test-audit session are named with where they live and how to reach them.
- **Recency bias:** the mid-session items are kept: the unexplained merge of 458, the suspension, the unanswered logger decision, the unexplained timings, what is still owed to the collaborator.
- **Seams:** the instructions of 462's round 2 exist only in a message and in the reviewer's reply file, and are summarised here; the shared test file and who regenerates the spec; which of the two lands second.
- **Guardrails:** five added, each from something that happened after handoff 6.
- **What a loss of context would destroy:** which reviewer turn belongs to which round of which pull request; that CI was not read for either current head; what the orchestrator did and did not read in each diff.
- **Specific to this session, a handoff written while two reviews are mid-round:** the continuation prompt tells a successor how to tell a finished round from a dead one, and not to wait for a notification that a restart loses.
