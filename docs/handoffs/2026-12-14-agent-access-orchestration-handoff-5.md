# Handoff 5: agent access orchestration (MCP endpoint landed, data tools being built)

Written 2026-12-14 by the orchestrating Claude session, on its own initiative, because much has landed since the fourth handoff and its context is large. It continues `docs/handoffs/2026-12-14-agent-access-orchestration-handoff-4.md` (state at 10:14Z: what was on `dev` then, decisions up to then, seams, guardrails, what a successor cannot verify from git and what to do). That one, and the three before it, stay valid for everything this one does not restate. Where they differ on state, this one is later. Every time here was read from `date -u` or from a tool's record.

## Read in this order

1. This file.
2. `dev/plans/2026-12-14-agent-access-decisions-and-delivery-plan.md`: the authority. Section 5 is the slice table with what each depends on; section 9 lists findings and who takes each.
3. `dev/plans/2026-12-14-mcp-http-read-only-plan.md`: the read-only MCP endpoint. Two of its three pull requests are landed; the third is being built.
4. `docs/handoffs/2026-12-14-agent-access/mcp-tools-brief.md` (in use now) and `implementation-agent-rules.md`.
5. Handoff 4, for its seams, guardrails and the section "What a successor cannot verify from git or GitHub, and what to do".

## Headline state

Observed 2026-12-14T11:30Z. `origin/dev` was at `cac4bbbe`; other sessions merge into it continuously.

- **Merged into `dev` by this work, eighteen pull requests.** The fourteen of handoff 4, and since then: 406 (handoff 4, `f6a9cc9c`), 395 (client wrapper, `92d294db`), 421 (MCP tools brief, `b5364f97`), 419 (MCP endpoint and identity, `b9583238`). Each has a closing comment that lists its review rounds, and the test-audit session was sent a line for each.
- **Nothing of this work was open** at 11:30Z except what this handoff's own pull request adds.
- **Being built, no pull request yet:** the MCP advisory and component tools, by agent `mcp-data-tools`, branch `feat/mcp-data-tools`, started at 11:30Z from `origin/dev`.
- **Full suite on the shared machine:** not run since `36c52358`, by Sam's instruction. CI on GitHub ran the whole suite on every pull request since 369.

## What is on `dev` now, beyond handoff 4's table

| What | Where | Notes |
|---|---|---|
| The client wrapper | `internal/apiclient` (its package doc, `doc.go`, states what may be logged) | 395, three review rounds, every one with a blocker. `CheckComponents` returns the run together with a stopping `*DecodeError` when any result of an answered batch is refused, and can return a nil error with unanswered items |
| The MCP endpoint | `internal/api/mcp.go`, `internal/api/mcp_transport.go`; route `POST /api/v1/mcp` only when `MCP_ENABLED` is true (default false) | 419, three review rounds. Bearer keys only; strict identity; rate accounting by message class; in-process transport with an allow-list (`GET /api/v1/whoami` only, until the tools land) and a capped writer |
| The tool package | `internal/mcpserver`: catalog and eligibility, result rendering under 48,000 characters, error results under 4,000, the `whoami` tool | 419. `(*Catalog).run` is the one place every tool passes through; `describeCallError` describes a whole call's failure, `describeError` a recorded cause |
| A root-router middleware | `markInnerDispatchPanic` (`internal/api`) | 419. Passes ordinary requests through unchanged; for inner MCP requests it records a panic after a committed status |
| Five modules | `go.mod`: `modelcontextprotocol/go-sdk` v1.9.1 and `google/jsonschema-go` direct; `segmentio/encoding`, `segmentio/asm`, `yosida95/uritemplate/v3` indirect | 419. Sam accepted three unmaintained modules, each with its own condition (delivery plan, section 7): `uritemplate` while no MCP resource template is registered (none is, and no resource, prompt or subscription handler either); `go-jsonmerge` while the generated client has no union type (it has none); `segmentio/asm` without a condition, although it is on the SDK's JSON parsing path. The server now also links `oapi-codegen/runtime` and `apapsch/go-jsonmerge/v2`, through the wrapper |

## Decisions taken since handoff 4

- **A check item is answered or unanswered, never both and never neither,** by original input index. The wrapper enforces it for what it returns (a decoded result count equal to the items sent, a last check on every batch); the tools brief requires the tool to keep it for what it presents.
- **Any unanswered item makes a check result an error result that still carries the partial answer.** A check result with unanswered items has the whole 48,000-character budget, with 4,000 reserved for its list of causes, also when no item at all was answered; the 4,000-character limit on a whole result applies only to a standalone error, one that is not a check's answered-and-unanswered envelope (a refused search, a failed `whoami`).
- **A late success is not a success.** The transport refuses a response when the attempt or the outer request has ended, by context and by clock, and `(*Catalog).run` checks once more after a tool body returns, the outer disconnect included. A partial error result a body returns is kept.
- **A problem `type` is kept whole or omitted with `type_omitted`,** never cut to a prefix.
- **The tools slice uses `testutil.NewCorpusDB`** for its corpus cases, at the test-audit session's request, and sets feed states explicitly.
- **What happened after a third and last review round, twice, and the rule that follows.** The two cases differ and must not be read as one precedent. The endpoint (419): round 3 said "land" with two small follow-ups; both were applied, the orchestrator read that diff, and it merged on green CI. The wrapper (395): round 3 said "land after fixes" and found a new blocker (the streaming result count could disagree with the decoded one); the fix was the reviewer's own (a decoded count check) plus a last-line check; the orchestrator read the fix, and that read found a regression the fix had introduced (a quadratic duplicate-member check), which was fixed and read again before the merge. No Codex round judged those last two changes. The rule: every blocker is resolved before a merge. After the last round, a blocker counts as resolved only when its fix is the reviewer's own stated change and the orchestrator has read it in the diff and seen its regression test; if a blocker's resolution cannot be established that way, hold the pull request and tell Sam. Small non-blocking findings of the last round are applied and read the same way, with no further round.
- **Sam was asked once whether to land the wrapper after that read or hold it; he had not answered and it was landed,** as the question said it would be. He has also not answered the three decisions he may overrule (16 check items per MCP call; the agent guide served without authentication; the in-process transport returning a capped response).

## In flight

### Agents (Agent tool, `general-purpose`, Opus, high effort, own worktree; resume with `SendMessage` to the name)

| Name | Pull request | Worktree under `C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\` | State at 11:30Z |
|---|---|---|---|
| `mcp-data-tools` | none yet | `agent-add9f32077b6fdac7` | Building since 11:30Z |
| `mcp-endpoint`, `client-wrapper` | 419, 395, merged | `agent-aa8f1f532735add89`, `agent-a160458dbd13652b1` | Finished |

Eleven finished agent worktrees and their local branches still exist (handoff 4's nine and these two). Removing them is left for Sam to approve.

### Codex sessions

- `cvert-agent-ux-reviewer`: 32 turns, idle. Reply files `C:\Users\Sam\.local\state\codex-collab\cvert-agent-ux-reviewer\turn-NNN.reply.md`: 26 and 28 are 395's rounds 2 and 3; 27 is handoff 4; 29, 31 and 32 are 419's three rounds; 30 is the tools brief (421).
- `cvert-agent-ux-collab`: 8 turns, idle. Turn 8 checked the tools brief. It has not been told what was done with it (all its points were taken); say so at the next consultation.

### The test-audit session

Session `local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52` was sent a line for every merge through 419 and every test-file list through 419. Owed: the tools pull request's test-file list when it opens (it extends `internal/api/mcp_transport_test.go`, `mcp_test.go` and `mcp_http_test.go`, and adds tests under `internal/mcpserver`), and one line when it merges. CI on GitHub changed at about 11:17Z (its pull request 423): each Go test shard runs with `-timeout=10m`; if a run of ours ends with "panic: test timed out after 10m0s", tell that session with the job and test name.

## Queue, in order

0. **This handoff's own pull request (433).** Its one review round (reviewer turn 33) found seven things, three of them must-fix; all are applied. Finish it as any other: every check passed for the exact head, merge with `--match-head-commit`, the closing comment, the line to the audit session (documentation only). If it reads merged when you arrive, check the comment and the line separately and do what is missing.
1. **The tools pull request, when `mcp-data-tools` reports.** If it stopped without reporting, resume it by name; if a branch `feat/mcp-data-tools` or its pull request exists, it is that agent's: do not start another. Then: read its diff, the check tool first (the index partition, what is shown for an unanswered item, the root's `data_complete`); send the audit session its test-file list; Codex review in the reviewer session, phrased as a defensive correctness review. Its first question is whether any path presents an item as answered, or as not affected, when the server did not say so; its second is the descriptions, sentence by sentence against the handlers and `docs/agents.md`. One check to make by name: `describeError(ctx, err)` looks at `ctx.Err()` before the error it is given (`internal/mcpserver/results.go`), so a recorded cause described with the call's ended context is relabelled as a cancellation or a deadline. The agent was told at about 11:37Z to describe recorded causes with a context that cannot have ended and to build its mixed-cause test's result after the call's context has ended; confirm both in the diff. Up to three rounds; contract text has needed two every time. Land when CI has passed on the exact head (`gh pr view <n> --json headRefOid,statusCheckRollup`, then `gh pr merge <n> --merge --match-head-commit <sha>`), then the closing comment, the audit line, and nothing else owed.
2. **The CLI foundation can be built now, in parallel with the tools:** it depends only on the client wrapper (delivery plan, section 5: `cmd/cvert` with configuration, exit codes, `whoami`, `cves`, `check` with purl and JSON input, the image and CI build). The steps are: a brief written from the delivery plan's row and the 2026-11-13 design's CLI sections; a check by the collaborator; a documentation pull request; a review by the reviewer; its findings applied; landed on green CI; then exactly one agent started from the landed brief. **Resume at the first step that is not done, checking each one on its own; do not start over.** As of 11:38Z: the brief was drafted, as an uncommitted file `docs/handoffs/2026-12-14-agent-access/cli-foundation-brief.md` in the orchestrator's worktree (look there first; if it is gone, look on branch `docs/cli-foundation-brief`, local or remote, and on `origin/dev`); a local branch `docs/cli-foundation-brief` existed with no commit of its own; the collaborator's check was running as its turn 9 (`C:\Users\Sam\.local\state\codex-collab\cvert-agent-ux-collab\turn-009.reply.md`); no pull request, no review, no agent. The reviewer of this handoff raised one thing the brief must settle before it is sent: the brief asks for a real-server test of the rate-limit exit code with the limiter's clock held still, and `ServerDeps` (`internal/api/server.go`) exposes no limiter clock, while a test in `cmd/cvert` cannot set the unexported field that `internal/api`'s own tests replace. The brief either assigns a narrow clock injection in `internal/api` to this slice (and then says so, since it otherwise forbids changes there) or proves that exit code without a real server. The slice shares no source file with the tools slice; both may touch `.golangci.yml` and `CLAUDE.md`'s layout list, the CLI alone touches `docker/Dockerfile`, and `.github/workflows/ci.yml` is also edited by the test-audit session today.
3. **After the tools pull request is on `dev`,** per the delivery plan's section 5: the targeted advisory answer (`target_id` on `POST /check`, then on `check_components`), and MCP events and watchlist reads. They can run in parallel with each other; each needs a brief written, checked, reviewed and landed first.
4. Then: CLI events and watchlists, rule tools and commands, MCP write tools, real-host checks and default on, stdio.
5. **A small contract fix, any time, its own pull request:** the check handler's comment and `check_time_limit` response detail still say "retry, or split" (`internal/api/check.go`); `ChannelEntry.created_at` and `updated_at` lack `format: date-time`. Both are in the delivery plan's section 9.

## Guardrails added since handoff 4

- **A fix round on validation code needs the scrutiny of new code.** On the wrapper, rounds 2 and 3 each found a blocker in code the previous round's fix had added, and the orchestrator's own read after round 3 found one more defect. On the endpoint, round 2's blocker was the next instance of round 1's. Ask each later round for "the next instance of the same class", and read the last fix yourself when no round remains.
- **A CI watch started right after a push can report the previous run.** Read `gh pr view <n> --json headRefOid,statusCheckRollup` and merge only when every check has passed for the head you name with `--match-head-commit`.
- **A failed check is read before it is believed.** `gh run view <run> --job <job> --log-failed` showed that the one failure on 419 was a module download timeout in a setup step; `gh run rerun <run> --failed` re-ran it.
- **Before merging, check what `dev` added under the same package since the branch's merge base** (`git diff --stat <head>...origin/dev -- <paths>`): a clean textual merge can still break a build through a duplicate name in a Go package. For 419 it was one new test helper with an unused name.
- **A self-check of a handoff does not replace a reviewer.** Handoff 4's review found three things its six-round self-check had missed. This handoff goes through the reviewer too.
- **`git worktree list --porcelain` prints several hundred lines here;** use `git branch -a --list "<pattern>"`.
- **Do not change the checked-out branch of the orchestrator's worktree while a Codex turn that reads it is running.** At about 11:35Z the orchestrator switched to a new branch to commit the CLI brief while the reviewer was reading this handoff from the same worktree, and switched back within two minutes; the review's line citations show it read the right file, but that was luck. Check `codex-collab status --name <session>` for both sessions before `git switch`, or point a review at a path that does not move.

## For Sam, outside this work

Unchanged from handoff 4 and in the delivery plan's section 9: two unconstrained role columns; the account-lockout 429; a tier override of `-1` or `0` for `api_rate_limit`; the deprecated `exhaustruct` linter name. Eleven finished agent worktrees can be removed when Sam agrees. Requirements coverage against the private requirements stays with Sam.

## Continuation prompt

````
# CVErt-Ops agent access: land the MCP data tools, start the CLI

0. Ground yourself before doing anything else. The state described below was
   observed at 2026-12-14T11:30Z, except where an entry below says otherwise.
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
   repo   C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\distracted-diffie-6a7ca1 (clone of scarson/CVErt-Ops on GitHub)  branch docs/agent-access-handoff-5 — held this handoff
   repo   origin/dev — tip cac4bbbe at 11:30Z; other sessions merge into it continuously
   PR     the eighteen merged pull requests of this work, the latest being 395, 406, 419 and 421 in scarson/CVErt-Ops — merged as 92d294db, f6a9cc9c, b9583238, b5364f97, each with a closing comment
   PR     433 in scarson/CVErt-Ops (this handoff; documentation only) — open at 11:38Z, its one review round applied; not merged, no closing comment yet, test-audit session not yet told
   PR     the MCP data tools' — none at 11:38Z; branch feat/mcp-data-tools existed only in its agent's worktree
   file   docs/handoffs/2026-12-14-agent-access/cli-foundation-brief.md in the orchestrator's worktree — drafted, uncommitted at 11:38Z; a local branch docs/cli-foundation-brief existed with no commit of its own; no pull request for it
   job    Codex session cvert-agent-ux-collab, turn 9 — running at 11:38Z, a check of that CLI brief; its reply will be turn-009.reply.md in its state dir
   job    Codex session cvert-agent-ux-reviewer (state dir C:\Users\Sam\.local\state\codex-collab\cvert-agent-ux-reviewer) — 33 turns, idle at 11:38Z; turn-033.reply.md is this handoff's review
   job    background tasks — none that matter at 11:30Z; a compaction or restart loses notifications, so read `codex-collab status --name <session>`, the turn reply files and `gh pr view <n> --json headRefOid,statusCheckRollup` rather than waiting
   agent  mcp-data-tools (worktree agent-add9f32077b6fdac7, branch feat/mcp-data-tools) — building since 11:30Z from origin/dev; check by `git -C <its worktree> log --oneline origin/dev..HEAD` and by SendMessage to the name
   other  session local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52 (test suite audit) — sent a line for every merge through 419; receipt cannot be checked from here, so resend a one-line list if in doubt
   worktrees eleven finished agent worktrees (handoff 4's nine, and agent-aa8f1f532735add89 and agent-a160458dbd13652b1) — existed, their pull requests merged; not removed

1. You are the orchestrator of the CVErt-Ops agent-access work for Sam (address
   him as Sam), with full ownership of planning and execution. Read, in this
   order: docs/handoffs/2026-12-14-agent-access-orchestration-handoff-5.md,
   dev/plans/2026-12-14-agent-access-decisions-and-delivery-plan.md,
   dev/plans/2026-12-14-mcp-http-read-only-plan.md,
   docs/handoffs/2026-12-14-agent-access/mcp-tools-brief.md, then handoff 4
   (same folder as handoff 5, suffix -handoff-4) for its seams, guardrails and
   what cannot be verified from git, and the earlier handoffs for the landing
   procedure and the Codex usage block. If the fifth handoff is not on the
   checked-out branch, look on origin/docs/agent-access-handoff-5 or on
   origin/dev.

2. Sam's rules that never bend: never run the full test suite, a whole package
   or a whole test file on this machine (the one kind of exception, written
   into each brief: an agent may run, once, the whole of a database-free
   package that this work created, such as internal/apiclient or
   internal/mcpserver); every subagent prompt and every message that asks an
   agent to run tests restates, in full, that agents run the absolute minimum
   set of tests by exact name, with the exception that applies; Codex review
   on every pull request, up to three rounds, in the one reused reviewer
   session cvert-agent-ux-reviewer, never in the collaborator session
   cvert-agent-ux-collab; both driven with
   /c/Users/Sam/.local/share/toolsmith/tools/bin/codex-collab as background
   tasks; land pull requests into dev with `gh pr merge <n> --merge
   --match-head-commit <sha>` unless there is an exceptionally good reason to
   hold; land one only when every check has passed for that exact head; Opus
   at high effort for substantive subagents; consult the collaborator
   proactively on plans and briefs. After each merge, as separate obligations
   each checked on its own after a restart: the closing comment, and one line
   to session local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52; send it each new
   pull request's test-file list when it opens; change nothing under
   internal/testutil; message it before any Docker restart. Read the clock
   (`date -u`) before writing any time. Report honestly what was and was not
   verified, and end reports with "Full suite: not run since 36c52358".

3. Work the fifth handoff's queue in order:
   0. Pull request 433 (the fifth handoff itself): if it is open, merge it
      when every check has passed for its exact head, post its closing
      comment, send the audit session its line. If it reads merged, check the
      comment and the line separately and do what is missing.
   a. The MCP data tools: when mcp-data-tools reports, read its diff (the
      check tool first), send the audit session its test-file list, run the
      Codex review (does any path present an item as answered or as not
      affected when the server did not say so; then the descriptions against
      the handlers), land within three rounds on green CI for the exact head.
      If the agent stopped without reporting, resume it by name; if its branch
      or pull request exists, it is that agent's; do not start another.
   b. The CLI foundation, in parallel. Its steps: brief written, collaborator
      check applied, documentation pull request opened, reviewer's findings
      applied, landed on green CI, exactly one agent started from the landed
      brief. Check each step on its own and resume at the first that is not
      done; the handoff's queue says where each stood at 11:38Z (a drafted,
      uncommitted brief; the collaborator's check running) and names one
      thing the brief must settle first (how the rate-limit exit code is
      tested without a limiter clock the test cannot reach). If an agent, a
      branch feat/cvert-cli or a pull request for the CLI exists, it is that
      agent's; do not start another.
   c. After the tools are on dev: the targeted advisory answer and the MCP
      events and watchlist reads, each from a brief that went the same way.
   d. Then the delivery plan's section 5, in its order.
````

## Review of this handoff

Run by the author in one sitting, as a structured self-check, then sent to the Codex reviewer session, whose findings are recorded in its pull request.

- **Round 1, naive fresh agent (1 finding applied).** The queue said "the CLI foundation" without saying that no brief exists or where its scope is written; it now names the delivery plan's row and the documents the brief is written from.
- **Round 2, recency bias (1 finding applied).** The wrapper's behaviour that a caller must know (a stopping `*DecodeError` together with the run; a nil error with unanswered items) was only in its closing comment and the tools brief; it is in the table of what is on `dev`.
- **Round 3, seams (1 finding applied).** The files the CLI slice may share with the tools slice were not named.
- **Round 4, operational guardrails (2 findings applied).** Reading a failed check before believing it, and checking what `dev` added under the same package before a merge, were only in chat.
- **Round 5, loss-averse (1 finding applied).** That Sam was asked about landing the wrapper and had not answered, and that it was landed as the question said, was only in chat.
- **Round 6, an unattended successor landing a tool that tells an agent "not affected" (session-specific: the next pull request is the first whose defect would be a wrong security answer shown to an agent) (1 finding applied).** The queue's first item now gives the review's first question in words: whether any path presents an item as answered, or as not affected, when the server did not say so.
- **Full pass after the fixes:** no further material finding.
- **Independent review (the Codex reviewer session, turn 33, on the first committed version): seven findings, three must-fix, all applied.** The landing precedent had merged two different third-round outcomes into one rule (the wrapper's last round found a new blocker; the endpoint's did not), and now records each and states that every blocker is resolved before a merge. The queue had no step for this handoff's own pull request. The CLI item said what to do when no CLI work exists and nothing for work already begun, which was the case within minutes of the snapshot. Also applied: a named check for the tools review (a recorded cause described with an ended context is relabelled), the limiter-clock problem for the CLI's real-server test, the zero-answer case of the partial-result budget, and the three accepted modules' separate conditions. As with the fourth handoff, the self-check found none of the must-fix items.
