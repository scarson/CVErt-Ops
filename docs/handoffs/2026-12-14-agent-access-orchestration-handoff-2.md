# Handoff 2: agent access orchestration (contract fixes landing, clients next)

Written 2026-12-14 by the orchestrating Claude session before a second context compaction, at Sam's request as he went offline for the night. It continues `docs/handoffs/2026-12-14-agent-access-orchestration-handoff.md` (the first handoff: Sam's instructions in his words, the landing procedure, the guardrails, how to drive the Codex sessions). That file stays valid for everything this one does not restate. Where the two differ on state, this one is later.

**A correction to the first handoff.** Its "Update, about 08:10 UTC", "about 08:50 UTC" and "about 10:10 UTC" lines carry times I estimated without reading a clock, and they are wrong by hours: the clock read 07:53Z when the last of them had already been written. Their content and order are right; their times are not. Every time in this file comes from `date -u` or from a tool's own record.

## Read in this order

1. This file.
2. `dev/plans/2026-12-14-agent-access-decisions-and-delivery-plan.md` — the authority: decisions (section 3), client rules (4), slices and their status paragraph (5), verification (6), dependencies (7), every remaining finding and the slice that owns it (9).
3. `dev/plans/2026-12-14-generated-client-and-wrapper-plan.md` — the next two code slices after the contract follow-ups, as corrected by the Codex collaborator.
4. `docs/handoffs/2026-12-14-agent-access/contract-follow-ups-brief.md` — the ready-to-send brief for the next agent.
5. The first handoff, for the landing procedure (seven steps), the Codex usage block and the guardrails.
6. `docs/handoffs/2026-12-14-agent-access/implementation-agent-rules.md` — rules every implementation agent is given.

## Headline state

Observed 2026-12-14T07:53Z, with `origin/dev` at `79215625`. Other sessions merge into `dev` continuously, so that tip had already moved several times during this session.

- **Merged into `dev` by this session, each after two Codex review rounds:** pull request 331 (search and check contract) as `1de302e9`; 333 (org rate limit `Retry-After`, problem type `rate_limited`, server version in `whoami`) as `e49d155c`; 332 (alert feed contract) as `9f3346d1`; 329 (the plan, the client plan, the first handoff) as `0dcde7bb`.
- **Open, [scarson/CVErt-Ops#335](https://github.com/scarson/CVErt-Ops/pull/335)** (watchlist items and the CVE-only replace): head was `ed5e168c`, GitHub reported it mergeable. Two review rounds done, all findings fixed. Its third and last round was queued behind 344's round, as background task `ba7sn7eyf`.
- **Open, [scarson/CVErt-Ops#344](https://github.com/scarson/CVErt-Ops/pull/344)** (design revision: the 2026-11-13 design and PLAN.md brought into agreement with the two plans): head was `206d8c3f`, mergeable. Its first review round was running (reviewer turn 11, started 07:50:39Z), as background task `b04gke12q`.
- **This handoff's branch:** `docs/agent-access-handoff-2`, cut from `origin/dev` at `79215625` in the orchestrator's worktree `C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\distracted-diffie-6a7ca1`. It holds this file, the contract follow-ups brief, and a status paragraph in the plan's section 5. It was pushed and opened as [scarson/CVErt-Ops#352](https://github.com/scarson/CVErt-Ops/pull/352) at 2026-12-14T07:56Z, not yet reviewed.
- **Update, read at 2026-12-14T08:02Z.** Pull request 335 merged as `3d28add3` after its third review round (verdict LAND; its two test improvements are item 7c of the follow-ups brief). All four contract pull requests are on `dev`. The contract follow-ups agent was dispatched as `contract-follow-ups` (Opus, own worktree, branch `fix/agent-contract-follow-ups`); no pull request yet. Pull request 344's first review returned sixteen findings, all judged valid and sent to `design-revision`; one was a statement about the private requirements' contents, which is being removed first. Queue items 1 (in its fix round), 2 and 3 (dispatched) have therefore moved.
- **Update, read at 2026-12-14T08:07Z.** `design-revision` reported all sixteen findings fixed; pull request 344's head was `d0703673`, mergeable, and its second review round was queued (reviewer turn 14, background task `b9o9g8y1g`). This handoff's own review (reviewer turn 13) returned five findings: three corrections to the follow-ups brief, sent to `contract-follow-ups` by `SendMessage` at once and applied to the brief in the repository, a stale continuation prompt (rewritten below), and small corrections to the brief's statements about the code. `contract-follow-ups` was still building in worktree `agent-a3ac60b26ff71039d`, its branch still at `3d28add3` with no commit and no pull request. The Codex collaborator's fourth turn (its positions for the read-only MCP endpoint plan) had been running since 08:04:16Z, as background task `bzvv7siyn`.
- **Full suite:** not run since `36c52358` (where the session started), by Sam's instruction. The first full run will be whoever takes `dev` to `main`.
- **Codex scratch:** `codex-collab scratch` for both sessions listed no temp directory created by either. Nothing to clean.

## What shipped this session (after the first handoff)

| What | Where |
|---|---|
| Three contract pull requests and the plan | Merge commits above; each pull request has a closing comment recording its review rounds, what was declined and why |
| The plan's section 9 rewritten after its second review | Every handler, schema and comment change is owned by the contract follow-ups slice; the agent guide slice owns documentation, spec text, examples, `x-api-key-scopes`, declared error responses, and its own route |
| The generated client and wrapper plan | `dev/plans/2026-12-14-generated-client-and-wrapper-plan.md` |
| The contract follow-ups brief | `docs/handoffs/2026-12-14-agent-access/contract-follow-ups-brief.md` |
| The Codex collaborator's third reply | `C:\Users\Sam\.local\state\codex-collab\cvert-agent-ux-collab\turn-003.reply.md` (196 lines: its check of the client plan, and seven things the MCP slice needs from the wrapper) |
| Reviewer replies | `C:\Users\Sam\.local\state\codex-collab\cvert-agent-ux-reviewer\turn-NNN.reply.md`. Turn 1: 329 round 1. Turn 2: 331 r1. Turn 3: 333 r1. Turn 4: 332 r1. Turn 5: 331 r2. Turn 6: 335 r1. Turn 7: 333 r2. Turn 8: 329 r2. Turn 9: 332 r2. Turn 10: 335 r2. Turn 11: 344 r1 (running when observed). 335 r3 will be turn 12. |

## Decisions taken since the first handoff

All are in the plan or the client plan; this list is so none is re-argued.

- **An empty `after=` or `cursor=` on the alert feed means "absent"**, not an error. A first poll that matches nothing returns no cursor, so the natural next request must still get the start of the feed. Declined as a review finding on 332, documented in the spec, accepted by the reviewer in round 2.
- **A filter parameter given an empty or repeated value is refused** (`last_match_state`, rule `status`, `item_type`). Empty-means-absent applies to cursors only.
- **Malformed query strings.** 332 refuses them on the two alert list routes through `parseStrictQuery` in `internal/api/contract.go`. The contract follow-ups slice replaces that with one middleware for every `/api/v1` route.
- **Single-item watchlist add and delete take the watchlist row lock** that both replaces take (335). This serialises them with a replace and makes a soft-deleted watchlist answer 404 for both.
- **The client is generated from the OpenAPI 3.1 document**, after the contract follow-ups land, because their `uuid`, `date-time`, enum and `limit` changes alter generated Go types.
- **The wrapper refuses a nil replace list locally.** Only an explicitly supplied empty list clears a watchlist. (My draft normalised nil to `[]`; the collaborator caught it.)
- **The wait budget belongs to one CLI command or one MCP tool call**, not to each wrapper method.
- **Three fixed-size list routes gain `limit`** (watchlists, watchlist items, alert rules), so the continuation rule can be followed everywhere.
- **No guessed tool list.** When identity cannot be established, the MCP request is refused (HTTP) or no tools are offered until `whoami` succeeds (stdio); a refused `whoami` at stdio startup exits. Written into the design by 344.
- **Push ingest:** a batch larger than the org's burst is refused with 422; any other refusal of its additional charge gets `rate_limited` and a `Retry-After` for the whole batch. In the follow-ups brief.
- **Not done, by decision:** renaming the four `Spec...OutputBody` schemas; a severity filter value for "no severity"; a `VERSION` build argument in compose.
- **Landing without a third round** was done three times, each time for sentence-level fixes I checked in the diff myself (331, 333) or for a documentation pull request whose content is reviewed again through 344 (329). Each pull request's closing comment says so.

## In flight

### Agents (Agent tool, `general-purpose`, Opus, high effort, own worktree; resume any of them with `SendMessage` to its name)

| Name | Pull request | Worktree under `C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\` | State when observed |
|---|---|---|---|
| `contract-follow-ups` | none yet; branch `fix/agent-contract-follow-ups` | `agent-a3ac60b26ff71039d` | Building at 08:07Z; sent the brief corrections |
| `design-revision` | 344 | `agent-ab67d9a8c133cf9cb` | Idle at 08:07Z; round-1 fixes pushed (`d0703673`); waiting for round 2 |
| `contract-watchlist-items` | 335, merged | `agent-a4f6ddeaa7325325a` | Finished |
| `contract-search-check` | 331, merged | `agent-a3babd7f176ce798f` | Finished |
| `contract-alert-feed` | 332, merged | `agent-a8aefc675dd31e72d` | Finished |
| `contract-ratelimit-identity` | 333, merged | `agent-ad22d2f9b3235b709` | Finished |

The four finished worktrees and their local branches still exist. Removing them deletes local state, so it was left for Sam to approve.

### Codex sessions

- `cvert-agent-ux-reviewer`: 11 turns, turn 11 running when observed. Rounds are queued with `--wait`; the queue is not first-in first-out (333 ran before 332 though it was queued later), so never infer which pull request a finished turn was for from queue order: read the `REPLY:` line in the background task's output.
- `cvert-agent-ux-collab`: 3 turns, idle. It has not been told that its turn-3 corrections were all taken. Tell it when asking for the next check, and give it the client plan's path.

### Another orchestrator

Session `local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52` ("Test suite audit and performance plan") was sent one line per merge (331, 333, 332 with 329) and the real test-file list of each open pull request. Every send was reported "queued, not confirmed read". It said it will message this session before any `docker desktop restart`, before its per-wave package runs and before its one full-suite run. The line for 335's merge was sent at about 08:02Z (its test files: `internal/api/watchlists_item_upkeep_test.go`, `key_scope_inventory_test.go`, `openapi_test.go`, `internal/store/alert_event_expand_test.go`, `internal/store/watchlist_conflict_test.go`, `internal/store/watchlist_replace_test.go`), and the test-file list of the contract follow-ups pull request when it opens.

## Queue, in order

1. **344, round 2 result.** Round 1's sixteen findings were sent to `design-revision` and reported fixed at head `d0703673`; round 2 was queued at 08:07Z. Read the reply (reviewer turn 14); judge each finding; send the valid ones to `design-revision` (docs only: its test budget is zero, and the prompt must still say so). One more round after that at most. Land with `gh pr merge 344 --merge` and a closing comment. If 344 merged already, skip. If it was closed without merging, check whether `dev`'s copy of the design carries the revision before redoing anything: on `dev` without the revision, the design has a "Superseded in part on 2026-12-14" note under its title and its section 13 is a delivery list; with it, that note is replaced and section 13 is a pointer to the plan's section 5.
2. **335: done, merged as `3d28add3` (see the 08:02Z update above).** What follows is the procedure as it was written before the merge, kept for the record. The round was asked to separate what must block landing from what can move to the follow-ups. Send blockers to `contract-watchlist-items`; add the rest to the follow-ups brief before dispatching it. Before merging, check GitHub still reports it mergeable; if `dev` moved under `openapi.json`, `schema.d.ts`, `internal/api/openapi_spec.go`, `contract.go`, `watchlists.go` or `internal/store/watchlist.go`, have the agent merge `origin/dev`, regenerate, and run the six guards by name. Merge, comment, send the audit session its line. If 335 merged already, go to step 3. If closed without merging, confirm `PUT .../cve-items` is absent from `internal/api/server.go` on `dev` before anything else, then ask Sam.
3. **The contract follow-ups slice is already dispatched: do not dispatch it again.** Agent `contract-follow-ups` (Opus, high effort) works in worktree `agent-a3ac60b26ff71039d` on branch `fix/agent-contract-follow-ups`. Before it opens a pull request, GitHub shows nothing of it, so look at that worktree (`git -C <worktree> status`, `git -C <worktree> log origin/dev..HEAD`) and at `origin/fix/agent-contract-follow-ups`. If the agent has stopped without a pull request, resume it with `SendMessage` to its name; if it cannot be resumed, start a new agent in that same worktree's branch from what is committed there, never from scratch on a second branch. The brief it was given is the one in the repository plus the corrections sent at 08:07Z, which the repository copy now carries. Its item 5 says the soft-deleted-watchlist delete was done in 335: true once 335 is merged. Send the audit session the pull request's test-file list when it opens. Review, land.
4. **After the follow-ups land, two agents in parallel:**
   - *Agent guide slice.* No brief is written yet. Build it from the plan's section 5 row and every section 9 row that names the agent guide. It adds one route (`/api/v1/agents.md`) and otherwise changes only documentation and spec text. It declares per-status error responses, which changes the generated client's accessors.
   - *Generated client slice,* from the client plan's "Slice 1". Whichever of these two lands second regenerates the client; the client's always-running in-step test is what catches a stale one.
5. **Client wrapper slice,** from the client plan's "Slice 2", started on the generated client's branch while that one is in review.
6. **MCP over HTTP, read-only.** Needs a short written plan checked by the collaborator before any code. Open points that plan must settle: the number of `getServer` calls per request in the SDK at v1.9.1 (the plan reads it as one, the 2026-11-13 design read v1.8.0 as two); the problem type for a request whose identity cannot be established; the MCP item limit for `check_components` and the character budget (below 50,000); the watch allow-list, security-table and inventory entries for `POST /api/v1/mcp`; the collaborator's seven wrapper seams (its turn-3 reply, section "Missing").
7. Then, per the plan's section 5: targeted advisory answer, MCP events and watchlist reads, CLI foundation, CLI events and watchlists, rule tools, MCP write tools, real-host checks and default on, stdio.
8. **This handoff's own pull request:** one short review round, then land.

## Seams

- **335 and the follow-ups share files.** The follow-ups must branch from a `dev` that contains 335.
- **The follow-ups and the agent guide both edit `internal/api/openapi_spec.go` and both generated spec files.** They run one after the other, not in parallel.
- **The audit session edits test files on `dev` after each merge.** A later slice that touches `cves_test.go`, `alert_*_test.go`, `whoami_test.go` or the rate limit tests must fetch `dev` first and expect them to have changed. Nothing of ours may change `internal/testutil`; agents may call its helpers (335 uses `WaitForLockWait`).
- **344 was cut from the plan's branch before the plan's last commit**, then merged `dev`. The reviewer was told to look for leftovers of old positions; if it reports the design contradicting the client plan, the client plan wins.
- **`parseStrictQuery`** exists on `dev` for two handlers and is replaced by the follow-ups' middleware. A slice written between the two must not add a third caller.
- **Declared error responses (agent guide) against the generated client.** The wrapper decodes problems from the raw body so that neither order breaks it; the generated-client tests must not name the default-problem accessor.
- **The session scratch folder** (`C:\Users\Sam\AppData\Local\Temp\claude\s\841093568769\scratchpad\`) holds the review message files (`review-<number>-r<round>.md`) and collaborator briefs. A reboot clears it. Nothing in it is needed again except as examples of a round message; the standing reviewer brief and the agent rules are in the repository.
- **Editor diagnostics** about files under other `agent-*` worktrees ("not included in your workspace", undefined names) are the language server reading another worktree. They are not build errors.

## Guardrails added since the first handoff

- **Read the clock before writing a time.** `date -u +%Y-%m-%dT%H:%MZ`.
- **A review round message that works:** the pull request number, the worktree, how to see the diff, the intended behaviours as a numbered list, the exact tests the author ran and the ones it did not, and a list of "check hard" points. For a later round: the commits since, what was done per finding, anything declined with its reason and an instruction not to re-raise it without a concrete failure. For a last round: ask it to separate blockers from follow-ups.
- **After each merge, every other open spec-changing pull request merges `dev` and regenerates before it lands**, and runs the guards after the merge. Regeneration after a clean merge produced no difference each time, but only the run shows that.
- **A fix for a review finding starts with a failing test** even when the reviewer's analysis is convincing. Twice the red run showed more than the finding (an add to a watchlist soft-deleted after the ownership check answered 201; `item_type` with an unknown value answered 500).
- **A description sentence is a contract.** Most second-round findings were sentences in the spec that promised more than the code does. Have agents state what holds, with its condition, and nothing about what upstream feeds "never" do.

## For Sam, outside this work

Carried from the first handoff, still open, both in the plan's section 9:

- The account-lockout 429 probably never tells the client how long to wait (the seconds go in a field the shared problem writer clears). Found by reading, not tested.
- A tier override of `-1` or `0` for `api_rate_limit` allows one request and then refuses for ever, where `-1` means unlimited for other limits.

New:

- Three finished agent worktrees (`agent-a3babd7f176ce798f`, `agent-a8aefc675dd31e72d`, `agent-ad22d2f9b3235b709`) can be removed when Sam agrees.
- Requirements coverage against the private homelab requirements stays with Sam (plan section 8).

## Continuation prompt

````
# CVErt-Ops agent access: land 344 and the contract follow-ups, then the clients

0. Ground yourself before doing anything else. The state described below was
   observed at 2026-12-14T08:07Z, except where an entry below says otherwise.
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
   repo   C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\distracted-diffie-6a7ca1 (clone of scarson/CVErt-Ops on GitHub)  branch docs/agent-access-handoff-2, cut from origin/dev 79215625 — held the second handoff, pushed, working tree clean
   repo   origin/dev — tip b22711d8; other sessions merge into it continuously
   PR     329, 331, 332, 333, 335 in scarson/CVErt-Ops — merged as 0dcde7bb, 1de302e9, 9f3346d1, e49d155c, 3d28add3
   PR     344 in scarson/CVErt-Ops (design revision) — open, head d0703673, mergeable; round 1's sixteen findings fixed; no CI runs on pull requests into dev
   PR     352 in scarson/CVErt-Ops (the second handoff, docs only) — open, one review round done, its findings applied
   job    Codex session cvert-agent-ux-reviewer (codex-collab state dir C:\Users\Sam\.local\state\codex-collab\cvert-agent-ux-reviewer) — 13 turns finished; turn 14 (344 round 2) queued as background task b9o9g8y1g
   job    Codex session cvert-agent-ux-collab — turn 4 (positions for the read-only MCP endpoint plan) running since 08:04:16Z as background task bzvv7siyn; reply expected at C:\Users\Sam\.local\state\codex-collab\cvert-agent-ux-collab\turn-004.reply.md
   job    any background task named here — a compaction or restart may have lost its notification, so read `codex-collab status --name <session>` and the turn reply files rather than waiting
   agent  contract-follow-ups (worktree agent-a3ac60b26ff71039d, branch fix/agent-contract-follow-ups) — building; branch at 3d28add3 with no commit, no pull request
   agent  design-revision (worktree agent-ab67d9a8c133cf9cb) — idle, resumable by SendMessage to the name
   other  session local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52 (test suite audit) — sent one line per merge; each send reported queued, not confirmed read
   worktrees agent-a3babd7f176ce798f, agent-a4f6ddeaa7325325a, agent-a8aefc675dd31e72d, agent-ad22d2f9b3235b709 — existed, their pull requests merged; not removed

1. You are the orchestrator of the CVErt-Ops agent-access work for Sam (address
   him as Sam), with full ownership of planning and execution. Read, in this
   order: docs/handoffs/2026-12-14-agent-access-orchestration-handoff-2.md,
   dev/plans/2026-12-14-agent-access-decisions-and-delivery-plan.md,
   dev/plans/2026-12-14-generated-client-and-wrapper-plan.md, then the first
   handoff docs/handoffs/2026-12-14-agent-access-orchestration-handoff.md for
   the landing procedure and the Codex usage block. If the second handoff is
   not on the checked-out branch, look for it on origin/docs/agent-access-handoff-2
   or on origin/dev.

2. Sam's rules that never bend: never run the full test suite, a whole package
   or a whole test file; every subagent prompt restates, in full, that agents
   run the absolute minimum set of tests by exact name; Codex review on every
   pull request, up to three rounds, in the one reused reviewer session
   cvert-agent-ux-reviewer, never in the collaborator session
   cvert-agent-ux-collab; both driven with
   /c/Users/Sam/.local/share/toolsmith/tools/bin/codex-collab as background
   tasks; land pull requests into dev with `gh pr merge <n> --merge` unless
   there is an exceptionally good reason to hold; Opus at high effort for
   substantive subagents; consult the collaborator proactively on plans. After
   each merge, send one line to session
   local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52; change nothing under
   internal/testutil without asking it; message it before any Docker restart.
   Report honestly what was and was not verified, and end reports with
   "Full suite: not run since 36c52358".

3. Work the second handoff's queue in order:
   a. 344: read round 2's reply (reviewer turn 14), send valid findings to
      design-revision, land within one more round. If already merged, skip. If
      closed unmerged, check whether dev's copy of the 2026-11-13 design
      already carries the revision before redoing anything.
   b. Contract follow-ups: the agent contract-follow-ups is ALREADY dispatched.
      Do not dispatch another. If a pull request from
      fix/agent-contract-follow-ups is open, send its test-file list to the
      audit session, review it, land it, notify the audit session. If it is
      merged, go on. If there is no pull request, inspect the agent's worktree
      and the remote branch, and resume the agent by SendMessage to its name;
      start a replacement only if it cannot be resumed, and then from the
      commits already on that branch. If a pull request was closed unmerged,
      check whether dev already answers 422 for an invalid date_from on CVE
      search (internal/api/cves.go) before redoing anything.
   c. Then the agent guide slice and the generated client slice in parallel,
      then the client wrapper, then a plan for the read-only MCP endpoint
      written from the collaborator's turn-4 reply and checked by it.
   d. Land the second handoff's own pull request (352) if it is still open:
      its one review round is done.
````

## Review of this handoff

Run by the author in one sitting, as a structured self-check, not by separate reviewers.

- **Round 1 — naive fresh agent (2 findings applied).** The queue said "the brief" without a path in step 3 (path added); the reviewer reply files were named by turn number with no map to pull requests (the turn-to-round list was added to the shipped table).
- **Round 2 — recency bias (2 findings applied).** The empty-cursor decision and the "filters refuse empty, cursors accept empty" distinction, made mid-session, were missing from the decisions list; the three landings without a third round were only in pull request comments.
- **Round 3 — seams (2 findings applied).** The audit session's edits to test files on `dev` after each merge were not stated as a hazard for later slices; `parseStrictQuery` having a planned replacement was not stated, so a later slice could add a caller.
- **Round 4 — operational guardrails (1 finding applied).** The contract follow-ups brief existed only in the session scratch folder; it is now in the repository and the plan's status paragraph points at it.
- **Round 5 — loss-averse (2 findings applied).** The open points for the MCP plan (the `getServer` count, the identity-failure problem type, the limits to set) were spread over two agents' reports; they are now queue item 6. The audit session's promise to warn before a Docker restart or a full run was not recorded.
- **Round 6 — clock and provenance (session-specific: this session wrote estimated times into a merged document, and runs unattended overnight on notifications that a compaction can lose) (2 findings applied).** The first handoff's wrong times are corrected at the top of this file and every time here was read from a tool; the continuation prompt tells the successor not to wait for background-task notifications and to read the Codex status and reply files instead.
- **Full pass after the fixes:** no further material finding.
- **Independent review (Codex reviewer, turn 13, on pull request 352; 5 findings applied).** The self-check above missed that the 08:02Z update had made the queue and the continuation prompt stale: both still told a successor to dispatch the follow-ups agent and to send 344's first-round findings, which could have produced a duplicate implementation agent. Queue items 1 to 3 and the prompt were rewritten. The other four findings were corrections to the follow-ups brief (the ingest retry contract, the page lookahead under `limit`, two direct-handler tests that the middleware change breaks, and three statements about the code that were out of date).
