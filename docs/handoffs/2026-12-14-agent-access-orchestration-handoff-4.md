# Handoff 4: agent access orchestration (client and guide landed, wrapper in review, MCP endpoint being built)

Written 2026-12-14 by the orchestrating Claude session, on its own initiative, because its context was filling while four hours of unattended work remained plausible. It continues `docs/handoffs/2026-12-14-agent-access-orchestration-handoff-3.md` (state at 08:36Z, decisions and guardrails up to then), which continues handoff 2 (seams between slices) and the first handoff (Sam's instructions in his words, the landing procedure, how to drive the Codex sessions). All three stay valid for everything this one does not restate. Where they differ on state, this one is later. Every time here was read from `date -u` or from a tool's record.

## Read in this order

1. This file.
2. `dev/plans/2026-12-14-agent-access-decisions-and-delivery-plan.md`: the authority. Decisions (section 3), client rules (4), slices and status (5), verification with CI (6), dependencies and what Sam accepted (7), findings and their owners (9).
3. `dev/plans/2026-12-14-mcp-http-read-only-plan.md`: the read-only MCP endpoint, three pull requests. The first is landed, the second is being built.
4. `dev/plans/2026-12-14-generated-client-and-wrapper-plan.md`: the generated client (landed) and the wrapper (in review).
5. The briefs under `docs/handoffs/2026-12-14-agent-access/`: `mcp-endpoint-brief.md` (in use now), `client-wrapper-brief.md` (in use, review rounds), the four finished ones, and `implementation-agent-rules.md`.
6. Handoff 3, then 2, then the first, for what this one does not repeat.

## Headline state

Observed 2026-12-14T10:14Z. `origin/dev` was at `cdf72f17`; other sessions merge into it continuously.

- **Merged into `dev` by this work, fourteen pull requests:** 329 (`0dcde7bb`), 331 (`1de302e9`), 332 (`9f3346d1`), 333 (`e49d155c`), 335 (`3d28add3`), 352 (`c981374d`), 344 (`4d29e6ec`), 365 (`f5859b13`), 369 contract follow-ups (`b6f0bcd1`), 376 groundwork brief (`13f32987`), 382 MCP groundwork (`c27cdd4e`), 385 generated client (`de49409d`), 386 agent guide (`1f3f275b`), 400 MCP endpoint brief (`7c3ed4c9`). Each has a closing comment that lists its review rounds and what was verified.
- **Open, [scarson/CVErt-Ops#395](https://github.com/scarson/CVErt-Ops/pull/395)** (client wrapper, `internal/apiclient`): head `a85feac0`, GitHub reported it mergeable, CI was running on that head. Review round 1 (reviewer turn 24) found four blockers and seven other findings; its agent fixed all eleven, one commit each, and merged `dev`. Round 2 (reviewer turn 26) started at 10:12Z and was running.
- **Being built, no pull request yet:** the MCP endpoint and identity, by agent `mcp-endpoint`, branch `feat/mcp-endpoint`, started at 10:12Z on `origin/dev` with the wrapper's branch merged in.
- **Full suite on the shared machine:** not run since `36c52358`, by Sam's instruction. CI on GitHub ran the whole suite on every pull request since 369. The test-audit session also ran whole-package checks on `dev` at `048574ec` (which contains 369) at 09:11Z, all passing.
- **Codex scratch:** not rechecked since handoff 2.

## What is on `dev` now, for whoever builds on it

| What | Where | Notes |
|---|---|---|
| The four REST contract changes and their follow-ups | `internal/api`, `openapi.json` | 331, 332, 333, 335, 369 |
| The agent guide | `docs/agents.md`, served at `GET /api/v1/agents.md`; `x-api-key-scopes` on every operation; declared error responses for the eighteen agent operations (`internal/api/openapi_errors.go`) | 386. Its guard test does not check six limits whose constants are unexported elsewhere; the test lists them |
| The generated Go client | `internal/apiclient/gen`, generator pinned in `tools/go.mod` | 385. `TestClientInStep` fails when `openapi.json` changes without `go generate ./internal/apiclient/gen/`; the rules file's section 4 has the step |
| Text cleaning | `internal/textclean` (`Sanitize`) | 382 |
| The API key identity lookup | `internal/api/whoami.go`: `lookupAPIKeyIdentity(ctx) (*apiKeyIdentity, error)`, `errNoAPIKeyContext`, `errAPIKeyIdentityUnavailable` | 382. It judges no stored role string; the MCP endpoint does |

## Decisions taken since handoff 3

All are in the plans or the briefs; this list is so none is re-argued.

- **The shared identity lookup judges no stored role string.** `api_keys.role` and `org_members.role` have no database constraint, and `newSecurityFixture` creates an owner key through the store that `whoami` must keep answering for. A found identity carries the stored key role, scope and membership role unaltered; the MCP endpoint applies the strict rule to them and answers 500 `mcp_identity_lookup_failed`. The first draft of the groundwork brief put the strict check in the lookup and would have broken an existing test; the reviewer caught it.
- **Membership-gone and org-gone are one outcome,** because the membership query joins the organisation.
- **Order in the endpoint:** unavailable identity (403), then a suspended org (403), then stored strings (500). An unknown stored scope never reaches identity: the scope check answers first.
- **The extra `go.sum` lines of the generated client are not dependencies.** The root `go.mod` gained exactly the two modules Sam accepted; the reviewer confirmed it by comparing dependency lists.
- **`TestClientInStep` runs under a four-minute deadline and never skips** (asked for by the test-audit session). Measured: 0.57 s warm, 7.18 s with a cold module cache.
- **The wrapper redacts the configured key from every error form, sends through the `RoundTripper` directly with no `http.Client`, allows plain http only to a literal loopback IP, and waits on a busy answer only for the operation the busy type belongs to.** All from its first review round.
- **A check item whose answer lacks a required member or contradicts itself is unanswered, and the rest of its batch stands** (the wrapper agent's choice; round 2 was asked whether it is safe).
- **The `whoami` tool cuts `org_name` and `key_name` at 256 characters with a truncation flag;** error results follow the plan's 4,000-character rule.
- **The real disconnect test (the plan's case 7) is in the endpoint pull request,** with a gated inner `whoami`.
- **The MCP route needs an exact exception in `TestOpenAPISecurity_APIKeyScopesMatchEnforcement`,** which the agent guide added and which requires every watch-allow-list route to be in the OpenAPI document.
- **Three decisions Sam was told he may overrule and has not answered,** none blocking: 16 check items per MCP call; the agent guide served without authentication; the in-process transport returning a capped response and not an error.

## In flight

### Agents (Agent tool, `general-purpose`, Opus, high effort, own worktree; resume with `SendMessage` to the name)

| Name | Pull request | Worktree under `C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\` | State at 10:14Z |
|---|---|---|---|
| `mcp-endpoint` | none yet | `agent-aa8f1f532735add89` | Building since 10:12Z |
| `client-wrapper` | 395 | `agent-a160458dbd13652b1` | Idle; its round 1 fixes are pushed; resume it for round 2's findings |
| `agent-guide`, `generated-client`, `mcp-groundwork`, `contract-follow-ups`, `design-revision` | 386, 385, 382, 369, 344, all merged | `agent-a53dac810291a8fff`, `agent-a68083239a270c28f`, `agent-aafa6743659016869`, `agent-a3ac60b26ff71039d`, `agent-ab67d9a8c133cf9cb` | Finished |

Nine finished agent worktrees and their local branches still exist (the five above and `agent-a3babd7f176ce798f`, `agent-a4f6ddeaa7325325a`, `agent-a8aefc675dd31e72d`, `agent-ad22d2f9b3235b709`). Removing them deletes local state, so it is left for Sam to approve.

### Codex sessions

- `cvert-agent-ux-reviewer`: 26 turns. Turn 26, started 10:12Z, is 395 round 2 and was running. Reply files are `C:\Users\Sam\.local\state\codex-collab\cvert-agent-ux-reviewer\turn-NNN.reply.md`: 17 is 369 round 2; 18 and 19 are 376; 20 is 382; 21 is 385; 22 and 23 are 386; 24 is 395 round 1; 25 is 400.
- `cvert-agent-ux-collab`: 7 turns, idle. Turn 6 was the groundwork's design, turn 7 the endpoint brief. It has not been told what was done with turn 7 (all eight points were taken); say so at the next consultation.

### Background tasks

A `gh pr checks 395 --watch` and the round 2 send were running as background tasks of this session. A compaction or restart loses their notifications: read `gh pr checks 395` and `codex-collab status --name cvert-agent-ux-reviewer` instead of waiting.

### The test-audit session

Session `local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52` has had one line for every merge through 400 and the test-file list of every pull request through 395. It was told that the endpoint slice will add exact-match exceptions in `internal/api/openapi_security_test.go` (the reverse loop near line 336), `internal/api/openapi_test.go` and `internal/api/key_scope_inventory_test.go`. Its API session edits `newSecurityFixture` in `openapi_security_test.go` (nothing from line 160 down). Owed: one line when 395 merges; the endpoint pull request's test-file list when it opens.

## Queue, in order

1. **Pull request 395.** When round 2 returns (`turn-026.reply.md`): send its findings to `client-wrapper` by `SendMessage`, with the test budget restated in full and an instruction to merge `origin/dev`. If round 2 says land with no blocker, small findings still go in before the merge when they are a few lines; a third round only if round 2 found a blocker. Before merging: `gh pr checks 395` all passed on the head being merged, GitHub reports it mergeable, and `git diff --stat <head>...origin/dev -- openapi.json internal/apiclient` is empty (otherwise the agent merges `dev` and runs its package once). Merge with `gh pr merge 395 --merge`, post the closing comment (both rounds, the eleven findings, what the agent ran, what CI ran), send the audit session its line. If it merged already, go on. If it was closed without merging, check whether `internal/apiclient/client.go` is on `origin/dev` before redoing anything.
2. **Tell `mcp-endpoint` whenever the wrapper changes:** after round 2's fixes are pushed, and when 395 merges (it then merges `origin/dev` and its pull request's base is `dev`). If the agent has already opened a pull request stacked on `feat/api-client-wrapper`, retarget it with `gh pr edit <n> --base dev` after 395 merges.
3. **The endpoint pull request, when `mcp-endpoint` reports.** Read its diff (authentication, the guards, the transport's writer first), send the audit session its test-file list, then Codex review in the reviewer session, with a brief that asks for a defensive correctness review of authentication and transport (phrase it that way: review briefs worded as attack exercises have been refused by the model's safety filter on this host). Up to three rounds. This pull request adds a dependency (`github.com/modelcontextprotocol/go-sdk` v1.9.1): the review must list the modules gained and confirm that no resource template is registered, which is Sam's condition for two unmaintained transitive modules (delivery plan, section 7). Land when CI has passed.
4. **The advisory and component tools,** the third MCP pull request: write its brief from the MCP plan and from the surface `mcp-endpoint` reports (its brief asks for it), have the collaborator check it and the reviewer review it as a small documentation pull request, then start one agent. It must read `CheckRun.Unanswered` on every run (the plan says why), repeat the disconnect case for a check, and prove the 2,560-characters-per-item bound with a worst-case test.
5. Then, per the delivery plan's section 5: targeted advisory answer (`target_id`), MCP events and watchlist reads, CLI foundation, CLI events and watchlists, rule tools, MCP write tools, real-host checks and default on, stdio.
6. **A small contract fix, any time, its own pull request:** the check handler's comment and `check_time_limit` response detail still say "retry, or split" (`internal/api/check.go`), against the guide; `ChannelEntry.created_at` and `updated_at` lack `format: date-time`. Both are in the delivery plan's section 9.

## Seams

- **The endpoint is being built on an unmerged wrapper.** Any change to the wrapper's exported surface in round 2 reaches `mcp-endpoint` only if it is told. Its dispatch message lists what changed in round 1.
- **`openapi.json` and the generated client move together.** Any later slice that changes the document runs `go generate ./internal/apiclient/gen/` and commits `client.gen.go`, or CI's `Test: Other` job fails.
- **The MCP route is not in the OpenAPI document** and needs exact exceptions in three tests (above). `TestOpenAPISecurity_MatchesEnforcement` proves nothing about it; `TestMCPHTTP` does.
- **`internal/api/openapi_security_test.go` is shared with the test-audit campaign** (line ranges above).
- **`dev` moves under every branch.** The test-audit campaign merges several pull requests an hour, some under `internal/testutil`; an agent that merges `dev` gets them, and that is their code arriving, not an edit of ours. Nothing of ours changes `internal/testutil`.
- Handoff 3's and handoff 2's seams still hold.

## Guardrails added since handoff 3

- **A "no behaviour change" brief must not add validation.** Before calling a stored state unreachable, look at the test fixtures that write through the store, not only at the handlers. (The groundwork brief, first draft.)
- **Agents share this session's scratch directory.** One agent's draft pull request body was overwritten by another's. The rules file now tells each to use a private subfolder; the orchestrator's own files are under `orchestrator\` there. The scratch directory is cleared by a reboot and holds nothing that is not also in a pull request, a reply file or this handoff.
- **Agents may read stale code from other worktrees.** `.claude\worktrees\` holds dozens of checkouts at old commits, and editor diagnostics showed files being opened in finished ones. The rules file and each dispatch message now say to read code only in the agent's own worktree. Those editor diagnostics about other worktrees are not build errors.
- **A background `gh pr checks <n> --watch` is how to wait for CI.** It exits non-zero when a push supersedes the run it was watching: that is not a failed check. Read `gh pr checks <n>` before believing either result.
- **A dispatch message states the clock time only after `date -u`.** Twice a time was written from memory, each one minute off; neither reached a committed file.
- **`git worktree list --porcelain` prints several hundred lines here.** Use `git branch -a --list "<pattern>"` to look for a slice's branch.
- **Reviews of contract text need two rounds.** The agent guide's first round found eleven sentences that said more than the code does, and its second found six more in the fixes. Budget for it on the tools pull request's descriptions.
- **The reviewer's first finding on every brief so far was a real defect** that would have produced wrong code or a red CI run. Keep reviewing briefs before sending them.

## For Sam, outside this work

All are in the delivery plan's section 9: `api_keys.role` and `org_members.role` have no database constraint; the account-lockout 429 probably never tells the client how long to wait; a tier override of `-1` or `0` for `api_rate_limit` allows one request and then refuses for ever; `exhaustruct` is deprecated in favour of `exhaustruct_v5`, which is not a one-line change (the configuration names it in three places and about 156 source lines carry a `nolint` for it). Nine finished agent worktrees can be removed when Sam agrees. Requirements coverage against the private requirements stays with Sam.

## Continuation prompt

````
# CVErt-Ops agent access: land the client wrapper, then the MCP endpoint

0. Ground yourself before doing anything else. The state described below was
   observed at 2026-12-14T10:14Z, except where an entry below says otherwise.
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
   repo   C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\distracted-diffie-6a7ca1 (clone of scarson/CVErt-Ops on GitHub)  branch docs/agent-access-handoff-4 — held this handoff; see whether its pull request merged
   repo   origin/dev — tip cdf72f17; other sessions merge into it continuously
   PR     329, 331, 332, 333, 335, 352, 344, 365, 369, 376, 382, 385, 386, 400 in scarson/CVErt-Ops — merged (commits in the fourth handoff's headline state)
   PR     395 in scarson/CVErt-Ops (client wrapper, branch feat/api-client-wrapper) — open, head a85feac0, mergeable, CI running; review round 1's eleven findings fixed; round 2 running since 10:12Z
   PR     the MCP endpoint's — none yet; branch feat/mcp-endpoint existed only in its agent's worktree
   job    Codex session cvert-agent-ux-reviewer (state dir C:\Users\Sam\.local\state\codex-collab\cvert-agent-ux-reviewer) — 26 turns; turn 26 is 395 round 2, running; its reply will be turn-026.reply.md
   job    Codex session cvert-agent-ux-collab — 7 turns, idle
   job    any background task named here — a compaction or restart may have lost its notification, so read `codex-collab status --name <session>`, the turn reply files and `gh pr checks <n>` rather than waiting
   agent  mcp-endpoint (worktree agent-aa8f1f532735add89, branch feat/mcp-endpoint) — building since 10:12Z on origin/dev with origin/feat/api-client-wrapper merged in; resumable by SendMessage to the name
   agent  client-wrapper (worktree agent-a160458dbd13652b1) — idle, fixes pushed; resume it by name for round 2's findings
   other  session local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52 (test suite audit) — told of every merge through 400 and every test-file list through 395
   other  the desktop app's Auto-fix — on for this session's pull requests; it sends a ci-monitor-event message on a CI failure, a conflict or a review comment
   worktrees nine finished agent worktrees (listed in the fourth handoff) — existed, their pull requests merged; not removed

1. You are the orchestrator of the CVErt-Ops agent-access work for Sam (address
   him as Sam), with full ownership of planning and execution. Read, in this
   order: docs/handoffs/2026-12-14-agent-access-orchestration-handoff-4.md,
   dev/plans/2026-12-14-agent-access-decisions-and-delivery-plan.md,
   dev/plans/2026-12-14-mcp-http-read-only-plan.md,
   dev/plans/2026-12-14-generated-client-and-wrapper-plan.md,
   docs/handoffs/2026-12-14-agent-access/mcp-endpoint-brief.md, then handoff 3
   (same folder as handoff 4, suffix -handoff-3), handoff 2 and the first
   handoff for what the fourth does not repeat. If the fourth handoff is not on
   the checked-out branch, look on origin/docs/agent-access-handoff-4 or on
   origin/dev.

2. Sam's rules that never bend: never run the full test suite, a whole package
   or a whole test file on this machine; every subagent prompt and every
   message that asks an agent to run tests restates, in full, that agents run
   the absolute minimum set of tests by exact name; Codex review on every pull
   request, up to three rounds, in the one reused reviewer session
   cvert-agent-ux-reviewer, never in the collaborator session
   cvert-agent-ux-collab; both driven with
   /c/Users/Sam/.local/share/toolsmith/tools/bin/codex-collab as background
   tasks; land pull requests into dev with `gh pr merge <n> --merge` unless
   there is an exceptionally good reason to hold; Opus at high effort for
   substantive subagents; consult the collaborator proactively on plans and
   briefs. Land a pull request only when `gh pr checks <n>` has passed on its
   head. After each merge, send one line to session
   local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52, and each new pull request's
   test-file list when it opens; change nothing under internal/testutil;
   message it before any Docker restart. Read the clock (`date -u`) before
   writing any time. Report honestly what was and was not verified, and end
   reports with "Full suite: not run since 36c52358".

3. Work the fourth handoff's queue in order:
   a. 395: read turn-026.reply.md when the reviewer is idle. Send its findings
      to client-wrapper by name; land within three rounds in all once CI has
      passed on the head and it is merged with current dev; post the closing
      comment; notify the audit session. If already merged, go on. If closed
      unmerged, check whether internal/apiclient/client.go is on origin/dev
      before redoing anything.
   b. Tell mcp-endpoint whenever the wrapper's branch changes and when 395
      merges; retarget its pull request to dev if it was opened stacked.
   c. When mcp-endpoint reports: read its diff, send the audit session its
      test-file list, run the Codex review as a defensive correctness review
      of authentication and transport, confirm the modules gained and that no
      resource template is registered, land when CI has passed. If the agent
      stopped without reporting, resume it by name; do not start another. If
      a branch feat/mcp-endpoint or a pull request for it already exists, it
      is that agent's.
   d. Then write the brief for the advisory and component tools from the MCP
      plan and the surface mcp-endpoint reported, have the collaborator check
      it and the reviewer review it, and start one agent.
   e. Then the delivery plan's section 5, in its order.
````

## Review of this handoff

Run by the author in one sitting, as a structured self-check, not by separate reviewers.

- **Round 1, naive fresh agent (2 findings applied).** The queue said "send round 2's findings" without saying where the reply is or how to reach the agent (the reply file and `SendMessage` by name are now named); "the surface the endpoint reports" had no pointer (the endpoint brief asks its agent for it, and the queue says so).
- **Round 2, recency bias (2 findings applied).** The decisions from the first hour after handoff 3 (the lookup judging no role string, the one merged outcome) were about to be left to the plans alone; the test-audit session's two requests on `TestClientInStep` were only in messages.
- **Round 3, seams (2 findings applied).** The endpoint being built on an unmerged wrapper, and the audit campaign's edit to the same test file as the endpoint's exceptions, were not stated as seams.
- **Round 4, operational guardrails (2 findings applied).** The watch command's misleading non-zero exit and the shared scratch directory were only in chat; both are in the guardrails, and the second is in the rules file.
- **Round 5, loss-averse (1 finding applied).** The small contract fix that two reviews left for later (the check handler's "retry, or split" text) had an entry in the delivery plan but no place in the queue.
- **Round 6, an unattended successor acting on a review it did not read (session-specific: every landing in this stretch depended on reading a reviewer's reply and deciding which findings go in before the merge) (1 finding applied).** The queue's first item now states the rule this session applied: small findings go in before the merge even when the verdict is "land", and a third round is for blockers only.
- **Full pass after the fixes:** no further material finding.
