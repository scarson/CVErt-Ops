# Handoff 2: test-suite audit, alert-notify area fix units (2026-12-14)

This handoff follows `docs/handoffs/2026-12-14-test-audit-alert-notify-fix-units-handoff.md`. That one was a reading at 08:15 UTC, when U-small was in progress. This one is a reading at about 10:20 UTC. Everything that handoff listed as queued has shipped, except the cap change.

The session "Test audit: alert, notify, workers, small packages" (`ta-alert-notify`) is a child of the orchestrator session "Test suite audit and performance plan" (session id `local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52`, worktree `C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\beautiful-cannon-c521e3`). It owns the `alert-notify` area of the 2026-12-14 test-suite audit, does its fix units one PR at a time, and the orchestrator merges them.
- **Binding rules:** `dev/test-suite-audits/2026-12-14/CAMPAIGN.md`, with decisions in `DECISIONS.md` beside it. The live copies are in the orchestrator's worktree.
- **Findings:** the area's `inventory-*.md` files in that directory.

## Headline state (observed 2026-12-14 10:19 UTC)

- **Worktree:** `C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\test-audit-alert-notify-17051d`, on branch `claude/test-audit-alert-notify-handoff-2`, which carries this file.
- **Dev:** `origin/dev` tip was `cdf72f17`.
- **Open PR:** #408 (`claude/test-audit-notify-send-asserts`, findings AN-22 and AN-27) was open at head `2c47a7e4`. Astra had approved it in round 2, and CI on that head was running.
- **Cap plan:** branch `claude/test-audit-alert-cap` was on origin at `6b165405`, plan only.
- **Codex collaborator:** `codex-collab` session `cvert-testaudit-alert-notify` was at 23 turns, none running. The next brief is `alert-notify-msg-024.md`.
- **Fan-out session:** it started its eighth task at about 10:09 UTC. That task changes `internal/notify` production code (worker and dispatcher).

## What shipped (all merged to dev)

| PR | Merged as | Unit |
|---|---|---|
| #345 | `17b2543a` | U-alert-corpus: three alert tests on targeted merges |
| #350 | `16a78dca` | U-cmd-memlimit |
| #359 | `c9bdcb69` | U-worker: pool tests on a virtual clock |
| #362 | `9d7be2b1` | U-check: parallel property subtests |
| #367 | `64bf2bc1` | seven alert corpus and NVD golden tests parallel |
| #372 | `e10ac0eb` | AN-20: SMTP failure tests dial a closed port |
| #379 | `6efecd6b` | U-small: retention, audit, auto-migrate, TTL eviction and tier tests |
| #380 | `51b98ff5` | `closedPort` returns port 1 (CI flake fix) |
| #384 | `2292dcdd` | U-secure-logs: writer tests assert their drop records |
| #390 | `0c2d7183` | U-dsl-tables: 80 functions to `TestValidate` and `TestCompile` rows, 15 loops with `t.Run`, post-filter cases moved |
| #391 | `cad7e3b8` | docs: plan status and the held notify edit |
| #393 | `3524dbfb` | the header-injection test decodes Inbucket's headers |
| #398 | `861e80dc` | U-alert-template: five alert tests on `NewCorpusDB` |
| #402 | `edfe6854` | U-notify-mail: email tests on `SharedSMTP` |
| #403 | `833f6ddc` | DSL table-runner guards |

Each PR body holds the runner logs, the case diff, the breaks and the Astra verdict. The implementation-log entries of 2026-12-14 in `dev/implementation-log/` record the same.

## In flight

- **#408**, findings AN-22 and AN-27, in `internal/notify`:
  - the three header tests require `Send` to succeed;
  - `TestSend_ContextCancellation` asserts `context.Canceled` and that the server saw no request;
  - `TestBuildSafeClient_ReturnsValidClient` requires an `*http.Transport`;
  - a new in-package test checks both inner transports of the private-destination client;
  - `t.Run` per row in `TestSanitizeSubject`, `TestSlackSeverity` and `TestRedactURL`.

  AN-9 needed nothing: #345 had already put both `kev_fields_test.go` loops in subtests.

  What to do: if #408 has merged, nothing remains for it. If it is still open, Astra has approved it (turns 22 and 23, recorded in the body), so wait for CI on its head and send the ready line. If it was closed unmerged, read why, and check that dev lacks the change before redoing anything.

## Queue

1. **U-alert-cap**, the only queued unit. Its plan is `dev/plans/2026-12-14-test-audit-alert-candidate-cap.md` on branch `claude/test-audit-alert-cap` (`6b165405`). It passed 4 Astra rounds and records the orchestrator's rulings on page crossing (both fixtures may shrink, under conditions a to c) and on the whole-package run (allowed once, on the final commit, after a one-line notice to the orchestrator and its answer).
   - **Start condition:** the fan-out-per-event PR has merged to dev and the orchestrator says so. No cap code before then.
   - **Then:** merge dev into that branch. Re-read `evaluator.go` for any new caller of the candidate query functions, and the shared call that passes `candidatePageSize` (plan Task 2.2, condition c). Execute the plan.

## Held, with the unblock condition

- **U-alert-seeding, U-notify-logs, and AN-21 and AN-23 of U-notify-clients:** they touch files the fan-out work holds. They wait for its PR to merge.
  - U-notify-logs' dispatcher part is decided: no logger on `Dispatcher`.
  - AN-22 and AN-27 of U-notify-clients are in #408.
- **Trailing colon in the SMTP dial assertions:** `internal/notify/worker_test.go:572,1211` and `resolution_test.go:293` (lines at `51b98ff5`). Deferred by the orchestrator on the same fan-out merge. It is a gain in precision, not a correctness fix.
- **AN-33** (logger on `worker.Pool`): left for Sam; do not start.
- **Exported dry-run timeout:** decided no.

## Operational guardrails

- **Runs:** `/c/Users/Sam/.local/share/toolsmith/tools/bin/test-targeted go --cwd <worktree> --pkg <pkg> --run-file <list> --label <x> --log-dir 'C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\alert-notify'`.
  - Named tests only.
  - Give several tests through `--run-file`: a second name after `--run` is not taken.
  - `diff-cases` takes `--before` and `--after` once per log.
  - Never `--tags keptingest`. `--whole-package` only as the cap plan allows.
- **Timing pairs:** put a database-only control test in the same invocation, because the shared Postgres start varies from 4 to 25 s between runs. A parent whose subtests are parallel reports 0 s, so do not use one as the control. Take a second pair minutes later, and say when the result is inconclusive.
- **Codex:** `/c/Users/Sam/.local/share/toolsmith/tools/bin/codex-collab send --name cvert-testaudit-alert-notify --message <file>`, with `run_in_background: true`.
  - The tool enforces the campaign's group limit itself; `codex-slot-send` is no longer used.
  - Briefs go in `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\codex\alert-notify-msg-NNN.md`.
  - Tell Astra: read-only, `git show <sha>` and file reads only. The worktree switches branches under it.
- **CI gate:**
  - A Go change merges only with CI green on its head. Wait with `gh pr checks <n> --watch` as a background command.
  - A watcher started before a push reports the old head, so start a new one after each push.
  - Each ready line names the head and what changed since the last one the orchestrator saw.
- **Breaks:** commit first, change production code for one run, then `git checkout -- <file>`. A `require` that fails stops the test, so a break's claim about the checks after it needs a rerun with that check made non-fatal (PR #393).
- **Editing:**
  - The Edit tool handles CRLF. A goimports hook fixes imports after each Edit.
  - Do not retype Go source holding `\U` escapes through Edit; edit around those lines.
  - Removing or inserting whole functions: `/c/Users/Sam/.local/share/toolsmith/tools/bin/go-funcs`.
- **Toolsmith rule:** no reusable helper scripts of your own; ask the toolsmith agent.
- **Reports:** to the orchestrator by `SendMessage`, one ready line per PR, with CI green.

## Continuation prompt

````
# Test audit alert-notify: the cap change after the fan-out PR

0. Ground yourself before doing anything else. The state described below was
   observed at 2026-12-14 10:19 UTC. The world may have moved since — finding
   that it did is the normal case, not an anomaly.

   Answer these before acting on anything below, using whatever commands your
   environment provides. An error or an empty result is information, not a
   malfunction: a missing remote branch usually means it merged and was deleted.
   - For the repository: what is checked out in the worktree, is the working
     tree clean, what is the tip, are the named branches on origin?
   - For each PR listed: open, merged, or closed-unmerged; merged as what commit;
     what do its checks say?
   - Has the orchestrator sent messages since (fan-out merge, new assignments)?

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
   repo    C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\test-audit-alert-notify-17051d  (github.com/scarson/CVErt-Ops)  branch claude/test-audit-alert-notify-handoff-2
   branch  origin/dev  tip cdf72f17
   PR      #408 scarson/CVErt-Ops (AN-22, AN-27; claude/test-audit-notify-send-asserts) — open at 2c47a7e4, Astra approved, CI running
   PRs     #345 to #403 of this session — all merged (table in the handoff)
   branch  origin/claude/test-audit-alert-cap  6b165405 — the reviewed cap plan, no code
   codex   codex-collab session cvert-testaudit-alert-notify — 23 turns, none running; next brief msg-024
   fan-out the fan-out-per-event PR — not merged; its eighth task started about 10:09 UTC

1. Read docs/handoffs/2026-12-14-test-audit-alert-notify-fix-units-handoff-2.md
   (on dev once its PR merges), then the live CAMPAIGN.md and DECISIONS.md in
   C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\beautiful-cannon-c521e3\dev\test-suite-audits\2026-12-14\.

2. #408: if merged, nothing to do. If open, Astra has approved it and its body
   records the review: wait for CI green on its head, then send a ready line
   to the orchestrator (SendMessage to local_90f959ae-a6bb-4054-ad4f-7a34a90d6e52).
   If closed unmerged, read why and confirm the change is absent from dev first.

3. The cap change (U-alert-cap): only after the fan-out PR is on dev and the
   orchestrator says so. Execute dev/plans/2026-12-14-test-audit-alert-candidate-cap.md
   from branch claude/test-audit-alert-cap after merging dev into it; re-read
   evaluator.go for new callers of the candidate query functions and for the
   shared call that passes candidatePageSize (plan Task 2.2, condition c)
   before shrinking any fixture. Everything in the handoff's "Held" section
   stays held until its condition holds.
````
