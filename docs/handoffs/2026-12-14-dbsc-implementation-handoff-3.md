# DBSC implementation: handoff before commit 8

Written 2026-12-14 at about 06:50 UTC by the session executing `dev/plans/2026-12-13-dbsc-implementation-plan.md`, before a second context compaction. The same session continues afterwards.

This document records only what changed since `docs/handoffs/2026-12-14-dbsc-implementation-handoff-2.md`. That earlier document still holds, and is not repeated here, for:
- "How this session runs the plan" (the review loop, Docker discipline, staging, naming, verification beyond the V blocks);
- the "Seams" section;
- "For Sam's report", with the additions listed below.

Read after compaction, in this order:
1. This document.
2. `docs/handoffs/2026-12-14-dbsc-implementation-handoff-2.md`: its working rules, seams and report list.
3. `dev/plans/2026-12-13-dbsc-implementation-plan.md`, in full. The Status table and the "Shipped"/"Ships" notes under each task are authoritative. The note under "## Task 10" lists every group C review change, and those changes override the task texts of Tasks 6, 8 and 9.
4. `docs/development/dbsc-local-testing.md` (Task 12's runbook, uncommitted) before Task 14.

## State (observed 2026-12-14 at 06:47 UTC)

- **Branch:** `claude/dbsc-implementation`, in the worktree `C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\dpop-dbsc-design-spike-09336b`. The local tip and `origin/claude/dbsc-implementation` were both at `74379022`, the `-handoff-2` commit. Commits 1 to 7 (Tasks 1–9) sit beneath it.
- **Uncommitted, to become commit 8:** Task 10 and all group C review fixes.
  - `internal/api/{dbsc.go,server.go,middleware_csrf.go,ratelimit.go,admin_system.go}` and their tests, plus `auth_test.go`.
  - `internal/auth/dbsc.go` and its test.
  - `internal/store/browser_session.go` and its test.
  - `migrations/000071_create_browser_sessions.up.sql`, where `invalid_proof` is removed from the `end_reason` CHECK.
  - `internal/config`, `internal/metrics/dbsc.go` and its test.
  - `.env.example`, `docs/deployment/getting-started.md`, `docker/compose.prod.yml`.
  - The plan: the Task 10 Status row and the Task 10 notes.
- **Uncommitted, to become commit 10 (Task 12):** `scripts/dev-tls-cert.sh`, `docs/development/dbsc-local-testing.md` (already updated for the group C changes), `web/vite.config.ts`, `.gitignore`, `CLAUDE.md`. **Do not stage these in commit 8.**
- **Running when this was written:**
  - **Extended V8.** `C:\Users\Sam\AppData\Local\Temp\claude\s\015807163766\scratchpad\v8.sh` writes `...\scratchpad\v8.log`. It runs build, vet, the `./migrations`, `./internal/auth`, `./internal/config`, `./internal/metrics`, `./internal/secure` and `./docker` packages, the whole `./internal/store` and `./internal/api`, golangci-lint, and `npm run type-check`.
  - **Group C review round 3,** a read-only background subagent giving a fresh read of the whole uncommitted change, asked to report "ready to commit" or findings.

## What happened since `-handoff-2`

- **Fixer A** applied all 11 security and protocol changes, then the 6 round-2 minor points. Each change was test-first.
- **Fixer B** applied all 12 test-quality items. Item 6 found that `TestDBSCRegister_ReusedChallenge` had been passing for the wrong reason after fixer A: its second browser lacked the refresh cookie.
- **The runbook agent** updated `docs/development/dbsc-local-testing.md` for the changes, and fixer A then corrected its test-helpers section.
- **Group C review round 2** found nothing critical or important. Its six minor points were fixed:
  - the store-error 503 test now really exercises rollback;
  - the newer-session rule moved into `RenewDBSCSession`, under the lock and after the challenge is consumed, so a replayed proof cannot trigger it;
  - the per-session refresh limiter is keyed by session ID plus client IP;
  - a registration `aud` mismatch logs WARN (refresh keeps ERROR);
  - registration's grace check now follows `/auth/refresh`'s rule (inside the window only with an unused replacement), with no reuse detection;
  - two runbook fixes.
- **Fixer A's last full run:** `./internal/store` passed with 686 tests and `./internal/api` with 1290 tests; lint reported 0 issues.
- **The plan's Task 10 notes** now list Task 10's own deviations (the metric name `cvertops_dbsc_requests_total`, the counting wrapper, `DBSC_ENABLED` in the production compose file) and every group C change.

## Next steps, in order

1. **Read V8's log** with `grep -E "^=== |^(ok|FAIL|---) |panic|issues"`. A failure blocks commit 8: find the cause first. A testcontainers reaper or Docker 500 failure is environmental; follow global CLAUDE.md.
2. **Read round 3's report.**
   - If it says "ready to commit" with only minor points: comment-only fixes can be applied directly by the orchestrator, once no test script is running. Fixes that change behaviour go to a fixer, through `SendMessage` to the previous fixer if it is still addressable, otherwise to a fresh one. Then rerun the affected tests.
   - If it reports anything important: fix it, run the affected tests, and run round 3 again.
3. **Commit 8.**
   - Write the implementation-log entry named with the `date -u` time. Summarize Task 10 and the group C changes, and point to the Task 10 notes in the plan.
   - Run `git status --short`.
   - Stage by path: every file in the commit-8 list above plus the new log entry. Leave out the Task 12 files.
   - Commit, then push.
4. **Task 11, retention** (commit 9, V9). Note that `end_reason` no longer includes `invalid_proof`.
5. **Commit 10, Task 12.** Verify once more that the runbook matches the code.
6. **Task 13, documentation** (commit 11). Include this session's decisions; `-handoff-2` lists them under Next step 8, and the group C round-2 changes above add to that list.
7. **Task 14.**
   - Run the browser verification: headless Chrome and Edge, scratch profiles, following the runbook.
   - Run the group D review in three rounds.
   - Run V12: the full Go and frontend suites, with `pipefail`; read both logs.
   - Make commit 12.
8. **Finish.** Up to three codex `gpt-6.3-astra` rounds, phrased defensively. Then a PR to `dev`, merged without asking. Then report to Sam.
9. **Update the explainer artifact** for the final behaviour (`-handoff-2`, "Seams").

## Additions to "For Sam's report"

These amend `-handoff-2`'s list:
- **Item 11 (a session UUID is enough to end a session).** The newer-session rule now runs only after a valid proof whose challenge is consumed. The per-session limiter is keyed by session and IP, so knowing a session UUID no longer lets anyone end the session or exhaust its refresh budget from another address. What remains: anyone who can submit a valid proof for session A, which in practice means A's own browser, can end A by also presenting a newer session's cookie. That is the rule's purpose.
- **Registration requires the refresh cookie,** under the same grace rule as `/auth/refresh`. A refusal is 400 and triggers no reuse detection.
- **A registration `aud` mismatch** answers 503 and logs WARN. A refresh `aud` mismatch answers 503 and logs ERROR (`EXTERNAL_URL` misconfiguration).

## Review of this handoff

- **Round 1, naive fresh agent (1 applied):** listed the commit-8 files and the Task 12 exclusions explicitly.
- **Round 2, recency bias (1 applied):** recorded round 2's six changes, including the newer-session rule's second move.
- **Round 3, seams (1 applied):** the runbook and code consistency check is a step before commit 10, since the runbook was edited twice.
- **Round 4, operational guardrails (0):** the rules in `-handoff-2` still hold, and nothing new arose.
- **Round 5, loss-averse (1 applied):** carried the report-list amendments into this durable document.
- **Round 6, two background jobs running across a compaction (session-specific) (1 applied):** step 1 and step 2 say how to read each result, and that a V8 failure blocks commit 8.
- **Full pass:** no further material findings.

## Continuation prompt

```
# CVErt Ops: DBSC plan orchestration (commit 8 onward)

0. Ground yourself before doing anything else. The state below was observed
   at 2026-12-14 06:47 UTC. The world may have moved since; finding that it
   did is the normal case, not an anomaly.

   Answer these before acting, using whatever commands your environment
   provides. An error or an empty result is information, not a malfunction.
   - The repository: what is checked out, what is uncommitted, what is the
     tip, is the tip on the remote?
   - The two background jobs: did they finish, and with what result?

   Two things those answers do NOT settle: a squash or rebase merge rewrites
   commits, so absence from a target branch is not absence of the work; and a
   PR's state settles only whether that PR merged — when it disagrees with the
   target branch's contents, the contents win.

   Then reconcile: where this text and live state disagree about anything
   volatile, live state is right. Everything else (decisions, rationale,
   seams) still stands. Moved state usually means work landed; that is not a
   reason to redo it. If it moved in a way this does not explain, stop and ask.

   What to check, and what it looked like when observed:
   repo   C:\Users\Sam\Code\CVErt-Ops\.claude\worktrees\dpop-dbsc-design-spike-09336b  (clone https://github.com/scarson/CVErt-Ops)  branch claude/dbsc-implementation  tip 74379022  — pushed; uncommitted Task 10 + group C fixes (commit 8) and Task 12 files (commit 10)
   job    extended V8 test run (background bash, log in the session scratchpad v8.log)  — running at 06:47 UTC
   job    group C review round 3 (background subagent, read-only)  — running at 06:47 UTC
   PR     none for this branch

1. Read docs/handoffs/2026-12-14-dbsc-implementation-handoff-3.md, then
   docs/handoffs/2026-12-14-dbsc-implementation-handoff-2.md (working rules,
   seams, report list), then all of
   dev/plans/2026-12-13-dbsc-implementation-plan.md.
2. Read V8's log and round 3's report; fix anything they found (V8 failure
   blocks the commit).
3. Commit 8 (stage by path, Task 12 files excluded; implementation-log entry
   named by date -u), push.
4. Then Task 11 (commit 9), Task 12 (commit 10), Task 13 (commit 11),
   Task 14 + group D review + V12 (commit 12), up to three codex rounds,
   PR to dev and merge, report to Sam with the report lists in -handoff-2
   and -handoff-3, update the explainer artifact.
```
